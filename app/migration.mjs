import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

const VERSION = 1;
const MAX_JOURNAL_BYTES = 16 * 1024 * 1024;
const MAX_RECORDS = 100000;
const JOURNAL_GROWTH_RESERVE = 16 * 1024;
const STATES = new Set(['creating', 'creation_unknown', 'tracked', 'move_requested', 'unknown', 'done', 'failed', 'blocked']);
const MESSAGES = Object.freeze({
  creating: '创建意图已登记',
  creation_unknown: '创建结果未知，请勿重复创建；尚未登记可观察的任务',
  tracked: '等待原始任务完成状态',
  policy: '上游配置已变化，已暂停；恢复原配置后可继续',
  identity_missing: '无法确认创建时的任务身份，已阻断迁移',
  identity_changed: '任务 ID 或原始创建时间不符，已阻断迁移',
  source_changed: '任务目录不在已登记的源位置，已阻断迁移',
  overlap: '源目录与目标目录重叠，已阻断迁移',
  file_missing: '源文件缺失，已阻断迁移',
  task_missing: '已登记的任务不存在，已阻断迁移',
  task_unreadable: '暂时无法读取已登记的任务',
  rpc_unavailable: '暂时无法建立迁移 RPC 连接',
  move_requested: '迁移请求已持久登记，等待上游结果',
  unknown: '迁移结果未知；仅核对目标位置，请勿重发',
  unknown_missing: '迁移结果未知，任务不存在；请勿重发',
  confirming: '上游已返回，等待目标位置核对',
  unsupported: '上游不支持迁移方法，已停止此任务的迁移',
  rejected: '上游明确拒绝迁移，已停止此任务的迁移',
  already: '目标位置已确认（already destination，原已位于目标目录）',
  done: '目标位置已确认',
});
const MESSAGE_KEYS = new Set(Object.keys(MESSAGES));
const RECORD_KEYS = new Set([
  'id', 'taskId', 'sourceDir', 'targetDir', 'upstreamKey', 'instanceId', 'state',
  'messageKey', 'updatedAt', 'createdAt', 'saveDir', 'seedingStatus', 'fileMissing',
  'taskStatus', 'beforeSeedingStatus', 'alreadyDestination',
]);

function failure(code, message) {
  return Object.assign(new Error(message), { code });
}

/** Validate a daemon-side POSIX directory without touching the filesystem. */
export function validateDirectory(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.length > 4096
    || /[\x00-\x1f\x7f-\x9f]/u.test(value) || value.split('/').includes('..')) {
    throw failure('MIGRATION_DIRECTORY_INVALID', '迁移目录必须是无控制字符和 .. 的 POSIX 绝对路径');
  }
  const normalized = path.posix.normalize(value);
  if (normalized === '/' || normalized.replace(/\/+$/, '') === '') {
    throw failure('MIGRATION_DIRECTORY_INVALID', '迁移目录不能是根目录');
  }
  return normalized.replace(/\/+$/, '');
}

export function validateMigrationConfig(value) {
  if (value === undefined) return { enabled: false, targetDir: '' };
  if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.enabled !== 'boolean') {
    throw failure('MIGRATION_CONFIG_INVALID', 'migration.enabled 必须是布尔值');
  }
  const targetDir = value.targetDir === undefined && !value.enabled ? '' : value.targetDir;
  if (targetDir === '' && !value.enabled) return { enabled: false, targetDir: '' };
  return { enabled: value.enabled, targetDir: validateDirectory(targetDir) };
}

function cloneConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw failure('MIGRATION_CONFIG_INVALID', '迁移配置无效');
  }
  return structuredClone(config);
}

function upstreamKey(config) {
  if (typeof config.apiToken !== 'string' || !config.apiToken) {
    throw failure('MIGRATION_IDENTITY_KEY_MISSING', '迁移需要持久的私有身份密钥');
  }
  let endpoint;
  try {
    const url = new URL(config.fluxdownBaseUrl);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error();
    endpoint = url.toString().replace(/\/+$/, '');
  } catch {
    throw failure('MIGRATION_UPSTREAM_INVALID', '迁移上游地址无效');
  }
  return crypto.createHmac('sha256', config.apiToken)
    .update(JSON.stringify([endpoint, String(config.fluxdownToken || '')])).digest('hex');
}

function identifier(value) {
  if (!['string', 'number'].includes(typeof value)) return null;
  const text = String(value);
  return /^[A-Za-z0-9_.:-]{1,256}$/.test(text) ? text : null;
}

function validCreatedAt(value) {
  return (typeof value === 'string' && /^\d{1,20}$/.test(value))
    || (typeof value === 'number' && Number.isFinite(value) && value >= 0);
}

function numericStatus(value) {
  return (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 65535)
    || (typeof value === 'string' && /^\d{1,5}$/.test(value));
}

function isComplete(task) { return task?.status === 3 || task?.status === '3'; }
function isMissing(error) { return [error?.status, error?.statusCode, error?.code].includes(404); }
function overlaps(a, b) { return a !== b && (a.startsWith(`${b}/`) || b.startsWith(`${a}/`)); }
function timestamp() { return new Date().toISOString(); }

function observations(task) {
  // Clear an earlier observation when a newer DTO omits the field. In
  // particular, a missing seeding status must not look like successful resume.
  const result = { saveDir: undefined, fileMissing: task?.fileMissing === undefined ? false : undefined,
    seedingStatus: task?.seedingStatus === undefined ? 0 : undefined, taskStatus: undefined };
  try { result.saveDir = validateDirectory(task?.saveDir); } catch {}
  if (typeof task?.fileMissing === 'boolean') result.fileMissing = task.fileMissing;
  if (numericStatus(task?.seedingStatus)) result.seedingStatus = task.seedingStatus;
  if (numericStatus(task?.status)) result.taskStatus = task.status;
  return result;
}

function readJournal(text) {
  const value = JSON.parse(text);
  if (!value || Array.isArray(value) || Object.keys(value).some(key => !['version', 'records'].includes(key))
    || value.version !== VERSION || !Array.isArray(value.records) || value.records.length > MAX_RECORDS) throw new Error();
  const ids = new Set();
  for (const row of value.records) {
    if (!row || typeof row !== 'object' || Array.isArray(row)
      || Object.keys(row).some(key => !RECORD_KEYS.has(key))
      || typeof row.id !== 'string' || !/^[a-f\d-]{36}$/.test(row.id) || ids.has(row.id)
      || !STATES.has(row.state) || !MESSAGE_KEYS.has(row.messageKey)
      || !/^[a-f\d]{64}$/.test(row.upstreamKey || '')
      || typeof row.updatedAt !== 'string' || !Number.isFinite(Date.parse(row.updatedAt))
      || validateDirectory(row.sourceDir) !== row.sourceDir || validateDirectory(row.targetDir) !== row.targetDir
      || (row.taskId !== undefined && identifier(row.taskId) !== row.taskId)
      || (!['creating', 'creation_unknown'].includes(row.state) && !row.taskId)
      || (['creating', 'creation_unknown'].includes(row.state) && row.taskId !== undefined)
      || (row.createdAt !== undefined && !validCreatedAt(row.createdAt))
      || (['move_requested', 'unknown', 'done'].includes(row.state) && row.createdAt === undefined)
      || (row.instanceId !== undefined && identifier(row.instanceId) !== row.instanceId)
      || (row.saveDir !== undefined && validateDirectory(row.saveDir) !== row.saveDir)
      || ['seedingStatus', 'taskStatus', 'beforeSeedingStatus'].some(key => row[key] !== undefined && !numericStatus(row[key]))
      || (row.fileMissing !== undefined && typeof row.fileMissing !== 'boolean')
      || (row.alreadyDestination !== undefined && typeof row.alreadyDestination !== 'boolean')) throw new Error();
    ids.add(row.id);
  }
  return value.records;
}

function aborted() { return Object.assign(failure('MIGRATION_ABORTED', '迁移等待已取消'), { kind: 'aborted', sent: false }); }

// Also bound injected implementations that ignore AbortSignal. Promise.race attaches
// rejection handlers to the original operation, including a late rejection.
async function bounded(operation, signal, timeoutMs, mayHaveSent = false) {
  if (signal.aborted) throw aborted();
  let timer;
  let onAbort;
  const cancellation = new Promise((resolve, reject) => {
    onAbort = () => reject(Object.assign(aborted(), { sent: mayHaveSent }));
    signal.addEventListener('abort', onAbort, { once: true });
    timer = setTimeout(() => reject(Object.assign(failure('MIGRATION_TIMEOUT', '迁移等待超时'), {
      kind: 'timeout', sent: mayHaveSent,
    })), timeoutMs);
  });
  let result;
  try {
    // Invoke synchronously. A final policy check must be immediately adjacent
    // to handing the request to the injected RPC implementation.
    result = operation();
  } catch (error) {
    clearTimeout(timer);
    signal.removeEventListener('abort', onAbort);
    throw error;
  }
  try { return await Promise.race([Promise.resolve(result), cancellation]); }
  finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', onAbort);
  }
}

// getConfig must return the current configuration snapshot synchronously. The
// final policy check and handing a move to RPC share one synchronous execution.
export function createMigrationController({
  stateFile, getConfig, getTask, openRpc, pollIntervalMs = 3000, moveTimeoutMs = 600000,
}) {
  if (typeof getConfig !== 'function' || typeof getTask !== 'function' || typeof openRpc !== 'function') {
    throw failure('MIGRATION_DEPENDENCY_INVALID', '迁移控制器依赖不完整');
  }
  const filename = typeof stateFile === 'string' && stateFile ? path.resolve(stateFile) : null;
  const lockFile = filename && `${filename}.lock`;
  const guardFile = filename && `${filename}.guard`;
  const interval = Number.isFinite(pollIntervalMs) && pollIntervalMs > 0 ? pollIntervalMs : 3000;
  const moveTimeout = Number.isFinite(moveTimeoutMs) && moveTimeoutMs > 0 ? moveTimeoutMs : 600000;
  const readTimeout = Math.min(moveTimeout, 30000);
  const tickets = new WeakMap();
  const controllers = new Set();
  const operations = new Set();
  let records = [];
  let fatalError = filename ? null : '未配置迁移状态文件';
  let ready = false;
  let initializePromise;
  let lockHandle;
  let lockIdentity;
  let guardHandle;
  let mutationQueue = Promise.resolve();
  let roundPromise;
  let stopPromise;
  let timer;
  let background = false;
  let halted = false;

  function clearTimer() { if (timer) clearTimeout(timer); timer = undefined; }
  function abortOperations() { for (const controller of controllers) controller.abort(); }
  function fatal(message) {
    fatalError = message;
    background = false;
    clearTimer();
    abortOperations();
  }
  function usable() {
    if (fatalError) throw failure('MIGRATION_UNAVAILABLE', fatalError);
    if (halted) throw aborted();
  }
  async function syncDirectory() {
    const directory = await fsp.open(path.dirname(filename), fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
    try { await directory.sync(); } finally { await directory.close(); }
  }
  async function writeJournal(next) {
    if (next.length > MAX_RECORDS) throw failure('MIGRATION_JOURNAL_LIMIT', '迁移状态记录数已达到上限');
    const content = `${JSON.stringify({ version: VERSION, records: next })}\n`;
    if (Buffer.byteLength(content) > MAX_JOURNAL_BYTES) {
      throw failure('MIGRATION_JOURNAL_LIMIT', '迁移状态文件已达到大小上限');
    }
    const temporary = `${filename}.${process.pid}.${crypto.randomUUID()}.tmp`;
    let handle;
    let created = false;
    try {
      handle = await fsp.open(temporary, 'wx', 0o600);
      created = true;
      await handle.writeFile(content, 'utf8');
      await handle.sync();
      await handle.close();
      handle = undefined;
      await fsp.rename(temporary, filename);
      created = false;
      await syncDirectory();
    } finally {
      if (handle) await handle.close().catch(() => {});
      if (created) await fsp.unlink(temporary).catch(() => {});
    }
  }
  async function releaseLock() {
    if (!lockHandle) return;
    const handle = lockHandle;
    lockHandle = undefined;
    try {
      const current = await fsp.lstat(lockFile);
      if (current.isFile() && current.ino === lockIdentity.ino && current.dev === lockIdentity.dev) {
        await fsp.unlink(lockFile);
        await syncDirectory();
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') fatal('迁移锁无法安全释放');
    } finally { await handle.close().catch(() => {}); }
  }
  async function releaseGuard() {
    if (!guardHandle) return;
    const handle = guardHandle;
    guardHandle = undefined;
    try {
      const current = await fsp.lstat(guardFile);
      const opened = await handle.stat();
      if (current.isFile() && current.ino === opened.ino && current.dev === opened.dev) {
        await fsp.unlink(guardFile);
        await syncDirectory();
      }
    } catch { /* preserve unknown/replaced guard for manual recovery */ }
    finally { await handle.close().catch(() => {}); }
  }
  async function processIdentity(pid) {
    try {
      const stat = await fsp.readFile(`/proc/${pid}/stat`, 'utf8');
      const tail = stat.slice(stat.lastIndexOf(')') + 1).trim().split(/\s+/);
      const startTime = tail[19]; // proc field 22; tail starts with field 3.
      if (!/^\d+$/.test(startTime || '')) return { known: false };
      let bootId;
      try { bootId = (await fsp.readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim(); } catch {}
      return { known: true, startTime, bootId };
    } catch (error) {
      if (error?.code === 'ENOENT') return { known: true, dead: true };
      if (['EACCES', 'EPERM'].includes(error?.code)) return { known: false };
      try {
        process.kill(pid, 0);
        return { known: false };
      } catch (probeError) {
        return probeError?.code === 'ESRCH' ? { known: true, dead: true } : { known: false };
      }
    }
  }
  async function reapStaleLock() {
    let handle;
    try {
      handle = await fsp.open(lockFile, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      const opened = await handle.stat();
      if (!opened.isFile() || opened.nlink !== 1 || opened.size > 4096) return false;
      let lock;
      try { lock = JSON.parse(await handle.readFile('utf8')); } catch { return false; }
      if (!lock || Array.isArray(lock) || Object.keys(lock).some(key => !['version', 'pid', 'nonce', 'bootId', 'startTime'].includes(key))
        || lock.version !== 1 || !Number.isSafeInteger(lock.pid) || lock.pid < 1
        || typeof lock.nonce !== 'string' || !/^[a-f\d-]{36}$/.test(lock.nonce)
        || (lock.bootId !== undefined && (typeof lock.bootId !== 'string' || lock.bootId.length > 128))
        || (lock.startTime !== undefined && !/^\d+$/.test(lock.startTime))) return false;
      const identity = await processIdentity(lock.pid);
      let stale = identity.dead === true;
      if (identity.known && identity.bootId && lock.bootId && identity.bootId !== lock.bootId) stale = true;
      if (identity.known && identity.startTime && lock.startTime && identity.startTime !== lock.startTime) stale = true;
      if (!stale) return false;
      const current = await fsp.lstat(lockFile);
      if (!current.isFile() || current.ino !== opened.ino || current.dev !== opened.dev || current.nlink !== 1) return false;
      await fsp.unlink(lockFile);
      await syncDirectory();
      return true;
    } catch { return false; }
    finally { if (handle) await handle.close().catch(() => {}); }
  }
  async function initialize() {
    usable();
    try {
      await fsp.mkdir(path.dirname(filename), { recursive: true, mode: 0o700 });
      try { guardHandle = await fsp.open(guardFile, 'wx', 0o600); }
      catch { throw failure('MIGRATION_LOCKED', '迁移状态正在被其他实例检查；不会并发接管'); }
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          lockHandle = await fsp.open(lockFile, 'wx', 0o600);
          break;
        } catch (error) {
          if (attempt !== 0 || error?.code !== 'EEXIST' || !await reapStaleLock()) {
            throw failure('MIGRATION_LOCKED', '迁移状态已被其他实例锁定；不会接管或终止进程');
          }
        }
      }
      if (!lockHandle) throw failure('MIGRATION_LOCKED', '迁移状态已被其他实例锁定；不会接管或终止进程');
      lockIdentity = await lockHandle.stat();
      const ownIdentity = await processIdentity(process.pid);
      await lockHandle.writeFile(`${JSON.stringify({
        version: 1, pid: process.pid, nonce: crypto.randomUUID(),
        ...(ownIdentity.startTime ? { startTime: ownIdentity.startTime } : {}),
        ...(ownIdentity.bootId ? { bootId: ownIdentity.bootId } : {}),
      })}\n`);
      await lockHandle.sync();
      // Keep the recovery guard until the new primary lock has durable owner
      // metadata, so another initializer can never reap a half-written lock.
      await releaseGuard();
      let loaded;
      let handle;
      try {
        handle = await fsp.open(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
        const stat = await handle.stat();
        if (!stat.isFile() || stat.nlink !== 1 || stat.size > MAX_JOURNAL_BYTES) throw new Error();
        loaded = readJournal(await handle.readFile('utf8'));
        await handle.chmod(0o600);
      } catch (error) {
        if (error?.code === 'ENOENT') loaded = [];
        else throw failure('MIGRATION_JOURNAL_INVALID', '迁移状态文件无法校验；已保留原件并阻断迁移');
      } finally { if (handle) await handle.close(); }
      const next = loaded.map(row => {
        if (row.state === 'move_requested') return { ...row, state: 'unknown', messageKey: 'unknown', updatedAt: timestamp() };
        if (row.state === 'creating') return { ...row, state: 'creation_unknown', messageKey: 'creation_unknown', updatedAt: timestamp() };
        return row;
      });
      await writeJournal(next);
      records = next;
      ready = true;
    } catch (error) {
      fatal(['MIGRATION_LOCKED', 'MIGRATION_JOURNAL_INVALID'].includes(error?.code)
        ? error.message : '迁移状态无法持久保存，已停止执行');
      await releaseGuard();
      await releaseLock();
      throw failure(error?.code || 'MIGRATION_STORAGE_FAILED', fatalError);
    }
  }
  function ensureReady() {
    usable();
    if (ready) return Promise.resolve();
    initializePromise ||= initialize();
    return initializePromise;
  }
  function commit(change, reserveBytes = 0) {
    const result = mutationQueue.then(async () => {
      if (fatalError || !ready) throw failure('MIGRATION_UNAVAILABLE', fatalError || '迁移状态尚未初始化');
      const next = records.map(row => ({ ...row }));
      change(next);
      if (reserveBytes > 0) {
        const projected = Buffer.byteLength(`${JSON.stringify({ version: VERSION, records: next })}\n`);
        if (projected + reserveBytes > MAX_JOURNAL_BYTES || next.length > MAX_RECORDS) {
          throw failure('MIGRATION_JOURNAL_LIMIT', '迁移状态空间不足以安全登记新任务');
        }
      }
      try { await writeJournal(next); }
      catch (error) {
        if (error?.code === 'MIGRATION_JOURNAL_LIMIT') throw error;
        fatal('迁移状态无法持久保存，已停止执行');
        throw failure('MIGRATION_STORAGE_FAILED', fatalError);
      }
      records = next;
    });
    mutationQueue = result.catch(() => {});
    return result;
  }
  function update(id, patch) {
    const row = records.find(item => item.id === id);
    if (!row) throw failure('MIGRATION_TICKET_INVALID', '迁移意图不存在');
    if (Object.entries(patch).every(([key, value]) => row[key] === value)) return Promise.resolve();
    return commit(next => Object.assign(next.find(item => item.id === id), patch, { updatedAt: timestamp() }));
  }
  function track(operation) {
    const promise = Promise.resolve().then(operation);
    operations.add(promise);
    promise.then(() => operations.delete(promise), () => operations.delete(promise));
    return promise;
  }
  async function closeRpc(rpc) {
    try { await rpc?.close(); } catch {}
  }
  function currentConfig() {
    const config = getConfig();
    if (config && typeof config.then === 'function') {
      // A provider that violates the synchronous contract cannot authorize any
      // work. Also consume a late rejection without waiting for the snapshot.
      Promise.resolve(config).catch(() => {});
      throw failure('MIGRATION_CONFIG_INVALID', '迁移配置必须同步提供当前快照');
    }
    return cloneConfig(config);
  }
  function currentPolicy(key) {
    if (halted || fatalError) return null;
    try {
      const config = currentConfig();
      if (!validateMigrationConfig(config.migration).enabled || upstreamKey(config) !== key) return null;
      return config;
    } catch { return null; }
  }
  function currentIdentityPolicy(key) {
    if (halted || fatalError) return null;
    try {
      const config = currentConfig();
      return upstreamKey(config) === key ? config : null;
    } catch { return null; }
  }
  async function fetchTask(row, config, signal) {
    return bounded(() => getTask(row.taskId, config, { signal }), signal, readTimeout);
  }
  function snapshotFor(row, current) {
    return { ...current, saveDir: row.sourceDir, migration: { enabled: true, targetDir: row.targetDir } };
  }
  function identityMatches(row, task) {
    return identifier(task?.taskId) === row.taskId && validCreatedAt(task?.createdAt)
      && row.createdAt !== undefined && task.createdAt === row.createdAt;
  }
  async function reconcile(row, task) {
    const seen = observations(task);
    if (!identityMatches(row, task)) {
      await update(row.id, { ...seen, state: 'blocked', messageKey: 'identity_changed' });
    } else if (seen.saveDir === row.targetDir) {
      await update(row.id, { ...seen, state: 'done', messageKey: row.alreadyDestination ? 'already' : 'done' });
    } else {
      await update(row.id, { ...seen, state: 'unknown', messageKey: 'unknown' });
    }
  }

  function prepare(configSnapshot) {
    // In particular, do not initialize state or contact RPC for the default.
    if (configSnapshot?.migration === undefined || configSnapshot?.migration?.enabled === false) return Promise.resolve(null);
    return track(async () => {
      const config = cloneConfig(configSnapshot);
      const migration = validateMigrationConfig(config.migration);
      const key = upstreamKey(config);
      await ensureReady();
      if (!currentPolicy(key)) throw failure('MIGRATION_POLICY_CHANGED', '迁移已关闭或上游配置已变化');
      const controller = new AbortController();
      controllers.add(controller);
      let rpc;
      try {
        rpc = await bounded(() => openRpc(config, { signal: controller.signal, timeoutMs: readTimeout }), controller.signal, readTimeout);
        const instanceId = identifier(rpc?.hello?.instanceId);
        if (!instanceId || typeof rpc?.call !== 'function') throw failure('MIGRATION_RPC_INVALID', '迁移 RPC 握手无效');
        let source = config.saveDir;
        if (!source) {
          const stats = await bounded(() => rpc.call('daemon.runtime.stats', {}, {
            signal: controller.signal, timeoutMs: readTimeout,
          }), controller.signal, readTimeout);
          source = stats?.saveDir;
        }
        const sourceDir = validateDirectory(source);
        if (overlaps(sourceDir, migration.targetDir)) throw failure('MIGRATION_DIRECTORY_OVERLAP', MESSAGES.overlap);
        if (controller.signal.aborted || !currentPolicy(key)) throw aborted();
        const id = crypto.randomUUID();
        await commit(next => next.push({
          id, sourceDir, targetDir: migration.targetDir, upstreamKey: key, instanceId,
          state: 'creating', messageKey: 'creating', updatedAt: timestamp(),
        }), JOURNAL_GROWTH_RESERVE);
        const ticket = Object.freeze({ id, sourceDir, targetDir: migration.targetDir });
        tickets.set(ticket, { id, config: { ...config, saveDir: sourceDir, migration } });
        return ticket;
      } catch (error) {
        if (typeof error?.code === 'string' && error.code.startsWith('MIGRATION_')) throw error;
        throw failure('MIGRATION_PREFLIGHT_FAILED', '迁移预检失败，尚未创建上游下载');
      } finally {
        controllers.delete(controller);
        await closeRpc(rpc);
      }
    });
  }

  function created(ticket, taskId) {
    if (ticket === null || ticket === undefined) return Promise.resolve();
    return track(async () => {
      usable();
      const info = tickets.get(ticket);
      if (!info) throw failure('MIGRATION_TICKET_INVALID', '迁移意图无效');
      const id = identifier(taskId);
      if (!id) {
        await update(info.id, { state: 'creation_unknown', messageKey: 'creation_unknown' });
        throw failure('MIGRATION_TASK_ID_INVALID', '上游未返回可安全登记的任务 ID；创建结果未知');
      }
      const existing = records.find(row => row.id === info.id);
      if (existing.taskId === id) return;
      if (existing.state !== 'creating' || existing.taskId) throw failure('MIGRATION_TICKET_INVALID', '迁移意图已使用');
      // Persist the upstream ID before any optional REST read. Failure must reach
      // the caller; the on-disk creating intent then forbids a blind re-create.
      // Persist the ID, but keep the row in a non-pollable state until the
      // creation-time TaskDto identity has been bound below.
      await update(info.id, { taskId: id, state: 'blocked', messageKey: 'identity_missing' });
      const controller = new AbortController();
      controllers.add(controller);
      try {
        // A prepared ticket may complete while migration is toggled off. Keep
        // the acknowledged task bound (read-only) when endpoint/token are
        // unchanged; the disabled scheduler will not poll or move it.
        if (!currentIdentityPolicy(existing.upstreamKey)) {
          await update(info.id, { state: 'blocked', messageKey: 'identity_missing' });
          return;
        }
        const task = await fetchTask({ taskId: id }, info.config, controller.signal);
        const seen = observations(task);
        if (identifier(task?.taskId) !== id || !validCreatedAt(task?.createdAt)) {
          await update(info.id, { ...seen, state: 'blocked', messageKey: 'identity_missing' });
        } else {
          const patch = { ...seen, createdAt: task.createdAt, state: 'tracked', messageKey: 'tracked' };
          if (seen.saveDir !== existing.sourceDir) Object.assign(patch, { state: 'blocked', messageKey: 'source_changed' });
          if (seen.fileMissing === true) Object.assign(patch, { state: 'blocked', messageKey: 'file_missing' });
          await update(info.id, patch);
        }
      } catch (error) {
        if (fatalError) throw failure('MIGRATION_UNAVAILABLE', fatalError);
        await update(info.id, { state: 'blocked', messageKey: isMissing(error) ? 'task_missing' : 'identity_missing' });
      } finally { controllers.delete(controller); }
    });
  }

  function creationFailed(ticket) {
    if (ticket === null || ticket === undefined) return Promise.resolve();
    return track(async () => {
      const info = tickets.get(ticket);
      if (!info) throw failure('MIGRATION_TICKET_INVALID', '迁移意图无效');
      const row = records.find(item => item.id === info.id);
      if (row?.state === 'creating' && !row.taskId) await update(info.id, { state: 'creation_unknown', messageKey: 'creation_unknown' });
    });
  }

  async function processRow(row, controller) {
    let config = currentPolicy(row.upstreamKey);
    if (!config) {
      if (!halted && !fatalError) await update(row.id, { messageKey: 'policy' });
      return;
    }
    if (row.createdAt === undefined) {
      await update(row.id, { state: 'blocked', messageKey: 'identity_missing' });
      return;
    }
    const snapshot = snapshotFor(row, config);
    let task;
    try { task = await fetchTask(row, snapshot, controller.signal); }
    catch (error) {
      if (halted || controller.signal.aborted) return;
      await update(row.id, row.state === 'unknown'
        ? { messageKey: isMissing(error) ? 'unknown_missing' : 'unknown' }
        : { state: isMissing(error) ? 'blocked' : 'tracked', messageKey: isMissing(error) ? 'task_missing' : 'task_unreadable' });
      return;
    }
    if (controller.signal.aborted) return;
    if (row.state === 'unknown') { await reconcile(row, task); return; }
    const seen = observations(task);
    if (!identityMatches(row, task)) { await update(row.id, { ...seen, state: 'blocked', messageKey: 'identity_changed' }); return; }
    if (seen.fileMissing === true) { await update(row.id, { ...seen, state: 'blocked', messageKey: 'file_missing' }); return; }
    if (overlaps(row.sourceDir, row.targetDir)) { await update(row.id, { ...seen, state: 'blocked', messageKey: 'overlap' }); return; }
    if (seen.saveDir !== row.sourceDir && seen.saveDir !== row.targetDir) {
      await update(row.id, { ...seen, state: 'blocked', messageKey: 'source_changed' }); return;
    }
    if (!isComplete(task)) { await update(row.id, { ...seen, messageKey: 'tracked' }); return; }
    if (seen.saveDir === row.targetDir) {
      await update(row.id, { ...seen, state: 'done', messageKey: 'already', alreadyDestination: true }); return;
    }
    let rpc;
    try {
      rpc = await bounded(() => openRpc(snapshot, { signal: controller.signal, timeoutMs: readTimeout }), controller.signal, readTimeout);
      if (!identifier(rpc?.hello?.instanceId) || typeof rpc?.call !== 'function') throw new Error();
    } catch {
      await closeRpc(rpc);
      if (!controller.signal.aborted) await update(row.id, { messageKey: 'rpc_unavailable' });
      return;
    }
    try {
      config = currentPolicy(row.upstreamKey);
      if (!config || controller.signal.aborted) return;
      // The daemon connection can take time. Re-check the bound raw TaskDto
      // immediately before the durable intent and the mutating call.
      let currentTask;
      try { currentTask = await fetchTask(row, snapshot, controller.signal); }
      catch (error) {
        if (!controller.signal.aborted) await update(row.id, {
          state: isMissing(error) ? 'blocked' : 'tracked',
          messageKey: isMissing(error) ? 'task_missing' : 'task_unreadable',
        });
        return;
      }
      if (controller.signal.aborted) return;
      const currentSeen = observations(currentTask);
      if (!identityMatches(row, currentTask)) {
        await update(row.id, { ...currentSeen, state: 'blocked', messageKey: 'identity_changed' });
        return;
      }
      if (currentSeen.fileMissing === true) {
        await update(row.id, { ...currentSeen, state: 'blocked', messageKey: 'file_missing' });
        return;
      }
      if (currentSeen.saveDir !== row.sourceDir && currentSeen.saveDir !== row.targetDir) {
        await update(row.id, { ...currentSeen, state: 'blocked', messageKey: 'source_changed' });
        return;
      }
      if (currentSeen.saveDir === row.targetDir) {
        await update(row.id, { ...currentSeen, state: 'done', messageKey: 'already', alreadyDestination: true });
        return;
      }
      if (!isComplete(currentTask)) {
        await update(row.id, { ...currentSeen, state: 'tracked', messageKey: 'tracked' });
        return;
      }
      const patch = { ...currentSeen, state: 'move_requested', messageKey: 'move_requested' };
      if (currentSeen.seedingStatus !== undefined) patch.beforeSeedingStatus = currentSeen.seedingStatus;
      await update(row.id, patch);
      // Config may change while fsync+rename commits the intent. No mutation is
      // sent unless the exact endpoint+token key still matches at send time.
      // Keep this check synchronous through bounded() invoking rpc.call below.
      if (controller.signal.aborted || !currentPolicy(row.upstreamKey)) {
        if (!fatalError) await update(row.id, { state: 'tracked', messageKey: 'policy' });
        return;
      }
      let reply;
      try {
        reply = await bounded(() => rpc.call('daemon.task.moveStorage', { taskId: row.taskId, saveDir: row.targetDir }, {
          signal: controller.signal, timeoutMs: moveTimeout,
        }), controller.signal, moveTimeout, true);
      } catch (error) {
        if (fatalError) return;
        if (error?.sent === false) await update(row.id, { state: 'tracked', messageKey: 'rpc_unavailable' });
        else if (error?.matchedResponse === true
          && (error?.kind === 'unsupported'
            || (['remote', 'auth'].includes(error?.kind)
              && /^(?:invalid.?argument|(?:[a-z0-9_-]+[_-])?conflict|not.?found|unauthori[sz]ed)$/i.test(String(error?.dataCode || ''))))) {
          await update(row.id, { state: 'failed', messageKey: error.kind === 'unsupported' ? 'unsupported' : 'rejected' });
        } else await update(row.id, { state: 'unknown', messageKey: 'unknown' });
        return;
      }
      await update(row.id, { state: 'unknown', messageKey: reply?.ok === true ? 'confirming' : 'unknown' });
      if (reply?.ok !== true || controller.signal.aborted || !currentPolicy(row.upstreamKey)) return;
      try {
        const confirmed = await fetchTask(row, snapshot, controller.signal);
        await reconcile(records.find(item => item.id === row.id), confirmed);
      } catch (error) {
        if (!fatalError) await update(row.id, { state: 'unknown', messageKey: isMissing(error) ? 'unknown_missing' : 'unknown' });
      }
    } finally { await closeRpc(rpc); }
  }

  async function runRound() {
    if (halted || fatalError) return;
    let config;
    try { config = currentConfig(); } catch { return; }
    if (config?.migration === undefined || config?.migration?.enabled === false) {
      background = false;
      clearTimer();
      return;
    }
    const controller = new AbortController();
    controllers.add(controller);
    try {
      validateMigrationConfig(config.migration);
      await ensureReady();
      const ids = records.filter(row => ['tracked', 'unknown'].includes(row.state)).map(row => row.id);
      for (const id of ids) {
        if (controller.signal.aborted || fatalError || halted) break;
        const row = records.find(item => item.id === id);
        if (row && ['tracked', 'unknown'].includes(row.state)) await processRow(row, controller);
      }
    } catch {
      // Storage failures already mark the controller unavailable. Network errors
      // are handled per row and never escape a background timer.
    } finally { controllers.delete(controller); }
  }
  function runOnce() {
    if (roundPromise) return roundPromise;
    roundPromise = runRound().finally(() => { roundPromise = undefined; });
    return roundPromise;
  }
  function schedule() {
    if (!background || halted || fatalError || timer) return;
    timer = setTimeout(() => {
      timer = undefined;
      void runOnce().then(schedule, () => {});
    }, interval);
    timer.unref?.();
  }
  async function start() {
    if (stopPromise) await stopPromise;
    let config;
    try { config = currentConfig(); } catch { return; }
    if (config?.migration === undefined || config?.migration?.enabled === false) {
      background = false;
      clearTimer();
      abortOperations();
      if (roundPromise) await roundPromise;
      return;
    }
    if (fatalError) return;
    halted = false;
    try {
      validateMigrationConfig(config.migration);
      await ensureReady();
      background = true;
      schedule();
    } catch {}
  }
  function stop() {
    if (stopPromise) return stopPromise;
    halted = true;
    background = false;
    clearTimer();
    abortOperations();
    stopPromise = (async () => {
      await Promise.allSettled([...operations, ...(roundPromise ? [roundPromise] : [])]);
      await mutationQueue;
      if (ready && !fatalError) {
        const creating = records.some(row => row.state === 'creating');
        if (creating) await commit(next => {
          for (const row of next) if (row.state === 'creating') Object.assign(row, {
            state: 'creation_unknown', messageKey: 'creation_unknown', updatedAt: timestamp(),
          });
        }).catch(() => {});
      }
      await releaseLock();
      ready = false;
      initializePromise = undefined;
    })().finally(() => { stopPromise = undefined; });
    return stopPromise;
  }
  function status() {
    const counts = Object.fromEntries([...STATES].map(state => [state, 0]));
    for (const row of records) counts[row.state]++;
    const safe = records.map((row, index) => ({ row, index }))
      .sort((a, b) => b.row.updatedAt.localeCompare(a.row.updatedAt) || b.index - a.index)
      .slice(0, 100).map(({ row }) => {
        let message = MESSAGES[row.messageKey];
        if (row.state === 'done') {
          if (row.fileMissing === true) message += '；警告：目标文件标记为缺失';
          if ([1, 8].includes(Number(row.beforeSeedingStatus)) && ![1, 8].includes(Number(row.seedingStatus))) {
            message += '；警告：做种恢复状态需检查';
          }
          if (row.taskStatus !== 3 && row.taskStatus !== '3') message += '；警告：原始完成状态已变化';
        }
        const result = { id: row.id, targetDir: row.targetDir, state: row.state, message, updatedAt: row.updatedAt };
        for (const key of ['taskId', 'saveDir', 'seedingStatus', 'fileMissing']) if (row[key] !== undefined) result[key] = row[key];
        return result;
      });
    return { available: !fatalError, ...(fatalError ? { error: fatalError } : {}), running: background && !halted && !fatalError, counts, records: safe };
  }
  return { prepare, created, creationFailed, start, stop, runOnce, status };
}
