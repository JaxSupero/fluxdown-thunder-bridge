import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { openFluxdownRpc } from './fluxdown-rpc.mjs';
import { createMigrationController, validateDirectory, validateMigrationConfig } from './migration.mjs';

const APP_DIR = path.dirname(fileURLToPath(import.meta.url));
const API_PREFIX = '/webman/3rdparty/pan-xunlei-com/index.cgi';
const DEFAULT_TRUSTED_CIDRS = ['127.0.0.0/8', '::1/128', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];
const MAX_BODY = 1024 * 1024;
const PAN_AUTH_TTL_SECONDS = 3 * 24 * 60 * 60;

function defaultConfig() {
  return {
    version: 1,
    apiListen: '0.0.0.0',
    apiPort: 2346,
    adminListen: '0.0.0.0',
    adminPort: 2347,
    fluxdownBaseUrl: '',
    fluxdownToken: '',
    saveDir: '',
    migration: { enabled: false, targetDir: '' },
    segments: 8,
    timeoutSeconds: 20,
    deviceTarget: 'device_id#fluxdown-bridge',
    directoryId: 'fluxdown-bridge-downloads',
    trustedCidrs: DEFAULT_TRUSTED_CIDRS,
    apiToken: crypto.randomBytes(32).toString('hex'),
    adminToken: crypto.randomBytes(32).toString('hex'),
  };
}

function configPath() {
  return process.env.BRIDGE_CONFIG || path.join(process.env.TRIM_PKGHOME || APP_DIR, 'bridge-config.json');
}

function writePrivateFile(filename, content) {
  fs.mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 });
  const temporary = `${filename}.${crypto.randomUUID()}.tmp`;
  let fd;
  try {
    fd = fs.openSync(temporary, 'wx', 0o600);
    fs.writeFileSync(fd, content);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temporary, filename);
    const directory = fs.openSync(path.dirname(filename), 'r');
    try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    try { fs.unlinkSync(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
}

export function loadOrCreateConfig(filename = configPath(), adminTokenFilename = process.env.BRIDGE_ADMIN_TOKEN_FILE, initialAdminToken = '') {
  fs.mkdirSync(path.dirname(filename), { recursive: true, mode: 0o700 });
  let cfg;
  if (fs.existsSync(filename)) {
    cfg = { ...defaultConfig(), ...JSON.parse(fs.readFileSync(filename, 'utf8')) };
  } else {
    cfg = defaultConfig();
    if (initialAdminToken) {
      if (!/^[A-Za-z0-9._~-]{16,128}$/.test(initialAdminToken)) throw new Error('Invalid initial admin token');
      cfg.adminToken = initialAdminToken;
    }
  }
  if (!cfg.apiToken) cfg.apiToken = crypto.randomBytes(32).toString('hex');
  if (!cfg.adminToken) cfg.adminToken = crypto.randomBytes(32).toString('hex');
  cfg.migration = { enabled: false, targetDir: '', ...cfg.migration };
  if (!Array.isArray(cfg.trustedCidrs)) cfg.trustedCidrs = DEFAULT_TRUSTED_CIDRS;
  writePrivateFile(filename, `${JSON.stringify(cfg, null, 2)}\n`);
  if (adminTokenFilename) writePrivateFile(adminTokenFilename, `${cfg.adminToken}\n`);
  return cfg;
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function createPanAuth(secret) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ key: 'UIAuth', exp: now + PAN_AUTH_TTL_SECONDS, iat: now, nbf: now })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
}

function validPanAuth(value, secret) {
  if (typeof value !== 'string' || !secret) return false;
  // Keep existing direct API clients working. In v0.1.0-1 this key was also
  // exposed by uiauth(); new homepages issue signed JWTs using the same key.
  if (safeEqual(value, secret)) return true;
  if (value.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)) return false;
  const [headerText, payloadText, signature] = value.split('.');
  const expected = crypto.createHmac('sha256', secret).update(`${headerText}.${payloadText}`).digest('base64url');
  if (!safeEqual(signature, expected)) return false;
  try {
    const header = JSON.parse(Buffer.from(headerText, 'base64url').toString('utf8'));
    const claims = JSON.parse(Buffer.from(payloadText, 'base64url').toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    return header?.alg === 'HS256' && header?.typ === 'JWT' && claims?.key === 'UIAuth'
      && Number.isSafeInteger(claims.exp) && claims.exp > now
      && Number.isSafeInteger(claims.nbf) && claims.nbf <= now
      && Number.isSafeInteger(claims.iat) && claims.iat <= now;
  } catch { return false; }
}

function clientIp(req) {
  let ip = req.socket.remoteAddress || '';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function ipv4Number(ip) {
  if (net.isIP(ip) !== 4) return null;
  return ip.split('.').reduce((value, octet) => ((value << 8) | Number(octet)) >>> 0, 0);
}

function cidrContains(ip, cidr) {
  const [base, bitsText] = String(cidr).split('/');
  const bits = bitsText === undefined ? (net.isIP(base) === 4 ? 32 : 128) : Number(bitsText);
  if (net.isIP(ip) === 4 && net.isIP(base) === 4 && Number.isInteger(bits) && bits >= 0 && bits <= 32) {
    const a = ipv4Number(ip);
    const b = ipv4Number(base);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (a & mask) === (b & mask);
  }
  return ip === base && bits === 128;
}

function trusted(req, cidrs) {
  const ip = clientIp(req);
  return (cidrs || []).some(cidr => cidrContains(ip, cidr));
}

function sendJson(res, status, value) {
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

function sendHtml(res, status, value) {
  const body = Buffer.from(value);
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
  });
  res.end(body);
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error('request body too large'), { statusCode: 413 });
    chunks.push(chunk);
  }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('invalid JSON body'), { statusCode: 400 }); }
}

function cleanBaseUrl(value) {
  const parsed = new URL(String(value || ''));
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('FluxDown URL must use http or https');
  if (parsed.username || parsed.password) throw new Error('Do not embed credentials in the FluxDown URL');
  parsed.pathname = parsed.pathname.replace(/\/+$/, '');
  parsed.search = '';
  parsed.hash = '';
  return parsed.toString().replace(/\/$/, '');
}

function validateFluxdownToken(value) {
  try {
    if (typeof value !== 'string' || !value.trim() || value.length > 4096 || /[\x00-\x1f\x7f]/.test(value)) throw new Error();
    const token = value.trim();
    http.validateHeaderValue('Authorization', `Bearer ${token}`);
    return token;
  } catch {
    throw Object.assign(new Error('FluxDown 访问令牌格式无效：最长 4096 字符，不能含换行或控制字符'), { statusCode: 400 });
  }
}

function normalizeStatus(value) {
  const status = String(value || '').toLowerCase();
  if (['pending', 'queued', 'waiting', '0'].includes(status)) return 'PHASE_TYPE_PENDING';
  if (['preparing', 'resolving'].includes(status)) return 'PHASE_TYPE_PENDING';
  if (['downloading', 'running', 'active', '1'].includes(status)) return 'PHASE_TYPE_RUNNING';
  if (['paused', 'stopped', '2'].includes(status)) return 'PHASE_TYPE_PAUSED';
  if (['completed', 'complete', 'finished', 'seeding', '3'].includes(status)) return 'PHASE_TYPE_COMPLETE';
  if (['error', 'failed', 'failure', '4'].includes(status)) return 'PHASE_TYPE_ERROR';
  return 'PHASE_TYPE_PENDING';
}

function n(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function urlTask(task, cfg) {
  const params = task?.params || {};
  const id = String(task?.taskId ?? task?.id ?? '');
  const url = String(params.url ?? task?.url ?? '');
  const total = n(task?.totalBytes ?? task?.sizeBytes ?? task?.size_bytes ?? task?.fileSize ?? task?.file_size);
  const completed = n(task?.completedBytes ?? task?.completed_bytes ?? task?.downloadedBytes ?? task?.downloaded_bytes);
  const progress = Math.max(0, Math.min(100, Math.floor(total > 0 ? completed / total * 100 : normalizeStatus(task?.status) === 'PHASE_TYPE_COMPLETE' ? 100 : 0)));
  const filename = String(task?.fileName ?? task?.file_name ?? task?.name ?? params.fileName ?? params.file_name ?? 'download');
  return {
    kind: 'drive#task',
    id,
    type: 'user#download-url',
    name: filename,
    file_name: filename,
    file_size: String(total),
    progress,
    completed_bytes: completed,
    download_speed: n(task?.speedBytesPerSecond ?? task?.speed_bytes_per_second ?? task?.download_speed_bytes),
    phase: normalizeStatus(task?.status ?? task?.state ?? task?.statusKey ?? task?.status_key),
    params: {
      target: cfg.deviceTarget,
      url,
      file_id: id,
      parent_folder_id: cfg.directoryId,
      parent_folder_path: String(task?.saveDir ?? params.saveDir ?? cfg.saveDir ?? ''),
      total_file_count: '0',
      mime_type: '',
    },
  };
}

function runnerTask(cfg) {
  return {
    kind: 'drive#task',
    id: 'fluxdown-bridge-runner',
    type: 'user#runner',
    name: 'FluxDown Bridge',
    file_name: 'FluxDown Bridge',
    file_size: '0',
    phase: 'PHASE_TYPE_RUNNING',
    params: { target: cfg.deviceTarget, platform: 'fluxdown', device_model: 'FluxDown' },
  };
}

function getFluxTaskList(payload) {
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.tasks)) return payload.tasks;
  if (Array.isArray(payload?.data)) return payload.data;
  return [];
}

function extractPhaseAction(body) {
  let spec = body?.set_params?.spec ?? body?.set_params?.phase;
  if (typeof spec === 'string') {
    try { spec = JSON.parse(spec); } catch { spec = {}; }
  }
  return String(spec?.phase ?? body?.action ?? '').toLowerCase();
}

function validateDownloadUrl(value) {
  const url = String(value ?? '').trim();
  if (!url || url.length > 8192) throw Object.assign(new Error('missing or invalid url'), { statusCode: 400 });
  // ed2k uses pipe-delimited fields, not a WHATWG URL host. Keep the original
  // link for FluxDown; decode only the display name in resourceName().
  if (/^ed2k:/i.test(url)) {
    const match = /^ed2k:\/\/\|file\|([^|]+)\|(\d+)\|[a-f0-9]{32}\|(?:[a-z][a-z0-9]*=[^|]*\|)*\/(?:\|sources,[^|]+\|\/)?$/i.exec(url);
    if (!match || !match[1].trim() || /[\u0000-\u001f\u007f]/.test(url) || BigInt(match[2]) > 18446744073709551615n) {
      throw Object.assign(new Error('invalid ed2k file link'), { statusCode: 400 });
    }
    return { url, parsed: { protocol: 'ed2k:', fileName: match[1] } };
  }
  let parsed;
  try { parsed = new URL(url); } catch { throw Object.assign(new Error('invalid URL'), { statusCode: 400 }); }
  if (!['http:', 'https:', 'ftp:', 'magnet:'].includes(parsed.protocol)) {
    throw Object.assign(new Error(`unsupported URL scheme: ${parsed.protocol}`), { statusCode: 400 });
  }
  return { url, parsed };
}

function resourceName(parsed, index) {
  if (parsed.protocol === 'ed2k:') {
    let name = parsed.fileName;
    try { name = decodeURIComponent(name); } catch {}
    name = path.basename(name.replace(/\\/g, '/')).replace(/[\u0000-\u001f\u007f]/g, '').trim();
    return name && name !== '.' && name !== '..' ? name : `download-${index + 1}`;
  }
  const magnetName = parsed.protocol === 'magnet:' ? parsed.searchParams.get('dn') : '';
  if (magnetName) return magnetName;
  const base = path.basename(parsed.pathname || '');
  if (base && base !== '/') {
    try { return decodeURIComponent(base); } catch { return base; }
  }
  return `download-${index + 1}`;
}

function listResources(body) {
  const found = [];
  let visited = 0;
  const nameKeys = ['name', 'file_name', 'fileName', 'filename', 'title'];
  const scan = (value, inheritedName = '', depth = 0, key = '') => {
    visited += 1;
    if (visited > 2048 || depth > 12) return;
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (!trimmed) return;
      if (/^[\[{\"]/.test(trimmed)) {
        try {
          const decoded = JSON.parse(trimmed);
          if (decoded !== value) scan(decoded, inheritedName, depth + 1, key);
        } catch {}
      }
      // Thunder separates links with whitespace, but ed2k filenames may contain
      // literal spaces before the next pipe delimiter.
      const candidates = /^(?:urls|links)$/i.test(key)
        ? trimmed.match(/ed2k:\/\/\|file\|[^|\r\n]*\|\S*|\S+/gi) || []
        : [trimmed];
      for (const candidate of candidates) {
        if (!/^(?:https?|ftp|magnet|ed2k):/i.test(candidate)) continue;
        const { url, parsed } = validateDownloadUrl(candidate);
        found.push({ url, name: inheritedName || resourceName(parsed, found.length) });
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) scan(item, inheritedName, depth + 1);
      return;
    }
    if (!value || typeof value !== 'object') return;
    const ownName = nameKeys.map(key => value[key]).find(name => typeof name === 'string' && name.trim());
    const name = ownName || inheritedName;
    for (const [key, child] of Object.entries(value)) {
      scan(child, name, depth + 1, key);
    }
  };
  scan(body);

  const unique = [...new Map(found.map(item => [item.url, item])).values()];
  if (visited > 2048) {
    throw Object.assign(new Error('resource/list body is too complex'), { statusCode: 400 });
  }
  if (unique.length === 0) {
    const fields = body && typeof body === 'object' && !Array.isArray(body)
      ? Object.entries(body).slice(0, 12).map(([key, value]) => {
        const safeKey = String(key).replace(/[^A-Za-z0-9_.-]/g, '?').slice(0, 40) || '?';
        const type = Array.isArray(value) ? `array(${value.length})` : value === null ? 'null' : typeof value;
        return `${safeKey}:${type}`;
      }).join(', ')
      : `${Array.isArray(body) ? `array(${body.length})` : typeof body}`;
    throw Object.assign(new Error(`resource/list found no supported URLs; body shape: ${fields || 'empty object'}`), { statusCode: 400 });
  }
  if (unique.length > 100) {
    throw Object.assign(new Error('resource/list supports at most 100 URLs'), { statusCode: 400 });
  }
  const listId = crypto.createHash('sha256').update(unique.map(item => item.url).join('\n')).digest('hex').slice(0, 24);
  const resources = unique.map(({ url, name }, index) => ({
    id: `${listId}.${index}`,
    name: name || `download-${index + 1}`,
    file_size: 0,
    file_count: 1,
    file_index: index,
    is_dir: false,
    parent_id: listId,
    meta: { url, mime_type: 'application/octet-stream' },
  }));
  const requestedPageSize = Number(body?.page_size);
  const pageSize = Number.isInteger(requestedPageSize) && requestedPageSize > 0
    ? Math.min(requestedPageSize, 1000)
    : 1000;
  return { list_id: listId, list: { page_size: pageSize, resources } };
}

export function createBridge(initialConfig, options = {}) {
  let cfg = { ...defaultConfig(), ...initialConfig };
  cfg.migration = { enabled: false, targetDir: '', ...cfg.migration };
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const persist = options.persistConfig || (async () => {});
  const openRpc = options.openRpc || openFluxdownRpc;
  const shutdown = new AbortController();
  let detectedDirectory;
  let configWrites = Promise.resolve();
  const starts = new Set();
  let stopPromise;

  function snapshotConfig() {
    return { ...cfg, migration: { ...cfg.migration }, trustedCidrs: [...cfg.trustedCidrs] };
  }

  function sameUpstream(left, right) {
    return left.fluxdownBaseUrl === right.fluxdownBaseUrl && left.fluxdownToken === right.fluxdownToken;
  }

  async function queryDefaultDirectory(config = snapshotConfig(), signal = shutdown.signal) {
    if (!config.fluxdownBaseUrl || !config.fluxdownToken) {
      throw Object.assign(new Error('FluxDown 地址和访问令牌尚未配置'), { statusCode: 503 });
    }
    let rpc;
    try {
      rpc = await openRpc(config, { signal });
      const stats = await rpc.call('daemon.runtime.stats', {}, { signal });
      let saveDir;
      try { saveDir = validateDirectory(stats?.saveDir); }
      catch {
        throw Object.assign(new Error('FluxDown 未返回有效下载目录；请手动填写'), { statusCode: 502 });
      }
      const result = { saveDir, version: rpc.hello?.serviceVersion || '' };
      detectedDirectory = { config, ...result, expiresAt: Date.now() + 30_000 };
      return result;
    } finally { rpc?.close(); }
  }

  async function actualDirectory(config = snapshotConfig(), signal = shutdown.signal) {
    const configured = String(config.saveDir || '').trim();
    if (configured) return configured;
    if (detectedDirectory && detectedDirectory.expiresAt > Date.now() && sameUpstream(detectedDirectory.config, config)) {
      return detectedDirectory.saveDir;
    }
    return (await queryDefaultDirectory(config, signal)).saveDir;
  }

  async function fluxdown(pathname, init = {}, config = snapshotConfig()) {
    if (!config.fluxdownBaseUrl || !config.fluxdownToken) {
      throw Object.assign(new Error('FluxDown 地址和访问令牌尚未配置'), { statusCode: 503, creationUncertain: false });
    }
    let url, token;
    try {
      const base = cleanBaseUrl(config.fluxdownBaseUrl);
      url = new URL(`${base}${pathname.startsWith('/') ? pathname : `/${pathname}`}`);
      token = validateFluxdownToken(config.fluxdownToken);
    } catch {
      throw Object.assign(new Error('FluxDown 连接配置无效，请检查已保存的地址和访问令牌'), { statusCode: 503, creationUncertain: false });
    }
    if (shutdown.signal.aborted) throw Object.assign(new Error('兼容桥正在停止，请稍后重试'), { statusCode: 503, creationUncertain: false });
    const timeout = AbortSignal.timeout(Math.max(1000, Number(config.timeoutSeconds || 20) * 1000));
    let response, text;
    try {
      response = await fetchImpl(url, {
        ...init,
        signal: AbortSignal.any([shutdown.signal, timeout, ...(init.signal ? [init.signal] : [])]),
        headers: {
          authorization: `Bearer ${token}`,
          accept: 'application/json',
          ...(init.body ? { 'content-type': 'application/json' } : {}),
          ...(init.headers || {}),
        },
      });
      text = await response.text();
    } catch {
      throw Object.assign(new Error('无法完成 FluxDown API 请求，请检查连接和访问权限'), { statusCode: 502, creationUncertain: true });
    }
    if (!response.ok) {
      // Never forward upstream messages: they may echo URLs or credentials.
      const status = response.status >= 400 && response.status < 600 ? response.status : 502;
      throw Object.assign(new Error(`FluxDown API 请求失败（HTTP ${status}）`), { statusCode: status, creationUncertain: status >= 500 });
    }
    let data;
    try { data = text ? JSON.parse(text) : {}; }
    catch { throw Object.assign(new Error(`FluxDown returned non-JSON data (HTTP ${response.status}); check the API address`), { statusCode: 502, creationUncertain: true }); }
    return data;
  }

  const migration = createMigrationController({
    stateFile: options.migrationStateFile,
    getConfig: () => {
      const current = snapshotConfig();
      if (shutdown.signal.aborted) current.migration.enabled = false;
      return current;
    },
    getTask: (id, config, { signal } = {}) => fluxdown(`/api/v1/tasks/${encodeURIComponent(id)}`, { signal }, config),
    openRpc,
    ...(options.migrationPollIntervalMs === undefined ? {} : { pollIntervalMs: options.migrationPollIntervalMs }),
    ...(options.migrationMoveTimeoutMs === undefined ? {} : { moveTimeoutMs: options.migrationMoveTimeoutMs }),
  });

  function startMigration() {
    if (shutdown.signal.aborted) return Promise.resolve();
    const starting = migration.start();
    starts.add(starting);
    starting.then(() => starts.delete(starting), () => starts.delete(starting));
    return starting;
  }

  function saveConfig(update) {
    const result = configWrites.then(async () => {
      if (shutdown.signal.aborted) throw Object.assign(new Error('兼容桥正在停止，未保存新配置'), { statusCode: 503 });
      const next = await update(snapshotConfig());
      if (shutdown.signal.aborted) throw Object.assign(new Error('兼容桥正在停止，未保存新配置'), { statusCode: 503 });
      await persist(next);
      cfg = next;
      await startMigration();
    });
    configWrites = result.catch(() => {});
    return result;
  }

  async function listTasks() {
    const result = await fluxdown('/api/v1/tasks');
    return getFluxTaskList(result);
  }

  async function createTask(body) {
    const config = snapshotConfig();
    const params = body?.params || {};
    const { url } = validateDownloadUrl(params.url ?? body?.url);

    const requestedDirectory = String(body?.parent_folder_id ?? params.parent_folder_id ?? '');
    if (requestedDirectory && requestedDirectory !== config.directoryId) {
      throw Object.assign(new Error('unknown FluxDown destination directory; select the bridge download folder again'), { statusCode: 400 });
    }
    const request = { url, segments: Math.max(1, Math.min(64, n(config.segments, 8))) };
    const fileName = String(body?.file_name ?? body?.name ?? params.fileName ?? '').trim();
    if (fileName) request.fileName = fileName;
    const saveDir = String(config.saveDir || '').trim();
    if (saveDir) request.saveDir = saveDir;
    for (const [source, target] of [['cookies', 'cookies'], ['referrer', 'referrer'], ['userAgent', 'userAgent'], ['proxyUrl', 'proxyUrl'], ['checksum', 'checksum']]) {
      const value = params[source] ?? body?.[source];
      if (typeof value === 'string' && value.trim()) request[target] = value.trim();
    }
    const headers = params.headers ?? body?.headers;
    if (headers !== undefined && headers !== null) {
      if (typeof headers !== 'object' || Array.isArray(headers) || Object.values(headers).some(value => typeof value !== 'string')) {
        throw Object.assign(new Error('headers must be an object with string values'), { statusCode: 400 });
      }
      request.headers = headers;
    }

    const ticket = await migration.prepare(config);
    if (!saveDir && ticket?.sourceDir) request.saveDir = ticket.sourceDir;
    let id;
    try {
      const result = await fluxdown('/api/v1/tasks', { method: 'POST', body: JSON.stringify(request) }, config);
      id = String(result?.taskId ?? result?.id ?? result?.task?.id ?? '');
      if (!id) throw Object.assign(new Error('FluxDown created a task but returned no taskId'), { statusCode: 502, creationUncertain: true });
    } catch (error) {
      await migration.creationFailed(ticket).catch(() => {});
      if (error?.creationUncertain) {
        throw Object.assign(new Error('FluxDown 下载创建结果未知，请先在 FluxDown 核对任务，勿重复提交。'), { statusCode: 502 });
      }
      throw error;
    }
    let migrationWarning = '';
    try { await migration.created(ticket, id); }
    catch { migrationWarning = '下载已创建，但自动迁移无法登记；请先在 FluxDown 核对任务，勿重复提交。'; }
    return {
      task: {
        kind: 'drive#task',
        id,
        type: 'user#download-url',
        name: fileName || url,
        file_name: fileName || url,
        file_size: String(body?.file_size ?? '0'),
        phase: 'PHASE_TYPE_PENDING',
        params: { ...params, url, target: config.deviceTarget, parent_folder_id: config.directoryId },
      },
      ...(migrationWarning ? { migrationWarning } : {}),
    };
  }

  function apiHandler(req, res) {
    const host = req.headers.host || '';
    let parsed;
    try { parsed = new URL(req.url || '/', `http://${host || 'localhost'}`); }
    catch { sendJson(res, 400, { error: 'invalid URL', error_code: 400, HttpStatus: 0 }); return; }
    const pathname = parsed.pathname;
    const localPath = pathname === API_PREFIX ? '/' : pathname.startsWith(`${API_PREFIX}/`) ? pathname.slice(API_PREFIX.length) : pathname;

    if (localPath === '/healthz' && req.method === 'GET') {
      sendJson(res, 200, { ok: true, name: 'fluxdown-thunder-bridge', version: '0.1.0-9' });
      return;
    }
    if (pathname === '/' && req.method === 'GET') {
      res.writeHead(308, { location: `${API_PREFIX}/`, 'cache-control': 'no-store' });
      res.end();
      return;
    }
    if (!trusted(req, cfg.trustedCidrs)) {
      sendJson(res, 403, { error: 'source IP is not in trustedCidrs', error_code: 403, HttpStatus: 0 });
      return;
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(204, { 'access-control-allow-methods': 'GET, POST, PATCH, DELETE, OPTIONS', 'access-control-allow-headers': 'Content-Type, pan-auth, Device-Space' });
      res.end();
      return;
    }
    if ((pathname === API_PREFIX || pathname === `${API_PREFIX}/`) && req.method === 'GET') {
      sendHtml(res, 200, `<!doctype html><html><head><meta charset="utf-8"><title>迅雷下载</title></head><body><script>function uiauth(value){ return ${JSON.stringify(createPanAuth(cfg.apiToken))} }</script><p>FluxDown Thunder compatibility bridge</p></body></html>`);
      return;
    }
    if (localPath === '/device/now' && req.method === 'GET') {
      sendJson(res, 200, { now: Math.floor(Date.now() / 1000) });
      return;
    }

    const suppliedToken = req.headers['pan-auth'] || parsed.searchParams.get('pan_auth') || '';
    if (!validPanAuth(suppliedToken, cfg.apiToken)) {
      sendJson(res, 403, { error: 'permission_deny: checkAuth failed', error_code: 403, HttpStatus: 0 });
      return;
    }

    void (async () => {
      try {
        if (localPath === '/drive/v1/about' && req.method === 'GET') {
          await fluxdown('/api/v1/info');
          sendJson(res, 200, { kind: 'drive#about', quota: { kind: 'drive#quota', limit: 0, usage: 0, play_times_limit: 0 }, version: 'FluxDown' });
          return;
        }
        if (localPath === '/device/download_paths' && req.method === 'GET') {
          const realPath = await actualDirectory();
          sendJson(res, 200, [{ Id: cfg.directoryId, RealPath: realPath, FileName: path.posix.basename(realPath.replace(/\/+$/, '')) || 'downloads', Kind: 'drive#folder' }]);
          return;
        }
        if (localPath === '/device/v1/get_config' && req.method === 'GET') {
          sendJson(res, 200, { target: cfg.deviceTarget, user: { target: cfg.deviceTarget }, device: { id: cfg.deviceTarget, name: 'FluxDown' } });
          return;
        }
        if (localPath === '/drive/v1/files' && req.method === 'GET') {
          const realPath = await actualDirectory();
          const parentId = parsed.searchParams.get('parent_id') || '';
          const files = parentId && parentId !== '*' ? [] : [{
            id: cfg.directoryId,
            name: path.posix.basename(realPath.replace(/\/+$/, '')) || 'downloads',
            kind: 'drive#folder',
            parent_id: '',
            phase: 'PHASE_TYPE_COMPLETE',
            size: '0',
            params: { RealPath: realPath, is_write: 'true' },
          }];
          sendJson(res, 200, { kind: 'drive#fileList', files, next_page_token: '' });
          return;
        }
        if (localPath === '/drive/v1/resource/list' && req.method === 'POST') {
          const body = await readJson(req);
          // DB Online's downloader calls this before POST /drive/v1/task. The
          // Thunder sends `urls` as a space-delimited string and reads
          // resources from list.resources. These URL-level nodes intentionally
          // do not claim to contain BT metadata or child files.
          const result = listResources(body);
          sendJson(res, 200, { HttpStatus: 0, ...result });
          return;
        }
        if (localPath === '/drive/v1/tasks' && req.method === 'GET') {
          const tasks = (await listTasks()).map(task => urlTask(task, cfg));
          const requestedTypes = parsed.searchParams.get('type') || '';
          const filterText = parsed.searchParams.get('filters') || '';
          const typeMatch = filterText.match(/"type"\s*:\s*\{\s*"in"\s*:\s*"([^"]+)"/);
          const types = requestedTypes || (typeMatch ? typeMatch[1] : '');
          const results = [];
          if (!types || types.split(',').includes('user#runner')) results.push(runnerTask(cfg));
          if (!types || types.split(',').includes('user#download-url')) results.push(...tasks);
          const limit = Math.max(1, Math.min(500, Math.floor(n(parsed.searchParams.get('limit') || 100, 100))));
          const pageToken = parsed.searchParams.get('page_token') || '';
          if (pageToken && !/^offset-\d+$/.test(pageToken)) {
            throw Object.assign(new Error('invalid page_token'), { statusCode: 400 });
          }
          const offset = pageToken ? Number(pageToken.slice(7)) : 0;
          const nextOffset = offset + limit;
          sendJson(res, 200, {
            HttpStatus: 0, tasks: results.slice(offset, nextOffset),
            next_page_token: nextOffset < results.length ? `offset-${nextOffset}` : '', expires_in: 30,
          });
          return;
        }
        if (localPath === '/drive/v1/task' && req.method === 'POST') {
          const body = await readJson(req);
          const result = await createTask(body);
          sendJson(res, 200, {
            HttpStatus: 0,
            task: result.task,
            ...(result.migrationWarning ? { migration_warning: result.migrationWarning } : {}),
          });
          return;
        }
        if (localPath === '/drive/v1/task' && req.method === 'PATCH') {
          const body = await readJson(req);
          const id = encodeURIComponent(String(body?.id || ''));
          if (!id) throw Object.assign(new Error('missing task id'), { statusCode: 400 });
          const action = extractPhaseAction(body);
          if (action === 'pause' || action === 'paused') await fluxdown(`/api/v1/tasks/${id}/pause`, { method: 'PUT' });
          else if (action === 'running' || action === 'pending' || action === 'resume') await fluxdown(`/api/v1/tasks/${id}/continue`, { method: 'PUT' });
          else if (action === 'delete') await fluxdown(`/api/v1/tasks/${id}?deleteFiles=false`, { method: 'DELETE' });
          else throw Object.assign(new Error(`unsupported task action: ${action || '(empty)'}`), { statusCode: 400 });
          sendJson(res, 200, { HttpStatus: 0 });
          return;
        }
        if (localPath === '/drive/v1/tasks' && req.method === 'DELETE') {
          const ids = parsed.searchParams.getAll('task_ids').flatMap(value => value.split(',')).filter(Boolean);
          for (const id of ids) await fluxdown(`/api/v1/tasks/${encodeURIComponent(id)}?deleteFiles=false`, { method: 'DELETE' });
          sendJson(res, 200, {});
          return;
        }
        sendJson(res, 404, { error: `unsupported endpoint: ${req.method} ${localPath}`, error_code: 404, HttpStatus: 0 });
      } catch (error) {
        const status = Number(error?.statusCode) || 502;
        sendJson(res, status, { error: String(error?.message || 'bridge error'), error_code: status, HttpStatus: 0 });
      }
    })();
  }

  const adminHtml = String.raw`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>FluxDown 迅雷兼容桥</title>
  <style>
    :root{color-scheme:light;--ink:#172033;--muted:#667085;--line:#dbe3ef;--surface:#fff;--surface-soft:#f6f8fc;--primary:#2563eb;--primary-dark:#1d4ed8;--success:#16845b;--warning:#9a6700;--shadow:0 18px 50px rgba(29,50,87,.1)}
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;background:linear-gradient(145deg,#eef5ff 0%,#f8fafc 48%,#eef8f4 100%);font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:var(--ink)}
    button,input,textarea{font:inherit}
    button{cursor:pointer}
    .page-shell{max-width:1080px;margin:0 auto;padding:30px 20px 48px}
    .topbar{display:flex;align-items:flex-start;justify-content:space-between;gap:20px;margin-bottom:24px}
    .brand{display:flex;align-items:center;gap:14px}
    .brand-mark{display:grid;place-items:center;flex-shrink:0;width:48px;height:48px;border-radius:15px;background:linear-gradient(135deg,#2563eb,#14b8a6);box-shadow:0 10px 24px rgba(37,99,235,.25);color:#fff;font-size:21px;font-weight:800}
    h1,h2,p{margin:0}
    h1{font-size:clamp(24px,4vw,34px);letter-spacing:-.03em;line-height:1.15}
    h2{font-size:19px;letter-spacing:-.015em}
    .subtitle{margin-top:7px;color:var(--muted);max-width:650px}
    .port-badge,.status-badge{display:inline-flex;align-items:center;gap:7px;white-space:nowrap;border:1px solid var(--line);border-radius:999px;background:rgba(255,255,255,.7);padding:7px 11px;color:#41516b;font-size:12px;font-weight:700}
    .port-badge::before,.status-badge::before{content:"";width:7px;height:7px;border-radius:50%;background:#22a06b;box-shadow:0 0 0 4px rgba(34,160,107,.12)}
    .layout{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(280px,.65fr);gap:18px;align-items:start}
    .card{border:1px solid rgba(211,222,236,.9);border-radius:18px;background:rgba(255,255,255,.9);box-shadow:var(--shadow);backdrop-filter:blur(8px)}
    .card-pad{padding:22px}
    .auth-card{padding:20px 22px;margin-bottom:18px;background:linear-gradient(120deg,rgba(37,99,235,.96),rgba(29,78,216,.93));border:0;color:#fff;box-shadow:0 18px 42px rgba(37,99,235,.22)}
    .auth-card .eyebrow,.auth-card small,.auth-card .field-hint{color:rgba(255,255,255,.85)}
    .auth-card .card-heading{margin-bottom:14px}
    .auth-card .input{border-color:rgba(255,255,255,.24);background:rgba(255,255,255,.12);color:#fff}
    .auth-card .input::placeholder{color:rgba(255,255,255,.65)}
    .card-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:20px}
    .eyebrow{margin-bottom:5px;color:#57708f;font-size:11px;font-weight:800;letter-spacing:.12em;text-transform:uppercase}
    .field-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:17px 18px}
    .field{min-width:0}
    .field-wide{grid-column:1/-1}
    .field label,.check-label{display:block;margin-bottom:7px;color:#31415b;font-size:13px;font-weight:750}
    .input{width:100%;min-height:42px;border:1px solid var(--line);border-radius:11px;background:#fff;color:var(--ink);padding:10px 12px;outline:0;transition:border-color .18s ease,box-shadow .18s ease,background .18s ease}
    .input:hover{border-color:#aebed2}
    .input:focus{border-color:#76a2f5;box-shadow:0 0 0 4px rgba(37,99,235,.12)}
    textarea.input{min-height:106px;resize:vertical}
    .field-hint{display:block;margin-top:6px;color:var(--muted);font-size:12px;line-height:1.45}
    .check-field{display:flex;align-items:flex-start;gap:11px;padding:13px 14px;border:1px solid #d7e2f3;border-radius:13px;background:#f7faff}
    .check-field input{width:18px;height:18px;margin:2px 0 0;accent-color:var(--primary)}
    .check-label{margin:0;color:var(--ink);cursor:pointer}
    .check-label small{display:block;margin-top:3px;color:var(--muted);font-size:12px;font-weight:400}
    .actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:16px}
    .directory-row{display:flex;gap:10px;align-items:center}.directory-row .input{min-width:0;flex:1}.directory-row .btn{flex-shrink:0}
    .btn{position:relative;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:41px;border:1px solid transparent;border-radius:11px;padding:9px 15px;overflow:hidden;font-size:13px;font-weight:800;letter-spacing:.005em;transition:transform .16s ease,box-shadow .2s ease,background .2s ease,border-color .2s ease,opacity .2s ease}
    .btn::before{content:"";position:absolute;inset:0;background:linear-gradient(110deg,transparent 20%,rgba(255,255,255,.22) 50%,transparent 80%);transform:translateX(-130%);transition:transform .45s ease}
    .btn:hover::before{transform:translateX(130%)}
    .btn:hover{transform:translateY(-1px);box-shadow:0 8px 18px rgba(22,42,76,.14)}
    .btn:active,.btn.is-pressed{transform:translateY(1px) scale(.97);box-shadow:0 3px 8px rgba(22,42,76,.12)}
    .btn:focus-visible{outline:3px solid rgba(147,197,253,.9);outline-offset:2px}
    .btn:disabled{cursor:wait;opacity:.68;transform:none;box-shadow:none}
    .btn.is-pressed{animation:button-press .28s ease-out}
    .btn-primary{background:var(--primary);color:#fff}.btn-primary:hover{background:var(--primary-dark)}
    .btn-light{background:#fff;color:#1d4ed8}.btn-light:hover{background:#eaf1ff}
    .btn-secondary{border-color:rgba(255,255,255,.3);background:rgba(255,255,255,.13);color:#fff}.btn-secondary:hover{background:rgba(255,255,255,.22)}
    .btn-quiet{border-color:var(--line);background:#fff;color:#315070}.btn-quiet:hover{border-color:#b5c7df;background:#f8fbff}
    .btn-save{min-width:132px}
    .btn.is-loading .button-label{opacity:.72}
    .btn.is-loading::after{content:"";width:14px;height:14px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:button-spin .7s linear infinite}
    @keyframes button-spin{to{transform:rotate(360deg)}}
    @keyframes button-press{0%{transform:scale(1)}35%{transform:translateY(1px) scale(.96)}70%{transform:scale(1.015)}100%{transform:scale(1)}}
    .state{min-height:24px;margin-top:14px;white-space:pre-wrap;overflow-wrap:anywhere;color:#46566f;font-size:13px}
    .auth-card .state{color:#fff}
    .state[data-tone="success"]{color:var(--success)}.state[data-tone="error"]{color:#b42318}.state[data-tone="warning"],.state[data-tone="loading"]{color:var(--warning)}
    .auth-card .state{padding:10px 12px;border-radius:10px;background:rgba(0,0,0,.1);color:#fff}.auth-card .state:empty{display:none}
    .auth-card .state[data-tone="success"]{background:#ecfdf3;color:#05603a}.auth-card .state[data-tone="error"]{background:#fff1f0;color:#a51d25}.auth-card .state[data-tone="warning"]{background:#fffaeb;color:#93370d}.auth-card .state[data-tone="loading"]{background:rgba(255,255,255,.12);color:#fff}
    .status-badge::before{background:#8799b1;box-shadow:none}.status-badge[data-tone="success"]::before{background:#16845b}.status-badge[data-tone="error"]::before{background:#d92d20}
    .migration-card{padding:22px}
    .migration-card .state{min-height:200px;margin-top:16px;padding:14px;border:1px dashed #cfdbea;border-radius:12px;background:var(--surface-soft)}
    .footer-note{margin-top:18px;color:#718096;font-size:12px;text-align:center}
    @media (max-width:760px){.page-shell{padding:20px 14px 36px}.topbar{display:block}.port-badge{margin-top:15px}.layout{grid-template-columns:1fr}.field-grid{grid-template-columns:1fr}.field-wide{grid-column:auto}.card-heading{display:block}.card-heading .status-badge{margin-top:11px}.btn{flex:1 1 auto}.directory-row{flex-wrap:wrap}.directory-row .input{flex-basis:100%}.directory-row .btn{width:100%}}
    @media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;scroll-behavior:auto!important;transition-duration:.01ms!important}}
  </style>
</head>
<body>
  <div class="page-shell">
    <header class="topbar">
      <div class="brand"><div class="brand-mark" aria-hidden="true">F</div><div><h1>FluxDown 迅雷兼容桥</h1><p class="subtitle">将 DB Online 的迅雷请求安全转换为 FluxDown 任务，配置和迁移状态集中管理。</p></div></div>
      <span class="port-badge">兼容 API · 2346</span>
    </header>
    <section class="auth-card card" aria-labelledby="auth-title">
      <div class="card-heading"><div><p class="eyebrow">管理入口</p><h2 id="auth-title">连接到桥接配置</h2></div><span class="status-badge">本地管理页</span></div>
      <label class="field"><span class="field-hint">管理令牌（安装时设置的值）</span><input class="input" id="adm" type="password" autocomplete="off" placeholder="请输入管理令牌"></label>
      <div class="actions"><button id="loadConfigButton" class="btn btn-light" type="button" onclick="loadCfg(this)"><span class="button-label">载入配置</span></button><button id="testConnectionButton" class="btn btn-secondary" type="button" onclick="testConnection(this)"><span class="button-label">测试 FluxDown 连接</span></button></div>
      <div id="state" class="state" role="status" aria-live="polite"></div>
    </section>
    <main class="layout">
      <form id="form" class="card card-pad">
        <div class="card-heading"><div><p class="eyebrow">FluxDown</p><h2>服务与下载设置</h2></div><span class="status-badge">保存后生效</span></div>
        <div class="field-grid">
          <div class="field field-wide"><label for="base">HTTP API 地址</label><input class="input" id="base" placeholder="http://192.168.1.2:17800" required><small class="field-hint">填写桥接服务可以访问的 FluxDown 地址。</small></div>
          <div class="field field-wide"><label for="token">访问令牌</label><input class="input" id="token" type="password" autocomplete="new-password" placeholder="留空则保持已保存的值"><small class="field-hint">令牌仅保存在应用私有配置文件中，不会返回给浏览器或资源站。</small></div>
          <div class="field field-wide"><label for="dir">下载保存目录</label><div class="directory-row"><input class="input" id="dir" placeholder="留空使用 FluxDown 默认目录"><button id="directoryButton" class="btn btn-quiet" type="button" onclick="getDownloadDirectory(this)"><span class="button-label">获取默认目录</span></button></div><small class="field-hint">查询使用已保存的地址和令牌，填入目录后需保存配置。不会修改 FluxDown 设置。</small></div>
          <div class="field field-wide"><div class="check-field"><input id="moveEnabled" type="checkbox"><label class="check-label" for="moveEnabled">下载完成后自动迁移<small>只处理启用后由本桥创建并登记的新任务。</small></label></div></div>
          <div class="field field-wide"><label for="moveTarget">迁移目标目录</label><input class="input" id="moveTarget" placeholder="例如 /completed"><small class="field-hint">填写 FluxDown 可见的非根绝对路径。目标与下载目录不能互为父子目录，容器部署需先配置挂载和读写权限。</small></div>
          <div class="field"><label for="segments">分段数（1–64）</label><input class="input" id="segments" type="number" min="1" max="64" value="8"></div>
          <div class="field"><label for="cidrs">允许调用的来源网段</label><textarea class="input" id="cidrs" rows="4" placeholder="每行一条 CIDR"></textarea><small class="field-hint">默认允许局域网和 Docker 私有网段，建议按实际环境收紧。</small></div>
        </div>
        <div class="actions"><button id="saveButton" class="btn btn-primary btn-save" type="submit"><span class="button-label">保存配置</span></button></div>
      </form>
      <section class="migration-card card" aria-labelledby="migration-title">
        <div class="card-heading"><div><p class="eyebrow">迁移记录</p><h2 id="migration-title">自动迁移状态</h2></div><span id="migrationBadge" class="status-badge">待刷新</span></div>
        <button id="refreshMigrationButton" class="btn btn-quiet" type="button" onclick="loadMigrationStatus(this)"><span class="button-label">刷新迁移状态</span></button>
        <div id="moves" class="state" role="status" aria-live="polite">载入配置后可查看。</div>
        <small class="field-hint">结果不明时只核对任务位置，不自动重发。目标已确认也不代表旧源清理或 BT 做种恢复一定成功，请在 FluxDown 中核查。</small>
      </section>
    </main>
    <p class="footer-note">FluxDown 迅雷兼容桥 · v0.1.0-9 · 配置保存后生效</p>
  </div>
  <script>
    const $=id=>document.getElementById(id);
    try{const stored=localStorage.getItem('bridgeAdminToken');if(stored)$('adm').value=stored}catch{}
    const pressedTimers=new WeakMap();
    const actionButtons=['loadConfigButton','testConnectionButton','directoryButton','saveButton','refreshMigrationButton'];
    let actionRunning=false;
    function setState(message,tone='info'){$('state').textContent=message;$('state').dataset.tone=tone}
    function badge(text,tone='info'){$('migrationBadge').textContent=text;$('migrationBadge').dataset.tone=tone}
    async function runAction(buttonId,pending,work){
      if(actionRunning)return;
      actionRunning=true;
      const buttons=actionButtons.map($);
      const button=$(buttonId);
      const label=button.querySelector?button.querySelector('.button-label'):null;
      const original=label&&label.textContent;
      for(const item of buttons)item.disabled=true;
      if(button.setAttribute)button.setAttribute('aria-busy','true');
      if(button.classList)button.classList.add('is-loading');
      if(label)label.textContent=pending;
      try{await work()}finally{
        for(const item of buttons)item.disabled=false;
        if(button.setAttribute)button.setAttribute('aria-busy','false');
        if(button.classList)button.classList.remove('is-loading');
        if(label)label.textContent=original;
        actionRunning=false;
      }
    }
    if(document.addEventListener)document.addEventListener('click',event=>{
      const button=event.target&&event.target.closest?event.target.closest('button'):null;
      if(!button||button.disabled||!button.classList)return;
      clearTimeout(pressedTimers.get(button));
      button.classList.remove('is-pressed');
      void button.offsetWidth;
      button.classList.add('is-pressed');
      pressedTimers.set(button,setTimeout(()=>{button.classList.remove('is-pressed');pressedTimers.delete(button)},300));
    },true);
    function adminHeaders(){return{'x-bridge-admin':$('adm').value.trim()}}
    async function readConfiguration(){
      const headers=adminHeaders();
      const r=await fetch('/admin/api/config',{headers});
      const d=await r.json();
      if(!r.ok)throw new Error(d.error||'读取配置失败');
      $('base').value=d.fluxdownBaseUrl||'';
      $('dir').value=d.saveDir||'';
      $('moveEnabled').checked=Boolean(d.migration&&d.migration.enabled);
      $('moveTarget').value=d.migration&&d.migration.targetDir||'';
      $('segments').value=d.segments||8;
      $('cidrs').value=(d.trustedCidrs||[]).join('\n');
      $('token').placeholder=d.fluxdownTokenConfigured?'已保存；留空可保持不变':'请粘贴 FluxDown token';
      try{localStorage.setItem('bridgeAdminToken',headers['x-bridge-admin'])}catch{}
      return d;
    }
    async function refreshMigrations(){
      try{
        const r=await fetch('/admin/api/migrations',{headers:adminHeaders()});
        const d=await r.json();
        if(!r.ok)throw new Error(d.error||'状态读取失败');
        const labels={creating:'创建待确认',creation_unknown:'创建结果待核实',tracked:'等待下载完成',move_requested:'迁移请求中',unknown:'迁移结果待核实',done:'目标位置已确认',failed:'迁移失败',blocked:'已暂停'};
        const rows=(d.records||[]).map(x=>(x.taskId||x.id)+' · '+(labels[x.state]||x.state)+'\n目标：'+x.targetDir+'\n'+(x.message||''));
        $('moves').textContent=(d.enabled?'自动迁移已开启':'自动迁移已关闭')+(d.error?'\n'+d.error:'')+'\n\n'+(rows.join('\n\n')||'尚无登记任务');
        badge(d.error?'暂不可用':d.enabled?'已开启':'已关闭',d.error?'error':d.enabled?'success':'info');
        return true;
      }catch(error){$('moves').textContent=error.message||'状态读取失败，请检查桥接服务连接';badge('刷新失败','error');return false}
    }
    async function loadCfg(){return runAction('loadConfigButton','正在载入…',async()=>{
      if(!$('adm').value.trim()){setState('请输入管理令牌','error');$('adm').focus&&$('adm').focus();return}
      setState('正在载入已保存的配置…','loading');
      try{const d=await readConfiguration();await refreshMigrations();setState('配置已载入；FluxDown 访问令牌'+(d.fluxdownTokenConfigured?'已保存':'尚未配置'),'success')}
      catch(error){setState(error.message||'读取失败，请检查桥接服务连接','error')}
    })}
    document.querySelector('#form').addEventListener('submit',async e=>{
      e.preventDefault();
      return runAction('saveButton','正在保存…',async()=>{
        setState('正在保存配置…','loading');
        let saved=false;
        try{
          const r=await fetch('/admin/api/config',{method:'POST',headers:{...adminHeaders(),'content-type':'application/json'},body:JSON.stringify({fluxdownBaseUrl:$('base').value.trim(),fluxdownToken:$('token').value,saveDir:$('dir').value.trim(),migration:{enabled:$('moveEnabled').checked,targetDir:$('moveTarget').value.trim()},segments:Number($('segments').value),trustedCidrs:$('cidrs').value.split(/\n|,/).map(x=>x.trim()).filter(Boolean)})});
          const d=await r.json();
          if(!r.ok){setState(d.error||'保存失败','error');return}
          saved=true;
          $('token').value='';
          await readConfiguration();
          const refreshed=await refreshMigrations();
          setState(refreshed?'配置已保存；迁移状态已刷新':'配置已保存；迁移状态暂未刷新，可稍后重试',refreshed?'success':'warning');
        }catch{setState(saved?'配置已保存；页面未能刷新，请重新载入配置':'保存结果未确认，请重新载入配置',saved?'warning':'error')}
      });
    });
    async function testConnection(){return runAction('testConnectionButton','正在连接…',async()=>{
      setState('正在测试已保存的 FluxDown 配置…','loading');
      try{const r=await fetch('/admin/api/test',{method:'POST',headers:adminHeaders()});const d=await r.json();setState(r.ok?'连接成功：'+(d.name||'FluxDown')+' '+(d.version||''):'连接失败：'+(d.error||'未知错误'),r.ok?'success':'error')}
      catch{setState('连接失败，请检查桥接服务连接','error')}
    })}
    async function getDownloadDirectory(){return runAction('directoryButton','正在获取…',async()=>{
      setState('正在获取 FluxDown 默认目录…','loading');
      try{const r=await fetch('/admin/api/download-directory',{method:'POST',headers:adminHeaders()});const d=await r.json();if(r.ok){$('dir').value=d.saveDir;setState('已获取默认目录：'+d.saveDir+'；保存配置后应用','success')}else setState(d.error||'目录获取失败；可手动填写','error')}
      catch{setState('目录获取失败，请检查桥接服务连接','error')}
    })}
    async function loadMigrationStatus(){return runAction('refreshMigrationButton','正在刷新…',refreshMigrations)}
  </script>
</body>
</html>`;

  function adminHandler(req, res) {
    let parsed;
    try { parsed = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`); }
    catch { sendJson(res, 400, { error: 'invalid URL' }); return; }
    if (parsed.pathname === '/healthz' && req.method === 'GET') { sendJson(res, 200, { ok: true }); return; }
    if (parsed.pathname === '/' && req.method === 'GET') { sendHtml(res, 200, adminHtml); return; }
    if (!safeEqual(req.headers['x-bridge-admin'], cfg.adminToken)) { sendJson(res, 401, { error: 'invalid admin token' }); return; }
    if (parsed.pathname === '/admin/api/config' && req.method === 'GET') {
      sendJson(res, 200, {
        fluxdownBaseUrl: cfg.fluxdownBaseUrl,
        fluxdownTokenConfigured: Boolean(cfg.fluxdownToken),
        saveDir: cfg.saveDir,
        migration: { ...cfg.migration },
        segments: cfg.segments,
        trustedCidrs: cfg.trustedCidrs,
      });
      return;
    }
    if (parsed.pathname === '/admin/api/migrations' && req.method === 'GET') {
      sendJson(res, 200, { ...migration.status(), enabled: cfg.migration.enabled });
      return;
    }
    if (parsed.pathname === '/admin/api/download-directory' && req.method === 'POST') {
      void (async () => {
        try {
          const config = snapshotConfig();
          if (!config.fluxdownBaseUrl || !config.fluxdownToken) throw new Error('请先保存 FluxDown 地址和访问令牌');
          const result = await queryDefaultDirectory(config, shutdown.signal);
          sendJson(res, 200, { ...result, source: 'FluxDown' });
        } catch (error) {
          const message = error?.kind === 'unsupported' ? '当前 FluxDown 不支持目录查询接口；请升级 FluxDown 或手动填写'
            : error?.kind === 'auth' ? 'FluxDown 拒绝访问，请检查已保存的访问令牌'
            : error?.kind ? '无法通过 FluxDown 获取目录；请检查连接、版本和访问权限，或手动填写'
            : String(error?.message || '目录获取失败');
          sendJson(res, 502, { error: message });
        }
      })();
      return;
    }
    if (parsed.pathname === '/admin/api/test' && req.method === 'POST') {
      void fluxdown('/api/v1/info').then(info => sendJson(res, 200, info)).catch(error => {
        sendJson(res, Number(error?.statusCode) || 502, { error: String(error?.message || 'FluxDown connection failed') });
      });
      return;
    }
    if (parsed.pathname === '/admin/api/config' && req.method === 'POST') {
      void (async () => {
        try {
          const body = await readJson(req);
          await saveConfig(next => {
            if (body.fluxdownBaseUrl !== undefined) next.fluxdownBaseUrl = body.fluxdownBaseUrl ? cleanBaseUrl(body.fluxdownBaseUrl) : '';
            if (typeof body.fluxdownToken === 'string' && body.fluxdownToken.trim()) next.fluxdownToken = validateFluxdownToken(body.fluxdownToken);
            if (body.saveDir !== undefined) next.saveDir = String(body.saveDir || '').trim();
            if (body.migration !== undefined) next.migration = validateMigrationConfig(body.migration);
            if (next.migration.enabled && next.saveDir) {
              const source = validateDirectory(next.saveDir);
              const target = next.migration.targetDir;
              if (source !== target && (source.startsWith(`${target}/`) || target.startsWith(`${source}/`))) {
                throw new Error('下载目录与迁移目标不能互为父子目录');
              }
            }
            if (body.segments !== undefined) next.segments = Math.max(1, Math.min(64, n(body.segments, 8)));
            if (Array.isArray(body.trustedCidrs) && body.trustedCidrs.length) next.trustedCidrs = body.trustedCidrs.map(String);
            return next;
          });
          sendJson(res, 200, { ok: true });
        } catch (error) {
          sendJson(res, Number(error?.statusCode) || 400, { error: String(error?.message || 'invalid config') });
        }
      })();
      return;
    }
    sendJson(res, 404, { error: 'not found' });
  }

  const apiServer = http.createServer(apiHandler);
  const adminServer = http.createServer(adminHandler);
  return {
    apiServer,
    adminServer,
    getConfig: snapshotConfig,
    async setConfig(next) { await saveConfig(() => ({ ...next, migration: validateMigrationConfig(next.migration) })); },
    migration,
    start: startMigration,
    stop() {
      if (stopPromise) return stopPromise;
      shutdown.abort();
      const closing = [apiServer, adminServer].map(server => new Promise(resolve => server.close(resolve)));
      const deadline = setTimeout(() => { apiServer.closeAllConnections(); adminServer.closeAllConnections(); }, 4000);
      deadline.unref();
      stopPromise = (async () => {
        // A save or startup that already entered initialization must settle
        // before releasing the migration lock. Shutdown also gates every send.
        await configWrites;
        await Promise.allSettled([...starts]);
        await Promise.all([...closing, migration.stop()]);
      })().finally(() => { clearTimeout(deadline); });
      return stopPromise;
    },
  };
}

async function main() {
  const configFile = configPath();
  const adminTokenFile = process.env.BRIDGE_ADMIN_TOKEN_FILE || path.join(path.dirname(configFile), 'admin-token.txt');
  const initial = loadOrCreateConfig(configFile, adminTokenFile);
  const bridge = createBridge(initial, {
    persistConfig: async next => writePrivateFile(configFile, `${JSON.stringify(next, null, 2)}\n`),
    migrationStateFile: path.join(path.dirname(configFile), 'migration-state.json'),
  });
  await bridge.start();
  const apiPort = Number(initial.apiPort) || 2346;
  const adminPort = Number(initial.adminPort) || 2347;
  bridge.apiServer.listen(apiPort, initial.apiListen || '0.0.0.0', () => {
    console.log(`Thunder compatibility API listening on ${initial.apiListen || '0.0.0.0'}:${apiPort}`);
  });
  bridge.adminServer.listen(adminPort, initial.adminListen || '0.0.0.0', () => {
    console.log(`Local admin listening on ${initial.adminListen || '0.0.0.0'}:${adminPort}`);
    console.log(`Admin token is stored in ${adminTokenFile}; secrets are not logged.`);
  });
  let stopping;
  const stop = () => { stopping ||= bridge.stop().catch(() => { console.error('Bridge shutdown did not finish cleanly; migration results require verification.'); process.exitCode = 1; }); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  main().catch(error => { console.error(`startup failed: ${error.message}`); process.exitCode = 1; });
}
