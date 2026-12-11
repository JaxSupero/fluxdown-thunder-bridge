import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createMigrationController, validateDirectory, validateMigrationConfig } from '../app/migration.mjs';

const CREATED = '1796983200';
const rawTask = (taskId, extra = {}) => ({ taskId, createdAt: CREATED, saveDir: '/source', status: 1, fileMissing: false, seedingStatus: 0, ...extra });
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const deferred = () => {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
};
const rpcError = (kind, sent = true, extra = {}) => Object.assign(new Error('secret-url?token=do-not-save'), { kind, sent, ...extra });

async function fixture(t, options = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'bridge-migration-test-'));
  const stateFile = path.join(dir, 'journal.json');
  const f = {
    dir, stateFile,
    config: {
      apiToken: 'private-bridge-hmac-secret', fluxdownBaseUrl: 'http://upstream.invalid:9000',
      fluxdownToken: 'private-upstream-secret', saveDir: '/source',
      migration: { enabled: true, targetDir: '/target' },
    },
    tasks: new Map(), reads: [], opens: [], calls: [], closes: 0,
    instanceId: 'instance-1', controllers: [],
  };
  f.getTask = async (taskId, snapshot, { signal } = {}) => {
    f.reads.push({ taskId, snapshot: structuredClone(snapshot), signal });
    if (f.onGet) return f.onGet(taskId, snapshot, signal);
    if (!f.tasks.has(taskId)) throw Object.assign(new Error('secret download URL'), { statusCode: 404 });
    return structuredClone(f.tasks.get(taskId));
  };
  f.openRpc = async (snapshot, { signal, timeoutMs }) => {
    f.opens.push({ snapshot: structuredClone(snapshot), signal, timeoutMs });
    if (f.onOpen) await f.onOpen(snapshot, signal);
    return {
      hello: { instanceId: f.instanceId },
      call: async (method, params, callOptions) => {
        f.calls.push({ method, params, signal: callOptions.signal, timeoutMs: callOptions.timeoutMs });
        f.onSend?.(method, params, callOptions);
        if (method === 'daemon.runtime.stats') return { saveDir: '/runtime-default' };
        assert.equal(method, 'daemon.task.moveStorage');
        // This assertion runs at the point the fake would send a mutation.
        const stored = JSON.parse(await fs.readFile(stateFile, 'utf8'));
        assert.equal(stored.records.find(row => row.taskId === params.taskId).state, 'move_requested');
        if (f.onMove) return f.onMove(params, callOptions);
        f.tasks.get(params.taskId).saveDir = params.saveDir;
        return { ok: true };
      },
      close: async () => { f.closes++; },
    };
  };
  f.controller = (overrides = {}) => {
    const controller = createMigrationController({
      stateFile, getConfig: () => structuredClone(f.config), getTask: f.getTask, openRpc: f.openRpc,
      pollIntervalMs: 100000, moveTimeoutMs: 1000, ...overrides,
    });
    f.controllers.push(controller);
    return controller;
  };
  f.c = f.controller(options);
  f.add = async (taskId = 'task-1', task = rawTask(taskId)) => {
    f.tasks.set(taskId, task);
    const ticket = await f.c.prepare(structuredClone(f.config));
    await f.c.created(ticket, taskId);
    return ticket;
  };
  f.moves = () => f.calls.filter(call => call.method === 'daemon.task.moveStorage');
  f.row = taskId => f.c.status().records.find(row => row.taskId === taskId);
  f.journal = async () => JSON.parse(await fs.readFile(stateFile, 'utf8'));
  t.after(async () => {
    for (const controller of f.controllers) await controller.stop();
    const resolved = path.resolve(dir);
    assert.equal(path.dirname(resolved), path.resolve(os.tmpdir()));
    assert.ok(path.basename(resolved).startsWith('bridge-migration-test-'));
    await fs.rm(resolved, { recursive: true, force: true });
  });
  return f;
}

test('validates migration and POSIX directories without filesystem access', () => {
  assert.deepEqual(validateMigrationConfig(), { enabled: false, targetDir: '' });
  assert.deepEqual(validateMigrationConfig({ enabled: false }), { enabled: false, targetDir: '' });
  assert.deepEqual(validateMigrationConfig({ enabled: true, targetDir: '/volume//done/./' }), { enabled: true, targetDir: '/volume/done' });
  assert.equal(validateDirectory('/下载/完成/'), '/下载/完成');
  for (const value of ['/', '//', '', 'relative', '/a/../b', '/a/..', '/a\0b', '/a\nb', '/a\x7fb', 3, null]) {
    assert.throws(() => validateDirectory(value), { code: 'MIGRATION_DIRECTORY_INVALID' });
  }
  for (const enabled of [null, '', 0, 1, 'true']) assert.throws(() => validateMigrationConfig({ enabled, targetDir: '/done' }));
  assert.throws(() => validateMigrationConfig({ enabled: true, targetDir: '' }));
});

test('default disabled creates no files, lock, timer or upstream traffic', async t => {
  const f = await fixture(t, { pollIntervalMs: 5 });
  delete f.config.migration;
  await f.c.start();
  await f.c.runOnce();
  assert.equal(await f.c.prepare(f.config), null);
  await f.c.created(null, 'irrelevant');
  await f.c.creationFailed(null);
  await delay(20);
  assert.equal(f.c.status().running, false);
  assert.deepEqual(await fs.readdir(f.dir), []);
  assert.equal(f.opens.length + f.reads.length + f.calls.length, 0);
  f.config.migration = { enabled: false, targetDir: '' };
  await f.c.start();
  assert.equal(await f.c.prepare(f.config), null);
  await f.c.stop();
  assert.deepEqual(await fs.readdir(f.dir), []);
});

test('enabled start drives automatic registered-task polling without runOnce', async t => {
  const f = await fixture(t, { pollIntervalMs: 5 });
  await f.add('background-only', rawTask('background-only'));
  await f.c.start();
  const until = Date.now() + 1500;
  while (f.reads.length === 0 && Date.now() < until) await delay(5);
  assert.ok(f.reads.length > 0, 'background timer should poll registered task');
  f.tasks.get('background-only').status = 3;
  while (f.row('background-only').state !== 'done' && Date.now() < until) await delay(5);
  assert.equal(f.row('background-only').state, 'done');
  assert.equal(f.moves().length, 1);
  await f.c.stop();
});

test('missing journal path is unavailable and rejects enabled preparation', async t => {
  const f = await fixture(t, { stateFile: undefined });
  assert.equal(f.c.status().available, false);
  await assert.rejects(f.c.prepare(f.config), { code: 'MIGRATION_UNAVAILABLE' });
  assert.equal(f.opens.length, 0);
  assert.deepEqual(await fs.readdir(f.dir), []);
});

test('prepare persists private intent after hello and runtime default directory', async t => {
  const f = await fixture(t);
  f.config.saveDir = '';
  const ticket = await f.c.prepare(f.config);
  assert.equal(ticket.sourceDir, '/runtime-default');
  assert.equal(f.c.status().counts.creating, 1);
  assert.deepEqual(f.calls.map(call => call.method), ['daemon.runtime.stats']);
  const journal = await f.journal();
  assert.equal(journal.version, 1);
  assert.equal(journal.records[0].sourceDir, '/runtime-default');
  assert.equal(journal.records[0].targetDir, '/target');
  assert.equal(journal.records[0].instanceId, 'instance-1');
  assert.match(journal.records[0].upstreamKey, /^[a-f\d]{64}$/);
  assert.equal((await fs.stat(f.stateFile)).mode & 0o777, 0o600);
  assert.equal((await fs.stat(`${f.stateFile}.lock`)).mode & 0o777, 0o600);
  for (const secret of [f.config.apiToken, f.config.fluxdownToken, f.config.fluxdownBaseUrl, 'headers', 'cookies']) {
    assert.ok(!JSON.stringify(journal).includes(secret));
    assert.ok(!JSON.stringify(f.c.status()).includes(secret));
    assert.ok(!JSON.stringify(ticket).includes(secret));
  }
  await f.c.creationFailed(ticket, new Error('download-secret-url'));
  assert.equal(f.c.status().records[0].state, 'creation_unknown');
  assert.ok(!JSON.stringify(await f.journal()).includes('download-secret-url'));
});

test('failed preflight stores no creating intent and rejects with safe error', async t => {
  const f = await fixture(t);
  f.onOpen = async () => { throw rpcError('auth', false); };
  await assert.rejects(f.c.prepare(f.config), error => error.code === 'MIGRATION_PREFLIGHT_FAILED' && !error.message.includes('token'));
  assert.deepEqual((await f.journal()).records, []);
  assert.equal(f.c.status().available, true);
});

test('observes only registered task IDs and moves only raw 3 or string 3', async t => {
  const f = await fixture(t);
  f.tasks.set('foreign-task', rawTask('foreign-task', { status: 3 }));
  await f.add();
  for (const status of [0, 1, 2, 4, 5, 'completed', 'seeding', 'PHASE_TYPE_COMPLETE', undefined]) {
    Object.assign(f.tasks.get('task-1'), { status, progress: 100, downloadedBytes: 100, totalBytes: 100, seedingStatus: 1 });
    await f.c.runOnce();
    assert.equal(f.row('task-1').state, 'tracked');
  }
  assert.equal(f.moves().length, 0);
  f.tasks.get('task-1').status = 3;
  await f.c.runOnce();
  assert.equal(f.row('task-1').state, 'done');
  assert.match(f.row('task-1').message, /^目标位置已确认/);
  assert.equal(f.moves().length, 1);
  assert.ok(f.reads.every(read => read.taskId === 'task-1'));
  assert.deepEqual(f.moves()[0].params, { taskId: 'task-1', saveDir: '/target' });
  await f.add('task-2', rawTask('task-2', { status: '3' }));
  await f.c.runOnce();
  assert.equal(f.row('task-2').state, 'done');
  assert.equal(f.moves().length, 2);
});

test('creationFailed cannot overwrite a registered task ID', async t => {
  const f = await fixture(t);
  const ticket = await f.add();
  await f.c.creationFailed(ticket);
  assert.equal(f.row('task-1').state, 'tracked');
  await f.c.created(ticket, 'task-1');
  assert.equal((await f.journal()).records.length, 1);
});

test('source and target snapshots remain pinned after directory settings change', async t => {
  const f = await fixture(t);
  await f.add();
  f.config.migration.targetDir = '/new-target';
  f.config.saveDir = '/new-source';
  f.tasks.get('task-1').status = 3;
  await f.c.runOnce();
  assert.equal(f.moves()[0].params.saveDir, '/target');
  assert.equal(f.opens.at(-1).snapshot.saveDir, '/source');
  assert.equal(f.reads.at(-1).snapshot.migration.targetDir, '/target');
  await f.add('task-2', rawTask('task-2', { status: 3, saveDir: '/new-source' }));
  await f.c.runOnce();
  assert.equal(f.moves().at(-1).params.saveDir, '/new-target');
});

test('changed endpoint or token pauses old rows without contacting either upstream', async t => {
  const f = await fixture(t);
  await f.add();
  f.tasks.get('task-1').status = 3;
  const previous = structuredClone(f.config);
  const traffic = f.reads.length + f.opens.length;
  for (const patch of [{ fluxdownBaseUrl: 'http://another.invalid' }, { fluxdownToken: 'rotated-secret' }, { apiToken: 'new-hmac-secret' }]) {
    f.config = { ...structuredClone(previous), ...patch };
    await f.c.runOnce();
    assert.match(f.row('task-1').message, /上游配置已变化/);
    assert.equal(f.reads.length + f.opens.length, traffic);
  }
  f.config = previous;
  await f.c.runOnce();
  assert.equal(f.row('task-1').state, 'done');
});

test('task identity survives daemon instance restart but cannot change createdAt', async t => {
  const f = await fixture(t);
  await f.add();
  f.instanceId = 'restarted-instance';
  f.tasks.get('task-1').status = 3;
  await f.c.runOnce();
  assert.equal(f.row('task-1').state, 'done');
  await f.add('task-2');
  Object.assign(f.tasks.get('task-2'), { createdAt: '1796986800', status: 3 });
  await f.c.runOnce();
  assert.equal(f.row('task-2').state, 'blocked');
  assert.equal((await f.journal()).records.find(row => row.taskId === 'task-2').createdAt, CREATED);
  assert.equal(f.moves().length, 1);
});

test('successful creation binds ID before polling and does not strand a concurrent observation', async t => {
  const f = await fixture(t);
  const ticket = await f.c.prepare(f.config);
  f.tasks.set('bound-late', rawTask('bound-late'));
  const binding = f.c.created(ticket, 'bound-late');
  await f.c.runOnce();
  await binding;
  assert.equal(f.row('bound-late').state, 'tracked');
  assert.equal((await f.journal()).records[0].createdAt, CREATED);
  f.tasks.get('bound-late').status = 3;
  await f.c.runOnce();
  assert.equal(f.row('bound-late').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('creation response binds identity while disabled, then resumes after re-enable', async t => {
  const f = await fixture(t);
  const ticket = await f.c.prepare(f.config);
  f.tasks.set('created-on-disable', rawTask('created-on-disable'));
  f.config.migration.enabled = false;
  await f.c.start();
  await f.c.created(ticket, 'created-on-disable');
  assert.equal(f.row('created-on-disable').state, 'tracked');
  const reads = f.reads.length;
  await f.c.runOnce();
  assert.equal(f.reads.length, reads);
  assert.equal(f.moves().length, 0);
  f.config.migration.enabled = true;
  f.tasks.get('created-on-disable').status = 3;
  await f.c.start();
  await f.c.runOnce();
  assert.equal(f.row('created-on-disable').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('missing or mismatched creation identity is blocked and never adopted later', async t => {
  const f = await fixture(t);
  for (const [id, extra] of [['missing-date', { createdAt: undefined }], ['wrong-id', { taskId: 'other' }], ['invalid-date', { createdAt: 'secret-url' }]]) {
    await f.add(id, rawTask(id, { ...extra, status: 3 }));
    assert.equal(f.row(id).state, 'blocked');
    f.tasks.set(id, rawTask(id, { status: 3 }));
  }
  await f.c.runOnce();
  assert.equal(f.moves().length, 0);
  assert.ok(!JSON.stringify(await f.journal()).includes('secret-url'));
});

test('source changes, missing files, task ID conflicts and 404 block before move', async t => {
  const f = await fixture(t);
  for (const [id, change] of [
    ['outside', { saveDir: '/unregistered' }], ['missing', { fileMissing: true }], ['wrong', { taskId: 'replacement' }],
  ]) {
    await f.add(id);
    Object.assign(f.tasks.get(id), change, { status: 3 });
  }
  await f.add('deleted');
  f.tasks.delete('deleted');
  await f.c.runOnce();
  for (const id of ['outside', 'missing', 'wrong', 'deleted']) assert.equal(f.row(id).state, 'blocked');
  assert.equal(f.moves().length, 0);
});

test('overlapping paths reject preflight and same directory skips move', async t => {
  const f = await fixture(t);
  f.config.migration.targetDir = '/source/child';
  await assert.rejects(f.c.prepare(f.config), { code: 'MIGRATION_DIRECTORY_OVERLAP' });
  assert.equal((await f.journal()).records.length, 0);
  f.config.migration.targetDir = '/source';
  await f.add('same', rawTask('same', { status: 3 }));
  await f.c.runOnce();
  assert.equal(f.row('same').state, 'done');
  assert.match(f.row('same').message, /already destination/);
  assert.equal(f.moves().length, 0);
});

test('runOnce joins concurrent rounds and serializes registered tasks', async t => {
  const f = await fixture(t);
  await f.add('one', rawTask('one', { status: 3 }));
  await f.add('two', rawTask('two', { status: 3 }));
  const started = deferred();
  const release = deferred();
  let inFlight = 0;
  let maxInFlight = 0;
  f.onMove = async ({ taskId, saveDir }) => {
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    started.resolve();
    await release.promise;
    f.tasks.get(taskId).saveDir = saveDir;
    inFlight--;
    return { ok: true };
  };
  const first = f.c.runOnce();
  await started.promise;
  const second = f.c.runOnce();
  assert.equal(first, second);
  assert.equal(f.moves().length, 1);
  release.resolve();
  await Promise.all([first, second]);
  assert.equal(maxInFlight, 1);
  assert.equal(f.moves().length, 2);
});

test('disconnect after sending becomes unknown, never resends, and reconciles location', async t => {
  const f = await fixture(t);
  await f.add('uncertain', rawTask('uncertain', { status: 3 }));
  f.onMove = async () => { throw rpcError('transport'); };
  await f.c.runOnce();
  assert.equal(f.row('uncertain').state, 'unknown');
  await f.c.runOnce();
  await f.c.runOnce();
  assert.equal(f.moves().length, 1);
  f.tasks.delete('uncertain');
  await f.c.runOnce();
  assert.equal(f.row('uncertain').state, 'unknown');
  assert.match(f.row('uncertain').message, /任务不存在/);
  f.tasks.set('uncertain', rawTask('uncertain', { status: 3, saveDir: '/target' }));
  await f.c.runOnce();
  assert.equal(f.row('uncertain').state, 'done');
  assert.equal(f.moves().length, 1);
  assert.ok(!JSON.stringify(await f.journal()).includes('secret-url'));
});

test('unknown outcome cannot confirm a replacement task at the target', async t => {
  const f = await fixture(t);
  await f.add('uncertain', rawTask('uncertain', { status: 3 }));
  f.onMove = async () => { throw rpcError('timeout'); };
  await f.c.runOnce();
  Object.assign(f.tasks.get('uncertain'), { saveDir: '/target', createdAt: '1796990400' });
  await f.c.runOnce();
  assert.equal(f.row('uncertain').state, 'blocked');
  assert.equal(f.moves().length, 1);
});

test('ok reply requires target confirmation and warns about missing files and seeding resume', async t => {
  const f = await fixture(t);
  await f.add('ack-only', rawTask('ack-only', { status: 3, seedingStatus: 1 }));
  f.onMove = async () => ({ ok: true });
  await f.c.runOnce();
  assert.equal(f.row('ack-only').state, 'unknown');
  Object.assign(f.tasks.get('ack-only'), { saveDir: '/target', fileMissing: true, seedingStatus: 0 });
  await f.c.runOnce();
  assert.equal(f.row('ack-only').state, 'done');
  assert.match(f.row('ack-only').message, /目标文件标记为缺失/);
  assert.match(f.row('ack-only').message, /做种恢复状态需检查/);
  assert.equal(f.moves().length, 1);
});

test('missing TaskDto fileMissing and seedingStatus reset to documented defaults on confirmation', async t => {
  const f = await fixture(t);
  await f.add('bt-defaults', rawTask('bt-defaults', { status: 3, seedingStatus: 1 }));
  f.onMove = async () => ({ ok: true });
  await f.c.runOnce();
  assert.equal(f.row('bt-defaults').state, 'unknown');
  Object.assign(f.tasks.get('bt-defaults'), { saveDir: '/target', status: 3 });
  delete f.tasks.get('bt-defaults').fileMissing;
  delete f.tasks.get('bt-defaults').seedingStatus;
  await f.c.runOnce();
  assert.equal(f.row('bt-defaults').state, 'done');
  assert.equal(f.row('bt-defaults').fileMissing, false);
  assert.equal(f.row('bt-defaults').seedingStatus, 0);
  assert.match(f.row('bt-defaults').message, /做种恢复状态需检查/);
  assert.doesNotMatch(f.row('bt-defaults').message, /文件标记为缺失/);
  assert.equal(f.moves().length, 1);
});

test('malformed move response is unknown while explicit conflict or unsupported is final', async t => {
  const f = await fixture(t);
  for (const [id, error] of [['conflict', rpcError('remote', true, { code: -32000, dataCode: 'DESTINATION_CONFLICT', matchedResponse: true })], ['unsupported', rpcError('unsupported', true, { code: -32601, matchedResponse: true })]]) {
    await f.add(id, rawTask(id, { status: 3 }));
    f.onMove = async () => { throw error; };
    await f.c.runOnce();
    assert.equal(f.row(id).state, 'failed');
  }
  assert.match(f.row('unsupported').message, /不支持/);
  await f.add('bad-response', rawTask('bad-response', { status: 3 }));
  f.onMove = async () => ({ message: 'not-an-ack' });
  await f.c.runOnce();
  assert.equal(f.row('bad-response').state, 'unknown');
  await f.c.runOnce();
  assert.equal(f.moves().length, 3);
});

test('remote unavailable response after send remains unknown until location is confirmed', async t => {
  const f = await fixture(t);
  await f.add('remote-unavailable', rawTask('remote-unavailable', { status: 3 }));
  f.onMove = async () => { throw rpcError('remote', true, { code: -32000, dataCode: 'unavailable', matchedResponse: true }); };
  await f.c.runOnce();
  assert.equal(f.row('remote-unavailable').state, 'unknown');
  f.tasks.get('remote-unavailable').saveDir = '/target';
  await f.c.runOnce();
  assert.equal(f.row('remote-unavailable').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('pre-send failure remains tracked and permits a later safe attempt', async t => {
  const f = await fixture(t);
  await f.add('retry-safe', rawTask('retry-safe', { status: 3 }));
  f.onOpen = async () => { throw rpcError('transport', false); };
  await f.c.runOnce();
  assert.equal(f.row('retry-safe').state, 'tracked');
  assert.equal(f.moves().length, 0);
  f.onOpen = null;
  f.onMove = async () => { throw rpcError('transport', false); };
  await f.c.runOnce();
  assert.equal(f.row('retry-safe').state, 'tracked');
  f.onMove = null;
  await f.c.runOnce();
  assert.equal(f.row('retry-safe').state, 'done');
  assert.equal(f.moves().length, 2);
});

test('auth transport close after send is unknown and read-only reconciliation can confirm it', async t => {
  const f = await fixture(t);
  await f.add('auth-close', rawTask('auth-close', { status: 3 }));
  f.onMove = async () => { throw rpcError('auth', true, { code: 401 }); };
  await f.c.runOnce();
  assert.equal(f.row('auth-close').state, 'unknown');
  f.tasks.get('auth-close').saveDir = '/target';
  await f.c.runOnce();
  assert.equal(f.row('auth-close').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('task is re-read after opening RPC before move: paused or replaced tasks are not sent', async t => {
  const f = await fixture(t);
  await f.add('changed-during-open', rawTask('changed-during-open', { status: 3 }));
  f.onOpen = async () => { f.tasks.get('changed-during-open').status = 2; };
  await f.c.runOnce();
  assert.equal(f.row('changed-during-open').state, 'tracked');
  assert.equal(f.moves().length, 0);
  f.onOpen = null;
  f.tasks.get('changed-during-open').status = 3;
  await f.c.runOnce();
  assert.equal(f.row('changed-during-open').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('endpoint change while durable move intent commits suppresses the RPC call', async t => {
  const f = await fixture(t);
  await f.add('policy-race', rawTask('policy-race', { status: 3 }));
  const originalRename = fs.rename;
  let switchEndpoint = true;
  fs.rename = async (...args) => {
    const result = await originalRename(...args);
    if (switchEndpoint && args[1] === f.stateFile) {
      const journal = JSON.parse(await fs.readFile(f.stateFile, 'utf8'));
      if (journal.records[0]?.state === 'move_requested') {
        switchEndpoint = false;
        f.config.fluxdownBaseUrl = 'http://rotated.invalid';
      }
    }
    return result;
  };
  try { await f.c.runOnce(); }
  finally { fs.rename = originalRename; }
  assert.equal(f.row('policy-race').state, 'tracked');
  assert.match(f.row('policy-race').message, /上游配置已变化/);
  assert.equal(f.moves().length, 0);
  f.config.fluxdownBaseUrl = 'http://upstream.invalid:9000';
  await f.c.runOnce();
  assert.equal(f.row('policy-race').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('disable during move-intent fsync restores unsent row to tracked and allows resume', async t => {
  const f = await fixture(t);
  await f.add('disabled-during-intent', rawTask('disabled-during-intent', { status: 3 }));
  const originalRename = fs.rename;
  let disableOnce = true;
  let disabledStart;
  fs.rename = async (...args) => {
    const result = await originalRename(...args);
    if (disableOnce && args[1] === f.stateFile) {
      const journal = JSON.parse(await fs.readFile(f.stateFile, 'utf8'));
      if (journal.records[0]?.state === 'move_requested') {
        disableOnce = false;
        f.config.migration.enabled = false;
        disabledStart = f.c.start();
      }
    }
    return result;
  };
  try { await f.c.runOnce(); }
  finally { fs.rename = originalRename; }
  await disabledStart;
  assert.equal(f.row('disabled-during-intent').state, 'tracked');
  assert.equal(f.moves().length, 0);
  f.config.migration.enabled = true;
  await f.c.start();
  await f.c.runOnce();
  assert.equal(f.row('disabled-during-intent').state, 'done');
  assert.equal(f.moves().length, 1);
});

for (const [setting, patch] of [
  ['enabled', config => { config.migration.enabled = false; }],
  ['endpoint', config => { config.fluxdownBaseUrl = 'http://changed-in-microtask.invalid'; }],
  ['token', config => { config.fluxdownToken = 'changed-in-microtask-secret'; }],
]) {
  test(`final policy check cannot send after a queued ${setting} change has committed`, async t => {
    let queued = false;
    let changed = false;
    let changedStart;
    let staleCalls = 0;
    const f = await fixture(t, {
      getConfig: () => {
        const snapshot = structuredClone(f.config);
        if (!queued && f.c.status().counts.move_requested) {
          queued = true;
          // With an async policy helper, the inner continuation validates the
          // old snapshot, then this commit runs before its caller can send.
          queueMicrotask(() => queueMicrotask(() => {
            patch(f.config);
            changed = true;
            changedStart = f.c.start();
          }));
        }
        return snapshot;
      },
    });
    f.onSend = method => {
      if (method === 'daemon.task.moveStorage' && changed) staleCalls++;
    };
    await f.add(`microtask-${setting}`, rawTask(`microtask-${setting}`, { status: 3 }));
    await f.c.runOnce();
    await changedStart;
    assert.equal(changed, true);
    assert.equal(staleCalls, 0, 'a committed policy change must suppress any later move call');
  });
}

test('asynchronous configuration cannot authorize a move and synchronous policy resumes after disable', async t => {
  let asynchronous = false;
  const f = await fixture(t, {
    getConfig: () => {
      const snapshot = structuredClone(f.config);
      return asynchronous && f.c.status().counts.move_requested ? Promise.resolve(snapshot) : snapshot;
    },
  });
  await f.add('sync-policy-resume', rawTask('sync-policy-resume', { status: 3 }));
  asynchronous = true;
  await f.c.runOnce();
  assert.equal(f.moves().length, 0);
  assert.equal(f.row('sync-policy-resume').state, 'tracked');
  asynchronous = false;
  f.config.migration.enabled = false;
  await f.c.start();
  const reads = f.reads.length;
  await f.c.runOnce();
  assert.equal(f.reads.length, reads);
  f.config.migration.enabled = true;
  await f.c.start();
  await f.c.runOnce();
  assert.equal(f.row('sync-policy-resume').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('recovery turns persisted move_requested into read-only unknown and creating into creation_unknown', async t => {
  const f = await fixture(t);
  await f.add('recovered', rawTask('recovered', { status: 3 }));
  await f.c.prepare(f.config);
  await f.c.stop();
  const journal = await f.journal();
  journal.records.find(row => row.taskId === 'recovered').state = 'move_requested';
  const intent = journal.records.find(row => !row.taskId);
  intent.state = 'creating';
  await fs.writeFile(f.stateFile, JSON.stringify(journal));
  f.c = f.controller();
  await f.c.start();
  assert.equal(f.row('recovered').state, 'unknown');
  assert.equal(f.c.status().counts.creation_unknown, 1);
  await f.c.runOnce();
  assert.equal(f.row('recovered').state, 'unknown');
  assert.equal(f.moves().length, 0);
  f.tasks.get('recovered').saveDir = '/target';
  await f.c.runOnce();
  assert.equal(f.row('recovered').state, 'done');
  assert.equal(f.moves().length, 0);
});

test('concurrent controller and stale lock are conservatively refused', async t => {
  const f = await fixture(t);
  await f.c.start();
  const contender = f.controller();
  await assert.rejects(contender.prepare(f.config), { code: 'MIGRATION_LOCKED' });
  assert.equal(contender.status().available, false);
  assert.equal(f.c.status().available, true);
  await f.c.stop();
  await fs.writeFile(`${f.stateFile}.lock`, JSON.stringify({ pid: 999999999 }), { mode: 0o600 });
  const stale = f.controller();
  await assert.rejects(stale.prepare(f.config), { code: 'MIGRATION_LOCKED' });
  assert.ok((await fs.readFile(`${f.stateFile}.lock`, 'utf8')).includes('999999999'));
});

test('lock from an explicitly dead PID is safely reaped after inode recheck', async t => {
  const f = await fixture(t);
  const lock = `${f.stateFile}.lock`;
  await fs.writeFile(lock, JSON.stringify({ version: 1, pid: 2147483647, nonce: crypto.randomUUID() }), { mode: 0o600 });
  await f.c.start();
  assert.equal(f.c.status().available, true);
  assert.equal(f.c.status().running, true);
  const contents = JSON.parse(await fs.readFile(lock, 'utf8'));
  assert.equal(contents.pid, process.pid);
  await f.c.stop();
});

test('guard serializes stale-lock recovery and an existing guard is never reaped', async t => {
  const f = await fixture(t);
  await f.c.stop();
  const lock = `${f.stateFile}.lock`;
  await fs.writeFile(lock, JSON.stringify({ version: 1, pid: 2147483647, nonce: crypto.randomUUID() }), { mode: 0o600 });
  const contenders = [f.controller(), f.controller()];
  const outcomes = await Promise.allSettled(contenders.map(controller => controller.start()));
  const running = contenders.filter(controller => controller.status().running);
  assert.equal(running.length, 1);
  assert.equal(outcomes.filter(result => result.status === 'fulfilled').length, 2, 'start safely reports unavailable for the losing instance');
  await Promise.all(contenders.map(controller => controller.stop()));
  await fs.writeFile(`${f.stateFile}.guard`, 'manual-recovery-required', { mode: 0o600 });
  const blocked = f.controller();
  await assert.rejects(blocked.prepare(f.config), { code: 'MIGRATION_LOCKED' });
  assert.equal(await fs.readFile(`${f.stateFile}.guard`, 'utf8'), 'manual-recovery-required');
  assert.equal(await fs.readFile(`${f.stateFile}.lock`, 'utf8').catch(() => ''), '');
});

test('journal capacity rejects new registration without damaging existing readable rows', async t => {
  const f = await fixture(t);
  const template = {
    id: crypto.randomUUID(), taskId: 't0', sourceDir: `/${'s'.repeat(3500)}`,
    targetDir: `/${'t'.repeat(3500)}`, upstreamKey: 'a'.repeat(64), instanceId: 'instance',
    state: 'done', messageKey: 'done', updatedAt: '2026-12-11T10:00:00.000Z',
    createdAt: CREATED, saveDir: `/${'t'.repeat(3500)}`, seedingStatus: 0, fileMissing: false, taskStatus: 3,
  };
  const rows = [];
  let size = Buffer.byteLength('{"version":1,"records":[]}\n');
  for (let index = 0; index < 5000; index++) {
    const row = { ...template, id: crypto.randomUUID(), taskId: `t${index}` };
    const rowSize = Buffer.byteLength(JSON.stringify(row));
    const projected = size + rowSize + (rows.length ? 1 : 0);
    if (projected > 16 * 1024 * 1024 - 1024) break;
    rows.push(row);
    size = projected;
  }
  const actualSize = Buffer.byteLength(`${JSON.stringify({ version: 1, records: rows })}\n`);
  assert.ok(actualSize > 16 * 1024 * 1024 - 12000, `expected near-limit journal, got ${actualSize}`);
  const seed = `${JSON.stringify({ version: 1, records: rows })}\n`;
  await fs.writeFile(f.stateFile, seed, { mode: 0o600 });
  await f.c.start();
  const initialized = await fs.readFile(f.stateFile, 'utf8');
  assert.ok(Buffer.byteLength(initialized) <= 16 * 1024 * 1024);
  await assert.rejects(f.c.prepare(f.config), { code: 'MIGRATION_JOURNAL_LIMIT' });
  assert.equal(f.c.status().available, true);
  assert.equal(await fs.readFile(f.stateFile, 'utf8'), initialized);
  await f.c.stop();
  const recovery = f.controller();
  await recovery.start();
  assert.equal(recovery.status().available, true);
  assert.equal(recovery.status().counts.done, rows.length);
});

test('invalid JSON, version, and malformed rows preserve the original journal', async t => {
  const f = await fixture(t);
  for (const content of ['{broken', JSON.stringify({ version: 2, records: [] }), JSON.stringify({ version: 1, records: [{}] })]) {
    await fs.writeFile(f.stateFile, content, { mode: 0o600 });
    const controller = f.controller();
    await assert.rejects(controller.prepare(f.config), { code: 'MIGRATION_JOURNAL_INVALID' });
    assert.equal(controller.status().available, false);
    assert.equal(await fs.readFile(f.stateFile, 'utf8'), content);
    assert.equal(f.opens.length, 0);
  }
});

test('symlink journal is refused without reading or changing its target', async t => {
  const f = await fixture(t);
  const target = path.join(f.dir, 'private-other-fixture');
  await fs.writeFile(target, 'do-not-read-or-replace');
  await fs.symlink(target, f.stateFile);
  await assert.rejects(f.c.prepare(f.config), { code: 'MIGRATION_JOURNAL_INVALID' });
  assert.equal(await fs.readFile(target, 'utf8'), 'do-not-read-or-replace');
  assert.equal((await fs.lstat(f.stateFile)).isSymbolicLink(), true);
});

test('disk failure registering ID keeps creating intent and disables all execution', async t => {
  const f = await fixture(t);
  const ticket = await f.c.prepare(f.config);
  f.tasks.set('created-but-unsaved', rawTask('created-but-unsaved', { status: 3 }));
  const originalRename = fs.rename;
  fs.rename = async (...args) => {
    if (args[1] === f.stateFile) throw Object.assign(new Error('fake disk failure'), { code: 'ENOSPC' });
    return originalRename(...args);
  };
  try { await assert.rejects(f.c.created(ticket, 'created-but-unsaved'), { code: 'MIGRATION_STORAGE_FAILED' }); }
  finally { fs.rename = originalRename; }
  assert.equal(f.c.status().available, false);
  assert.equal((await f.journal()).records[0].state, 'creating');
  assert.equal((await f.journal()).records[0].taskId, undefined);
  await f.c.runOnce();
  assert.equal(f.reads.length, 0);
  assert.equal(f.moves().length, 0);
});

test('disk failure persisting move intent prevents the RPC mutation', async t => {
  const f = await fixture(t);
  await f.add('disk-before-move', rawTask('disk-before-move', { status: 3 }));
  const originalRename = fs.rename;
  fs.rename = async (...args) => {
    if (args[1] === f.stateFile) throw Object.assign(new Error('fake disk failure'), { code: 'ENOSPC' });
    return originalRename(...args);
  };
  try { await f.c.runOnce(); }
  finally { fs.rename = originalRename; }
  assert.equal(f.c.status().available, false);
  assert.equal(f.moves().length, 0);
  assert.equal((await f.journal()).records[0].state, 'tracked');
});

test('stop aborts a sent move, persists unknown, releases lock and allows read-only recovery', async t => {
  const f = await fixture(t);
  await f.add('stop-moving', rawTask('stop-moving', { status: 3 }));
  const started = deferred();
  let signal;
  f.onMove = async (params, options) => {
    signal = options.signal;
    started.resolve();
    return new Promise(() => {});
  };
  const round = f.c.runOnce();
  await started.promise;
  await f.c.stop();
  await round;
  assert.equal(signal.aborted, true);
  assert.equal((await f.journal()).records[0].state, 'unknown');
  await assert.rejects(fs.stat(`${f.stateFile}.lock`), { code: 'ENOENT' });
  assert.equal(f.moves().length, 1);
  f.c = f.controller();
  await f.c.runOnce();
  assert.equal(f.row('stop-moving').state, 'unknown');
  assert.equal(f.moves().length, 1);
});

test('move timeout becomes unknown and later rounds only read', async t => {
  const f = await fixture(t, { moveTimeoutMs: 20 });
  await f.add('timeout', rawTask('timeout', { status: 3 }));
  f.onMove = async () => new Promise(() => {});
  await f.c.runOnce();
  assert.equal(f.row('timeout').state, 'unknown');
  await f.c.runOnce();
  assert.equal(f.moves().length, 1);
});

test('disabled start cancels current wait, does not poll, and can resume registered rows', async t => {
  const f = await fixture(t, { pollIntervalMs: 5 });
  await f.add();
  const started = deferred();
  let observedSignal;
  f.onGet = async (taskId, snapshot, signal) => {
    observedSignal = signal;
    started.resolve();
    return new Promise(() => {});
  };
  await f.c.start();
  const round = f.c.runOnce();
  await started.promise;
  f.config.migration.enabled = false;
  await f.c.start();
  await round;
  assert.equal(observedSignal.aborted, true);
  assert.equal(f.c.status().running, false);
  const reads = f.reads.length;
  await delay(20);
  await f.c.runOnce();
  assert.equal(f.reads.length, reads);
  f.onGet = null;
  f.config.migration.enabled = true;
  f.tasks.get('task-1').status = 3;
  await f.c.start();
  await f.c.start();
  await f.c.runOnce();
  assert.equal(f.row('task-1').state, 'done');
  assert.equal(f.moves().length, 1);
});

test('status limits recent records to 100 while preserving complete counts and hiding internal identity', async t => {
  const f = await fixture(t);
  await f.add();
  await f.c.stop();
  const journal = await f.journal();
  const template = journal.records[0];
  journal.records = Array.from({ length: 105 }, (_, index) => ({
    ...template, id: crypto.randomUUID(), taskId: `task-${index}`, updatedAt: new Date(Date.UTC(2026, 0, 1, 0, index)).toISOString(),
  }));
  await fs.writeFile(f.stateFile, JSON.stringify(journal));
  f.c = f.controller();
  await f.c.start();
  const status = f.c.status();
  assert.equal(status.counts.tracked, 105);
  assert.equal(status.records.length, 100);
  assert.equal(status.records[0].taskId, 'task-104');
  assert.equal(status.records.at(-1).taskId, 'task-5');
  for (const row of status.records) {
    for (const internal of ['sourceDir', 'upstreamKey', 'instanceId', 'createdAt', 'config']) assert.equal(Object.hasOwn(row, internal), false);
  }
});
