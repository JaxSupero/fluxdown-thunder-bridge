import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { createBridge, loadOrCreateConfig } from '../app/server.mjs';

async function fixture(t, { enabled = false, useDefault = false } = {}) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'bridge-admin-migration-'));
  const source = path.join(root, 'staging');
  const destination = path.join(root, 'completed');
  await fs.mkdir(source);
  await fs.mkdir(destination);
  const stateFile = path.join(root, 'migration-state.json');
  const rest = [], calls = [], persisted = [];
  const tasks = new Map();
  let rpcError, restResponder, persistHook;
  let defaultDirectory = source;
  const bridge = createBridge({
    fluxdownBaseUrl: 'http://fluxdown.invalid', fluxdownToken: 'upstream-private-token',
    apiToken: 'bridge-private-token', adminToken: 'admin-private-token',
    trustedCidrs: ['127.0.0.0/8'], saveDir: useDefault ? '' : source,
    migration: { enabled, targetDir: enabled ? destination : '' },
  }, {
    migrationStateFile: stateFile,
    migrationPollIntervalMs: 600_000,
    persistConfig: async config => {
      if (persistHook) await persistHook(config);
      persisted.push(structuredClone(config));
    },
    fetchImpl: async (url, init) => {
      const pathname = new URL(url).pathname;
      rest.push({ pathname, method: init.method || 'GET', body: init.body && JSON.parse(init.body) });
      if (restResponder) return restResponder(url, init);
      if (pathname === '/api/v1/tasks' && init.method === 'POST') {
        const taskId = `task-${tasks.size + 1}`;
        const body = JSON.parse(init.body);
        tasks.set(taskId, { taskId, createdAt: String(1_800_000_000 + tasks.size), status: 1, fileName: body.fileName || 'sample.bin', saveDir: body.saveDir || source });
        return Response.json({ taskId });
      }
      if (pathname === '/api/v1/tasks') return Response.json([...tasks.values()]);
      if (pathname.startsWith('/api/v1/tasks/')) {
        const task = tasks.get(decodeURIComponent(pathname.slice('/api/v1/tasks/'.length)));
        return task ? Response.json(task) : Response.json({ message: 'not found' }, { status: 404 });
      }
      return Response.json({ name: 'FluxDown', version: 'mock' });
    },
    openRpc: async config => {
      assert.equal(config.fluxdownToken, 'upstream-private-token');
      if (rpcError) throw rpcError;
      return {
        hello: { protocolVersion: 36, instanceId: 'test-process', serviceVersion: 'mock' },
        call: async (method, params) => {
          calls.push({ method, params });
          if (method === 'daemon.runtime.stats') return { saveDir: defaultDirectory, otherSetting: 'do-not-return-to-browser' };
          assert.equal(method, 'daemon.task.moveStorage');
          const task = tasks.get(params.taskId);
          // Emulate the download engine using one synthetic file, never a real
          // download. Only the engine stub touches the temporary artifact.
          const from = path.join(task.saveDir, task.fileName);
          const to = path.join(params.saveDir, task.fileName);
          assert.ok(from.startsWith(root + path.sep) && to.startsWith(root + path.sep));
          await fs.rename(from, to);
          task.saveDir = params.saveDir;
          return { ok: true };
        },
        close() {},
      };
    },
  });
  await Promise.all([bridge.apiServer, bridge.adminServer].map(server => new Promise(resolve => server.listen(0, '127.0.0.1', resolve))));
  t.after(async () => {
    await bridge.stop();
    assert.equal(path.dirname(root), os.tmpdir());
    assert.ok(path.basename(root).startsWith('bridge-admin-migration-'));
    await fs.rm(root, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${bridge.apiServer.address().port}`;
  const admin = `http://127.0.0.1:${bridge.adminServer.address().port}`;
  const adminHeaders = { 'x-bridge-admin': 'admin-private-token', 'content-type': 'application/json' };
  return {
    root, source, destination, stateFile, bridge, calls, rest, persisted, tasks, base, admin, adminHeaders,
    setRpcError: error => { rpcError = error; },
    setDefaultDirectory: value => { defaultDirectory = value; },
    setRestResponder: responder => { restResponder = responder; },
    setPersistHook: hook => { persistHook = hook; },
    create: (name = 'sample.bin') => fetch(`${base}/drive/v1/task`, {
      method: 'POST', headers: { 'pan-auth': 'bridge-private-token', 'content-type': 'application/json' },
      body: JSON.stringify({ file_name: name, url: 'https://example.invalid/file?secret=private-url' }),
    }),
    folders: () => fetch(`${base}/device/download_paths`, { headers: { 'pan-auth': 'bridge-private-token' } }),
    list: () => fetch(`${base}/drive/v1/tasks?type=user%23download-url`, { headers: { 'pan-auth': 'bridge-private-token' } }),
  };
}

test('reads the actual default directory through authenticated RPC without changing settings', async t => {
  const f = await fixture(t, { useDefault: true });
  const denied = await fetch(`${f.admin}/admin/api/download-directory`, { method: 'POST' });
  assert.equal(denied.status, 401);
  assert.equal(f.calls.length, 0);
  assert.equal((await (await f.folders()).json())[0].RealPath, f.source, 'the Thunder directory endpoint must use the actual upstream default');
  assert.deepEqual(f.calls.map(x => x.method), ['daemon.runtime.stats']);
  const response = await fetch(`${f.admin}/admin/api/download-directory`, { method: 'POST', headers: f.adminHeaders });
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.saveDir, f.source);
  assert.deepEqual(f.calls.map(x => x.method), ['daemon.runtime.stats', 'daemon.runtime.stats'], 'an explicit admin query always refreshes the default directory');
  assert.equal(f.bridge.getConfig().saveDir, '');
  assert.equal(f.persisted.length, 0);
  assert.equal(f.rest.length, 0);
  assert.ok(!JSON.stringify(result).includes('private-token'));
  assert.ok(!JSON.stringify(result).includes('otherSetting'));
  assert.equal((await (await f.folders()).json())[0].RealPath, f.source);
  f.setRpcError({ kind: 'unsupported', message: 'malicious-upstream-detail' });
  await f.bridge.setConfig({ ...f.bridge.getConfig(), fluxdownBaseUrl: 'http://another.invalid' });
  const unsupported = await fetch(`${f.admin}/admin/api/download-directory`, { method: 'POST', headers: f.adminHeaders });
  assert.equal(unsupported.status, 502);
  assert.match((await unsupported.json()).error, /不支持/);
  assert.equal(f.bridge.getConfig().saveDir, '');
});

test('explicit directory queries bypass a saved path and refresh changed upstream defaults', async t => {
  const f = await fixture(t);
  await f.bridge.setConfig({ ...f.bridge.getConfig(), saveDir: path.join(f.root, 'manual-directory') });
  const saved = f.bridge.getConfig().saveDir;
  const query = () => fetch(`${f.admin}/admin/api/download-directory`, { method: 'POST', headers: f.adminHeaders });
  assert.equal((await (await query()).json()).saveDir, f.source);
  f.setDefaultDirectory(f.destination);
  assert.equal((await (await query()).json()).saveDir, f.destination);
  assert.equal(f.calls.length, 2);
  assert.equal(f.bridge.getConfig().saveDir, saved, 'query must not overwrite the saved path');
  assert.equal((await (await f.folders()).json())[0].RealPath, saved);
  f.setRpcError({ kind: 'unsupported' });
  assert.equal((await query()).status, 502, 'a previous success must not hide a later query failure');
});

test('admin UI applies detected directories only on save and defaults migration to disabled', async t => {
  const f = await fixture(t, { useDefault: true });
  const html = await (await fetch(f.admin)).text();
  const source = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, { value: '', checked: false, textContent: '', dataset: {}, addEventListener(type, callback) { this[type] = callback; } });
    return elements.get(id);
  };
  const storage = new Map();
  let configResponseGate;
  const context = vm.createContext({
    document: { getElementById: element, querySelector: id => element(id.slice(1)) },
    localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) },
    fetch: async (url, init) => {
      const response = await fetch(new URL(url, f.admin), init);
      if (url === '/admin/api/config' && !init.method && configResponseGate) await configResponseGate;
      return response;
    },
  });
  new vm.Script(source).runInContext(context);
  element('adm').value = 'admin-private-token';
  await context.loadCfg();
  assert.equal(element('moveEnabled').checked, false);
  await context.getDownloadDirectory();
  assert.equal(element('dir').value, f.source);
  assert.equal(f.bridge.getConfig().saveDir, '');
  element('moveTarget').value = f.destination;
  await element('form').submit({ preventDefault() {} });
  assert.equal(f.persisted.at(-1).saveDir, f.source);
  assert.deepEqual(f.persisted.at(-1).migration, { enabled: false, targetDir: f.destination });
  assert.equal(f.persisted.at(-1).fluxdownToken, 'upstream-private-token');
  assert.equal(f.calls.filter(x => x.method === 'daemon.task.moveStorage').length, 0);
  element('cidrs').value = '';
  element('segments').value = '';
  await element('form').submit({ preventDefault() {} });
  assert.equal(element('cidrs').value, '127.0.0.0/8', 'display the retained allowlist after saving an empty field');
  assert.equal(element('segments').value, 1, 'display the segment count normalized by the server');
  assert.match(element('token').placeholder, /已保存/);
  assert.equal(element('saveButton').disabled, false);
  let releaseConfigResponse;
  configResponseGate = new Promise(resolve => { releaseConfigResponse = resolve; });
  const pendingRead = context.readConfiguration();
  element('adm').value = 'not-yet-verified-token';
  releaseConfigResponse();
  await pendingRead;
  assert.equal(storage.get('bridgeAdminToken'), 'admin-private-token', 'cache only the credential used by the successful request');
  assert.ok(!html.includes('upstream-private-token'));
  await assert.rejects(fs.stat(f.stateFile), { code: 'ENOENT' });
});

test('migrates only registered bridge tasks after completion and exposes the actual directory', async t => {
  const f = await fixture(t, { enabled: true, useDefault: true });
  f.tasks.set('old-completed', { taskId: 'old-completed', createdAt: '1000', saveDir: f.source, fileName: 'old.bin', status: 3 });
  const response = await f.create();
  assert.equal(response.status, 200, JSON.stringify(await response.clone().json()));
  const id = (await response.json()).task.id;
  const task = f.tasks.get(id);
  await fs.writeFile(path.join(f.source, task.fileName), 'synthetic completed download');
  assert.equal(f.rest.find(x => x.method === 'POST').body.saveDir, f.source, 'pin the detected upstream directory');
  await f.bridge.migration.runOnce();
  assert.equal(f.calls.filter(x => x.method === 'daemon.task.moveStorage').length, 0);
  task.status = 3;
  await f.bridge.migration.runOnce();
  await f.bridge.migration.runOnce();
  assert.deepEqual(f.calls.filter(x => x.method === 'daemon.task.moveStorage').map(x => x.params), [{ taskId: id, saveDir: f.destination }]);
  assert.equal(await fs.readFile(path.join(f.destination, task.fileName), 'utf8'), 'synthetic completed download');
  await assert.rejects(fs.stat(path.join(f.source, task.fileName)), { code: 'ENOENT' });
  const list = await (await f.list()).json();
  assert.equal(list.tasks.find(x => x.id === id).params.parent_folder_path, f.destination);
  const status = await (await fetch(`${f.admin}/admin/api/migrations`, { headers: f.adminHeaders })).json();
  assert.equal(status.records.find(x => x.taskId === id).state, 'done');
  const journal = await fs.readFile(f.stateFile, 'utf8');
  for (const secret of ['private-url', 'private-token', 'https://']) assert.ok(!journal.includes(secret));
});

test('invalid migration targets are rejected before persistence and disabled creates use no RPC', async t => {
  const f = await fixture(t);
  for (const targetDir of ['', '/', 'relative', '/a/../b', path.dirname(f.source), path.join(f.source, 'nested')]) {
    const response = await fetch(`${f.admin}/admin/api/config`, {
      method: 'POST', headers: f.adminHeaders, body: JSON.stringify({ migration: { enabled: true, targetDir } }),
    });
    assert.equal(response.status, 400);
  }
  assert.equal(f.persisted.length, 0);
  const response = await f.create();
  assert.equal(response.status, 200);
  assert.equal(f.calls.length, 0);
  await assert.rejects(fs.stat(f.stateFile), { code: 'ENOENT' });
});

test('REST failures and invalid credentials never expose upstream details', async t => {
  const f = await fixture(t);
  const secret = 'Bearer upstream-private-token https://private.invalid/file?private-url';
  const testConnection = () => fetch(`${f.admin}/admin/api/test`, { method: 'POST', headers: f.adminHeaders });
  for (const response of [Response.json({ message: secret }, { status: 401 }), Response.json({ error: secret }, { status: 500 })]) {
    f.setRestResponder(() => response.clone());
    const result = await testConnection();
    assert.equal(result.status, response.status);
    const body = await result.text();
    assert.match(body, /HTTP/);
    for (const value of ['private-token', 'private-url', 'private.invalid']) assert.ok(!body.includes(value));
  }
  f.setRestResponder(() => { throw new Error(secret); });
  const transport = await testConnection();
  assert.equal(transport.status, 502);
  assert.ok(!(await transport.text()).includes('private-token'));
  const denied = await f.list();
  assert.equal(denied.status, 502);
  assert.ok(!(await denied.text()).includes('private-token'));
  f.setRestResponder(() => Response.json({ message: secret }, { status: 401 }));
  const deniedHttp = await f.list();
  assert.equal(deniedHttp.status, 401);
  assert.ok(!(await deniedHttp.text()).includes('private-token'));
  for (const fluxdownToken of ['secret\r\nAuthorization: leak', 'secret\tvalue', 'x'.repeat(4097)]) {
    const response = await fetch(`${f.admin}/admin/api/config`, {
      method: 'POST', headers: f.adminHeaders, body: JSON.stringify({ fluxdownToken }),
    });
    assert.equal(response.status, 400);
    assert.ok(!(await response.text()).includes('secret'));
  }
  assert.equal(f.persisted.length, 0);
  assert.equal(f.bridge.getConfig().fluxdownToken, 'upstream-private-token');
});

test('ambiguous task creation is persisted and reports verification without retrying', async t => {
  const f = await fixture(t, { enabled: true });
  const failures = [
    () => { throw new Error('Bearer upstream-private-token'); },
    () => Response.json({ taskCreatedButIdMissing: true }),
    () => Response.json({ message: 'private-url upstream-private-token' }, { status: 500 }),
  ];
  for (const responder of failures) {
    f.setRestResponder(responder);
    const result = await f.create();
    assert.equal(result.status, 502);
    const error = (await result.json()).error;
    assert.match(error, /创建结果未知/);
    assert.match(error, /勿重复提交/);
    assert.ok(!error.includes('private-token'));
  }
  assert.equal(f.rest.filter(row => row.method === 'POST').length, failures.length);
  assert.equal(f.bridge.migration.status().counts.creation_unknown, failures.length);
  assert.equal(f.calls.filter(row => row.method === 'daemon.task.moveStorage').length, 0);
});

test('failure to persist an acknowledged task returns its ID with a migration warning', async t => {
  const f = await fixture(t, { enabled: true });
  const originalRename = fs.rename;
  fs.rename = async (...args) => {
    if (args[1] === f.stateFile) {
      const journal = JSON.parse(await fs.readFile(args[0], 'utf8'));
      if (journal.records.some(row => row.taskId)) throw Object.assign(new Error('synthetic ENOSPC'), { code: 'ENOSPC' });
    }
    return originalRename(...args);
  };
  let result;
  try { result = await f.create(); }
  finally { fs.rename = originalRename; }
  assert.equal(result.status, 200);
  const body = await result.json();
  assert.equal(body.task.id, 'task-1');
  assert.match(body.migration_warning, /下载已创建/);
  assert.match(body.migration_warning, /勿重复提交/);
  assert.equal(f.rest.filter(row => row.method === 'POST').length, 1);
  const journal = JSON.parse(await fs.readFile(f.stateFile, 'utf8'));
  assert.equal(journal.records[0].state, 'creating', 'the durable creation intent remains for recovery');
  assert.equal(f.bridge.migration.status().available, false);
  assert.equal(f.calls.filter(row => row.method === 'daemon.task.moveStorage').length, 0);
});

test('stop drains an in-flight save without restarting migration or retaining a lock', async t => {
  const f = await fixture(t);
  let release, entered;
  const gate = new Promise(resolve => { release = resolve; });
  const saving = new Promise(resolve => { entered = resolve; });
  f.setPersistHook(async () => { entered(); await gate; });
  const save = f.bridge.setConfig({ ...f.bridge.getConfig(), migration: { enabled: true, targetDir: f.destination } });
  await saving;
  const stop = f.bridge.stop();
  let stopped = false;
  stop.then(() => { stopped = true; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(stopped, false, 'stop must wait for the in-flight save');
  release();
  await Promise.all([save, stop]);
  assert.equal(f.bridge.migration.status().running, false);
  await assert.rejects(fs.stat(`${f.stateFile}.lock`), { code: 'ENOENT' });
  await assert.rejects(fs.stat(`${f.stateFile}.guard`), { code: 'ENOENT' });
  await assert.rejects(f.bridge.setConfig(f.bridge.getConfig()), /正在停止/);
  await f.bridge.start();
  assert.equal(f.bridge.migration.status().running, false);
  await assert.rejects(fs.stat(`${f.stateFile}.lock`), { code: 'ENOENT' });
  assert.equal(f.calls.length, 0);
});

test('stop waits for migration initialization already started by a saved config', async t => {
  const f = await fixture(t);
  const originalOpen = fs.open;
  let entered, release;
  const entering = new Promise(resolve => { entered = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  fs.open = async (...args) => {
    const handle = await originalOpen(...args);
    if (args[0] === `${f.stateFile}.guard` && args[1] === 'wx') {
      entered();
      await gate;
    }
    return handle;
  };
  const saving = f.bridge.setConfig({ ...f.bridge.getConfig(), migration: { enabled: true, targetDir: f.destination } });
  await entering;
  const stop = f.bridge.stop();
  release();
  try { await Promise.all([saving, stop]); }
  finally { fs.open = originalOpen; }
  assert.equal(f.bridge.migration.status().running, false);
  for (const suffix of ['lock', 'guard']) await assert.rejects(fs.stat(`${f.stateFile}.${suffix}`), { code: 'ENOENT' });
  assert.equal(f.calls.length, 0);
});

test('older saved settings preserve credentials and gain disabled migration defaults', async t => {
  const f = await fixture(t);
  const configFile = path.join(f.root, 'legacy-config.json');
  const original = { apiToken: 'legacy-api-token', adminToken: 'legacy-admin-token', fluxdownToken: 'legacy-fluxdown-token', saveDir: '/legacy' };
  await fs.writeFile(configFile, JSON.stringify(original));
  const config = loadOrCreateConfig(configFile);
  for (const [key, value] of Object.entries(original)) assert.equal(config[key], value);
  assert.deepEqual(config.migration, { enabled: false, targetDir: '' });
  assert.equal((await fs.stat(configFile)).mode & 0o777, 0o600);
});
