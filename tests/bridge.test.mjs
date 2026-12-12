import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import vm from 'node:vm';
import { createBridge } from '../app/server.mjs';

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}

async function close(server) {
  await new Promise(resolve => server.close(resolve));
}

test('emulates Thunder folders and routes URL task to FluxDown', async t => {
  const requests = [];
  const fluxdown = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null;
    requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization, body });
    res.setHeader('content-type', 'application/json');
    if (req.url === '/api/v1/info') res.end(JSON.stringify({ name: 'FluxDown', version: '0.5.0' }));
    else if (req.method === 'POST' && req.url === '/api/v1/tasks') res.end(JSON.stringify({ taskId: 'fd-task-1' }));
    else if (req.method === 'GET' && req.url === '/api/v1/tasks') res.end(JSON.stringify([{ taskId: 'fd-task-1', url: 'magnet:?xt=urn:btih:abc', fileName: 'sample', status: 1, totalBytes: 1000, downloadedBytes: 125 }]));
    else if (req.method === 'PUT' && req.url === '/api/v1/tasks/fd-task-1/pause') res.end(JSON.stringify({ message: 'paused' }));
    else { res.statusCode = 404; res.end(JSON.stringify({ message: 'not found' })); }
  });
  const fluxPort = await listen(fluxdown);
  t.after(() => close(fluxdown));
  const bridge = createBridge({
    apiListen: '127.0.0.1', apiPort: 0, adminListen: '127.0.0.1', adminPort: 0,
    fluxdownBaseUrl: `http://127.0.0.1:${fluxPort}`, fluxdownToken: 'fd-secret',
    apiToken: 'thunder-test-token', adminToken: 'admin-test-token',
    saveDir: '/downloads/bridge', segments: 12, timeoutSeconds: 4,
    trustedCidrs: ['127.0.0.0/8'], deviceTarget: 'device_id#test', directoryId: 'root-test',
  });
  const port = await listen(bridge.apiServer);
  t.after(() => close(bridge.apiServer));

  const root = await fetch(`http://127.0.0.1:${port}/`, { redirect: 'manual' });
  assert.equal(root.status, 308);
  assert.equal(root.headers.get('location'), '/webman/3rdparty/pan-xunlei-com/index.cgi/');

  const xHeaders = { 'pan-auth': 'thunder-test-token', 'content-type': 'application/json' };
  const dirs = await fetch(`http://127.0.0.1:${port}/webman/3rdparty/pan-xunlei-com/index.cgi/drive/v1/files?parent_id=&space=`, { headers: xHeaders });
  const dirData = await dirs.json();
  assert.equal(dirData.files[0].phase, 'PHASE_TYPE_COMPLETE');
  assert.equal(dirData.files[0].id, 'root-test');

  const body = { type: 'user#download-url', name: 'sample', file_name: 'sample', file_size: '0', parent_folder_id: 'root-test', params: { url: 'magnet:?xt=urn:btih:abc', target: 'device_id#test' } };
  const add = await fetch(`http://127.0.0.1:${port}/webman/3rdparty/pan-xunlei-com/index.cgi/drive/v1/task?space=`, { method: 'POST', headers: xHeaders, body: JSON.stringify(body) });
  const added = await add.json();
  assert.equal(add.status, 200);
  assert.equal(added.task.id, 'fd-task-1');
  const create = requests.find(row => row.method === 'POST' && row.url === '/api/v1/tasks');
  assert.equal(create.authorization, 'Bearer fd-secret');
  assert.deepEqual(create.body, { url: body.params.url, fileName: 'sample', saveDir: '/downloads/bridge', segments: 12 });

  const list = await fetch(`http://127.0.0.1:${port}/drive/v1/tasks?space=&type=user%23download-url`, { headers: xHeaders });
  const listed = await list.json();
  assert.equal(listed.tasks.length, 1);
  assert.equal(listed.tasks[0].phase, 'PHASE_TYPE_RUNNING');
  assert.equal(listed.tasks[0].progress, 12);

  const pause = await fetch(`http://127.0.0.1:${port}/drive/v1/task`, { method: 'PATCH', headers: xHeaders, body: JSON.stringify({ id: 'fd-task-1', set_params: { spec: JSON.stringify({ phase: 'pause' }) } }) });
  assert.equal(pause.status, 200);
  assert.ok(requests.some(row => row.method === 'PUT' && row.url === '/api/v1/tasks/fd-task-1/pause'));
});

test('protects Thunder API with source allowlist and pan-auth', async t => {
  const bridge = createBridge({
    apiListen: '127.0.0.1', apiPort: 0, adminListen: '127.0.0.1', adminPort: 0,
    fluxdownBaseUrl: 'http://127.0.0.1:1', fluxdownToken: 'not-used', apiToken: 'secret',
    trustedCidrs: [], saveDir: '/downloads',
  });
  const port = await listen(bridge.apiServer);
  t.after(() => close(bridge.apiServer));
  const blocked = await fetch(`http://127.0.0.1:${port}/drive/v1/about`);
  assert.equal(blocked.status, 403);

  await bridge.setConfig({ ...bridge.getConfig(), trustedCidrs: ['127.0.0.0/8'] });
  const unauthenticated = await fetch(`http://127.0.0.1:${port}/drive/v1/files`);
  assert.equal(unauthenticated.status, 403);
  const authenticated = await fetch(`http://127.0.0.1:${port}/drive/v1/files`, { headers: { 'pan-auth': 'secret' } });
  assert.equal(authenticated.status, 200);
});

async function fixture(t, responder = () => ({})) {
  const upstream = [];
  const persisted = [];
  const bridge = createBridge({
    fluxdownBaseUrl: 'http://fluxdown.invalid', fluxdownToken: 'upstream-secret',
    apiToken: 'bridge-secret', adminToken: 'admin-secret',
    trustedCidrs: ['127.0.0.0/8'], saveDir: '/downloads',
  }, {
    persistConfig: async cfg => persisted.push(cfg),
    fetchImpl: async (url, init) => {
      const request = { url: String(url), method: init.method || 'GET', headers: init.headers, body: init.body ? JSON.parse(init.body) : undefined };
      upstream.push(request);
      const response = await responder(request);
      return response instanceof Response ? response : Response.json(response);
    },
  });
  const port = await listen(bridge.apiServer);
  const adminPort = await listen(bridge.adminServer);
  t.after(() => close(bridge.apiServer));
  t.after(() => close(bridge.adminServer));
  return { bridge, upstream, persisted, base: `http://127.0.0.1:${port}`, adminBase: `http://127.0.0.1:${adminPort}`, headers: { 'pan-auth': 'bridge-secret', 'content-type': 'application/json' } };
}

test('serves a Thunder-shaped PanAuth JWT and accepts the homepage token', async t => {
  const f = await fixture(t, () => ({ name: 'FluxDown' }));
  const html = await (await fetch(f.base)).text();
  assert.ok(!html.includes('bridge-secret'));
  assert.ok(!html.includes('upstream-secret'));
  assert.ok(!html.includes('admin-secret'));
  const match = html.match(/function\s+uiauth\([^)]*\)\s*\{\s*return\s*"([^"]+)"/);
  assert.ok(match, 'Thunder homepage must expose uiauth(value)');
  const token = match[1];
  assert.match(token, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const [header, payload, signature] = token.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url')), { alg: 'HS256', typ: 'JWT' });
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  const now = Math.floor(Date.now() / 1000);
  assert.equal(claims.key, 'UIAuth');
  assert.ok(claims.iat <= now && claims.nbf <= now && claims.exp > now);
  assert.equal(signature, crypto.createHmac('sha256', 'bridge-secret').update(`${header}.${payload}`).digest('base64url'));
  const about = await fetch(`${f.base}/drive/v1/about`, { headers: { 'pan-auth': token } });
  assert.equal(about.status, 200);
  assert.equal(f.upstream.at(-1).headers.authorization, 'Bearer upstream-secret');
  const queryAuth = await fetch(`${f.base}/device/v1/get_config?pan_auth=${encodeURIComponent(token)}`);
  assert.equal(queryAuth.status, 200);
  assert.equal(f.bridge.getConfig().apiToken, 'bridge-secret', 'Existing API key must be retained');
  assert.equal(f.persisted.length, 0, 'Fetching PanAuth must not rewrite saved settings');
});

test('rejects tampered, expired, future and unsigned PanAuth JWTs', async t => {
  const f = await fixture(t);
  const now = Math.floor(Date.now() / 1000);
  const sign = (claims, algorithm = 'HS256') => {
    const header = Buffer.from(JSON.stringify({ alg: algorithm, typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    return `${header}.${payload}.${crypto.createHmac('sha256', 'bridge-secret').update(`${header}.${payload}`).digest('base64url')}`;
  };
  const claims = { key: 'UIAuth', exp: now + 300, iat: now, nbf: now };
  for (const token of [
    sign({ ...claims, exp: now - 1 }),
    sign({ ...claims, nbf: now + 3600 }),
    sign({ ...claims, key: 'not-UIAuth' }),
    sign(claims, 'none'),
    sign(claims).replace(/.$/, x => x === 'a' ? 'b' : 'a'),
    `${sign(claims).split('.').slice(0, 2).join('.')}.`,
  ]) {
    const response = await fetch(`${f.base}/device/v1/get_config`, { headers: { 'pan-auth': token } });
    assert.equal(response.status, 403);
  }
});

test('returns all tasks by default and supplies usable pagination', async t => {
  const tasks = Array.from({ length: 6 }, (_, status) => ({ taskId: `t${status}`, fileName: `file${status}`, status, downloadedBytes: 125, totalBytes: 1000 }));
  const f = await fixture(t, () => tasks);
  const all = await (await fetch(`${f.base}/drive/v1/tasks`, { headers: f.headers })).json();
  assert.equal(all.tasks.length, 7);
  assert.deepEqual(all.tasks.slice(1).map(x => x.phase), ['PHASE_TYPE_PENDING', 'PHASE_TYPE_RUNNING', 'PHASE_TYPE_PAUSED', 'PHASE_TYPE_COMPLETE', 'PHASE_TYPE_ERROR', 'PHASE_TYPE_PENDING']);
  const type = 'type=user%23download-url';
  const first = await (await fetch(`${f.base}/drive/v1/tasks?${type}&limit=2`, { headers: f.headers })).json();
  assert.deepEqual(first.tasks.map(x => x.id), ['t0', 't1']);
  assert.ok(first.next_page_token);
  const second = await (await fetch(`${f.base}/drive/v1/tasks?${type}&limit=2&page_token=${first.next_page_token}`, { headers: f.headers })).json();
  assert.deepEqual(second.tasks.map(x => x.id), ['t2', 't3']);
});

test('maps pause, resume and deletion without deleting downloaded files', async t => {
  const f = await fixture(t);
  for (const phase of ['pause', 'running', 'delete']) {
    const r = await fetch(`${f.base}/drive/v1/task`, { method: 'PATCH', headers: f.headers, body: JSON.stringify({ id: 't1', set_params: { spec: JSON.stringify({ phase }) } }) });
    assert.equal(r.status, 200);
  }
  const deleted = await fetch(`${f.base}/drive/v1/tasks?task_ids=t2&task_ids=t3`, { method: 'DELETE', headers: f.headers });
  assert.equal(deleted.status, 200);
  assert.deepEqual(f.upstream.map(x => [x.method, new URL(x.url).pathname + new URL(x.url).search]), [
    ['PUT', '/api/v1/tasks/t1/pause'], ['PUT', '/api/v1/tasks/t1/continue'],
    ['DELETE', '/api/v1/tasks/t1?deleteFiles=false'], ['DELETE', '/api/v1/tasks/t2?deleteFiles=false'], ['DELETE', '/api/v1/tasks/t3?deleteFiles=false'],
  ]);
});

test('rejects invalid downloads and forwards request metadata', async t => {
  const f = await fixture(t, () => ({ taskId: 'created' }));
  for (const body of [
    { params: { url: 'file:///etc/passwd' } }, { params: { url: '' } },
    { params: { url: 'https://example.com/a', headers: { Cookie: 42 } } },
    { params: { url: 'https://example.com/a', parent_folder_id: 'unknown' } },
  ]) {
    const r = await fetch(`${f.base}/drive/v1/task`, { method: 'POST', headers: f.headers, body: JSON.stringify(body) });
    assert.equal(r.status, 400);
  }
  assert.equal(f.upstream.length, 0);
  const params = { url: 'https://example.com/a', headers: { 'X-Test': 'value' }, referrer: 'https://example.com', cookies: 'x=y', userAgent: 'test-agent' };
  const r = await fetch(`${f.base}/drive/v1/task`, { method: 'POST', headers: f.headers, body: JSON.stringify({ file_name: 'a.bin', params }) });
  assert.equal(r.status, 200);
  assert.deepEqual(f.upstream[0].body, { ...params, fileName: 'a.bin', segments: 8, saveDir: '/downloads' });
});

test('pre-parses Thunder resource URLs without creating an upstream task', async t => {
  const f = await fixture(t, () => ({ taskId: 'created-after-parse' }));
  const endpoint = '/drive/v1/resource/list';
  const urls = [
    'magnet:?xt=urn:btih:abc&dn=Sample%20Archive',
    'https://example.com/files/sample%20video.mkv?token=keep-me',
  ];
  const direct = await fetch(`${f.base}${endpoint}`, {
    method: 'POST', headers: f.headers, body: JSON.stringify({ urls: urls.join(' ') }),
  });
  assert.equal(direct.status, 200);
  const directResult = await direct.json();
  assert.equal(directResult.HttpStatus, 0);
  assert.deepEqual(directResult.list.resources.map(({ name, file_size, meta }) => ({ name, file_size, url: meta.url })), [
    { url: urls[0], name: 'Sample Archive', file_size: 0 },
    { url: urls[1], name: 'sample video.mkv', file_size: 0 },
  ]);
  assert.equal(f.upstream.length, 0, 'resource discovery must not create a FluxDown task');

  const prefixed = await fetch(`${f.base}/webman/3rdparty/pan-xunlei-com/index.cgi${endpoint}`, {
    method: 'POST', headers: f.headers, body: JSON.stringify({ url: urls[0] }),
  });
  assert.equal(prefixed.status, 200, 'the standard Thunder CGI prefix must work');
  assert.equal((await prefixed.json()).list.resources[0].meta.url, urls[0]);

  const invalid = await fetch(`${f.base}${endpoint}`, {
    method: 'POST', headers: f.headers, body: JSON.stringify({ urls: ['file:///etc/passwd'] }),
  });
  assert.equal(invalid.status, 400);
  const missingUrls = await fetch(`${f.base}${endpoint}`, {
    method: 'POST', headers: f.headers, body: JSON.stringify({ urls: [] }),
  });
  assert.equal(missingUrls.status, 400);
  const malformedJson = await fetch(`${f.base}${endpoint}`, {
    method: 'POST', headers: f.headers, body: '{invalid json',
  });
  assert.equal(malformedJson.status, 400);
  const missingAuth = await fetch(`${f.base}${endpoint}`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ urls }),
  });
  assert.equal(missingAuth.status, 403);
  assert.equal(f.upstream.length, 0);

  const parsed = await fetch(`${f.base}${endpoint}`, {
    method: 'POST', headers: f.headers, body: JSON.stringify({ urls: urls[0] }),
  });
  const parsedResource = (await parsed.json()).list.resources[0];
  const task = await fetch(`${f.base}/drive/v1/task`, {
    method: 'POST', headers: f.headers,
    body: JSON.stringify({ params: { url: parsedResource.meta.url } }),
  });
  assert.equal(task.status, 200);
  assert.equal(f.upstream.length, 1, 'only POST /drive/v1/task may create the upstream task');
  assert.equal(f.upstream[0].method, 'POST');
  assert.equal(new URL(f.upstream[0].url).pathname, '/api/v1/tasks');
});

test('finds URLs in nested and serialized resource/list request bodies', async t => {
  const f = await fixture(t);
  const endpoint = `${f.base}/drive/v1/resource/list`;
  const bodies = [
    { resource_list: [{ link: 'magnet:?xt=urn:btih:nested&dn=Nested%20Name' }] },
    { data: JSON.stringify({ links: ['https://example.com/encoded%20name.zip'] }) },
    JSON.stringify({ resources: [{ url: 'https://example.com/file.iso', filename: 'Explicit Name' }] }),
  ];
  const expected = [
    { url: 'magnet:?xt=urn:btih:nested&dn=Nested%20Name', name: 'Nested Name', file_size: 0 },
    { url: 'https://example.com/encoded%20name.zip', name: 'encoded name.zip', file_size: 0 },
    { url: 'https://example.com/file.iso', name: 'Explicit Name', file_size: 0 },
  ];
  for (let index = 0; index < bodies.length; index += 1) {
    const response = await fetch(endpoint, {
      method: 'POST', headers: f.headers, body: JSON.stringify(bodies[index]),
    });
    assert.equal(response.status, 200);
    assert.deepEqual((await response.json()).list.resources.map(({ name, file_size, meta }) => ({ name, file_size, url: meta.url })), [expected[index]]);
  }
  assert.equal(f.upstream.length, 0);

  const unknown = await fetch(endpoint, {
    method: 'POST', headers: f.headers, body: JSON.stringify({ resource_items: [{ count: 2 }] }),
  });
  assert.equal(unknown.status, 400);
  const diagnostic = (await unknown.json()).error;
  assert.match(diagnostic, /resource_items:array\(1\)/);
  assert.ok(!diagnostic.includes('magnet:') && !diagnostic.includes('https://'), 'diagnostics must not include URL values');
});

test('matches Thunder resource/list space-delimited urls and list.resources schema', async t => {
  const f = await fixture(t);
  const urls = [
    'magnet:?xt=urn:btih:abc&dn=Sample%20Archive',
    'https://example.com/files/sample%20video.mkv?token=secret-value',
  ];
  const response = await fetch(`${f.base}/drive/v1/resource/list`, {
    method: 'POST', headers: f.headers,
    body: JSON.stringify({ page_size: 1000, urls: urls.join(' ') }),
  });
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.HttpStatus, 0);
  assert.equal(result.list.page_size, 1000);
  assert.equal(result.list.resources.length, 2);
  assert.deepEqual(result.list.resources.map(({ id, name, file_size, file_count, file_index, is_dir, parent_id, meta }) => ({
    id: Boolean(id), name, file_size, file_count, file_index, is_dir, parent_id: Boolean(parent_id), mime_type: meta.mime_type,
  })), [
    { id: true, name: 'Sample Archive', file_size: 0, file_count: 1, file_index: 0, is_dir: false, parent_id: true, mime_type: 'application/octet-stream' },
    { id: true, name: 'sample video.mkv', file_size: 0, file_count: 1, file_index: 1, is_dir: false, parent_id: true, mime_type: 'application/octet-stream' },
  ]);
  assert.deepEqual(result.list.resources.map(resource => resource.meta.url), urls);
  assert.ok(result.list_id);
  assert.equal(f.upstream.length, 0);
});

test('serves executable admin UI and persists config without exposing secrets', async t => {
  const f = await fixture(t, () => ({ name: 'FluxDown', version: 'test' }));
  const denied = await fetch(`${f.adminBase}/admin/api/config`);
  assert.equal(denied.status, 401);
  const html = await (await fetch(f.adminBase)).text();
  assert.ok(!html.includes('upstream-secret'));
  const source = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, { value: '', dataset: {}, addEventListener: (type, callback) => { elements.get(id)[type] = callback; } });
    return elements.get(id);
  };
  const context = vm.createContext({
    document: { getElementById: element, querySelector: id => element(id.slice(1)) },
    localStorage: { getItem: () => null, setItem: () => {} },
    fetch: (url, init) => fetch(new URL(url, f.adminBase), init),
  });
  new vm.Script(source).runInContext(context);
  element('adm').value = 'admin-secret';
  await context.loadCfg();
  assert.equal(element('cidrs').value, '127.0.0.0/8');
  element('base').value = 'http://fluxdown.invalid';
  element('token').value = '';
  element('cidrs').value = '127.0.0.0/8\n192.168.1.0/24';
  await element('form').submit({ preventDefault() {} });
  assert.deepEqual(f.persisted.at(-1).trustedCidrs, ['127.0.0.0/8', '192.168.1.0/24']);
  assert.equal(f.persisted.at(-1).fluxdownToken, 'upstream-secret');
  await context.testConnection();
  assert.match(element('state').textContent, /连接成功/);
  assert.equal(f.upstream.at(-1).headers.authorization, 'Bearer upstream-secret');
  const config = (await (await fetch(`${f.adminBase}/admin/api/config`, { headers: { 'x-bridge-admin': 'admin-secret' } })).text());
  assert.ok(!config.includes('upstream-secret'));
  assert.ok(!config.includes('bridge-secret'));
});

test('reports missing configuration, upstream authentication errors and non-JSON responses', async t => {
  let response = Response.json({ message: 'invalid access key' }, { status: 401 });
  const f = await fixture(t, () => response);
  const info = await fetch(`${f.base}/drive/v1/about`, { headers: f.headers });
  assert.equal(info.status, 401);
  assert.match((await info.json()).error, /HTTP 401/);
  response = new Response('<html>Wrong service</html>');
  const badEndpoint = await fetch(`${f.adminBase}/admin/api/test`, { method: 'POST', headers: { 'x-bridge-admin': 'admin-secret' } });
  assert.equal(badEndpoint.status, 502);
  assert.match((await badEndpoint.json()).error, /non-JSON/);
  await f.bridge.setConfig({ ...f.bridge.getConfig(), fluxdownToken: '' });
  const notConfigured = await fetch(`${f.base}/drive/v1/about`, { headers: f.headers });
  assert.equal(notConfigured.status, 503);
});
