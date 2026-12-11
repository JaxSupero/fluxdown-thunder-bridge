import assert from 'node:assert/strict';
import test from 'node:test';
import { createBridge } from '../app/server.mjs';

const hash = '0123456789abcdef0123456789abcdef';
const headers = { 'pan-auth': 'ed2k-test-token', 'content-type': 'application/json' };

async function fixture(t, responder = () => Response.json({ taskId: 'ed2k-task' })) {
  const upstream = [];
  const bridge = createBridge({
    fluxdownBaseUrl: 'http://fluxdown.invalid', fluxdownToken: 'test-upstream-token',
    apiToken: headers['pan-auth'], trustedCidrs: ['127.0.0.0/8'], saveDir: '/downloads',
  }, {
    fetchImpl: async (url, init) => {
      const request = { url: String(url), method: init.method, body: JSON.parse(init.body) };
      upstream.push(request);
      return responder(request);
    },
  });
  await new Promise(resolve => bridge.apiServer.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => bridge.apiServer.close(resolve)));
  const base = `http://127.0.0.1:${bridge.apiServer.address().port}`;
  return {
    upstream,
    post: (route, body) => fetch(`${base}${route}`, { method: 'POST', headers, body: JSON.stringify(body) }),
  };
}

test('pre-parses ed2k file links and forwards the original URL only when creating a task', async t => {
  const f = await fixture(t);
  const urls = [
    `ed2k://|file|Sample%20Archive.bin|123456|${hash}|/`,
    `ed2k://|file|中文 文件.bin|234567|${hash}|/`,
    `ED2K://|file|100%25%20done.bin|0|${hash.toUpperCase()}|h=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567|/`,
    `ed2k://|file|mirror.bin|456789|${hash}|s=https://example.com/mirror.bin|/|sources,192.0.2.1:4662|/`,
  ];
  const names = ['Sample Archive.bin', '中文 文件.bin', '100% done.bin', 'mirror.bin'];
  for (let index = 0; index < urls.length; index += 1) {
    const parsed = await f.post('/drive/v1/resource/list', { urls: urls[index], page_size: 1000 });
    assert.equal(parsed.status, 200);
    const resource = (await parsed.json()).list.resources[0];
    assert.equal(resource.name, names[index]);
    assert.equal(resource.meta.url, urls[index]);
    assert.equal(f.upstream.length, index, 'pre-parsing must not create a download');
    const response = await f.post('/drive/v1/task', { file_name: resource.name, params: { url: resource.meta.url } });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).task.id, 'ed2k-task');
    assert.deepEqual(f.upstream[index], {
      url: 'http://fluxdown.invalid/api/v1/tasks', method: 'POST',
      body: { url: urls[index], fileName: names[index], saveDir: '/downloads', segments: 8 },
    });
  }
});

test('keeps spaces inside ed2k filenames when mixed with other resource URLs', async t => {
  const f = await fixture(t);
  const urls = [
    `ed2k://|file|One archive.bin|123|${hash}|/`,
    'https://example.com/file%20two.bin',
    `ed2k://|file|第二 个文件.bin|456|${hash}|/`,
    'magnet:?xt=urn:btih:example&dn=Sample',
  ];
  const response = await f.post('/webman/3rdparty/pan-xunlei-com/index.cgi/drive/v1/resource/list', { urls: urls.join(' ') });
  assert.equal(response.status, 200);
  const resources = (await response.json()).list.resources;
  assert.deepEqual(resources.map(resource => resource.meta.url), urls);
  assert.deepEqual(resources.map(resource => resource.name), ['One archive.bin', 'file two.bin', '第二 个文件.bin', 'Sample']);
  assert.equal(f.upstream.length, 0);

  const direct = await f.post('/drive/v1/task', { url: urls[0] });
  assert.equal(direct.status, 200);
  assert.equal(f.upstream[0].body.url, urls[0]);
});

test('decodes ed2k display names once without changing original bytes or returning paths', async t => {
  const f = await fixture(t);
  const urls = [
    `ed2k://|file|A+B%257C%20sample.bin|000123|${hash}|p=${hash}:${hash}|/`,
    `ed2k://|file|%D6%D0%CE%C4.bin|123|${hash}|/`,
    `ed2k://|file|..%2Ffolder%5Csafe%00.bin|123|${hash}|/`,
  ];
  const response = await f.post('/drive/v1/resource/list', { links: urls });
  assert.equal(response.status, 200);
  const resources = (await response.json()).list.resources;
  assert.deepEqual(resources.map(resource => resource.name), ['A+B%7C sample.bin', '%D6%D0%CE%C4.bin', 'safe.bin']);
  assert.deepEqual(resources.map(resource => resource.meta.url), urls);
  assert.equal(f.upstream.length, 0);
});

test('rejects malformed and non-file ed2k links without forwarding or logging their contents', async t => {
  const f = await fixture(t);
  const urls = [
    'ed2k:invalid',
    'ed2k://|server|192.0.2.1|4661|/',
    `ed2k://|file||123|${hash}|/`,
    `ed2k://|file|private-name.bin|-1|${hash}|/`,
    `ed2k://|file|private-name.bin|123|bad-hash|/`,
    `ed2k://|file|private-name.bin|123|${hash}|`,
    `ed2k://|file|private\nname.bin|123|${hash}|/`,
    `ed2k://|file|private-name.bin|123|${hash}|/ trailing-data`,
  ];
  for (const url of urls) {
    for (const [route, body] of [
      ['/drive/v1/resource/list', { url }],
      ['/drive/v1/task', { params: { url } }],
    ]) {
      const response = await f.post(route, body);
      assert.equal(response.status, 400);
      const message = (await response.json()).error;
      assert.match(message, /invalid ed2k file link/);
      assert.ok(!message.includes('private') && !message.includes(hash));
    }
  }
  assert.equal(f.upstream.length, 0);
});

test('preserves FluxDown rejection status without forwarding raw ed2k error details', async t => {
  const f = await fixture(t, () => Response.json({ message: 'upstream ed2k unavailable; Bearer test-upstream-token' }, { status: 422 }));
  const url = `ed2k://|file|sample.bin|123|${hash}|/`;
  const response = await f.post('/drive/v1/task', { params: { url } });
  assert.equal(response.status, 422);
  const error = (await response.json()).error;
  assert.match(error, /HTTP 422/);
  assert.ok(!error.includes('test-upstream-token') && !error.includes('upstream ed2k unavailable'));
  assert.equal(f.upstream.length, 1);
  assert.equal(f.upstream[0].body.url, url);
});
