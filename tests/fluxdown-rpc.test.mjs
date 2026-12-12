import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter, once, getEventListeners } from 'node:events';
import http from 'node:http';
import test from 'node:test';
import { setImmediate as immediate } from 'node:timers/promises';
import { FluxdownRpcError, openFluxdownRpc } from '../app/fluxdown-rpc.mjs';

const HELLO = {
  role: 'agent', serviceName: 'fluxdown-agent', serviceVersion: '0.6.3',
  protocolVersion: 36, instanceId: 'test-agent-instance', capabilities: ['agent.gateway'],
};
const TOKEN = 'rpc-private-token-926';
const MAX_MESSAGE_BYTES = 1024 * 1024;

function frame(opcode, value, { final = true, masked = false } = {}) {
  const payload = Buffer.isBuffer(value) ? value : Buffer.from(value);
  const extra = payload.length < 126 ? 0 : payload.length <= 65535 ? 2 : 8;
  const header = Buffer.alloc(2 + extra + (masked ? 4 : 0));
  header[0] = (final ? 0x80 : 0) | opcode;
  header[1] = (masked ? 0x80 : 0) | (extra === 0 ? payload.length : extra === 2 ? 126 : 127);
  if (extra === 2) header.writeUInt16BE(payload.length, 2);
  if (extra === 8) header.writeBigUInt64BE(BigInt(payload.length), 2);
  if (!masked) return Buffer.concat([header, payload]);
  const mask = Buffer.from([17, 34, 51, 68]);
  mask.copy(header, 2 + extra);
  return Buffer.concat([header, Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]))]);
}

function sizeHeader(size) {
  const header = Buffer.from([0x81, 127, 0, 0, 0, 0, 0, 0, 0, 0]);
  header.writeBigUInt64BE(BigInt(size), 2);
  return header;
}

// A real TCP/http upgrade fixture, independent of the client's frame parser.
class Peer extends EventEmitter {
  constructor(socket, options) {
    super();
    this.socket = socket;
    this.options = options;
    this.bytes = Buffer.alloc(0);
    this.requests = [];
    this.frames = [];
    this.queue = [];
    socket.on('error', () => {});
    // Upgraded HTTP sockets allow half-open TCP; mirror a WebSocket server's
    // shutdown so a client FIN also releases the fixture's end of the socket.
    socket.on('end', () => socket.end());
    socket.on('data', chunk => this.receive(chunk));
  }

  receive(chunk) {
    this.bytes = Buffer.concat([this.bytes, chunk]);
    while (this.bytes.length >= 2) {
      const first = this.bytes[0];
      const second = this.bytes[1];
      let length = second & 127;
      let offset = 2;
      if (length === 126) {
        if (this.bytes.length < 4) return;
        length = this.bytes.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (this.bytes.length < 10) return;
        length = Number(this.bytes.readBigUInt64BE(2));
        offset = 10;
      }
      const masked = Boolean(second & 128);
      if (this.bytes.length < offset + (masked ? 4 : 0) + length) return;
      const mask = masked ? this.bytes.subarray(offset, offset + 4) : null;
      offset += masked ? 4 : 0;
      const payload = Buffer.from(this.bytes.subarray(offset, offset + length));
      if (masked) for (let i = 0; i < length; i += 1) payload[i] ^= mask[i % 4];
      this.bytes = this.bytes.subarray(offset + length);
      const item = { opcode: first & 15, final: Boolean(first & 128), masked, payload };
      this.frames.push(item);
      this.emit('frame', item);
      if (item.opcode !== 1) continue;
      const request = JSON.parse(payload.toString('utf8'));
      this.requests.push(request);
      if (request.method === 'system.hello' && this.options.autoHello !== false) {
        this.reply(request, this.options.hello ?? HELLO);
      } else {
        this.queue.push(request);
        this.emit('request');
      }
    }
  }

  async nextRequest() {
    while (!this.queue.length) await once(this, 'request');
    return this.queue.shift();
  }

  send(value) { this.socket.write(frame(1, JSON.stringify(value))); }
  reply(request, result) { this.send({ jsonrpc: '2.0', id: request.id, result }); }
  error(request, code, data, message = 'upstream error') {
    this.send({ jsonrpc: '2.0', id: request.id, error: { code, data, message } });
  }
}

async function fixture(t, options = {}) {
  const sockets = new Set();
  const requests = [];
  let resolvePeer;
  const peer = new Promise(resolve => { resolvePeer = resolve; });
  const server = http.createServer((req, res) => {
    requests.push(req);
    res.writeHead(options.status ?? 404, options.responseHeaders ?? {});
    res.end(options.body ?? 'private raw response');
  });
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
  });
  server.on('upgrade', (request, socket, head) => {
    requests.push(request);
    if (options.hangUpgrade) return;
    if (options.status) {
      const headers = Object.entries(options.responseHeaders ?? {}).map(([key, value]) => `${key}: ${value}\r\n`).join('');
      socket.end(`HTTP/1.1 ${options.status} Test\r\n${headers}Content-Length: 0\r\nConnection: close\r\n\r\n`);
      return;
    }
    const accept = crypto.createHash('sha1')
      .update(request.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    const extra = Object.entries(options.upgradeHeaders ?? {}).map(([key, value]) => `${key}: ${value}\r\n`).join('');
    const handshake = Buffer.from(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${options.badAccept ? 'invalid' : accept}\r\n${extra}\r\n`);
    socket.write(options.head ? Buffer.concat([handshake, options.head]) : handshake);
    const client = new Peer(socket, options);
    if (head.length) client.receive(head);
    resolvePeer(client);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  return { server, sockets, requests, peer, base, config: { fluxdownBaseUrl: base, fluxdownToken: TOKEN } };
}

async function connected(t, options) {
  const f = await fixture(t, options);
  const session = await openFluxdownRpc(f.config, { timeoutMs: 1000 });
  t.after(() => session.close());
  return { ...f, session, peer: await f.peer };
}

function errorCheck(kind, sent, fields = {}) {
  return error => {
    assert.ok(error instanceof FluxdownRpcError);
    assert.equal(error.name, 'FluxdownRpcError');
    assert.equal(error.kind, kind);
    assert.equal(error.sent, sent);
    for (const [key, value] of Object.entries(fields)) assert.equal(error[key], value);
    const diagnostic = `${error.stack}\n${JSON.stringify(error)}`;
    for (const secret of [TOKEN, 'private raw response', 'raw-secret-detail', 'http://']) {
      assert.ok(!diagnostic.includes(secret), `Error must redact ${secret}`);
    }
    assert.equal(error.cause, undefined);
    assert.equal(error.data, undefined);
    return true;
  };
}

test('Bearer upgrade, base-path /rpc and exact hello precede stats and move acknowledgment', async t => {
  const f = await fixture(t);
  const session = await openFluxdownRpc({ ...f.config, fluxdownBaseUrl: `${f.base}/proxy/fluxdown///?secret=drop#fragment` });
  t.after(() => session.close());
  const peer = await f.peer;
  assert.equal(f.requests[0].url, '/proxy/fluxdown/rpc');
  assert.equal(f.requests[0].headers.authorization, `Bearer ${TOKEN}`);
  assert.equal(f.requests[0].headers['sec-websocket-version'], '13');
  assert.equal(f.requests[0].headers['sec-websocket-protocol'], undefined);
  assert.equal(f.requests[0].headers.origin, undefined);
  assert.equal(Buffer.from(f.requests[0].headers['sec-websocket-key'], 'base64').length, 16);
  assert.deepEqual(peer.requests, [{
    jsonrpc: '2.0', id: 'hello', method: 'system.hello', params: {
      clientName: 'fluxdown-thunder-bridge', clientVersion: '0.1.0-9',
      minProtocolVersion: 19, maxProtocolVersion: 36, requestedRole: 'agent', capabilities: [],
    },
  }]);
  assert.deepEqual(session.hello, HELLO);
  const stats = session.call('daemon.runtime.stats', {});
  const statRequest = await peer.nextRequest();
  assert.equal(statRequest.method, 'daemon.runtime.stats');
  assert.deepEqual(statRequest.params, {});
  peer.reply(statRequest, { saveDir: '/downloads/default', other: true });
  assert.equal((await stats).saveDir, '/downloads/default');
  let settled = false;
  const moved = session.call('daemon.task.moveStorage', { taskId: 'task-1', saveDir: '/downloads/new' })
    .then(value => { settled = true; return value; });
  const moveRequest = await peer.nextRequest();
  assert.deepEqual(moveRequest.params, { taskId: 'task-1', saveDir: '/downloads/new' });
  await immediate();
  assert.equal(settled, false, 'move must await its explicit acknowledgment');
  peer.reply(moveRequest, { ok: true });
  assert.deepEqual(await moved, { ok: true });
  assert.ok(peer.frames.every(item => item.masked && item.final), 'All client frames must be masked');
});

test('validates hello fields and protocol boundaries without assuming move capability', async t => {
  const cases = [
    ['minimum protocol', { ...HELLO, protocolVersion: 19 }, null],
    ['old protocol', { ...HELLO, protocolVersion: 18 }, 'unsupported'],
    ['new protocol', { ...HELLO, protocolVersion: 37 }, 'unsupported'],
    ['fractional protocol', { ...HELLO, protocolVersion: 35.5 }, 'protocol'],
    ['missing protocol', { instanceId: 'x', serviceVersion: '1' }, 'protocol'],
    ['empty instance', { ...HELLO, instanceId: '   ' }, 'protocol'],
    ['missing instance', { protocolVersion: 36, serviceVersion: '1' }, 'protocol'],
    ['missing service version', { protocolVersion: 36, instanceId: 'x' }, 'protocol'],
    ['wrong role', { ...HELLO, role: 'daemon' }, 'protocol'],
  ];
  for (const [name, hello, kind] of cases) await t.test(name, async t => {
    const f = await fixture(t, { hello });
    const opening = openFluxdownRpc(f.config, { timeoutMs: 1000 });
    if (kind) await assert.rejects(opening, errorCheck(kind, false));
    else {
      const session = await opening;
      session.close();
      assert.equal(session.hello.protocolVersion, 19);
    }
  });
});

test('classifies JSON-RPC codes and error.data.code while discarding raw details', async t => {
  const f = await connected(t);
  const cases = [
    [-32601, undefined, 'unsupported', undefined],
    [-32000, { code: 'unsupported' }, 'unsupported', 'unsupported'],
    [-32000, { code: 'protocolIncompatible' }, 'unsupported', 'protocolIncompatible'],
    [-32000, { code: 'unauthorized' }, 'auth', 'unauthorized'],
    [-32000, { code: 'notFound' }, 'remote', 'notFound'],
    [-32000, { code: 'conflict' }, 'remote', 'conflict'],
    [-32000, { code: 'raw-secret-detail' }, 'remote', 'unknown'],
    [-32602, undefined, 'remote', undefined],
  ];
  for (const [code, data, kind, dataCode] of cases) {
    const pending = f.session.call('daemon.task.moveStorage', { taskId: 'x', saveDir: '/new' });
    const rejection = assert.rejects(pending, errorCheck(kind, true, { code, dataCode, matchedResponse: true }));
    const request = await f.peer.nextRequest();
    f.peer.error(request, code, data && { ...data, detail: TOKEN }, `raw-secret-detail ${TOKEN}`);
    await rejection;
  }
  assert.equal(f.peer.requests.length, cases.length + 1, 'Unsupported methods are sent and not inferred from agent.gateway');
});

test('rejects hello RPC errors before exposing a session', async t => {
  const f = await fixture(t, { autoHello: false });
  const opening = openFluxdownRpc(f.config);
  const rejected = assert.rejects(opening, errorCheck('unsupported', false, { code: -32000, dataCode: 'protocolIncompatible' }));
  const peer = await f.peer;
  peer.error(await peer.nextRequest(), -32000, { code: 'protocolIncompatible' }, TOKEN);
  await rejected;
});

test('rejects HTTP auth, unsupported endpoints and redirects without following them', async t => {
  for (const [status, kind] of [[401, 'auth'], [403, 'auth'], [404, 'unsupported'], [426, 'unsupported'], [302, 'protocol'], [500, 'transport']]) {
    await t.test(String(status), async t => {
      const f = await fixture(t, { status, responseHeaders: { Location: `http://127.0.0.1:1/${TOKEN}` } });
      await assert.rejects(openFluxdownRpc(f.config), errorCheck(kind, false, { code: status }));
      assert.equal(f.requests.length, 1);
    });
  }
});

test('rejects invalid upgrade accept, unrequested extensions and subprotocols', async t => {
  for (const options of [{ badAccept: true }, { upgradeHeaders: { 'Sec-WebSocket-Extensions': 'permessage-deflate' } }, { upgradeHeaders: { 'Sec-WebSocket-Protocol': 'unexpected' } }]) {
    const f = await fixture(t, options);
    await assert.rejects(openFluxdownRpc(f.config), errorCheck('protocol', false));
  }
});

test('times out upgrade and hello, and aborts openings with no residual signal listeners', async t => {
  for (const options of [{ hangUpgrade: true }, { autoHello: false }]) {
    const f = await fixture(t, options);
    const controller = new AbortController();
    await assert.rejects(openFluxdownRpc(f.config, { signal: controller.signal, timeoutMs: 30 }), errorCheck('timeout', false));
    assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  }
  const f = await fixture(t, { autoHello: false });
  const controller = new AbortController();
  const pending = openFluxdownRpc(f.config, { signal: controller.signal, timeoutMs: 1000 });
  const rejected = assert.rejects(pending, errorCheck('aborted', false));
  const peer = await f.peer;
  await peer.nextRequest();
  controller.abort(new Error(TOKEN));
  await rejected;
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  await assert.rejects(openFluxdownRpc(f.config, { signal: controller.signal }), errorCheck('aborted', false));
  assert.equal(f.requests.length, 1);
});

test('sent call timeout is unknown, does not retry or cancel upstream, and late responses are ignored', async t => {
  const f = await connected(t);
  const timedOut = f.session.call('daemon.task.moveStorage', { taskId: 'slow', saveDir: '/new' }, { timeoutMs: 25 });
  const rejected = assert.rejects(timedOut, errorCheck('timeout', true));
  const slow = await f.peer.nextRequest();
  await rejected;
  f.peer.reply(slow, { ok: true });
  f.peer.send({ jsonrpc: '2.0', id: 'unrelated-id', result: { ok: true } });
  f.peer.send({ jsonrpc: '2.0', id: 'unrelated-id', error: { unexpected: TOKEN } });
  const stats = f.session.call('daemon.runtime.stats');
  const request = await f.peer.nextRequest();
  f.peer.reply(request, { saveDir: '/still-live' });
  assert.deepEqual(await stats, { saveDir: '/still-live' });
  assert.deepEqual(f.peer.requests.map(x => x.method), ['system.hello', 'daemon.task.moveStorage', 'daemon.runtime.stats']);
});

test('disconnect rejects every sent call and subsequent calls remain unsent', async t => {
  const f = await connected(t);
  const first = f.session.call('daemon.task.moveStorage', { taskId: 'one', saveDir: '/new' });
  const second = f.session.call('daemon.runtime.stats', {});
  const rejected = Promise.all([assert.rejects(first, errorCheck('transport', true)), assert.rejects(second, errorCheck('transport', true))]);
  await f.peer.nextRequest();
  await f.peer.nextRequest();
  f.peer.socket.destroy();
  await rejected;
  await assert.rejects(f.session.call('daemon.runtime.stats'), errorCheck('transport', false));
  f.session.close();
});

test('fragmented UTF-8 JSON, split TCP headers, ping/pong and notifications interleave', async t => {
  const f = await connected(t);
  const result = f.session.call('daemon.runtime.stats');
  const request = await f.peer.nextRequest();
  const data = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: request.id, result: { saveDir: '/下载/目录' } }));
  const split = data.indexOf(Buffer.from('下')) + 1;
  const first = frame(1, data.subarray(0, split), { final: false });
  f.peer.socket.write(first.subarray(0, 1));
  await immediate();
  f.peer.socket.write(first.subarray(1));
  const pong = once(f.peer, 'frame');
  f.peer.socket.write(frame(9, Buffer.from('keepalive')));
  const [item] = await pong;
  assert.equal(item.opcode, 10);
  assert.equal(item.masked, true);
  assert.equal(item.payload.toString(), 'keepalive');
  f.peer.socket.write(frame(0, data.subarray(split), { final: true }));
  assert.deepEqual(await result, { saveDir: '/下载/目录' });
  const next = f.session.call('daemon.runtime.stats');
  const nextRequest = await f.peer.nextRequest();
  f.peer.send({ jsonrpc: '2.0', method: 'some.future.notification', params: { secret: TOKEN } });
  f.peer.reply(nextRequest, { saveDir: '/next' });
  assert.deepEqual(await next, { saveDir: '/next' });
});

test('reads hello coalesced with upgrade head and matches concurrent out-of-order ids', async t => {
  const f = await fixture(t, { autoHello: false, head: frame(1, JSON.stringify({ jsonrpc: '2.0', id: 'hello', result: HELLO })) });
  const session = await openFluxdownRpc(f.config);
  t.after(() => session.close());
  const peer = await f.peer;
  assert.equal((await peer.nextRequest()).method, 'system.hello');
  const a = session.call('daemon.runtime.stats');
  const b = session.call('daemon.task.moveStorage', { taskId: 'b', saveDir: '/new' });
  const reqA = await peer.nextRequest();
  const reqB = await peer.nextRequest();
  peer.socket.write(Buffer.concat([
    frame(1, JSON.stringify({ jsonrpc: '2.0', id: reqB.id, result: { ok: true } })),
    frame(1, JSON.stringify({ jsonrpc: '2.0', id: reqA.id, result: { saveDir: '/a' } })),
  ]));
  assert.deepEqual(await b, { ok: true });
  assert.deepEqual(await a, { saveDir: '/a' });
});

test('per-call cancellation before and after sending does not issue system.cancel', async t => {
  const f = await connected(t);
  const before = new AbortController();
  before.abort(TOKEN);
  await assert.rejects(f.session.call('daemon.task.moveStorage', { taskId: 'unsent' }, { signal: before.signal }), errorCheck('aborted', false));
  const controller = new AbortController();
  const pending = f.session.call('daemon.task.moveStorage', { taskId: 'sent', saveDir: '/new' }, { signal: controller.signal });
  const rejected = assert.rejects(pending, errorCheck('aborted', true));
  const request = await f.peer.nextRequest();
  controller.abort(new Error(TOKEN));
  await rejected;
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  f.peer.reply(request, { ok: true });
  await immediate();
  assert.deepEqual(f.peer.requests.map(x => x.method), ['system.hello', 'daemon.task.moveStorage']);
});

test('serialization-time abort is definitely unsent', async t => {
  const f = await connected(t);
  const controller = new AbortController();
  const params = { toJSON() { controller.abort(TOKEN); return {}; } };
  await assert.rejects(f.session.call('daemon.runtime.stats', params, { signal: controller.signal }), errorCheck('aborted', false));
  assert.equal(f.peer.requests.length, 1);
});

test('close immediately rejects pending waits, removes all abort listeners and closes the TCP connection', async t => {
  const lifetime = new AbortController();
  const f = await fixture(t);
  const session = await openFluxdownRpc(f.config, { signal: lifetime.signal });
  const peer = await f.peer;
  const controller = new AbortController();
  const pending = session.call('daemon.task.moveStorage', { taskId: 'close-me', saveDir: '/new' }, { signal: controller.signal, timeoutMs: 60_000 });
  const rejected = assert.rejects(pending, errorCheck('transport', true));
  await peer.nextRequest();
  const closed = once(peer.socket, 'close');
  session.close();
  session.close();
  assert.equal(getEventListeners(lifetime.signal, 'abort').length, 0);
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
  await rejected;
  await closed;
  await assert.rejects(session.call('daemon.runtime.stats'), errorCheck('transport', false));
  lifetime.abort(TOKEN);
});

test('the opening signal owns the session lifetime and aborts pending sent calls', async t => {
  const f = await fixture(t);
  const controller = new AbortController();
  const session = await openFluxdownRpc(f.config, { signal: controller.signal });
  const peer = await f.peer;
  const pending = session.call('daemon.task.moveStorage', { taskId: 'x', saveDir: '/new' });
  const rejected = assert.rejects(pending, errorCheck('aborted', true));
  await peer.nextRequest();
  controller.abort(TOKEN);
  await rejected;
  assert.equal(getEventListeners(controller.signal, 'abort').length, 0);
});

test('rejects invalid server WebSocket framing and malformed RPC without leaking peer input', async t => {
  const cases = [
    ['server mask', () => frame(1, '{}', { masked: true })],
    ['reserved bits', () => Buffer.from([0xc1, 0])],
    ['binary data', () => frame(2, '{}')],
    ['unexpected continuation', () => frame(0, '{}')],
    ['fragmented control', () => frame(9, '', { final: false })],
    ['oversized ping', () => frame(9, Buffer.alloc(126))],
    ['non-minimal length', () => Buffer.from([0x81, 126, 0, 1, 123])],
    ['one-byte close', () => frame(8, Buffer.from([1]))],
    ['invalid close code', () => frame(8, Buffer.from([0x03, 0xed]))],
    ['invalid UTF-8', () => frame(1, Buffer.from([0xc3, 0x28]))],
    ['invalid JSON', () => frame(1, `raw-secret-detail ${TOKEN}`)],
    ['no id result', () => frame(1, JSON.stringify({ jsonrpc: '2.0', result: {} }))],
    ['both result and error', id => frame(1, JSON.stringify({ jsonrpc: '2.0', id, result: {}, error: { code: -1, message: TOKEN } }))],
    ['invalid version', id => frame(1, JSON.stringify({ jsonrpc: '1.0', id, result: {} }))],
    ['invalid error code', id => frame(1, JSON.stringify({ jsonrpc: '2.0', id, error: { code: 'bad', message: TOKEN } }))],
  ];
  for (const [name, badFrame] of cases) await t.test(name, async t => {
    const f = await connected(t);
    const pending = f.session.call('daemon.runtime.stats');
    const rejected = assert.rejects(pending, errorCheck('protocol', true));
    const request = await f.peer.nextRequest();
    f.peer.socket.write(badFrame(request.id));
    await rejected;
  });
});

test('bounds single-frame messages, aggregate fragmented messages, fragment count and outgoing requests', async t => {
  for (const [name, send] of [
    ['advertised oversized frame', peer => peer.socket.write(sizeHeader(MAX_MESSAGE_BYTES + 1))],
    ['oversized 64-bit length', peer => peer.socket.write(sizeHeader(2n ** 63n))],
    ['aggregate fragments', peer => peer.socket.write(Buffer.concat([
      frame(1, Buffer.alloc(MAX_MESSAGE_BYTES / 2, 32), { final: false }),
      frame(0, Buffer.alloc(MAX_MESSAGE_BYTES / 2 + 1, 32)),
    ]))],
    ['fragment count', peer => peer.socket.write(Buffer.concat([
      frame(1, '', { final: false }), ...Array.from({ length: 4096 }, () => frame(0, '', { final: false })),
    ]))],
  ]) await t.test(name, async t => {
    const f = await connected(t);
    const pending = f.session.call('daemon.runtime.stats');
    const rejected = assert.rejects(pending, errorCheck('protocol', true));
    await f.peer.nextRequest();
    send(f.peer);
    await rejected;
  });
  const f = await connected(t);
  await assert.rejects(f.session.call('daemon.task.moveStorage', { saveDir: 'x'.repeat(MAX_MESSAGE_BYTES) }), errorCheck('protocol', false));
  assert.equal(f.peer.requests.length, 1);
});

test('accepts 16-bit and 64-bit lengths within the message bound', async t => {
  const f = await connected(t);
  for (const size of [400, 70_000]) {
    const pending = f.session.call('daemon.runtime.stats');
    const request = await f.peer.nextRequest();
    f.peer.reply(request, { saveDir: 'x'.repeat(size) });
    assert.equal((await pending).saveDir.length, size);
  }
});

test('credential revocation close is auth with sent=true and no response code', async t => {
  const f = await connected(t);
  const pending = f.session.call('daemon.task.moveStorage', { taskId: 'revoked', saveDir: '/new' });
  const rejected = assert.rejects(pending, errorCheck('auth', true, { code: undefined, matchedResponse: false }));
  await f.peer.nextRequest();
  const body = Buffer.concat([Buffer.from([0x03, 0xf0]), Buffer.from('credential-revoked')]);
  const closed = once(f.peer.socket, 'close');
  f.peer.socket.write(frame(8, body));
  await rejected;
  await closed;
});

test('invalid config, timeouts and request serialization reject safely before sending', async t => {
  for (const config of [
    { fluxdownBaseUrl: `invalid-${TOKEN}`, fluxdownToken: TOKEN },
    { fluxdownBaseUrl: `http://user:${TOKEN}@127.0.0.1`, fluxdownToken: TOKEN },
    { fluxdownBaseUrl: 'file:///tmp/private', fluxdownToken: TOKEN },
  ]) await assert.rejects(openFluxdownRpc(config), errorCheck('protocol', false));
  await assert.rejects(openFluxdownRpc({ fluxdownBaseUrl: 'http://127.0.0.1', fluxdownToken: `${TOKEN}\r\nX-Secret: leak` }), errorCheck('auth', false));
  const f = await connected(t);
  for (const timeoutMs of [0, -1, NaN, Infinity, 2 ** 31]) {
    await assert.rejects(f.session.call('daemon.runtime.stats', {}, { timeoutMs }), errorCheck('protocol', false));
  }
  const cyclic = {}; cyclic.self = cyclic;
  await assert.rejects(f.session.call('daemon.runtime.stats', cyclic), errorCheck('protocol', false));
  assert.equal(f.peer.requests.length, 1);
});
