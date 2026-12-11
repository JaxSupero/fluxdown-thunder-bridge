import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { isUtf8 } from 'node:buffer';

const MIN_PROTOCOL_VERSION = 19;
const MAX_PROTOCOL_VERSION = 36;
// This client only needs small control replies, never task tables or blobs.
const MAX_MESSAGE_BYTES = 1024 * 1024;
const MAX_MESSAGE_FRAGMENTS = 4096;
const MAX_PENDING_CALLS = 128;
const MAX_TIMEOUT_MS = 2 ** 31 - 1;
const WEBSOCKET_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const NOOP = () => {};
const DATA_CODES = new Set([
  'protocolIncompatible', 'unauthorized', 'invalidArgument', 'notFound', 'conflict',
  'unavailable', 'timeout', 'cancelled', 'unsupported', 'internal',
]);

/** No upstream messages, headers, URLs, error causes or response bodies are retained. */
export class FluxdownRpcError extends Error {
  constructor(message, { kind = 'transport', code, dataCode, sent = false, matchedResponse = false } = {}) {
    super(message);
    this.name = 'FluxdownRpcError';
    this.kind = kind;
    if (Number.isSafeInteger(code)) this.code = code;
    if (DATA_CODES.has(dataCode) || dataCode === 'unknown') this.dataCode = dataCode;
    this.sent = Boolean(sent);
    this.matchedResponse = Boolean(matchedResponse);
  }
}

function rpcError(kind, message, fields = {}) {
  return new FluxdownRpcError(message, { ...fields, kind });
}

function withSent(error, sent) {
  return new FluxdownRpcError(error.message, {
    kind: error.kind, code: error.code, dataCode: error.dataCode, sent,
    matchedResponse: error.matchedResponse,
  });
}

function timeoutValue(value, fallback = 20_000) {
  const timeout = value === undefined ? fallback : value;
  if (!Number.isFinite(timeout) || timeout <= 0 || timeout > MAX_TIMEOUT_MS) {
    throw rpcError('protocol', 'Invalid FluxDown RPC timeout');
  }
  return Math.ceil(timeout);
}

function checkSignal(signal) {
  if (signal !== undefined && (!signal || typeof signal.addEventListener !== 'function'
    || typeof signal.removeEventListener !== 'function' || typeof signal.aborted !== 'boolean')) {
    throw rpcError('protocol', 'Invalid FluxDown RPC abort signal');
  }
  if (signal?.aborted) throw rpcError('aborted', 'FluxDown RPC operation aborted');
}

function endpoint(config) {
  let url;
  try { url = new URL(config?.fluxdownBaseUrl); }
  catch { throw rpcError('protocol', 'Invalid FluxDown RPC base address'); }
  if (!['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol)
    || url.username || url.password) {
    throw rpcError('protocol', 'Invalid FluxDown RPC base address');
  }
  url.protocol = ['https:', 'wss:'].includes(url.protocol) ? 'https:' : 'http:';
  url.pathname = `${url.pathname.replace(/\/+$/, '')}/rpc`;
  url.search = '';
  url.hash = '';
  const token = config?.fluxdownToken;
  if (typeof token !== 'string' || !token.trim() || token.length > 4096) {
    throw rpcError('auth', 'FluxDown RPC credentials are missing or invalid');
  }
  const authorization = `Bearer ${token}`;
  try { http.validateHeaderValue('Authorization', authorization); }
  catch { throw rpcError('auth', 'FluxDown RPC credentials are missing or invalid'); }
  return { url, authorization };
}

function maskedFrame(opcode, payload) {
  const extra = payload.length < 126 ? 0 : payload.length <= 65535 ? 2 : 8;
  const frame = Buffer.allocUnsafe(6 + extra + payload.length);
  frame[0] = 0x80 | opcode;
  frame[1] = 0x80 | (extra === 0 ? payload.length : extra === 2 ? 126 : 127);
  if (extra === 2) frame.writeUInt16BE(payload.length, 2);
  if (extra === 8) frame.writeBigUInt64BE(BigInt(payload.length), 2);
  const maskOffset = 2 + extra;
  crypto.randomFillSync(frame, maskOffset, 4);
  for (let i = 0; i < payload.length; i += 1) {
    frame[maskOffset + 4 + i] = payload[i] ^ frame[maskOffset + (i % 4)];
  }
  return frame;
}

function remoteError(error) {
  if (!error || typeof error !== 'object' || Array.isArray(error)
    || !Number.isSafeInteger(error.code) || typeof error.message !== 'string') {
    throw rpcError('protocol', 'Invalid FluxDown RPC error response');
  }
  const rawCode = error.data?.code;
  // Only the public application-code enum can leave the transport layer. A peer
  // cannot smuggle credentials or arbitrary response text into diagnostics.
  const dataCode = typeof rawCode === 'string'
    ? DATA_CODES.has(rawCode) ? rawCode : 'unknown' : undefined;
  const fields = { code: error.code, dataCode, matchedResponse: true };
  if (error.code === -32601 || dataCode === 'unsupported' || dataCode === 'protocolIncompatible') {
    return rpcError('unsupported', 'FluxDown RPC method or protocol is unsupported', fields);
  }
  if (dataCode === 'unauthorized') {
    return rpcError('auth', 'FluxDown RPC authentication failed', fields);
  }
  return rpcError('remote', 'FluxDown RPC request was rejected', fields);
}

function validCloseCode(code) {
  return (code >= 1000 && code <= 1014 && ![1004, 1005, 1006].includes(code))
    || (code >= 3000 && code <= 4999);
}

class RpcConnection {
  constructor(defaultTimeoutMs, signal) {
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.signal = signal;
    this.closed = false;
    this.ready = false;
    this.pending = new Map();
    this.nextId = 0;
    this.header = Buffer.alloc(10);
    this.headerBytes = 0;
    this.headerNeeded = 2;
    this.frame = null;
    this.fragments = [];
    this.fragmentBytes = 0;
    this.fragmentCount = 0;
    this.fragmentOpen = false;
    this.openPromise = new Promise((resolve, reject) => {
      this.resolveOpen = resolve;
      this.rejectOpen = reject;
    });
    this.onAbort = () => this.fail(rpcError('aborted', 'FluxDown RPC operation aborted'));
    this.onData = chunk => this.receive(chunk);
    this.onSocketError = () => this.fail(rpcError('transport', 'FluxDown RPC connection failed'));
    this.onDisconnect = () => this.fail(rpcError('transport', 'FluxDown RPC connection closed'));
  }

  start(url, authorization) {
    this.signal?.addEventListener('abort', this.onAbort, { once: true });
    if (this.signal?.aborted) {
      this.onAbort();
      return this.openPromise;
    }
    this.openTimer = setTimeout(() => {
      this.fail(rpcError('timeout', 'FluxDown RPC connection timed out'));
    }, this.defaultTimeoutMs);
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto.createHash('sha1').update(key + WEBSOCKET_GUID).digest('base64');
    try {
      const request = (url.protocol === 'https:' ? https : http).request(url, {
        method: 'GET', agent: false, maxHeaderSize: 16 * 1024,
        headers: {
          Authorization: authorization, Connection: 'Upgrade', Upgrade: 'websocket',
          'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': key,
        },
      });
      this.request = request;
      request.on('error', this.onSocketError);
      request.once('response', response => {
        const code = response.statusCode;
        response.on('error', NOOP);
        response.destroy();
        const error = [401, 403].includes(code)
          ? rpcError('auth', 'FluxDown RPC authentication failed', { code })
          : [404, 405, 426].includes(code)
            ? rpcError('unsupported', 'FluxDown RPC endpoint is unsupported', { code })
            : code >= 300 && code < 400
              ? rpcError('protocol', 'FluxDown RPC redirects are not supported', { code })
              : rpcError('transport', 'FluxDown RPC upgrade failed', { code });
        this.fail(error);
      });
      request.once('upgrade', (response, socket, head) => {
        socket.on('error', NOOP);
        if (this.closed) { socket.destroy(); return; }
        this.socket = socket;
        this.request = null;
        request.removeListener('error', this.onSocketError);
        request.on('error', NOOP);
        const connection = String(response.headers.connection || '').toLowerCase().split(',').map(x => x.trim());
        if (response.statusCode !== 101 || String(response.headers.upgrade).toLowerCase() !== 'websocket'
          || !connection.includes('upgrade') || response.headers['sec-websocket-accept'] !== expectedAccept
          || response.headers['sec-websocket-extensions'] !== undefined
          || response.headers['sec-websocket-protocol'] !== undefined) {
          this.fail(rpcError('protocol', 'Invalid FluxDown WebSocket upgrade'));
          return;
        }
        socket.setNoDelay(true);
        socket.on('data', this.onData);
        socket.on('error', this.onSocketError);
        socket.on('end', this.onDisconnect);
        socket.on('close', this.onDisconnect);
        this.sendRpc('hello', 'system.hello', {
          clientName: 'fluxdown-thunder-bridge', clientVersion: '0.1.0-8',
          minProtocolVersion: MIN_PROTOCOL_VERSION, maxProtocolVersion: MAX_PROTOCOL_VERSION,
          requestedRole: 'agent', capabilities: [],
        }, { hello: true }).then(result => this.finishHello(result), error => this.fail(error));
        if (head.length && !this.closed) this.receive(head);
      });
      request.end();
    } catch {
      this.fail(rpcError('transport', 'FluxDown RPC connection failed'));
    }
    return this.openPromise;
  }

  finishHello(hello) {
    if (this.closed) return;
    if (!hello || typeof hello !== 'object' || Array.isArray(hello)
      || !Number.isSafeInteger(hello.protocolVersion)
      || typeof hello.instanceId !== 'string' || !hello.instanceId.trim() || hello.instanceId.length > 512
      || typeof hello.serviceVersion !== 'string' || !hello.serviceVersion.trim()
      || (hello.role !== undefined && hello.role !== 'agent')) {
      this.fail(rpcError('protocol', 'Invalid FluxDown RPC hello response'));
      return;
    }
    if (hello.protocolVersion < MIN_PROTOCOL_VERSION || hello.protocolVersion > MAX_PROTOCOL_VERSION) {
      this.fail(rpcError('unsupported', 'FluxDown RPC protocol version is unsupported'));
      return;
    }
    clearTimeout(this.openTimer);
    this.openTimer = null;
    this.ready = true;
    const resolve = this.resolveOpen;
    this.resolveOpen = null;
    this.rejectOpen = null;
    resolve({
      hello,
      call: (method, params = {}, options = {}) => this.call(method, params, options),
      close: () => this.fail(rpcError('transport', 'FluxDown RPC session closed')),
    });
  }

  async call(method, params, { signal, timeoutMs } = {}) {
    if (this.closed || !this.ready) throw rpcError('transport', 'FluxDown RPC session is closed');
    checkSignal(signal);
    const timeout = timeoutValue(timeoutMs, this.defaultTimeoutMs);
    if (typeof method !== 'string' || !method || method.length > 256 || method === 'system.hello'
      || !params || typeof params !== 'object') {
      throw rpcError('protocol', 'Invalid FluxDown RPC request');
    }
    return this.sendRpc(`rpc-${++this.nextId}`, method, params, { signal, timeoutMs: timeout });
  }

  sendRpc(id, method, params, { signal, timeoutMs, hello = false }) {
    return new Promise((resolve, reject) => {
      if (this.closed || !this.socket || this.socket.destroyed || !this.socket.writable) {
        reject(rpcError('transport', 'FluxDown RPC session is closed'));
        return;
      }
      let frame;
      try {
        const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
        if (body.length > MAX_MESSAGE_BYTES || this.pending.size >= MAX_PENDING_CALLS
          || this.socket.writableLength + body.length > 2 * MAX_MESSAGE_BYTES) {
          reject(rpcError('protocol', 'FluxDown RPC request limit exceeded'));
          return;
        }
        frame = maskedFrame(1, body);
      } catch {
        reject(rpcError('protocol', 'Invalid FluxDown RPC request'));
        return;
      }
      // params.toJSON() may itself abort or close the connection.
      if (signal?.aborted) {
        reject(rpcError('aborted', 'FluxDown RPC operation aborted'));
        return;
      }
      if (this.closed || !this.socket || this.socket.destroyed || !this.socket.writable) {
        reject(rpcError('transport', 'FluxDown RPC session is closed'));
        return;
      }
      const pending = { resolve, reject, signal, hello, sent: false, timer: null, onAbort: null };
      this.pending.set(id, pending);
      if (timeoutMs !== undefined) {
        pending.timer = setTimeout(() => {
          this.settle(id, rpcError('timeout', 'FluxDown RPC request timed out'));
        }, timeoutMs);
      }
      if (signal) {
        pending.onAbort = () => this.settle(id, rpcError('aborted', 'FluxDown RPC operation aborted'));
        signal.addEventListener('abort', pending.onAbort, { once: true });
      }
      // Mark before write: once handed to the socket, transmission is uncertain
      // even when write subsequently reports an error. Never retry on this flag.
      pending.sent = true;
      try {
        this.socket.write(frame, error => {
          if (error) this.fail(rpcError('transport', 'FluxDown RPC connection failed'));
        });
      } catch {
        this.fail(rpcError('transport', 'FluxDown RPC connection failed'));
      }
    });
  }

  settle(id, error, result) {
    const pending = this.pending.get(id);
    if (!pending) return; // A timed out/aborted call may still complete upstream.
    this.pending.delete(id);
    clearTimeout(pending.timer);
    if (pending.onAbort) pending.signal.removeEventListener('abort', pending.onAbort);
    if (error) pending.reject(withSent(error, !pending.hello && pending.sent));
    else pending.resolve(result);
  }

  fail(error, closeReply) {
    if (this.closed) return;
    this.closed = true;
    this.ready = false;
    clearTimeout(this.openTimer);
    this.openTimer = null;
    this.signal?.removeEventListener('abort', this.onAbort);
    this.signal = null;
    this.rejectOpen?.(withSent(error, false));
    this.resolveOpen = null;
    this.rejectOpen = null;
    for (const id of this.pending.keys()) this.settle(id, error);
    const request = this.request;
    this.request = null;
    if (request) {
      request.removeListener('error', this.onSocketError);
      request.on('error', NOOP);
      request.destroy();
    }
    const socket = this.socket;
    this.socket = null;
    if (socket) {
      socket.removeListener('data', this.onData);
      socket.removeListener('error', this.onSocketError);
      socket.removeListener('end', this.onDisconnect);
      socket.removeListener('close', this.onDisconnect);
      // Keep a harmless error listener after destroy for already queued errors.
      if (closeReply && !socket.destroyed && socket.writable) {
        try { socket.write(maskedFrame(8, closeReply)); } catch {}
      }
      // A peer need not drain its receive buffer. Closing this control client
      // must release the socket immediately, even if a close reply cannot flush.
      socket.destroy();
    }
    this.frame = null;
    this.header = null;
    this.fragments = [];
    this.fragmentBytes = 0;
    this.fragmentCount = 0;
    this.fragmentOpen = false;
  }

  receive(chunk) {
    // Incremental header/payload copying bounds memory and avoids repeatedly
    // concatenating a large frame when a peer delivers it one byte at a time.
    let offset = 0;
    while (offset < chunk.length && !this.closed) {
      if (!this.frame) {
        const count = Math.min(this.headerNeeded - this.headerBytes, chunk.length - offset);
        chunk.copy(this.header, this.headerBytes, offset, offset + count);
        this.headerBytes += count;
        offset += count;
        if (this.headerBytes < this.headerNeeded) continue;
        if (this.headerNeeded === 2) {
          const lengthTag = this.header[1] & 0x7f;
          this.headerNeeded = lengthTag === 127 ? 10 : lengthTag === 126 ? 4 : 2;
          if (this.headerBytes < this.headerNeeded) continue;
        }
        if (!this.beginFrame()) return;
      }
      const frame = this.frame;
      const count = Math.min(frame.length - frame.bytes, chunk.length - offset);
      chunk.copy(frame.payload, frame.bytes, offset, offset + count);
      frame.bytes += count;
      offset += count;
      if (frame.bytes === frame.length) {
        this.frame = null;
        this.headerBytes = 0;
        this.headerNeeded = 2;
        this.finishFrame(frame);
      }
    }
  }

  beginFrame() {
    const first = this.header[0];
    const opcode = first & 0x0f;
    const final = Boolean(first & 0x80);
    const tag = this.header[1] & 0x7f;
    let length = tag;
    if (tag === 126) length = this.header.readUInt16BE(2);
    if (tag === 127) {
      const bigLength = this.header.readBigUInt64BE(2);
      if (bigLength > BigInt(MAX_MESSAGE_BYTES)) {
        this.fail(rpcError('protocol', 'FluxDown RPC message limit exceeded'));
        return false;
      }
      length = Number(bigLength);
    }
    const control = opcode >= 8;
    if ((first & 0x70) || (this.header[1] & 0x80) || ![0, 1, 8, 9, 10].includes(opcode)
      || (tag === 126 && length < 126) || (tag === 127 && length <= 65535)
      || (control && (!final || length > 125))
      || (!control && ((opcode === 0 && !this.fragmentOpen) || (opcode === 1 && this.fragmentOpen)))) {
      this.fail(rpcError('protocol', 'Invalid FluxDown WebSocket frame'));
      return false;
    }
    if (length > MAX_MESSAGE_BYTES || (!control && this.fragmentBytes + length > MAX_MESSAGE_BYTES)) {
      this.fail(rpcError('protocol', 'FluxDown RPC message limit exceeded'));
      return false;
    }
    this.frame = { opcode, final, length, bytes: 0, payload: Buffer.allocUnsafe(length) };
    return true;
  }

  finishFrame({ opcode, final, payload }) {
    if (opcode === 9) {
      try {
        if (this.socket.writableLength > 2 * MAX_MESSAGE_BYTES) {
          this.fail(rpcError('protocol', 'FluxDown RPC outgoing buffer limit exceeded'));
          return;
        }
        this.socket.write(maskedFrame(10, payload), error => {
          if (error) this.fail(rpcError('transport', 'FluxDown RPC connection failed'));
        });
      } catch { this.fail(rpcError('transport', 'FluxDown RPC connection failed')); }
      return;
    }
    if (opcode === 10) return;
    if (opcode === 8) {
      if (payload.length === 1 || (payload.length >= 2
        && (!validCloseCode(payload.readUInt16BE(0)) || !isUtf8(payload.subarray(2))))) {
        this.fail(rpcError('protocol', 'Invalid FluxDown WebSocket close frame'));
      } else {
        // Official credential-revocation closes are treated as authentication
        // failures; arbitrary peer reasons are deliberately discarded.
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : undefined;
        const revoked = code === 1008 && payload.subarray(2).equals(Buffer.from('credential-revoked'));
        this.fail(rpcError(revoked ? 'auth' : 'transport', 'FluxDown RPC connection closed'), payload);
      }
      return;
    }
    if (opcode === 1 && final) { this.message(payload); return; }
    this.fragmentCount += 1;
    if (this.fragmentCount > MAX_MESSAGE_FRAGMENTS) {
      this.fail(rpcError('protocol', 'FluxDown RPC message fragment limit exceeded'));
      return;
    }
    this.fragmentOpen = !final;
    this.fragmentBytes += payload.length;
    if (payload.length) this.fragments.push(payload);
    if (final) {
      const body = Buffer.concat(this.fragments, this.fragmentBytes);
      this.fragments = [];
      this.fragmentBytes = 0;
      this.fragmentCount = 0;
      this.message(body);
    }
  }

  message(body) {
    let response;
    try {
      if (!isUtf8(body)) throw new Error();
      response = JSON.parse(body.toString('utf8'));
    } catch {
      this.fail(rpcError('protocol', 'Invalid FluxDown RPC message'));
      return;
    }
    if (!response || typeof response !== 'object' || Array.isArray(response) || response.jsonrpc !== '2.0') {
      this.fail(rpcError('protocol', 'Invalid FluxDown RPC response'));
      return;
    }
    const hasId = Object.hasOwn(response, 'id');
    const hasResult = Object.hasOwn(response, 'result');
    const hasError = Object.hasOwn(response, 'error');
    if (!hasId && typeof response.method === 'string' && !hasResult && !hasError) return;
    if (!hasId || hasResult === hasError || response.method !== undefined
      || (typeof response.id !== 'string' && !Number.isSafeInteger(response.id))) {
      this.fail(rpcError('protocol', 'Invalid FluxDown RPC response'));
      return;
    }
    if (!this.pending.has(response.id)) return;
    if (hasError) {
      try { this.settle(response.id, remoteError(response.error)); }
      catch { this.fail(rpcError('protocol', 'Invalid FluxDown RPC error response')); }
    } else this.settle(response.id, null, response.result);
  }
}

/**
 * Authenticated official /rpc session. No reconnects or automatic retries.
 * The opening signal owns the session lifetime; a call signal only stops the
 * local wait. moveStorage continues upstream after cancellation/disconnection.
 */
export async function openFluxdownRpc(config, { signal, timeoutMs } = {}) {
  checkSignal(signal);
  const { url, authorization } = endpoint(config);
  const seconds = Number(config?.timeoutSeconds);
  const defaultTimeout = Number.isFinite(seconds) && seconds > 0
    ? Math.min(seconds * 1000, MAX_TIMEOUT_MS) : 20_000;
  const connection = new RpcConnection(timeoutValue(timeoutMs, defaultTimeout), signal);
  return connection.start(url, authorization);
}
