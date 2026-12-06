import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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
  fs.writeFileSync(filename, content, { mode: 0o600 });
  try { fs.chmodSync(filename, 0o600); } catch {}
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
      parent_folder_path: cfg.saveDir || '/downloads',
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
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const persist = options.persistConfig || (async () => {});

  async function fluxdown(pathname, init = {}) {
    if (!cfg.fluxdownBaseUrl || !cfg.fluxdownToken) {
      throw Object.assign(new Error('FluxDown 地址和访问令牌尚未配置'), { statusCode: 503 });
    }
    const base = cleanBaseUrl(cfg.fluxdownBaseUrl);
    const url = new URL(`${base}${pathname.startsWith('/') ? pathname : `/${pathname}`}`);
    const response = await fetchImpl(url, {
      ...init,
      signal: AbortSignal.timeout(Math.max(1000, Number(cfg.timeoutSeconds || 20) * 1000)),
      headers: {
        authorization: `Bearer ${cfg.fluxdownToken}`,
        accept: 'application/json',
        ...(init.body ? { 'content-type': 'application/json' } : {}),
        ...(init.headers || {}),
      },
    });
    const text = await response.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; }
    catch { throw Object.assign(new Error(`FluxDown returned non-JSON data (HTTP ${response.status}); check the API address`), { statusCode: 502 }); }
    if (!response.ok) {
      const message = String(data?.message ?? data?.error ?? `FluxDown returned HTTP ${response.status}`);
      throw Object.assign(new Error(message), { statusCode: response.status >= 400 && response.status < 600 ? response.status : 502 });
    }
    return data;
  }

  async function listTasks() {
    const result = await fluxdown('/api/v1/tasks');
    return getFluxTaskList(result);
  }

  async function createTask(body) {
    const params = body?.params || {};
    const { url } = validateDownloadUrl(params.url ?? body?.url);

    const requestedDirectory = String(body?.parent_folder_id ?? params.parent_folder_id ?? '');
    if (requestedDirectory && requestedDirectory !== cfg.directoryId) {
      throw Object.assign(new Error('unknown FluxDown destination directory; select the bridge download folder again'), { statusCode: 400 });
    }
    const request = { url, segments: Math.max(1, Math.min(64, n(cfg.segments, 8))) };
    const fileName = String(body?.file_name ?? body?.name ?? params.fileName ?? '').trim();
    if (fileName) request.fileName = fileName;
    const saveDir = String(cfg.saveDir || '').trim();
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

    const result = await fluxdown('/api/v1/tasks', { method: 'POST', body: JSON.stringify(request) });
    const id = String(result?.taskId ?? result?.id ?? result?.task?.id ?? '');
    if (!id) throw Object.assign(new Error('FluxDown created a task but returned no taskId'), { statusCode: 502 });
    return {
      kind: 'drive#task',
      id,
      type: 'user#download-url',
      name: fileName || url,
      file_name: fileName || url,
      file_size: String(body?.file_size ?? '0'),
      phase: 'PHASE_TYPE_PENDING',
      params: { ...params, url, target: cfg.deviceTarget, parent_folder_id: cfg.directoryId },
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
      sendJson(res, 200, { ok: true, name: 'fluxdown-thunder-bridge', version: '0.1.0-7' });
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
          const realPath = cfg.saveDir || '/downloads';
          sendJson(res, 200, [{ Id: cfg.directoryId, RealPath: realPath, FileName: path.basename(realPath) || 'downloads', Kind: 'drive#folder' }]);
          return;
        }
        if (localPath === '/device/v1/get_config' && req.method === 'GET') {
          sendJson(res, 200, { target: cfg.deviceTarget, user: { target: cfg.deviceTarget }, device: { id: cfg.deviceTarget, name: 'FluxDown' } });
          return;
        }
        if (localPath === '/drive/v1/files' && req.method === 'GET') {
          const parentId = parsed.searchParams.get('parent_id') || '';
          const files = parentId && parentId !== '*' ? [] : [{
            id: cfg.directoryId,
            name: path.basename(cfg.saveDir || '/downloads') || 'downloads',
            kind: 'drive#folder',
            parent_id: '',
            phase: 'PHASE_TYPE_COMPLETE',
            size: '0',
            params: { RealPath: cfg.saveDir || '/downloads', is_write: 'true' },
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
          const task = await createTask(body);
          sendJson(res, 200, { HttpStatus: 0, task });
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

  const adminHtml = String.raw`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FluxDown 迅雷兼容桥</title>
<style>body{font:15px system-ui,sans-serif;max-width:760px;margin:30px auto;padding:0 16px;color:#172033}label{display:block;margin:14px 0 5px;font-weight:600}input,textarea{box-sizing:border-box;width:100%;padding:10px;border:1px solid #bbc4d1;border-radius:6px}button{margin-top:14px;padding:10px 16px;border:0;border-radius:6px;background:#2563eb;color:#fff;font-weight:700}small{color:#526175}.box{padding:16px;background:#f2f6fb;border-radius:10px}.state{margin:12px 0;white-space:pre-wrap}</style>
<h1>FluxDown 迅雷兼容桥</h1><p>DB Online 的迅雷 API 请求会被转换为 FluxDown 管理 API 请求。API 端口：2346。</p>
<div class="box"><label>管理令牌（安装时设置的值）</label><input id="adm" type="password" autocomplete="off"><button type="button" onclick="loadCfg()">载入配置</button><button type="button" onclick="testConnection()">测试 FluxDown 连接</button><div id="state" class="state"></div></div>
<form id="form"><label>FluxDown HTTP API 地址</label><input id="base" placeholder="http://192.168.1.2:17800" required><label>FluxDown 访问令牌</label><input id="token" type="password" autocomplete="new-password" placeholder="留空则保持已保存的值"><small>访问令牌仅保存在此 FPK 的私有配置文件中，不会返回给浏览器或资源站。</small><label>下载保存目录（FluxDown 所在主机上的路径）</label><input id="dir" placeholder="例如 /vol1/Downloads"><label>分段数（1–64）</label><input id="segments" type="number" min="1" max="64" value="8"><label>允许调用的来源网段（每行一条 CIDR）</label><textarea id="cidrs" rows="5"></textarea><small>默认允许局域网和 Docker 私有网段。部署后建议收紧到 DB Online 容器所在网段。</small><button type="submit">保存配置</button></form>
<script>
const $=id=>document.getElementById(id);const stored=localStorage.getItem('bridgeAdminToken');if(stored)$('adm').value=stored;
async function loadCfg(){const t=$('adm').value.trim();if(!t){$('state').textContent='请输入管理令牌';return}const r=await fetch('/admin/api/config',{headers:{'x-bridge-admin':t}});const d=await r.json();if(!r.ok){$('state').textContent=d.error||'读取失败';return}localStorage.setItem('bridgeAdminToken',t);$('base').value=d.fluxdownBaseUrl||'';$('dir').value=d.saveDir||'';$('segments').value=d.segments||8;$('cidrs').value=(d.trustedCidrs||[]).join('\n');$('token').placeholder=d.fluxdownTokenConfigured?'已保存；留空可保持不变':'请粘贴 FluxDown token';$('state').textContent='配置已载入；FluxDown token '+(d.fluxdownTokenConfigured?'已保存':'尚未配置')}
document.querySelector('#form').addEventListener('submit',async e=>{e.preventDefault();const t=$('adm').value.trim();const r=await fetch('/admin/api/config',{method:'POST',headers:{'content-type':'application/json','x-bridge-admin':t},body:JSON.stringify({fluxdownBaseUrl:$('base').value.trim(),fluxdownToken:$('token').value,saveDir:$('dir').value.trim(),segments:Number($('segments').value),trustedCidrs:$('cidrs').value.split(/\n|,/).map(x=>x.trim()).filter(Boolean)})});const d=await r.json();$('state').textContent=r.ok?'保存成功；如改了监听参数请重启应用':(d.error||'保存失败');if(r.ok){$('token').value='';await loadCfg()}});
async function testConnection(){const t=$('adm').value.trim();const r=await fetch('/admin/api/test',{method:'POST',headers:{'x-bridge-admin':t}});const d=await r.json();$('state').textContent=r.ok?('连接成功：'+(d.name||'FluxDown')+' '+(d.version||'')):('连接失败：'+(d.error||'未知错误'))}
</script></html>`;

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
        segments: cfg.segments,
        trustedCidrs: cfg.trustedCidrs,
      });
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
          const next = { ...cfg };
          if (body.fluxdownBaseUrl !== undefined) next.fluxdownBaseUrl = body.fluxdownBaseUrl ? cleanBaseUrl(body.fluxdownBaseUrl) : '';
          if (typeof body.fluxdownToken === 'string' && body.fluxdownToken.trim()) next.fluxdownToken = body.fluxdownToken.trim();
          if (body.saveDir !== undefined) next.saveDir = String(body.saveDir || '').trim();
          if (body.segments !== undefined) next.segments = Math.max(1, Math.min(64, n(body.segments, 8)));
          if (Array.isArray(body.trustedCidrs) && body.trustedCidrs.length) next.trustedCidrs = body.trustedCidrs.map(String);
          await persist(next);
          cfg = next;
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
    getConfig: () => ({ ...cfg }),
    async setConfig(next) { await persist(next); cfg = { ...next }; },
  };
}

async function main() {
  const configFile = configPath();
  const adminTokenFile = process.env.BRIDGE_ADMIN_TOKEN_FILE || path.join(path.dirname(configFile), 'admin-token.txt');
  const initial = loadOrCreateConfig(configFile, adminTokenFile);
  const bridge = createBridge(initial, {
    persistConfig: async next => writePrivateFile(configFile, `${JSON.stringify(next, null, 2)}\n`),
  });
  const apiPort = Number(initial.apiPort) || 2346;
  const adminPort = Number(initial.adminPort) || 2347;
  bridge.apiServer.listen(apiPort, initial.apiListen || '0.0.0.0', () => {
    console.log(`Thunder compatibility API listening on ${initial.apiListen || '0.0.0.0'}:${apiPort}`);
  });
  bridge.adminServer.listen(adminPort, initial.adminListen || '0.0.0.0', () => {
    console.log(`Local admin listening on ${initial.adminListen || '0.0.0.0'}:${adminPort}`);
    console.log(`Admin token is stored in ${adminTokenFile}; secrets are not logged.`);
  });
  const stop = () => { bridge.apiServer.close(); bridge.adminServer.close(); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  main().catch(error => { console.error(`startup failed: ${error.message}`); process.exitCode = 1; });
}
