// PhishScope for your own computer or server. Node 18+, no packages needed:  node server.js
// Optional blocklist keys as environment variables: GSB_API_KEY, VT_API_KEY, URLHAUS_KEY.  PORT sets the port (default 3000).
import http from 'node:http';
import https from 'node:https';
import { promises as dns } from 'node:dns';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { A, enrich, ipInfo, makeLimiter, validIp, UA_MOBILE, TIMEOUT, MAX_BODY, errText } from './core/enrich.js';

const PORT = +process.env.PORT || 3000;
const PUBLIC = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const limited = makeLimiter(30);

/* ---------- Platform pieces for the shared engine ---------- */

const resolvers = { A: 'resolve4', AAAA: 'resolve6', NS: 'resolveNs', MX: 'resolveMx', PTR: 'resolvePtr' };
async function resolve(name, type) {
  const r = await dns[resolvers[type]](name);
  return type === 'MX' ? r.sort((a, b) => a.priority - b.priority).map(m => m.exchange) : r;
}

// Every connection is pinned to an address we have checked, so DNS can't be switched to an internal one mid-request.
function safeLookup(host, opts, cb) {
  dns.lookup(host, { all: true }).then(list => {
    const ok = list.filter(x => !A.isPrivateIP(x.address));
    if (!ok.length) return cb(Object.assign(new Error('Blocked: private network address'), { code: 'EBLOCKED' }));
    if (opts && opts.all) return cb(null, ok);
    cb(null, ok[0].address, ok[0].family);
  }, cb);
}

function fetchHop(url) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === 'https:' ? https : http;
    let peer = '';
    const req = lib.request(u, {
      method: 'GET', lookup: safeLookup, timeout: TIMEOUT, rejectUnauthorized: false,
      headers: { 'user-agent': UA_MOBILE, accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'accept-language': 'en-MY,ms;q=0.9,en;q=0.8' },
    }, res => {
      const sock = res.socket;
      let tls = null;
      if (sock.getPeerCertificate) {
        const c = sock.getPeerCertificate();
        if (c && c.subject) tls = {
          subject: c.subject.CN, issuer: (c.issuer && (c.issuer.O || c.issuer.CN)) || '', validFrom: c.valid_from, validTo: c.valid_to,
          authorized: sock.authorized, error: sock.authorizationError ? String(sock.authorizationError) : '',
        };
      }
      const type = res.headers['content-type'] || '';
      const disposition = res.headers['content-disposition'] || '';
      const base = { status: res.statusCode, location: res.headers.location || '', contentType: type, disposition, server: res.headers.server || '', ip: peer, tls };
      // Only HTML is read, and only the first part. Downloads are never saved.
      if (!/html|xml|text\/plain/i.test(type) || /attachment/i.test(disposition) || (res.statusCode >= 300 && res.statusCode < 400)) { res.destroy(); return resolve({ ...base, text: '' }); }
      let body = '';
      res.setEncoding('utf8');
      res.on('data', d => { body += d; if (body.length > MAX_BODY) res.destroy(); });
      const done = () => resolve({ ...base, text: body });
      res.on('end', done); res.on('close', done);
    });
    req.on('socket', s => s.on('connect', () => { peer = s.remoteAddress || ''; }));
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', reject);
    req.end();
  });
}

const deps = { resolve, fetchHop };

/* ---------- HTTP ---------- */

const cache = new Map();
function cached(key, ms, fn) {
  const hit = cache.get(key);
  if (hit && hit.t > Date.now()) return hit.v;
  const v = fn();
  v.catch(() => cache.delete(key));
  cache.set(key, { t: Date.now() + ms, v });
  if (cache.size > 2000) cache.delete(cache.keys().next().value);
  return v;
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };
const SECURITY = {
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

function send(res, status, body, type = 'application/json; charset=utf-8', extra = {}) {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...SECURITY, ...extra });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let b = '';
    req.setEncoding('utf8');
    req.on('data', d => { b += d; if (b.length > 64e3) { reject(Object.assign(new Error('Request too large'), { status: 413 })); req.destroy(); } });
    req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch (e) { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); } });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  let u;
  try { u = new URL(req.url, 'http://localhost'); } catch (e) { return send(res, 400, { error: 'Bad request' }); }
  try {
    if (u.pathname === '/api/health') return send(res, 200, { ok: true, sources: { google: !!process.env.GSB_API_KEY, virustotal: !!process.env.VT_API_KEY, urlhaus: !!process.env.URLHAUS_KEY } });
    if (u.pathname.startsWith('/api/')) {
      if (req.method !== 'POST') return send(res, 405, { error: 'Use POST' }, undefined, { allow: 'POST' });
      if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Send JSON' });
      if (limited(req.socket.remoteAddress || '')) return send(res, 429, { error: 'Too many checks. Wait a minute and try again.' }, undefined, { 'retry-after': '60' });
      const body = await readBody(req);
      if (u.pathname === '/api/enrich') {
        const url = String(body.url || '').slice(0, 4096);
        return send(res, 200, await cached('en:' + url, 600e3, () => enrich(url, process.env, deps)));
      }
      if (u.pathname === '/api/ip') {
        const ip = String(body.ip || '').trim();
        if (!validIp(ip)) return send(res, 400, { error: 'Not a valid IP address' });
        return send(res, 200, await cached('ip:' + ip, 3600e3, () => ipInfo(ip, deps, process.env)));
      }
      return send(res, 404, { error: 'Not found' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method not allowed', 'text/plain; charset=utf-8');
    const rel = decodeURIComponent(u.pathname === '/' ? '/index.html' : u.pathname);
    const file = path.join(PUBLIC, path.normalize(rel));
    if (!file.startsWith(PUBLIC + path.sep) || path.basename(file).startsWith('.') || path.basename(file) === '_headers') return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
    const data = await fs.readFile(file).catch(() => null);
    if (!data) return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
    send(res, 200, data, TYPES[path.extname(file)] || 'application/octet-stream', { 'cache-control': 'no-cache' });
  } catch (e) {
    send(res, e.status || 500, { error: e.status ? errText(e) : 'Something went wrong' });
  }
});

server.listen(PORT, () => console.log(`PhishScope running on http://localhost:${PORT}`));
