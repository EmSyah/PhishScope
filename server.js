// PhishScope server: serves the app and adds live lookups. Node 18+, no dependencies.
// Optional API keys (environment variables): VT_API_KEY (VirusTotal), GSB_API_KEY (Google Safe Browsing), URLHAUS_KEY (abuse.ch).
'use strict';
const http = require('http');
const https = require('https');
const dns = require('dns').promises;
const net = require('net');
const fs = require('fs');
const path = require('path');
const A = require('./public/analyzer.js');

const PORT = +process.env.PORT || 3000;
const PUBLIC = path.join(__dirname, 'public');
const TIMEOUT = 6000;
const MAX_HOPS = 6;
const UA = 'Mozilla/5.0 (compatible; PhishScope/1.0; link-safety-check)';

/* ---------- Small helpers ---------- */

const cache = new Map();
function cached(key, ms, fn) {
  const hit = cache.get(key);
  if (hit && hit.t > Date.now()) return hit.v;
  const v = fn().catch(e => { cache.delete(key); throw e; });
  cache.set(key, { t: Date.now() + ms, v });
  if (cache.size > 2000) cache.delete(cache.keys().next().value);
  return v;
}

const hits = new Map();
function rateLimited(ip) {
  const now = Date.now(), w = hits.get(ip) || [];
  const recent = w.filter(t => now - t < 60000);
  recent.push(now); hits.set(ip, recent);
  return recent.length > 30;
}

function withTimeout(p, ms = TIMEOUT) {
  return Promise.race([p, new Promise((_, r) => setTimeout(() => r(new Error('timed out')), ms))]);
}

async function getJSON(url, opts = {}) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(TIMEOUT), headers: { 'user-agent': UA, accept: 'application/json', ...(opts.headers || {}) } });
  if (!res.ok) throw new Error(`${new URL(url).host} answered ${res.status}`);
  return res.json();
}

const settle = p => p.then(v => v, e => ({ error: e.message || String(e) }));

/* ---------- Lookups ---------- */

async function resolveHost(host) {
  if (net.isIP(host)) return { a: net.isIPv4(host) ? [host] : [], aaaa: net.isIPv6(host) ? [host] : [] };
  const [a, aaaa, ns, mx] = await Promise.all([
    dns.resolve4(host).catch(() => []), dns.resolve6(host).catch(() => []),
    dns.resolveNs(A.registeredDomain(host)).catch(() => []), dns.resolveMx(A.registeredDomain(host)).catch(() => []),
  ]);
  if (!a.length && !aaaa.length) throw new Error('The domain does not resolve. It may already be taken down, or never existed.');
  return { a, aaaa, ns, mx: mx.sort((x, y) => x.priority - y.priority).map(m => m.exchange) };
}

function ipInfo(ip) {
  return cached('ip:' + ip, 3600e3, async () => {
    if (A.isPrivateIP(ip)) return { ip, private: true };
    const [geo, ptr] = await Promise.all([
      getJSON(`https://ipwho.is/${encodeURIComponent(ip)}`).catch(e => ({ success: false, message: e.message })),
      dns.reverse(ip).catch(() => []),
    ]);
    if (geo.success === false) return { ip, reverse: ptr[0] || '', error: geo.message || 'Location lookup failed' };
    return {
      ip, reverse: ptr[0] || '', country: geo.country, countryCode: geo.country_code, region: geo.region, city: geo.city,
      lat: geo.latitude, lon: geo.longitude, asn: geo.connection?.asn, org: geo.connection?.org, isp: geo.connection?.isp,
    };
  });
}

function rdap(domain) {
  return cached('rdap:' + domain, 6 * 3600e3, async () => {
    const j = await getJSON(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { accept: 'application/rdap+json' } });
    const ev = a => (j.events || []).find(e => e.eventAction === a)?.eventDate;
    const registrar = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
    const regName = registrar?.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || registrar?.handle || '';
    const created = ev('registration');
    return {
      created, updated: ev('last changed'), expires: ev('expiration'), registrar: regName, status: j.status || [],
      ageDays: created ? Math.floor((Date.now() - Date.parse(created)) / 864e5) : null,
    };
  });
}

// Pin each connection to an IP we checked, so DNS can't be switched to an internal address mid-request.
function safeLookup(host, opts, cb) {
  dns.lookup(host, { all: true }).then(list => {
    const ok = list.filter(x => !A.isPrivateIP(x.address));
    if (!ok.length) return cb(Object.assign(new Error('Blocked: resolves to a private network address'), { code: 'EBLOCKED' }));
    if (opts && opts.all) return cb(null, ok);
    cb(null, ok[0].address, ok[0].family);
  }, cb);
}

function headOnce(url) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol)) return reject(new Error(`Stopped at a ${u.protocol} link`));
    if (net.isIP(u.hostname.replace(/^\[|\]$/g, '')) && A.isPrivateIP(u.hostname.replace(/^\[|\]$/g, ''))) return reject(new Error('Blocked: private network address'));
    const lib = u.protocol === 'https:' ? https : http;
    let peer = '';
    const req = lib.request(u, { method: 'GET', lookup: safeLookup, headers: { 'user-agent': UA, accept: 'text/html' }, timeout: TIMEOUT, rejectUnauthorized: false }, res => {
      const sock = res.socket;
      let tls = null;
      if (sock.getPeerCertificate) {
        const c = sock.getPeerCertificate();
        if (c && c.subject) tls = {
          subject: c.subject.CN, issuer: c.issuer?.O || c.issuer?.CN, validFrom: c.valid_from, validTo: c.valid_to,
          authorized: sock.authorized, error: sock.authorizationError ? String(sock.authorizationError) : '',
          altNames: (c.subjectaltname || '').split(', ').slice(0, 8).map(s => s.replace(/^DNS:/, '')),
        };
      }
      // Read a little of the page to spot login forms, then stop. Nothing is rendered or executed.
      let body = '';
      res.setEncoding('utf8');
      res.on('data', d => { body += d; if (body.length > 200000) res.destroy(); });
      const done = () => resolve({ status: res.statusCode, location: res.headers.location || '', ip: peer, tls, server: res.headers.server || '', type: res.headers['content-type'] || '', body });
      res.on('end', done); res.on('close', done);
    });
    req.on('socket', s => s.on('connect', () => { peer = s.remoteAddress; }));
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', reject);
    req.end();
  });
}

function pageClues(html) {
  if (!html) return null;
  const h = html.slice(0, 200000);
  const title = (h.match(/<title[^>]*>([^<]{0,200})/i) || [])[1]?.trim() || '';
  const forms = (h.match(/<form\b/gi) || []).length;
  const password = /<input[^>]+type=["']?password/i.test(h);
  const cardFields = /(card.?number|cc-?num|cvv|cvc|expir)/i.test(h);
  const actions = [...h.matchAll(/<form[^>]+action=["']([^"']+)/gi)].map(m => m[1]).slice(0, 5);
  const metaRefresh = (h.match(/http-equiv=["']?refresh["']?[^>]+url=([^"'>\s]+)/i) || [])[1] || '';
  const jsRedirect = /(window\.|document\.)?location(\.href)?\s*=\s*["']https?:/i.test(h);
  return { title, forms, password, cardFields, actions, metaRefresh, jsRedirect };
}

async function followRedirects(start) {
  const hops = [];
  let url = start, last = null;
  for (let i = 0; i < MAX_HOPS; i++) {
    let r;
    try { r = await headOnce(url); } catch (e) { hops.push({ url, error: e.message }); break; }
    last = r;
    hops.push({ url, status: r.status, ip: r.ip, server: r.server });
    if (r.status >= 300 && r.status < 400 && r.location) { url = new URL(r.location, url).toString(); continue; }
    const clues = pageClues(/html/i.test(r.type) ? r.body : '');
    if (clues && clues.metaRefresh && i < MAX_HOPS - 1) { hops[hops.length - 1].note = 'page refresh redirect'; url = new URL(clues.metaRefresh, url).toString(); continue; }
    return { hops, final: url, tls: r.tls, page: clues };
  }
  return { hops, final: url, tls: last?.tls || null, page: null };
}

async function reputation(url) {
  const out = {};
  const jobs = [];
  if (process.env.GSB_API_KEY) jobs.push(settle(getJSON(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${process.env.GSB_API_KEY}`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client: { clientId: 'phishscope', clientVersion: '1.0' }, threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url }] } }),
  })).then(j => { out.google = j.error ? j : { listed: !!(j.matches && j.matches.length), threats: (j.matches || []).map(m => m.threatType) }; }));
  if (process.env.VT_API_KEY) {
    const id = Buffer.from(url).toString('base64url');
    jobs.push(settle(getJSON(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { 'x-apikey': process.env.VT_API_KEY } }))
      .then(j => {
        if (j.error) { out.virustotal = /404/.test(j.error) ? { unknown: true } : j; return; }
        const s = j.data?.attributes?.last_analysis_stats || {};
        out.virustotal = { malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, total: Object.values(s).reduce((a, b) => a + b, 0), link: `https://www.virustotal.com/gui/url/${j.data?.id}` };
      }));
  }
  if (process.env.URLHAUS_KEY) jobs.push(settle(getJSON('https://urlhaus-api.abuse.ch/v1/url/', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'auth-key': process.env.URLHAUS_KEY }, body: new URLSearchParams({ url }),
  })).then(j => { out.urlhaus = j.error ? j : { listed: j.query_status === 'ok', threat: j.threat || '', status: j.url_status || '' }; }));
  await Promise.all(jobs);
  return out;
}

async function enrich(rawUrl) {
  const base = A.analyzeUrl(rawUrl);
  if (base.error) throw Object.assign(new Error(base.error), { status: 400 });
  const host = base.host.replace(/^\[|\]$/g, '');
  const [dnsRes, whois, chain, rep] = await Promise.all([
    settle(resolveHost(host)),
    net.isIP(host) ? Promise.resolve(null) : settle(rdap(base.registered)),
    settle(withTimeout(followRedirects(base.url), TIMEOUT * 3)),
    settle(reputation(base.url)),
  ]);
  const ip = dnsRes.a?.[0] || dnsRes.aaaa?.[0];
  const hosting = ip ? await settle(ipInfo(ip)) : null;
  let finalCheck = null;
  if (chain.final && chain.final !== base.url) {
    const f = A.analyzeUrl(chain.final);
    if (!f.error) finalCheck = { url: f.url, registered: f.registered, score: f.score, level: f.level, findings: f.findings };
  }
  return { dns: dnsRes, hosting, whois, redirects: chain, finalCheck, reputation: rep, checkedAt: new Date().toISOString() };
}

/* ---------- HTTP ---------- */

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

function send(res, status, body, type = 'application/json; charset=utf-8') {
  res.writeHead(status, {
    'content-type': type, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'",
  });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let b = '';
    req.on('data', d => { b += d; if (b.length > 64e3) { reject(Object.assign(new Error('Request too large'), { status: 413 })); req.destroy(); } });
    req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch (e) { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); } });
  });
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  try {
    if (u.pathname === '/api/health') return send(res, 200, { ok: true, sources: { google: !!process.env.GSB_API_KEY, virustotal: !!process.env.VT_API_KEY, urlhaus: !!process.env.URLHAUS_KEY } });
    if (u.pathname.startsWith('/api/')) {
      if (req.method !== 'POST') return send(res, 405, { error: 'Use POST' });
      if (rateLimited(req.socket.remoteAddress)) return send(res, 429, { error: 'Too many checks. Wait a minute and try again.' });
      const body = await readBody(req);
      if (u.pathname === '/api/enrich') return send(res, 200, await cached('en:' + body.url, 600e3, () => enrich(String(body.url || ''))));
      if (u.pathname === '/api/ip') {
        const ip = String(body.ip || '').trim();
        if (!net.isIP(ip)) return send(res, 400, { error: 'Not a valid IP address' });
        return send(res, 200, await ipInfo(ip));
      }
      return send(res, 404, { error: 'Not found' });
    }
    const file = path.join(PUBLIC, path.normalize(u.pathname === '/' ? '/index.html' : u.pathname));
    if (!file.startsWith(PUBLIC)) return send(res, 403, 'Forbidden', 'text/plain');
    fs.readFile(file, (err, data) => err ? send(res, 404, 'Not found', 'text/plain') : send(res, 200, data, TYPES[path.extname(file)] || 'application/octet-stream'));
  } catch (e) {
    send(res, e.status || 500, { error: e.message || 'Something went wrong' });
  }
});

if (require.main === module) server.listen(PORT, () => console.log(`PhishScope running on http://localhost:${PORT}`));
module.exports = { server, enrich, ipInfo };
