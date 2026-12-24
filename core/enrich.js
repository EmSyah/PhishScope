// PhishScope live lookups, shared by the Node server (server.js) and Cloudflare Pages Functions (functions/).
// The platform passes in `deps` for the parts that differ: DNS resolution and fetching one hop of a link.
import '../public/analyzer.js';

export const A = globalThis.PhishScope;
export const UA_MOBILE = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
export const UA_TOOL = 'PhishScope/2.0 (+link safety checker)';
export const TIMEOUT = 7000;
const MAX_HOPS = 6;
export const MAX_BODY = 300000;

const settle = p => Promise.resolve(p).then(v => v, e => ({ error: errText(e) }));
const FRIENDLY = [[/EBLOCKED|private network/i, 'Blocked: private network address'], [/ENOTFOUND|EAI_AGAIN|lookup address/i, 'Domain not found'],
  [/ECONNREFUSED/i, 'Connection refused'], [/ECONNRESET|socket hang up/i, 'Connection dropped'], [/timed? ?out|TimeoutError|aborted/i, 'Timed out'],
  [/CERT|SSL|TLS/i, 'Security certificate problem'], [/fetch failed|Network connection failed/i, 'Could not connect']];
export const errText = e => {
  const raw = (e && (e.code ? e.code + ' ' : '') + (e.message || '')) || String(e);
  const hit = FRIENDLY.find(([re]) => re.test(raw));
  return hit ? hit[1] : String((e && e.message) || e).slice(0, 120);
};
export const isIP = h => A.isIPv4(h) || A.isIPv6(h);
const hostOf = u => { try { return new URL(u).hostname.toLowerCase().replace(/^\[|\]$/g, ''); } catch (e) { return ''; } };

export async function getJSON(url, opts = {}) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(opts.timeout || TIMEOUT), headers: { 'user-agent': UA_TOOL, accept: 'application/json', ...(opts.headers || {}) } });
  if (!res.ok) throw new Error(`${new URL(url).host} answered ${res.status}`);
  return res.json();
}

/* ---------- DNS ---------- */

async function resolveHost(host, deps) {
  if (isIP(host)) return { a: A.isIPv4(host) ? [host] : [], aaaa: A.isIPv4(host) ? [] : [host], ns: [], mx: [] };
  const reg = A.registeredDomain(host);
  let failures = 0;
  const r = (n, t, count) => deps.resolve(n, t).catch(e => { if (count && !/ENOTFOUND|ENODATA|NXDOMAIN|nodata/i.test((e && e.code) || '')) failures++; return []; });
  const [a, aaaa, ns, mx] = await Promise.all([r(host, 'A', true), r(host, 'AAAA', true), r(reg, 'NS'), r(reg, 'MX')]);
  // "nodns" only when the lookups worked and found nothing; a failed lookup is not evidence against the site.
  if (!a.length && !aaaa.length) throw new Error(failures === 2 ? 'DNS lookup failed' : 'nodns');
  return { a, aaaa, ns: ns.slice(0, 4), mx: mx.slice(0, 4) };
}

/* ---------- RDAP (who owns the domain and the IP block) ---------- */

function vcard(entity) {
  const v = (entity && entity.vcardArray && entity.vcardArray[1]) || [];
  const get = k => v.find(x => x[0] === k);
  const adr = get('adr');
  let address = '';
  if (adr) {
    if (adr[1] && adr[1].label) address = String(adr[1].label).replace(/\s*\n\s*/g, ', ');
    else if (Array.isArray(adr[3])) address = adr[3].flat().filter(Boolean).join(', ');
  }
  const email = get('email');
  const country = adr && Array.isArray(adr[3]) ? adr[3][6] : '';
  return { name: (get('fn') || [])[3] || '', org: (get('org') || [])[3] || '', email: email ? email[3] : '', address, country: typeof country === 'string' ? country : '' };
}

function findEntity(entities, role, depth = 0) {
  for (const e of entities || []) {
    if ((e.roles || []).includes(role)) return e;
    if (depth < 3) { const inner = findEntity(e.entities, role, depth + 1); if (inner) return inner; }
  }
  return null;
}

const redactedRe = /redact|privacy|private|withheld|not disclosed|data protected|gdpr|statutory masking|contact privacy/i;

export async function rdapDomain(domain) {
  const j = await getJSON(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { accept: 'application/rdap+json' } });
  const ev = a => ((j.events || []).find(e => e.eventAction === a) || {}).eventDate;
  const registrarE = findEntity(j.entities, 'registrar');
  const registrar = vcard(registrarE);
  const abuse = vcard(findEntity(registrarE ? registrarE.entities : [], 'abuse') || findEntity(j.entities, 'abuse'));
  const regE = vcard(findEntity(j.entities, 'registrant'));
  const regText = [regE.name, regE.org, regE.address].join(' ');
  const created = ev('registration');
  return {
    created, expires: ev('expiration'), status: (j.status || []).slice(0, 4),
    ageDays: created ? Math.floor((Date.now() - Date.parse(created)) / 864e5) : null,
    registrar: registrar.name || (registrarE && registrarE.handle) || '', registrarAbuse: abuse.email || '',
    registrant: { org: redactedRe.test(regText) ? '' : (regE.org || regE.name), country: regE.country || '', redacted: !regText.trim() || redactedRe.test(regText) },
  };
}

export async function rdapIp(ip) {
  const j = await getJSON(`https://rdap.org/ip/${encodeURIComponent(ip)}`, { headers: { accept: 'application/rdap+json' } });
  const owner = vcard(findEntity(j.entities, 'registrant') || findEntity(j.entities, 'administrative') || findEntity(j.entities, 'technical'));
  const abuse = vcard(findEntity(j.entities, 'abuse'));
  return {
    netName: j.name || '', range: j.startAddress && j.endAddress ? `${j.startAddress} – ${j.endAddress}` : (j.handle || ''),
    org: owner.org || owner.name || '', address: owner.address || '', country: j.country || owner.country || '', abuse: abuse.email || '',
  };
}

/* ---------- Where an IP is ---------- */

// Services that sit in front of a site and hide where it is really hosted: their location is not the site's.
const CDN_ASNS = { 13335: 'Cloudflare', 209242: 'Cloudflare', 20940: 'Akamai', 16625: 'Akamai', 54113: 'Fastly', 19551: 'Imperva', 57724: 'DDoS-Guard', 30148: 'Sucuri' };
const CDN_NAMES = /\b(cloudflare|akamai|fastly|cloudfront|incapsula|imperva|ddos-guard|sucuri|stackpath)\b/i;
export function cdnOf(asn, ...names) {
  if (CDN_ASNS[asn]) return CDN_ASNS[asn];
  const m = names.join(' ').match(CDN_NAMES);
  return m ? (m[1].toLowerCase() === 'cloudfront' ? 'Amazon CloudFront' : m[1][0].toUpperCase() + m[1].slice(1).toLowerCase()) : '';
}

// Location in ipwho.is's shape. With IPINFO_TOKEN set, ipinfo answers first: its full API (city, region,
// coordinates) and else its Lite API (country and network only); ipwho.is is the fallback.
// shortcut: remembered per server process, so after upgrading from Lite restart the Node server (Cloudflare recycles on its own).
let ipinfoLiteOnly = false;
async function locate(ip, env) {
  const t = env && env.IPINFO_TOKEN, q = encodeURIComponent(ip);
  if (t) {
    const asnOf = v => +(String(v || '').match(/^AS(\d+)/i) || [])[1] || undefined;
    if (!ipinfoLiteOnly) try {
      const j = await getJSON(`https://ipinfo.io/${q}/json?token=${encodeURIComponent(t)}`, { timeout: 3000 });
      const [lat, lon] = String(j.loc || '').split(',').map(Number);
      return { success: true, country: j.country || '', country_code: j.country || '', region: j.region || '', city: j.city || '',
        latitude: j.loc ? lat : undefined, longitude: j.loc ? lon : undefined, hostname: j.hostname || '',
        connection: { asn: asnOf(j.org), org: String(j.org || '').replace(/^AS\d+\s*/i, '') } };
    } catch (e) { if (/answered 40[13]/.test(e.message)) ipinfoLiteOnly = true; /* a Lite-only token: use Lite from now on */ }
    try {
      const j = await getJSON(`https://api.ipinfo.io/lite/${q}?token=${encodeURIComponent(t)}`, { timeout: 3000 });
      return { success: true, country: j.country || '', country_code: j.country_code || '', connection: { asn: asnOf(j.asn), org: j.as_name || '' } };
    } catch (e) { /* fall back to ipwho.is */ }
  }
  return getJSON(`https://ipwho.is/${q}`).catch(e => ({ success: false, message: errText(e) }));
}

export async function ipInfo(ip, deps, env = {}) {
  if (A.isPrivateIP(ip)) return { ip, private: true };
  const ptr = A.isIPv4(ip) ? ip.split('.').reverse().join('.') + '.in-addr.arpa' : null;
  const [geo, rev, net] = await Promise.all([
    locate(ip, env),
    ptr ? deps.resolve(ptr, 'PTR').catch(() => []) : Promise.resolve([]),
    settle(rdapIp(ip)),
  ]);
  const asn = geo.connection && geo.connection.asn;
  const out = { ip, reverse: rev[0] || geo.hostname || '', net: net.error ? null : net,
    cdn: cdnOf(asn, geo.connection && geo.connection.org, geo.connection && geo.connection.isp, net.org, net.netName) };
  if (geo.success === false) return { ...out, error: geo.message || 'Location lookup failed' };
  return {
    ...out, country: geo.country || '', countryCode: geo.country_code || '', region: geo.region || '', city: geo.city || '',
    lat: geo.latitude, lon: geo.longitude, asn, org: geo.connection && geo.connection.org, isp: geo.connection && geo.connection.isp,
  };
}

/* ---------- What the page does ---------- */

const DL_TYPES = /application\/(vnd\.android\.package-archive|octet-stream|zip|x-zip|x-rar|x-7z|x-msdownload|x-msdos-program|x-msi|java-archive|x-apple-diskimage|x-iso9660|vnd\.microsoft\.portable-executable|x-sh|x-bat|hta)/i;

export function inspectDownload(contentType, disposition, url) {
  const name = ((disposition || '').match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i) || [])[1] || '';
  const ext = ((name || new URL(url).pathname).match(/\.([a-z0-9]{1,5})$/i) || [])[1] || '';
  const attach = /attachment/i.test(disposition || '');
  if (!attach && !DL_TYPES.test(contentType || '')) return null;
  const apk = /android\.package-archive/i.test(contentType || '') || /^apk$/i.test(ext);
  return { filename: decodeURIComponent(name).slice(0, 120), type: (contentType || '').split(';')[0].slice(0, 80), apk };
}

export function pageClues(html, pageUrl) {
  if (!html) return null;
  const h = html.slice(0, MAX_BODY);
  const pageReg = A.registeredDomain(hostOf(pageUrl));
  const title = decodeEntities(((h.match(/<title[^>]*>([\s\S]{0,300}?)<\/title>/i) || [])[1] || '').replace(/\s+/g, ' ').trim()).slice(0, 200);
  const inputs = (h.match(/<input\b[^>]*>/gi) || []).slice(0, 300);
  const attrs = inputs.map(t => t.toLowerCase());
  const any = re => attrs.some(a => re.test(a));
  const password = any(/type\s*=\s*["']?password/);
  const card = any(/(cc-?(number|num|csc|exp)|card.?(number|no|num)|cardnumber|\bcvv|\bcvc|security.?code|expir)/);
  const otp = any(/(one-time-code|\botp\b|\btac\b|otp[_-]?code|tac[_-]?code|kod.?(tac|otp|pengesahan)|verification.?code|sms.?code|\bpin\b)/);
  const ic = any(/(mykad|nric|\bic.?(no|num|number)\b|no.?kp|kad.?pengenalan|identity.?(no|number)|\bnik\b|tc.?kimlik|ssn|national.?id)/);
  const phone = any(/type\s*=\s*["']?tel|name\s*=\s*["']?(phone|mobile|telefon|nombor|hp|msisdn)/);
  let externalForm = '';
  for (const m of h.matchAll(/<form\b[^>]*\baction\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const to = new URL(m[1], pageUrl);
      if (/^https?:$/.test(to.protocol) && A.registeredDomain(to.hostname) !== pageReg) { externalForm = to.hostname; break; }
    } catch (e) { /* ignore bad action */ }
  }
  const telegram = /api\.telegram\.org\/bot|t\.me\/[a-z0-9_]{3,}bot\b/i.test(h);
  const metaRefresh = ((h.match(/http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"'>\s]+)/i) || [])[1] || '').slice(0, 500);
  const jsRedirect = /(window|document|top)\.location(\.href)?\s*=\s*["'`]https?:|location\.replace\(\s*["'`]https?:/i.test(h);
  // A brand or government body named in the title of a page that does not belong to it.
  const tl = title.toLowerCase().replace(/\s+/g, '');
  let titleBrand = '';
  for (const [brand, domains] of Object.entries(A.BRANDS)) {
    if (brand.length >= 4 && tl.includes(brand) && !domains.some(d => pageReg === d || A.registeredDomain(d) === pageReg)) { titleBrand = brand; break; }
  }
  if (!titleBrand) {
    for (const [suffix, names] of Object.entries(A.GOV_SCHEMES)) {
      const n = names.find(x => x.length >= 3 && new RegExp(`(^|[^a-z])${x}([^a-z]|$)`, 'i').test(title));
      if (n && !pageReg.endsWith('.' + suffix) && !(suffix === 'gov' && /\.gov$/.test(pageReg))) { titleBrand = n.toUpperCase(); break; }
    }
  }
  return { title, titleBrand, forms: (h.match(/<form\b/gi) || []).length, password, card, otp, ic, phone, externalForm, telegram, metaRefresh, jsRedirect };
}

function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (m, c) => {
    const k = c.toLowerCase();
    if (k[0] === '#') { const n = k[1] === 'x' ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10); return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : ''; }
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }[k];
  });
}

/* ---------- Following the link ---------- */

async function followRedirects(start, deps) {
  const hops = [];
  let url = start;
  const seen = new Set();
  for (let i = 0; i < MAX_HOPS; i++) {
    if (seen.has(url)) { hops.push({ url, error: 'Redirect loop' }); break; }
    seen.add(url);
    let u;
    try { u = new URL(url); } catch (e) { hops.push({ url, error: 'Bad redirect address' }); break; }
    if (!/^https?:$/.test(u.protocol)) { hops.push({ url, error: `Stopped at a ${u.protocol} link` }); break; }
    const h = u.hostname.replace(/^\[|\]$/g, '');
    if (isIP(h) && A.isPrivateIP(h)) { hops.push({ url, error: 'Blocked: private network address' }); break; }
    let r;
    try { r = await deps.fetchHop(url); } catch (e) { hops.push({ url, error: errText(e) }); break; }
    hops.push({ url, status: r.status, ip: r.ip || '', server: (r.server || '').slice(0, 60) });
    if (r.status >= 300 && r.status < 400 && r.location) { url = new URL(r.location, url).toString(); continue; }
    const download = inspectDownload(r.contentType, r.disposition, url);
    const page = !download && /html|xml|text\/plain/i.test(r.contentType || '') ? pageClues(r.text, url) : null;
    if (page && page.metaRefresh && i < MAX_HOPS - 1) {
      hops[hops.length - 1].note = 'refresh';
      try { url = new URL(page.metaRefresh, url).toString(); continue; } catch (e) { /* stay */ }
    }
    return { hops, final: url, tls: r.tls || null, page, download };
  }
  return { hops, final: url, tls: null, page: null, download: null };
}

/* ---------- Blocklists ---------- */

async function reputation(url, env) {
  const out = {}, jobs = [];
  if (env.GSB_API_KEY) jobs.push(settle(getJSON(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(env.GSB_API_KEY)}`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client: { clientId: 'phishscope', clientVersion: '2.0' }, threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url }] } }),
  })).then(j => { out.google = j.error ? j : { listed: !!(j.matches && j.matches.length), threats: (j.matches || []).map(m => m.threatType) }; }));
  if (env.VT_API_KEY) {
    const id = btoa(unescape(encodeURIComponent(url))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    jobs.push(settle(getJSON(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { 'x-apikey': env.VT_API_KEY } })).then(j => {
      if (j.error) { out.virustotal = /404/.test(j.error) ? { unknown: true } : j; return; }
      const s = (j.data && j.data.attributes && j.data.attributes.last_analysis_stats) || {};
      out.virustotal = { malicious: s.malicious || 0, suspicious: s.suspicious || 0, total: Object.values(s).reduce((a, b) => a + b, 0) };
    }));
  }
  if (env.URLHAUS_KEY) jobs.push(settle(getJSON('https://urlhaus-api.abuse.ch/v1/url/', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'auth-key': env.URLHAUS_KEY }, body: new URLSearchParams({ url }).toString(),
  })).then(j => { out.urlhaus = j.error ? j : { listed: j.query_status === 'ok', threat: j.threat || '', status: j.url_status || '' }; }));
  await Promise.all(jobs);
  return out;
}

/* ---------- Everything together ---------- */

export async function enrich(rawUrl, env, deps) {
  const base = A.analyzeUrl(String(rawUrl || '').slice(0, 4096));
  if (base.error) throw Object.assign(new Error(base.error), { status: 400 });
  if (!/^https?$/.test(base.scheme)) return { skipped: true };
  const host = base.host.replace(/^\[|\]$/g, '');
  const [dnsRes, whois, chain, rep] = await Promise.all([
    settle(resolveHost(host, deps)),
    isIP(host) ? Promise.resolve(null) : settle(rdapDomain(base.registered)),
    settle(followRedirects(base.url, deps)),
    settle(reputation(base.url, env)),
  ]);
  const ip = (dnsRes.a && dnsRes.a[0]) || (dnsRes.aaaa && dnsRes.aaaa[0]);
  const finalHost = chain.final ? hostOf(chain.final) : host;
  const moved = finalHost && A.registeredDomain(finalHost) !== base.registered;
  const [hosting, finalHosting, finalWhois] = await Promise.all([
    ip ? settle(ipInfo(ip, deps, env)) : null,
    moved ? settle((async () => { const d = await resolveHost(finalHost, deps); const fip = d.a[0] || d.aaaa[0]; return fip ? ipInfo(fip, deps, env) : null; })()) : null,
    moved && !isIP(finalHost) ? settle(rdapDomain(A.registeredDomain(finalHost))) : null,
  ]);
  let finalCheck = null;
  if (chain.final && chain.final !== base.url) {
    const f = A.analyzeUrl(chain.final);
    if (!f.error) finalCheck = { url: f.url, registered: f.registered, score: f.score, level: f.level, findings: f.findings };
  }
  return {
    dns: dnsRes, hosting, whois, redirects: chain, finalCheck, reputation: rep,
    final: moved ? { host: finalHost, registered: A.registeredDomain(finalHost), hosting: finalHosting, whois: finalWhois } : null,
    checkedAt: new Date().toISOString(),
  };
}

/* ---------- Small shared helpers for both platforms ---------- */

export function makeLimiter(perMinute) {
  const hits = new Map();
  return key => {
    const now = Date.now();
    const recent = (hits.get(key) || []).filter(t => now - t < 60000);
    recent.push(now);
    hits.set(key, recent);
    if (hits.size > 5000) hits.delete(hits.keys().next().value);
    return recent.length > perMinute;
  };
}

export function validIp(ip) {
  return A.isIPv4(ip) || (/^[0-9a-f:]{2,39}$/i.test(ip) && ip.includes(':') && ip.split('::').length <= 2);
}
