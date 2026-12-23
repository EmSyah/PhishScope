// Shared lookup code for Cloudflare Pages Functions (the online version of server.js).
import '../public/analyzer.js';
export const A = globalThis.PhishScope;

const UA = 'Mozilla/5.0 (compatible; PhishScope/1.0; link-safety-check)';
const TIMEOUT = 6000;
const MAX_HOPS = 6;

export const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});
const settle = p => p.then(v => v, e => ({ error: e.message || String(e) }));

async function getJSON(url, opts = {}) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(TIMEOUT), headers: { 'user-agent': UA, accept: 'application/json', ...(opts.headers || {}) } });
  if (!res.ok) throw new Error(`${new URL(url).host} answered ${res.status}`);
  return res.json();
}

// DNS over HTTPS (Workers have no DNS module).
async function doh(name, type) {
  const j = await getJSON(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
  const code = { A: 1, NS: 2, PTR: 12, MX: 15, AAAA: 28 }[type];
  return (j.Answer || []).filter(a => a.type === code).map(a => a.data.replace(/\.$/, ''));
}

const isIP = h => A.isIPv4(h) || /^[0-9a-f:]+$/i.test(h) && h.includes(':');

async function resolveHost(host) {
  if (isIP(host)) return { a: A.isIPv4(host) ? [host] : [], aaaa: A.isIPv4(host) ? [] : [host] };
  const reg = A.registeredDomain(host);
  const [a, aaaa, ns, mx] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA'), doh(reg, 'NS').catch(() => []), doh(reg, 'MX').catch(() => [])]);
  if (!a.length && !aaaa.length) throw new Error('The domain does not resolve. It may already be taken down, or never existed.');
  return { a, aaaa, ns, mx: mx.map(m => m.split(' ').pop()) };
}

function ptrName(ip) {
  if (A.isIPv4(ip)) return ip.split('.').reverse().join('.') + '.in-addr.arpa';
  return null;
}

export async function ipInfo(ip) {
  if (A.isPrivateIP(ip)) return { ip, private: true };
  const ptr = ptrName(ip);
  const [geo, rev] = await Promise.all([
    getJSON(`https://ipwho.is/${encodeURIComponent(ip)}`).catch(e => ({ success: false, message: e.message })),
    ptr ? doh(ptr, 'PTR').catch(() => []) : Promise.resolve([]),
  ]);
  if (geo.success === false) return { ip, reverse: rev[0] || '', error: geo.message || 'Location lookup failed' };
  return {
    ip, reverse: rev[0] || '', country: geo.country, countryCode: geo.country_code, region: geo.region, city: geo.city,
    asn: geo.connection?.asn, org: geo.connection?.org, isp: geo.connection?.isp,
  };
}

async function rdap(domain) {
  const j = await getJSON(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { accept: 'application/rdap+json' } });
  const ev = a => (j.events || []).find(e => e.eventAction === a)?.eventDate;
  const registrar = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
  const created = ev('registration');
  return {
    created, updated: ev('last changed'), expires: ev('expiration'), status: j.status || [],
    registrar: registrar?.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || registrar?.handle || '',
    ageDays: created ? Math.floor((Date.now() - Date.parse(created)) / 864e5) : null,
  };
}

async function readSome(res, limit = 200000) {
  if (!res.body) return '';
  const reader = res.body.getReader(), dec = new TextDecoder();
  let out = '';
  while (out.length < limit) {
    const { done, value } = await reader.read();
    if (done) break;
    out += dec.decode(value, { stream: true });
  }
  reader.cancel().catch(() => {});
  return out;
}

function pageClues(h) {
  if (!h) return null;
  return {
    title: (h.match(/<title[^>]*>([^<]{0,200})/i) || [])[1]?.trim() || '',
    forms: (h.match(/<form\b/gi) || []).length,
    password: /<input[^>]+type=["']?password/i.test(h),
    cardFields: /(card.?number|cc-?num|cvv|cvc|expir)/i.test(h),
    metaRefresh: (h.match(/http-equiv=["']?refresh["']?[^>]+url=([^"'>\s]+)/i) || [])[1] || '',
    jsRedirect: /(window\.|document\.)?location(\.href)?\s*=\s*["']https?:/i.test(h),
  };
}

async function followRedirects(start) {
  const hops = [];
  let url = start;
  for (let i = 0; i < MAX_HOPS; i++) {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol)) { hops.push({ url, error: `Stopped at a ${u.protocol} link` }); break; }
    const h = u.hostname.replace(/^\[|\]$/g, '');
    if (isIP(h) && A.isPrivateIP(h)) { hops.push({ url, error: 'Blocked: private network address' }); break; }
    let res;
    try { res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT), headers: { 'user-agent': UA, accept: 'text/html' } }); }
    catch (e) { hops.push({ url, error: e.message }); break; }
    hops.push({ url, status: res.status, server: res.headers.get('server') || '' });
    const loc = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && loc) { res.body?.cancel(); url = new URL(loc, url).toString(); continue; }
    const clues = /html/i.test(res.headers.get('content-type') || '') ? pageClues(await readSome(res)) : (res.body?.cancel(), null);
    if (clues?.metaRefresh && i < MAX_HOPS - 1) { hops[hops.length - 1].note = 'page refresh redirect'; url = new URL(clues.metaRefresh, url).toString(); continue; }
    return { hops, final: url, tls: null, page: clues };
  }
  return { hops, final: url, tls: null, page: null };
}

async function reputation(url, env) {
  const out = {}, jobs = [];
  if (env.GSB_API_KEY) jobs.push(settle(getJSON(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${env.GSB_API_KEY}`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client: { clientId: 'phishscope', clientVersion: '1.0' }, threatInfo: {
      threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
      platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url }] } }),
  })).then(j => { out.google = j.error ? j : { listed: !!j.matches?.length, threats: (j.matches || []).map(m => m.threatType) }; }));
  if (env.VT_API_KEY) {
    const id = btoa(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    jobs.push(settle(getJSON(`https://www.virustotal.com/api/v3/urls/${id}`, { headers: { 'x-apikey': env.VT_API_KEY } })).then(j => {
      if (j.error) { out.virustotal = /404/.test(j.error) ? { unknown: true } : j; return; }
      const s = j.data?.attributes?.last_analysis_stats || {};
      out.virustotal = { malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, total: Object.values(s).reduce((a, b) => a + b, 0) };
    }));
  }
  if (env.URLHAUS_KEY) jobs.push(settle(getJSON('https://urlhaus-api.abuse.ch/v1/url/', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'auth-key': env.URLHAUS_KEY }, body: new URLSearchParams({ url }),
  })).then(j => { out.urlhaus = j.error ? j : { listed: j.query_status === 'ok', threat: j.threat || '', status: j.url_status || '' }; }));
  await Promise.all(jobs);
  return out;
}

export async function enrich(rawUrl, env) {
  const base = A.analyzeUrl(rawUrl);
  if (base.error) throw Object.assign(new Error(base.error), { status: 400 });
  const host = base.host.replace(/^\[|\]$/g, '');
  const [dnsRes, whois, chain, rep] = await Promise.all([
    settle(resolveHost(host)),
    isIP(host) ? Promise.resolve(null) : settle(rdap(base.registered)),
    settle(followRedirects(base.url)),
    settle(reputation(base.url, env)),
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

export async function body(request) {
  const text = await request.text();
  if (text.length > 64e3) throw Object.assign(new Error('Request too large'), { status: 413 });
  try { return JSON.parse(text || '{}'); } catch (e) { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); }
}
