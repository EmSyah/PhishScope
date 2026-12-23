// Cloudflare Pages Functions glue for the shared engine in core/enrich.js.
import { A, getJSON, UA_MOBILE, TIMEOUT, MAX_BODY, makeLimiter } from '../core/enrich.js';

export const limited = makeLimiter(30); // per worker instance; add a WAF rate-limit rule for a hard limit (see README)

export const json = (body, status = 200, extra = {}) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
});

// Workers have no DNS module, so names are resolved with DNS over HTTPS.
const TYPES = { A: 1, NS: 2, PTR: 12, MX: 15, AAAA: 28 };
async function resolve(name, type) {
  const j = await getJSON(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
  return (j.Answer || []).filter(a => a.type === TYPES[type]).map(a => String(a.data).replace(/\.$/, '').split(' ').pop().replace(/\.$/, ''));
}

async function readSome(res, limit = MAX_BODY) {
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

async function fetchHop(url) {
  // Workers cannot reach private networks, and literal private IPs are refused before this point.
  const res = await fetch(url, {
    redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT),
    headers: { 'user-agent': UA_MOBILE, accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'accept-language': 'en-MY,ms;q=0.9,en;q=0.8' },
  });
  const contentType = res.headers.get('content-type') || '', disposition = res.headers.get('content-disposition') || '';
  const readable = /html|xml|text\/plain/i.test(contentType) && !/attachment/i.test(disposition) && !(res.status >= 300 && res.status < 400);
  const text = readable ? await readSome(res) : (res.body && res.body.cancel().catch(() => {}), '');
  return { status: res.status, location: res.headers.get('location') || '', contentType, disposition, server: res.headers.get('server') || '', text, ip: '', tls: null };
}

export const deps = { resolve, fetchHop };
export { A };

export async function readJson(request) {
  if (!/^application\/json\b/i.test(request.headers.get('content-type') || '')) throw Object.assign(new Error('Send JSON'), { status: 415 });
  const text = await request.text();
  if (text.length > 64e3) throw Object.assign(new Error('Request too large'), { status: 413 });
  try { return JSON.parse(text || '{}'); } catch (e) { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); }
}

export function clientKey(request) {
  return request.headers.get('cf-connecting-ip') || 'unknown';
}
