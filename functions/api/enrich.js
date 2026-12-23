import { json, deps, readJson } from '../_shared.js';
import { enrich } from '../../core/enrich.js';

export async function onRequestPost({ request, env, waitUntil }) {
  const url = String((await readJson(request)).url || '').slice(0, 4096);
  // Each link's result is cached for 10 minutes, so repeat checks are fast and cheap.
  const key = new Request('https://cache.phishscope.invalid/enrich?u=' + encodeURIComponent(url));
  const hit = await caches.default.match(key);
  if (hit) return new Response(hit.body, { headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
  const body = JSON.stringify(await enrich(url, env, deps));
  waitUntil(caches.default.put(key, new Response(body, { headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=600' } })));
  return new Response(body, { headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
}
