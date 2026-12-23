import { json, enrich, body } from '../_lib.js';
export async function onRequestPost({ request, env, waitUntil }) {
  try {
    const { url } = await body(request);
    // Cache each link's result for 10 minutes so repeat checks are fast and cheap.
    const cache = caches.default;
    const key = new Request('https://cache.phishscope/enrich?u=' + encodeURIComponent(String(url || '')));
    const hit = await cache.match(key);
    if (hit) return hit;
    const res = json(await enrich(String(url || ''), env));
    res.headers.set('cache-control', 'public, max-age=600');
    waitUntil(cache.put(key, res.clone()));
    return res;
  } catch (e) {
    return json({ error: e.message || 'Something went wrong' }, e.status || 500);
  }
}
export const onRequest = () => json({ error: 'Use POST' }, 405);
