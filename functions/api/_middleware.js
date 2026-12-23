import { json, limited, clientKey } from '../_shared.js';
// Every /api/ call: one method, a soft per-visitor limit, and errors that never leak internals.
export async function onRequest({ request, next }) {
  if (request.method !== 'POST' && !new URL(request.url).pathname.endsWith('/health')) return json({ error: 'Use POST' }, 405, { allow: 'POST' });
  if (request.method === 'POST' && limited(clientKey(request))) return json({ error: 'Too many checks. Wait a minute and try again.' }, 429, { 'retry-after': '60' });
  try {
    return await next();
  } catch (e) {
    return json({ error: e.status ? e.message : 'Something went wrong' }, e.status || 500);
  }
}
