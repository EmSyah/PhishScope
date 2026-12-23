import { json, ipInfo, body, A } from '../_lib.js';
export async function onRequestPost({ request }) {
  try {
    const ip = String((await body(request)).ip || '').trim();
    if (!A.isIPv4(ip) && !/^[0-9a-f:]{3,39}$/i.test(ip)) return json({ error: 'Not a valid IP address' }, 400);
    return json(await ipInfo(ip));
  } catch (e) {
    return json({ error: e.message || 'Something went wrong' }, e.status || 500);
  }
}
export const onRequest = () => json({ error: 'Use POST' }, 405);
