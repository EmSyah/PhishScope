import { json, deps, readJson } from '../_shared.js';
import { ipInfo, validIp } from '../../core/enrich.js';

export async function onRequestPost({ request, env }) {
  const ip = String((await readJson(request)).ip || '').trim();
  if (!validIp(ip)) return json({ error: 'Not a valid IP address' }, 400);
  return json(await ipInfo(ip, deps, env));
}
