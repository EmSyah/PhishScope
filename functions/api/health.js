import { json } from '../_shared.js';
export const onRequestGet = ({ env }) => json({ ok: true, sources: { google: !!env.GSB_API_KEY, virustotal: !!env.VT_API_KEY, urlhaus: !!env.URLHAUS_KEY } });
