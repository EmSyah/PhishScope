/* PhishScope QR: reads a QR code from an image on this device and works out what it would do.
   Nothing is uploaded. Uses the browser's own BarcodeDetector when present, otherwise jsQR (vendor/jsQR.js). */
(function (root) {
  'use strict';
  const G = typeof globalThis !== 'undefined' ? globalThis : root;
  const MAX_BYTES = 20 * 1024 * 1024;
  const TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/bmp'];

  /* ---------- Decoding ---------- */

  async function decodeFile(file) {
    if (!file) throw code('qr-nofile');
    if (file.size > MAX_BYTES) throw code('qr-toobig');
    if (file.type && !TYPES.includes(file.type) && !/^image\/(heic|heif)$/.test(file.type)) throw code('qr-type');
    let bmp;
    try { bmp = await createImageBitmap(file); } catch (e) { throw code(/heic|heif/.test(file.type) ? 'qr-heic' : 'qr-unreadable'); }
    try { return await decodeBitmap(bmp); } finally { bmp.close && bmp.close(); }
  }

  async function decodeBitmap(bmp) {
    // 1. Native detector (fast, handles photos well) where the browser has one.
    if ('BarcodeDetector' in G) {
      try {
        const formats = await G.BarcodeDetector.getSupportedFormats();
        if (formats.includes('qr_code')) {
          const found = await new G.BarcodeDetector({ formats: ['qr_code'] }).detect(bmp);
          if (found.length) return { text: found[0].rawValue, count: found.length, method: 'native' };
        }
      } catch (e) { /* fall through to jsQR */ }
    }
    // 2. jsQR at a few sizes and crops: big photos, small codes and inverted (light-on-dark) codes.
    if (typeof G.jsQR !== 'function') throw code('qr-nolib');
    const w = bmp.width, h = bmp.height;
    const tries = [
      { s: Math.min(1, 1600 / Math.max(w, h)), crop: null },
      { s: Math.min(1, 900 / Math.max(w, h)), crop: null },
      { s: 1, crop: [0.2, 0.2, 0.6, 0.6] },
      { s: Math.min(2, 2400 / Math.max(w, h)), crop: null },
      { s: 1, crop: [0.1, 0.1, 0.8, 0.8] },
    ];
    for (const t of tries) {
      const [cx, cy, cw, ch] = t.crop ? [t.crop[0] * w, t.crop[1] * h, t.crop[2] * w, t.crop[3] * h] : [0, 0, w, h];
      const dw = Math.max(1, Math.round(cw * t.s)), dh = Math.max(1, Math.round(ch * t.s));
      if (dw * dh > 16e6) continue;
      const canvas = typeof OffscreenCanvas !== 'undefined' ? new OffscreenCanvas(dw, dh) : Object.assign(document.createElement('canvas'), { width: dw, height: dh });
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      ctx.imageSmoothingEnabled = t.s < 1;
      ctx.drawImage(bmp, cx, cy, cw, ch, 0, 0, dw, dh);
      const img = ctx.getImageData(0, 0, dw, dh);
      const r = G.jsQR(img.data, dw, dh, { inversionAttempts: 'attemptBoth' });
      if (r && r.data) return { text: r.data, count: 1, method: 'jsqr' };
    }
    throw code('qr-notfound');
  }

  function code(c) { return Object.assign(new Error(c), { code: c }); }

  /* ---------- EMV payment QR (DuitNow, PayNow, PromptPay, QRIS and others) ---------- */

  function crc16(str) {
    // CRC-16/CCITT-FALSE over the UTF-8 bytes, as EMVCo specifies.
    const bytes = new TextEncoder().encode(str);
    let crc = 0xffff;
    for (const b of bytes) {
      crc ^= b << 8;
      for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
    return crc.toString(16).toUpperCase().padStart(4, '0');
  }

  function tlv(s) {
    const out = [];
    let i = 0;
    while (i < s.length) {
      if (i + 4 > s.length) return null;
      const id = s.slice(i, i + 2), len = parseInt(s.slice(i + 2, i + 4), 10);
      if (!/^\d{2}$/.test(id) || isNaN(len) || i + 4 + len > s.length) return null;
      out.push({ id, value: s.slice(i + 4, i + 4 + len) });
      i += 4 + len;
    }
    return out;
  }

  const NETWORKS = [
    [/^SG\.PAYNOW$/i, 'PayNow (Singapore)'], [/^ID\.CO\.QRIS/i, 'QRIS (Indonesia)'], [/^A000000677010111|^A000000677010112/i, 'PromptPay (Thailand)'],
    [/paynet|duitnow/i, 'DuitNow (Malaysia)'], [/^A000000615/i, 'DuitNow / PayNet (Malaysia)'], [/^CH\.NETS/i, 'NETS (Singapore)'],
    [/^COM\.P2P/i, 'P2P'], [/^A0000007270010|NAPAS/i, 'VietQR (Vietnam)'], [/^PH\.PPMI|QRPH/i, 'QR Ph (Philippines)'],
    [/^D0000000|^A000000333/i, 'UnionPay'], [/^A0000000031010|visa/i, 'Visa'], [/^A0000000041010|mastercard/i, 'Mastercard'],
  ];
  const CURRENCIES = { 458: 'MYR', 702: 'SGD', 360: 'IDR', 764: 'THB', 608: 'PHP', 704: 'VND', 156: 'CNY', 840: 'USD', 978: 'EUR', 826: 'GBP', 356: 'INR', 949: 'TRY', 344: 'HKD', 392: 'JPY', 410: 'KRW', 36: 'AUD' };
  const CURRENCY_COUNTRY = { MYR: 'MY', SGD: 'SG', IDR: 'ID', THB: 'TH', PHP: 'PH', VND: 'VN', INR: 'IN', TRY: 'TR', JPY: 'JP', KRW: 'KR', AUD: 'AU', GBP: 'GB', HKD: 'HK' };

  function parseEmv(text) {
    if (!/^000201/.test(text)) return null;
    const top = tlv(text);
    if (!top) return { valid: false, crcOk: false, broken: true };
    const get = id => (top.find(t => t.id === id) || {}).value || '';
    const accounts = [];
    for (const t of top) {
      const n = +t.id;
      if (n >= 2 && n <= 51) {
        const subs = n >= 26 ? tlv(t.value) : null;
        const gui = subs ? ((subs.find(x => x.id === '00') || {}).value || '') : '';
        const net = (NETWORKS.find(([re]) => re.test(gui) || (subs && subs.some(x => re.test(x.value)))) || [])[1] || '';
        accounts.push({ tag: t.id, gui, network: net, details: subs ? subs.filter(x => x.id !== '00').map(x => x.value).slice(0, 4) : [t.value] });
      }
    }
    const crcTag = text.lastIndexOf('6304');
    const given = crcTag >= 0 ? text.slice(crcTag + 4, crcTag + 8).toUpperCase() : '';
    const expected = crcTag >= 0 ? crc16(text.slice(0, crcTag + 4)) : '';
    const curNum = parseInt(get('53'), 10);
    const currency = CURRENCIES[curNum] || get('53');
    const add = tlv(get('62')) || [];
    const addGet = id => (add.find(t => t.id === id) || {}).value || '';
    return {
      valid: true, crcOk: !!given && given === expected && crcTag === text.length - 8, crcGiven: given, crcExpected: expected,
      dynamic: get('01') === '12', merchant: get('59'), city: get('60'), country: get('58'), postcode: get('61'),
      mcc: get('52'), currency, amount: get('54'), tip: get('55'), accounts,
      network: (accounts.find(a => a.network) || {}).network || '', bill: addGet('01'), reference: addGet('05'), terminal: addGet('07'), purpose: addGet('08'),
    };
  }

  /* ---------- Working out what a QR does ---------- */

  function classify(textIn) {
    const P = G.PhishScope;
    const text = String(textIn || '').slice(0, 8000);
    const t = text.trim();
    const findings = [];
    const add = (id, weight, p = {}) => findings.push({ id, weight, p });
    const out = { text, kind: 'text', findings, details: {} };
    const done = () => { out.score = P.scoreOf(findings); out.level = P.level(out.score); findings.sort((a, b) => b.weight - a.weight); return out; };

    // Account take-over codes: scanning these with the app logs someone else into YOUR account.
    if (/^\d@[A-Za-z0-9+/=]{20,},[A-Za-z0-9+/=]{20,},/.test(t) || /^https?:\/\/(web\.)?whatsapp\.com\/link/i.test(t)) {
      out.kind = 'whatsapp'; add('q-whatsapp', 70); return done();
    }
    if (/^tg:\/\/login\?token=/i.test(t) || /^https?:\/\/(www\.)?discord(app)?\.com\/ra\//i.test(t)) {
      out.kind = 'login-qr'; out.details.app = /^tg:/i.test(t) ? 'Telegram' : 'Discord'; add('q-login', 70, { app: out.details.app }); return done();
    }

    const emv = parseEmv(t);
    if (emv) {
      out.kind = 'payment'; out.details = emv;
      if (emv.broken) add('q-pay-broken', 50);
      else {
        if (!emv.crcOk) add('q-pay-crc', 50, { given: emv.crcGiven || '—', expected: emv.crcExpected });
        if (!emv.merchant) add('q-pay-noname', 20);
        if (emv.amount) add('q-pay-amount', 8, { amount: emv.amount, currency: emv.currency });
        const cc = CURRENCY_COUNTRY[emv.currency];
        if (cc && emv.country && cc !== emv.country) add('q-pay-mismatch', 15, { currency: emv.currency, country: emv.country });
      }
      return done();
    }

    if (/^WIFI:/i.test(t)) {
      out.kind = 'wifi';
      const f = k => ((t.match(new RegExp(`[;:]${k}:((?:\\\\.|[^;])*)`, 'i')) || [])[1] || '').replace(/\\(.)/g, '$1');
      out.details = { ssid: f('S'), security: f('T') || 'nopass', hidden: /^true$/i.test(f('H')) };
      if (!out.details.security || /^nopass$/i.test(out.details.security)) add('q-wifi-open', 15);
      add('q-wifi', 5, { ssid: out.details.ssid });
      return done();
    }

    const lower = t.toLowerCase();
    const scheme = (lower.match(/^([a-z][a-z0-9+.-]*):/) || [])[1] || '';
    if (['tel', 'sms', 'smsto', 'mms'].includes(scheme)) {
      out.kind = scheme === 'tel' ? 'phone' : 'sms';
      const num = t.replace(/^[a-z]+:/i, '').split(/[?:;]/)[0];
      const body = (t.match(/(?:body=|smsto:[^:]+:)(.*)$/i) || [])[1] || '';
      out.details = { number: num, body: decodeSafe(body) };
      if (/^\+?(1)?(900|976)|^\+?(882|883|881)/.test(num.replace(/[\s-]/g, ''))) add('q-premium', 30, { number: num });
      add(out.kind === 'phone' ? 'q-call' : 'q-sms', 5, { number: num });
      return done();
    }
    if (scheme === 'mailto') { out.kind = 'email'; out.details = { to: t.slice(7).split('?')[0] }; add('q-mailto', 3, { to: out.details.to }); return done(); }
    if (['bitcoin', 'ethereum', 'litecoin', 'tron', 'usdt', 'bnb', 'solana', 'dogecoin'].includes(scheme)) {
      out.kind = 'crypto'; out.details = { coin: scheme, address: t.slice(scheme.length + 1).split('?')[0] }; add('q-crypto', 35, { coin: scheme }); return done();
    }
    if (scheme === 'upi') {
      out.kind = 'payment'; const q = new URLSearchParams(t.split('?')[1] || '');
      out.details = { merchant: q.get('pn') || '', account: q.get('pa') || '', amount: q.get('am') || '', currency: q.get('cu') || 'INR', network: 'UPI (India)', crcOk: true, valid: true, upi: true };
      if (q.get('am')) add('q-pay-amount', 8, { amount: q.get('am'), currency: q.get('cu') || 'INR' });
      return done();
    }
    if (['intent', 'market', 'itms-services'].includes(scheme)) { out.kind = 'app'; add('q-app', 35, { scheme }); return done(); }
    if (scheme === 'otpauth') { out.kind = 'otp'; add('q-otp', 10); return done(); }
    if (/^begin:vcard|^mecard:/i.test(t)) { out.kind = 'contact'; add('q-contact', 3); return done(); }
    if (scheme === 'geo') { out.kind = 'location'; add('q-geo', 3); return done(); }

    // A web link, or text that contains one.
    const looksLink = /^(https?|ftp|hxxps?):\/\//i.test(t) || /^www\./i.test(t) || /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(t);
    if (looksLink) { out.kind = 'url'; out.url = t; return done(); }
    const links = P.extractLinks(t);
    if (links.length) { out.kind = 'text-link'; out.url = links[0]; out.links = links; return done(); }
    add('q-text', 0);
    return done();
  }

  function decodeSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

  const api = { decodeFile, decodeBitmap, classify, parseEmv, crc16 };
  G.PhishScopeQR = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : this);
