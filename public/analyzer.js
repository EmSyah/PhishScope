/* PhishScope analyzer: pure functions, no network. Runs in the browser and in Node. */
(function (root) {
  'use strict';

  // Multi-part public suffixes we recognise when working out the registered domain.
  const MULTI_SUFFIX = new Set(('co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk com.au net.au org.au edu.au gov.au ' +
    'co.nz org.nz govt.nz co.jp ne.jp or.jp ac.jp co.kr or.kr com.br net.br org.br gov.br com.mx com.ar com.co ' +
    'com.tr gov.tr edu.tr org.tr net.tr co.in net.in org.in gov.in ac.in co.za org.za gov.za com.cn net.cn org.cn gov.cn ' +
    'com.hk com.sg edu.sg gov.sg com.my gov.my com.ph com.pk com.ng com.eg com.sa gov.sa co.id or.id go.id ac.id web.id ' +
    'com.vn com.tw co.th or.th go.th in.th com.ua co.il org.il github.io blogspot.com herokuapp.com netlify.app vercel.app ' +
    'pages.dev workers.dev web.app firebaseapp.com azurewebsites.net cloudfront.net appspot.com').split(' '));

  // Free hosting / builder platforms often abused for phishing pages.
  const FREE_HOSTS = ['000webhostapp.com', 'weebly.com', 'wixsite.com', 'firebaseapp.com', 'web.app', 'glitch.me', 'repl.co',
    'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev', 'github.io', 'herokuapp.com', 'blogspot.com', 'sites.google.com',
    'forms.gle', 'docs.google.com', 'sharepoint.com', 'ipfs.io', 'dweb.link', 'r2.dev', 'webflow.io', 'square.site', 'ngrok.io',
    'ngrok-free.app', 'trycloudflare.com', 'azurewebsites.net', 'framer.app', 'notion.site', 'typedream.app'];

  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
    'rb.gy', 't.ly', 'tiny.cc', 'bl.ink', 's.id', 'v.gd', 'lnkd.in', 'shorte.st', 'adf.ly', 'qrco.de', 'urlz.fr', 'surl.li'];

  const RISKY_TLDS = ['zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'cyou', 'buzz', 'click', 'link', 'live',
    'rest', 'monster', 'shop', 'support', 'help', 'country', 'kim', 'work', 'fit', 'loan', 'online', 'site', 'website', 'space',
    'cam', 'quest', 'sbs', 'bond', 'lol', 'mom', 'beauty', 'hair', 'skin', 'cfd', 'autos', 'boats', 'yachts', 'motorcycles'];

  // Brands most often impersonated, mapped to their real registered domains.
  const BRANDS = {
    paypal: ['paypal.com'], apple: ['apple.com', 'icloud.com'], icloud: ['icloud.com', 'apple.com'],
    microsoft: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'], office365: ['office.com', 'microsoft.com'],
    outlook: ['outlook.com', 'live.com', 'microsoft.com'], google: ['google.com'], gmail: ['google.com', 'gmail.com'],
    amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.in', 'amazon.com.tr'], netflix: ['netflix.com'],
    facebook: ['facebook.com', 'fb.com'], instagram: ['instagram.com'], whatsapp: ['whatsapp.com'], meta: ['meta.com', 'facebook.com'],
    linkedin: ['linkedin.com'], dhl: ['dhl.com', 'dhl.de'], fedex: ['fedex.com'], ups: ['ups.com'], usps: ['usps.com'],
    dropbox: ['dropbox.com'], docusign: ['docusign.com', 'docusign.net'], adobe: ['adobe.com'], chase: ['chase.com'],
    wellsfargo: ['wellsfargo.com'], bankofamerica: ['bankofamerica.com'], coinbase: ['coinbase.com'], binance: ['binance.com'],
    metamask: ['metamask.io'], steam: ['steampowered.com', 'steamcommunity.com'], roblox: ['roblox.com'], discord: ['discord.com', 'discord.gg'],
    telegram: ['telegram.org', 't.me'], spotify: ['spotify.com'], yahoo: ['yahoo.com'], twitter: ['twitter.com', 'x.com'],
    tiktok: ['tiktok.com'], ebay: ['ebay.com'], hmrc: ['gov.uk'], irs: ['irs.gov'], wetransfer: ['wetransfer.com'],
    sharepoint: ['sharepoint.com', 'microsoft.com'], onedrive: ['live.com', 'microsoft.com'], aliexpress: ['aliexpress.com'],
    stripe: ['stripe.com'], venmo: ['venmo.com'], cashapp: ['cash.app'], zelle: ['zellepay.com'], revolut: ['revolut.com'],
    hsbc: ['hsbc.com', 'hsbc.co.uk'], barclays: ['barclays.co.uk', 'barclays.com'], santander: ['santander.com', 'santander.co.uk'],
    trendyol: ['trendyol.com'], maybank: ['maybank2u.com.my', 'maybank.com'], cimb: ['cimbclicks.com.my', 'cimb.com'],
    touchngo: ['touchngo.com.my', 'tngdigital.com.my'], poslaju: ['pos.com.my'], shopee: ['shopee.com.my', 'shopee.com', 'shopee.co.id'],
    lazada: ['lazada.com.my', 'lazada.com'], myeg: ['myeg.com.my'], tokopedia: ['tokopedia.com'], gojek: ['gojek.com'], grab: ['grab.com'], ptt: ['ptt.gov.tr'], edevlet: ['turkiye.gov.tr'], garanti: ['garantibbva.com.tr'], akbank: ['akbank.com'],
  };

  const BAIT_WORDS = ['login', 'log-in', 'signin', 'sign-in', 'verify', 'verification', 'validate', 'update', 'secure', 'security',
    'account', 'suspend', 'suspended', 'locked', 'unlock', 'confirm', 'billing', 'invoice', 'payment', 'refund', 'wallet', 'seed',
    'recovery', 'password', 'reset', 'webscr', 'authenticate', 'auth', 'support', 'helpdesk', 'claim', 'prize', 'gift', 'reward',
    'bonus', 'airdrop', 'delivery', 'parcel', 'package', 'tracking', 'customs', 'tax', 'urgent', 'free', 'win',
    // Malay
    'semakan', 'semak', 'bantuan', 'permohonan', 'mohon', 'tuntutan', 'bayaran', 'pulangan', 'cukai', 'saman', 'daftar', 'kemaskini',
    'pengesahan', 'akaun', 'hadiah', 'percuma', 'baucar', 'sumbangan', 'rahmah', 'tebus', 'bungkusan',
    // Indonesian
    'bansos', 'pajak', 'tilang', 'klaim', 'undangan', 'resi', 'hadiah', 'cek', 'pencairan', 'verifikasi', 'pembayaran',
    // Turkish
    'odeme', 'iade', 'kargo', 'ceza', 'destek', 'basvuru', 'kampanya', 'hediye', 'dogrulama',
    // Spanish / Portuguese
    'pago', 'pagamento', 'multa', 'reembolso', 'entrega', 'premio', 'verificar', 'bono'];

  // Government aid schemes and agencies that scams imitate, with the real domain ending they use.
  const GOV_SCHEMES = {
    'gov.my': ['str', 'bsh', 'brim', 'sara', 'lhdn', 'hasil', 'jpj', 'pdrm', 'kwsp', 'epf', 'perkeso', 'socso', 'jkm', 'padu', 'mysejahtera', 'ekasih', 'budi', 'mysalam', 'jabatan', 'kerajaan'],
    'go.id': ['bansos', 'pkh', 'bpjs', 'djp', 'kemensos', 'prakerja', 'blt'],
    'gov.tr': ['edevlet', 'turkiye', 'sgk', 'gib', 'egm', 'ptt'],
    'gov.uk': ['hmrc', 'dvla', 'nhs', 'govuk'],
    'gov': ['irs', 'usps', 'ssa', 'medicare', 'fema'],
    'gov.in': ['uidai', 'aadhaar', 'epfo', 'incometax'],
    'gov.ph': ['dswd', 'sss', 'philhealth', 'bir'],
  };
  const GOV_WORDS = ['gov', 'govt', 'government', 'gouv', 'gob', 'kerajaan', 'pemerintah', 'devlet'];

  // Letter pairs that almost never appear in real words or brand names.
  const RARE_PAIRS = /q[^u]|q$|[xz][jqvx]|[jqvx][xz]|j[bcdfgkpqtvwxz]|[bcdfgkmpvwz]j|v[bfkmpqw]|[fpgkw][qv]|[bdgkp]x|x[bdgkr]|zq|wq|gp|pk[^a-z]?|kq|qg|rq|fz|hx|cx|dx/g;
  function looksRandom(label) {
    const l = label.replace(/-/g, '');
    if (!/^[a-z]{5,14}$/.test(l)) return false;
    const vowels = (l.match(/[aeiouy]/g) || []).length / l.length;
    const rare = (l.match(RARE_PAIRS) || []).length;
    const longRun = /[^aeiouy]{5,}/.test(l);
    let pts = 0;
    if (vowels < 0.25) pts++;
    if (rare >= 1) pts++;
    if (rare >= 2) pts++;
    if (longRun) pts++;
    return pts >= 3;
  }

  const DANGEROUS_EXT = ['exe', 'scr', 'msi', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe', 'hta', 'ps1', 'jar', 'apk', 'iso', 'img',
    'lnk', 'dll', 'zip', 'rar', '7z', 'html', 'htm', 'svg', 'docm', 'xlsm', 'pptm', 'one'];

  // Characters attackers use to make a domain look like a real one.
  const CONFUSABLE = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', 'rn': 'm', 'vv': 'w', 'cl': 'd' };

  function lev(a, b) {
    if (a === b) return 0;
    const m = a.length, n = b.length;
    let prev = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
    return prev[n];
  }

  // Cyrillic and Greek letters that look like Latin ones.
  const HOMO = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ɡ': 'g', 'ο': 'o', 'α': 'a', 'ν': 'v', 'τ': 't', 'ı': 'i', 'ł': 'l' };
  function deconfuse(s) {
    let out = [...s].map(c => HOMO[c] || c).join('');
    for (const k of Object.keys(CONFUSABLE).sort((a, b) => b.length - a.length)) out = out.split(k).join(CONFUSABLE[k]);
    return out;
  }

  // Turn hxxp://evil[.]com back into a URL, and accept bare domains.
  function refang(input) {
    let s = String(input || '').trim().replace(/^<|>$/g, '');
    s = s.replace(/^hxxp/i, 'http').replace(/^fxp/i, 'ftp').replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
      .replace(/\[:\]/g, ':').replace(/\[\/\]/g, '/').replace(/\s+/g, '');
    if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = 'http://' + s;
    return s;
  }

  function defang(url) {
    return String(url).replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  }

  function isIPv4(h) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) && h.split('.').every(p => +p <= 255); }
  function isIPv6(h) { return /^\[?[0-9a-f:]+\]?$/i.test(h) && h.includes(':'); }

  function isPrivateIP(ip) {
    if (isIPv4(ip)) {
      const [a, b] = ip.split('.').map(Number);
      return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
    }
    const v = ip.toLowerCase().replace(/^\[|\]$/g, '');
    return v === '::1' || v === '::' || /^f[cd]/.test(v) || /^fe[89ab]/.test(v) || v.startsWith('::ffff:') && isPrivateIP(v.slice(7));
  }

  function registeredDomain(host) {
    if (isIPv4(host) || isIPv6(host)) return host;
    const parts = host.split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');
    const last2 = parts.slice(-2).join('.');
    if (MULTI_SUFFIX.has(last2)) return parts.slice(-3).join('.');
    return last2;
  }

  // Decode xn-- labels (punycode, RFC 3492) so we can show what the user actually sees.
  function punyDecode(label) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    let input = label.slice(4), output = [], i = 0, n = 128, bias = 72;
    const d = input.lastIndexOf('-');
    if (d > 0) { output = input.slice(0, d).split(''); input = input.slice(d + 1); }
    const adapt = (delta, num, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1; delta += Math.floor(delta / num); let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
      return k + Math.floor((base - tMin + 1) * delta / (delta + skew));
    };
    let p = 0;
    while (p < input.length) {
      const oldi = i; let w = 1;
      for (let k = base; ; k += base) {
        const c = input.charCodeAt(p++);
        const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
        if (digit >= base || p > input.length + 1) return label;
        i += digit * w; const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break; w *= base - t;
      }
      bias = adapt(i - oldi, output.length + 1, oldi === 0);
      n += Math.floor(i / (output.length + 1)); i %= output.length + 1;
      output.splice(i++, 0, String.fromCodePoint(n));
    }
    return output.join('');
  }

  function unicodeHost(host) {
    return host.split('.').map(l => /^xn--/i.test(l) ? punyDecode(l.toLowerCase()) : l).join('.');
  }

  /* ---------- Link analysis ---------- */

  function analyzeUrl(raw) {
    const findings = [];
    const add = (id, weight, title, detail) => findings.push({ id, weight, title, detail });
    const input = String(raw || '').trim();
    if (!input) return { error: 'Paste a link to scan.' };

    const fixed = refang(input);
    let u;
    try { u = new URL(fixed); } catch (e) { return { error: 'That does not look like a link. Check for missing characters and try again.' }; }

    const scheme = u.protocol.replace(':', '').toLowerCase();
    if (scheme === 'javascript' || scheme === 'data' || scheme === 'vbscript') {
      add('scheme', 60, 'Runs code instead of opening a page', `The link uses the "${scheme}:" scheme, which can run code or show a fake page with no real address.`);
      return finish(input, fixed, u, '', '', findings);
    }

    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (!host || (!host.includes('.') && !isIPv4(host) && !isIPv6(host) && !/^(\d+|0x[0-9a-f]+)$/i.test(host)))
      return { error: 'That does not look like a link. Check for missing characters and try again.' };
    const shown = unicodeHost(host);
    const reg = registeredDomain(host);
    const regLabel = reg.split('.')[0];
    const tld = host.split('.').pop();
    const path = decodeSafe(u.pathname + u.search + u.hash).toLowerCase();
    const ext = (u.pathname.match(/\.([a-z0-9]{1,5})$/i) || [])[1];
    const sub = host.endsWith(reg) ? host.slice(0, -reg.length).replace(/\.$/, '') : '';

    if (isIPv4(host) || isIPv6(host)) add('ip-host', 30, 'Uses a bare IP address', `Real companies use names, not numbers like ${host}. Phishing kits often run on rented servers addressed by IP.`);
    if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) add('ip-obf', 35, 'Hides an IP address as a number', 'The host is written as a single number or hex value, a trick to disguise an IP address.');
    if (scheme === 'http') add('no-tls', 10, 'Not encrypted', 'The link starts with http://, so anything typed on the page is sent in plain text.');
    if (u.username || u.password || /@/.test(input.split('?')[0].replace(/^[a-z]+:\/\//i, '').split('/')[0]))
      add('userinfo', 35, 'Has an "@" before the real address', `Browsers ignore everything before "@". The real destination is ${host}, not the text in front of it.`);
    if (/xn--/i.test(host)) add('puny', 30, 'Uses look-alike international letters', `The address is encoded (punycode). It displays as "${shown}", which may imitate a familiar name.`);
    if (/[^\x00-\x7f]/.test(input.split('/')[2] || '')) add('unicode', 25, 'Contains non-Latin characters in the address', 'Letters from other alphabets can look identical to normal ones (for example Cyrillic "а" vs Latin "a").');
    if (RISKY_TLDS.includes(tld)) add('tld', 12, `Ends in ".${tld}"`, `The ".${tld}" ending is cheap to register and appears often in abuse reports. Not proof on its own.`);
    if (SHORTENERS.includes(reg) || SHORTENERS.includes(host)) add('short', 15, 'Shortened link hides the destination', `${host} is a link shortener. The real page is only revealed after redirecting.`);
    const free = FREE_HOSTS.find(f => host === f || host.endsWith('.' + f));
    if (free) add('freehost', 15, 'Hosted on a free site builder', `Anyone can make a page on ${free} in minutes. Brands rarely host login pages there.`);
    const dots = sub ? sub.split('.').length : 0;
    if (dots >= 3) add('subdomains', 12, 'Many sub-domains stacked together', `"${sub}" pads the address so the real domain (${reg}) is pushed out of view on phones.`);
    if (host.length > 45) add('longhost', 8, 'Unusually long domain name', `The host name is ${host.length} characters long.`);
    if (input.length > 120) add('longurl', 6, 'Very long link', `At ${input.length} characters, the link is long enough to hide its important part.`);
    if (!/^xn--/.test(regLabel) && (regLabel.match(/-/g) || []).length >= 2) add('hyphens', 10, 'Domain name full of hyphens', `"${reg}" strings words together with hyphens, a common pattern in fake sites like secure-login-update.com.`);
    if (/\d{4,}/.test(regLabel)) add('digits', 6, 'Domain contains a long run of digits', `"${reg}" looks generated rather than chosen by a company.`);
    if (u.port && !['80', '443'].includes(u.port)) add('port', 12, `Uses an unusual port (${u.port})`, 'Normal websites do not need a port number in the address.');
    if (/%[0-9a-f]{2}/i.test(u.hostname + u.pathname) && /%(2e|2f|40|3a)/i.test(input)) add('encoded', 10, 'Hides characters with encoding', 'Parts of the address are percent-encoded, which can hide dots, slashes or "@".');
    const redirParam = [...u.searchParams.entries()].find(([k, v]) => /^(url|u|r|redirect|redir|next|goto|dest|destination|target|link|continue|return|q)$/i.test(k) && /^(https?:|\/\/|www\.)/i.test(v));
    if (redirParam) add('redirect', 18, 'Sends you on to another site', `The "${redirParam[0]}" parameter forwards to ${truncate(redirParam[1], 60)}. Real sites can be misused to bounce you to a fake one.`);
    if (/\/\/.+\/\/|\/https?:/i.test(u.pathname)) add('embedurl', 12, 'Has another web address inside the path', 'A second address inside the path is often used to fake the look of a trusted site.');

    if (ext && DANGEROUS_EXT.includes(ext.toLowerCase())) add('file', 30, `Downloads a ".${ext.toLowerCase()}" file`, 'This type of file can install malware or open a fake login page saved on your device.');

    const baitHits = BAIT_WORDS.filter(w => new RegExp(`(^|[^a-z])${w}([^a-z]|$)`).test(host + ' ' + path) || host.includes(w));
    if (baitHits.length >= 2) add('bait', Math.min(20, 6 + baitHits.length * 3), 'Uses pressure words', `Words like ${baitHits.slice(0, 4).map(w => `"${w}"`).join(', ')} are designed to rush you into acting.`);
    else if (baitHits.length === 1) add('bait', 5, 'Uses a pressure word', `"${baitHits[0]}" in the address is common in phishing, though also used by real sites.`);

    const hostTokens = host.split(/[.\-_]/);
    const tokens = hostTokens.concat(path.split(/[^a-z0-9]+/));
    const subTokens = sub.split(/[.\-_]/).filter(Boolean);
    if (!isIPv4(host) && !isIPv6(host) && looksRandom(regLabel))
      add('random', 22, 'Random, made-up domain name', `"${reg}" isn't a word or a brand. Scammers register cheap throwaway names like this in bulk and drop them after a few days.`);
    if (/apk/.test(regLabel) || tokens.includes('apk') || ext === 'apk')
      add('apk', 18, 'Points to an Android app (APK)', 'Scams often push a fake "official" app that reads your SMS codes and empties your bank account. Only install apps from Google Play.');
    let govHit = null;
    for (const [suffix, names] of Object.entries(GOV_SCHEMES)) {
      const real = reg.endsWith('.' + suffix) || reg === suffix || (suffix === 'gov' && tld === 'gov');
      const name = names.find(n => hostTokens.includes(n));
      if (name && !real) { govHit = { name, suffix }; break; }
    }
    const govWord = GOV_WORDS.find(w => subTokens.includes(w) || regLabel.split('-').includes(w));
    const isGovDomain = /(^|\.)(gov|go|gob|gouv|govt)\.[a-z]{2}$|\.gov$|\.mil$/.test(reg) || /\.(gov|go|gob|gouv)\.[a-z]{2}$/.test(host);
    if (govHit) add('gov', 40, `Uses a government name ("${govHit.name.toUpperCase()}") on a non-government site`,
      `Government services and aid schemes only use official addresses ending in .${govHit.suffix}. This one belongs to ${reg}.`);
    else if (govWord && !isGovDomain) add('gov', 30, 'Pretends to be a government site', `The address contains "${govWord}", but ${reg} is not a government domain.`);
    const subBait = BAIT_WORDS.filter(w => subTokens.includes(w));
    if (subBait.length && sub && !(BRANDS[regLabel]) && (looksRandom(regLabel) || govHit))
      add('subbait', 12, 'Bait word placed in front of an unrelated domain', `"${sub}" is set in front of ${reg} so the link looks official at a glance.`);

    // Brand impersonation: brand name appears, but the registered domain is not theirs.
    const hayHost = deconfuse(shown.replace(/[^a-z0-9.\-]/g, ''));
    let brandHit = null, lookalike = null;
    for (const [brand, domains] of Object.entries(BRANDS)) {
      const owns = domains.some(d => reg === d || host === d || host.endsWith('.' + d));
      if (owns) { brandHit = { brand, legit: true }; break; }
      if (brand.length >= 4 && (hayHost.includes(brand) || path.includes(brand) && brand.length >= 5)) {
        brandHit = brandHit || { brand, legit: false, where: hayHost.includes(brand) ? 'address' : 'path' };
      }
      for (const d of domains) {
        const dl = d.split('.')[0];
        if (dl.length >= 4 && regLabel !== dl) {
          const shownLabel = deconfuse(registeredDomain(shown).split('.')[0]);
          const dist = Math.min(lev(deconfuse(regLabel), dl), lev(shownLabel, dl));
          if ((dist === 0 && regLabel !== dl) || (dist === 1 && dl.length >= 5)) lookalike = lookalike || { brand, real: d };
        }
      }
    }
    if (lookalike) add('lookalike', 45, `Imitates ${cap(lookalike.brand)}`, `"${reg}" is one or two characters away from the real ${lookalike.real}. This is called typosquatting.`);
    else if (brandHit && !brandHit.legit) add('brand', brandHit.where === 'address' ? 35 : 20, `Mentions ${cap(brandHit.brand)} but isn't theirs`,
      `"${brandHit.brand}" appears in the ${brandHit.where}, but the site really belongs to ${reg}. ${cap(brandHit.brand)}'s real address is ${BRANDS[brandHit.brand][0]}.`);

    return finish(input, fixed, u, host, reg, findings, { shown, brandHit, tld, scheme });
  }

  function finish(input, fixed, u, host, reg, findings, extra = {}) {
    const raw = findings.reduce((s, f) => s + f.weight, 0);
    // Diminishing returns so many small signals don't pin the meter instantly.
    const score = Math.round(100 * (1 - Math.exp(-raw / 45)));
    findings.sort((a, b) => b.weight - a.weight);
    const trusted = extra.brandHit && extra.brandHit.legit && findings.every(f => f.weight < 20);
    return {
      input, url: fixed, host, registered: reg, shownHost: extra.shown || host, scheme: extra.scheme || u.protocol.replace(':', ''),
      path: u.pathname, defanged: defang(fixed), findings, score: trusted ? Math.min(score, 15) : score,
      level: level(trusted ? Math.min(score, 15) : score), trustedBrand: trusted ? extra.brandHit.brand : null,
    };
  }

  function level(score) {
    if (score >= 65) return 'danger';
    if (score >= 35) return 'suspicious';
    if (score >= 15) return 'caution';
    return 'low';
  }

  /* ---------- Email header analysis ---------- */

  function unfold(raw) {
    return String(raw || '').replace(/\r\n/g, '\n').replace(/\n[ \t]+/g, ' ');
  }

  function headerList(raw) {
    const text = unfold(raw).split(/\n\n/)[0];
    const out = [];
    for (const line of text.split('\n')) {
      const m = line.match(/^([!-9;-~]+):\s?(.*)$/);
      if (m) out.push({ name: m[1].toLowerCase(), value: m[2].trim() });
    }
    return out;
  }

  function addrDomain(v) {
    const m = String(v || '').match(/<?([^<>\s"]+@([^<>\s">]+))>?\s*$/) || String(v || '').match(/@([a-z0-9.-]+)/i);
    return m ? (m[2] || m[1]).toLowerCase().replace(/[>;,]$/, '') : '';
  }
  function addr(v) {
    const m = String(v || '').match(/[^<>\s"]+@[^<>\s">,;]+/);
    return m ? m[0].toLowerCase() : '';
  }

  function ipsIn(s) {
    const v4 = (s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(isIPv4);
    const v6 = (s.match(/\[?(?:IPv6:)?([0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7})\]?/gi) || [])
      .map(x => x.replace(/^\[|\]$/g, '').replace(/^IPv6:/i, '')).filter(x => x.split(':').length >= 3 && /[0-9a-f]/i.test(x) && !/^\d+:\d+:\d+$/.test(x));
    return [...v4, ...v6];
  }

  function analyzeHeaders(raw) {
    const headers = headerList(raw);
    if (!headers.length) return { error: 'No headers found. Paste the full "original" or "raw source" of the email, starting with lines like "Received:".' };
    const get = n => headers.filter(h => h.name === n).map(h => h.value);
    const first = n => get(n)[0] || '';

    // Received headers are added top-down by each server; the bottom one is nearest the sender.
    const received = get('received').map((v, i) => {
      const fromPart = (v.match(/\bfrom\s+(.+?)(?=\s+by\s|;|$)/i) || [])[1] || '';
      const byPart = (v.match(/\bby\s+(\S+)/i) || [])[1] || '';
      const date = (v.split(';').pop() || '').trim();
      const ips = ipsIn(fromPart);
      const helo = (fromPart.match(/^(\S+)/) || [])[1] || '';
      return { hop: i, raw: v, from: fromPart, by: byPart, date, ips, helo, publicIps: ips.filter(ip => !isPrivateIP(ip)) };
    });
    const chain = received.slice().reverse();

    let senderIp = '', senderSource = '';
    const xorig = first('x-originating-ip') || first('x-sender-ip') || first('x-real-ip');
    for (const hop of chain) { if (hop.publicIps.length) { senderIp = hop.publicIps[hop.publicIps.length - 1]; senderSource = 'Earliest Received line with a public IP'; break; } }
    if (xorig) { const ip = ipsIn(xorig)[0]; if (ip && !isPrivateIP(ip)) { senderIp = ip; senderSource = 'X-Originating-IP header (the device or webmail client that sent it)'; } }
    const spfIp = (first('received-spf').match(/client-ip=([0-9a-f.:]+)/i) || [])[1];
    if (!senderIp && spfIp) { senderIp = spfIp; senderSource = 'Received-SPF client-ip'; }

    const authText = get('authentication-results').concat(get('arc-authentication-results')).join(' ; ').toLowerCase();
    const res = k => (authText.match(new RegExp(`\\b${k}=(\\w+)`)) || [])[1] || '';
    let spf = res('spf'), dkim = res('dkim'), dmarc = res('dmarc');
    if (!spf) spf = (first('received-spf').match(/^(\w+)/) || [])[1]?.toLowerCase() || '';

    const from = first('from'), replyTo = first('reply-to'), returnPath = first('return-path'), msgId = first('message-id');
    const fromDom = addrDomain(from), replyDom = addrDomain(replyTo), retDom = addrDomain(returnPath);
    const msgDom = (msgId.match(/@([^>]+)>?/) || [])[1]?.toLowerCase() || '';
    const dkimDom = ((get('dkim-signature')[0] || '').match(/\bd=([^;\s]+)/i) || [])[1]?.toLowerCase() || '';

    const findings = [];
    const add = (weight, title, detail) => findings.push({ weight, title, detail });
    const rd = d => registeredDomain(d || '');

    if (spf && !/pass/.test(spf)) add(spf === 'fail' ? 30 : 15, `SPF check: ${spf}`, `The sending server is ${spf === 'fail' ? 'not allowed' : 'not confirmed'} to send mail for this domain.`);
    if (dkim && !/pass/.test(dkim)) add(20, `DKIM check: ${dkim}`, 'The message signature is missing or broken, so it may have been forged or changed on the way.');
    if (dmarc && !/pass|bestguesspass/.test(dmarc)) add(30, `DMARC check: ${dmarc}`, 'The visible "From" domain did not line up with the authenticated sender. A strong sign of spoofing.');
    if (!spf && !dkim && !dmarc) add(10, 'No authentication results', 'There is no SPF, DKIM or DMARC result in these headers, so the sender cannot be verified.');
    if (replyDom && fromDom && rd(replyDom) !== rd(fromDom)) add(25, 'Replies go somewhere else', `It says it is from ${fromDom}, but replies would go to ${replyDom}.`);
    if (retDom && fromDom && rd(retDom) !== rd(fromDom)) add(8, 'Bounce address differs from sender', `Return-Path uses ${retDom} while From uses ${fromDom}. Common with mailing services, suspicious otherwise.`);
    if (dkimDom && fromDom && rd(dkimDom) !== rd(fromDom)) add(6, 'Signed by a different domain', `The DKIM signature belongs to ${dkimDom}, not ${fromDom}.`);
    if (msgDom && fromDom && rd(msgDom) !== rd(fromDom) && !/google|outlook|prod\.outlook|amazonses|sendgrid|mailgun|mail\.gmail/.test(msgDom))
      add(5, 'Message ID from another domain', `The Message-ID was created at ${msgDom}.`);
    const display = (from.match(/^"?([^"<]+?)"?\s*</) || [])[1] || '';
    const dispDom = (display.match(/[a-z0-9-]+\.[a-z]{2,}/i) || [])[0];
    if (dispDom && fromDom && rd(dispDom.toLowerCase()) !== rd(fromDom)) add(25, 'Display name shows a different address', `The name shown is "${display}", but the real address is ${addr(from)}.`);
    for (const [brand, domains] of Object.entries(BRANDS)) {
      if (brand.length >= 4 && new RegExp(`\\b${brand}\\b`, 'i').test(display) && fromDom && !domains.some(d => rd(fromDom) === rd(d))) {
        add(30, `Claims to be ${cap(brand)}`, `The sender name says "${display}" but the mail came from ${fromDom}, which ${cap(brand)} doesn't use.`); break;
      }
    }
    if (/\b(gmail|yahoo|outlook|hotmail|aol|proton|gmx|yandex|mail)\.(com|me|ru)\b/.test(fromDom) && /bank|support|security|team|service|billing|admin|help/i.test(display))
      add(15, 'Free email account posing as a service', `"${display}" is writing from a free ${fromDom} mailbox.`);

    const raw2 = findings.reduce((s, f) => s + f.weight, 0);
    const score = Math.round(100 * (1 - Math.exp(-raw2 / 45)));
    findings.sort((a, b) => b.weight - a.weight);

    return {
      from, fromAddr: addr(from), fromDomain: fromDom, replyTo, returnPath, subject: first('subject'), date: first('date'), messageId: msgId,
      senderIp, senderSource, senderHelo: (chain.find(h => h.publicIps.includes(senderIp)) || {}).helo || '',
      spf, dkim, dmarc, chain, findings, score, level: level(score), mailer: first('x-mailer') || first('user-agent'),
    };
  }

  /* ---------- Link extraction from message text ---------- */

  function extractLinks(text) {
    const t = String(text || '');
    const found = new Set();
    const re = /\b(?:h[tx]{2}ps?|ftp):\/\/(?:\[\.\]|[^\s<>"')\]])+|\bwww\.[^\s<>"')\]]+|\b[a-z0-9-]+(?:\[\.\]|\.)(?:[a-z0-9-]+(?:\[\.\]|\.))*(?:com|net|org|io|co|xyz|top|info|biz|app|me|ru|cn|tk|ml|ga|cf|gq|online|site|link|click|live|shop|us|uk|de|tr|in|ly|gl|gd|to|cc|ws|su|pw|ru|cn|ir)\/[^\s<>"')\]]*/gi;
    for (const m of t.match(re) || []) found.add(m.replace(/[.,;:!?]+$/, ''));
    return [...found].slice(0, 25);
  }

  /* ---------- Advice ---------- */

  function advice(link, mail) {
    const tips = [];
    const ids = new Set((link?.findings || []).map(f => f.id));
    const sev = Math.max(link?.score || 0, mail?.score || 0);
    if (sev >= 35) tips.push({ t: 'Don\'t open the link or reply', d: 'Close the message. If you need to check your account, type the company\'s address yourself or use its official app.' });
    if (ids.has('lookalike') || ids.has('brand')) tips.push({ t: 'Go to the real site yourself', d: `Type the official address by hand${link.findings.find(f => f.id === 'lookalike' || f.id === 'brand') ? '' : ''} instead of trusting any link in the message.` });
    if (ids.has('gov')) tips.push({ t: 'Check aid and fines only on official sites', d: 'Government aid, tax refunds and fines are never checked through a link in an SMS or WhatsApp. Type the official .gov address yourself or call the agency.' });
    if (ids.has('apk')) tips.push({ t: 'Never install an app from a link', d: 'Fake "official" apps can read your SMS codes and drain your bank. Only install from Google Play or the App Store. If you installed one, turn on airplane mode and call your bank now.' });
    if (ids.has('file')) tips.push({ t: 'Don\'t download or open the file', d: 'If it already downloaded, delete it without opening and run a full scan with your antivirus.' });
    if (ids.has('short') || ids.has('redirect')) tips.push({ t: 'Check where it really leads', d: 'Shortened and redirecting links hide their destination. The redirect chain above shows the final stop when lookups are on.' });
    if (ids.has('no-tls')) tips.push({ t: 'Never type passwords on http:// pages', d: 'Without the padlock, anyone on the same network can read what you enter.' });
    if (mail && mail.findings.some(f => /Replies go|Display name|Claims to be/.test(f.title))) tips.push({ t: 'Confirm by another route', d: 'Call or message the person or company using contact details you already have, not the ones in the email.' });
    if (mail && /fail|softfail|none/.test(mail.dmarc + mail.spf)) tips.push({ t: 'Report it as phishing', d: 'Use "Report phishing" in Gmail or Outlook. This trains the filter and protects others in your organisation.' });
    if (sev < 15) tips.push({ t: 'Looks okay, but stay alert', d: 'No strong warning signs were found. Scammers also use real, hacked sites, so be careful if the page asks for passwords or payment.' });
    tips.push({ t: 'Turn on two-step verification', d: 'With an authenticator app or passkey, a stolen password alone won\'t let someone in.' });
    return tips;
  }

  const CLICKED_STEPS = [
    { t: 'Disconnect if you downloaded something', d: 'Turn off Wi-Fi or unplug the network cable, then run a full antivirus scan.' },
    { t: 'Change the password you typed', d: 'Change it from the real site or app, and on every other site where you used the same password.' },
    { t: 'Sign out other sessions', d: 'Most services have "Sign out of all devices" in security settings. Use it, then turn on two-step verification.' },
    { t: 'Call your bank if you entered card details', d: 'Use the number on the back of your card. Ask them to block the card and watch for unknown payments.' },
    { t: 'Watch your accounts', d: 'Check for new forwarding rules in your email, unknown logins, and password-reset emails you did not ask for.' },
    { t: 'Report it', d: 'Tell your IT team if it was a work account. Forward the email to reportphishing@apwg.org and your national cyber-crime centre.' },
  ];

  function decodeSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }
  function truncate(s, n) { return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  const NAMES = { paypal: 'PayPal', icloud: 'iCloud', office365: 'Office 365', dhl: 'DHL', ups: 'UPS', usps: 'USPS', fedex: 'FedEx', docusign: 'DocuSign',
    wellsfargo: 'Wells Fargo', bankofamerica: 'Bank of America', metamask: 'MetaMask', tiktok: 'TikTok', ebay: 'eBay', hmrc: 'HMRC', irs: 'IRS',
    wetransfer: 'WeTransfer', sharepoint: 'SharePoint', onedrive: 'OneDrive', aliexpress: 'AliExpress', cashapp: 'Cash App', hsbc: 'HSBC',
    ptt: 'PTT', edevlet: 'e-Devlet', touchngo: "Touch 'n Go", poslaju: 'Pos Laju', cimb: 'CIMB', myeg: 'MyEG', linkedin: 'LinkedIn', whatsapp: 'WhatsApp', youtube: 'YouTube' };
  function cap(s) { return NAMES[s] || s.charAt(0).toUpperCase() + s.slice(1); }

  const api = { analyzeUrl, analyzeHeaders, extractLinks, advice, CLICKED_STEPS, refang, defang, registeredDomain, isPrivateIP, isIPv4, unicodeHost, level };
  (typeof globalThis !== 'undefined' ? globalThis : root).PhishScope = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : this);
