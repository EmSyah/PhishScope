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
    lazada: ['lazada.com.my', 'lazada.com'], myeg: ['myeg.com.my'],
    publicbank: ['pbebank.com', 'publicbank.com.my'], pbebank: ['pbebank.com'], rhb: ['rhbgroup.com', 'rhb.com.my'], bankislam: ['bankislam.com'],
    ambank: ['ambank.com.my', 'ambankgroup.com'], hongleong: ['hlb.com.my', 'hongleong.com.my'], affin: ['affinbank.com.my', 'affinalways.com'],
    bsn: ['mybsn.com.my', 'bsn.com.my'], bankrakyat: ['bankrakyat.com.my', 'irakyat.com.my'], alliancebank: ['alliancebank.com.my'],
    ocbc: ['ocbc.com.my', 'ocbc.com'], uob: ['uob.com.my', 'uob.com.sg'], agrobank: ['agrobank.com.my'], mbsb: ['mbsbbank.com', 'mbsb.com.my'], tokopedia: ['tokopedia.com'], gojek: ['gojek.com'], grab: ['grab.com'], ptt: ['ptt.gov.tr'], edevlet: ['turkiye.gov.tr'], garanti: ['garantibbva.com.tr'], akbank: ['akbank.com'],
  };

  // Short names people know these brands by; too short to search for inside words, so they only count as a whole part of the address.
  const ALIASES = { m2u: 'maybank', mbb: 'maybank', tng: 'touchngo', hlb: 'hongleong', pbb: 'publicbank', cimbclicks: 'cimb' };
  // Links that open a chat with a stranger instead of a website.
  const CHAT_HOSTS = ['wa.me', 'wa.link', 'chat.whatsapp.com', 'api.whatsapp.com', 'wasap.my', 't.me', 'telegram.me'];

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
    'gov.my': ['str', 'bsh', 'brim', 'sara', 'lhdn', 'hasil', 'jpj', 'pdrm', 'kwsp', 'epf', 'perkeso', 'socso', 'jkm', 'padu', 'mysejahtera', 'mysj', 'ekasih', 'budi', 'mysalam', 'jabatan', 'kerajaan'],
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
    if (/^xn--/.test(label)) return false; // encoded international names look random but are not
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
  const HOMO = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ɡ': 'g', 'ο': 'o', 'α': 'a', 'ν': 'v', 'τ': 't', 'ı': 'i', 'ł': 'l', 'ӏ': 'l' };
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
    if (v === '::1' || v === '::' || /^f[cd]/.test(v) || /^fe[89ab]/.test(v)) return true;
    // IPv4-mapped addresses route to the embedded v4, and URL parsing may hand us the hex form
    // (::ffff:a9fe:a9fe) as well as dotted (::ffff:169.254.169.254), so check the embedded v4 either way.
    const m = v.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/) || v.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (m) return isPrivateIP(m[2] ? `${parseInt(m[1], 16) >> 8}.${parseInt(m[1], 16) & 255}.${parseInt(m[2], 16) >> 8}.${parseInt(m[2], 16) & 255}` : m[1]);
    return false;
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

  const NAMES = { paypal: 'PayPal', icloud: 'iCloud', office365: 'Office 365', dhl: 'DHL', ups: 'UPS', usps: 'USPS', fedex: 'FedEx', docusign: 'DocuSign',
    wellsfargo: 'Wells Fargo', bankofamerica: 'Bank of America', metamask: 'MetaMask', tiktok: 'TikTok', ebay: 'eBay', hmrc: 'HMRC', irs: 'IRS',
    wetransfer: 'WeTransfer', sharepoint: 'SharePoint', onedrive: 'OneDrive', aliexpress: 'AliExpress', cashapp: 'Cash App', hsbc: 'HSBC',
    ptt: 'PTT', edevlet: 'e-Devlet', touchngo: "Touch 'n Go", poslaju: 'Pos Laju', cimb: 'CIMB', myeg: 'MyEG', publicbank: 'Public Bank', pbebank: 'Public Bank', rhb: 'RHB', bankislam: 'Bank Islam', ambank: 'AmBank',
    hongleong: 'Hong Leong Bank', affin: 'Affin Bank', bsn: 'BSN', bankrakyat: 'Bank Rakyat', alliancebank: 'Alliance Bank', ocbc: 'OCBC', uob: 'UOB', mbsb: 'MBSB', linkedin: 'LinkedIn', whatsapp: 'WhatsApp', youtube: 'YouTube' };

  /* ---------- Link analysis ----------
     Every finding is { id, weight, p }: an id, its weight in the score, and the values its sentence needs.
     The sentences themselves live in i18n.js, in English and Malay. */

  function analyzeUrl(raw) {
    const findings = [];
    const add = (id, weight, p = {}) => findings.push({ id, weight, p });
    const input = String(raw || '').trim();
    if (!input) return { error: 'empty' };
    if (input.length > 4096) return { error: 'toolong' };

    const fixed = refang(input);
    let u;
    try { u = new URL(fixed); } catch (e) { return { error: 'notlink' }; }

    const scheme = u.protocol.replace(':', '').toLowerCase();
    if (['javascript', 'data', 'vbscript', 'file', 'blob'].includes(scheme)) {
      add('scheme', 60, { scheme });
      return finish(input, fixed, u, '', '', findings, { scheme });
    }
    if (!['http', 'https', 'ftp'].includes(scheme)) return { error: 'notlink' };

    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (!host || (!host.includes('.') && !isIPv6(host))) return { error: 'notlink' };
    // The host as typed: the URL parser turns 0xb9dc652d or 3118228781 into 185.220.101.45 before any check sees it.
    const typedHost = fixed.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].split('@').pop().replace(/:\d+$/, '').toLowerCase().replace(/\.$/, '');
    const shown = unicodeHost(host);
    const reg = registeredDomain(host);
    const regLabel = reg.split('.')[0];
    const tld = host.split('.').pop();
    const path = decodeSafe(u.pathname + u.search + u.hash).toLowerCase();
    const ext = ((u.pathname.match(/\.([a-z0-9]{1,5})$/i) || [])[1] || '').toLowerCase();
    const sub = host.endsWith(reg) ? host.slice(0, -reg.length).replace(/\.$/, '') : '';
    const bareIp = isIPv4(host) || isIPv6(host);

    if (bareIp) add('ip-host', 30, { host });
    if (isIPv4(host) && typedHost !== host) add('ip-obf', 35, {});
    if (scheme === 'http') add('no-tls', 10, {});
    const userinfo = u.username || u.password || /@/.test(input.split('?')[0].replace(/^[a-z]+:\/\//i, '').split('/')[0]);
    // Text before an @ that looks like a web address (maybank2u.com.my@evil.com) is never innocent.
    if (userinfo) add('userinfo', /\./.test(decodeSafe(u.username)) ? 60 : 35, { host });
    // International letters are normal (bücher.de, пример.рф); the trick is a name that mixes look-alike alphabets,
    // or one written wholly in letters that look Latin (Cyrillic "аррӏе").
    const fakeLatin = l => ['Latin', 'Cyrillic', 'Greek', 'Armenian'].filter(sc => new RegExp(`\\p{Script=${sc}}`, 'u').test(l)).length > 1 ||
      (/[^\x00-\x7f]/.test(l) && [...l].every(c => /[a-z0-9-]/.test(c) || (HOMO[c] && !/\p{Script=Latin}/u.test(c))));
    if (shown.split('.').some(fakeLatin)) add('puny', 35, { shown });
    if (RISKY_TLDS.includes(tld)) add('tld', 12, { tld });
    const shortener = SHORTENERS.includes(reg) || SHORTENERS.includes(host);
    if (shortener) add('short', 15, { host });
    const free = FREE_HOSTS.find(f => host === f || host.endsWith('.' + f));
    if (free) add('freehost', 15, { free });
    if (sub && sub.split('.').length >= 3) add('subdomains', 12, { sub, reg });
    if (host.length > 45) add('longhost', 8, { n: host.length });
    if (input.length > 120) add('longurl', 6, { n: input.length });
    if (!/^xn--/.test(regLabel) && (regLabel.match(/-/g) || []).length >= 2) add('hyphens', 10, { reg });
    if (/\d{4,}/.test(regLabel)) add('digits', 6, { reg });
    if (u.port && !['80', '443'].includes(u.port)) add('port', 12, { port: u.port });
    if (/%(2e|2f|40|3a)/i.test(u.hostname + u.pathname)) add('encoded', 10, {});
    const redirParam = [...u.searchParams.entries()].find(([k, v]) => /^(url|u|r|redirect|redir|next|goto|dest|destination|target|link|continue|return|returnurl|q)$/i.test(k) && /^(https?:|\/\/|www\.)/i.test(v));
    if (redirParam) add('redirect', 18, { param: redirParam[0], to: truncate(redirParam[1], 60) });
    if (/\/\/.+\/\/|\/https?:/i.test(u.pathname)) add('embedurl', 12, {});
    if (ext && DANGEROUS_EXT.includes(ext)) add('file', 30, { ext });
    if (CHAT_HOSTS.includes(host) || CHAT_HOSTS.includes(reg)) add('chat', 12, { host });
    if (host === 'drive.google.com' && /export=download|\/uc\b/.test(u.pathname + u.search)) add('dl-host', 25, {});
    // A login page or script inside a website's upload folder means the site was broken into.
    if (/\/wp-(content|includes)\//.test(path) && /login|signin|verify|\.php|\.html?(\?|$)/.test(path)) add('hacked', 25, {});

    const baitHits = BAIT_WORDS.filter(w => new RegExp(`(^|[^a-z])${w}([^a-z]|$)`).test(host + ' ' + path) || host.includes(w))
      .filter((w, i, a) => !a.some(o => o !== w && o.includes(w)));
    if (baitHits.length >= 2) add('bait-many', Math.min(20, 6 + baitHits.length * 3), { words: baitHits.slice(0, 4) });
    else if (baitHits.length === 1) add('bait-one', 5, { word: baitHits[0] });

    const hostTokens = host.split(/[.\-_]/);
    const tokens = hostTokens.concat(path.split(/[^a-z0-9]+/));
    const subTokens = sub.split(/[.\-_]/).filter(Boolean);
    if (!bareIp && looksRandom(regLabel)) add('random', 22, { reg });
    const apk = /apk/.test(regLabel) || tokens.includes('apk') || ext === 'apk';
    if (apk) add('apk', 18, {});
    let govHit = null;
    for (const [suffix, names] of Object.entries(GOV_SCHEMES)) {
      const real = reg.endsWith('.' + suffix) || reg === suffix || (suffix === 'gov' && tld === 'gov');
      const name = names.find(n => hostTokens.includes(n));
      if (name && !real) { govHit = { name, suffix }; break; }
    }
    const govWord = GOV_WORDS.find(w => subTokens.includes(w) || regLabel.split('-').includes(w));
    const isGovDomain = /(^|\.)(gov|go|gob|gouv|govt)\.[a-z]{2}$|\.gov$|\.mil$/.test(reg) || /\.(gov|go|gob|gouv)\.[a-z]{2}$/.test(host);
    if (govHit) add('gov-scheme', 40, { name: govHit.name.toUpperCase(), suffix: govHit.suffix, reg });
    else if (govWord && !isGovDomain) add('gov-word', 30, { word: govWord, reg });
    const subBait = BAIT_WORDS.filter(w => subTokens.includes(w));
    if (subBait.length && sub && !BRANDS[regLabel] && (looksRandom(regLabel) || govHit)) add('subbait', 12, { sub, reg });

    // Brand impersonation: the brand's name appears, but the registered domain is not theirs.
    const hayHost = deconfuse(shown.replace(/[^\p{L}a-z0-9.\-]/gu, ''));
    let brandHit = null, lookalike = null;
    for (const [brand, domains] of Object.entries(BRANDS)) {
      const owns = domains.some(d => reg === d || host === d || host.endsWith('.' + d));
      // On a site anyone can publish to (Google Sites, Forms), the platform owning the address says nothing about the page.
      if (owns && !free) { brandHit = { brand, legit: true }; break; }
      if (owns) continue;
      const aliased = Object.keys(ALIASES).some(a => ALIASES[a] === brand && hostTokens.includes(a));
      if (aliased || (brand.length < 4 && hostTokens.includes(brand)) || (brand.length >= 4 && (hayHost.includes(brand) || (path.includes(brand) && brand.length >= 5)))) {
        brandHit = brandHit || { brand, legit: false, where: aliased || brand.length < 4 || hayHost.includes(brand) ? 'address' : 'path' };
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
    if (lookalike) add('lookalike', 45, { brand: cap(lookalike.brand), reg, real: lookalike.real });
    else if (brandHit && !brandHit.legit) add(brandHit.where === 'address' ? 'brand-host' : 'brand-path', brandHit.where === 'address' ? 35 : 20,
      { brand: cap(brandHit.brand), raw: brandHit.brand, reg, real: BRANDS[brandHit.brand][0] });

    return finish(input, fixed, u, host, reg, findings, {
      shown, brandHit, lookalike, tld, scheme, ext, apk, shortener, redirParam: !!redirParam, gov: govHit || govWord, baitHits,
    });
  }

  function finish(input, fixed, u, host, reg, findings, x = {}) {
    let score = scoreOf(findings);
    findings.sort((a, b) => b.weight - a.weight);
    // A chat link on WhatsApp's or Telegram's own address still leads to a stranger, so it gets no brand trust.
    const trusted = !!(x.brandHit && x.brandHit.legit && findings.every(f => f.weight < 20 && f.id !== 'chat'));
    if (trusted) score = Math.min(score, 14); // stays in the low band
    return {
      input, url: fixed, host, registered: reg, shownHost: x.shown || host, scheme: x.scheme || u.protocol.replace(':', ''),
      path: u.pathname, defanged: defang(fixed), findings, score, level: level(score), trustedBrand: trusted ? cap(x.brandHit.brand) : null,
      signals: {
        brand: x.lookalike ? cap(x.lookalike.brand) : x.brandHit && !x.brandHit.legit ? cap(x.brandHit.brand) : null,
        ext: x.ext || '', apk: !!x.apk, shortener: !!x.shortener, redirect: !!x.redirParam, gov: !!x.gov, bait: x.baitHits || [],
      },
    };
  }

  function scoreOf(list) {
    // Diminishing returns, so many small signals don't pin the meter at 100.
    return Math.round(100 * (1 - Math.exp(-list.reduce((s, f) => s + f.weight, 0) / 45)));
  }

  function level(score) {
    if (score >= 65) return 'danger';
    if (score >= 35) return 'suspicious';
    if (score >= 15) return 'caution';
    return 'low';
  }

  /* ---------- What happens if it is clicked ----------
     Each step is { id, p, seen }. seen = true when the server actually observed it; false when it is predicted from the link. */

  const LOGIN_WORDS = ['login', 'log-in', 'signin', 'sign-in', 'verify', 'verification', 'validate', 'password', 'account', 'akaun', 'auth',
    'authenticate', 'webscr', 'unlock', 'suspend', 'suspended', 'locked', 'pengesahan', 'verifikasi', 'dogrulama', 'reset', 'recovery', 'seed', 'wallet'];
  const PAY_WORDS = ['payment', 'billing', 'invoice', 'refund', 'tax', 'customs', 'bayaran', 'pulangan', 'cukai', 'saman', 'tuntutan', 'pajak',
    'tilang', 'pembayaran', 'pencairan', 'odeme', 'iade', 'ceza', 'pago', 'pagamento', 'multa', 'reembolso', 'claim', 'klaim', 'prize', 'reward', 'hadiah', 'bantuan', 'bansos'];
  const DELIVERY_WORDS = ['delivery', 'parcel', 'package', 'tracking', 'customs', 'bungkusan', 'resi', 'kargo', 'entrega'];

  function predictOutcome(link, live) {
    const steps = [];
    const add = (id, p = {}, seen = false) => steps.push({ id, p, seen });
    if (!link) return steps;
    const s = link.signals || {}, bait = s.bait || [];
    const has = list => bait.some(w => list.includes(w));

    if (link.findings.some(f => f.id === 'scheme')) { add('o-code', { scheme: link.scheme }); return steps; }

    // What the server saw, when it could look.
    const rc = live && live.redirects;
    if (rc && rc.hops && rc.hops.length) {
      const hops = rc.hops.filter(h => !h.error);
      if (hops.length > 1) add('o-redirects', { n: hops.length - 1, final: registeredDomain(hostOf(rc.final)) }, true);
      const last = rc.hops[rc.hops.length - 1];
      if (last.error) add('o-unreachable', {}, true);
      else if (last.status >= 400) add('o-gone', { status: last.status }, true);
      if (rc.download) add(rc.download.apk ? 'o-dl-apk' : 'o-dl', { name: rc.download.filename || '', type: rc.download.type || '' }, true);
      const pg = rc.page;
      if (pg) {
        if (pg.titleBrand) add('o-title-brand', { brand: cap(pg.titleBrand), title: truncate(pg.title, 70) }, true);
        else if (pg.title) add('o-title', { title: truncate(pg.title, 70) }, true);
        const asks = [];
        if (pg.password) asks.push('password');
        if (pg.otp) asks.push('otp');
        if (pg.card) asks.push('card');
        if (pg.ic) asks.push('ic');
        if (pg.phone) asks.push('phone');
        if (asks.length) add('o-asks', { asks }, true);
        if (pg.externalForm) add('o-sends', { to: pg.externalForm }, true);
        if (pg.telegram) add('o-telegram', {}, true);
        if (pg.metaRefresh || pg.jsRedirect) add('o-script-redirect', {}, true);
        if (!asks.length && !pg.telegram && !rc.download && link.score < 35) add('o-plain', {}, true);
      }
      if (live.finalCheck && live.finalCheck.score >= 35 && !steps.some(x => x.id === 'o-title-brand')) add('o-final-risky', { score: live.finalCheck.score }, true);
      // Return what was seen, unless the page could not be looked at: then add what the link itself suggests.
      if (steps.length && (rc.page || rc.download)) return steps;
    }

    // Predicted from the link alone.
    if (s.shortener || s.redirect) add('o-hidden');
    if (s.apk || s.ext === 'apk') add('o-dl-apk', {}, false);
    else if (s.ext && DANGEROUS_EXT.includes(s.ext)) add('o-dl', { name: '', type: '.' + s.ext }, false);
    if (s.gov) add('o-gov');
    else if (s.brand && (has(LOGIN_WORDS) || link.score >= 35)) add('o-fake-login', { brand: s.brand });
    else if (has(LOGIN_WORDS) && link.score >= 35) add('o-login');
    if (has(PAY_WORDS) && link.score >= 35) add('o-pay');
    if (has(DELIVERY_WORDS) && link.score >= 35) add('o-delivery');
    if (!steps.some(x => !x.seen) && !steps.some(x => x.id === 'o-unreachable' || x.id === 'o-gone')) add(link.score >= 35 ? 'o-unknown-risky' : 'o-normal', { host: link.registered || link.host });
    return steps;
  }

  function hostOf(url) { try { return new URL(url).hostname.toLowerCase(); } catch (e) { return ''; } }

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
    const text = String(raw || '');
    if (text.length > 500000) return { error: 'toolong' };
    const headers = headerList(text);
    if (!headers.length || !headers.some(h => ['received', 'from', 'subject', 'authentication-results', 'return-path', 'message-id'].includes(h.name))) return { error: 'noheaders' };
    const get = n => headers.filter(h => h.name === n).map(h => h.value);
    const first = n => get(n)[0] || '';

    // Each server adds a Received line at the top, so the bottom one is nearest the sender.
    const received = get('received').map((v, i) => {
      const fromPart = (v.match(/\bfrom\s+(.+?)(?=\s+by\s|;|$)/i) || [])[1] || '';
      const byPart = (v.match(/\bby\s+(\S+)/i) || [])[1] || '';
      const date = (v.split(';').pop() || '').trim();
      const ips = ipsIn(fromPart);
      const helo = (fromPart.match(/^(\S+)/) || [])[1] || '';
      return { hop: i, from: fromPart, by: byPart, date: v.includes(';') ? date : '', ips, helo, publicIps: ips.filter(ip => !isPrivateIP(ip)) };
    });
    const chain = received.slice().reverse();

    let senderIp = '', senderSource = '';
    const xorig = first('x-originating-ip') || first('x-sender-ip') || first('x-real-ip');
    for (const hop of chain) { if (hop.publicIps.length) { senderIp = hop.publicIps[hop.publicIps.length - 1]; senderSource = 'received'; break; } }
    if (xorig) { const ip = ipsIn(xorig)[0]; if (ip && !isPrivateIP(ip)) { senderIp = ip; senderSource = 'xorig'; } }
    const spfIp = (first('received-spf').match(/client-ip=([0-9a-f.:]+)/i) || [])[1];
    if (!senderIp && spfIp) { senderIp = spfIp; senderSource = 'spf'; }

    const authText = get('authentication-results').concat(get('arc-authentication-results')).join(' ; ').toLowerCase();
    const res = k => (authText.match(new RegExp(`\\b${k}=(\\w+)`)) || [])[1] || '';
    let spf = res('spf');
    const dkim = res('dkim'), dmarc = res('dmarc');
    if (!spf) spf = ((first('received-spf').match(/^(\w+)/) || [])[1] || '').toLowerCase();

    const from = first('from'), replyTo = first('reply-to'), returnPath = first('return-path'), msgId = first('message-id');
    const fromDom = addrDomain(from), replyDom = addrDomain(replyTo), retDom = addrDomain(returnPath);
    const msgDom = ((msgId.match(/@([^>]+)>?/) || [])[1] || '').toLowerCase();
    const dkimDom = (((get('dkim-signature')[0] || '').match(/\bd=([^;\s]+)/i) || [])[1] || '').toLowerCase();

    const findings = [];
    const add = (id, weight, p = {}) => findings.push({ id, weight, p });
    const rd = d => registeredDomain(d || '');

    if (spf && !/pass/.test(spf)) add(spf === 'fail' ? 'm-spf-fail' : 'm-spf-weak', spf === 'fail' ? 30 : 15, { v: spf });
    if (dkim && !/pass/.test(dkim)) add('m-dkim', 20, { v: dkim });
    if (dmarc && !/pass|bestguesspass/.test(dmarc)) add('m-dmarc', 30, { v: dmarc });
    if (!spf && !dkim && !dmarc) add('m-noauth', 10, {});
    if (replyDom && fromDom && rd(replyDom) !== rd(fromDom)) add('m-replyto', 25, { from: fromDom, reply: replyDom });
    if (retDom && fromDom && rd(retDom) !== rd(fromDom)) add('m-return', 8, { from: fromDom, ret: retDom });
    if (dkimDom && fromDom && rd(dkimDom) !== rd(fromDom)) add('m-dkimdom', 6, { from: fromDom, dkim: dkimDom });
    if (msgDom && fromDom && rd(msgDom) !== rd(fromDom) && !/google|outlook|amazonses|sendgrid|mailgun|mail\.gmail/.test(msgDom)) add('m-msgid', 5, { dom: msgDom });
    const display = (from.match(/^"?([^"<]+?)"?\s*</) || [])[1] || '';
    const dispDom = (display.match(/[a-z0-9-]+\.[a-z]{2,}/i) || [])[0];
    if (dispDom && fromDom && rd(dispDom.toLowerCase()) !== rd(fromDom)) add('m-display', 25, { display, addr: addr(from) });
    for (const [brand, domains] of Object.entries(BRANDS)) {
      const flat = display.toLowerCase(), squashed = flat.replace(/[\s._-]+/g, '');
      if (brand.length >= 4 && (new RegExp(`\\b${brand}\\b`).test(flat) || (brand.length >= 5 && squashed.includes(brand))) && fromDom && !domains.some(d => rd(fromDom) === rd(d))) {
        add('m-claims', 30, { brand: cap(brand), display, from: fromDom }); break;
      }
    }
    if (/\b(gmail|yahoo|outlook|hotmail|aol|proton|gmx|yandex|mail)\.(com|me|ru)\b/.test(fromDom) && /bank|support|security|team|service|billing|admin|help|kerajaan|jabatan|pejabat/i.test(display))
      add('m-freemail', 15, { display, from: fromDom });

    const score = scoreOf(findings);
    findings.sort((a, b) => b.weight - a.weight);
    return {
      from, fromAddr: addr(from), fromDomain: fromDom, replyTo, returnPath, subject: first('subject'), date: first('date'), messageId: msgId,
      senderIp, senderSource, senderHelo: (chain.find(h => h.publicIps.includes(senderIp)) || {}).helo || '',
      spf, dkim, dmarc, chain, findings, score, level: level(score), mailer: first('x-mailer') || first('user-agent'),
    };
  }

  /* ---------- Link extraction from message text ---------- */

  function extractLinks(text) {
    const t = String(text || '').slice(0, 500000);
    const found = new Set();
    const re = /\b(?:h[tx]{2}ps?|ftp):\/\/(?:\[\.\]|[^\s<>"')\]])+|\bwww\.[^\s<>"')\]]+|\b[a-z0-9-]+(?:\[\.\]|\.)(?:[a-z0-9-]+(?:\[\.\]|\.))*(?:com|net|org|io|co|xyz|top|info|biz|app|me|ru|cn|tk|ml|ga|cf|gq|online|site|link|click|live|shop|us|uk|de|tr|in|ly|gl|gd|to|cc|ws|su|pw|ir|my|id|sg|ph|vip|cyou|icu|sbs|cfd|bond)\/[^\s<>"')\]]*/gi;
    for (const m of t.match(re) || []) found.add(m.replace(/[.,;:!?]+$/, ''));
    return [...found].slice(0, 25);
  }

  /* ---------- Advice ---------- */

  function advice(link, mail, qr) {
    const tips = [];
    const ids = new Set([...(link?.findings || []), ...(qr?.findings || [])].map(f => f.id));
    const sev = Math.max(link?.score || 0, mail?.score || 0, qr?.score || 0);
    const t = id => tips.push(id);
    if (qr?.kind === 'whatsapp' || qr?.kind === 'login-qr') t('a-qr-login');
    if (qr?.kind === 'payment') t('a-qr-pay');
    if (qr && sev >= 35) t('a-qr-sticker');
    if (sev >= 35 && (link || mail)) t('a-dont-open');
    if (ids.has('gov-scheme') || ids.has('gov-word')) t('a-gov');
    if (ids.has('apk') || ids.has('o-dl-apk') || ids.has('live-apk')) t('a-apk');
    if (ids.has('lookalike') || ids.has('brand-host') || ids.has('brand-path')) t('a-real-site');
    if (ids.has('file')) t('a-file');
    if (ids.has('short') || ids.has('redirect')) t('a-hidden');
    if (ids.has('no-tls')) t('a-no-tls');
    if (mail && mail.findings.some(f => ['m-replyto', 'm-display', 'm-claims'].includes(f.id))) t('a-confirm');
    if (mail && /fail|softfail|none/.test(mail.dmarc + mail.spf)) t('a-report-mail');
    if (sev < 15) t('a-stay-alert');
    t('a-2fa');
    return tips;
  }

  const CLICKED_STEPS = ['c-disconnect', 'c-password', 'c-signout', 'c-bank', 'c-watch', 'c-report'];

  function decodeSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }
  function truncate(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function cap(s) { return NAMES[s] || s.charAt(0).toUpperCase() + s.slice(1); }

  const api = {
    analyzeUrl, analyzeHeaders, extractLinks, advice, predictOutcome, CLICKED_STEPS, refang, defang, registeredDomain,
    isPrivateIP, isIPv4, isIPv6, unicodeHost, level, scoreOf, BRANDS, GOV_SCHEMES, cap, truncate,
  };
  (typeof globalThis !== 'undefined' ? globalThis : root).PhishScope = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : this);
