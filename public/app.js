{
  'use strict';
  const P = window.PhishScope, I = window.PhishScopeI18n, Q = window.PhishScopeQR;
  const $ = id => document.getElementById(id);
  // Everything that comes from a link, an email, a QR code or a lookup passes through esc() before it reaches the page.
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const reduceMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage unavailable */ } },
    del(k) { try { localStorage.removeItem(k); } catch (e) { /* storage unavailable */ } },
  };

  /* ---------- Samples ---------- */

  const tlv = (id, v) => id + String(v.length).padStart(2, '0') + v;
  const emvSample = (() => {
    // A shop's real payment code, then the same code with a scammer's name swapped in (its checksum no longer matches).
    const body = name => tlv('00', '01') + tlv('01', '11') + tlv('26', tlv('00', 'A0000006150001') + tlv('01', '890053') + tlv('02', '0123456789')) +
      tlv('52', '5812') + tlv('53', '458') + tlv('58', 'MY') + tlv('59', name) + tlv('60', 'KUALA LUMPUR') + '6304';
    const real = body('RESTORAN SELERA KITA');
    return body('ALI ENTERPRISE TRADING') + Q.crc16(real);
  })();
  const SAMPLES = {
    // Every sample uses .example, a name reserved so that it can never be a real website.
    link: 'hxxps://str-semakan.bantuan-rakyat[.]example/permohonan/login',
    safe: 'https://www.hasil.gov.my/',
    qr: emvSample,
    mail: `Received: from mx2.mailhost.example (mx2.mailhost.example [10.12.0.8])
        by inbox.example.org with ESMTPS id 4f1c; Tue, 15 Dec 2026 08:42:19 +0800
Received: from vps-2231.cheaphost.example (unknown [203.0.113.45])
        by mx2.mailhost.example with SMTP id a91; Tue, 15 Dec 2026 08:42:16 +0800
Authentication-Results: inbox.example.org; spf=softfail smtp.mailfrom=maybank2u.com.my; dkim=none; dmarc=fail header.from=maybank2u.com.my
From: "Maybank Security" <alert@maybank2u-secure-centre.example>
Reply-To: maybank.helpdesk.my@freemail.example
Return-Path: <bounce@vps-2231.cheaphost.example>
To: you@example.org
Subject: Akaun anda telah disekat / Your account is suspended
Date: Tue, 15 Dec 2026 08:42:10 +0800
Message-ID: <7731.x@vps-2231.cheaphost.example>
X-Mailer: PHPMailer 6.1

Pelanggan yang dihormati,
Kami mengesan aktiviti luar biasa. Sahkan akaun anda dalam masa 24 jam:
https://maybank2u.com.my.secure-verify.example/m2u/login?id=88213
Jejak bayaran balik anda di https://pautan-pendek.example/3pPx9Qa`,
  };

  /* ---------- State ---------- */

  let T = I.make('en');
  let mode = 'link', live = null, sources = {}, lastErr = null;
  let lastLink = null, lastLive = null, liveState = 'off', liveError = '';
  let lastMail = null, mailIpInfo = null, lastQr = null, lastIp = null, sampleShown = false;
  let curLvl = '', legendPick = null, quizAns = {};

  /* ---------- Language ---------- */

  function pickLang() {
    const h = location.hash.replace('#', '');
    if (h === 'ms' || h === 'en') return h;
    const saved = store.get('phishscope.lang');
    if (saved === 'ms' || saved === 'en') return saved;
    return 'ms'; // Malay first: the community this is made for
  }

  function setLang(lang, remember) {
    T = I.make(lang);
    document.documentElement.lang = T.lang;
    if (remember) {
      store.set('phishscope.lang', T.lang);
      try { history.replaceState(null, '', '#' + T.lang); } catch (e) { /* sandboxed frame */ }
    }
    for (const el of document.querySelectorAll('[data-t]')) el.textContent = T.ui(el.dataset.t);
    for (const el of document.querySelectorAll('[data-t-ph]')) el.placeholder = T.ui(el.dataset.tPh);
    for (const el of document.querySelectorAll('[data-t-aria]')) el.setAttribute('aria-label', T.ui(el.dataset.tAria));
    $('langShort').textContent = T.ui('langShort');
    $('langLong').textContent = T.ui('lang');
    $('langBtn').lang = T.lang === 'ms' ? 'en' : 'ms';
    $('langBtn').title = T.ui('lang');
    renderStatic();
    renderStatus();
    renderLegend();
    renderAll();
  }

  /* ---------- Shared rendering ---------- */

  const LEVELS = ['low', 'caution', 'suspicious', 'danger'];
  const ZONE = { low: 'zLow', caution: 'zCaution', suspicious: 'zSuspicious', danger: 'zDanger' };
  // The band icons live once in the legend markup; everything else reuses them.
  const icon = (lvl, cls = '') => { const i = document.querySelector(`.b-${lvl} .ic`); return i ? i.outerHTML.replace('class="ic"', `class="ic ${cls}"`) : ''; };

  // The number counts up to the score so the result reads as a moment, not a flash.
  let shownScore = 0;
  function countTo(score) {
    const el = $('num'), suffix = `<small>${esc(T.ui('risk'))}</small>`, from = shownScore;
    shownScore = score; cancelAnimationFrame(countTo.raf);
    if (reduceMotion() || from === score) { el.innerHTML = `${esc(score)}${suffix}`; return; }
    const t0 = performance.now();
    const step = now => {
      const k = Math.min(1, (now - t0) / 600), e = 1 - Math.pow(2, -10 * k);
      el.innerHTML = `${Math.round(from + (score - from) * (k < 1 ? e : 1))}${suffix}`;
      if (k < 1) countTo.raf = requestAnimationFrame(step);
    };
    countTo.raf = requestAnimationFrame(step);
  }

  // What was checked and when, inside the board, so a screenshot cannot be passed off for another link.
  function stampText() {
    const what = lastLink ? lastLink.registered || lastLink.host : lastMail ? lastMail.fromAddr || lastMail.subject : lastQr ? qrLabel(lastQr) : '';
    return what && !sampleShown ? T.ui('stamp', { d: what, t: new Date().toLocaleDateString(T.lang === 'ms' ? 'ms-MY' : 'en-GB') }) : '';
  }

  function setMeter(score, lvl, sub) {
    countTo(score);
    $('pointer').style.left = Math.max(0, Math.min(100, score)) + '%';
    const v = $('verdict');
    const [title, deflt] = T.verdict(lvl);
    $('pointer').style.visibility = '';
    v.className = 'verdict ' + lvl;
    v.innerHTML = `${icon(lvl)}<div><b>${esc(title)}</b><span>${esc(sub || deflt)}</span></div>`;
    curLvl = lvl;
    $('board').dataset.level = lvl;
    $('board').classList.toggle('is-sample', sampleShown);
    $('stamp').textContent = stampText();
    $('calm').textContent = lvl === 'danger' || lvl === 'suspicious' ? T.ui('calm') : '';
    $('action').textContent = T.ui('act.' + lvl);
    $('shareBtn').hidden = lvl === 'low';
    $('announce').textContent = T.ui('announce', { v: title, s: score, a: T.ui('act.' + lvl) });
    renderLegend();
  }

  // While lookups run, a link with no warning yet is shown as "checking", never as green.
  function setChecking() {
    const v = $('verdict');
    v.className = 'verdict';
    v.innerHTML = `<div><b><span class="spin"></span>${esc(T.ui('checking'))}</b><span>${esc(T.ui('checkingSub'))}</span></div>`;
    $('board').dataset.level = ''; curLvl = '';
    $('calm').textContent = ''; $('action').textContent = T.ui('act.wait'); $('shareBtn').hidden = true;
    renderLegend();
  }

  // Pull the first link out of a whole pasted message ("Tahniah! Mohon di https://… sekarang").
  const pick = text => { const t = String(text).trim(), l = /\s/.test(t) && P.extractLinks(t); return l && l.length ? l[0] : t; };

  function renderLegend() {
    const show = legendPick || curLvl;
    for (const b of document.querySelectorAll('.band')) {
      b.setAttribute('aria-pressed', String(b.dataset.band === show));
      const here = b.querySelector('.here');
      if (here) here.remove();
      if (b.dataset.band === curLvl) b.querySelector('span').insertAdjacentHTML('beforeend', `<small class="here">${esc(T.ui('youAreHere'))}</small>`);
    }
    $('legendInfo').textContent = show ? T.ui('band.' + show) : T.ui('legendHint');
  }

  const tile = (k, v, sub, cls = '') => v ? `<div class="tile ${cls}"><span>${esc(k)}</span><b>${esc(v)}</b>${sub ? `<small>${esc(sub)}</small>` : ''}</div>` : '';
  const lookupText = state => state === 'failed' || state === 'sample' ? '—' : T.ui(state === 'loading' ? 'tPending' : 'tOffline');
  const whereOf = g => g.private ? T.ui('privateNet') : g.cdn ? T.ui('behindCdn', { cdn: g.cdn }) : place(g) || countryName(g.net && g.net.country) || '—';

  function findingsHTML(list, emptyText) {
    if (!list.length) return `<p class="empty">${esc(emptyText)}</p>`;
    return list.map(f => {
      const [t, d] = T.finding(f);
      return `<div class="finding"><div class="w">+${esc(f.weight)}<div class="bar"><i style="width:${Math.min(100, f.weight * 2)}%"></i></div></div>
        <div><h3>${esc(t)}</h3><p>${esc(d)}</p></div></div>`;
    }).join('');
  }

  const fact = (k, vHtml) => vHtml ? `<dt>${esc(k)}</dt><dd>${vHtml}</dd>` : '';
  const factT = (k, v) => v ? fact(k, esc(v)) : '';
  const fmtDate = d => { const t = Date.parse(d); return isNaN(t) ? String(d || '') : new Date(t).toLocaleDateString(T.lang === 'ms' ? 'ms-MY' : 'en-GB', { year: 'numeric', month: 'short', day: 'numeric' }); };
  const place = g => [g.city, g.region, countryName(g.country)].filter(Boolean).filter((x, i, a) => a.indexOf(x) === i).join(', ');
  const countryName = cc => { try { return cc && /^[A-Z]{2}$/i.test(cc) ? new Intl.DisplayNames([T.lang], { type: 'region' }).of(cc.toUpperCase()) : cc; } catch (e) { return cc; } };
  const copyBtn = (v, msgKey) => `<button type="button" class="ghost" data-copy="${esc(v)}" data-msg="${esc(msgKey || 'copied')}">${esc(T.ui('copy'))}</button>`;

  // Location, owner and abuse contact of one IP, the same wherever an IP is shown.
  function ipRows(g, extraAbuse = []) {
    const n = g.net || {};
    let rows = '';
    if (g.private) rows += factT(T.ui('location'), T.ui('privateNet'));
    else if (g.cdn) rows += fact(T.ui('location'), `${esc(T.ui('behindCdn', { cdn: g.cdn }))}<small>${esc(T.ui('cdnNote', { cdn: g.cdn }))}</small>`);
    else if (g.country) rows += fact(T.ui('location'), `${esc(place(g))}${g.lat != null ? `<small>${esc(Number(g.lat).toFixed(3))}, ${esc(Number(g.lon).toFixed(3))}</small>` : ''}`);
    else if (n.country) rows += factT(T.ui('location'), T.ui('locRegistry', { c: countryName(n.country) }));
    else if (g.error) rows += factT(T.ui('location'), T.ui('unavailable', { e: T.net(g.error) }));
    if (g.org || g.isp) rows += factT(T.ui('network'), [g.org || g.isp, g.asn ? 'AS' + g.asn : ''].filter(Boolean).join(' · '));
    if (n.org || n.netName) rows += factT(T.ui('hostCo'), [n.org, n.netName && n.netName !== n.org ? `(${n.netName})` : ''].filter(Boolean).join(' '));
    if (n.address) rows += factT(T.ui('hostAddr'), n.address + (n.country && !n.address.includes(n.country) ? `, ${n.country}` : ''));
    const abuse = [n.abuse, ...extraAbuse].filter(Boolean).filter((x, i, a) => a.indexOf(x) === i);
    if (abuse.length) rows += fact(T.ui('abuse'), abuse.map(a => `<div class="copyrow"><span class="mono">${esc(a)}</span>${copyBtn(a)}</div>`).join(''));
    return rows;
  }
  const placeOrCdn = g => g.cdn ? T.ui('behindCdn', { cdn: g.cdn }) : place(g);

  function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove('show'), 1800); }
  async function copy(text, msg) { try { await navigator.clipboard.writeText(text); toast(msg); } catch (e) { toast(T.ui('copyBlocked')); } }

  function showErr(code) { lastErr = code; const e = $('err'); e.textContent = code ? T.err(code) : ''; e.hidden = !code; }

  function showView(v) {
    legendPick = null;
    $('results').hidden = false; $('didYes').hidden = true; $('didNo').hidden = true;
    $('linkView').hidden = v !== 'link'; $('mailView').hidden = v !== 'mail'; $('qrView').hidden = v !== 'qr'; $('ipView').hidden = v !== 'ip';
  }

  function scrollToResults() { $('board').scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth' }); $('verdict').focus({ preventScroll: true }); }

  /* ---------- Link ---------- */

  function scanLink(input, opts = {}) {
    const bare = String(input).trim().replace(/\[\.\]|\(\.\)/g, '.').replace(/^\[|\]$/g, '');
    if (P.isIPv4(bare) || P.isIPv6(bare)) return scanIp(bare, opts);
    const r = P.analyzeUrl(input);
    if (r.error) { showErr(r.error); return false; }
    showErr(null);
    lastLink = r; lastLive = null; lastIp = null; liveError = '';
    if (!opts.keepMail) lastMail = null;
    if (!opts.fromQr) lastQr = null;
    sampleShown = !!opts.sample;
    showView('link');
    if (!opts.sample) remember({ kind: opts.fromQr ? 'qr' : 'link', input: opts.fromQr ? opts.fromQr.text : input, label: r.registered || r.host || input, score: r.score, level: r.level });
    liveState = opts.sample ? 'sample' : live && /^https?$/.test(r.scheme) ? 'loading' : 'off';
    renderAll();
    if (liveState === 'loading') enrichLink(r);
    if (opts.scroll) scrollToResults();
    return true;
  }

  function linkFindings() {
    return lastLink.findings.concat(lastLive ? liveFindings(lastLink, lastLive) : []).sort((a, b) => b.weight - a.weight);
  }

  function linkScore() {
    const all = linkFindings();
    let s = lastLive ? P.scoreOf(all) : lastLink.score;
    if (lastLink.trustedBrand && !all.some(f => f.id.startsWith('live-') && f.weight >= 20)) s = Math.min(s, 14);
    return s;
  }

  async function enrichLink(r) {
    try {
      const res = await fetch('api/enrich', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: r.url }) });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(d.error || res.status);
      if (lastLink !== r) return;
      lastLive = d; liveState = 'done';
      if (!sampleShown) updateHistoryScore(r, linkScore());
    } catch (e) {
      if (lastLink !== r) return;
      liveState = 'failed'; liveError = String(e.message || e);
    }
    renderAll();
  }

  function liveFindings(r, d) {
    const out = [], add = (id, weight, p = {}) => out.push({ id, weight, p });
    const trusted = !!r.trustedBrand;
    const age = d.whois && d.whois.ageDays;
    if (age != null && age < 30) add('live-young', 30, { n: age });
    else if (age != null && age < 180) add('live-newish', 12, { n: Math.max(1, Math.round(age / 30)) });
    if (d.dns && d.dns.error === 'nodns') add('live-nodns', 10);
    const fin = d.finalCheck;
    if (fin && fin.registered !== r.registered) add('live-lands', Math.max(8, Math.round(fin.score / 3)), { reg: fin.registered, score: fin.score });
    const rc = d.redirects || {}, pg = rc.page;
    if (rc.download) rc.download.apk ? add('live-apk', 40, { name: rc.download.filename }) : add('live-dl', 25, { name: rc.download.filename, type: rc.download.type });
    if (pg) {
      if (pg.titleBrand && !trusted) add('live-titlebrand', 35, { brand: P.cap(pg.titleBrand), title: P.truncate(pg.title, 70) });
      if (pg.password && !trusted) add('live-pwform', 25, { title: P.truncate(pg.title, 60) });
      if (pg.otp && !trusted) add('live-otp', 30);
      if (pg.card && !trusted) add('live-card', 25);
      if (pg.ic && !trusted) add('live-ic', 20);
      if (pg.externalForm) add('live-extform', 20, { to: pg.externalForm });
      if (pg.telegram) add('live-telegram', 45);
      if (pg.jsRedirect) add('live-jsredir', 8);
    }
    if (rc.tls && rc.tls.authorized === false) add('live-badcert', 15, { e: rc.tls.error });
    const rep = d.reputation || {};
    if (rep.google && rep.google.listed) add('live-gsb', 70, { x: rep.google.threats.join(', ').toLowerCase().replace(/_/g, ' ') });
    if (rep.virustotal && rep.virustotal.malicious) add('live-vt', Math.min(70, 20 + rep.virustotal.malicious * 5), { m: rep.virustotal.malicious, s: rep.virustotal.suspicious, t: rep.virustotal.total });
    if (rep.urlhaus && rep.urlhaus.listed) add('live-urlhaus', 60, { x: rep.urlhaus.threat });
    return out;
  }

  function renderLink() {
    const r = lastLink, all = linkFindings(), score = linkScore();
    setMeter(score, P.level(score), r.trustedBrand ? r.registered : null);
    if (liveState === 'loading' && score < 35) setChecking();
    if (liveState === 'failed' && score < 35) $('action').textContent = T.ui('act.failed');
    $('sampleNote').hidden = !sampleShown;

    // If you click it
    const steps = P.predictOutcome({ ...r, score }, lastLive);
    const badIds = ['o-dl-apk', 'o-dl', 'o-asks', 'o-sends', 'o-telegram', 'o-gov', 'o-fake-login', 'o-pay', 'o-title-brand', 'o-final-risky', 'o-code', 'o-delivery', 'o-login'];
    $('outcome').innerHTML = steps.map(s => {
      const [t, d] = T.outcome(s);
      return `<li class="${badIds.includes(s.id) ? 'bad' : ''}"><h3>${esc(t)}<span class="tag${s.seen ? ' seen' : ''}">${esc(T.ui(s.seen ? 'clickSeen' : 'clickLikely'))}</span></h3><p>${esc(d)}</p></li>`;
    }).join('') + (liveState === 'loading' ? `<li><p><span class="spin"></span>${esc(T.ui('liveLoading'))}</p></li>` : '');

    $('whyTitle').textContent = T.ui(all.length ? 'why' : 'checked');
    $('findings').innerHTML = findingsHTML(all, T.ui('none'));
    $('source').innerHTML =
      fact(T.ui('owner'), `<span class="big">${esc(r.registered || r.host || '—')}</span>`) +
      (r.shownHost !== r.host ? factT(T.ui('looksLike'), r.shownHost) : '') +
      (r.host ? fact(T.ui('fullAddr'), `<code>${esc(r.host)}</code>`) : '') +
      factT(T.ui('conn'), r.scheme === 'https' ? T.ui('encrypted') : r.scheme === 'http' ? T.ui('notEncrypted') : r.scheme) +
      fact(T.ui('safeCopy'), `<div class="copyrow"><code>${esc(r.defanged)}</code>${copyBtn(r.defanged, 'linkCopied')}</div>`);
    renderLive();
    let where = lookupText(liveState), whereSub = '', age = lookupText(liveState), ageSub = '', ageCls = '';
    if (lastLive) {
      const h = lastLive.hosting || {}, w = lastLive.whois || {};
      where = h.error && !h.country ? '—' : whereOf(h); whereSub = (h.net && h.net.org) || h.org || '';
      if (w.ageDays != null) { age = w.ageDays < 365 ? T.ui('ageDays', { n: w.ageDays }) : T.ui('ageYears', { n: Math.floor(w.ageDays / 365) }); ageSub = fmtDate(w.created); ageCls = w.ageDays < 180 ? 'bad' : ''; }
      else age = '—';
    }
    $('tiles').innerHTML = tile(T.ui('tOwner'), r.registered || r.host || '—', r.shownHost !== r.host ? r.shownHost : '') +
      (/^https?$/.test(r.scheme) ? tile(T.ui('tWhere'), where, whereSub) + tile(T.ui('tAge'), age, ageSub, ageCls) : '') +
      tile(T.ui('tConn'), r.scheme === 'https' ? T.ui('tHttps') : r.scheme === 'http' ? T.ui('tHttp') : r.scheme, '', r.scheme === 'https' ? 'good' : 'bad');
  }

  function renderLive() {
    const el = $('live');
    if (liveState === 'sample') { el.innerHTML = `<p class="note">${esc(T.ui('sampleNoLive'))}</p>`; return; }
    if (liveState === 'off') { el.innerHTML = /^https?$/.test(lastLink.scheme) ? `<p class="note">${esc(T.ui('liveOff'))}</p>` : ''; return; }
    if (liveState === 'loading') { el.innerHTML = `<p class="note"><span class="spin"></span>${esc(T.ui('liveLoading'))}</p>`; return; }
    if (liveState === 'failed') { el.innerHTML = `<p class="note">${esc(T.ui('liveFailed', { e: T.net(liveError) }))}</p>`; return; }
    const d = lastLive, h = d.hosting || {}, w = d.whois || {}, rc = d.redirects || {}, tls = rc.tls, rep = d.reputation || {};
    let html = '<dl class="facts" style="margin-top:0">';
    if (h.ip) html += fact(T.ui('server'), `<span class="mono">${esc(h.ip)}</span>${h.reverse ? `<small class="mono">${esc(h.reverse)}</small>` : ''}`);
    html += ipRows(h, [w.registrarAbuse]);
    if (w.created) html += factT(T.ui('registered'), `${fmtDate(w.created)} (${w.ageDays < 365 ? T.ui('daysAgo', { n: w.ageDays }) : T.ui('yearsAgo', { n: Math.floor(w.ageDays / 365) })})`);
    if (w.registrar) html += factT(T.ui('registrar'), w.registrar);
    if (w.registrant) html += factT(T.ui('registrant'), w.registrant.redacted ? T.ui('redacted') + (w.registrant.country ? ` · ${w.registrant.country}` : '') : [w.registrant.org, w.registrant.country].filter(Boolean).join(' · '));
    if (w.error) html += factT(T.ui('registered'), T.ui('notFound', { e: T.net(w.error) }));
    if (d.dns && d.dns.ns && d.dns.ns.length) html += factT(T.ui('nameservers'), d.dns.ns.slice(0, 3).join(', '));
    if (d.final && d.final.hosting && !d.final.hosting.error) {
      const fh = d.final.hosting;
      html += fact(T.ui('finalPlace'), `<b>${esc(d.final.registered)}</b><small>${esc([placeOrCdn(fh), fh.net && fh.net.org || fh.org].filter(Boolean).join(' · '))}</small>`);
    }
    if (tls) html += factT(T.ui('certificate'), `${tls.issuer || '—'}, ${T.ui('validTo', { d: fmtDate(tls.validTo) })}${tls.authorized === false ? ` (${T.ui('notTrusted')})` : ''}`);
    if (rc.page && rc.page.title) html += factT(T.ui('pageTitle'), rc.page.title);
    html += '</dl>';
    if ((h.country || (h.net && h.net.org)) && !h.cdn) html += `<p class="note">${esc(T.ui('originNote'))}</p>`;
    if (rc.hops && rc.hops.length) {
      html += `<section class="block"><h2>${esc(T.ui('redirects'))}</h2><ol class="hops">${rc.hops.map((x, i) => `<li class="${i === rc.hops.length - 1 ? 'origin' : ''}">
        <code>${esc(P.defang(x.url))}</code><small>${x.error ? esc(T.net(x.error)) : esc([x.status, x.ip, x.note].filter(Boolean).join(' · '))}</small></li>`).join('')}</ol></section>`;
    }
    const checks = [['gsb', rep.google, g => g.listed ? T.ui('listed', { x: g.threats.join(', ') }) : T.ui('notListed')],
      ['vt', rep.virustotal, v => v.unknown ? T.ui('neverScanned') : T.ui('vtCount', { m: v.malicious, t: v.total })],
      ['urlhaus', rep.urlhaus, u => u.listed ? T.ui('listed', { x: u.threat }) : T.ui('notListed')]].filter(c => c[1]);
    if (checks.length) html += `<section class="block"><h2>${esc(T.ui('blocklists'))}</h2><dl class="facts">${checks.map(([k, v, f]) => factT(T.ui(k), v.error ? T.ui('checkFailed', { e: T.net(v.error) }) : f(v))).join('')}</dl></section>`;
    el.innerHTML = html;
  }

  /* ---------- Email ---------- */

  function scanMail(raw, opts = {}) {
    const m = P.analyzeHeaders(raw);
    if (m.error) { showErr(m.error); return; }
    showErr(null);
    lastMail = m; lastLink = null; lastLive = null; lastQr = null; lastIp = null; mailIpInfo = null; sampleShown = !!opts.sample;
    const bodyText = String(raw).replace(/\r\n/g, '\n').split(/\n\s*\n/).slice(1).join('\n');
    m.links = P.extractLinks(bodyText).map(l => ({ l, r: P.analyzeUrl(l) })).filter(x => !x.r.error);
    showView('mail');
    if (!opts.sample) remember({ kind: 'mail', input: raw, label: m.fromAddr || m.subject || 'Email', score: mailScore(), level: P.level(mailScore()) });
    renderAll();
    if (live && m.senderIp && !opts.sample) getIpInfo(m.senderIp).then(d => { if (lastMail === m) { mailIpInfo = d; renderAll(); } });
    if (opts.scroll) scrollToResults();
  }

  function mailScore() {
    const worst = Math.max(0, ...lastMail.links.map(x => x.r.score));
    return Math.max(lastMail.score, Math.round(worst * 0.9));
  }

  async function getIpInfo(ip) {
    try {
      const res = await fetch('api/ip', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ip }) });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(d.error || res.status);
      return d;
    } catch (e) { return { error: String(e.message || e) }; }
  }

  function chip(name, v) {
    const cls = !v ? 'none' : /pass/.test(v) ? 'pass' : 'fail';
    return `<span class="chip ${cls}">${esc(name)}: ${esc(v || '—')}</span>`;
  }

  function renderMail() {
    const m = lastMail, s = mailScore(), g = mailIpInfo;
    setMeter(s, P.level(s), m.fromAddr || null);
    $('sampleNote').hidden = !sampleShown;
    let rows = '';
    if (m.senderIp) {
      rows += factT(T.ui('foundIn'), T.ui('src.' + m.senderSource));
      if (m.senderHelo) rows += fact(T.ui('calledItself'), `<code>${esc(m.senderHelo)}</code>`);
      if (g) rows += ipRows(g) + (g.reverse ? fact(T.ui('reverseDns'), `<code>${esc(g.reverse)}</code>`) : '');
      else if (sampleShown) rows += factT(T.ui('location'), T.ui('sampleNoLive'));
      else if (!live) rows += factT(T.ui('location'), T.ui('turnOnLive'));
      else rows += fact(T.ui('location'), `<span class="spin"></span>${esc(T.ui('lookingUp'))}`);
    }
    rows += factT(T.ui('fFrom'), m.from) + factT(T.ui('fReply'), m.replyTo) + factT(T.ui('fReturn'), m.returnPath) + factT(T.ui('fSubject'), m.subject) + factT(T.ui('fSent'), m.date) + factT(T.ui('fMailer'), m.mailer);
    $('sender').innerHTML = (m.senderIp ? `<div class="big mono">${esc(m.senderIp)}</div>` : `<p class="empty">${esc(T.ui('senderNone'))}</p>`) +
      `<div class="chips" style="margin:14px 0 18px">${chip('SPF', m.spf)}${chip('DKIM', m.dkim)}${chip('DMARC', m.dmarc)}</div><dl class="facts">${rows}</dl>`;
    $('mailFindings').innerHTML = findingsHTML(m.findings, T.ui('headersOk'));
    $('hops').innerHTML = m.chain.length ? m.chain.map(h => `<li class="${h.publicIps.includes(m.senderIp) ? 'origin' : ''}">
      <b>${esc(h.helo || T.ui('unknown'))}</b>${h.ips.length ? ` <span class="mono">[${esc(h.ips.join(', '))}]</span>` : ''}
      <small>${esc(T.ui('handedTo', { x: h.by || T.ui('unknown') }))}${h.date ? ' · ' + esc(h.date) : ''}</small></li>`).join('')
      : `<li><small>${esc(T.ui('noReceived'))}</small></li>`;
    const passed = [m.spf, m.dkim, m.dmarc].filter(v => /pass/.test(v || '')).length;
    const worst = m.links.reduce((a, b) => !a || b.r.score > a.r.score ? b : a, null);
    $('tiles').innerHTML = tile(T.ui('tSender'), m.senderIp || '—') +
      (m.senderIp ? tile(T.ui('tWhere'), g ? whereOf(g) : lookupText(sampleShown ? 'sample' : live ? 'loading' : 'off'), g && ((g.net && g.net.org) || g.org)) : '') +
      tile(T.ui('tChecks'), T.ui('tChecksV', { n: passed }), '', passed === 3 ? 'good' : passed < 2 ? 'bad' : '') +
      tile(T.ui('tLinks'), String(m.links.length), worst ? `${worst.r.registered} · ${worst.r.score}/100` : '', worst && worst.r.score >= 65 ? 'bad' : '');
    $('mailLinksBlock').hidden = !m.links.length;
    $('mailLinks').innerHTML = `<thead><tr><th>${esc(T.ui('thLink'))}</th><th>${esc(T.ui('thOwner'))}</th><th>${esc(T.ui('thRisk'))}</th><th><span class="sr">${esc(T.ui('scan'))}</span></th></tr></thead><tbody>${m.links.map((x, i) =>
      `<tr><td><code>${esc(x.r.defanged)}</code></td><td>${esc(x.r.registered)}</td><td class="n">${esc(x.r.score)} <span class="lvl ${esc(x.r.level)}">${esc(T.verdict(x.r.level)[0])}</span></td>
      <td><button type="button" class="ghost" data-scan="${i}">${esc(T.ui('scan'))}</button></td></tr>`).join('')}</tbody>`;
  }

  /* ---------- IP address on its own ---------- */

  // An IP is not a link, so it gets an owner report instead of a risk score.
  function scanIp(ip, opts = {}) {
    showErr(null);
    const cur = lastIp = { ip, info: P.isPrivateIP(ip) ? { private: true } : null };
    lastLink = null; lastLive = null; lastMail = null; lastQr = null; sampleShown = false;
    showView('ip');
    remember({ kind: 'ip', input: ip, label: ip, score: null, level: '' });
    renderAll();
    if (live && !cur.info) getIpInfo(ip).then(d => { if (lastIp === cur) { cur.info = d; renderAll(); } });
    if (opts.scroll) scrollToResults();
    return true;
  }

  function renderIp() {
    const { ip, info } = lastIp;
    cancelAnimationFrame(countTo.raf); shownScore = 0; // a count-up still running from the last link must not overwrite this
    $('num').innerHTML = `<small>${esc(T.ui('ipNoScore'))}</small>`;
    $('pointer').style.visibility = 'hidden';
    $('verdict').className = 'verdict';
    $('verdict').innerHTML = `<div><b>${esc(T.ui('ipVerdict'))}</b><span>${esc(info && info.net && info.net.org || ip)}</span></div>`;
    curLvl = ''; $('board').dataset.level = ''; $('board').classList.remove('is-sample');
    $('stamp').textContent = ''; $('calm').textContent = ''; $('shareBtn').hidden = true;
    $('action').textContent = T.ui('act.ip'); renderLegend();
    const g = info || {};
    $('tiles').innerHTML = tile(T.ui('ipAddr'), ip) + tile(T.ui('tWhere'), info ? whereOf(g) : lookupText(live ? 'loading' : 'off')) +
      tile(T.ui('tNetwork'), (g.net && g.net.org) || g.org || '', g.asn ? 'AS' + g.asn : '');
    $('sampleNote').hidden = true;
    let rows = fact(T.ui('ipAddr'), `<span class="big mono">${esc(ip)}</span>`);
    if (info) rows += ipRows(info) + (info.reverse ? fact(T.ui('reverseDns'), `<code>${esc(info.reverse)}</code>`) : '');
    else if (!live) rows += factT(T.ui('location'), T.ui('turnOnLive'));
    else rows += fact(T.ui('location'), `<span class="spin"></span>${esc(T.ui('lookingUp'))}`);
    $('ipFacts').innerHTML = rows;
  }

  /* ---------- QR ---------- */

  async function handleImage(file) {
    showErr(null);
    setMode('qr');
    const thumb = $('qrThumb');
    try {
      if (thumb.src) URL.revokeObjectURL(thumb.src);
      if (file && /^image\//.test(file.type) && file.size < 20 * 1024 * 1024) { thumb.src = URL.createObjectURL(file); thumb.hidden = false; $('qrIcon').setAttribute('hidden', ''); }
    } catch (e) { /* preview is optional */ }
    const v = $('verdict');
    v.className = 'verdict'; v.innerHTML = `<b><span class="spin"></span>${esc(T.ui('qrReading'))}</b>`;
    try {
      const { text } = await Q.decodeFile(file);
      handleQrText(text, { scroll: true });
    } catch (e) {
      showErr(e.code || 'qr-unreadable');
      renderAll();
    }
  }

  function handleQrText(text, opts = {}) {
    const c = Q.classify(text);
    lastQr = c; lastMail = null; lastIp = null; sampleShown = !!opts.sample;
    if ((c.kind === 'url' || c.kind === 'text-link') && c.url) {
      if (scanLink(c.url, { fromQr: c, scroll: opts.scroll, sample: opts.sample })) return;
    }
    lastLink = null; lastLive = null;
    showView('qr');
    if (!opts.sample) remember({ kind: 'qr', input: text, label: qrLabel(c), score: c.score, level: c.level });
    renderAll();
    if (opts.scroll) scrollToResults();
  }

  function qrLabel(c) {
    const d = c.details || {};
    return d.merchant || d.ssid || d.number || d.to || T.ui('kinds.' + c.kind);
  }

  function renderQr() {
    const c = lastQr, d = c.details || {};
    setMeter(c.score, c.level, T.ui('kinds.' + c.kind));
    $('sampleNote').hidden = !sampleShown;
    let rows = factT(T.ui('qrKind'), T.ui('kinds.' + c.kind));
    if (c.kind === 'payment') {
      rows += fact(T.ui('payTo'), `<span class="big">${esc(d.merchant || '—')}</span>`);
      rows += factT(T.ui('payCity'), [d.city, d.postcode].filter(Boolean).join(' '));
      rows += factT(T.ui('payCountry'), countryName(d.country));
      rows += factT(T.ui('payNetwork'), d.network);
      if (d.account) rows += factT(T.ui('payAccount'), d.account);
      if (d.amount) rows += factT(T.ui('payAmount'), `${d.amount} ${d.currency || ''}`);
      if (!d.upi && d.valid) rows += factT(T.ui('payKind'), d.dynamic ? T.ui('payDynamic') : T.ui('payStatic'));
      if (!d.upi) rows += fact(T.ui('payCheck'), d.crcOk ? `<span class="lvl low">${esc(T.ui('payCheckOk'))}</span>` : `<span class="lvl danger">${esc(T.ui('payCheckBad'))}</span>`);
    } else if (c.kind === 'wifi') {
      rows += factT(T.ui('wifiName'), d.ssid) + factT(T.ui('wifiSecurity'), d.security);
    } else if (c.kind === 'phone' || c.kind === 'sms') {
      rows += factT(T.ui('phoneNum'), d.number) + factT(T.ui('smsBody'), d.body);
    } else if (c.kind === 'email') {
      rows += factT(T.ui('mailTo'), d.to);
    } else if (c.kind === 'crypto') {
      rows += factT(T.ui('coin'), d.coin) + fact(T.ui('coinAddr'), `<code>${esc(d.address)}</code>`);
    }
    $('qrFacts').innerHTML = rows;
    $('tiles').innerHTML = tile(T.ui('tType'), T.ui('kinds.' + c.kind)) +
      (c.kind === 'payment' ? tile(T.ui('payTo'), d.merchant || '—', [d.city, countryName(d.country)].filter(Boolean).join(', ')) +
        (d.upi ? '' : tile(T.ui('payCheck'), T.ui(d.crcOk ? 'payCheckOk' : 'payCheckBad'), '', d.crcOk ? 'good' : 'bad')) : '');
    $('payNote').hidden = c.kind !== 'payment';
    $('qrFindings').innerHTML = findingsHTML(c.findings, T.ui('none'));
    // WhatsApp and login codes are secrets: show only the start.
    $('qrRaw').textContent = ['whatsapp', 'login-qr'].includes(c.kind) ? c.text.slice(0, 24) + '…' : c.text;
  }

  /* ---------- Advice, report sections ---------- */

  function renderAdvice() {
    let link = null;
    if (lastLink) link = { ...lastLink, score: linkScore(), findings: linkFindings() };
    else if (lastMail && lastMail.links && lastMail.links.length) link = lastMail.links.reduce((a, b) => b.r.score > a.r.score ? b : a).r;
    const qr = lastQr && !lastLink ? lastQr : lastQr ? { ...lastQr, score: Math.max(lastQr.score, link ? link.score : 0) } : null;
    const ids = P.advice(link, lastMail, qr);
    const lv = lastLink ? P.level(linkScore()) : lastMail ? P.level(mailScore()) : lastQr ? lastQr.level : '';
    $('didClick').hidden = !(lv === 'danger' || lv === 'suspicious');
    $('tips').innerHTML = ids.map(id => { const [t, d] = T.advice(id); return `<li class="tip"><h3>${esc(t)}</h3><p>${esc(d)}</p></li>`; }).join('');
  }

  function renderStatic() {
    $('clickedSteps').innerHTML = P.CLICKED_STEPS.map(id => { const [t, d] = T.clicked(id); return `<li><b>${esc(t)}</b><p>${esc(d)}</p></li>`; }).join('');
    const dl = list => list.map(([t, d]) => `<dt>${esc(t)}</dt><dd>${esc(d)}</dd>`).join('');
    $('reportMy').innerHTML = dl(T.raw('reportsMy'));
    $('reportAny').innerHTML = dl(T.raw('reportsAny'));
    renderHist();
    renderQuiz();
  }

  function renderBanner() {
    const b = $('qrBanner');
    if (lastLink && lastQr) {
      b.hidden = false;
      b.innerHTML = `<svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="6" height="6"/><rect x="12" y="2" width="6" height="6"/><rect x="2" y="12" width="6" height="6"/></g><rect x="12" y="12" width="6" height="6" fill="currentColor"/></svg><span>${esc(T.ui('qrFromQr'))}</span>`;
    } else b.hidden = true;
  }

  function renderAll() {
    renderBanner();
    if (lastLink) renderLink();
    else if (lastMail) renderMail();
    else if (lastQr) renderQr();
    else if (lastIp) renderIp();
    if (lastErr) showErr(lastErr);
    renderAdvice();
  }

  /* ---------- Report text ---------- */

  function report() {
    const lines = [T.ui('reportTextTitle'), new Date().toLocaleString(T.lang === 'ms' ? 'ms-MY' : 'en-GB'), ''];
    const fl = list => list.length ? list.map(f => { const [t, d] = T.finding(f); return `- ${t}: ${d}`; }) : ['- ' + T.ui('rNone')];
    if (lastQr) {
      lines.push(`${T.ui('tabQr')}: ${T.ui('kinds.' + lastQr.kind)}`);
      if (lastQr.kind === 'payment') lines.push(`${T.ui('payTo')}: ${lastQr.details.merchant || '—'} (${[lastQr.details.city, lastQr.details.country].filter(Boolean).join(', ')})`, `${T.ui('payCheck')}: ${T.ui(lastQr.details.crcOk ? 'payCheckOk' : 'payCheckBad')}`);
      if (!lastLink) lines.push(`${T.ui('thRisk')}: ${lastQr.score}/100 (${T.verdict(lastQr.level)[0]})`, '', T.ui('rWarnings') + ':', ...fl(lastQr.findings));
      lines.push('');
    }
    if (lastLink) {
      const s = linkScore(), h = lastLive && lastLive.hosting, n = h && h.net;
      lines.push(`${T.ui('tabLink')}: ${lastLink.defanged}`, `${T.ui('owner')}: ${lastLink.registered}`, `${T.ui('thRisk')}: ${s}/100 (${T.verdict(P.level(s))[0]})`);
      if (h && h.ip) lines.push(`${T.ui('server')}: ${h.ip}${h.country || h.cdn ? ' — ' + placeOrCdn(h) : ''}${h.org ? ' — ' + h.org : ''}`);
      if (n && n.org) lines.push(`${T.ui('hostCo')}: ${n.org}${n.address ? ', ' + n.address : ''}`);
      if (n && n.abuse) lines.push(`${T.ui('abuse')}: ${n.abuse}`);
      if (lastLive && lastLive.whois && lastLive.whois.created) lines.push(`${T.ui('registered')}: ${fmtDate(lastLive.whois.created)}`);
      lines.push('', T.ui('rOutcome') + ':', ...P.predictOutcome({ ...lastLink, score: s }, lastLive).map(o => { const [t, d] = T.outcome(o); return `- ${t}. ${d}`; }));
      lines.push('', T.ui('rWarnings') + ':', ...fl(linkFindings()));
    }
    if (lastIp) {
      const g = lastIp.info || {}, n = g.net || {};
      lines.push(`IP: ${lastIp.ip}`, ...[[T.ui('location'), g.private ? T.ui('privateNet') : placeOrCdn(g) || countryName(n.country)], [T.ui('hostCo'), n.org], [T.ui('hostAddr'), n.address], [T.ui('abuse'), n.abuse]]
        .filter(x => x[1]).map(([k, v]) => `${k}: ${v}`));
    }
    if (lastMail) {
      const m = lastMail;
      lines.push(`${T.ui('fFrom')}: ${m.from}`, `${T.ui('fSubject')}: ${m.subject}`, `IP: ${m.senderIp || '—'}${mailIpInfo && mailIpInfo.country ? ' — ' + place(mailIpInfo) : ''}`,
        `SPF: ${m.spf || '—'}  DKIM: ${m.dkim || '—'}  DMARC: ${m.dmarc || '—'}`, `${T.ui('thRisk')}: ${mailScore()}/100`, '', T.ui('rWarnings') + ':', ...fl(m.findings));
      if (m.links.length) lines.push('', T.ui('rLinksInside') + ':', ...m.links.map(x => `- ${x.r.defanged} (${x.r.score}/100)`));
    }
    return lines.join('\n');
  }

  /* ---------- History (this browser only) ---------- */

  const KEY = 'phishscope.history.v1';
  function loadHist() { try { const v = JSON.parse(store.get(KEY)); return Array.isArray(v) ? v.filter(x => x && typeof x.input === 'string') : []; } catch (e) { return []; } }
  function remember(item) {
    const list = loadHist().filter(x => x.input !== item.input);
    list.unshift({ ...item, input: item.input.slice(0, 20000), label: String(item.label).slice(0, 200), t: Date.now() });
    store.set(KEY, JSON.stringify(list.slice(0, 12)));
    renderHist();
  }
  function updateHistoryScore(r, score) {
    const list = loadHist(), x = list.find(i => i.label === (r.registered || r.host));
    if (x) { x.score = score; x.level = P.level(score); store.set(KEY, JSON.stringify(list)); renderHist(); }
  }
  function renderHist() {
    const list = loadHist();
    $('historyBlock').hidden = !list.length;
    const kind = k => T.ui(k === 'mail' ? 'kMail' : k === 'qr' ? 'kQr' : k === 'ip' ? 'kIp' : 'kLink');
    const lv = x => x.score == null ? '' : P.level(x.score);
    $('histStats').innerHTML = LEVELS.map(l => `<li>${icon(l, 't-' + l)}<b>${list.filter(x => lv(x) === l).length}</b><span>${esc(T.ui(ZONE[l]))}</span></li>`).join('');
    $('hist').innerHTML = list.map((x, i) => `<button type="button" data-hist="${i}">${lv(x) ? icon(lv(x), 't-' + lv(x)) : ''}<span><small>${esc(kind(x.kind))}${x.score == null ? '' : ` · ${esc(x.score)}/100 ${esc(T.ui(ZONE[lv(x)]))}`} · ${esc(new Date(x.t).toLocaleDateString(T.lang === 'ms' ? 'ms-MY' : 'en-GB'))}</small><b>${esc(x.label)}</b></span></button>`).join('');
  }

  /* ---------- Practice quiz ---------- */

  // Each answer comes from the analyzer itself, so the quiz can never disagree with the checker.
  const QUIZ = [['q1', 'https://maybank2u-secure-centre.example/login'], ['q2', 'https://www.hasil.gov.my/'], ['q3', 'https://poslaju-parcel.track-my.example/bayar'],
    ['q4', 'https://www.jpj.gov.my/'], ['q5', 'http://jpj-saman.example/semak'], ['q6', 'https://www.maybank2u.com.my/']];
  function renderQuiz() {
    let right = 0;
    $('qcards').innerHTML = QUIZ.map(([q, url], i) => {
      const r = P.analyzeUrl(url), truth = r.score >= 35 ? 'scam' : 'safe', pick = quizAns[i];
      const ok = pick === truth; if (pick && ok) right++;
      const why = truth === 'scam' && r.findings[0] ? T.finding(r.findings[0])[0] + '.' : T.ui('quizRealOwner', { o: r.registered });
      return `<li class="qcard${pick ? (ok ? ' right' : ' wrong') : ''}"><p class="qmsg">${esc(T.ui('quiz.' + q))}<code>${esc(url)}</code></p>
        <div class="qbtns">${['safe', 'scam'].map(a => `<button type="button" data-quiz="${i}" data-pick="${a}"${pick ? ' disabled' : ''}${pick === a ? ' class="picked"' : ''}>${esc(T.ui(a === 'safe' ? 'quizSafe' : 'quizScam'))}</button>`).join('')}</div>
        ${pick ? `<p class="qres" aria-live="polite"><b>${icon(ok ? 'low' : 'danger')}${esc(T.ui(ok ? 'quizRight' : 'quizWrong'))}</b> ${esc(why)} ${esc(T.ui('quizWas', { s: r.score, v: T.verdict(r.level)[0] }))}</p>
        <button type="button" class="ghost" data-quizscan="${i}">${esc(T.ui('quizCheck'))}</button>` : ''}</li>`;
    }).join('');
    const n = Object.keys(quizAns).length;
    $('quizScore').textContent = n ? T.ui('quizScore', { n: right, t: QUIZ.length }) : '';
    $('quizAgain').hidden = !n;
  }

  /* ---------- Text size ---------- */

  function setSize(n, remember) {
    n = ['1', '2', '3'].includes(String(n)) ? String(n) : '1';
    document.documentElement.dataset.size = n;
    for (const b of document.querySelectorAll('[data-size]')) b.setAttribute('aria-pressed', String(b.dataset.size === n));
    if (remember) store.set('phishscope.size', n);
  }

  /* ---------- Live lookups and connection status ---------- */

  function renderStatus() {
    const st = $('status');
    st.classList.toggle('on', live);
    const n = Object.values(sources).filter(Boolean).length;
    st.querySelector('span').textContent = live === null ? T.ui('statusChecking') : live ? T.ui('statusOn') + (n ? ' · ' + T.ui('blocklistsN', { n }) : '') : T.ui('statusOff');
    const pq = $('pq');
    if (pq.dataset.kex) {
      const on = pq.dataset.pq === '1';
      pq.hidden = false;
      pq.classList.toggle('on', on);
      pq.querySelector('span').textContent = T.ui(on ? 'pqOn' : 'pqOff');
      pq.title = T.ui(on ? 'pqTip' : 'pqOffTip', { k: pq.dataset.kex });
    }
  }

  async function checkLive() {
    live = null;
    try {
      const res = await fetch('api/health', { signal: AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined });
      const d = await res.json();
      live = !!d.ok; sources = d.sources || {};
    } catch (e) { live = false; }
    renderStatus();
  }

  // On Cloudflare, /cdn-cgi/trace reports the key exchange of this visitor's connection (for example X25519MLKEM768).
  async function checkPq() {
    try {
      const res = await fetch('/cdn-cgi/trace', { cache: 'no-store', signal: AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined });
      if (!res.ok) return;
      const kex = ((await res.text()).match(/^kex=(.+)$/m) || [])[1];
      if (!kex) return;
      const pq = $('pq');
      pq.dataset.kex = kex.trim().slice(0, 40);
      pq.dataset.pq = /mlkem|kyber/i.test(kex) ? '1' : '0';
      renderStatus();
    } catch (e) { /* not on Cloudflare */ }
  }

  /* ---------- Wiring ---------- */

  function setMode(m) {
    mode = m;
    for (const t of document.querySelectorAll('.tab')) { t.setAttribute('aria-selected', String(t.dataset.mode === m)); t.tabIndex = t.dataset.mode === m ? 0 : -1; }
    $('pane-link').hidden = m !== 'link'; $('pane-mail').hidden = m !== 'mail'; $('pane-qr').hidden = m !== 'qr';
    showErr(null);
  }

  document.addEventListener('click', e => {
    const t = e.target.closest('button'); if (!t) return;
    if (t.id === 'langBtn') setLang(T.lang === 'ms' ? 'en' : 'ms', true);
    else if (t.dataset.mode) { setMode(t.dataset.mode); (t.dataset.mode === 'link' ? $('url') : t.dataset.mode === 'mail' ? $('headers') : $('qrFile')).focus(); }
    else if (t.dataset.sample) {
      const s = t.dataset.sample;
      if (s === 'mail') { setMode('mail'); $('headers').value = SAMPLES.mail; scanMail(SAMPLES.mail, { scroll: true, sample: true }); }
      else if (s === 'qr') { setMode('qr'); handleQrText(SAMPLES.qr, { scroll: true, sample: true }); }
      else { setMode('link'); $('url').value = SAMPLES[s]; scanLink(SAMPLES[s], { scroll: true, sample: true }); }
    }
    else if (t.dataset.copy) copy(t.dataset.copy, T.ui(t.dataset.msg || 'copied'));
    else if (t.dataset.scan) { const x = lastMail && lastMail.links[+t.dataset.scan]; if (x) { setMode('link'); $('url').value = x.l; scanLink(x.l, { scroll: true, keepMail: true }); } }
    else if (t.dataset.hist) {
      const x = loadHist()[+t.dataset.hist]; if (!x) return;
      if (x.kind === 'mail') { setMode('mail'); $('headers').value = x.input; scanMail(x.input, { scroll: true }); }
      else if (x.kind === 'qr') { setMode('qr'); handleQrText(x.input, { scroll: true }); }
      else { setMode('link'); $('url').value = x.input; scanLink(x.input, { scroll: true }); }
    }
    else if (t.dataset.size) setSize(t.dataset.size, true);
    else if (t.dataset.did) { $('didYes').hidden = t.dataset.did !== 'yes'; $('didNo').hidden = t.dataset.did !== 'no'; }
    else if (t.id === 'pasteBtn') pasteAndScan();
    else if (t.id === 'shareBtn') shareWarning();
    else if (t.dataset.band) { legendPick = t.dataset.band; renderLegend(); }
    else if (t.dataset.pick) { quizAns[+t.dataset.quiz] = t.dataset.pick; renderQuiz(); }
    else if (t.dataset.quizscan) { const u = QUIZ[+t.dataset.quizscan][1]; setMode('link'); $('url').value = u; scanLink(u); $('board').scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth' }); }
    else if (t.id === 'quizAgain') { quizAns = {}; renderQuiz(); $('qcards').querySelector('button').focus(); }
    else if (t.id === 'copyReport') copy(report(), T.ui('reportCopied'));
    else if (t.id === 'clearHist') { store.del(KEY); renderHist(); }
  });

  document.querySelector('.tabs').addEventListener('keydown', e => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
    const tabs = [...document.querySelectorAll('.tab')];
    let i = tabs.indexOf(document.activeElement); if (i < 0) i = tabs.findIndex(x => x.dataset.mode === mode);
    const n = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : (i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
    e.preventDefault(); setMode(tabs[n].dataset.mode); tabs[n].focus();
  });

  async function pasteAndScan() {
    try {
      const text = await navigator.clipboard.readText();
      if (!text.trim()) throw new Error('empty');
      $('url').value = pick(text);
      scanLink($('url').value, { scroll: true });
    } catch (e) { $('url').focus(); toast(T.ui('pasteHelp')); }
  }

  async function shareWarning() {
    const s = lastLink ? linkScore() : lastMail ? mailScore() : lastQr ? lastQr.score : 0;
    const what = T.ui(lastLink && !lastQr ? 'wLink' : lastQr ? 'wQr' : 'wMail');
    const link = lastLink ? lastLink.defanged : lastMail ? lastMail.fromAddr || '' : lastQr ? qrLabel(lastQr) : '';
    const text = T.ui('shareText', { what, v: T.verdict(P.level(s))[0].toUpperCase(), s, link });
    if (navigator.share) { try { await navigator.share({ text }); } catch (e) { /* closed by the user */ } return; }
    open('https://wa.me/?text=' + encodeURIComponent(text), '_blank', 'noopener');
  }

  $('form').addEventListener('submit', e => {
    e.preventDefault();
    if (mode === 'link') { if (!$('url').value.trim()) return showErr('empty'); $('url').value = pick($('url').value); scanLink($('url').value, { scroll: true }); }
    else if (mode === 'mail') { if (!$('headers').value.trim()) return showErr('emptyMail'); scanMail($('headers').value, { scroll: true }); }
  });
  $('url').addEventListener('paste', () => setTimeout(() => { if ($('url').value.trim()) { $('url').value = pick($('url').value); scanLink($('url').value); } }, 0));

  $('qrFile').addEventListener('change', e => { const f = e.target.files && e.target.files[0]; if (f) handleImage(f); e.target.value = ''; });
  const drop = $('drop');
  for (const ev of ['dragenter', 'dragover']) drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); });
  for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); });
  drop.addEventListener('drop', e => { const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) handleImage(f); });
  // Paste a screenshot anywhere on the page (not into the text boxes).
  document.addEventListener('paste', e => {
    if (e.target.closest && e.target.closest('input[type=text],textarea')) return;
    const item = [...((e.clipboardData && e.clipboardData.items) || [])].find(i => i.kind === 'file' && /^image\//.test(i.type));
    if (item) { e.preventDefault(); handleImage(item.getAsFile()); }
  });
  addEventListener('hashchange', () => { const h = location.hash.slice(1); if ((h === 'ms' || h === 'en') && h !== T.lang) setLang(h, true); });

  // Keep what was typed across page reloads where the host supports it.
  const hot = window.claude && window.claude.hot;
  if (hot && hot.snapshot) hot.snapshot(() => ({ mode, url: $('url').value, headers: $('headers').value, lang: T.lang }));
  addEventListener('claude:export', e => e.detail.setRows('#hist', loadHist().map(x => ({ Type: x.kind, Item: x.label, Risk: x.score == null ? '' : x.score + '/100', Checked: new Date(x.t).toLocaleString() }))));

  async function start(saved) {
    setSize(store.get('phishscope.size'), false);
    setLang(saved && saved.lang || pickLang(), false);
    const liveReady = checkLive();
    checkPq();
    await liveReady;
    if (saved && (saved.url || saved.headers)) {
      $('url').value = saved.url || ''; $('headers').value = saved.headers || '';
      setMode(saved.mode || 'link');
      if (saved.mode === 'mail' && saved.headers) return scanMail(saved.headers);
      if (saved.url) return scanLink(saved.url);
    }
  }
  if (hot && hot.ready) hot.ready(d => start(d)); else start(hot && hot.data);

  // Tables become label/value pairs on phones.
  new MutationObserver(() => {
    for (const c of document.querySelectorAll('.stack td:not([data-l])')) {
      let i = 0, p = c; while ((p = p.previousElementSibling)) i += p.colSpan;
      c.dataset.l = (c.closest('table').rows[0].cells[i] || {}).textContent || '';
    }
  }).observe(document.body, { childList: true, subtree: true });
}
