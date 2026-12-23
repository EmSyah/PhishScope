{
  'use strict';
  const P = window.PhishScope;
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const VERDICT = {
    low: ['Low risk', 'No strong warning signs'], caution: ['Be careful', 'A few things to double-check'],
    suspicious: ['Suspicious', 'Several phishing signs'], danger: ['Dangerous', 'Very likely phishing'],
  };
  const SAMPLES = {
    link: 'hxxps://secure-paypa1.com-account-verify[.]xyz/webscr/login?cmd=update',
    safe: 'https://github.com/',
    mail: `Received: from mx2.mailhost.example (mx2.mailhost.example [10.12.0.8])
        by inbox.example.org with ESMTPS id 4f1c; Tue, 15 Dec 2026 08:42:19 +0000
Received: from vps-2231.cheaphost.ru (unknown [185.220.101.45])
        by mx2.mailhost.example with SMTP id a91; Tue, 15 Dec 2026 08:42:16 +0000
Authentication-Results: inbox.example.org; spf=softfail smtp.mailfrom=paypal.com; dkim=none; dmarc=fail header.from=paypal.com
From: "PayPal Security" <service@paypal-alerts-center.co>
Reply-To: recover.helpdesk@gmail.com
Return-Path: <bounce@vps-2231.cheaphost.ru>
To: you@example.org
Subject: Your account access has been limited
Date: Tue, 15 Dec 2026 08:42:10 +0000
Message-ID: <7731.x@vps-2231.cheaphost.ru>
X-Mailer: PHPMailer 6.1

Dear customer,
We noticed unusual activity. Restore access within 24 hours:
https://paypal.com.restore-access.top/signin?id=88213
If you do not act, your account will be closed. Track your refund at bit.ly/3pPx9Qa`,
  };

  let mode = 'link', live = false, sources = {}, lastLink = null, lastMail = null, lastLive = null, mailIpInfo = null;

  /* ---------- Shared rendering ---------- */

  function setMeter(score, level, sub) {
    $('num').innerHTML = `${score}<small>/ 100 risk</small>`;
    $('pointer').style.left = Math.max(0, Math.min(100, score)) + '%';
    const v = $('verdict');
    v.className = 'verdict ' + level;
    v.innerHTML = `<b>${VERDICT[level][0]}</b><span>${esc(sub || VERDICT[level][1])}</span>`;
  }

  function findingsHTML(list, emptyText) {
    if (!list.length) return `<p class="empty">${esc(emptyText)}</p>`;
    return list.map(f => `<div class="finding"><div class="w">+${f.weight}<div class="bar"><i style="width:${Math.min(100, f.weight * 2)}%"></i></div></div>
      <div><h3>${esc(f.title)}</h3><p>${esc(f.detail)}</p></div></div>`).join('');
  }

  const scoreOf = list => Math.round(100 * (1 - Math.exp(-list.reduce((s, f) => s + f.weight, 0) / 45)));
  const fact = (k, v, raw) => v ? `<dt>${esc(k)}</dt><dd>${raw ? v : esc(v)}</dd>` : '';
  const fmtDate = d => { const t = Date.parse(d); return isNaN(t) ? d : new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); };
  const place = g => [g.city, g.region, g.country].filter(Boolean).filter((x, i, a) => a.indexOf(x) === i).join(', ');

  function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove('show'), 1800); }
  async function copy(text, msg) { try { await navigator.clipboard.writeText(text); toast(msg || 'Copied'); } catch (e) { toast('Copy was blocked by the browser'); } }

  function showErr(msg) { $('err').textContent = msg || ''; $('err').hidden = !msg; }

  /* ---------- Link scan ---------- */

  function scanLink(input, opts = {}) {
    const r = P.analyzeUrl(input);
    if (r.error) { showErr(r.error); return; }
    showErr('');
    lastLink = r; lastLive = null; lastMail = opts.keepMail ? lastMail : null;
    $('sampleNote').hidden = !opts.sample;
    $('linkView').hidden = false; $('mailView').hidden = true;
    renderLink();
    renderAdvice();
    if (!opts.sample) remember({ kind: 'link', input, label: r.registered || r.host || input, score: r.score, level: r.level });
    if (live) enrichLink(r);
    else $('live').innerHTML = `<p class="note">Live lookups are off here. Run PhishScope with its server (<code>node server.js</code>) to add the hosting IP and country, the domain's age, the redirect chain, the certificate and blocklist results.</p>`;
    if (opts.scroll) $('results').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }

  function linkFindings() {
    return lastLink.findings.concat(lastLive?.extra || []).sort((a, b) => b.weight - a.weight);
  }

  function renderLink() {
    const r = lastLink, all = linkFindings();
    let score = lastLive ? scoreOf(all) : r.score;
    if (r.trustedBrand && !(lastLive?.extra || []).some(f => f.weight >= 20)) score = Math.min(score, 15);
    const level = P.level(score);
    setMeter(score, level, r.trustedBrand ? `Belongs to ${r.registered}` : null);
    $('whyTitle').textContent = all.length ? 'Why it scored this way' : 'What we checked';
    $('findings').innerHTML = findingsHTML(all, 'None of the 20+ link checks found a warning sign. The domain, spelling, structure and file type all look normal.');
    $('source').innerHTML =
      fact('Real owner', `<span class="big">${esc(r.registered || r.host)}</span>`, true) +
      (r.shownHost !== r.host ? fact('Looks like', r.shownHost) : '') +
      fact('Full address', `<code>${esc(r.host)}</code>`, true) +
      fact('Connection', r.scheme === 'https' ? 'Encrypted (https)' : r.scheme === 'http' ? 'Not encrypted (http)' : r.scheme) +
      fact('Safe copy', `<div class="copyrow"><code>${esc(r.defanged)}</code><button type="button" class="ghost" data-copy="${esc(r.defanged)}">Copy</button></div>`, true);
  }

  async function enrichLink(r) {
    $('live').innerHTML = `<p class="note"><span class="spin"></span>Looking up hosting, domain age and redirects…</p>`;
    try {
      const res = await fetch('api/enrich', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: r.url }) });
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || 'Lookup failed');
      if (lastLink !== r) return;
      lastLive = { ...d, extra: liveFindings(r, d) };
      renderLink(); renderLive(); renderAdvice();
    } catch (e) {
      if (lastLink === r) $('live').innerHTML = `<p class="note">Live lookups failed: ${esc(e.message)}. The link checks above still apply.</p>`;
    }
  }

  function liveFindings(r, d) {
    const out = [], add = (id, weight, title, detail) => out.push({ id, weight, title, detail });
    const age = d.whois?.ageDays;
    if (age != null && age < 30) add('young', 30, `Domain is only ${age} day${age === 1 ? '' : 's'} old`, 'Most phishing domains are used within days of being registered, then abandoned.');
    else if (age != null && age < 180) add('young', 12, `Domain is ${Math.round(age / 30)} months old`, 'Fairly new. Established companies usually have domains that are years old.');
    if (d.dns?.error) add('nodns', 10, 'Domain does not resolve', d.dns.error);
    const fin = d.finalCheck;
    if (fin && fin.registered !== r.registered) add('lands', Math.max(8, Math.round(fin.score / 3)), `Ends up at ${fin.registered}`, `After the redirects you land on a different site, which scores ${fin.score}/100 on its own.`);
    const page = d.redirects?.page;
    if (page?.password && !r.trustedBrand) add('pwform', 25, 'Page asks for a password', `The page${page.title ? ` ("${page.title.slice(0, 60)}")` : ''} has a password box, on a site that isn't a known brand.`);
    if (page?.cardFields && !r.trustedBrand) add('card', 25, 'Page asks for card details', 'Card number or security-code fields were found on the page.');
    if (page?.jsRedirect) add('jsredir', 8, 'Page redirects with script', 'The page uses JavaScript to send visitors somewhere else.');
    if (d.redirects?.tls && d.redirects.tls.authorized === false) add('badcert', 15, 'Certificate is not trusted', d.redirects.tls.error || 'The security certificate does not check out.');
    const rep = d.reputation || {};
    if (rep.google?.listed) add('gsb', 70, 'Listed by Google Safe Browsing', `Flagged as ${rep.google.threats.join(', ').toLowerCase().replace(/_/g, ' ')}.`);
    if (rep.virustotal?.malicious) add('vt', Math.min(70, 20 + rep.virustotal.malicious * 5), `${rep.virustotal.malicious} security vendors flag it`, `VirusTotal: ${rep.virustotal.malicious} malicious, ${rep.virustotal.suspicious} suspicious out of ${rep.virustotal.total}.`);
    if (rep.urlhaus?.listed) add('urlhaus', 60, 'Listed on URLhaus', `abuse.ch reports this link spreads ${rep.urlhaus.threat || 'malware'} (${rep.urlhaus.status}).`);
    return out;
  }

  function renderLive() {
    const d = lastLive, h = d.hosting || {}, w = d.whois || {}, rc = d.redirects || {}, tls = rc.tls, rep = d.reputation || {};
    let html = '<dl class="facts" style="margin-top:0">';
    if (h.ip) html += fact('Hosted at', `<span class="mono">${esc(h.ip)}</span>${h.reverse ? `<br><small class="mono" style="color:var(--soft)">${esc(h.reverse)}</small>` : ''}`, true);
    if (h.country) html += fact('Server location', place(h));
    if (h.org || h.isp) html += fact('Network', [h.org || h.isp, h.asn ? 'AS' + h.asn : ''].filter(Boolean).join(' · '));
    if (h.error) html += fact('Server location', 'Unavailable: ' + h.error);
    if (w.created) html += fact('Registered', `${fmtDate(w.created)} (${w.ageDays < 365 ? w.ageDays + ' days ago' : Math.floor(w.ageDays / 365) + ' years ago'})`);
    if (w.registrar) html += fact('Registrar', w.registrar);
    if (w.error) html += fact('Registration', 'Not found: ' + w.error);
    if (d.dns?.ns?.length) html += fact('Name servers', d.dns.ns.slice(0, 3).join(', '));
    if (tls) html += fact('Certificate', `${tls.issuer || 'Unknown issuer'}, valid to ${fmtDate(tls.validTo)}${tls.authorized === false ? ' (not trusted)' : ''}`);
    if (rc.page?.title) html += fact('Page title', rc.page.title);
    html += '</dl>';
    if (rc.hops?.length) {
      html += `<section class="block"><h2>Redirect chain</h2><ol class="hops">${rc.hops.map((x, i) => `<li class="${i === rc.hops.length - 1 ? 'origin' : ''}">
        <code>${esc(P.defang(x.url))}</code><small>${x.error ? esc(x.error) : `${esc(x.status)}${x.ip ? ' · ' + esc(x.ip) : ''}${x.note ? ' · ' + esc(x.note) : ''}`}</small></li>`).join('')}</ol></section>`;
    }
    const checks = [['Google Safe Browsing', rep.google, g => g.listed ? 'Listed: ' + g.threats.join(', ') : 'Not listed'],
      ['VirusTotal', rep.virustotal, v => v.unknown ? 'Never scanned' : `${v.malicious} of ${v.total} flag it`], ['URLhaus', rep.urlhaus, u => u.listed ? 'Listed: ' + u.threat : 'Not listed']];
    const used = checks.filter(c => c[1]);
    html += `<section class="block"><h2>Blocklists</h2>`;
    html += used.length ? `<dl class="facts">${used.map(([n, v, f]) => fact(n, v.error ? 'Check failed: ' + v.error : f(v))).join('')}</dl>`
      : `<p class="note">No blocklist keys set. Add <code>GSB_API_KEY</code>, <code>VT_API_KEY</code> or <code>URLHAUS_KEY</code> on the server to check Google, VirusTotal and URLhaus.</p>`;
    html += '</section>';
    $('live').innerHTML = html;
  }

  /* ---------- Email scan ---------- */

  function scanMail(raw, opts = {}) {
    const m = P.analyzeHeaders(raw);
    if (m.error) { showErr(m.error); return; }
    showErr('');
    lastMail = m; lastLink = null; lastLive = null; mailIpInfo = null;
    const bodyText = String(raw).replace(/\r\n/g, '\n').split(/\n\s*\n/).slice(1).join('\n');
    m.links = P.extractLinks(bodyText).map(l => ({ l, r: P.analyzeUrl(l) })).filter(x => !x.r.error);
    $('sampleNote').hidden = !opts.sample;
    $('linkView').hidden = true; $('mailView').hidden = false;
    renderMail();
    renderAdvice();
    if (!opts.sample) remember({ kind: 'mail', input: raw, label: m.fromAddr || m.subject || 'Email', score: mailScore(), level: P.level(mailScore()) });
    if (live && m.senderIp) lookupIp(m);
    if (opts.scroll) $('results').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }

  function mailScore() {
    const worstLink = Math.max(0, ...lastMail.links.map(x => x.r.score));
    return Math.max(lastMail.score, Math.round(worstLink * .9));
  }

  async function lookupIp(m) {
    try {
      const res = await fetch('api/ip', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ip: m.senderIp }) });
      const d = await res.json();
      if (!res.ok) throw new Error(d.error);
      if (lastMail === m) { mailIpInfo = d; renderMail(); }
    } catch (e) { if (lastMail === m) { mailIpInfo = { error: e.message }; renderMail(); } }
  }

  function chip(name, v) {
    const cls = !v ? 'none' : /pass/.test(v) ? 'pass' : 'fail';
    return `<span class="chip ${cls}">${name}: ${esc(v || 'not found')}</span>`;
  }

  function renderMail() {
    const m = lastMail, s = mailScore(), g = mailIpInfo;
    setMeter(s, P.level(s), m.fromAddr ? `From ${m.fromAddr}` : null);
    let ipHtml = m.senderIp ? `<div class="big mono" style="font-family:'Geist Mono',monospace">${esc(m.senderIp)}</div>` : `<p class="empty">No public sender IP in these headers. Paste the complete source, including every "Received:" line.</p>`;
    let rows = '';
    if (m.senderIp) {
      rows += fact('Found in', m.senderSource);
      if (m.senderHelo) rows += fact('Server called itself', `<code>${esc(m.senderHelo)}</code>`, true);
      if (g && !g.error && g.country) rows += fact('Location', place(g)) + fact('Network', [g.org || g.isp, g.asn ? 'AS' + g.asn : ''].filter(Boolean).join(' · ')) + (g.reverse ? fact('Reverse DNS', `<code>${esc(g.reverse)}</code>`, true) : '');
      else if (g?.error) rows += fact('Location', 'Lookup failed: ' + g.error);
      else if (!live) rows += fact('Location', 'Turn on live lookups (run the server) to see the country and network.');
      else rows += fact('Location', '<span class="spin"></span>Looking up…', true);
    }
    rows += fact('From', m.from) + fact('Reply-To', m.replyTo) + fact('Return-Path', m.returnPath) + fact('Subject', m.subject) + fact('Sent', m.date) + fact('Sent with', m.mailer);
    $('sender').innerHTML = `${ipHtml}<div class="chips" style="margin:14px 0 18px">${chip('SPF', m.spf)}${chip('DKIM', m.dkim)}${chip('DMARC', m.dmarc)}</div><dl class="facts">${rows}</dl>`;
    $('mailFindings').innerHTML = findingsHTML(m.findings, 'The headers pass the usual checks. That only means the mail really came from the domain shown, not that the content is honest.');
    $('hops').innerHTML = m.chain.length ? m.chain.map(h => `<li class="${h.publicIps.includes(m.senderIp) ? 'origin' : ''}">
      <b>${esc(h.helo || 'unknown')}</b>${h.ips.length ? ` <span class="mono">[${esc(h.ips.join(', '))}]</span>` : ''}
      <small>handed to ${esc(h.by || 'unknown')}${h.date ? ' · ' + esc(h.date) : ''}</small></li>`).join('')
      : '<li><small>No "Received:" lines found.</small></li>';
    $('mailLinksBlock').hidden = !m.links.length;
    $('mailLinks').innerHTML = `<thead><tr><th>Link</th><th>Real owner</th><th>Risk</th><th></th></tr></thead><tbody>${m.links.map((x, i) =>
      `<tr><td><code>${esc(x.r.defanged)}</code></td><td>${esc(x.r.registered)}</td><td class="n">${x.r.score} <span class="lvl ${x.r.level}">${VERDICT[x.r.level][0]}</span></td>
      <td><button type="button" class="ghost" data-scan="${i}">Scan</button></td></tr>`).join('')}</tbody>`;
  }

  /* ---------- Advice ---------- */

  function renderAdvice() {
    const linkForAdvice = lastLink ? { ...lastLink, score: lastLive ? scoreOf(linkFindings()) : lastLink.score, findings: linkFindings() }
      : lastMail?.links?.length ? lastMail.links.reduce((a, b) => b.r.score > a.r.score ? b : a).r : null;
    const tips = P.advice(linkForAdvice, lastMail);
    $('tips').innerHTML = tips.map(t => `<div class="tip"><h3>${esc(t.t)}</h3><p>${esc(t.d)}</p></div>`).join('');
  }
  $('clickedSteps').innerHTML = P.CLICKED_STEPS.map(s => `<li><b>${esc(s.t)}</b><p>${esc(s.d)}</p></li>`).join('');

  function report() {
    const lines = ['PhishScope report', new Date().toLocaleString(), ''];
    if (lastLink) {
      const all = linkFindings(), s = lastLive ? scoreOf(all) : lastLink.score;
      lines.push(`Link: ${lastLink.defanged}`, `Real owner: ${lastLink.registered}`, `Risk: ${s}/100 (${VERDICT[P.level(s)][0]})`);
      const h = lastLive?.hosting; if (h?.ip) lines.push(`Hosted at: ${h.ip}${h.country ? ' — ' + place(h) : ''}${h.org ? ' — ' + h.org : ''}`);
      if (lastLive?.whois?.created) lines.push(`Domain registered: ${fmtDate(lastLive.whois.created)}`);
      lines.push('', 'Warning signs:', ...(all.length ? all.map(f => `- ${f.title}: ${f.detail}`) : ['- none found']));
    }
    if (lastMail) {
      const m = lastMail;
      lines.push(`From: ${m.from}`, `Subject: ${m.subject}`, `Sender IP: ${m.senderIp || 'not found'}${mailIpInfo?.country ? ' — ' + place(mailIpInfo) : ''}`,
        `SPF: ${m.spf || 'n/a'}  DKIM: ${m.dkim || 'n/a'}  DMARC: ${m.dmarc || 'n/a'}`, `Risk: ${mailScore()}/100`, '', 'Warning signs:', ...(m.findings.length ? m.findings.map(f => `- ${f.title}: ${f.detail}`) : ['- none found']));
      if (m.links.length) lines.push('', 'Links inside:', ...m.links.map(x => `- ${x.r.defanged} (${x.r.score}/100)`));
    }
    return lines.join('\n');
  }

  /* ---------- History ---------- */

  const KEY = 'phishscope.history.v1';
  function loadHist() { try { return JSON.parse(localStorage.getItem(KEY)) || []; } catch (e) { return []; } }
  function remember(item) {
    const list = loadHist().filter(x => x.input !== item.input);
    list.unshift({ ...item, t: Date.now() });
    try { localStorage.setItem(KEY, JSON.stringify(list.slice(0, 12))); } catch (e) { /* storage unavailable */ }
    renderHist();
  }
  function renderHist() {
    const list = loadHist();
    $('historyBlock').hidden = !list.length;
    $('hist').innerHTML = list.map((x, i) => `<button type="button" data-hist="${i}"><span>${x.kind === 'mail' ? 'Email' : 'Link'} · ${x.score}/100 · ${esc(new Date(x.t).toLocaleDateString())}</span><b>${esc(x.label)}</b></button>`).join('');
  }

  /* ---------- Wiring ---------- */

  function setMode(m) {
    mode = m;
    for (const t of document.querySelectorAll('.tab')) t.setAttribute('aria-selected', String(t.dataset.mode === m));
    $('pane-link').hidden = m !== 'link'; $('pane-mail').hidden = m !== 'mail';
    showErr('');
  }

  document.addEventListener('click', e => {
    const t = e.target.closest('button'); if (!t) return;
    if (t.dataset.mode) { setMode(t.dataset.mode); (t.dataset.mode === 'link' ? $('url') : $('headers')).focus(); }
    else if (t.dataset.sample) {
      const s = t.dataset.sample;
      if (s === 'mail') { setMode('mail'); $('headers').value = SAMPLES.mail; scanMail(SAMPLES.mail, { scroll: true }); }
      else { setMode('link'); $('url').value = SAMPLES[s]; scanLink(SAMPLES[s], { scroll: true }); }
    }
    else if (t.dataset.copy) copy(t.dataset.copy, 'Safe link copied');
    else if (t.dataset.scan) { const x = lastMail.links[+t.dataset.scan]; setMode('link'); $('url').value = x.l; scanLink(x.l, { scroll: true, keepMail: true }); }
    else if (t.dataset.hist) {
      const x = loadHist()[+t.dataset.hist]; if (!x) return;
      if (x.kind === 'mail') { setMode('mail'); $('headers').value = x.input; scanMail(x.input, { scroll: true }); }
      else { setMode('link'); $('url').value = x.input; scanLink(x.input, { scroll: true }); }
    }
    else if (t.id === 'copyReport') copy(report(), 'Report copied');
    else if (t.id === 'clearHist') { try { localStorage.removeItem(KEY); } catch (e) { } renderHist(); }
  });

  $('form').addEventListener('submit', e => {
    e.preventDefault();
    if (mode === 'link') { if (!$('url').value.trim()) return showErr('Paste a link to scan.'); scanLink($('url').value, { scroll: true }); }
    else { if (!$('headers').value.trim()) return showErr('Paste the email source to trace the sender.'); scanMail($('headers').value, { scroll: true }); }
  });
  $('url').addEventListener('paste', () => setTimeout(() => { if ($('url').value.trim()) scanLink($('url').value); }, 0));

  async function checkLive() {
    try {
      const res = await fetch('api/health', { signal: AbortSignal.timeout ? AbortSignal.timeout(3000) : undefined });
      const d = await res.json();
      live = !!d.ok; sources = d.sources || {};
    } catch (e) { live = false; }
    const st = $('status');
    st.classList.toggle('on', live);
    const n = Object.values(sources).filter(Boolean).length;
    st.querySelector('span').textContent = live ? `Live lookups on${n ? ` · ${n} blocklist${n > 1 ? 's' : ''}` : ''}` : 'Offline checks only';
  }

  // Keep typed input across page reloads where the host supports it.
  const hot = window.claude?.hot;
  hot?.snapshot?.(() => ({ mode, url: $('url').value, headers: $('headers').value }));

  async function start(saved) {
    renderHist();
    await checkLive();
    if (saved && (saved.url || saved.headers)) {
      $('url').value = saved.url || ''; $('headers').value = saved.headers || ''; setMode(saved.mode || 'link');
      if (saved.mode === 'mail' && saved.headers) return scanMail(saved.headers);
      if (saved.url) return scanLink(saved.url);
    }
    scanLink(SAMPLES.link, { sample: true });
  }
  hot?.ready ? hot.ready(d => start(d)) : start(hot?.data);

  addEventListener('claude:export', e => e.detail.setRows('#hist', loadHist().map(x => ({ Type: x.kind, Item: x.label, Risk: x.score + '/100', Checked: new Date(x.t).toLocaleString() }))));
}
