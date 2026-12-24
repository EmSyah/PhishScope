// Browser tests: node tests/e2e/run.mjs   (needs: npm i -D playwright qrcode, and a running server: PORT=3077 node server.js)
// Set E2E_URL to test another address, SHOTS=dir to save screenshots.
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const QRCode = require('qrcode');

const BASE = process.env.E2E_URL || 'http://localhost:3077/';
const SHOTS = process.env.SHOTS || '';
const tmp = fs.mkdtempSync(path.join(process.env.TMPDIR || '/tmp', 'ps-e2e-'));
const tlv = (id, v) => id + String(v.length).padStart(2, '0') + v;
function crc16(str) { let c = 0xffff; for (const b of Buffer.from(str)) { c ^= b << 8; for (let i = 0; i < 8; i++) c = c & 0x8000 ? ((c << 1) ^ 0x1021) & 0xffff : (c << 1) & 0xffff; } return c.toString(16).toUpperCase().padStart(4, '0'); }
const emvBody = n => tlv('00', '01') + tlv('01', '11') + tlv('26', tlv('00', 'A0000006150001')) + tlv('53', '458') + tlv('58', 'MY') + tlv('59', n) + tlv('60', 'IPOH') + '6304';
const goodPay = emvBody('KEDAI RUNCIT AMAN') + crc16(emvBody('KEDAI RUNCIT AMAN'));
const fakePay = emvBody('BUDI TRADING') + crc16(emvBody('KEDAI RUNCIT AMAN'));
const qrFile = async (name, text, opts = {}) => { const f = path.join(tmp, name); await QRCode.toFile(f, text, { margin: opts.margin ?? 4, scale: opts.scale ?? 8 }); return f; };

let passed = 0;
const step = async (name, fn) => { await fn(); passed++; console.log('ok -', name); };

const browser = await chromium.launch();
const run = async () => {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'en-GB' });
  const page = await ctx.newPage();
  const problems = [];
  page.on('pageerror', e => problems.push('pageerror: ' + e.message));
  page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource.*(cdn-cgi|404)/.test(m.text())) problems.push('console: ' + m.text()); });
  page.on('dialog', d => { problems.push('dialog opened: ' + d.message()); d.dismiss(); });
  await page.goto(BASE);
  await page.waitForFunction(() => document.querySelector('#legendInfo').textContent.length > 0);
  await step('opens in Bahasa Melayu for a first visit', async () => {
    assert.equal(await page.locator('h1').innerText(), 'Semak pautan sebelum anda klik.');
  });
  await page.goto(BASE + '#en');
  await page.waitForFunction(() => document.querySelector('#legendInfo').textContent.length > 0);
  const shot = async n => SHOTS && page.screenshot({ path: path.join(SHOTS, n + '.png'), fullPage: true });

  await step('opens with an empty board, and shows an example only when asked', async () => {
    assert.equal(await page.locator('#results').isVisible(), false);
    assert.equal(await page.locator('#sampleNote').isVisible(), false);
    await page.click('[data-sample=link]');
    await page.waitForFunction(() => /\d/.test(document.querySelector('#num').textContent) && parseInt(document.querySelector('#num').textContent) >= 65);
    assert.equal(await page.locator('#sampleNote').isVisible(), true);
    assert.ok(await page.locator('#outcome li').count() >= 1);
    assert.equal(await page.locator('#stamp').innerText(), '', 'examples carry no "checked" stamp');
    await shot('01-start-en');
  });

  await step('legend, text size and quiz respond', async () => {
    await page.click('.band[data-band=low]');
    assert.equal(await page.getAttribute('.band[data-band=low]', 'aria-pressed'), 'true');
    assert.match(await page.locator('#legendInfo').innerText(), /real websites/i);
    await page.click('[data-size="3"]');
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).fontSize), '22.4px');
    await page.click('[data-size="1"]');
    await page.click('[data-quiz="0"][data-pick="scam"]');
    assert.match(await page.locator('#quizScore').innerText(), /1 of 6 right/);
    assert.ok(await page.locator('#tiles .tile').count() >= 2);
  });

  await step('a whole pasted message is reduced to its link, stamped, and a danger result offers help', async () => {
    await page.fill('#url', 'Tahniah! Mohon bantuan di https://str-semakan.bantuan-apk.example/mohon sekarang.');
    await page.click('#goLink');
    await page.waitForFunction(() => parseInt(document.querySelector('#num').textContent) >= 65);
    assert.equal(await page.inputValue('#url'), 'https://str-semakan.bantuan-apk.example/mohon');
    assert.match(await page.locator('#stamp').innerText(), /bantuan-apk\.example/);
    assert.equal(await page.locator('#shareBtn').isVisible(), true);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'verdict');
    await page.click('[data-did=yes]');
    assert.equal(await page.locator('#didYes a[href="tel:997"]').isVisible(), true);
  });

  await step('scans the reported STR link', async () => {
    await page.fill('#url', 'https://str-semakan.bantuan-apk.example/');
    await page.click('#goLink');
    await page.waitForFunction(() => parseInt(document.querySelector('#num').textContent) >= 65);
    const text = await page.locator('#findings').innerText();
    assert.match(text, /government name/);
    assert.match(await page.locator('#outcome').innerText(), /Android app/);
  });

  await step('switches to Bahasa Melayu and remembers it', async () => {
    await page.click('#langBtn');
    assert.equal(await page.locator('h1').innerText(), 'Semak pautan sebelum anda klik.');
    assert.equal(await page.evaluate(() => document.documentElement.lang), 'ms');
    assert.match(await page.locator('#findings').innerText(), /nama kerajaan/);
    assert.match(await page.locator('#outcome').innerText(), /aplikasi Android/);
    await shot('02-link-ms');
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#legendInfo').textContent.length > 0);
    assert.equal(await page.locator('h1').innerText(), 'Semak pautan sebelum anda klik.');
    await page.click('#langBtn');
    assert.equal(await page.locator('h1').innerText(), 'Check a link before you click it.');
  });

  await step('uploads a QR image with a scam link', async () => {
    await page.click('#tab-qr');
    await page.setInputFiles('#qrFile', await qrFile('link.png', 'https://maybank2u.com.my.secure-verify.top/login'));
    await page.waitForFunction(() => !document.querySelector('#qrBanner').hidden);
    await page.waitForFunction(n => parseInt(document.querySelector('#num').textContent) >= n, 65);
    assert.match(await page.locator('#source').textContent(), /secure-verify\.top/);
    await shot('03-qr-link');
  });

  await step('a genuine payment QR passes and a tampered one fails', async () => {
    await page.setInputFiles('#qrFile', await qrFile('good.png', goodPay));
    await page.waitForFunction(() => !document.querySelector('#qrView').hidden && /KEDAI RUNCIT AMAN/.test(document.querySelector('#qrFacts').textContent));
    assert.match(await page.locator('#qrFacts').innerText(), /Valid/);
    await page.setInputFiles('#qrFile', await qrFile('fake.png', fakePay, { scale: 3, margin: 40 }));
    await page.waitForFunction(() => /BUDI TRADING/.test(document.querySelector('#qrFacts').textContent));
    assert.match(await page.locator('#qrFindings').innerText(), /checksum/);
    await page.waitForFunction(n => parseInt(document.querySelector('#num').textContent) >= n, 35);
    await shot('04-qr-fake-pay');
  });

  await step('a WhatsApp login QR is flagged and its secret is not shown in full', async () => {
    const wa = '2@' + 'A'.repeat(40) + ',' + 'B'.repeat(44) + ',' + 'C'.repeat(44) + ',' + 'D'.repeat(44) + ',1';
    await page.setInputFiles('#qrFile', await qrFile('wa.png', wa));
    await page.waitForFunction(() => /WhatsApp/.test(document.querySelector('#qrFindings').textContent));
    assert.ok((await page.locator('#qrRaw').innerText()).length < 30);
  });

  await step('an image without a QR gives a helpful message', async () => {
    const blank = path.join(tmp, 'blank.png');
    fs.writeFileSync(blank, Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64'));
    await page.setInputFiles('#qrFile', blank);
    await page.waitForFunction(() => !document.querySelector('#err').hidden);
    assert.match(await page.locator('#err').innerText(), /No QR code found/);
  });

  await step('injected markup in links, emails and QR codes is shown as text', async () => {
    await page.click('#tab-link');
    await page.fill('#url', 'https://evil.example/"><img src=x onerror=alert(1)><script>alert(2)</script>');
    await page.click('#goLink');
    await page.waitForTimeout(300);
    await page.click('#tab-mail');
    await page.fill('#headers', 'From: "<img src=x onerror=alert(3)>" <a@evil.example>\nSubject: <script>alert(4)</script>\nReceived: from <b>x</b> (x [8.8.8.8]) by y; now\n\nhttps://evil.example/<svg/onload=alert(5)>');
    await page.click('#goMail');
    await page.waitForTimeout(300);
    await page.evaluate(() => document.querySelector('[data-sample=qr]').click());
    assert.equal(await page.locator('img[src=x], svg[onload]').count(), 0);
    assert.equal(await page.evaluate(() => [...document.querySelectorAll('#results script, #results [onerror], #results [onload]')].length), 0);
  });

  await step('spoofed email sample traces the sender', async () => {
    await page.click('[data-sample=mail]');
    await page.waitForFunction(() => !document.querySelector('#mailView').hidden);
    assert.match(await page.locator('#sender').innerText(), /203\.0\.113\.45/);
    assert.match(await page.locator("#sender").innerText(), /made-up example|contoh rekaan/);
    assert.match(await page.locator('#mailFindings').innerText(), /DMARC/);
    assert.ok(await page.locator('#mailLinks tbody tr').count() >= 2);
    await shot('05-mail');
  });

  await step('keyboard: tabs move with arrow keys', async () => {
    await page.click('#tab-link');
    await page.focus('#tab-link');
    await page.keyboard.press('ArrowRight');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'tab-qr');
    assert.equal(await page.locator('#pane-qr').isVisible(), true);
    await page.keyboard.press('ArrowLeft');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'tab-link');
  });

  await step('an IP address on its own gets an owner report, not a risk score', async () => {
    await page.route('**/api/ip', r => r.fulfill({ json: { ip: '161.142.119.151', reverse: '', cdn: '', error: 'Reached limit',
      net: { netName: 'TTDOTCOM-MY', org: 'TT DOTCOM SDN BHD', address: 'LOT 14, JALAN U1/26, SHAH ALAM', country: 'MY', abuse: 'abuse@time.com.my' } } }));
    await page.click('#tab-link');
    await page.fill('#url', '161.142.119[.]151');
    await page.click('#goLink');
    await page.waitForFunction(() => /abuse@time\.com\.my/.test(document.querySelector('#ipFacts').textContent));
    assert.match(await page.locator('#num').innerText(), /No risk score/);
    assert.equal(await page.locator('#ipView').isVisible(), true);
    const facts = await page.locator('#ipFacts').innerText();
    assert.match(facts, /TT DOTCOM SDN BHD/);
    assert.match(facts, /Malaysia \(from the registry record\)/);
    assert.doesNotMatch(await page.locator('#hist').innerText(), /null/);
    await page.fill('#url', '10.0.0.8');
    await page.click('#goLink');
    assert.match(await page.locator('#ipFacts').innerText(), /Private network/);
    await page.unroute('**/api/ip');
  });

  await step('a site behind Cloudflare is not given Cloudflare\'s location', async () => {
    const cf = { ip: '104.21.5.9', cdn: 'Cloudflare', country: 'United States', city: 'San Francisco', lat: 37.7, lon: -122.4, asn: 13335, org: 'Cloudflare, Inc.',
      net: { netName: 'CLOUDFLARENET', org: 'Cloudflare, Inc.', address: '101 Townsend Street, San Francisco', country: 'US', abuse: 'abuse@cloudflare.com' } };
    await page.route('**/api/enrich', r => r.fulfill({ json: { dns: { a: [cf.ip], ns: [] }, hosting: cf, whois: { ageDays: 2, created: new Date().toISOString() },
      redirects: { hops: [{ url: 'https://scam.example/', status: 200 }], final: 'https://scam.example/', page: null }, reputation: {}, final: null } }));
    await page.fill('#url', 'https://scam.example/');
    await page.click('#goLink');
    await page.waitForFunction(() => /Hidden behind Cloudflare/.test(document.querySelector('#live').textContent));
    const live = await page.locator('#live').textContent();
    assert.doesNotMatch(live, /San Francisco, United States/);
    assert.match(live, /abuse@cloudflare\.com/);
    await page.click('#langBtn');
    assert.match(await page.locator('#live').textContent(), /Tersembunyi di sebalik Cloudflare/);
    await page.click('#langBtn');
    await page.unroute('**/api/enrich');
  });

  assert.deepEqual(problems, []);
  await ctx.close();

  for (const lang of ['en', 'ms']) {
    const phone = await browser.newContext({ viewport: { width: 360, height: 780 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true });
    const p = await phone.newPage();
    await p.goto(BASE + '#' + lang);
    await p.waitForFunction(() => document.querySelector('#legendInfo').textContent.length > 0);
    await step(`no sideways scrolling on a 360px phone (${lang})`, async () => {
      for (const s of ['link', 'qr', 'mail']) {
        await p.evaluate(x => document.querySelector(`[data-sample=${x}]`).click(), s);
        await p.waitForTimeout(250);
        const w = await p.evaluate(() => document.documentElement.scrollWidth);
        assert.ok(w <= 360, `${s}: page is ${w}px wide`);
      }
      if (SHOTS) await p.screenshot({ path: path.join(SHOTS, `06-phone-${lang}.png`), fullPage: true });
    });
    await phone.close();
  }
};

try { await run(); console.log(`\n${passed} browser checks passed`); }
catch (e) { console.error('\nFAILED:', e.message); process.exitCode = 1; }
finally { await browser.close(); fs.rmSync(tmp, { recursive: true, force: true }); }
