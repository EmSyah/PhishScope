import test from 'node:test';
import assert from 'node:assert/strict';
import '../public/analyzer.js';
const A = globalThis.PhishScope;

const scams = [
  'https://str-semakan.rqgapk.com/', 'https://bantuan-str.xyz/', 'https://semakan-lhdn.com/', 'https://pdrm-saman.qwpkz.shop/',
  'https://maybank2u-verify.com/', 'https://edevlet-iade.site/', 'hxxp://paypa1-secure-login[.]xyz/verify/account',
  'https://accounts.google.com.security-check.top/update?next=https://evil.example', 'https://xn--pple-43d.com/',
  'https://user@secure.microsoft-online.verify-account.click/invoice.zip', 'http://192.168.4.20:8080/login.php',
  'https://bansos-kemensos.vercel.app/', 'https://maybank2u.com.my.secure-verify.top/m2u/login', 'javascript:alert(1)',
  'https://pos-laju-bungkusan.icu/redelivery/bayaran', 'https://touchngo-ewallet-reward.cfd/claim',
];
const safe = [
  'https://www.hasil.gov.my/', 'https://bantuantunai.hasil.gov.my/', 'https://github.com/', 'https://www.google.com/', 'https://twitch.tv/',
  'https://xkcd.com/', 'https://www.maybank2u.com.my/', 'https://shopee.com.my/', 'https://www.nytimes.com/', 'https://stripe.com/docs',
  'https://www.turkiye.gov.tr/', 'https://news.ycombinator.com/', 'https://www.bbc.co.uk/news', 'https://www.amazon.com/gp/cart',
  'https://jkm.gov.my/', 'https://zxing.org/', 'https://www.dropbox.com/', 'https://pkg.go.dev/', 'https://wikipedia.org/wiki/STR',
  'https://www.paypal.com/signin', 'https://kwsp.gov.my/', 'https://www.cimbclicks.com.my/', 'https://www.mysejahtera.gov.my/',
  'https://www.strava.com/', 'https://www.spotify.com/', 'https://www.lazada.com.my/', 'https://www.mbsb.com.my/',
];

test('scam links score suspicious or worse', () => {
  for (const u of scams) {
    const r = A.analyzeUrl(u);
    assert.ok(!r.error, u + ' errored');
    assert.ok(r.score >= 35, `${u} scored ${r.score}: ${r.findings.map(f => f.id)}`);
  }
});

test('ordinary sites stay low', () => {
  for (const u of safe) {
    const r = A.analyzeUrl(u);
    assert.ok(!r.error, u + ' errored');
    assert.ok(r.score < 15, `${u} scored ${r.score}: ${r.findings.map(f => f.id)}`);
  }
});

test('the reported STR link is caught for the right reasons', () => {
  const ids = A.analyzeUrl('https://str-semakan.rqgapk.com/').findings.map(f => f.id);
  for (const id of ['gov-scheme', 'random', 'apk']) assert.ok(ids.includes(id), id);
});

test('bad input gives an error code, not a crash', () => {
  for (const [input, code] of [['', 'empty'], ['   ', 'empty'], ['not a url ::', 'notlink'], ['x'.repeat(5000), 'toolong'], ['mailto:a@b.c', 'notlink'], ['http://', 'notlink']])
    assert.equal(A.analyzeUrl(input).error, code, JSON.stringify(input));
});

test('IP addresses disguised as one number or in hex are flagged, plain ones are not', () => {
  for (const u of ['http://0xb9dc652d/', 'http://3118228781/login', 'http://0xb9.0xdc.101.45/', 'http://0271.0334.0145.055/', 'http://user@0xb9dc652d:8080/x'])
    assert.ok(A.analyzeUrl(u).findings.some(f => f.id === 'ip-obf'), u);
  for (const u of ['http://185.220.101.45/', 'http://185.220.101.45:8080/a', 'https://example.com/0xb9dc652d', 'http://[2606:4700::1111]/'])
    assert.ok(!A.analyzeUrl(u).findings.some(f => f.id === 'ip-obf'), u);
});

test('international names are not flagged; mixing alphabets in one name is', () => {
  for (const u of ['https://bücher.de/', 'https://münchen.de/', 'https://пример.рф/', 'https://例子.中国/', 'https://xn--bcher-kva.de/', 'https://kırmızı.com.tr/', 'https://łata.pl/'])
    assert.ok(A.analyzeUrl(u).score < 15, `${u} scored ${A.analyzeUrl(u).score}`);
  for (const u of ['https://аpple.com/', 'https://xn--pple-43d.com/', 'https://pаypal-login.com/'])
    assert.ok(A.analyzeUrl(u).findings.some(f => f.id === 'puny') && A.analyzeUrl(u).score >= 35, u);
  assert.ok(A.analyzeUrl('https://xn--80ak6aa92e.com/').score >= 65, 'all-Cyrillic "apple" is still Dangerous');
});

test('Malaysian bank fakes, Google-hosted fakes, chat links and hacked sites are not called low risk', () => {
  for (const u of ['https://bankislam-online.com', 'https://rhb-now.com', 'https://publicbank-verify.com', 'https://bsn-myaccount.com', 'https://m2u-secure.com',
    'https://hlb-connect.com', 'https://mysj-trace.com', 'https://sites.google.com/view/maybank2u-verify', 'https://wa.me/60123456789', 'https://t.me/bantuanstr',
    'https://drive.google.com/uc?export=download&id=1abc', 'https://www.ukm.edu.my/wp-content/uploads/2024/m2u/login.php'])
    assert.ok(A.analyzeUrl(u).score >= 15, `${u} scored ${A.analyzeUrl(u).score}`);
  assert.ok(A.analyzeUrl('https://maybank2u.com.my@evil.com').score >= 65, 'a web address before @ is dangerous');
  for (const u of ['https://www.maybank2u.com.my/', 'https://www.pbebank.com/', 'https://www.rhbgroup.com/', 'https://www.bankislam.com/', 'https://www.mybsn.com.my/', 'https://www.hasil.gov.my/'])
    assert.ok(A.analyzeUrl(u).score < 15, `${u} scored ${A.analyzeUrl(u).score}`);
});

test('defanged links are read and real domains found', () => {
  const r = A.analyzeUrl('hxxps://login.example[.]co[.]uk/path');
  assert.equal(r.host, 'login.example.co.uk');
  assert.equal(r.registered, 'example.co.uk');
  assert.equal(A.defang('https://a.b/c'), 'hxxps://a[.]b/c');
});

test('click prediction', () => {
  const ids = l => A.predictOutcome(A.analyzeUrl(l)).map(s => s.id);
  assert.deepEqual(ids('https://str-semakan.rqgapk.com/'), ['o-dl-apk', 'o-gov']);
  assert.ok(ids('https://bit.ly/abc').includes('o-hidden'));
  assert.ok(ids('https://paypa1.com/login').includes('o-fake-login'));
  assert.deepEqual(ids('https://github.com/'), ['o-normal']);
  // What the server saw takes priority over the prediction.
  const live = { redirects: { hops: [{ url: 'https://a.example/', status: 302 }, { url: 'https://b.example/', status: 200 }], final: 'https://b.example/', page: { title: 'Log in', password: true, otp: true, telegram: true } } };
  const seen = A.predictOutcome(A.analyzeUrl('https://a.example/'), live);
  assert.ok(seen.every(s => s.seen));
  assert.deepEqual(seen.map(s => s.id), ['o-redirects', 'o-title', 'o-asks', 'o-telegram']);
  assert.deepEqual(seen.find(s => s.id === 'o-asks').p.asks, ['password', 'otp']);
  // When the site can't be reached, say so and still show what the link suggests.
  const down = A.predictOutcome(A.analyzeUrl('https://str-semakan.rqgapk.com/'), { redirects: { hops: [{ url: 'x', error: 'timed out' }], final: 'x' } });
  assert.deepEqual(down.map(s => [s.id, s.seen]), [['o-unreachable', true], ['o-dl-apk', false], ['o-gov', false]]);
});

test('email headers: sender IP, auth results and spoofing signs', () => {
  const h = `Received: from mx.example.net (mx.example.net [10.0.0.5])
	by mail.victim.com with ESMTP id 123; Mon, 1 Dec 2026 10:00:00 +0000
Received: from evil-host.example (unknown [185.220.101.45])
	by mx.example.net with SMTP; Mon, 1 Dec 2026 09:59:58 +0000
Authentication-Results: mx.victim.com; spf=softfail smtp.mailfrom=paypal.com; dkim=none; dmarc=fail header.from=paypal.com
From: "PayPal Security" <service@paypal-alerts.co>
Reply-To: helpdesk.recover@gmail.com
Subject: Your account is limited

body`;
  const m = A.analyzeHeaders(h);
  assert.equal(m.senderIp, '185.220.101.45');
  assert.equal(m.senderSource, 'received');
  assert.deepEqual([m.spf, m.dkim, m.dmarc], ['softfail', 'none', 'fail']);
  const ids = m.findings.map(f => f.id);
  for (const id of ['m-dmarc', 'm-claims', 'm-replyto', 'm-dkim', 'm-spf-weak']) assert.ok(ids.includes(id), id);
  assert.equal(m.level, 'danger');
  assert.equal(A.analyzeHeaders('hello there').error, 'noheaders');
  assert.equal(A.analyzeHeaders('').error, 'noheaders');
});

test('X-Originating-IP wins, private IPs are skipped', () => {
  const m = A.analyzeHeaders('Received: from a (a [192.168.1.2]) by b; x\nX-Originating-IP: [203.0.113.9]\nFrom: a@b.com\n\n');
  assert.equal(m.senderIp, '203.0.113.9');
  assert.equal(m.senderSource, 'xorig');
});

test('links are pulled out of message text', () => {
  assert.deepEqual(A.extractLinks('Click hxxps://bad[.]com/x or www.foo.com/login and evil.xyz/a. Also bit.ly/3pPx9Qa'),
    ['hxxps://bad[.]com/x', 'www.foo.com/login', 'evil.xyz/a', 'bit.ly/3pPx9Qa']);
});

test('private address detection', () => {
  for (const ip of ['10.1.2.3', '127.0.0.1', '192.168.0.1', '172.16.5.5', '169.254.1.1', '100.64.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:10.0.0.1',
    // IPv4-mapped in hex form, as the URL parser normalises [::ffff:169.254.169.254] — must not slip past SSRF guard.
    '::ffff:a9fe:a9fe', '::ffff:a00:1', new URL('http://[::ffff:169.254.169.254]/').hostname.replace(/^\[|\]$/g, '')]) assert.ok(A.isPrivateIP(ip), ip);
  for (const ip of ['8.8.8.8', '185.220.101.45', '2606:4700::1111']) assert.ok(!A.isPrivateIP(ip), ip);
});
