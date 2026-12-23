import test from 'node:test';
import assert from 'node:assert/strict';
import '../public/analyzer.js';
import '../public/qr.js';
const Q = globalThis.PhishScopeQR;

const tlv = (id, v) => id + String(v.length).padStart(2, '0') + v;
const emv = (name, opts = {}) => {
  const body = tlv('00', '01') + tlv('01', opts.dynamic ? '12' : '11') + tlv('26', tlv('00', 'A0000006150001') + tlv('01', '890053')) +
    tlv('52', '5812') + tlv('53', opts.cur || '458') + (opts.amount ? tlv('54', opts.amount) : '') + tlv('58', opts.country || 'MY') + tlv('59', name) + tlv('60', 'KUALA LUMPUR') + '6304';
  return body + Q.crc16(body);
};

test('CRC-16/CCITT-FALSE matches the standard check value', () => {
  assert.equal(Q.crc16('123456789'), '29B1');
});

test('a genuine payment QR passes and shows who gets paid', () => {
  const c = Q.classify(emv('RESTORAN SELERA KITA'));
  assert.equal(c.kind, 'payment');
  assert.equal(c.details.merchant, 'RESTORAN SELERA KITA');
  assert.equal(c.details.city, 'KUALA LUMPUR');
  assert.equal(c.details.currency, 'MYR');
  assert.ok(c.details.crcOk);
  assert.ok(c.details.network.includes('DuitNow'));
  assert.equal(c.level, 'low');
});

test('an edited payment QR fails its checksum', () => {
  const real = emv('RESTORAN SELERA KITA');
  const fake = real.replace(tlv('59', 'RESTORAN SELERA KITA'), tlv('59', 'ALI ENTERPRISE TRADIN'));
  const c = Q.classify(fake);
  assert.ok(!c.details.crcOk);
  assert.ok(c.findings.some(f => f.id === 'q-pay-crc'));
  assert.ok(c.score >= 35);
});

test('broken payment data and mismatched currency are flagged', () => {
  assert.ok(Q.classify('000201010211269999').findings.some(f => f.id === 'q-pay-broken'));
  assert.ok(Q.classify(emv('SHOP', { cur: '702', country: 'MY' })).findings.some(f => f.id === 'q-pay-mismatch'));
  assert.ok(Q.classify(emv('SHOP', { dynamic: true, amount: '12.50' })).findings.some(f => f.id === 'q-pay-amount'));
});

test('account take-over codes are dangerous', () => {
  const wa = '2@' + 'A'.repeat(40) + ',' + 'B'.repeat(44) + ',' + 'C'.repeat(44) + ',' + 'D'.repeat(44) + ',1';
  assert.equal(Q.classify(wa).kind, 'whatsapp');
  assert.equal(Q.classify(wa).level, 'danger');
  assert.equal(Q.classify('tg://login?token=abc').kind, 'login-qr');
  assert.equal(Q.classify('https://discord.com/ra/abcdef').kind, 'login-qr');
});

test('other QR types', () => {
  assert.equal(Q.classify('https://example.com/x').kind, 'url');
  assert.equal(Q.classify('Scan me: bit.ly/abc for prize').kind, 'text-link');
  const w = Q.classify('WIFI:T:nopass;S:Free\\;Airport;;');
  assert.equal(w.kind, 'wifi'); assert.equal(w.details.ssid, 'Free;Airport');
  assert.ok(w.findings.some(f => f.id === 'q-wifi-open'));
  assert.equal(Q.classify('tel:+60123456789').kind, 'phone');
  assert.equal(Q.classify('SMSTO:+601234:hello').details.body, 'hello');
  assert.equal(Q.classify('bitcoin:bc1qxyz?amount=1').kind, 'crypto');
  assert.equal(Q.classify('upi://pay?pa=a@b&pn=Shop&am=10').details.merchant, 'Shop');
  assert.equal(Q.classify('intent://x#Intent;end').kind, 'app');
  assert.equal(Q.classify('BEGIN:VCARD\nFN:A\nEND:VCARD').kind, 'contact');
  assert.equal(Q.classify('just words').kind, 'text');
});
