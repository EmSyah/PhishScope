import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import '../public/analyzer.js';
import '../public/i18n.js';
import '../public/qr.js';
const I = globalThis.PhishScopeI18n;

const src = ['public/analyzer.js', 'public/qr.js', 'public/app.js'].map(f => fs.readFileSync(f, 'utf8')).join('\n');
const used = group => [...new Set([...src.matchAll(/['"]((?:live|m|q)-[a-z-]+|o-[a-z-]+|a-[a-z0-9-]+|c-[a-z]+)['"]/g)].map(m => m[1]))].filter(id => group(id));

test('both languages have the same keys everywhere', () => {
  const { en, ms } = I.LANGS;
  for (const g of ['f', 'o', 'a', 'c', 'err', 'verdict']) assert.deepEqual(Object.keys(ms[g]).sort(), Object.keys(en[g]).sort(), g);
  const keys = o => Object.entries(o).flatMap(([k, v]) => v && typeof v === 'object' && !Array.isArray(v) ? keys(v).map(x => k + '.' + x) : [k]).sort();
  assert.deepEqual(keys(ms.ui), keys(en.ui));
});

test('every finding, outcome and advice id the code can produce has wording', () => {
  const { en } = I.LANGS;
  const missing = used(() => true).filter(id => !(en.f[id] || en.o[id] || en.a[id] || en.c[id]));
  // Ids that are prefixes of the pattern but not findings (CSS classes, element ids) are listed here on purpose.
  const notIds = new Set(['q-', 'a-', 'c-', 'o-', 'm-']);
  assert.deepEqual(missing.filter(x => !notIds.has(x)), []);
});

test('every data-t key in the page exists in both languages', () => {
  const html = fs.readFileSync('public/index.html', 'utf8');
  const keys = [...html.matchAll(/data-t(?:-ph|-aria)?="([^"]+)"/g)].map(m => m[1]);
  for (const lang of ['en', 'ms']) {
    const T = I.make(lang);
    for (const k of keys) assert.notEqual(T.ui(k), k, `${lang}: ${k}`);
  }
});

test('every finding renders in both languages without throwing', () => {
  const p = { scheme: 'x', host: 'h', shown: 's', tld: 't', free: 'f', sub: 's', reg: 'r', n: 3, port: 1, param: 'p', to: 't', ext: 'e', words: ['a', 'b'], word: 'w',
    name: 'N', suffix: 'gov.my', brand: 'B', raw: 'b', real: 'r.com', title: 't', e: '', x: 'x', m: 1, s: 0, t: 2, v: 'fail', from: 'f', reply: 'r', ret: 'r', dkim: 'd',
    dom: 'd', display: 'D', addr: 'a', app: 'A', given: '1', expected: '2', amount: '1', currency: 'MYR', country: 'MY', ssid: 's', number: '1', coin: 'c',
    final: 'f', status: 404, asks: ['password', 'otp'], type: 't' };
  for (const lang of ['en', 'ms']) {
    const T = I.make(lang), L = I.LANGS[lang];
    for (const id of Object.keys(L.f)) { const [a, b] = T.finding({ id, p }); assert.ok(a && typeof b === 'string', id); }
    for (const id of Object.keys(L.o)) { const [a, b] = T.outcome({ id, p }); assert.ok(a && b, id); }
    for (const id of Object.keys(L.a)) assert.equal(T.advice(id).length, 2);
  }
});
