// Builds dist/phishscope.html: the whole app in one file (offline checks only), to open from disk or share as a file.
import fs from 'node:fs';
const read = f => fs.readFileSync(new URL('../public/' + f, import.meta.url));
let html = read('index.html').toString();
let css = read('styles.css').toString().replace(/url\((fonts\/[^)]+\.woff2)\)/g, (_, f) => `url(data:font/woff2;base64,${read(f).toString('base64')})`);
html = html.replace(/<link rel="preload"[^>]*>\n?/, '').replace('<link rel="stylesheet" href="styles.css">', () => `<style>\n${css}</style>`);
html = html.replace(/<script src="([^"]+)"><\/script>/g, (_, f) => `<script>\n${read(f).toString().replace(/<\/script/gi, '<\\/script')}\n</script>`);
fs.mkdirSync(new URL('../dist/', import.meta.url), { recursive: true });
fs.writeFileSync(new URL('../dist/phishscope.html', import.meta.url), html);
console.log(`dist/phishscope.html written (${Math.round(html.length / 1024)} KB)`);
