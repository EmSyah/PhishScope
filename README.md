# PhishScope

Check a link, a QR code or an email for scams **before** you click, scan or pay. English and Bahasa Melayu.

PhishScope reads what you give it without opening it in your browser, then tells you:

- **How risky it is**: a 0–100 score with every reason listed.
- **What happens if you click**: for example "downloads an Android app", "shows a fake government page", "asks for your password and TAC", "sends what you type to a Telegram bot". Steps the server actually saw are marked separately from steps predicted from the link.
- **Where it comes from**: the real owner domain, the server's city and country, the hosting company and its registered address, the abuse address to report it to, when the domain was registered and by which registrar.
- **What to do**: advice matched to what was found, an "already clicked" checklist, and where to report it (NSRC 997, Semak Mule and Cyber999 in Malaysia, plus international options).

## What it checks

| Input | Checks |
|---|---|
| **Link** | Look-alike spellings (`paypa1`, Cyrillic letters), brand names on the wrong domain, government names on non-government sites (STR, LHDN, JPJ, PDRM, KWSP and others in 7 countries), random throwaway domains, APK downloads, `@` tricks, IP hosts, shorteners, free site builders, risky endings, redirect parameters, dangerous files, pressure words in English, Malay, Indonesian, Turkish, Spanish and Portuguese |
| **QR code** (photo, screenshot or pasted image) | Web links (then the full link check), DuitNow / PayNow / PromptPay / QRIS / UPI payment codes with **checksum verification** (catches edited codes) and merchant name, city and amount; WhatsApp, Telegram and Discord **login codes** (account take-over); Wi-Fi, phone, SMS, crypto, app-install codes |
| **Email source** | Sender IP from the `Received:` chain, SPF / DKIM / DMARC results, faked display names, Reply-To going elsewhere, free mailboxes posing as companies; every link inside is scanned |
| **Live lookups** (website or server) | Hosting IP, city, country, network, hosting company and address, abuse contact, domain age, registrar, registrant (when public), redirect chain, downloads, password / OTP / TAC / card / IC-number fields, forms posting to other sites, Telegram bots, brand named in page title, TLS certificate (Node only), Google Safe Browsing / VirusTotal / URLhaus with free API keys |

QR images and emails are read on the visitor's device and never uploaded. Only the domain and IP are sent to public lookup services.

## Put it online free (Cloudflare Pages)

You get an address like `phishscope.pages.dev`, with live lookups included.

**From GitHub (updates on every push):**
1. Put this folder in a GitHub repository.
2. Cloudflare dashboard › Workers & Pages › Create › Pages › Connect to Git, pick the repository.
3. Framework preset: None. Build command: leave empty. Build output directory: `public`.
4. Save and Deploy.

**From your computer:** `npx wrangler login`, then `npx wrangler pages deploy`.

**After deploying:**
- *ipinfo (recommended):* make a free account at ipinfo.io, then Settings › Variables and Secrets › add `IPINFO_TOKEN` as a **secret** and redeploy. Location then comes from ipinfo (city and region on plans that include them, country and network on the free Lite plan); without it, the free ipwho.is service is used.
- *Blocklists (optional):* Settings › Variables and Secrets › add `GSB_API_KEY`, `VT_API_KEY` or `URLHAUS_KEY` as **secrets**, then redeploy.
- *Rate limit (recommended before sharing widely):* Security › WAF › Rate limiting rules › paths starting with `/api/`, about 20 requests per minute per IP. Needs a custom domain on Cloudflare; the app also has a softer built-in limit.
- *Check:* open the site; the header should say "Live lookups on" and "Post-quantum protected connection" in a recent browser.

Note: Cloudflare doesn't expose TLS certificates to the app, so the online version leaves out the certificate line. Everything else matches the Node server.

## Run it on your own computer

Node 18 or newer, nothing to install:

    node server.js        # http://localhost:3000   (PORT=8080 node server.js to change the port)

`IPINFO_TOKEN` and the blocklist keys work the same way, as environment variables (`set IPINFO_TOKEN=...` on Windows before `node server.js`).

## Offline single file

    node tools/build-single.mjs     # writes dist/phishscope.html

One file with every link, QR and email check. It opens from disk with no server (live lookups are off).

## Tests

    npm test                                   # 26 unit tests: detection, QR and payment codes, both languages, lookups with a mocked network
    npm i -D playwright qrcode && npx playwright install chromium
    PORT=3077 node server.js &  npm run e2e    # 12 browser checks: real QR images, both languages, injection attempts, phone layout

## Files

| Path | What it is |
|---|---|
| `public/analyzer.js` | All link and email detection and the click prediction. No network. Runs in the browser and in Node. |
| `public/qr.js` | QR reading (browser BarcodeDetector, else jsQR) and QR-type / payment-code analysis |
| `public/i18n.js` | Every sentence in English and Bahasa Melayu |
| `public/app.js`, `index.html`, `styles.css` | Interface |
| `core/enrich.js` | Live lookups, shared by both servers |
| `server.js` | Node server for running it yourself |
| `functions/` | The same API on Cloudflare Pages |
| `public/_headers` | Security headers on Cloudflare |
| `SECURITY.md` | Threat model, protections and the post-quantum position |

## Adding a check

1. Add the detection in `public/analyzer.js` (or `qr.js`) with an id, a weight and the values its sentence needs: `add('my-check', 20, { reg })`.
2. Add the sentence under `f` in **both** `en` and `ms` in `public/i18n.js`.
3. Add a case to `tests/`. `npm test` fails if either language is missing a sentence.

Malay wording was written carefully but by a non-native writer; a native speaker's review before a wide launch is worthwhile.
