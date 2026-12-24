# Security

## What PhishScope protects against

| Risk | Protection |
|---|---|
| **The visitor's device being attacked by the link they check** | The page is never opened in the visitor's browser. The server reads at most 300 KB of HTML as text; scripts on it are never run. Downloads are recognised from their headers and never saved. |
| **Malicious content in links, emails, QR codes or pages (XSS)** | Every value from those sources is escaped before it reaches the page. The Content Security Policy allows scripts only from the site itself (no inline scripts, no third-party scripts), so injected markup could not run even if escaping were missed. Browser tests try `<script>`, `onerror` and `onload` injections in all three inputs. |
| **The server being used to reach private networks (SSRF)** | Literal private and loopback addresses are refused, including after redirects. The Node server pins every connection to an address it has checked, so DNS cannot be switched to an internal address mid-request. Cloudflare Workers cannot reach private networks at all. |
| **Abuse of the lookup API** | POST with JSON only, 64 KB request limit, 4 KB link limit, 30 checks a minute per visitor (per worker instance on Cloudflare; add the WAF rule in the README for a hard limit), results cached for 10 minutes, at most 6 redirects followed with a 7-second timeout each. Internal errors are never returned to the visitor. |
| **Clickjacking and framing** | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| **Leaking what visitors check** | QR images and emails are processed on the visitor's device. Fonts and libraries are served from the site itself, so no third party sees visitors. `Referrer-Policy: no-referrer`. History stays in the visitor's own browser storage and can be cleared. Nothing is logged by the app. |
| **Secret QR content** | WhatsApp, Telegram and Discord login codes are shown only in part. |
| **API keys** (`IPINFO_TOKEN`, blocklist keys) | Stored as Cloudflare secrets or environment variables, used only server-side, never sent to the browser. |
| **Supply chain** | No runtime dependencies. The two bundled third-party files (jsQR, Apache-2.0; Geist font, OFL-1.1) are committed copies from npm, not fetched at runtime. |

## Post-quantum cryptography (PQC)

**Where it applies.** PhishScope has no accounts and stores nothing on a server, so it doesn't encrypt or sign anything itself. The one place cryptography protects visitors is the HTTPS connection between their browser and the site. That's where a future quantum computer matters: traffic recorded today could be decrypted later ("harvest now, decrypt later").

**What is in place.** Served from Cloudflare, connections use hybrid post-quantum key agreement **X25519MLKEM768**: classical X25519 combined with **ML-KEM-768**, standardised by NIST in **FIPS 203**. This is on by default for TLS 1.3 visitors with current Chrome, Edge and Firefox, and recent Safari. HSTS keeps every visit on HTTPS. The app checks each visitor's own connection (Cloudflare's `/cdn-cgi/trace`, `kex=` field) and shows **"Post-quantum protected connection"** or explains why not.

**What is not, and why.** Website certificates (the signatures proving the site is genuine) are still classical (ECDSA or RSA) across the whole web; post-quantum certificates (ML-DSA, FIPS 204) are not yet issued by public certificate authorities. This affects authenticity only once a large quantum computer exists, not the secrecy of traffic recorded today. When Cloudflare enables PQ certificates, the site gets them with no code change.

Calls the server makes to outside services (ipinfo.io when `IPINFO_TOKEN` is set, ipwho.is, rdap.org, Google Safe Browsing, VirusTotal, URLhaus) use whatever key exchange those services support. They carry only the domain or IP being checked and, for blocklists, the operator's API key.

**Deliberately not done.** Adding a JavaScript post-quantum library to the page would protect nothing: there is no data to encrypt. It would add code and risk. Sound cryptography comes from the platform's audited TLS stack, not app-level additions.

## Reporting a problem

Open a private security advisory on the repository, or contact the maintainer directly. Please don't open a public issue for a vulnerability.
