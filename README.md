# PhishScope

A web app that checks suspicious links and emails without opening them.

## What it does

| Feature | How |
|---|---|
| Scan a phishing link | 20+ checks: lookalike domains (paypa1, Cyrillic letters), brand names on the wrong domain, IP hosts, "@" tricks, shorteners, free hosting, risky endings, redirect parameters, dangerous file types, pressure words |
| Where it comes from | Real owner domain, hosting IP, country and network, registration date and registrar, name servers, redirect chain, TLS certificate |
| Sender IP | Paste the email source: walks the `Received:` chain to the first public IP, shows SPF / DKIM / DMARC, Reply-To and display-name spoofing |
| Advice | Steps that match what was found, plus an "already clicked" checklist |
| Extras | Scans every link inside a pasted email, defanged safe copies, copyable plain-text report, recent-checks history (stays in the browser), blocklist checks |

## Put it online free (Cloudflare Pages)

You get a free address like `phishscope.pages.dev`, with live lookups included (the `functions/` folder runs them on Cloudflare).

**Option A: from GitHub (updates itself on every push)**
1. Put this folder in a GitHub repository.
2. In the Cloudflare dashboard: Workers & Pages › Create › Pages › Connect to Git, and pick the repository.
3. Framework preset: None. Build command: leave empty. Build output directory: `public`.
4. Save and Deploy.

**Option B: from your computer**

    npx wrangler login
    npx wrangler pages deploy

**Optional blocklist keys:** in the project's Settings › Variables and Secrets, add `GSB_API_KEY`, `VT_API_KEY` or `URLHAUS_KEY` as secrets, then redeploy.

**Protect it from abuse:** in Security › WAF › Rate limiting rules, add one rule for paths starting with `/api/`, for example 20 requests per minute per IP (the free plan includes one rule; it needs a custom domain on Cloudflare). On `pages.dev` alone, Cloudflare's own limits still apply.

Note: the online version can't show the TLS certificate (Cloudflare doesn't expose it); everything else matches the Node server.

## Run it on your own computer

Needs Node 18 or newer. No packages to install.

    node server.js          # http://localhost:3000

Optional blocklist checks: set any of these before starting.

    GSB_API_KEY=...   # Google Safe Browsing (free key from Google Cloud)
    VT_API_KEY=...    # VirusTotal (free account)
    URLHAUS_KEY=...   # abuse.ch URLhaus (free account)

Without the server, `public/index.html` still runs every link and header check in the browser; only the live lookups are missing.

## Safety notes

- The page is never rendered. The server reads at most 200 KB of HTML to spot login and card forms, then stops.
- Requests to private and local network addresses are refused (checked at connection time), so the server can't be used to probe internal systems.
- 30 checks per minute per visitor; results are cached for 10 minutes.
- Free lookups used: ipwho.is (IP location) and rdap.org (domain registration).

## Files

- `public/analyzer.js` — all detection logic, no network; runs in the browser and Node
- `public/app.js` — interface
- `server.js` — Node server for running it yourself: static files plus `/api/enrich`, `/api/ip`, `/api/health`
- `functions/` — the same API for Cloudflare Pages
- `phishscope-standalone.html` — single-file copy with offline checks only
