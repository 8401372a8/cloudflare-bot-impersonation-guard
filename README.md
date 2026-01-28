# Cloudflare – Bot Impersonation Guard

A Cloudflare Worker that detects **bot impersonation** by verifying when traffic *claims* to be a known crawler
(e.g., Googlebot or Bingbot) and validating the request IP against the crawler’s **official published CIDR ranges**.

## Verdicts

Response headers added by the worker:

- `x-traffic-verdict`
  - `human`
  - `verified-bot`
  - `bot-impersonator`
  - `bot-unverified`
- `x-verdict-reason`
- `x-client-ip`
- `x-claimed-bot` (when applicable)

## Quick start

```bash
npm install
npm run dev
```

## Deploy

```bash
npm run deploy
```

## Blocking mode

Set in `wrangler.toml`:

```toml
ACTION = "block"
```

When enabled, requests identified as `bot-impersonator` return **HTTP 403**.

## Demo

```bash
# Human traffic
curl -I http://127.0.0.1:8787/ -H "User-Agent: Mozilla/5.0"

# Fake Googlebot
curl -I http://127.0.0.1:8787/ -H "User-Agent: Googlebot/2.1 (+http://www.google.com/bot.html)"
```

## Notes

- This project verifies **claimed crawler identities**, not absolute human detection.
- CIDR ranges are fetched from official JSON endpoints and cached in-memory for one hour.
---

## Ethical Use & Disclaimer

This project is provided **for educational, research, and lab purposes only**.

- It is intended to demonstrate **bot impersonation detection concepts** at the edge.
- It does **not** guarantee accurate identification of humans vs bots.
- User-Agent strings can be spoofed; CIDR verification only applies to **known, claimed crawlers**.
- Do **not** rely on this project as a standalone security control in production environments.

Always combine this approach with additional security layers such as:
- Cloudflare Bot Management
- Rate limiting
- WAF rules
- Behavioral analysis

The author assumes **no liability** for misuse or misconfiguration of this code.



## Output

By default, the Worker returns a simple **HTML result page** showing the verdict and reason.
Add `?format=json` to get JSON output.

## Optional: Proxy Mode (attach to an origin)

If you want this Worker to sit in front of a real website/API, set `ORIGIN_URL` in `wrangler.toml` to proxy requests to your origin while still adding verdict headers:

```toml
[vars]
ORIGIN_URL = "https://example.com"
```

Then deploy again.
