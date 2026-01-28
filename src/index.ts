type KnownBot = "googlebot" | "bingbot";

type Env = {
  /**
   * ACTION:
   * - "allow" (default): allow requests (still returns a verdict page by default)
   * - "block": block impersonators with HTTP 403
   */
  ACTION?: string;

  /**
   * ORIGIN_URL (optional):
   * If set, the Worker will proxy to this origin and still attach verdict headers.
   * Example: https://example.com
   */
  ORIGIN_URL?: string;
};

const SOURCES: Record<KnownBot, string> = {
  googlebot: "https://developers.google.com/search/apis/ipranges/googlebot.json",
  bingbot: "https://www.bing.com/toolbox/bingbot.json",
};

// In-memory CIDR cache (per isolate).
const CIDR_CACHE: Partial<Record<KnownBot, { expiresAt: number; cidrs: string[] }>> = {};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const ua = (request.headers.get("user-agent") || "").toLowerCase();
    const ip =
      request.headers.get("cf-connecting-ip") ||
      request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
      "";

    const claimed = detectClaimedBot(ua);

    let verdict: "human" | "verified-bot" | "bot-impersonator" | "bot-unverified" = "human";
    let reason = "No known bot claimed in User-Agent";

    if (claimed) {
      if (!ip) {
        verdict = "bot-unverified";
        reason = "Bot claimed but client IP is missing";
      } else {
        const cidrs = await getCidrsFor(claimed);
        if (cidrs.length === 0) {
          verdict = "bot-unverified";
          reason = "Could not load CIDR ranges to verify";
        } else {
          const ok = ipInAnyCidr(ip, cidrs);
          verdict = ok ? "verified-bot" : "bot-impersonator";
          reason = ok
            ? "Claim verified: client IP matches published CIDRs"
            : "Impersonation detected: UA claims bot but IP does not match published CIDRs";
        }
      }
    }

    const action = (env.ACTION || "allow").toLowerCase();

    // Block impersonators (optional)
    if (action === "block" && verdict === "bot-impersonator") {
      return respond(verdict, claimed, ip, reason, 403, request);
    }

    // If ORIGIN_URL is configured, proxy to origin; otherwise, return a verdict page/JSON.
    const origin = (env.ORIGIN_URL || "").trim();
    if (origin) {
      const proxied = await proxyToOrigin(request, origin);
      const res = new Response(proxied.body, proxied);
      const h = verdictHeaders(verdict, claimed, ip, reason);
      for (const [k, v] of h.entries()) res.headers.set(k, v);
      return res;
    }

    // Default: show a readable result page (and JSON if requested).
    return respond(verdict, claimed, ip, reason, 200, request);
  },
};

function respond(
  verdict: string,
  claimed: KnownBot | null,
  ip: string,
  reason: string,
  status: number,
  request: Request
): Response {
  const headers = verdictHeaders(verdict, claimed, ip, reason);

  // JSON mode if client prefers JSON or ?format=json
  const accept = (request.headers.get("accept") || "").toLowerCase();
  const wantsJson = accept.includes("application/json") || new URL(request.url).searchParams.get("format") === "json";

  if (wantsJson) {
    headers.set("content-type", "application/json; charset=utf-8");
    return new Response(
      JSON.stringify(
        {
          verdict,
          reason,
          clientIp: ip || "unknown",
          claimedBot: claimed,
        },
        null,
        2
      ),
      { status, headers }
    );
  }

  // HTML mode for easy browser testing
  headers.set("content-type", "text/html; charset=utf-8");
  const safe = (s: string) =>
    s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Cloudflare – Bot Impersonation Guard</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 2rem; line-height: 1.4; }
    .card { border: 1px solid #ddd; border-radius: 12px; padding: 1rem 1.25rem; max-width: 760px; }
    .k { color: #555; font-weight: 600; width: 170px; display: inline-block; }
    code { background: #f6f8fa; padding: 0.15rem 0.35rem; border-radius: 6px; }
    .hint { margin-top: 1rem; color: #555; }
  </style>
</head>
<body>
  <h1>Cloudflare – Bot Impersonation Guard</h1>
  <div class="card">
    <p><span class="k">Verdict:</span> <code>${safe(verdict)}</code></p>
    <p><span class="k">Reason:</span> ${safe(reason)}</p>
    <p><span class="k">Client IP:</span> <code>${safe(ip || "unknown")}</code></p>
    <p><span class="k">Claimed Bot:</span> <code>${safe(claimed || "none")}</code></p>
  </div>
  <p class="hint">Tip: add <code>?format=json</code> to get JSON output.</p>
</body>
</html>`;
  return new Response(html, { status, headers });
}

function detectClaimedBot(ua: string): KnownBot | null {
  if (ua.includes("googlebot")) return "googlebot";
  if (ua.includes("bingbot") || ua.includes("adidxbot")) return "bingbot";
  return null;
}

function verdictHeaders(verdict: string, claimed: KnownBot | null, ip: string, reason: string): Headers {
  const h = new Headers();
  h.set("x-traffic-verdict", verdict);
  h.set("x-verdict-reason", reason);
  h.set("x-client-ip", ip || "unknown");
  if (claimed) h.set("x-claimed-bot", claimed);
  return h;
}

async function proxyToOrigin(request: Request, origin: string): Promise<Response> {
  const url = new URL(request.url);
  const originUrl = new URL(origin);
  originUrl.pathname = url.pathname;
  originUrl.search = url.search;

  const init: RequestInit = {
    method: request.method,
    headers: request.headers,
    redirect: "manual",
  };

  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
  }

  return fetch(originUrl.toString(), init);
}

// -------- CIDR loading --------

async function getCidrsFor(bot: KnownBot): Promise<string[]> {
  const now = Date.now();
  const cached = CIDR_CACHE[bot];
  if (cached && cached.expiresAt > now) return cached.cidrs;

  const resp = await fetch(SOURCES[bot], {
    cf: { cacheTtl: 3600, cacheEverything: true },
  });

  if (!resp.ok) return [];

  const json: any = await resp.json();
  const cidrs = extractPrefixes(json);

  CIDR_CACHE[bot] = { cidrs, expiresAt: now + 3600 * 1000 };
  return cidrs;
}

function extractPrefixes(json: any): string[] {
  const prefixes = Array.isArray(json?.prefixes) ? json.prefixes : [];
  const out: string[] = [];
  for (const p of prefixes) {
    if (typeof p?.ipv4Prefix === "string") out.push(p.ipv4Prefix);
    if (typeof p?.ipv6Prefix === "string") out.push(p.ipv6Prefix);
  }
  return out;
}

// -------- IP in CIDR (IPv4 + IPv6) --------

function ipInAnyCidr(ip: string, cidrs: string[]): boolean {
  const isV6 = ip.includes(":");
  for (const cidr of cidrs) {
    const cidrIsV6 = cidr.includes(":");
    if (isV6 !== cidrIsV6) continue;
    if (!isV6 && ipv4InCidr(ip, cidr)) return true;
    if (isV6 && ipv6InCidr(ip, cidr)) return true;
  }
  return false;
}

function ipv4InCidr(ip: string, cidr: string): boolean {
  const [net, bitsStr] = cidr.split("/");
  const bits = Number(bitsStr);
  if (!Number.isFinite(bits) || bits < 0 || bits > 32) return false;

  const ipN = ipv4ToU32(ip);
  const netN = ipv4ToU32(net);
  if (ipN === null || netN === null) return false;

  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipN & mask) === (netN & mask);
}

function ipv4ToU32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    const v = Number(part);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = (n << 8) | v;
  }
  return n >>> 0;
}

function ipv6InCidr(ip: string, cidr: string): boolean {
  const [net, bitsStr] = cidr.split("/");
  const bits = Number(bitsStr);
  if (!Number.isFinite(bits) || bits < 0 || bits > 128) return false;

  const ipN = ipv6ToBigInt(ip);
  const netN = ipv6ToBigInt(net);
  if (ipN === null || netN === null) return false;

  if (bits === 0) return true;
  const shift = BigInt(128 - bits);
  return (ipN >> shift) === (netN >> shift);
}

function ipv6ToBigInt(ip: string): bigint | null {
  const s = ip.split("%")[0].toLowerCase();
  const parts = s.split("::");
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(":").filter(Boolean) : [];

  const leftNums: number[] = [];
  for (const h of left) {
    const parsed = parseV6Chunk(h);
    if (!parsed) return null;
    leftNums.push(...parsed);
  }

  const rightNums: number[] = [];
  for (const h of right) {
    const parsed = parseV6Chunk(h);
    if (!parsed) return null;
    rightNums.push(...parsed);
  }

  const total = leftNums.length + rightNums.length;
  if (total > 8) return null;

  const zeros = new Array(8 - total).fill(0);
  const full = [...leftNums, ...zeros, ...rightNums];

  let out = 0n;
  for (const hextet of full) out = (out << 16n) | BigInt(hextet);
  return out;
}

function parseV6Chunk(h: string): number[] | null {
  if (h.includes(".")) {
    const v4 = ipv4ToU32(h);
    if (v4 === null) return null;
    return [(v4 >>> 16) & 0xffff, v4 & 0xffff];
  }
  const v = parseInt(h, 16);
  if (!Number.isFinite(v) || v < 0 || v > 0xffff) return null;
  return [v];
}
