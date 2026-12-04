# IMPL REPORT — Maximal Firecrawl fallback scrape (Free tier)

Date: 2026-07-14 (Asia/Jakarta) · Scope: `src/upstream.rs` only (`FirecrawlScrapeBody`,
`FirecrawlClient::new`, `FirecrawlClient::scrape`) + new unit tests.
No changes to Keenable path, auth, quotas, cache, or SSRF guard.

## Options added to the /v2/scrape body

All values verified against the official Firecrawl v2 scrape endpoint reference
(docs.firecrawl.dev, `api-reference/endpoint/scrape`) and the pricing page
(firecrawl.dev/pricing), fetched 2026-07-14.

| Option | Value | Why | Free tier |
|---|---|---|---|
| `formats` | `["markdown"]` (unchanged) | Guardrail: markdown only. | 1 credit/page (same on every plan) |
| `onlyMainContent` | `false` | Full page, not just the main-content region — difficult/lazy pages often put real content outside `<main>`. Default is `true`, so it must be set explicitly. | Free; plain option, no credit cost |
| `maxAge` | `0` | Never read a stale cached scrape — always fetch fresh. Default is 2 days. | Free; docs describe cache as a *speed* optimization (up to 500% faster), no credit discount for cache hits is documented, so bypassing the cache does not cost extra credits — it only makes scrapes slower |
| `waitFor` | `5000` (5 s) | Extra wait after page load for JS/lazy-loaded content; on top of Firecrawl's built-in "smart wait". API max is 60,000. | Free; no credit cost |
| `timeout` | `120000` (120 s) | Firecrawl-side ceiling so slow pages can finish rendering. API range 1,000–300,000, default 60,000. | Free; no credit cost |
| `blockAds` | `true` | Block ads and cookie popups (less noise). This is already the API default; set explicitly to be robust against default changes. | Free |
| `removeBase64Images` | `true` | Strip base64 images from markdown (huge payload reduction). Already the API default; set explicitly. NOTE: the brief said `removeBase64`, but the actual API field is `removeBase64Images`. | Free |
| `proxy` | `"auto"` | Basic proxy first, automatic retry with enhanced proxies on anti-bot sites. Endpoint docs state enhanced proxies carry **no credit surcharge** — regular cost billed either way — and credit rates are the same on every plan, so this is usable on Free. | Free (no surcharge per docs) |

## reqwest client timeout

`FirecrawlClient::new` raised from 60 s to **150 s** (`FIRECRAWL_CLIENT_TIMEOUT_SECS`),
covering the 120 s Firecrawl-side timeout + 30 s transfer margin, so the gateway
never cuts the connection before Firecrawl answers. All other clients unchanged.

## Options deliberately NOT used

- `actions` — guardrail: strictly read-only scraping; nothing clicked/submitted/navigated.
- `onlyCleanContent` — beta LLM-based cleaning pass; not requested and not verified free of extra credit cost.
- `checkPromptInjection` — adds 4 credits per scrape (paid in credits).
- `lockdown` — cache-only mode, bills 5 credits on hit; also defeats fresh fetching.
- `minAge`, `storeInCache:false`, `mobile`, `skipTlsVerification`, `location`, parsers, etc. — not needed / weaken guarantees / not requested.
- Paid-plan-only options: none encountered that we needed; every option above is
  documented as a regular scrape option with plan-independent credit rates.

## Honest cost/impact assessment

- **Credits:** unchanged. A markdown scrape is 1 credit/page on every plan, including
  Free (1,000 credits/month, refreshed monthly). None of the added options carries a
  credit surcharge per the docs; enhanced/auto proxies bill at the regular cost.
  Failed scrapes that return no result are not charged; a page that responds 403/404
  still costs 1 credit. Existing reservation caps (150/agent, 900/cycle) therefore
  keep the same meaning.
- **Time:** materially worse per scrape. Fresh fetch (no cache) + 5 s waitFor means a
  typical fallback scrape takes several seconds longer; worst case is bounded by the
  120 s Firecrawl-side timeout (previously the gateway gave up at 60 s). This is the
  intended trade-off: reach difficult, slow, JS-heavy pages instead of failing fast.
- **Payload:** `removeBase64Images` + `blockAds` reduce size/noise, but
  `onlyMainContent: false` increases captured content; the gateway's 20,000-char
  truncation still applies downstream.

## Guardrails kept intact (verified by reading `src/core.rs` / `src/store.rs`)

Markdown only; fallback fires only when Keenable yields no useful content; max 2
parallel Firecrawl scrapes; credit reservation 150/agent + 900/cycle; 402 disables
the fallback until cycle reset and is never retried; allowlist checks unchanged;
no `actions` in the body (asserted by a unit test).

## Tests

`cargo test`: **2 passed, 0 failed** (`firecrawl_scrape_body_is_maximal_and_read_only`,
`firecrawl_client_timeout_covers_scrape_timeout`). `cargo build`: 0 warnings.
Tests assert the exact serialized field set (so no `actions`/extra fields can sneak
in), markdown-only formats, every maximal value, API bounds (waitFor ≤ 60,000;
1,000 ≤ timeout ≤ 300,000), and that the client timeout exceeds the scrape timeout.

## Could NOT verify

- Whether cache hits are billed differently from fresh scrapes (docs describe maxAge
  as a speed lever only; I found no statement of a credit discount for cache hits —
  assumed neutral, so `maxAge: 0` assumed no extra credit cost).
- Live behavior against api.firecrawl.dev (per the brief, the coordinator deploys;
  no service restart, no live calls made from this run — env/keys untouched).
- The `proxy: "auto"` no-surcharge claim is taken from the current endpoint docs;
  if Firecrawl changes billing later, this is the one option to re-check first.
