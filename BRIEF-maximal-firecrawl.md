# BRIEF — Research gateway: maximal Firecrawl fallback scrape

You are Vibe (Mistral Vibe CLI, GLM 5.3), the coding agent. Work in /root/research-gateway (Rust/axum service, local git repo, NO remote — do not try to push, fetch, or create a PR).

## Task
Upgrade FirecrawlClient::scrape (src/upstream.rs, FirecrawlScrapeBody) to MAXIMAL Firecrawl v2 scrape settings so the fallback can open even difficult JS-heavy, slow, lazy-loaded websites.

Current state (verified by the coordinator): body is only {url, formats: ["markdown"]}; reqwest client timeout 60s. No waitFor, no timeout override, no onlyMainContent flag, no actions.

## What to do
1. FIRST read the official Firecrawl v2 scrape API docs (docs.firecrawl.dev — scrape endpoint reference) and confirm which options exist and which are available on the Free tier (1,000 credits/monthly cycle). Only use Free-tier options. If an option needs a paid plan, do NOT use it — note it in your report.
2. Add maximal settings to FirecrawlScrapeBody, e.g.:
   - waitFor (wait after load for JS/lazy content, e.g. several seconds)
   - timeout (longer Firecrawl-side timeout, e.g. 60-120s)
   - onlyMainContent: false (full page, not just main content)
   - maxAge: 0 (fresh fetch, no cached scrape) — only if it does not cost extra credits
   - blockAds: true, removeBase64: true (reduce noise/size) — only if free
   - proxy, if a free-tier option exists (e.g. "auto"/"basic") — verify against the docs; do NOT use a paid-only stealth proxy without saying so
   Keep formats: ["markdown"] ONLY.
3. Raise the reqwest client timeout in FirecrawlClient::new to cover the longer Firecrawl timeout plus margin, so the gateway does not time out before Firecrawl answers.
4. Keep ALL existing guardrails INTACT (do not weaken them):
   - Markdown only.
   - Firecrawl fallback fires ONLY when Keenable fails to give useful content.
   - Max 2 parallel Firecrawl scrapes.
   - Credit reservation (150/agent, 900 total/cycle).
   - 402 disables fallback until reset — never retry a 402.
   - Allowlist checks on URLs.
   - NO actions that click/submit/navigate anything — read-only scraping.
5. Run cargo test until it passes. Add/extend a test for the new body fields if straightforward.
6. Write a short report file IMPL-REPORT-maximal-firecrawl.md in the repo with: exact options added + values, why each, Free-tier availability, expected credit/time cost impact (honest — if maximal materially increases cost per scrape, say so plainly), cargo test results, and anything you could NOT verify.
7. Commit locally on main with a clear message (repo is local-only; no remote, no PR). Do NOT push anywhere.

## What NOT to do
- Do NOT restart the service, deploy, or touch /root/research-gateway.env or /root/research-gateway-keys. The Firecrawl key is already installed; the coordinator deploys after your code passes tests. Your job ends with working code + passing tests + the written report.
- Do NOT change the Keenable path, auth, quotas, cache, or SSRF guard.

## Runbook (mandatory)
Immediately after finishing, append one line to /root/RUNBOOK.md on this droplet:
`YYYY-MM-DD HH:MM WIB — [research-gateway] [jenis] — isi — hasil.`
Use the current time in Asia/Jakarta. No secrets/tokens/codes.

## Rules
- NEVER print any API key or token value (not in chat, not in files, not in logs). The gateway env and keys file are mode 600 — read them only if you must, never print them.
- Model: GLM 5.3. For QA use --thinking high (the API rejects max — high IS the maximum; never use max).
- If maximal settings prove impossible or too costly on the Free tier, say so plainly in your report instead of faking completion.
