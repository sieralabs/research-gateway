# BRIEF — Research gateway: ALL 5 Fable improvements (#1-#5)

You are Vibe (Mistral Vibe CLI, GLM 5.3), the coding agent. Work in /root/research-gateway (Rust/axum service, local git repo, NO remote — do not try to push, fetch, or create a PR).

## Scope (user order 28 Nov ~15:20 WIB, REVISED ~15:22 WIB)
Implement ALL FIVE items in order: #1 -> #2 -> #3 -> #4 -> #5 (runbook only). The original Firecrawl-maximal brief (BRIEF-maximal-firecrawl.md) is part of item #1. Report per stage in IMPL-REPORT-gateway-all5.md (append a section per stage as you finish it) and commit locally per stage.

## #1 — Firecrawl Free as fallback fetch (key part DONE)
The Firecrawl key is already installed (FIRECRAWL_API_KEY in /root/research-gateway.env); service restarted, /healthz 200. Remaining work = the maximal settings from BRIEF-maximal-firecrawl.md (read that file — it is part of this brief): waitFor, longer timeout, onlyMainContent=false, other Free-tier v2 options; raise reqwest timeout; keep guardrails (Markdown only; fallback only when Keenable fails; max 2 parallel; credit reservation 150/agent, 900 total/cycle — see revised #2: reservation becomes metrics-only, NOT a hard block; 402 disables fallback until reset; allowlist; read-only, no click/submit actions). Verify options against official Firecrawl v2 docs; Free-tier only; report honest credit/time cost impact.

## #2 — KEY ROTATION, NO new limits (REVISED 28 Nov ~15:22 WIB — user order, OVERRIDES Fable #2)
User's words: "jangan ada batasan-batasan, nanti pusing lagi; maksimalkan dari API key yang ada aja; kalau udah habis ganti key."
- Do NOT implement any new limits/quotas/caps (no global caps per route/provider, no parallel limits, no per-agent quota as a hard block). Fable's #2 caps are CANCELLED.
- INSTEAD build KEY ROTATION: the gateway uses the keys it has maximally. When a key is exhausted (402) or rate-limited, automatically switch to the next key so agents never stop. Available keys in /root/research-gateway.env: KEENABLE_API_KEY, FIRECRAWL_API_KEY, FIRECRAWL_API_KEY_2 (two Firecrawl keys to rotate). Rotation applies to Firecrawl keys (and Keenable if/when a second Keenable key is added — do not ask for it now).
- The existing credit reservation/quota (150/agent, 900 total/cycle) must NO LONGER reject requests as a hard block — convert it to accounting/metrics only (per-agent usage visible, part of #3). Keep respecting Retry-After from upstream (provider limit, not ours — wait then retry, never ignore it).
- QA: prove rotation works — simulate an exhausted key/402 and show the gateway switches to the next key without error to the agent; metrics must show the active key and per-agent usage.
- Honest tradeoff to report: without hard blocks, one heavy-research agent can drain a key faster — that is the user's explicit order (maximize + switch keys); report it as an accepted consequence, not a reason to withhold the feature.

## #3 — Measure bottlenecks, not just uptime
Add per-route metrics: cache hit/miss, fallback reasons, 429/402 counts, latency p50/p95, remaining credits. Structured logs + a way to read a daily summary, WITHOUT any external SaaS. Keep it simple: in-memory counters + a read endpoint (e.g. GET /v1/research/metrics or similar — pick the simplest fitting the existing routes) and/or structured log lines the coordinator can grep. No new external dependencies unless trivial. Metrics must also show the ACTIVE key and per-agent usage (needed for rotation visibility, revised #2).

## #4 — One fetch for the same URL + new-version option
- Coalesce identical concurrent fetches: if two agents fetch the same URL at the same time, run ONE upstream fetch and share the result (singleflight).
- Cache 24h + add an optional max_age_s parameter to the fetch request (0 = skip cache, live fetch) for news/deadline pages. Default behavior unchanged when max_age_s is absent.

## #5 — Hot reload key: DEFERRED — runbook only, DO NOT CODE IT
Do NOT build hot reload. Instead write the procedure to a file (docs/restart-runbook.md in the repo): one planned restart + smoke test + rollback, to be used before the Solana build (1-5 Dec). The procedure must cover: how to add a key to /root/research-gateway-keys, restart research-gateway, smoke-test (healthz + one search + one fetch), and roll back if the service fails to come up.

## Final QA (after #1-#4 code is done)
Test ALL SIX agent keys (fable, vibe, mlai, hunter, amunisi, sekar — in /root/research-gateway-keys, mode 600) with one search + one fetch each through the gateway. NEVER print any key value. Report which keys work and which do not.

## Per-stage QA
cargo test must pass after EACH stage (#1, #2, #3, #4). Live-test each feature as you finish it where possible. If a stage proves impossible or too costly, say so plainly in the report and move to the next stage — do not fake completion.

## What NOT to do
- Do NOT restart the service, deploy, or touch /root/research-gateway.env or /root/research-gateway-keys. The coordinator deploys after your code passes tests. Your job ends with working code + passing tests + the written report.
- Do NOT change auth, cache duration default (24h), or the SSRF guard, except where an item above explicitly requires it. Per-agent quotas: convert from hard block to metrics-only per revised #2.
- Do NOT push anywhere; commit locally on main per stage.

## Runbook (mandatory)
Immediately after finishing EACH stage, append one line to /root/RUNBOOK.md on this droplet:
`YYYY-MM-DD HH:MM WIB — [research-gateway] [jenis] — isi — hasil.`
Use the current time in Asia/Jakarta. No secrets/tokens/codes.

## Rules
- NEVER print any API key or token value (not in chat, not in files, not in logs).
- Model: GLM 5.3. For QA use --thinking high (the API rejects max — high IS the maximum; never use max).
- Fable's hour estimates (1-2h #1, 3-5h #2, 2-3h #3, 3-5h #4) are estimates, not promises. Work steadily; report progress per stage in the report file.
