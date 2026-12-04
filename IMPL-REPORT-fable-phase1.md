# IMPL-REPORT — SIERA tool Fase 1: Evidence + sitasi (Fable DM 143)

Repo: /root/research-gateway. Commit: `7433142` ("Fable phase 1: evidence
store (FTS5) + manual monitoring endpoints"). Deployed ke
research-gateway.service (port 3100) 2026-11-29 08:46 WIB; `/healthz` 200.

Baseline 18 test lama tetap lulus; 10 test baru ditambahkan.
`cargo test --release`: **28 passed, 0 failed**.

## Apa yang berubah

- `src/store.rs` — skema baru via CREATE TABLE IF NOT EXISTS di
  `Store::open` (pola lama, tanpa framework migrasi; DB live
  /var/lib/research-gateway/gateway.db di-upgrade otomatis saat startup):
  - `evidence` (id, workspace, url, final_url, title, snippet,
    content_hash, fetched_at, published_at, source, markdown) dengan
    `UNIQUE(content_hash, workspace)` + index (workspace, fetched_at).
  - `evidence_fts`: virtual table FTS5 external-content atas
    title+snippet+markdown, disinkronkan lewat trigger INSERT/UPDATE/
    DELETE. Query user di-escape sebagai satu frasa (quote digandakan)
    sehingga input apa pun tidak bisa merusak sintaks MATCH.
  - `monitors` (id, workspace, url, label, last_hash, last_checked_at,
    last_changed, created_at, check_interval_s).
  - `CachedFetch` kini membawa `provider` asli (untuk source evidence
    pada cache hit).
- `src/core.rs` — logika evidence + monitoring (transport-agnostic):
  - Auto-save evidence pada SETIAP fetch sukses (cache hit maupun
    upstream; best-effort, tidak pernah mengubah respons fetch).
  - Auto-save evidence RINGAN untuk tiap hasil search (url, title,
    snippet, published_at; hash dari url+title+snippet; markdown kosong;
    TIDAK auto-fetch isi halaman — larangan Fable dipatuhi).
  - `CoreError` baru: `NotFound` (→404), `Conflict` (→409, untuk cap
    monitor).
- `src/main.rs` — handler baru + mapping error 404/409.
- `src/auth.rs` — route baru didaftarkan di `v1_router`, semuanya di
    belakang `auth_middleware` yang sama (Bearer/X-Api-Key, request_id,
    bentuk error seragam, rate meter per route).

## Endpoint baru (semua di bawah /v1/research/*, auth wajib)

| Endpoint | Fungsi |
|---|---|
| `POST /v1/research/evidence` | Simpan evidence manual `{url, title?, snippet?, markdown?, source?}` → `{id}` (ev_ + 12 hex). URL wajib http/https absolut; source ∈ {keenable, firecrawl, manual} (default manual); markdown dipotong ke 20.000 char. |
| `GET /v1/research/evidence/{id}` | Evidence lengkap (markdown, content_hash, fetched_at, published_at, source). 404 bila tidak ada. |
| `GET /v1/research/evidence?workspace=&limit=&since=` | List evidence terbaru (fetched_at desc) — fetched_at + published_at selalu disertakan. limit default 10, max 50; since = unix secs (fetched_at > since). |
| `POST /v1/research/evidence/search` | `{workspace?, query, limit?}` → FTS5 atas title+snippet+markdown, hasil `{id,url,title,snippet,fetched_at,published_at}` + total. Filter SELALU per workspace. Bukan pengganti `/v1/research/search` (upstream) — itu tidak berubah. |
| `POST /v1/research/monitor` | Daftarkan URL `{url, label?, check_interval_s?}` (max 20 per workspace; check_interval_s opsional ≥60 s, hanya disimpan — fase 1 manual check saja). Melebihi cap → 409. |
| `GET /v1/research/monitor` | List monitor + status terakhir (last_checked_at, last_changed, last_hash). |
| `POST /v1/research/monitor/{id}/check` | Fetch SEKARANG lewat jalur fetch yang ada (singleflight + cap keenable/firecrawl + cache-write + auto-save evidence; max_age_s=0 agar live), bandingkan content_hash dengan last_hash → `{changed, old_hash?, new_hash, fetched_at}`; update last_hash/last_checked_at/last_changed. |
| `DELETE /v1/research/monitor/{id}` | Hapus monitor. |

Semua respons sukses membawa `request_id`; error berbentuk
`{"request_id","error":{"code","message","retry_after_s"?}}`.

## Keputusan desain

- **Workspace** = nama agent pada auth ctx (default bila tidak dispesifik-
  kan). Param `workspace?` pada evidence list/search mengizinkan override
  (untuk koordinator); evidence buatan agent selalu masuk workspace agent
  itu. Monitor selalu per-workspace agent.
- **id evidence** = `ev_` + 12 hex pertama SHA-256(workspace:content_hash)
  — stabil & citable; workspace dilipat ke digest supaya konten yang sama
  di dua workspace tetap dua baris berbeda (dedup per
  (content_hash, workspace)).
- **Dedup**: fetch ulang konten identik → id evidence SAMA (url/markdown
  tidak ditimpa; title/snippet/published_at hanya diisi bila baru diketahui;
  source + fetched_at di-refresh). Hash konten fetch = sha256(markdown);
  hash search-light = sha256(url+title+snippet).
- **Monitor check gagal** (upstream error/timeout/rate limit): respons
  error dikembalikan apa adanya; last_hash/last_checked_at TIDAK digeser.
- Kolom ekstra `last_changed` (0/1/NULL) pada monitors — untuk memenuhi
  "changed?" pada GET /monitor tanpa query ulang.
- Auto-save evidence bersifat best-effort (kegagalan DB dicatat di log,
  tidak pernah menggagalkan search/fetch).

## Test (cargo test — 28 lulus, 0 gagal)

Baru (10): `evidence_dedup_same_content_returns_same_id`,
`evidence_fts_search_scoped_to_workspace` (termasuk query berbahaya
quote/parens/OR/NEAR), `evidence_list_order_since_limit`,
`monitor_cap_twenty_per_workspace`, `monitor_check_record_and_scoped_delete`
(store); `fetch_cache_hit_saves_evidence_with_dedup`,
`search_results_saved_as_light_evidence`,
`manual_evidence_validation_and_dedup` (URL, source, truncation 20k, FTS),
`monitor_diff_changed_and_unchanged`,
`monitor_add_validates_and_caps_at_twenty` (core). Semua 18 test lama
lulus tanpa perubahan perilaku.

## Smoke test live (key agent vibe, 2026-11-29 08:47 WIB)

- Tanpa key di route baru → 401 (auth middleware menutup semua route baru).
- POST /evidence manual → `ev_65925dd6409d`, workspace `vibe`; GET by id
  mengembalikan markdown; FTS search "Zqxmarker" menemukannya.
- Monitor example.com: check #1 `changed:true` (old_hash null),
  check #2 `changed:false` (hash identik) — diff end-to-end lewat jalur
  fetch live; GET list menampilkan last_checked_at + last_changed;
  DELETE menghapus.
- Endpoint lama tak terganggu: /healthz 200, fetch 200 (cache), search
  200 (keenable-public, 3 hasil), metrics 200.
- Auto-save terverifikasi: setelah 1 fetch + 1 search (limit 3), list
  evidence workspace vibe bertambah 4 baris (1 full fetch + 3 light
  search) — total 5.

## Batasan

- Tidak ada background scheduler: monitor hanya di-check saat
  POST /monitor/{id}/check dipanggil (per fase 1).
- Evidence GET by id tidak difilter per workspace (id sudah unik per
  workspace; search/list selalu difilter).
- `workspace` pada list/search tidak di-encode persen saat parsing query
  string (nama agent tak membutuhkannya).
- Rollback: binary .bak tidak tersedia untuk deploy ini (tertimpa build);
  rollback = `git checkout 02d59c0 && cargo build --release && systemctl
  restart research-gateway`.
- Smoke-test meninggalkan 5 baris evidence demo di workspace `vibe`
  (manual "phase1-smoke", fetch example.com, 3 hasil search) — data nyata
  yang valid, sengaja dibiarkan.
