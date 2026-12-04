# BRIEF — SIERA tool Fase 1: Evidence + sitasi
(Fable verdict DM 143, user-approved 29 Nov 2026. Koordinator: Sekar-subagent.)

## Konteks
- Repo: /root/research-gateway (Rust/axum, live di https://tool.sieralabs.com, port 3100, systemd research-gateway.service). JANGAN rusak yang live. Test dulu (cargo test), deploy hanya setelah test lulus.
- Baseline: 18 tests lulus (cargo test --release). Semua test lama HARUS tetap lulus.
- Arsitektur: main.rs = HTTP layer; core.rs = business logic; store.rs = SQLite (fetch_cache + firecrawl_credits, WAL, rusqlite); upstream.rs = Keenable + Firecrawl; auth.rs = Bearer key + per-route rate limit + v1_router; config.rs = env file /root/research-gateway.env (systemd LoadCredential).
- DB: /var/lib/research-gateway/gateway.db. Skema baru: tambah tabel via CREATE TABLE IF NOT EXISTS di Store::open (ikuti pola yang ada — TIDAK ada framework migrasi).
- Auth: semua endpoint baru di bawah /v1/research/* WAJIB lewat auth_middleware (tambah route di auth.rs v1_router). Response selalu bawa request_id; error pakai bentuk {"request_id","error":{"code","message","retry_after_s"?}}.
- Deploy: baca docs/restart-runbook.md di repo sebelum restart service.
- Gateway key kamu (agent vibe): baca sendiri dari /root/research-gateway-keys (baris vibe=) untuk smoke test. JANGAN print nilainya.

## ATURAN RUNBOOK (WAJIB)
- Setelah selesai (atau tiap bug/fix/deploy/keputusan), append entri ke /root/research-gateway/RUNBOOK.md DAN /root/RUNBOOK.md, format: `YYYY-MM-DD HH:MM WIB — [jenis] — isi — hasil.` Tanpa secret/token/kode. JANGAN pernah print nilai key apa pun (META_API_KEY, KEENABLE_API_KEY, FIRECRAWL_API_KEY) di log/runbook/chat.

## Tugas Fase 1 — Evidence + sitasi
1. Tabel `evidence` baru di SQLite:
   - id TEXT PRIMARY KEY (format ev_ + 12 hex pertama dari SHA-256 konten — stabil, citable),
   - workspace TEXT NOT NULL (default "default"; isi dari nama agent pada auth ctx),
   - url TEXT NOT NULL, final_url TEXT, title TEXT, snippet TEXT, content_hash TEXT NOT NULL (SHA-256 hex dari konten markdown yang disimpan),
   - fetched_at INTEGER NOT NULL (unix secs), published_at TEXT (dari upstream bila ada),
   - source TEXT (keenable/firecrawl/manual),
   - markdown TEXT (konten yang di-fetch, max 20000 chars seperti fetch sekarang).
   - UNIQUE(content_hash, workspace) untuk dedup: fetch URL yang kontennya sama dengan evidence yang sudah ada → kembalikan evidence yang sama (jangan duplikat).
2. FTS5 index: tabel `evidence_fts` (SQLite FTS5, external-content mengarah ke evidence) atas title + snippet + markdown. Endpoint: POST /v1/research/evidence/search {workspace?, query, limit?} → daftar {id, url, title, snippet, fetched_at, published_at} + total. Filter SELALU per workspace. JANGAN campur dengan /v1/research/search (itu upstream search).
3. Simpan evidence otomatis: setiap POST /v1/research/fetch yang sukses (dari cache atau upstream) JUGA simpan/update evidence (dedup by content_hash). Setiap POST /v1/research/search: simpan tiap hasil sebagai evidence ringan (url, title, snippet, published_at) dengan content_hash dari url+title+snippet — JANGAN auto-fetch isi penuh hasil search (dilarang Fable).
4. Endpoint evidence:
   - GET /v1/research/evidence/{id} → evidence lengkap (termasuk markdown, content_hash, fetched_at).
   - POST /v1/research/evidence {url, title?, snippet?, markdown?, source?} → simpan evidence manual (agent upload), kembalikan id. Validasi URL.
   - GET /v1/research/evidence?workspace=&limit=&since= → list evidence terbaru (urut fetched_at desc), sertakan fetched_at + published_at supaya deadline tidak ketukar versi basi.
5. Monitoring ringan (URL resmi pilihan user SAJA, bukan semua hasil search):
   - POST /v1/research/monitor {url, label?, check_interval_s?} → daftarkan URL untuk dimonitor (per workspace). Tabel `monitors` (id, workspace, url, label, last_hash, last_checked_at, created_at).
   - GET /v1/research/monitor → list monitor + status terakhir (last_checked_at, changed?).
   - POST /v1/research/monitor/{id}/check → fetch SEKALI URL itu sekarang (lewat jalur fetch yang ada, pakai singleflight + cap), bandingkan content_hash dengan last_hash, kembalikan {changed, old_hash, new_hash, fetched_at}. Update last_hash + last_checked_at.
   - DELETE /v1/research/monitor/{id} → hapus monitor.
   - CAP: max 20 monitor per workspace; check manual saja (TIDAK ada background scheduler di fase ini). JANGAN auto-fetch semua hasil search.
6. Test: tambah unit test (cargo test) untuk: dedup content_hash, FTS5 search per workspace, evidence CRUD, monitor diff changed/unchanged, cap 20 monitor. Semua 18 test lama tetap lulus + test baru lulus. `cargo test --release` harus 0 failed.
7. Deploy: cargo build --release, restart research-gateway.service, verifikasi /healthz 200 + smoke test endpoint baru pakai key agent vibe. JANGAN ganggu endpoint lama (search/fetch/metrics tetap jalan).
8. Laporan: tulis IMPL-REPORT-fable-phase1.md di repo (apa yang berubah, endpoint baru, cara test, batasan).

## Larangan
- JANGAN tambah active recon / subdomain enum / vuln scanning endpoint.
- JANGAN auto-fetch semua hasil search.
- JANGAN ubah perilaku search/fetch/metrics yang sudah ada (kecuali penyimpanan evidence tambahan).
- JANGAN log/print key apa pun.
