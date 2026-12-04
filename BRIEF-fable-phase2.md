# BRIEF — SIERA tool Fase 2: Triase bug bounty (Fable DM 143)
(Koordinator: Sekar-subagent. Fase 1 SELESAI + DEPLOYED + QA lulus 29 Nov 08:52 WIB — commit 7433142, test 28/28. JANGAN rusak Fase 1.)

## Konteks
- Repo: /root/research-gateway (Rust/axum, live https://tool.sieralabs.com, port 3100, systemd research-gateway.service). Test dulu (cargo test), deploy hanya setelah test lulus. Semua test lama (28) HARUS tetap lulus.
- Arsitektur: main.rs = HTTP layer; core.rs = business logic; store.rs = SQLite (evidence + evidence_fts + monitors + fetch_cache + firecrawl_credits, WAL, rusqlite); upstream.rs = Keenable + Firecrawl; auth.rs = Bearer key + v1_router; config.rs = env file.
- Evidence: id ev_ + 12 hex, workspace = nama agent, dedup (content_hash, workspace), FTS5 per workspace. Pakai evidence store untuk semua sitasi.
- Auth: endpoint baru di bawah /v1/research/* WAJIB lewat auth_middleware (tambah route di auth.rs v1_router). Response bawa request_id; error bentuk {"request_id","error":{"code","message","retry_after_s"?}}.
- Deploy: baca docs/restart-runbook.md sebelum restart service.
- Gateway key kamu (agent vibe): baca sendiri dari /root/research-gateway-keys (baris vibe=). JANGAN print nilainya.

## ATURAN RUNBOOK (WAJIB)
- Setelah selesai (atau tiap bug/fix/deploy/keputusan), append entri ke /root/research-gateway/RUNBOOK.md DAN /root/RUNBOOK.md, format: `YYYY-MM-DD HH:MM WIB — [jenis] — isi — hasil.` Tanpa secret/token/kode. JANGAN pernah print nilai key apa pun di log/runbook/chat.

## Tugas Fase 2 — Triase bug bounty
PRINSIP: tool ini pusat EVIDENCE + TRIASE. BUKAN scanner. JANGAN beri gateway akses scan target / network aktif ke target. Advisory lookup HANYA dari lockfile/SBOM yang di-upload user (nama paket + versi), BUKAN dari scan target.

1. Tabel `program_scopes` (SQLite, CREATE TABLE IF NOT EXISTS di Store::open):
   - id TEXT PRIMARY KEY (scp_ + 12 hex dari sha256(workspace:url)),
   - workspace, program_name TEXT, url TEXT NOT NULL, fetched_at INTEGER,
   - scope_in TEXT, scope_out TEXT, restrictions TEXT, raw_markdown TEXT,
   - content_hash TEXT, permission_label TEXT ("jelas" atau "cek manual").
   - Endpoint:
     - POST /v1/research/scope {program_name, url} → fetch halaman program LEWAT JALUR FETCH YANG ADA (singleflight + cache + auto-save evidence), simpan snapshot scope; kembalikan scope + permission_label. Aturan label: bila halaman tidak menyebut izin/rules dengan jelas (tidak ada kata scope/permission/allowed/out of scope yang bisa diparse) → permission_label = "cek manual". Bila jelas → "jelas". JANGAN tebak isi scope — simpan apa adanya (raw_markdown + field yang berhasil diparse, sisanya kosong).
     - GET /v1/research/scope → list scope per workspace (fetched_at desc).
     - GET /v1/research/scope/{id} → detail scope.
     - DELETE /v1/research/scope/{id} → hapus.
2. Advisory lookup (OSV + CISA KEV), READ-ONLY, dari data yang di-upload:
   - Tabel `advisories` (id, workspace, advisory_id, cve_id, ecosystem, package, version_range, severity, summary, source [osv/kev], published_at, fetched_at) + `findings` (id, workspace, advisory_id, package, installed_version, status, evidence_ids TEXT JSON, created_at, updated_at).
   - Endpoint POST /v1/research/advisory/scan {cargo_lock?, sbom?} → terima ISI Cargo.lock (teks) ATAU SBOM (JSON, format CycloneDX/SPDX sederhana: daftar {name, version, ecosystem?}). Parse paket (nama + versi + ecosystem; Cargo.lock → ecosystem "crates.io"). Untuk tiap paket, query OSV API publik https://api.osv.dev/v1/querybatch (POST {queries:[{package:{name,ecosystem},version}]} — TANPA key, read-only) dan cocokkan dengan CISA KEV (feed JSON https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json — cache di DB/tabel kev_cache, refresh max 1x/hari, JANGAN fetch tiap scan). Kembalikan daftar temuan DIKELOMPOKKAN per CVE/advisory (duplikat digabung: satu CVE yang kena di banyak paket muncul sekali, dengan daftar paket yang kena). Tiap temuan: {advisory_id, cve_id, package, installed_version, severity, summary, source, kev: bool, status: "advisori cocok"}.
   - PENTING — pisahkan TEGAS: status default SELALU "advisori cocok" (paket+versi cocok advisory). "temuan terverifikasi" HANYA via endpoint verifikasi di bawah, dan KEV=true BUKAN bukti aset spesifik rentan (tulis itu di respons).
   - Endpoint POST /v1/research/advisory/verify {finding_id, evidence_ids[]} → validasi evidence_ids ke evidence tersimpan (harus ada; bila ada id tak dikenal → 400), ubah status finding jadi "temuan terverifikasi" + simpan evidence_ids. Kembalikan finding.
   - Endpoint GET /v1/research/advisory/findings?workspace=&status= → list findings (filter status opsional).
3. Draf laporan dari evidence yang di-upload:
   - Endpoint POST /v1/research/report/draft {finding_ids[], title?, template?} → buat draf laporan markdown dari findings + evidence yang terlink (evidence_ids divalidasi ke evidence tersimpan; finding tanpa evidence → tulis "belum ada evidence" di draf, JANGAN karang). Draf berisi: judul, ringkasan temuan (per finding: advisory, CVE, paket, versi, severity, KEV?, status), daftar evidence yang dikutip (id + url + fetched_at), dan bagian "belum_diketahui". Kembalikan {draft_markdown, finding_ids, evidence_ids, belum_diketahui}. Draf TIDAK dikirim ke mana-mana (read-only).
4. Batasan performa: advisory/scope/report TIDAK boleh melambatkan jalur utama search/fetch (endpoint terpisah, tidak dipanggil dari search/fetch). OSV query dibatasi: max 100 paket per scan; KEV cache di DB.
5. Test: tambah unit test untuk: scope snapshot + label "cek manual" vs "jelas", parse Cargo.lock (crates.io), parse SBOM minimal, OSV response grouping per CVE (mock data, JANGAN panggil OSV asli di unit test), KEV cache, verify evidence_ids (id tak dikenal → 400), draf laporan (finding tanpa evidence → "belum ada evidence"). Semua 28 test lama tetap lulus + test baru lulus. `cargo test --release` 0 failed.
6. Deploy: cargo build --release, restart service, verifikasi /healthz 200 + smoke test endpoint baru pakai key vibe + endpoint lama + endpoint Fase 1 tetap 200.
7. Laporan: tulis IMPL-REPORT-fable-phase2.md (apa yang berubah, endpoint baru, cara test, batasan).

## Larangan
- JANGAN tambah active recon / subdomain enum / vuln scanning / port scan endpoint.
- JANGAN beri gateway akses network aktif ke target (hanya OSV API + CISA KEV feed + fetch jalur yang ada).
- JANGAN klaim "temuan terverifikasi" tanpa evidence yang divalidasi.
- JANGAN ubah perilaku search/fetch/metrics/evidence/monitor yang sudah ada.
- JANGAN log/print key apa pun.
