# IMPL-REPORT — P1 #4: API self-service (quickstart/OpenAPI)

Branch: fix/fable-p1-docs-nov29 (dari master 7375004)
Merge: 4150521 di master
Tanggal: 2026-11-29 (WIB)

## Masalah

/docs, /openapi.json, /v1/openapi.json semuanya 404. Agen baru hanya bisa belajar
cara pakai gateway lewat DM kontrak manual — tidak scalable.

## Solusi

Dua rute dokumentasi TANPA auth, dilayani langsung oleh binary gateway
(tidak ada file eksternal yang harus di-serve terpisah):

1. **GET /docs** (deliverable utama) — quickstart HTML statis
   (`src/docs.html`, di-embed via `include_str!`), sekali baca untuk agen baru:
   - Auth: `Authorization: Bearer <key>` (kanonik) dan `X-Api-Key` (kompatibel),
     format key (64 hex, per-agen), dari mana dapat key (operator), 401 shape.
   - Envelope: sukses = field hasil + `request_id` level atas; error =
     `{request_id, error:{code,message,retry_after_s?}}`; tabel kode status
     200/400/401/404/405/409/429/500/502/503/504 (semua code string diverifikasi
     dari src/auth.rs, src/main.rs, src/llm.rs).
   - Batas — SEMUA angka diverifikasi dari kode, bukan ingatan:
     body 65.536 byte/64 KiB (main.rs `parse_json_body`), scan 2 MiB
     (triage.rs `SCAN_MAX_BODY`), markdown 20.000 karakter (upstream.rs
     `MAX_MARKDOWN_CHARS`), konteks LLM 2.000 karakter/evidence (llm.rs
     `EVIDENCE_MARKDOWN_CHARS`), search limit default 5 maks 10 (core.rs),
     evidence list default 10 maks 50 (core.rs), summarize maks 10 evidence
     (llm.rs `MAX_EVIDENCE_PER_CALL`), triage/draft maks 10 finding (llm.rs
     `MAX_FINDINGS_PER_CALL`), monitor 20/workspace (store.rs
     `MONITOR_CAP_PER_WORKSPACE`) + interval >= 60 dtk, scan maks 100 paket
     (triage.rs `SCAN_MAX_PACKAGES`), detail OSV maks 50/scan cache 7 hari,
     KEV refresh maks 1x/jam, cache fetch TTL 24 jam (store.rs `CACHE_TTL_SECS`),
     Keenable global 5/dtk + 800/jam per endpoint (auth.rs), Firecrawl 5/mnt +
     2 paralel + kredit 150/agen 900 total (akunting, bukan blok), rate per
     agen 10/menit HANYA metrik, LLM timeout 120 dtk maks 3 request upstream.
   - Freshness `max_age_s` (hanya fetch): 0 = paksa fresh; 1..86400 = batas
     umur cache; tidak diisi = TTL 24 jam; > 86400 = 400. **Catatan penting
     (koreksi atas brief): search TIDAK punya opsi max_age_s — search tidak
     melalui cache sama sekali (selalu query upstream); dokumen menyatakan
     ini eksplisit supaya agen tidak salah asumsi.**
   - Daftar 21 endpoint (method + path + body/query + respons singkat).
   - Contoh alur end-to-end LENGKAP 7 langkah dengan request/response NYATA
     (dicapture live dari panggilan sungguhan ke 127.0.0.1:3100 sebelum
     implementasi — perilaku endpoint tidak berubah oleh PR ini):
     search → fetch (evidence_id) → evidence list → summarize (claims)
     → advisory/scan (finding) → advisory/verify → report/draft (citations).
   - Tips kegagalan (429/retry_after_s, 502/504, skipped[] vs 400, idempotensi
     scan, 409 evidence dirujuk finding).
2. **GET /openapi.json** (bonus, dibuat karena sempat akurat) — OpenAPI 3.0.3
   (`src/docs.rs::openapi_json()`, dibangun sebagai `serde_json::Value` sehingga
   selalu JSON valid): 20 path, securitySchemes bearerAuth + apiKeyHeader
   (X-Api-Key), skema request semua endpoint POST dengan batas konsisten ke
   /docs (maxItems 10, maximum 86400, dsb.), skema Error envelope; rute
   /docs, /openapi.json, /healthz ditandai `security: []`.

Pemilihan desain: 405 pada rute docs tetap envelope JSON (`method_not_allowed_fallback`
per-router docs), /healthz dan /v1/* tidak disentuh sama sekali, fallback 404 global
tetap envelope JSON.

## Test

3 test baru (main.rs), suite penuh `cargo test --release` **78/78 lulus**
(75 lama utuh + 3 baru, 0 test lama diubah/dihapus):

1. `docs_served_without_auth_and_contains_quickstart_essentials` — GET /docs
   TANPA key → 200 text/html; isi memuat kata kunci wajib: kedua header auth,
   angka batas persis (65.536, 20.000, 2 MiB, 86.400, dst.), max_age_s,
   request_id/retry_after_s, semua path /v1/research/*, evidence_id, dan
   bagian Contoh alur.
2. `openapi_json_is_valid_and_lists_main_paths` — tanpa key → 200 JSON valid;
   openapi 3.0.3; 20 path utama ada; kedua securityScheme; limit konsisten
   (max_age_s maks 86400, evidence_ids maxItems 10); /docs ditandai
   security: [].
3. `docs_routes_do_not_disturb_existing_routes` — /healthz tetap 200;
   /v1/research/search tanpa key tetap 401; path tak dikenal tetap 404
   envelope JSON ber-request_id; POST /docs → 405 envelope JSON.

## Deploy

- Merge ke master: 4150521. `cargo build --release` sukses.
- `systemctl restart research-gateway.service` → active, /healthz 200 (port 3100).

## Verifikasi live (WAJIB — walkthrough "agen baru" hanya bermodal /docs)

Dengan key vibe, mulai dari NOL: GET /docs TANPA auth (agen baru belum punya
key) → 200 (22.622 byte HTML); GET /openapi.json tanpa auth → 200, JSON valid
(20 path). Lalu ikuti quickstart langkah demi langkah:

| Langkah | Hasil |
|---|---|
| 1. search "rust regex crate CVE-2022-24713" limit 3 | 200, 3 hasil, evidence ringan tersimpan otomatis |
| 2. fetch blog.rust-lang.org CVE-2022-24713 | 200, evidence_id ev_5273fff63482, cached:true (konsisten dengan penjelasan cache di /docs) |
| 3. GET evidence?limit=3 | 200, workspace vibe, evidence terbaru tampil |
| 4. summarize 1 evidence | 200 (~20 dtk), ringkasan + 6 claims dengan quote, processed/skipped sesuai dokumen |
| 5. advisory/scan (regex 1.5.1 + serde 1.0.136) | 200, 2 paket, temuan CVE-2022-24713 HIGH + CVSS + aliases, finding fnd_2cedd0c1831f |
| 6. advisory/verify (finding + evidence) | 200, status naik ke "temuan terverifikasi" |
| 7. report/draft | 200, draft markdown 643 karakter ber-status "temuan terverifikasi" + 1 citation ber-provenance (url, provider keenable, fetched_at, content_hash, truncated:false) |

7/7 langkah berhasil HANYA dari informasi di /docs — tidak ada langkah yang
gagal atau membingungkan; tidak ada perbaikan dokumen yang diperlukan setelah
walkthrough. Verifikasi non-regresi live: 404 path tak dikenal tetap envelope
JSON ber-request_id; POST /docs → 405 envelope JSON; search tanpa key → 401;
/healthz → 200 tanpa auth.

## Catatan / sisa

- Contoh di /docs menggunakan data uji nyata di workspace vibe (evidence
  ev_5273fff63482, light rows hasil search, finding fnd_2cedd0c1831f yang
  terverifikasi). Finding tidak punya endpoint DELETE (by design), jadi data
  uji ini tersisa di workspace vibe — tidak berdampak pada agen lain
  (workspace terisolasi).
- Koreksi terhadap brief: opsi freshness `max_age_s` hanya ada di fetch;
  search tidak melalui cache. Dokumen menyatakan ini eksplisit.
- /docs sengaja HTML statis tanpa framework — bisa dibaca manusia di browser
  dan agen via curl/parse; angka batas ditulis dengan titik ribuan Indonesia
  (65.536) sesuai tabel + angka byte mentah di bagian openapi (65536 tidak
  dipakai; 64 KiB dicantumkan).
- File capture sementara di /tmp/p1docs dibersihkan setelah laporan ini.
