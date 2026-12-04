# IMPL-REPORT — Fable QA v2: 4 bug fix lanjutan (fix/fable-qa-v2)

Branch: `fix/fable-qa-v2` (dari master `356edf0`). Tidak ada deploy, tidak
ada restart service live (3100), master tidak disentuh.

## Konteks: kenapa fix pertama gagal di live

Fix pertama (`fix/fable-qa-nov29`, merge `356edf0`) lulus unit test karena
test-nya MOCK. OSV asli ternyata:

- `POST /v1/querybatch` hanya mengembalikan `id` + `modified` per vuln.
- `aliases` / `summary` / `severity` HANYA ada di `GET /v1/vulns/{id}`.

Kode lama membaca metadata dari respons querybatch → selalu kosong di live →
KEV false (tidak ada alias CVE), dedup gagal (tiap ID terlihat advisori
terpisah), draft "metadata tidak tersedia".

Perubahan v2 DIPIN dengan fixture respons OSV ASLI (terverifikasi Sekar),
bukan mock, sehingga kegagalan bentuk-wire live tertangkap di unit test.

## Perubahan per bug

### Bug 1 — KEV (commit `a4a7e83`, `0c7fea3`)

- `triage::fetch_osv_details`: setelah querybatch, fetch
  `GET https://api.osv.dev/v1/vulns/{id}` untuk tiap vuln ID unik.
  - Batas: `OSV_DETAIL_MAX_VULNS = 50` vuln unik per scan (lebih dari itu:
    temuan tetap dilaporkan tanpa metadata + `detail_warning` di respons).
  - Fetch SEKUENSIAL (satu per satu, tidak spam OSV; timeout 30s per
    request dari client yang sudah ada).
  - Cache per vuln ID di tabel `osv_details` (raw JSON + fetched_at), TTL
    `OSV_DETAIL_TTL_SECS = 7 hari` → scan ulang tidak fetch ulang.
  - Kegagalan detail TIDAK memfailkan scan: hit tetap dilaporkan id-only
    + `detail_warning`.
- `vuln_is_kev` tidak berubah logika (sudah cocokkan SEMUA alias CVE);
  sekarang alias-nya benar-benar terisi dari detail → GHSA-jfh8-c2jp-5v3q
  (CVE-2021-44228) dan GHSA-fv66-9v8q-g76r (CVE-2025-55182) jadi
  `kev:true`.
- BUG TAMBAHAN ditemukan saat smoke (live-verified): `KevClient::fetch`
  membaca array entri dari key `cisaExploitAdd` — itu field PER-ITEM
  (tanggal) di feed CISA; feed asli menyimpan entri di
  `vulnerabilities[].cveID` (1808 entri saat dicek). Akibatnya set KEV
  SELALU KOSONG → `kev:false` untuk semua scan sejak awal. Fix: pure
  `parse_kev_feed` membaca `vulnerabilities[].cveID` dan ERROR bila body
  tidak punya entri (list kosong tidak boleh terlihat seperti fetch
  sukses). Commit `0c7fea3`.

### Bug 3 — dedup alias (commit `a4a7e83`)

- `canonical_advisory_id` + `group_hits` tidak berubah; yang berubah adalah
  INPUT-nya: `enrich_hits_with_details` mengganti skeleton id-only dari
  querybatch dengan detail yang sudah di-parse (aliases, summary,
  severity, CVSS). Dua vuln id berbeda yang meng-alias CVE yang sama
  sekarang punya ID kanonis yang sama.
- Hasil live: regex 1.5.4 → querybatch mengembalikan
  GHSA-m5pq-gvj9-9vr8 + RUSTSEC-2022-0013 → SATU finding kanonis
  CVE-2022-24713 dengan aliases lengkap.

### Bug 4 — draft metadata (commit `a4a7e83`, `ca506be`)

- Metadata detail disimpan ke tabel `advisories`: aliases (JSON array),
  summary, severity (label `database_specific.severity`), dan VEKTOR CVSS
  di kolom baru `cvss` (migrasi `ALTER TABLE ... ADD COLUMN` idempoten,
  ikuti pola migrasi `aliases` yang sudah ada).
- `report_draft`: Severity = label (HIGH/CRITICAL), fallback ke vektor
  CVSS bila label tidak ada; vektor CVSS ditampilkan di baris "- CVSS:"
  bila tersimpan. Placeholder "metadata tidak tersedia" tetap eksplisit
  hanya bila detail memang tidak tersedia.
- Live: draft regex memuat CVE-2022-24713 + HIGH + vektor CVSS + ringkasan
  asli.

### Bug 2 — Maven group+name (commit `012032c`)

- `parse_sbom`: field `group` TANPA purl dan TANPA ecosystem eksplisit
  kini dianggap Maven SEBELUM pembentukan koordinat → nama paket menjadi
  `group:name` (sebelumnya: ecosystem jatuh ke default crates.io, nama
  tetap "log4j-core", OSV ditanya paket crates.io yang tidak ada → 0
  temuan).
- Komponen dengan purl tetap memakai aturan purl (purl diutamakan);
  unknown purl type tetap dilaporkan unscannable; `group` + ecosystem
  eksplisit non-Maven tetap tidak membentuk koordinat.

## Test (wajib data OSV ASLI — terpenuhi)

`cargo test --release` → **64/64 lulus** (0 test lama dihapus). Test baru:

| Test | Data | Yang dipastikan |
|---|---|---|
| `live_querybatch_shape_has_no_metadata` | fixture querybatch ASLI regex 1.5.4 (id+modified saja) | bentuk wire live dipin: skeleton tanpa metadata, tidak KEV, unique ids berurutan |
| `osv_detail_parse_real_fixtures` | fixture detail ASLI GHSA-m5pq-gvj9-9vr8 / GHSA-jfh8-c2jp-5v3q / GHSA-fv66-9v8q-g76r | aliases, cve, summary, severity label, vektor CVSS |
| `kev_true_from_real_detail_aliases` | detail ASLI + set KEV ASLI (CVE-2021-44228, CVE-2025-55182) | GHSA-jfh8 & GHSA-fv66 kev:true via alias detail; regex bukan KEV; enrichment mengubah skeleton jadi KEV |
| `dedup_regex_live_pipeline_one_finding` | querybatch ASLI + detail ASLI (GHSA + RUSTSEC) | SATU finding kanonis CVE-2022-24713, aliases lengkap, tersimpan 1 entri, draft memuat CVE/HIGH/CVSS/ringkasan |
| `osv_detail_cache_roundtrip_and_freshness` | fixture detail ASLI | cache DB roundtrip + TTL 7 hari |
| `kev_feed_parse_live_shape` | fixture feed KEV ASLI | vulnerabilities[].cveID terbaca; key lama salah dipin; body tanpa entri = error |
| `sbom_group_without_purl_is_maven` | input terverifikasi QA | group tanpa purl → Maven `group:name` |

## Smoke test live (TANPA deploy)

Build release dijalankan di `127.0.0.1:3101` dengan DB sementara
(`/tmp/rgw-smoke-v2b.db`, bukan DB live), OSV + KEV asli. Service
`research-gateway.service` (3100) TIDAK direstart.

| # | Skenario | Hasil |
|---|---|---|
| a | scan log4j-core 2.14.1 (Maven group+name, TANPA purl) | HTTP 200, 8 temuan; CVE-2021-44228 (GHSA-jfh8-c2jp-5v3q) **kev:true**, CRITICAL, ringkasan "Remote code injection in Log4j"; (bonus: CVE-2021-45046 juga kev:true — memang ada di KEV) |
| b | scan react-server-dom-webpack 19.0.0 | HTTP 200, 8 temuan; CVE-2025-55182 (GHSA-fv66-9v8q-g76r) **kev:true**, CRITICAL |
| c | scan regex 1.5.4 (Cargo.lock) | HTTP 200, **SATU** temuan kanonis CVE-2022-24713, aliases GHSA-m5pq-gvj9-9vr8 + RUSTSEC-2022-0013, severity HIGH, CVSS vector, ringkasan lengkap |
| d | draft report finding regex | memuat CVE-2022-24713 + Severity: HIGH + CVSS vector + ringkasan; TIDAK ada "metadata tidak tersedia" |

Verifikasi tambahan: re-scan regex idempoten (finding id sama), findings
list 17 entri (8 log4j + 8 react + 1 regex) tanpa duplikat alias, cache
`osv_details` terisi 18 vuln, kev_cache berisi 1808 CVE.

## Catatan untuk deploy (Sekar)

1. `kev_cache` di DB live kemungkinan masih menyimpan list KOSONG hasil
   bug parse lama dan akan dipakai sampai TTL 1 jam — disarankan
   `DELETE FROM kev_cache;` saat deploy agar KEV langsung segar.
2. Migrasi otomatis saat start: `ALTER TABLE advisories ADD COLUMN cvss`
   + tabel `osv_details` (CREATE IF NOT EXISTS) — idempoten, data lama utuh.
3. Batas perilaku: >50 vuln unik per scan → tetap dilaporkan tapi tanpa
   metadata + `detail_warning`; kegagalan fetch detail per-vuln tidak
   memfailkan scan.

## Commit

- `012032c` — Bug 2: bare `group` field (no purl/ecosystem) means Maven group:name
- `a4a7e83` — Bug 1+3: OSV detail fetch (querybatch id-only → GET /v1/vulns/{id}, bounded+cached, enrich, KEV/dedup via real aliases, advisories.cvss)
- `ca506be` — Bug 4: draft severity label + CVSS vector line
- `0c7fea3` — Bug 1 (live-verified): KEV feed parse top-level `vulnerabilities`
- (report ini)
