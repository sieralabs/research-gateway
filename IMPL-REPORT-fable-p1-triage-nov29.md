# IMPL-REPORT — P1 #3: Triase bisa diregresi + jelaskan cakupannya (scan transparan)

Tanggal: 2026-11-29 (branch `fix/fable-p1-triage-nov29`, merge `637c9f0`, commit isi `0e91733` + `9b9339d`)
Baseline: master `41401fd` (P1 #4 ter-merge). Pekerjaan oleh Vibe (GLM 5.3), tanpa Opus/ML.ai.

## Apa yang diminta vs apa yang dikerjakan

### (a) Respons scan menampilkan SEMUA paket, bukan cuma yang ada temuan

Field baru (aditif) `package_scan[]` — satu entri per paket dari upload:

```json
{"name": "serde", "version": "1.0.219", "ecosystem": "crates.io",
 "status": "scanned", "temuan_count": 0}
```

- `status`: `scanned` (dikonversi ke OSV, dijawab — bersih ATAU ada temuan), `unsupported` (ekosistem tidak dikenal dari purl — tidak bisa di-query), `unscannable` (nama/versi tidak ada), `failed` (feed OSV gagal — paket TIDAK pernah dipindai; kerentanan tidak diketahui, bukan bersih).
- `temuan_count`: jumlah advisori kanonis yang cocok untuk paket itu; `null` bila paket tidak berhasil di-query.
- Paket BERSIH kini eksplisit (`scanned`, `temuan_count: 0`) — pemanggil bisa membedakan "dipindai dan bersih" dari "tidak pernah dipindai".
- Klasifikasi `unsupported` vs `unscannable` dari reason parse yang sudah ada (dua-satunya tempat reason itu dibuat).
- Field lama UTUH: `packages_scanned` (hitungan), `temuan`, `unscannable`, `kev_warning`, `note`.

### (b) Versi/waktu feed OSV & KEV + status eksplisit bila feed gagal

Field baru (aditif) `feeds`:

```json
"feeds": {
  "osv": {"status": "ok", "queried_at": 1795928425, "detail_available": 2, "detail_missing": 0},
  "kev": {"status": "ok", "fetched_at": 1795928425, "version": "2026.11.27", "count": 1808}
}
```

- OSV `status`: `ok` | `unknown`. `queried_at` = kapan querybatch sukses (epoch detik). `detail_available`/`detail_missing` = berapa vuln detail tersedia vs gagal/terpotong (metadata alias/KEV/severity mungkin kurang untuk yang missing — sudah ada `detail_warning`).
- KEV `status`: `ok` | `stale` (refresh gagal, cache lama dipakai) | `unknown` (tidak ada data feed sama sekali). `fetched_at` = kapan feed terakhir sukses diambil, `version` = `catalogVersion` feed CISA (baru disimpan; cache lama tanpa versi tetap terbaca — lihat di bawah), `count` = jumlah CVE di set.
- `kev_warning` LAMA dipertahankan dengan teks identik ("kev refresh failed, pakai cache lama" / "kev feed tidak tersedia: ...").
- **Perilaku berubah (disengaja, sesuai (b)/(d)(iv)):** kegagalan OSV querybatch yang sebelumnya jadi 502 `upstream_error` kini menghasilkan respons scan 200 dengan SEMUA paket `status: "failed"`, `temuan_count: null`, `feeds.osv.status: "unknown"` + pesan error. Respons yang gagal tidak pernah bisa dibaca "bersih". (Respons 502 lain tidak berubah.)
- Pemetaan istilah brief: brief (a) menyebut status per-paket `scanned/unsupported/failed/unscannable`; brief (b) menyebut "temuan dari OSV berstatus unknown". Implementasi: level PAKET pakai `failed` (= "tidak pernah dipindai"), level FEED pakai `unknown` (= temuan OSV tidak diketahui) — dua-duanya tampil bersama di respons, tidak ada yang diam-diam.

### (c) Kanonisasi alias + pemisahan advisory-match vs terverifikasi

- Tidak ada perubahan perilaku. SATU temuan kanonis per CVE tetap jalan (canonical CVE > GHSA > OSV id; alias di-union), `verify` tetep satu-satunya jalan ke status "temuan terverifikasi", `note` KEV ("BUKAN bukti aset spesifik rentan") tetap di setiap respons scan.
- Test lama (dedup alias, kev alias, draft metadata) hijau tanpa diubah assertion-nya (hanya signature helper test yang dapat parameter `feeds`).

### (d) Regression suite (cargo test) — fixture ASLI, bukan mock

Fixture direkam LANGSUNG dari api.osv.dev + feed CISA pada 29 Nov ~04:50 UTC (perekaman tersimpan di /tmp sesi ini; nilai masuk ke komentar+kode test):

- `regression_maven_group_name_log4j_kev_positive` — (d)(i)+(ii): SBOM `{group, name, version}` TANPA purl → koordinat `org.apache.logging.log4j:log4j-core` → querybatch ASLI (8 vulns id+modified) → detail ASLI GHSA-jfh8-c2jp-5v3q → 8 temuan, **CVE-2021-44228 kev:true CRITICAL** (KEV set ASLI), `package_scan` scanned/temuan_count 8, semua status `advisori cocok`, note utuh.
- `regression_regex_alias_canonical_and_clean_package_visible` — (d)(iii)+(a): querybatch ASLI regex 1.5.4 (GHSA-m5pq-gvj9-9vr8 + RUSTSEC-2022-0013) + serde 1.0.219 (kosong) + 2 detail ASLI → SATU kanonis **CVE-2022-24713** HIGH dengan alias lengkap, dan serde tampil `scanned`/`temuan_count: 0`.
- `regression_osv_feed_failure_is_unknown_not_clean` — (d)(iv): kegagalan di-inject di batas transport (`Err` pada `Result<Value,String>` yang sama dengan hasil reqwest live; client OSV tidak dipakai di jalur gagal) → `feeds.osv.status: "unknown"` + error, semua paket `failed` + `temuan_count: null`, `temuan: []`, field lama tetap jujur; respons unparsable OSV juga turut `unknown`.
- `kev_degraded_stale_vs_unknown` — (b) sisi KEV: tanpa cache → `unknown` + warning "tidak tersedia"; cache lama → `stale` + warning "pakai cache lama"; cache envelope → versi katalog tetap dilaporkan.
- `kev_cache_envelope_roundtrip` — envelope `{catalogVersion, cves}` + baca cache legacy (array) + cache korup → set kosong (bukan failure).

## Detail teknis

- `KevClient::fetch`/`parse_kev_feed` kembali `KevFeed {cves, version}` (`catalogVersion` feed). Cache KEV kini menyimpan envelope `{"catalogVersion":..., "cves":[...]}` di kolom `cves` yang sama — TANPA migrasi skema; `parse_kev_cached` membaca kedua bentuk (array lama + envelope).
- `kev_state_for_scan` menggantikan `kev_set_for_scan`: kembalikan `(set, KevFeedState, warning)`; jalur degrade dipecah ke `kev_degraded` murni agar bisa di-unit-test tanpa network.
- `advisory_scan` dipecah: `scan_pipeline(deps, osv, pkgs, osv_query: Result<Value,String>, ...)` — batas di mana transport live diganti fixture/inject kegagalan di test. `scan_from_hits` menerima `feeds: ScanFeeds` dan membangun `package_scan`.
- `Pkg` kini derive `Hash` (kunci map hitung temuan per paket).
- Override env (untuk instance scratch, tidak wajib di produksi): `GATEWAY_OSV_QUERYBATCH_URL`, `GATEWAY_OSV_VULN_URL_BASE`, `GATEWAY_KEV_FEED_URL`.
- docs.rs: summary endpoint scan di /docs + /openapi.json disebut `package_scan[]` + `feeds` (aditif).

## Test

- `cargo test` 83/83, `cargo test --release` 83/83 (78 lama utuh + 5 baru; 0 test lama dihapus; assertion test lama tidak diubah kecuali signature helper yang wajib ikut parameter baru).

## Verifikasi live (dari droplet, 127.0.0.1:3100, key vibe — nilai key tidak pernah dicetak)

1. (a)+(c) scan Cargo.lock regex 1.5.4 + serde 1.0.219: `package_scan` = [regex scanned temuan_count 1, serde scanned temuan_count 0] — paket bersih TAMPOR; SATU temuan kanonis CVE-2022-24713 HIGH kev:false alias [GHSA-m5pq-gvj9-9vr8, CVE-2022-24713, RUSTSEC-2022-0013]; `packages_scanned: 2`, temuan/unscannable/kev_warning/note utuh.
2. (b) `feeds`: osv `{status ok, queried_at, detail_available 2, detail_missing 0}`; kev `{status ok, fetched_at, version "2026.11.27", count 1808}`. (Cache KEV lama di DB live masih bentuk array — baris `kev_cache` dihapus saat deploy, preseden v2, supaya refresh langsung menyimpan envelope ber-versi; cache lama bentuk array tetap terbaca tanpa versi.)
3. (d)(i)+(ii) scan SBOM Maven group+name TANPA purl (log4j-core 2.14.1): `package_scan` [scanned, temuan_count 8], 8 temuan, **CVE-2021-44228 kev:true CRITICAL** CVSS utuh.
4. (d)(iv) jalur feed gagal diverifikasi LIVE di scratch instance port 3101 (env URL OSV/KEV dibohongkan ke 127.0.0.1:9, DB sementara): scan regex+serde → HTTP 200, `feeds.osv.status "unknown"` + error transport, kedua paket `status "failed"` + `temuan_count null`, `feeds.kev.status "unknown"` + `kev_warning` lama; TIDAK ada 502, tidak terbaca bersih. Scratch dimatikan, DB sementara dihapus.
5. Non-regresi: /healthz 200, /docs 200, /openapi.json 200 (20 path), POST scan tanpa key → 401.

## Sisa / catatan

- Tidak ada sisa fungsional. Catatan: (1) versi KEV hanya muncul setelah cache refresh pertama pasca-deploy (dipaksa saat deploy dengan menghapus baris cache); (2) `unsupported` vs `unscannable` dipetakan dari reason parse — bila ada reason baru, default `unscannable`; (3) data uji live scan tadi tersimpan di workspace vibe (advisories + findings log4j/regex/serde — findings tidak punya endpoint DELETE by design, tidak berdampak lintas workspace).
