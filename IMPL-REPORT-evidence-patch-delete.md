# IMPL-REPORT — Evidence PATCH + DELETE (perintah user 29 Nov 2026)

Fase: penambahan endpoint di atas fase 1–3 yang sudah ada (QA lulus, head sebelumnya 2aac614). Tidak ada perilaku endpoint lama yang berubah. Commit deploy: `ce1650e`.

## Apa yang berubah

- `src/store.rs`
  - `evidence_update_meta(workspace, id, title: Option<&str>, snippet: Option<&str>) -> Result<bool, String>` — UPDATE title/snippet saja, scoped ke workspace. `None` = biarkan field tak berubah (COALESCE), `Some(v)` = set nilai (string kosong mengosongkan field). Trigger `evidence_au` yang sudah ada otomatis mensinkronkan FTS. Return `false` bila tidak ada baris yang cocok (id tak dikenal ATAU evidence milik workspace lain — sengaja tak dibedakan).
  - `evidence_delete(workspace, id) -> Result<EvidenceDeleteOutcome, String>` — SATU transaksi (`Immediate`): cek keberadaan baris (workspace-scoped), hitung finding di workspace yang sama yang merujuk id ini lewat kolom `evidence_ids` (JSON array di-parse penuh, bukan substring match), lalu `DELETE FROM evidence`. Trigger `evidence_ad` otomatis menghapus baris FTS. Outcome: `Deleted` / `NotFound` / `ReferencedByFindings(n)`. Karena satu transaksi, cek-referensi dan hapus tidak bisa balapan antar request.
  - Enum baru `EvidenceDeleteOutcome`. Tidak ada perubahan skema tabel — tabel evidence/FTS/trigger sudah ada dari fase 1.
- `src/core.rs`
  - `EvidencePatchRequest { title?: Option<String>, snippet?: Option<String> }` (serde default, field absen = None).
  - `evidence_patch(deps, id, req)` — body tanpa title maupun snippet → `400 BadInput`; update hanya title/snippet (nilai di-trim); id/url/markdown/content_hash TIDAK PERNAH disentuh (id diturunkan dari content_hash — mengubahnya merusak stabilitas id + dedup); mengembalikan record lengkap, format sama seperti GET by id. Berbeda dari `evidence_get` (yang tidak cek workspace), PATCH memeriksa kepemilikan: id tak dikenal ATAU milik workspace lain → `404 NotFound` dengan pesan identik, agar keberadaan lintas workspace tidak bocor.
  - `evidence_delete(deps, id)` — mapping outcome: `Deleted` → Ok, `NotFound` → 404, `ReferencedByFindings(n)` → `409 Conflict` dengan pesan `evidence {id} is still referenced by {n} finding(s); verify or remove the reference(s) first`.
- `src/main.rs` — 2 handler baru dengan pola persis handler lain: `handle_evidence_patch` (parse body 64 KiB + Path id), `handle_evidence_delete`. Response bawa `request_id`; error bentuk `{"request_id","error":{"code","message"}}` via `core_error_response` yang sudah ada.
- `src/auth.rs` — route `/v1/research/evidence/{id}` kini `.get(...).patch(...).delete(...)`, semua tetap di bawah `auth_middleware` (Bearer/X-Api-Key). Route lain tidak diubah.

## Endpoint baru

| Endpoint | Perilaku |
|---|---|
| `PATCH /v1/research/evidence/{id}` body `{"title?": "...", "snippet?": "..."}` | Koreksi metadata saja. 200 → evidence ter-update (format sama seperti GET by id). `{}` / tanpa title dan snippet → 400 `bad_input`. Id tak dikenal atau lintas workspace → 404 `not_found` (pesan sama). FTS ikut ter-update lewat trigger. |
| `DELETE /v1/research/evidence/{id}` | Hapus evidence workspace pemanggil. Dirujuk finding (workspace sama) → 409 `conflict` + pesan jumlah perujuk; evidence tetap ada. Tidak dirujuk → 200 `{"deleted": id, "request_id": ...}` (pola sama seperti DELETE monitor/scope), baris + FTS hilang. Id tak dikenal atau lintas workspace → 404. |

Contoh:

```bash
PATCH /v1/research/evidence/ev_abc123  {"title": "Judul terkoreksi"}
# 200 {"id":"ev_abc123","title":"Judul terkoreksi","snippet":"...","content_hash":"...","markdown":"...","request_id":"..."}

DELETE /v1/research/evidence/ev_abc123
# 200 {"deleted":"ev_abc123","request_id":"..."}
# atau 409 {"error":{"code":"conflict","message":"evidence ev_abc123 is still referenced by 2 finding(s); verify or remove the reference(s) first"},"request_id":"..."}
```

## Aturan 409 (rujukan finding)

- Sebelum hapus, gateway membaca semua baris `findings` di workspace pemanggil yang memiliki `evidence_ids` tidak NULL, mem-parse JSON-nya, dan menghitung finding yang memuat id evidence ini. Parse JSON penuh (bukan LIKE) supaya id yang merupakan substring dari id lain tidak salah hitung.
- Jika ada ≥ 1 perujuk: 409, evidence TIDAK dihapus, referensi finding tidak disentuh. Tidak ada penghapusan diam-diam dan tidak ada cascade.
- Monitors dan program_scopes TIDAK menyimpan referensi ke evidence id (monitors: url/hash; program_scopes: url/raw_markdown/content_hash) — jadi pengecekan 409 hanya mencakup findings. Ini alasan schema-nya: hanya tabel findings yang punya kolom rujukan evidence.
- Finding yang sudah terverifikasi tetap utuh: tidak ada endpoint hapus finding, dan verify menolak evidence lintas workspace, jadi rujukan yang tersimpan selalu se-workspace dengan evidence yang dicek.

## Cara test

```bash
cd /root/research-gateway && cargo test --release   # 52 passed, 0 failed (44 lama + 8 baru)
```

Test baru (8, semua tanpa network, DB temp per-test):
1. `evidence_patch_updates_metadata_and_fts` — PATCH title+snippet: nilai baru tersimpan, id/url/markdown/content_hash identik dengan sebelumnya; FTS menemukan title/snippet baru (total 1) dan tidak lagi menemukan yang lama (total 0).
2. `evidence_patch_requires_title_or_snippet` — body tanpa field → `BadInput`.
3. `evidence_patch_unknown_id_is_not_found` — 404.
4. `evidence_patch_cross_workspace_is_not_found` — evidence milik workspace lain → 404 dan baris tidak tersentuh.
5. `evidence_delete_removes_row_and_fts` — evidence tak dirujuk dihapus; store kosong; `evidence_get` 404; FTS marker total 0.
6. `evidence_delete_refused_while_referenced_by_finding` — finding (dibuat via `finding_put` + `finding_verify`) merujuk evidence → `Conflict` dengan pesan berisi jumlah; evidence dan referensi tetap ada.
7. `evidence_delete_unknown_id_is_not_found` — 404.
8. `evidence_delete_cross_workspace_is_not_found` — evidence workspace lain → 404, baris tetap ada.

## Smoke test live (pasca-deploy, key vibe, nilai key tidak pernah dicetak)

Service restart sesuai `docs/restart-runbook.md` (binary backup `.bak` dulu), commit deploy `ce1650e`:

- `/healthz` 200, unit `active`. Endpoint lama 200: search, evidence list/get/FTS, metrics; tanpa key → 401.
- create evidence → 200 `ev_6cdcbce676fb`; PATCH `{"title":"Zqxsmoke New Title"}` → 200, title berubah, id/content_hash/markdown sama; GET → title baru; FTS menemukan title baru.
- PATCH `{}` → 400 `bad_input`; PATCH id tak dikenal → 404.
- DELETE → 200 `{"deleted":"ev_6cdcbce676fb"}`; GET → 404; FTS marker → total 0. DELETE id tak dikenal → 404.
- 409 live pakai finding terverifikasi nyata dari smoke fase 2 (`ev_f3b81e5d0e20` dirujuk 1 finding): DELETE → 409 `conflict` + pesan jumlah; GET evidence tetap 200.
- Lintas workspace live (key sekar → evidence milik workspace vibe): PATCH → 404, DELETE → 404, pesan identik dengan id tak dikenal; evidence tetap utuh.

## Batasan & catatan

- PATCH hanya title/snippet. `title: null` / `snippet: null` di body (JSON null eksplisit) diperlakukan sama seperti field absen (tidak mengubah nilai) — satu-satunya cara mengosongkan field adalah string kosong `""`. Nilai di-trim sebelum disimpan.
- Tidak ada operasi ubah url/markdown/content_hash lewat PATCH — disengaja (id = f(content_hash); mengubahnya merusak stabilitas id dan dedup). Untuk konten baru, buat evidence baru (POST) seperti biasa.
- DELETE tidak cascade: finding yang merujuk harus diverifikasi ulang / rujukannya dilepas dulu; saat ini tidak ada endpoint hapus finding (sesuai catatan fase 2).
- `evidence_get` (GET by id) tetap TIDAK cek workspace (perilaku lama dipertahankan); scoping workspace hanya pada PATCH/DELETE sesuai brief.
- Rollback: `git checkout 2aac614` + `cp target/release/research-gateway.bak target/release/research-gateway && systemctl restart research-gateway` (docs/restart-runbook.md §4). Tanpa perubahan skema, DB aman untuk binary lama.
