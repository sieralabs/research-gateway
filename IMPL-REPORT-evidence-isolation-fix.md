# IMPL-REPORT — Fix Isolasi Lintas Workspace: GET Evidence by ID

Tanggal: 2026-11-29 (WIB) — dikerjakan oleh Vibe (Mistral/GLM 5.3) di master HEAD 688cfcc.

## Ringkasan

`GET /v1/research/evidence/{id}` bocor lintas workspace: request dengan key
workspace A mengembalikan evidence milik workspace B (HTTP 200). Terverifikasi
live oleh Sekar (evidence milik workspace sekar terbaca dengan key vibe).
Akar masalah: `core::evidence_get` (src/core.rs) memanggil
`store.evidence_get(id)` TANPA filter workspace — satu-satunya jalur baca
evidence yang belum scoped (PATCH, DELETE, list, search, scope, monitor sudah
benar sebelumnya).

Fix: pembacaan by id kini workspace-scoped. Baris dikembalikan hanya bila
`workspace` baris = workspace pemanggil (`deps.agent`); baris tidak ada ATAU
milik workspace lain -> 404 `not_found` dengan pesan identik dengan
PATCH/DELETE: `evidence {id} not found` — tidak ada leak keberadaan ID.

## Perubahan

### src/store.rs
- Fungsi baru `evidence_get_scoped(workspace, id) -> Option<Evidence>`:
  SELECT ... `WHERE id = ?1 AND workspace = ?2` — unknown id dan evidence
  workspace lain tidak dapat dibedakan (keduanya None).
- `evidence_get(id)` tetap ada, khusus pemanggil internal yang sudah
  memastikan ownership (re-fetch di `evidence_patch` SETELAH update yang
  scoped sukses) dan unit test; doc comment diperjelas agar handler HTTP
  memakai versi scoped.

### src/core.rs
- `evidence_get` memanggil `deps.store.evidence_get_scoped(deps.agent, id)`;
  error 404 dengan pesan `evidence {id} not found` (identik dengan
  PATCH/DELETE). Doc comment diperbarui.
- Komentar usang di `evidence_patch` ("unlike evidence_get, which is not
  workspace-scoped") diperbarui — GET kini scoped, sama seperti PATCH/DELETE.
- Jalur internal `evidence_patch`/`evidence_delete` TIDAK diubah: keduanya
  sudah scoped di store (`evidence_update_meta`/`evidence_delete` memfilter
  workspace), re-fetch di patch tetap aman karena hanya terjadi setelah
  update baris milik pemanggil berhasil.

## Audit semua jalur baca-by-id lain (tidak ada yang bocor)

| Jalur | Status |
|---|---|
| GET `/v1/research/scope/{id}` | Aman — `store::scope_get(workspace, id)` sudah scoped |
| DELETE `/v1/research/scope/{id}` | Aman — scoped (dilaporkan benar oleh Sekar) |
| GET/DELETE `/v1/research/monitor/{id}` | Aman — `monitor_get/monitor_delete(deps.agent, id)` |
| POST `/v1/research/monitor/{id}/check` | Aman — `monitor_get(deps.agent, id)` sebelum fetch |
| `finding_view` / advisory verify / findings list | Aman — `finding_get(deps.agent, ...)` + list scoped |
| POST `/v1/research/summarize` | Aman — `load_evidence` menolak (`e.workspace != deps.agent`) sebelum data keluar |
| POST `/v1/research/triage/draft` | Aman — finding scoped via `finding_view`, evidence di-refilter `e.workspace == deps.agent` |
| POST `/v1/research/report/draft` | Aman — finding id divalidasi scoped; evidence id berasal dari kolom evidence_ids finding milik workspace sendiri (ditulis `finding_verify` yang sudah memvalidasi evidence se-workspace) |
| GET `/v1/research/evidence` (list) + `/evidence/search` | Aman — sudah selalu scoped |

Kesimpulan audit: hanya evidence GET by id yang bocor; tidak ada endpoint
lain yang perlu diperbaiki.

## Test

- `cargo test --release`: **65/65 lulus** (sebelumnya 64/64), 0 test lama rusak.
- Test baru:
  - `core::tests::evidence_get_is_workspace_scoped` — GET evidence milik
    sendiri -> record lengkap; GET evidence milik workspace lain -> 404
    dengan pesan PERSIS `evidence {id} not found`; unknown id -> pesan 404
    yang sama (tidak bisa dibedakan, tanpa leak).
  - Assertion scoped di `store::tests::evidence_dedup_same_content_returns_same_id`:
    `evidence_get_scoped` terlihat oleh owner, None untuk workspace lain
    dan id unknown.
- Test internal yang memanggil `store::evidence_get` langsung tetap lulus
  tanpa perubahan (fungsi tetap ada).

## Deploy

1. `cargo build --release` — sukses.
2. `systemctl restart research-gateway.service` — service active.
3. `GET /healthz` (port 3100) — **200**.

## Smoke live (dari droplet, key dibaca dari /root/research-gateway-keys,
nilai tidak dicetak)

1. POST `/v1/research/evidence` dengan key sekar -> 200, evidence baru dibuat.
2. GET evidence tersebut dengan key **vibe** -> **404**
   `{"error":{"code":"not_found","message":"evidence {id} not found",...}}`
   — sebelum fix ini 200 (bocor).
3. GET dengan key **sekar** -> 200 (record lengkap).
4. DELETE dengan key sekar -> 200; GET setelahnya -> 404.
5. Data test dibersihkan; tidak ada baris test tersisa.

## Catatan

- Pesan 404 lintas workspace dan unknown id identik — tidak mungkin
  membedakan "ada tapi milik workspace lain" dari "tidak ada".
- Tidak ada perubahan skema DB, tidak ada migrasi; restart service cukup.
- Runbook diperbarui: /root/research-gateway/RUNBOOK.md + /root/RUNBOOK.md
  (tanpa secret).
