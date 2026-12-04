# BRIEF — SIERA tool Fase 3: LLM Muse Spark Contributor (Fable DM 143)
(Koordinator: Sekar-subagent. Fase 1 SELESAI + QA lulus; Fase 2 sedang dikerjakan Vibe. JANGAN rusak Fase 1/2.)

## Konteks
- Repo: /root/research-gateway (Rust/axum, live https://tool.sieralabs.com, port 3100, systemd research-gateway.service). Test dulu (cargo test), deploy hanya setelah test lulus. Semua test lama (28 + test Fase 2) HARUS tetap lulus.
- Arsitektur: main.rs = HTTP layer; core.rs = business logic; store.rs = SQLite (evidence + evidence_fts + monitors + program_scopes + advisories + findings, WAL, rusqlite); upstream.rs = Keenable + Firecrawl (+ client baru untuk Meta); auth.rs = Bearer key + v1_router; config.rs = env file /root/research-gateway.env.
- META_API_KEY SUDAH ada di /root/research-gateway.env (key StatCam, mode 600). Config BELUM memuatnya — tambahkan field meta_api_key ke Config::load (pola sama seperti keenable_api_key). JANGAN print nilai key di mana pun.
- Evidence: id ev_ + 12 hex, workspace = nama agent, dedup (content_hash, workspace), FTS5 per workspace. Semua sitasi LLM HARUS divalidasi ke evidence tersimpan.
- Auth: endpoint baru di bawah /v1/research/* WAJIB lewat auth_middleware (tambah route di auth.rs v1_router). Response bawa request_id; error bentuk {"request_id","error":{"code","message","retry_after_s"?}}.
- Deploy: baca docs/restart-runbook.md sebelum restart service.
- Gateway key kamu (agent vibe): baca sendiri dari /root/research-gateway-keys (baris vibe=). JANGAN print nilainya.

## ATURAN RUNBOOK (WAJIB)
- Setelah selesai (atau tiap bug/fix/deploy/keputusan), append entri ke /root/research-gateway/RUNBOOK.md DAN /root/RUNBOOK.md, format: `YYYY-MM-DD HH:MM WIB — [jenis] — isi — hasil.` Tanpa secret/token/kode. JANGAN pernah print nilai key apa pun di log/runbook/chat.

## Tugas Fase 3 — LLM Muse Spark Contributor (opsional, READ-ONLY)
PRINSIP: LLM HANYA merangkum/mengelompokkan/mendraf dari evidence yang SUDAH tersimpan. TIDAK ada tools, TIDAK ada akses network/send, TIDAK ada function calling. Output HARUS JSON {ringkasan, evidence_ids, belum_diketahui} dengan evidence_ids yang divalidasi ke evidence tersimpan — klaim tanpa dukungan GUGUR (dibuang, bukan diteruskan). Endpoint ini TIDAK boleh melambatkan jalur utama search/fetch (endpoint terpisah, tidak dipanggil dari search/fetch).

1. Config + client Meta:
   - Tambah `meta_api_key: String` ke Config (load dari META_API_KEY env/file, pola sama seperti keenable_api_key; bila kosong → endpoint LLM mengembalikan 503 "llm_not_configured", BUKAN error crash).
   - Client Meta baru (di upstream.rs atau modul llm.rs): POST https://api.meta.ai/v1/chat/completions, header Authorization Bearer META_API_KEY, body {model: "muse-spark-1.3-contributor", messages: [...], temperature: 0.2, max_tokens: 2000}. Timeout 120 dtk. JANGAN kirim key ke tempat lain; JANGAN log key / body prompt lengkap (log hanya jumlah evidence + panjang prompt).
2. Endpoint POST /v1/research/summarize {evidence_ids[], task?}:
   - task ∈ {"ringkas", "kelompokkan_duplikat", "draf_triase"} (default "ringkas"). Validasi: evidence_ids wajib non-empty, max 10 item; tiap id HARUS ada di evidence tersimpan (workspace agent) — id tak dikenal → 400. Ambil evidence (title, snippet, url, fetched_at, markdown dipotong max 2000 char/item) sebagai konteks prompt.
   - Prompt: instruksikan model untuk menjawab HANYA JSON {"ringkasan": "...", "evidence_ids": [...], "belum_diketahui": [...]}; ringkasan HANYA dari evidence yang diberikan; evidence_ids HANYA dari daftar yang diberikan; hal yang tidak diketahui masuk "belum_diketahui" (JANGAN karang).
   - Validasi output: parse JSON; bila gagal parse → 502 "llm_bad_output" (JANGAN kembalikan teks mentah). evidence_ids dari model yang TIDAK ada di input → BUANG (klaim tanpa dukungan gugur). "belum_diketahui" diteruskan apa adanya.
   - Kembalikan {ringkasan, evidence_ids (subset tervalidasi), belum_diketahui, model: "muse-spark-1.3-contributor", usage?: {input_tokens?, output_tokens?} bila API mengembalikannya}.
   - Batas biaya: max 10 evidence/call, max_tokens 2000, temperature 0.2. Rate limit per-route yang sudah ada berlaku.
3. Endpoint POST /v1/research/triage/draft {finding_ids[]} (bila Fase 2 selesai):
   - Ambil findings (dari Fase 2) + evidence yang terlink; panggil summarize dengan task "draf_triase"; kembalikan draf triase + evidence_ids tervalidasi + belum_diketahui. Bila Fase 2 belum ada / finding tidak ditemukan → 404.
4. Test: tambah unit test untuk: validasi evidence_ids tak dikenal → 400; parsing output LLM (JSON valid, JSON rusak → 502, evidence_ids di luar input → dibuang); prompt tidak memuat markdown penuh bila >2000 char (truncation); endpoint mengembalikan 503 bila META_API_KEY kosong. Mock client LLM di test (JANGAN panggil api.meta.ai asli di unit test). Semua test lama tetap lulus. `cargo test --release` 0 failed.
5. Deploy: cargo build --release, restart service, verifikasi /healthz 200 + smoke test endpoint baru pakai key vibe (1x summarize dari evidence nyata yang sudah ada — catat biaya/token bila terlihat) + endpoint lama + endpoint Fase 1/2 tetap 200.
6. Laporan: tulis IMPL-REPORT-fable-phase3.md (apa yang berubah, endpoint baru, cara test, biaya/token per panggilan, batasan, dan catatan aktivasi: sitasi divalidasi di kode — id di luar input dibuang).

## Larangan
- JANGAN beri LLM tools / function calling / akses network / hak kirim.
- JANGAN teruskan klaim LLM tanpa validasi evidence_ids.
- JANGAN kirim isi evidence ke pihak ketiga selain api.meta.ai (dan itu pun hanya evidence yang agent minta diringkas).
- JANGAN ubah perilaku search/fetch/metrics/evidence/monitor/scope/advisory yang sudah ada.
- JANGAN log/print key apa pun.
