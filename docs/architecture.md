# Arsitektur HashDocket

HashDocket memisahkan tiga lapis kepercayaan yang diperiksa terpisah oleh verifier: identitas penerbit (`IssuerRegistry` dan sertifikat PSrE), integritas dokumen (Merkle root di `AnchorRegistry`), dan status dokumen (`RevocationRegistry`).

## Komponen

| Komponen               | Lokasi                     | Peran                                                                                         |
| ---------------------- | -------------------------- | --------------------------------------------------------------------------------------------- |
| Kontrak registry       | `contracts/src`            | Menyimpan super root, kunci penerbit beserta riwayatnya, dan pencabutan                       |
| Pustaka format bukti   | `packages/proof-format`    | Hashing, Merkle, EIP-712, skema bukti, perakitan batch, dan algoritma verifikasi              |
| API bukti              | `apps/api`                 | Menyajikan berkas bukti berdasarkan `docId` atau `docHash` dari PostgreSQL                    |
| Layanan penerbitan     | `apps/issuer`              | API penerbit, worker batching dan anchoring, relayer, dan penanda tangan KMS                  |
| Dashboard penerbit     | `apps/issuer-dashboard`    | Antarmuka staf lembaga untuk memesan nomor, mendaftarkan PDF final, mengunduh bukti, mencabut |
| Validasi PAdES         | `services/pades-validator` | Memeriksa tanda tangan elektronik PDF dengan DSS terhadap jangkar kepercayaan PSrE            |
| Verifier web           | `apps/verifier-web`        | Halaman statis yang menghitung SHA-256 di peramban dan membaca rantai lewat kuorum RPC        |
| Spesifikasi dan vektor | `spec`                     | Spesifikasi normatif dan vektor uji yang dipakai test TypeScript dan Solidity                 |

## Alur penerbitan

1. Penerbit membuat `docId` acak, mencetak QR `/d/<docId>`, lalu menandatangani PDF dengan PAdES lewat PSrE.
2. Layanan penerbitan menghitung `docHash`, membangkitkan `salt`, dan membentuk leaf (`buildIssuerBatch`).
3. Penerbit menandatangani `IssuerBatch` (EIP-712) dengan kunci di KMS atau HSM.
4. Relayer menggabungkan batch banyak penerbit (`buildSuperBatch`) dan memanggil `AnchorRegistry.anchor`.
5. Bukti per dokumen dirakit (`assembleProofs`), disimpan di API, dan dikirim ke penerbit serta pemegang sebagai `<docId>.hdproof.json`.

## Alur verifikasi

1. Verifikator membuka QR atau halaman verifikasi dan memilih PDF; hash dihitung di peramban.
2. Bukti diambil dari berkas pendamping atau API.
3. `verifyDocument` memeriksa Merkle, tanda tangan penerbit, jangkar on-chain, status kunci pada waktu jangkar, dan pencabutan.
4. Pembacaan rantai lewat `ViemChainReader` mensyaratkan sejumlah RPC independen memberi jawaban yang sama.

## Peran kontrak

| Kontrak              | Peran           | Pemegang yang disarankan                    |
| -------------------- | --------------- | ------------------------------------------- |
| Semua                | Admin default   | Safe multisig, dengan jeda pengalihan admin |
| `IssuerRegistry`     | `GOVERNOR_ROLE` | Timelock di atas multisig tata kelola       |
| `IssuerRegistry`     | `GUARDIAN_ROLE` | Multisig respons insiden                    |
| `AnchorRegistry`     | `RELAYER_ROLE`  | Kunci relayer di KMS dengan saldo terbatas  |
| `AnchorRegistry`     | `PAUSER_ROLE`   | Multisig respons insiden                    |
| `RevocationRegistry` | `GUARDIAN_ROLE` | Multisig respons insiden                    |

## Layanan penerbitan

API penerbit (`apps/issuer/src/app.ts`), diautentikasi dengan API key per penerbit (hanya hash SHA-256 yang disimpan):

| Metode dan jalur                   | Fungsi                                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------- |
| `POST /v0/documents`               | Memesan `docId` acak 16 byte dan URL verifikasi untuk QR sebelum PDF ditandatangani               |
| `PUT /v0/documents/:docId`         | Mendaftarkan `docHash` PDF final beserta metadata terbatas (`docType`, `issuedOn`, `lang`)        |
| `GET /v0/issuer`                   | Identitas penerbit pemilik API key (dipakai dashboard)                                            |
| `GET /v0/documents`                | Daftar dokumen terbaru, filter `status`, halaman berikutnya lewat kursor `before`                 |
| `GET /v0/documents/:docId`         | Status dokumen (`reserved`, `pending`, `batched`, `anchored`, `revoked`) dan bukti bila sudah ada |
| `POST /v0/documents/:docId/revoke` | Menandatangani `Revocation` (EIP-712) dengan kunci penerbit dan mengirimkannya lewat relayer      |

Metadata dibatasi daftar izin dan menolak kolom lain, karena berkas bukti bersifat publik bagi siapa pun yang memegang `docId`.

Worker (`apps/issuer/src/pipeline.ts`) berjalan sebagai satu instans aktif lewat advisory lock PostgreSQL:

1. Menyegel batch per penerbit bila dokumen tertua sudah menunggu `BATCH_WINDOW_SECONDS` atau jumlahnya mencapai `BATCH_MAX_DOCUMENTS`. Dokumen dikunci dengan `FOR UPDATE SKIP LOCKED`, `batchSeq` diambil dari baris penerbit, dan `IssuerBatch` ditandatangani kunci penerbit.
2. Menggabungkan batch yang belum dijangkar menjadi super batch dan mencatatnya berstatus `built` sebelum transaksi dikirim.
3. Sebelum mengirim, worker memeriksa `batchIdOf(superRoot)` di rantai sehingga jangkar yang sudah ada tidak dikirim dua kali setelah crash. Hash transaksi dicatat (`submitted`), lalu receipt ditunggu sesuai `CONFIRMATIONS`.
4. Transaksi yang revert dicoba ulang sampai lima kali sebelum super batch ditandai `failed`.
5. Setelah terkonfirmasi, super batch dibangun ulang dari basis data dan harus menghasilkan root yang sama; bukti dirakit dan disimpan ke tabel `proofs` dalam satu transaksi.

Penanda tangan (`apps/issuer/src/signers.ts`) memakai antarmuka `DigestSigner`. `AwsKmsSigner` memakai kunci `ECC_SECG_P256K1` di AWS KMS, mengubah tanda tangan DER menjadi low-s, dan mencari recovery bit dengan mencocokkan kunci publik. `LocalKeySigner` hanya untuk pengembangan dan menolak berjalan saat `NODE_ENV=production`. Akun relayer viem dibentuk dari penanda tangan yang sama (`accountFromSigner`), sehingga kunci privat relayer produksi tidak pernah keluar dari KMS.

## Akun staf, passkey, dan audit

Staf lembaga masuk ke dashboard dengan passkey (WebAuthn) yang diverifikasi di layanan penerbitan memakai `@simplewebauthn/server`. Data login tetap di PostgreSQL milik operator (`db/migrations/003_staff.sql`).

| Peran     | Membaca dokumen dan peringatan kunci | Memesan dan mendaftarkan PDF | Mencabut | Mengelola staf, audit, dan peringatan kunci |
| --------- | ------------------------------------ | ---------------------------- | -------- | ------------------------------------------- |
| admin     | ya                                   | ya                           | ya       | ya                                          |
| operator  | ya                                   | ya                           | tidak    | tidak                                       |
| pemeriksa | ya                                   | tidak                        | tidak    | tidak                                       |
| API key   | ya                                   | ya                           | ya       | tidak                                       |

- Pendaftaran hanya lewat undangan sekali pakai (token 32 bita, disimpan sebagai SHA-256, berlaku `INVITE_TTL_HOURS`). Admin pertama dibuat dengan `staff:create`, admin berikutnya dari dashboard.
- Passkey wajib discoverable dan wajib verifikasi pengguna (`userVerification: required`). Challenge disimpan di basis data, berlaku lima menit, dan dihapus saat dipakai sehingga tidak bisa diputar ulang. Penghitung tanda tangan yang mundur ditolak.
- Sesi berupa cookie `hd_session` (`HttpOnly`, `Secure`, `SameSite=Strict`) dengan batas mutlak `SESSION_TTL_MINUTES` dan batas diam `SESSION_IDLE_MINUTES`. Permintaan yang mengubah data dengan sesi wajib membawa header `Origin` dari `ALLOWED_ORIGINS`. Dashboard dan API harus satu site.
- Menonaktifkan staf menghapus sesinya dan membatalkan undangannya; passkey staf nonaktif ditolak.
- `audit_log` mencatat pelaku (staf, API key, atau CLI) untuk pemesanan, pendaftaran PDF, pencabutan, undangan, penonaktifan, pendaftaran passkey, masuk, dan keluar, dalam transaksi yang sama dengan tindakannya. Trigger menolak `UPDATE`, `DELETE`, dan `TRUNCATE` pada tabel itu.
- Setiap entri `audit_log` baru terhubung ke entri sebelumnya lewat `prev_hash` dan `row_hash` (SHA-256 atas payload kanonik). Trigger `audit_log_chain_check` menolak entri yang nomor urut, tautan, hash, atau payload-nya tidak cocok; aplikasi menulis entri satu per satu per penerbit dengan advisory lock (`db/migrations/004_audit_chain.sql`).
- Worker membuat checkpoint kepala rantai setiap `AUDIT_CHECKPOINT_MINUTES` dan memasukkan leaf-nya ke super batch berikutnya, sehingga penulisan ulang riwayat oleh pemilik basis data terdeteksi lewat `GET /v0/audit/verify` sebagai `head_mismatch`.
- Endpoint masuk dan pendaftaran passkey dibatasi `AUTH_RATE_LIMIT_MAX` permintaan per menit per alamat IP, terpisah dari batas umum `RATE_LIMIT_MAX`.

## Pemantauan kontrak

Worker memindai event `IssuerRegistry`, `AnchorRegistry`, dan `RevocationRegistry` dengan jeda `MONITOR_LAG_BLOCKS`, menilai tingkat bahayanya, dan menyimpannya di `monitor_events` sebagai antrean (`db/migrations/007_monitor.sql`). Notifikasi dikirim ke webhook bertanda tangan HMAC-SHA256 dengan pengulangan bertahap, sehingga gangguan penerima tidak menghilangkan peringatan. Root yang dijangkarkan tetapi tidak ada di `super_batches`, perubahan peran, pause, dan kunci bocor tergolong kritis. Saldo relayer diperiksa setiap siklus dan hanya dilaporkan saat melewati ambang. Rinciannya ada di [runbook](operations/key-management.md).

## Penjaga kunci penerbit

Sebelum menyegel batch, worker membaca `IssuerRegistry` dan hanya menandatangani bila penerbit Active dan kunci penandatangannya Active saat ini serta `KEY_GUARD_MARGIN_MINUTES` ke depan, agar batch tidak dijangkarkan setelah kunci pensiun. Bila RPC tidak dapat dihubungi, batch tidak disegel (fail closed). Pergantian kunci memakai `issuer:set-signer`, yang menolak kunci yang belum Active on-chain. Penambahan dan pensiun kunci berlaku setelah jeda aktivasi (ADR-0012). Worker memantau event `KeyAdded`, mencatat kunci yang bukan penanda tangan saat ini dan tidak didaftarkan lewat `issuer:expect-key` sebagai `issuer.unexpected_key_added`, dan membuka peringatan di tabel `key_alerts`. Dashboard menampilkan peringatan itu sebagai spanduk untuk semua staf; hanya admin yang dapat menolak kunci (`POST /v0/keys/alerts/:signer/reject`) atau menandainya sebagai milik lembaga (`POST /v0/keys/alerts/:signer/dismiss`, wajib mengulang alamat kunci). `issuer:reject-key` melakukan penolakan yang sama dari server. Prosedur lengkap ada di [runbook kunci dan peran](operations/key-management.md).

## Belum termasuk

- Daftar jangkar kepercayaan PSrE untuk produksi. Layanan validasi PAdES sudah tersedia, tetapi sertifikat root resmi harus dipasang operator setelah sidik jarinya diverifikasi.
- Deploy ke testnet publik. Skrip sudah tersedia, tetapi membutuhkan dana gas dan keputusan jaringan (ADR-003).
