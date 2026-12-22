# Catatan keamanan

## Model ancaman ringkas

| Ancaman                                      | Kontrol di fondasi ini                                                                            |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Isi PDF diubah                               | SHA-256 berkas dibandingkan dengan bukti; Merkle path ke root on-chain                            |
| Relayer dibobol dan menjangkarkan root palsu | Root penerbit ditandatangani kunci penerbit; verifier memeriksa kunci di `IssuerRegistry`         |
| Kunci penerbit bocor                         | `markCompromised` dengan waktu mulai; verifier menolak batch setelah waktu tersebut               |
| Penerbit lain memblokir pencabutan           | Pencabutan disimpan per pasangan `(issuerId, leaf)`                                               |
| Tanda tangan ECDSA malleable                 | `ECDSA.recover` OpenZeppelin menolak nilai `s` tinggi (diuji di `test_EcdsaRejectsHighS`)         |
| RPC tunggal berbohong                        | `ViemChainReader` mensyaratkan kuorum beberapa endpoint yang jawabannya identik                   |
| Pengambilalihan admin                        | `AccessControlDefaultAdminRules` dengan jeda pengalihan admin                                     |
| XSS di halaman verifikasi                    | CSP ketat tanpa `unsafe-inline`, DOM diisi dengan `textContent`                                   |
| Kebocoran data pribadi                       | Tidak ada data pribadi on-chain atau di metadata; salt per dokumen; log API tanpa header sensitif |

## Triase Slither

Slither 0.11.6 dijalankan lokal pada 22 Desember 2026 dan menemukan 7 hasil dari dua detektor. Keduanya dikecualikan di `contracts/slither.config.json` dengan alasan berikut.

- `incorrect-equality`: perbandingan `== 0` dipakai sebagai penanda slot kosong (`superRoot`, `validFrom`), bukan perbandingan saldo atau nilai yang dapat dimanipulasi.
- `timestamp`: `block.timestamp` hanya dicatat sebagai waktu kejadian dan dibandingkan dengan waktu yang disimpan registry. Pergeseran beberapa detik oleh validator tidak membuka jalan pemalsuan dokumen.

## Layanan penerbitan, validasi PAdES, dan dashboard

- API key penerbit dibangkitkan dengan 32 bita acak, ditampilkan sekali, dan disimpan sebagai SHA-256. Header `Authorization` disensor dari log.
- Kunci penerbit dan relayer produksi berada di AWS KMS (`ECC_SECG_P256K1`); penanda tangan lokal ditolak saat `NODE_ENV=production`. Repositori tidak memuat kunci apa pun; kunci di test diturunkan dari string uji atau dibangkitkan acak saat test berjalan.
- Metadata dokumen dibatasi daftar izin (`docType`, `issuedOn`, `lang`) karena berkas bukti dapat dibaca siapa pun yang memegang `docId`.
- Staf masuk dengan passkey; dashboard tidak memegang API key. Sesi memakai cookie `HttpOnly`, `Secure`, `SameSite=Strict` ditambah pemeriksaan `Origin` untuk permintaan yang mengubah data. CORS layanan penerbitan hanya untuk origin di `ALLOWED_ORIGINS`.
- Trigger append-only pada `audit_log` mencegah perubahan lewat aplikasi. Pemilik basis data masih dapat menonaktifkannya, sehingga setiap entri dirangkai dengan hash SHA-256 dan kepala rantai dijangkarkan berkala ke `AnchorRegistry`. Penulisan ulang riwayat yang sudah dijangkarkan terdeteksi sebagai `head_mismatch` oleh `GET /v0/audit/verify`; entri setelah checkpoint terakhir belum terlindungi sampai checkpoint berikutnya.
- Worker tidak menyegel batch bila penerbit atau kuncinya tidak Active on-chain, bila kunci berhenti Active dalam `KEY_GUARD_MARGIN_MINUTES` ke depan, atau bila RPC tidak dapat dihubungi. `issuer:set-signer` menolak kunci yang belum Active.
- Penambahan dan pensiun kunci di `IssuerRegistry` berlaku setelah jeda aktivasi (ADR-0012). Worker memantau event `KeyAdded` dan mencatat kunci tak dikenal di log audit; penerbit dapat menolaknya dengan `issuer:reject-key` sebelum kunci itu berlaku.
- Endpoint masuk dan pendaftaran passkey dibatasi 20 permintaan per menit per alamat IP secara bawaan (`AUTH_RATE_LIMIT_MAX`). Bila layanan berada di belakang proxy, `TRUST_PROXY` wajib diatur agar alamat klien terbaca benar.
- CodeQL (`security-extended`) menganalisis TypeScript, Java, dan workflow GitHub Actions pada setiap push, pull request, dan mingguan.
- Verifier web hanya mengirim PDF ke layanan validasi PAdES bila pengguna mencentang pilihan itu, dan mengabaikan laporan yang `docHash`-nya berbeda dari hash lokal. Layanan validasi membatasi ukuran badan, jumlah validasi paralel, dan tidak mencatat isi PDF atau nama penanda tangan.
- Jangkar kepercayaan PAdES dipasang operator; layanan menolak sertifikat non-CA sebagai jangkar.

## Sebelum mainnet

Status per 22 Desember 2026. Butir bertanda pihak luar tidak dapat diselesaikan di dalam repositori.

| Butir                                                  | Status                   | Catatan                                                                                        |
| ------------------------------------------------------ | ------------------------ | ---------------------------------------------------------------------------------------------- |
| Rantai hash log audit dan penjangkaran berkala         | Selesai                  | `db/migrations/004_audit_chain.sql`, `GET /v0/audit/verify`                                    |
| Penjaga kunci on-chain sebelum menyegel batch          | Selesai                  | Fail closed bila RPC tidak tersedia; margin 60 menit sebelum kunci pensiun                     |
| Rotasi kunci penerbit yang aman                        | Selesai                  | `issuer:set-signer` dan [runbook](operations/key-management.md)                                |
| Jeda aktivasi kunci dan penolakan kunci asing          | Selesai                  | ADR-0012; bawaan 12 jam; spanduk peringatan dan tombol tolak di dashboard, `issuer:reject-key` |
| Batas laju khusus endpoint masuk                       | Selesai                  | `AUTH_RATE_LIMIT_MAX`                                                                          |
| Analisis statis kode aplikasi                          | Selesai                  | CodeQL di CI, Slither untuk kontrak                                                            |
| Paket audit kontrak (scope, invarian, model ancaman)   | Selesai                  | [docs/audit](audit/README.md); cakupan uji kontrak 100% cabang                                 |
| Scope uji penetrasi                                    | Selesai                  | [docs/operations/pentest-scope.md](operations/pentest-scope.md)                                |
| Audit smart contract independen                        | Butuh pihak luar         | Auditor dipilih dan dibayar pemilik proyek; temuan harus diperbaiki dan diverifikasi ulang     |
| Uji penetrasi API, dashboard, dan verifier             | Butuh pihak luar         | Dijalankan di staging dengan izin tertulis                                                     |
| Penetapan pemegang peran dan pembentukan Safe multisig | Butuh keputusan pemilik  | Nama dan alamat dicatat di luar repositori                                                     |
| Pemilihan L2 dan uji biaya gas di testnet              | Butuh dana dan keputusan | Gas eksekusi lokal tercatat di paket audit; biaya data L1 belum terukur                        |
| Uji passkey di perangkat dan browser nyata             | Butuh perangkat          | Test otomatis memakai authenticator perangkat lunak                                            |
| Jangkar kepercayaan PSrE produksi                      | Butuh pihak luar         | Sidik jari root resmi diverifikasi operator                                                    |
| Pemantauan event kontrak dan saldo relayer             | Butuh infrastruktur      | Daftar event ada di runbook                                                                    |
| Program pelaporan kerentanan privat aktif              | Butuh pemilik repositori | Aktifkan private vulnerability reporting di pengaturan GitHub                                  |

## Melaporkan kerentanan

Laporkan kerentanan secara privat melalui fitur Report a vulnerability di tab Security repositori ini, bila fitur tersebut sudah diaktifkan pemilik repositori. Jangan membuka issue publik untuk kerentanan.
