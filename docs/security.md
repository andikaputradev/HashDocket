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
- Trigger append-only pada `audit_log` mencegah perubahan lewat aplikasi, tetapi pemilik basis data masih dapat menonaktifkannya. Untuk bukti yang lebih kuat, salin log audit secara berkala ke penyimpanan WORM atau jangkarkan hash-nya.
- Verifier web hanya mengirim PDF ke layanan validasi PAdES bila pengguna mencentang pilihan itu, dan mengabaikan laporan yang `docHash`-nya berbeda dari hash lokal. Layanan validasi membatasi ukuran badan, jumlah validasi paralel, dan tidak mencatat isi PDF atau nama penanda tangan.
- Jangkar kepercayaan PAdES dipasang operator; layanan menolak sertifikat non-CA sebagai jangkar.

## Sebelum mainnet

- Audit smart contract oleh pihak independen.
- Uji penetrasi API dan verifier web.
- Penetapan pemegang peran dan prosedur rotasi kunci.
- Pengujian kompatibilitas biaya gas di L2 terpilih.

## Melaporkan kerentanan

Laporkan kerentanan secara privat melalui fitur Report a vulnerability di tab Security repositori ini, bila fitur tersebut sudah diaktifkan pemilik repositori. Jangan membuka issue publik untuk kerentanan.
