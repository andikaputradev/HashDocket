# Runbook kunci dan peran

Runbook ini berlaku untuk deployment publik. Di chain lokal (anvil) semua peran boleh dipegang satu akun uji.

## Pemegang peran

| Peran          | Kontrak                                | Pemegang yang disarankan                      | Ambang                                     | Kemampuan                                                                    |
| -------------- | -------------------------------------- | --------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------------- |
| Admin          | Ketiga kontrak                         | Safe multisig A                               | Mayoritas penandatangan, misalnya 3 dari 5 | Memberi dan mencabut peran, membatalkan pause, mengalihkan admin dengan jeda |
| Governor       | `IssuerRegistry`                       | Safe multisig B, berbeda penandatangan dari A | Misalnya 2 dari 3                          | Mendaftarkan penerbit, mengubah status, `addKey`, `retireKey`                |
| Guardian       | `IssuerRegistry`, `RevocationRegistry` | Safe multisig C                               | Misalnya 2 dari 4, agar cepat saat insiden | `markCompromised`, `revokeByGuardian`                                        |
| Pauser         | `AnchorRegistry`                       | Safe multisig C atau akun piket               | 1 atau 2                                   | `pause`                                                                      |
| Relayer        | `AnchorRegistry`                       | Kunci AWS KMS `ECC_SECG_P256K1`               | Tidak ada ambang                           | `anchor`                                                                     |
| Kunci penerbit | Off-chain dan `RevocationRegistry`     | Satu kunci AWS KMS per penerbit               | Tidak ada ambang                           | Menandatangani batch dan pencabutan                                          |

Penandatangan multisig memakai dompet perangkat keras. Satu orang tidak boleh menjadi penandatangan di lebih dari dua Safe. Nama pemegang dan alamat Safe dicatat di luar repositori publik.

Jeda pengalihan admin diatur lewat `HASHDOCKET_ADMIN_DELAY`; skrip deploy menolak jeda di bawah 1 hari di luar chain lokal. Nilai yang disarankan untuk mainnet adalah 2 hari. Jeda aktivasi kunci diatur lewat `HASHDOCKET_KEY_ACTIVATION_DELAY` dalam detik (bawaan 43200, yaitu 12 jam); skrip deploy menolak nilai di bawah 3600 di luar chain lokal, dan kontrak menolak nilai di atas 30 hari.

## Jeda aktivasi kunci

`IssuerRegistry` menunda setiap penambahan dan pensiun kunci selama `keyActivationDelay` (bawaan deploy 12 jam, minimal 1 jam di luar chain lokal; ADR-0012). Selama kunci baru belum berlaku, penerbit dapat menolaknya dengan kunci aktifnya sendiri. Nilai jeda tercatat di `contracts/deployments/<chainId>.json` dan dapat dibaca dengan `keyActivationDelay()`.

## Penerbit baru

1. Verifikasi identitas lembaga (KYB) dan domain did:web-nya di luar sistem. Simpan dokumennya di luar repositori dan catat hash-nya sebagai `kybHash`.
2. Buat kunci KMS penerbit dan baca alamat Ethereum-nya.
3. Governor mengusulkan transaksi `registerIssuer(issuerId, kybHash)` lalu `addKey(issuerId, alamatKunci)` di Safe. `issuerId` adalah `keccak256` dari string DID dan dapat dihitung dengan `cast keccak "<did>"`.
4. Setelah transaksi final, jalankan `pnpm issuer:create` dengan `--signer aws-kms` dan ID kunci KMS. API key penerbit tampil sekali; serahkan lewat kanal aman.
5. Undang admin staf pertama dengan `pnpm staff:create`; tautan undangan berlaku sesuai `INVITE_TTL_HOURS`.
6. Penerbitan baru berjalan setelah jeda aktivasi berlalu. Sebelum itu worker mencatat `issuer batch not sealed` dengan alasan `key_inactive`, dan dokumen tetap tertunda.

Kunci pertama penerbit tidak dapat ditolak oleh penerbit karena belum ada kunci lain. Pastikan alamat kunci di transaksi Safe sama dengan alamat KMS sebelum menandatanganinya.

## Rotasi kunci penerbit terjadwal

Urutan ini menjaga agar tidak ada batch yang ditandatangani kunci yang tidak aktif.

1. Buat kunci KMS baru dan baca alamatnya.
2. Daftarkan alamat itu sebagai kunci yang diharapkan: `pnpm issuer:expect-key --did <did> --key <alamatBaru>`. Pemantau worker lalu mencatat penambahannya sebagai `issuer.key_added_on_chain`, bukan peringatan.
3. Governor menjalankan `addKey(issuerId, alamatBaru)`. Tunggu sampai jeda aktivasi berlalu.
4. Jalankan `pnpm issuer:set-signer --did <did> --signer aws-kms --signer-ref <idKunciBaru> --rpc-url <rpc> --chain-id <id> --issuer-registry <alamat>`. Perintah ini menolak berpindah bila kunci baru belum Active on-chain, lalu mencatat `issuer.signer_changed` di log audit.
5. Pastikan worker menyegel batch berikutnya dengan kunci baru (log `issuer batch sealed`).
6. Governor menjalankan `retireKey(issuerId, alamatLama)`. Kunci lama tetap berlaku sampai jeda pensiunnya berakhir; dokumen lama tetap sah karena dinilai pada waktu jangkarnya.
7. Jadwalkan penghapusan kunci KMS lama setelah jeda pensiunnya berakhir dan tidak ada batch tertunda yang memakainya.

Worker memeriksa status penerbit dan kunci on-chain sebelum menyegel setiap batch. Batch tidak disegel bila kunci tidak Active saat ini, tidak lagi Active dalam `KEY_GUARD_MARGIN_MINUTES` ke depan (`key_expiring`), atau RPC tidak dapat dihubungi. Dokumen tetap tertunda sampai masalah diperbaiki.

## Kunci tak dikenal muncul

Dashboard penerbit menampilkan spanduk "Peringatan keamanan: kunci tak dikenal" di atas halaman untuk semua staf, lengkap dengan alamat kunci, waktu aktifnya, dan sisa waktu untuk menolak. Riwayat audit mencatat `issuer.unexpected_key_added`, dan worker menulis peringatan `unexpected key added for issuer` di log.

1. Cocokkan alamatnya dengan rencana rotasi dan transaksi Safe governor. Jangan menunggu: penolakan hanya mungkin sebelum `validFrom` yang tercantum di entri audit.
2. Bila kunci itu bukan milik penerbit, admin penerbit menekan "Tolak kunci" di spanduk dashboard, atau operator menjalankan `pnpm issuer:reject-key --did <did> --key <alamat>` di lingkungan layanan penerbitan. Keduanya menandatangani penolakan dengan kunci penerbit saat ini, mengirimnya lewat relayer, dan mencatat `issuer.key_rejected`.
3. Bila kunci itu ternyata milik lembaga (misalnya rotasi yang lupa didaftarkan dengan `issuer:expect-key`), admin menekan "Ini kunci kami". Tindakan ini dicatat sebagai `issuer.key_alert_dismissed`.
4. Bila penolakan gagal (misalnya kunci penerbit sendiri sedang tidak aktif), minta guardian menjalankan `markCompromised(issuerId, alamat, waktuSekarang)` sebelum `validFrom`.
5. Perlakukan sebagai insiden pada governor: periksa siapa yang menyetujui transaksi `addKey`, ganti penandatangan Safe yang terlibat, dan catat sesuai NIST SP 800-61.

Kunci yang sudah ditolak tidak dapat dipakai lagi. Bila penolakannya keliru, buat kunci KMS baru dan ulangi rotasi.

## Kunci penerbit bocor

1. Guardian menjalankan `markCompromised(issuerId, alamat, sejak)`. `sejak` adalah waktu paling awal yang mungkin terkena, bukan waktu laporan. Semua batch yang dijangkarkan sejak waktu itu akan ditolak verifier.
2. Lakukan rotasi seperti di atas dengan kunci baru.
3. Ambil daftar dokumen yang batch-nya dijangkarkan sejak `sejak` dari dashboard penerbit atau basis data layanan penerbitan. Penerbit menerbitkan ulang dokumen yang sah.
4. Bila ada dokumen palsu yang sudah beredar dan leaf-nya diketahui, guardian dapat menjalankan `revokeByGuardian(issuerId, leaf, 4)`.
5. Catat insiden sesuai NIST SP 800-61 dan beri tahu penerbit secara tertulis.

## Relayer bocor atau kehabisan dana

1. Pauser menjalankan `pause()` pada `AnchorRegistry` bila relayer menjangkarkan root yang tidak dikenal. Root asing tidak dapat memalsukan dokumen, tetapi menghabiskan ruang dan biaya.
2. Buat kunci KMS relayer baru dan isi saldo secukupnya.
3. Admin menjalankan `grantRole(RELAYER_ROLE, alamatBaru)` lalu `revokeRole(RELAYER_ROLE, alamatLama)`.
4. Ganti `RELAYER_KMS_KEY_ID` di layanan penerbitan dan mulai ulang worker.
5. Admin menjalankan `unpause()`.

Saldo relayer dijaga kecil dan diisi ulang terjadwal agar kebocoran kunci membatasi kerugian pada saldo itu saja.

## Penerbit dihentikan

- Sementara: governor menjalankan `setIssuerStatus(issuerId, 2)` (Suspended). Verifier menampilkan peringatan, dokumen lama tetap dinilai, dan penerbit masih dapat mencabut dokumen.
- Permanen: governor menjalankan `setIssuerStatus(issuerId, 3)` (Revoked). Status ini tidak dapat dibatalkan dan penerbit tidak dapat menerima kunci baru.
- Di layanan penerbitan, nonaktifkan penerbit dan semua staf agar API key dan sesi tidak dapat dipakai.

## Pengalihan admin

1. Admin saat ini memanggil `beginDefaultAdminTransfer(alamatBaru)` di setiap kontrak.
2. Tunggu jeda admin berlalu.
3. Admin baru memanggil `acceptDefaultAdminTransfer()` di setiap kontrak.
4. Periksa `defaultAdmin()` di ketiga kontrak.

Bila pengalihan dimulai tanpa izin, admin yang sah membatalkannya dengan `cancelDefaultAdminTransfer()` sebelum jeda berakhir.

## Log audit layanan penerbitan

Setiap entri log audit terhubung ke entri sebelumnya lewat hash SHA-256. Worker membuat checkpoint kepala rantai setiap `AUDIT_CHECKPOINT_MINUTES` dan menjangkarkannya bersama super batch berikutnya. Endpoint `GET /v0/audit/verify` (peran admin) memeriksa rantai dan setiap checkpoint terhadap `AnchorRegistry`. Hasil `head_mismatch` berarti riwayat log ditulis ulang setelah dijangkarkan; perlakukan sebagai insiden.

## Pemantauan dan notifikasi

Worker memindai event ketiga kontrak setiap siklus, `MONITOR_LAG_BLOCKS` blok di belakang blok terbaru (bawaan 12) agar reorganisasi dan pencatatan layanan sendiri sempat selesai. Setiap event disimpan di tabel `monitor_events` lebih dulu, lalu dikirim ke webhook. Event yang gagal terkirim tidak hilang: worker mencoba ulang dengan jeda 30 detik, 60 detik, dan seterusnya sampai paling lama 1 jam, sebanyak 10 kali, lalu menandainya `failed`.

| Tingkat    | Event                                                                                                                                                                                                                                                                      |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Kritis     | `RoleGranted`, `RoleRevoked`, `RoleAdminChanged`, `DefaultAdminTransferScheduled`, `DefaultAdminDelayChangeScheduled`, `Paused`, `KeyCompromised`, `KeyRejected`, status penerbit menjadi Revoked, `Anchored` dengan root yang tidak dibuat layanan ini, saldo relayer nol |
| Peringatan | `KeyAdded`, `KeyRetired`, status penerbit menjadi Suspended, `Unpaused`, pembatalan pengalihan admin atau perubahan jedanya, pencabutan oleh guardian atau di luar layanan ini, saldo relayer di bawah `RELAYER_MIN_BALANCE_WEI` (bawaan 0,01 ETH)                         |
| Info       | `IssuerRegistered`, status penerbit menjadi Active, `Anchored` dan `Revoked` yang dibuat layanan ini, saldo relayer pulih                                                                                                                                                  |

Event di bawah `MONITOR_MIN_SEVERITY` (bawaan `warning`) disimpan sebagai `skipped` dan tidak dikirim. Pemberitahuan saldo pulih selalu dikirim agar penerima tahu peringatan sebelumnya sudah selesai.

### Konfigurasi

- `MONITOR_WEBHOOK_URL`: alamat penerima. Wajib `https` di produksi. Tanpa nilai ini event tetap tercatat dan muncul di log worker, tetapi tidak dikirim ke mana pun.
- `MONITOR_WEBHOOK_SECRET`: rahasia penanda tangan, minimal 32 karakter, disimpan di pengelola rahasia dan tidak pernah di repositori.
- `MONITOR_WEBHOOK_FORMAT`: `json` (bawaan) atau `slack` untuk incoming webhook Slack.
- `MONITOR_START_BLOCK`: isi dengan blok deploy kontrak bila riwayat sejak deploy perlu dipindai. Tanpa nilai ini pemindaian dimulai dari blok saat worker pertama kali berjalan.

### Menerima webhook

Setiap permintaan `POST` membawa header `x-hashdocket-event-id`, `x-hashdocket-timestamp` (detik Unix), dan `x-hashdocket-signature` berisi `sha256=` diikuti HMAC-SHA256 heksadesimal atas `timestamp + "." + body` dengan rahasia di atas. Penerima wajib:

1. Menghitung ulang HMAC dan membandingkannya dengan perbandingan waktu konstan.
2. Menolak permintaan dengan timestamp yang berselisih lebih dari 5 menit dari jam penerima.
3. Mengabaikan `x-hashdocket-event-id` yang sudah pernah diterima, karena pengiriman bisa berulang setelah gangguan jaringan.

Format `json` berisi `id`, `severity`, `event`, `chain`, `contract`, `contractName`, `blockNumber`, `logIndex`, `txHash`, `summary`, `details`, dan `detectedAt`. Isinya hanya data publik dari blockchain.

### Saat notifikasi kritis datang

- `RoleGranted`, `RoleRevoked`, atau `DefaultAdminTransferScheduled` yang tidak direncanakan: anggap kunci admin atau Safe dibobol. Admin yang sah membatalkan pengalihan dengan `cancelDefaultAdminTransfer()` dan mencabut peran yang tidak sah.
- `Anchored` dengan root asing: kunci relayer dibobol. Ikuti bagian relayer bocor di atas.
- `Paused` yang tidak direncanakan: periksa pemegang peran pauser, lalu admin memutuskan `unpause()`.
- `KeyRejected` atau `KeyCompromised`: periksa siapa yang menambahkan kunci itu dan ikuti bagian kunci bocor.

## Pemantauan yang wajib aktif

- Entri audit `issuer.unexpected_key_added`, dengan notifikasi ke pemilik penerbit dan operator yang sedang piket.
- Webhook pemantau kontrak (`MONITOR_WEBHOOK_URL`) yang diteruskan ke operator yang sedang piket, untuk semua event kritis dan peringatan di tabel di atas.
- Baris `monitor_events` dengan `delivery = 'failed'`, yang berarti notifikasi tidak pernah sampai.
- Log worker `issuer batch not sealed` dan hasil `GET /v0/audit/verify` yang tidak `ok`.
