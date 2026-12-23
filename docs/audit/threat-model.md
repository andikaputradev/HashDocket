# Model ancaman smart contract

## Aset

| Aset                                             | Disimpan di          | Akibat bila rusak                                                |
| ------------------------------------------------ | -------------------- | ---------------------------------------------------------------- |
| Super root batch dan waktunya                    | `AnchorRegistry`     | Dokumen sah gagal diverifikasi, atau waktu jangkar keliru        |
| Daftar penerbit dan riwayat kunci                | `IssuerRegistry`     | Dokumen palsu tampak sah atas nama penerbit asli                 |
| Catatan pencabutan                               | `RevocationRegistry` | Dokumen yang dicabut tampak sah, atau dokumen sah tampak dicabut |
| Peran admin, governor, guardian, relayer, pauser | Ketiga kontrak       | Penyerang mendapat salah satu kemampuan di atas                  |

Kontrak tidak menyimpan dana dan tidak menyimpan data pribadi. Isi dokumen, nama pemegang, dan salt tidak pernah dikirim ke rantai.

## Aktor dan asumsi kepercayaan

| Aktor                        | Kemampuan on-chain                                                                                                 | Asumsi                                                                                                                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Admin (`DEFAULT_ADMIN_ROLE`) | Memberi dan mencabut peran, membatalkan pause                                                                      | Dipegang Safe multisig (ADR-0009); pengalihan admin melewati jeda minimal 1 hari di luar chain lokal                                                      |
| Governor                     | Mendaftarkan penerbit, mengubah status, menambah dan memensiunkan kunci (keduanya berlaku setelah jeda)            | Dipercaya untuk identitas penerbit; penambahan kunci ke penerbit yang sudah ada dapat ditolak penerbit selama jeda; dipegang multisig terpisah dari admin |
| Guardian                     | Menandai kunci bocor dengan waktu mulai, mencabut leaf apa pun dengan alasan 1 sampai 4                            | Dipercaya untuk tindakan darurat; dipegang multisig dengan ambang lebih rendah agar cepat                                                                 |
| Relayer                      | Menjangkarkan super root                                                                                           | Dipercaya untuk ketersediaan saja, tidak untuk kebenaran isi root                                                                                         |
| Pauser                       | Menghentikan jangkar baru                                                                                          | Dipercaya untuk ketersediaan saja                                                                                                                         |
| Kunci penerbit               | Menandatangani batch (diperiksa off-chain), pencabutan, dan penolakan kunci tertunda (keduanya diperiksa on-chain) | Disimpan di KMS atau HSM tanpa ekspor                                                                                                                     |
| Siapa pun                    | Mengirim pencabutan yang sudah ditandatangani penerbit, membaca semua data                                         | Tidak dipercaya                                                                                                                                           |
| Sequencer L2                 | Menentukan urutan transaksi dan `block.timestamp`                                                                  | Dapat menunda atau menyensor sementara; tidak dapat memalsukan tanda tangan                                                                               |

Verifikasi keaslian dokumen terjadi di verifier off-chain: verifier memeriksa tanda tangan EIP-712 `IssuerBatch`, lalu menanyakan `keyStatusAt(issuerId, signer, waktuJangkar)` dan `isRevoked`. Kontrak sengaja tidak memverifikasi tanda tangan batch saat `anchor`, sehingga satu super root dapat memuat batch banyak penerbit.

## STRIDE

| Kategori               | Ancaman                                                     | Kontrol                                                                          | Risiko sisa                                                                                                                   |
| ---------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Spoofing               | Pihak luar mengaku sebagai penerbit dan menerbitkan dokumen | Tanda tangan batch dari kunci yang terdaftar dan aktif pada waktu jangkar        | Governor yang dibobol dapat menambah kunci ke penerbit asli; kunci itu baru berlaku setelah jeda dan dapat ditolak (lihat D2) |
| Spoofing               | Relayer dibobol menjangkarkan root berisi batch palsu       | Batch tanpa tanda tangan kunci penerbit yang sah ditolak verifier                | Tidak ada pemalsuan; hanya pemborosan ruang dan biaya                                                                         |
| Tampering              | Data jangkar atau pencabutan diubah                         | Tidak ada fungsi ubah atau hapus; kontrak tanpa proxy                            | Peluncuran versi kontrak baru harus diumumkan ke verifier                                                                     |
| Tampering              | Tanda tangan pencabutan diubah atau malleable               | `ECDSA.recover` menolak `s` tinggi; digest mengikat `issuerId`, `leaf`, `reason` | Lihat D1 tentang replay lintas deployment                                                                                     |
| Repudiation            | Penerbit menyangkal pernah mencabut                         | Event `Revoked` dan catatan `revoker` permanen                                   | Tidak ada                                                                                                                     |
| Information disclosure | Data pribadi bocor dari rantai                              | Hanya hash dan leaf ber-salt yang dicatat                                        | Leaf dapat dikaitkan dengan dokumen hanya oleh pemegang bukti                                                                 |
| Denial of service      | Pauser menghentikan jangkar                                 | Hanya admin yang dapat membatalkan pause                                         | Penerbitan tertunda sampai admin bertindak                                                                                    |
| Denial of service      | Relayer kehabisan dana atau sequencer menyensor             | Layanan penerbitan menahan batch dan mencoba ulang                               | Penerbitan tertunda; dokumen lama tetap dapat diverifikasi                                                                    |
| Elevation of privilege | Kunci admin dicuri                                          | Jeda pengalihan admin; multisig                                                  | Peran lain dapat diberikan langsung oleh admin tanpa jeda (perilaku standar `AccessControl`)                                  |

## Keputusan desain yang perlu dinilai auditor

**D1. Domain EIP-712 tanpa `chainId` dan `verifyingContract`.** ADR-0006 memilih ini agar satu tanda tangan batch berlaku untuk jangkar di beberapa rantai. Konsekuensinya, tanda tangan pencabutan yang dikirim ke satu `RevocationRegistry` dapat dikirim ulang oleh siapa pun ke deployment lain (rantai lain atau versi kontrak berikutnya) selama kunci yang sama aktif di sana. Pencabutan itu memang dimaksudkan berlaku untuk dokumen yang sama, sehingga kami menilai ini sesuai harapan, tetapi kami meminta auditor menilai apakah ada skenario yang merugikan, misalnya deployment uji yang berbagi `issuerId`.

**D2. Jeda aktivasi dan penolakan kunci (ADR-0012).** Governor yang dibobol tidak lagi dapat memakai kunci asing seketika. Kunci baru berlaku setelah `keyActivationDelay`, dan selama jeda itu kunci aktif lain milik penerbit dapat menolaknya. Pensiun kunci juga tertunda agar kunci asli tidak dapat dimatikan lebih dulu. Risiko sisa yang perlu dinilai:

- Kunci pertama penerbit baru tidak dapat ditolak oleh penerbit, karena belum ada kunci lain.
- Perlindungan ini hanya bekerja bila penerbit atau operator memantau event `KeyAdded` dan bertindak sebelum jeda berakhir.
- Governor yang dibobol tetap dapat mengubah status penerbit menjadi Revoked secara permanen. Ini tidak memalsukan dokumen, tetapi menghentikan penerbit itu.
- Kunci yang ditolak tercatat Compromised sejak `validFrom`-nya dan tidak dapat dipakai lagi meskipun penolakannya keliru, sehingga kunci baru harus dibuat.

**D3. Guardian berwenang luas.** Guardian dapat mencabut leaf apa pun untuk `issuerId` apa pun, termasuk yang tidak terdaftar, dan dapat menandai kunci bocor sejak waktu mana pun di masa lalu. Penandaan mundur membatalkan semua batch kunci itu sejak waktu tersebut. Ini disengaja untuk insiden, tetapi menuntut multisig dan prosedur tertulis.

**D4. Status penerbit tidak memiliki riwayat.** `IssuerRegistry` hanya menyimpan status saat ini. Verifier menampilkan peringatan bila penerbit Suspended atau Revoked, tetapi tetap menilai dokumen lama berdasarkan status kunci pada waktu jangkar. Penerbit Suspended masih dapat mencabut dokumen, tetapi tidak dapat menerima kunci baru sampai statusnya kembali Active (ADR-0013).

**D5. Waktu bergantung pada sequencer L2.** `block.timestamp` dipakai untuk waktu jangkar dan jendela kunci. Pergeseran waktu oleh sequencer tidak membuka pemalsuan, tetapi dapat menggeser batas tepat saat kunci dipensiunkan atau dikompromikan.

**D6. Kunci dipensiunkan dalam jeda yang sama dengan penambahannya** menghasilkan `validUntil <= validFrom`, sehingga kunci tidak pernah Active. Perilaku ini aman tetapi tidak ditolak secara eksplisit.

**D7. Pencabutan tidak dapat di-pause.** Hanya `AnchorRegistry` yang memiliki pause. Pencabutan sengaja selalu tersedia agar dokumen bermasalah dapat dicabut saat insiden.

**D8. Batch yang ditandatangani menjelang pensiun kunci.** Verifier menilai kunci pada waktu jangkar, bukan waktu tanda tangan. Batch yang ditandatangani sebelum `validUntil` tetapi baru dijangkarkan sesudahnya akan ditolak. Worker hanya menyegel batch bila kunci masih Active saat ini dan `KEY_GUARD_MARGIN_MINUTES` (bawaan 60) ke depan.

**D9. Pemulihan setelah kunci bocor (ADR-0013).** Guardian dapat memajukan `compromisedAt` ke waktu yang lebih awal, tetapi tidak dapat memundurkannya. Pencabutan yang dicatat kunci yang kemudian dinyatakan bocor tetap tersimpan di kontrak; verifier menampilkannya sebagai `REVOCATION_DISPUTED`, bukan `REVOKED`, sehingga pencabutan sah oleh penerbit yang terjadi setelah waktu bocor juga tampil disengketakan dan perlu dikonfirmasi ke penerbit.

## Hal yang sudah diketahui

- Dua detektor Slither dikecualikan dengan alasan tertulis di `docs/security.md`.
- `setIssuerStatus` ke status yang sama tetap berhasil dan memancarkan event; tidak mengubah keamanan.
- Biaya gas di L2 terpilih belum diukur karena membutuhkan testnet berdana.
