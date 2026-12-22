# ADR-0012: Jeda aktivasi kunci penerbit

- **Status:** Diterima 22 Desember 2026

## Konteks

Governor dapat menambah kunci ke penerbit yang sudah ada. Tanpa jeda, governor yang dibobol dapat langsung menambah kunci miliknya lalu menerbitkan dokumen palsu atas nama penerbit asli, dan penerbit tidak punya kesempatan menolak kunci itu sebelum dipakai.

## Keputusan

- `IssuerRegistry` menerima `keyActivationDelay` di konstruktor, paling lama 30 hari. Kunci yang ditambahkan berlaku mulai `block.timestamp + keyActivationDelay`, dan kunci yang dipensiunkan berhenti berlaku pada `block.timestamp + keyActivationDelay`.
- Skrip deploy memakai 12 jam secara bawaan dan menolak jeda di bawah 1 jam di luar chain lokal.
- Selama kunci belum berlaku, kunci lain milik penerbit yang sama dan sedang aktif dapat menolaknya dengan tanda tangan EIP-712 `KeyRejection(bytes32 issuerId,address signer,uint64 validFrom)`. Siapa pun boleh mengirim transaksinya. Kunci yang ditolak dicatat bocor sejak `validFrom`, sehingga tidak pernah berlaku.
- Pensiun kunci ikut tertunda agar governor yang dibobol tidak dapat menonaktifkan kunci asli lebih dulu untuk mencegah penolakan.
- Worker layanan penerbitan memantau event `KeyAdded` dan mencatat kunci yang tidak sesuai penanda tangan saat ini atau daftar kunci yang diharapkan sebagai `issuer.unexpected_key_added` di log audit.

## Konsekuensi

- Rotasi kunci terjadwal butuh waktu minimal satu jeda: kunci baru belum dapat dipakai sampai jedanya berlalu, dan kunci lama tetap berlaku sampai jeda pensiunnya berakhir.
- Kunci pertama penerbit baru tidak memiliki kunci lain yang dapat menolaknya; perlindungannya tetap pemantauan dan guardian.
- Penolakan bergantung pada penerbit atau operator yang memantau. Jeda tanpa pemantauan hanya menunda serangan.
- Guardian tetap dapat menandai kunci tertunda sebagai bocor dengan `markCompromised`.
