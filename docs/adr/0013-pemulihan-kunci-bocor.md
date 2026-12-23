# ADR-0013: Pemulihan setelah kunci penerbit bocor

- **Status:** Diterima 23 Desember 2026

## Konteks

Audit internal 23 Desember 2026 menemukan tiga celah pada pemulihan insiden kunci. Pertama, kunci penerbit yang bocor dapat mencabut dokumen sah sebelum guardian menandainya, dan verifier tetap menampilkan dokumen itu sebagai dicabut. Kedua, `markCompromised` hanya dapat dipanggil sekali, sehingga waktu bocor tidak dapat diperbaiki bila forensik kemudian menemukan waktu yang lebih awal. Ketiga, governor dapat menambah kunci ke penerbit yang sedang ditangguhkan.

## Keputusan

- Verifier membaca alamat `revoker` dari `revocationOf` dan memeriksa `keyStatusAt(issuerId, revoker, revokedAt)`. Bila hasilnya Compromised, kode hasilnya `REVOCATION_DISPUTED`. Pencabutan oleh guardian tetap `REVOKED`, karena alamat guardian bukan kunci penerbit.
- `markCompromised` dapat dipanggil lagi untuk kunci yang sudah ditandai, asalkan waktu barunya lebih awal dari `compromisedAt` yang tersimpan. Waktu yang sama atau lebih lambat ditolak dengan `KeyAlreadyCompromised`.
- `addKey` menolak penerbit yang tidak berstatus Active dengan `IssuerNotActive`. Rotasi kunci untuk penerbit yang ditangguhkan dilakukan setelah statusnya dikembalikan ke Active.
- Parameter `keyStatusAt` diganti dari `at` menjadi `timestamp`, karena `at` akan menjadi kata kunci Solidity.

## Konsekuensi

- Kontrak tidak menyediakan pembatalan pencabutan. Pencabutan sah yang dibuat setelah waktu bocor juga tampil disengketakan, dan pemegang dokumen diarahkan mengonfirmasi ke penerbit.
- Guardian mendapat satu kemampuan tambahan: memajukan waktu bocor. Kemampuan ini hanya mempersempit masa berlaku kunci, tidak pernah memperluasnya.
- Penerbit yang ditangguhkan tidak dapat diberi kunci darurat tanpa diaktifkan lebih dulu, sehingga langkah itu tercatat sebagai perubahan status yang terlihat di event.
