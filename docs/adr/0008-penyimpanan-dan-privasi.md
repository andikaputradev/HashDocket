# ADR-0008: Penyimpanan dokumen, penyampaian bukti, dan privasi

- **Status:** Diusulkan

## Konteks

Bukti baru ada setelah hash PDF dihitung, sehingga tidak dapat disematkan ke PDF yang sudah ditandatangani.

## Keputusan

Platform hanya menyimpan bukti dan hash, tidak menyimpan PDF. Bukti disampaikan sebagai berkas `<docId>.hdproof.json` dan dapat diambil lewat API publik. Tidak ada data pribadi on-chain; salt per dokumen mencegah penebakan isi.

## Konsekuensi

Ekspor massal bukti untuk penerbit wajib tersedia. Penghapusan atas permintaan subjek data dilakukan dengan menghapus salt dan bukti (crypto-shredding); tafsir UU PDP atas pendekatan ini perlu opini hukum.
