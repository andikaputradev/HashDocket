# ADR-0006: Atribusi penerbit lewat EIP-712

- **Status:** Diusulkan

## Konteks

Relayer platform mengirim satu transaksi untuk banyak penerbit, sehingga keabsahan tidak boleh bergantung pada relayer.

## Keputusan

Penerbit menandatangani `IssuerBatch` dengan kunci secp256k1 miliknya. Kontrak hanya menyimpan super root; verifier memeriksa tanda tangan terhadap `IssuerRegistry` pada waktu jangkar. Domain EIP-712 tanpa `chainId` agar satu tanda tangan berlaku untuk multi-anchor.

## Konsekuensi

Relayer tidak dapat memalsukan dokumen. `batchSeq` wajib naik ketat per penerbit.
