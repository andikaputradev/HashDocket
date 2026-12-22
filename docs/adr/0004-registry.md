# ADR-0004: Registry sendiri, bukan EAS

- **Status:** Diterima 22 Desember 2026

## Konteks

Ethereum Attestation Service tersedia di beberapa L2, tetapi satu attestation per dokumen mahal dan pencabutan per dokumen tetap butuh mekanisme tambahan.

## Keputusan

Tiga kontrak sendiri: `AnchorRegistry`, `IssuerRegistry`, dan `RevocationRegistry`, dengan Merkle batching.

## Konsekuensi

Kontrak wajib diaudit penuh sebelum mainnet. Kontrak dibuat kecil dan tidak menyimpan dana agar audit lebih murah.
