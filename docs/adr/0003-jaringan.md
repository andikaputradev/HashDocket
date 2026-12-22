# ADR-0003: Jaringan utama dan multi-anchor

- **Status:** Diterima 22 Desember 2026

## Konteks

L2 rollup EVM memberi biaya rendah dengan keamanan yang mewarisi Ethereum, tetapi sequencer masih terpusat.

## Keputusan

Satu L2 menjadi jangkar utama, ditambah checkpoint harian root-of-roots ke Ethereum L1. Pilihan antara Base dan Arbitrum One diambil setelah uji biaya di testnet pada Fase 1 dengan kontrak yang identik.

## Konsekuensi

Format bukti menyimpan pengenal CAIP-2 dan mendukung lebih dari satu jangkar.
