# ADR-0001: Arsitektur hibrida PSrE dan blockchain

- **Status:** Diusulkan

## Konteks

Blockchain membuktikan integritas dan waktu, tetapi tidak memberi kekuatan hukum tanda tangan. PP 71/2019 Pasal 60 mengaitkan tanda tangan elektronik tersertifikasi dengan sertifikat dari PSrE Indonesia.

## Keputusan

Setiap PDF ditandatangani atau disegel PAdES lewat PSrE, lalu SHA-256 berkas final dijangkarkan ke blockchain. Hasil `VALID` mensyaratkan kedua pemeriksaan lolos.

## Konsekuensi

Biaya PSrE menjadi komponen biaya terbesar. Verifier butuh dua mesin validasi. Dokumen tanpa tanda tangan PSrE tetap dapat dijangkarkan dengan hasil `VALID_UNSIGNED`.
