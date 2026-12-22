# ADR-0010: Kontrak tanpa proxy

- **Status:** Diusulkan

## Konteks

Kontrak hanya menyimpan data append-only.

## Keputusan

Kontrak tidak dapat di-upgrade. Perubahan logika berarti deploy versi baru; bukti menyimpan alamat kontrak. `AnchorRegistry` dapat di-pause untuk menghentikan jangkar baru tanpa mengubah data lama.

## Konsekuensi

Tidak ada risiko slot penyimpanan atau inisialisasi proxy. Migrasi versi perlu didokumentasikan untuk verifier.
