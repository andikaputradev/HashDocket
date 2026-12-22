# ADR-0009: Manajemen kunci

- **Status:** Diusulkan

## Konteks

Kebocoran kunci penerbit, relayer, atau admin berdampak tinggi.

## Keputusan

Kunci penerbit di KMS atau HSM tanpa ekspor. Kunci relayer di KMS dengan saldo terbatas. Peran admin kontrak memakai `AccessControlDefaultAdminRules` dengan jeda pengalihan, dan dipegang Safe multisig.

## Konsekuensi

`IssuerRegistry` menyimpan riwayat kunci (`validFrom`, `validUntil`, `compromisedAt`) sehingga dokumen lama tetap dapat dinilai pada waktu jangkarnya. Penambahan dan pensiun kunci melewati jeda aktivasi (ADR-0012).
