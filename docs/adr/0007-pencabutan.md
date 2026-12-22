# ADR-0007: Mekanisme pencabutan

- **Status:** Diusulkan

## Konteks

Pencabutan harus dapat dibaca siapa pun dan tidak boleh disembunyikan operator.

## Keputusan

`RevocationRegistry` menyimpan pencabutan per pasangan `(issuerId, leaf)`. Pencabutan alasan 1 sampai 3 ditandatangani kunci penerbit (EIP-712) dan boleh dikirim siapa pun. Alasan 4 (kunci dikompromikan) hanya oleh peran guardian. Pencabutan tidak dapat dibatalkan.

## Konsekuensi

Penerbit lain tidak dapat memblokir pencabutan. Jalur Verifiable Credentials memakai Bitstring Status List v1.0 yang hash-nya dapat dijangkarkan lewat `statusListHash`.
