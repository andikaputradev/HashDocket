# ADR-0005: Konstruksi hash, leaf, dan Merkle tree

- **Status:** Diusulkan

## Konteks

Verifier peramban perlu SHA-256 dari WebCrypto, sedangkan EVM murah untuk keccak256.

## Keputusan

`docHash` memakai SHA-256. Leaf memakai keccak256 ganda dengan tag domain. Node internal memakai pasangan terurut yang kompatibel dengan `MerkleProof` OpenZeppelin. Rincian ada di `spec/proof-format-v0.md`.

## Konsekuensi

Satu byte yang berubah, termasuk akibat konversi ulang PDF, membuat verifikasi gagal dengan hasil `MODIFIED`.
