# Arsitektur HashDocket

HashDocket memisahkan tiga lapis kepercayaan yang diperiksa terpisah oleh verifier: identitas penerbit (`IssuerRegistry` dan sertifikat PSrE), integritas dokumen (Merkle root di `AnchorRegistry`), dan status dokumen (`RevocationRegistry`).

## Komponen

| Komponen               | Lokasi                  | Peran                                                                                  |
| ---------------------- | ----------------------- | -------------------------------------------------------------------------------------- |
| Kontrak registry       | `contracts/src`         | Menyimpan super root, kunci penerbit beserta riwayatnya, dan pencabutan                |
| Pustaka format bukti   | `packages/proof-format` | Hashing, Merkle, EIP-712, skema bukti, perakitan batch, dan algoritma verifikasi       |
| API bukti              | `apps/api`              | Menyajikan berkas bukti berdasarkan `docId` atau `docHash` dari PostgreSQL             |
| Verifier web           | `apps/verifier-web`     | Halaman statis yang menghitung SHA-256 di peramban dan membaca rantai lewat kuorum RPC |
| Spesifikasi dan vektor | `spec`                  | Spesifikasi normatif dan vektor uji yang dipakai test TypeScript dan Solidity          |

## Alur penerbitan

1. Penerbit membuat `docId` acak, mencetak QR `/d/<docId>`, lalu menandatangani PDF dengan PAdES lewat PSrE.
2. Layanan penerbitan menghitung `docHash`, membangkitkan `salt`, dan membentuk leaf (`buildIssuerBatch`).
3. Penerbit menandatangani `IssuerBatch` (EIP-712) dengan kunci di KMS atau HSM.
4. Relayer menggabungkan batch banyak penerbit (`buildSuperBatch`) dan memanggil `AnchorRegistry.anchor`.
5. Bukti per dokumen dirakit (`assembleProofs`), disimpan di API, dan dikirim ke penerbit serta pemegang sebagai `<docId>.hdproof.json`.

## Alur verifikasi

1. Verifikator membuka QR atau halaman verifikasi dan memilih PDF; hash dihitung di peramban.
2. Bukti diambil dari berkas pendamping atau API.
3. `verifyDocument` memeriksa Merkle, tanda tangan penerbit, jangkar on-chain, status kunci pada waktu jangkar, dan pencabutan.
4. Pembacaan rantai lewat `ViemChainReader` mensyaratkan sejumlah RPC independen memberi jawaban yang sama.

## Peran kontrak

| Kontrak              | Peran           | Pemegang yang disarankan                    |
| -------------------- | --------------- | ------------------------------------------- |
| Semua                | Admin default   | Safe multisig, dengan jeda pengalihan admin |
| `IssuerRegistry`     | `GOVERNOR_ROLE` | Timelock di atas multisig tata kelola       |
| `IssuerRegistry`     | `GUARDIAN_ROLE` | Multisig respons insiden                    |
| `AnchorRegistry`     | `RELAYER_ROLE`  | Kunci relayer di KMS dengan saldo terbatas  |
| `AnchorRegistry`     | `PAUSER_ROLE`   | Multisig respons insiden                    |
| `RevocationRegistry` | `GUARDIAN_ROLE` | Multisig respons insiden                    |

## Belum termasuk di fondasi ini

- Layanan penerbitan dan worker batching yang memanggil KMS dan relayer. Pustaka `proof-format` sudah menyediakan fungsi pembentuk batch dan bukti untuk layanan tersebut.
- Validasi PAdES. Verifier web saat ini menghasilkan `ANCHOR_VALID`, artinya integritas dan penerbit terverifikasi tetapi tanda tangan elektronik belum diperiksa. Rencananya, validasi PAdES dijalankan oleh layanan Java berbasis pustaka DSS.
- Skrip deployment. Kontrak belum di-deploy ke jaringan mana pun.
- Dashboard penerbit.
