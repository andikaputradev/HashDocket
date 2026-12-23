# Spesifikasi format bukti HashDocket v0

Versi: `hashdocket-proof/0.1.0`. Status: draf. Kata **wajib** dan **boleh** dipakai dalam arti normatif.

Spesifikasi ini dipublikasikan agar pihak ketiga dapat membangun verifier sendiri tanpa bergantung pada layanan HashDocket. Implementasi acuan ada di `packages/proof-format`, dan vektor uji ada di `spec/vectors/v0.json`.

## Encoding

- Nilai byte ditulis heksadesimal huruf kecil dengan awalan `0x` di JSON.
- `docId` di URL ditulis base64url tanpa padding (22 karakter untuk 16 byte).
- `abi.encode` mengikuti aturan ABI Solidity: setiap field 32 byte, `bytes16` rata kiri dengan nol di kanan, `uint` rata kanan.
- Pengenal rantai memakai format CAIP-2 `eip155:<chainId>`.
- Metadata dikanonikalisasi dengan kunci objek diurutkan menurut unit kode UTF-16, tanpa spasi, dan angka serta string diserialisasi seperti `JSON.stringify`. Untuk metadata berisi string, bilangan bulat, boolean, null, larik, dan objek, hasilnya diharapkan sama dengan RFC 8785 (JCS).

## Konstanta

| Nama           | Definisi                                                                                            |
| -------------- | --------------------------------------------------------------------------------------------------- |
| `LEAF_TAG`     | `keccak256("hashdocket.leaf.v0")`                                                                   |
| `SUPER_TAG`    | `keccak256("hashdocket.super.v0")`                                                                  |
| `AUDIT_TAG`    | `keccak256("hashdocket.audit.v0")`                                                                  |
| Domain EIP-712 | `{name: "HashDocket", version: "0"}`, tanpa `chainId` dan `verifyingContract`                       |
| `IssuerBatch`  | `IssuerBatch(bytes32 issuerId,bytes32 issuerRoot,uint64 batchSeq,uint32 leafCount,uint64 issuedAt)` |
| `Revocation`   | `Revocation(bytes32 issuerId,bytes32 leaf,uint8 reason)`                                            |
| `KeyRejection` | `KeyRejection(bytes32 issuerId,address signer,uint64 validFrom)`                                    |

Nilai heksadesimal setiap konstanta tercantum di `spec/vectors/v0.json` bagian `constants`.

## Pembentukan nilai

1. `issuerId = keccak256(utf8(DID penerbit))`.
2. `docId` = 16 byte acak dari CSPRNG, dibuat sebelum QR dicetak ke PDF.
3. `docHash = sha256(seluruh byte PDF final yang sudah ditandatangani)`.
4. `salt` = 32 byte acak dari CSPRNG, unik per dokumen.
5. `metaHash = sha256(utf8(kanonikal(meta)))`. Metadata **wajib** bebas data pribadi.
6. `leaf = keccak256(keccak256(abi.encode(LEAF_TAG, issuerId, docId, docHash, salt, metaHash)))`.
7. `issuerRoot`: urutkan leaf satu batch secara naik sebagai bilangan 256 bit, pasangkan elemen bertetangga dengan `hashPair(a, b) = keccak256(min(a, b) || max(a, b))`, elemen terakhir pada level ganjil naik tanpa diubah, ulangi sampai tersisa satu nilai. Leaf ganda ditolak.
8. Penerbit menandatangani pesan EIP-712 `IssuerBatch` dengan kunci secp256k1 yang terdaftar di `IssuerRegistry`.
9. `superLeaf = keccak256(keccak256(abi.encode(SUPER_TAG, issuerId, issuerRoot, batchSeq)))`.
10. `superRoot` dibentuk dari seluruh `superLeaf` dengan algoritma langkah 7, lalu dikirim ke `AnchorRegistry.anchor`.

Super tree boleh memuat leaf checkpoint log audit di samping `superLeaf` (lihat bagian berikut). Leaf tersebut tidak memengaruhi verifikasi dokumen karena path dari `superLeaf` tetap mengarah ke `superRoot` yang sama.

Node internal pada langkah 7 kompatibel dengan `MerkleProof.verify` OpenZeppelin, dan kompatibilitas ini diuji di `contracts/test/Vectors.t.sol`.

## Jeda aktivasi dan penolakan kunci

Kunci yang ditambahkan ke `IssuerRegistry` baru berlaku pada `validFrom = waktu penambahan + keyActivationDelay`, dan kunci yang dipensiunkan berhenti berlaku pada `waktu pensiun + keyActivationDelay`. Selama `block.timestamp < validFrom`, kunci aktif lain milik penerbit yang sama dapat menandatangani pesan EIP-712 `KeyRejection` dengan domain yang sama seperti `IssuerBatch`. `validFrom` ikut ditandatangani sehingga penolakan terikat pada satu penambahan kunci tertentu. Setelah ditolak, `compromisedAt = validFrom`, sehingga `keyStatusAt` tidak pernah mengembalikan Active untuk kunci itu. Contoh ada di `spec/vectors/v0.json` bagian `keyRejection`.

## Checkpoint log audit

Layanan penerbitan menyimpan log audit per penerbit sebagai rantai hash, lalu menjangkarkan kepala rantai secara berkala.

1. Setiap entri memiliki `seq` mulai dari 1, `prevHash` (32 byte nol untuk entri pertama), dan `payload`.
2. `payload = kanonikal({v: 0, issuerId, seq, actorKind, staffId, action, docId, details, at})`, dengan `docId` dan `staffId` bernilai `null` bila tidak ada.
3. `rowHash = sha256(prevHash || utf8(payload))`, dengan `prevHash` sebagai 32 byte mentah.
4. Checkpoint pada entri ke-`seq` memakai `auditLeaf = keccak256(keccak256(abi.encode(AUDIT_TAG, issuerId, rowHash, uint64 seq)))`.
5. `auditLeaf` dimasukkan ke super tree batch berikutnya. Bukti checkpoint menyimpan `caip2`, alamat kontrak, `batchId`, hash transaksi, nomor blok, `superRoot`, dan path dari `auditLeaf`.

Pemeriksa menghitung ulang rantai dari awal, mencocokkan `rowHash` entri ke-`seq` dengan `headHash` checkpoint, lalu memeriksa path terhadap `AnchorRegistry`. Tag berbeda membuat `auditLeaf`, `superLeaf`, dan leaf dokumen tidak dapat saling ditukar. Contoh lengkap ada di `spec/vectors/v0.json` bagian `audit`.

## Berkas bukti

Bukti disampaikan sebagai berkas pendamping `<docId>.hdproof.json` dan dapat diambil dari `GET /v0/proofs/{docId}` atau `GET /v0/proofs/by-hash/{docHash}`. Bukti **tidak** disematkan ke PDF, karena perubahan byte setelah penandatanganan mengubah `docHash` dan merusak tanda tangan PAdES.

| Field              | Tipe        | Isi                                                                       |
| ------------------ | ----------- | ------------------------------------------------------------------------- |
| `spec`             | string      | `hashdocket-proof/0.1.0`                                                  |
| `doc.docId`        | hex 16 byte | Pengenal dokumen, sama dengan isi QR                                      |
| `doc.docHash`      | hex 32 byte | SHA-256 PDF final                                                         |
| `doc.salt`         | hex 32 byte | Salt dokumen                                                              |
| `doc.meta`         | objek       | Metadata non-pribadi                                                      |
| `issuer.did`       | string      | DID penerbit                                                              |
| `issuer.batchSeq`  | bilangan    | Nomor urut batch penerbit, mulai dari 1                                   |
| `issuer.leafCount` | bilangan    | Jumlah leaf dalam batch                                                   |
| `issuer.issuedAt`  | bilangan    | Waktu batch ditandatangani, detik Unix                                    |
| `issuer.root`      | hex 32 byte | `issuerRoot`                                                              |
| `issuer.path`      | larik hex   | Saudara Merkle dari leaf ke `issuerRoot`, urut dari bawah                 |
| `issuer.signer`    | alamat EVM  | Alamat kunci penandatangan                                                |
| `issuer.signature` | hex 65 byte | Tanda tangan EIP-712 `r                                                   |     | s   |     | v`  |
| `anchor.superRoot` | hex 32 byte | Root yang dijangkarkan                                                    |
| `anchor.path`      | larik hex   | Saudara Merkle dari `superLeaf` ke `superRoot`                            |
| `anchor.chains`    | larik objek | `caip2`, `contract`, `batchId`, serta opsional `txHash` dan `blockNumber` |
| `registries`       | larik objek | `caip2`, `issuerRegistry`, `revocationRegistry`                           |

Verifier **wajib** menolak berkas dengan versi mayor yang tidak didukung dan **boleh** mengabaikan field yang tidak dikenal.

## Algoritma verifikasi

Verifier menjalankan langkah berikut berurutan dan berhenti pada kegagalan pertama.

1. Validasi skema dan versi. Gagal: `UNSUPPORTED_PROOF`.
2. Bila berkas PDF tersedia, bandingkan SHA-256 berkas dengan `doc.docHash`. Berbeda: `MODIFIED`.
3. Bila hasil validasi PAdES tersedia dan tidak sah: `SIGNATURE_INVALID`.
4. Hitung `leaf` dan telusuri `issuer.path`. Tidak sama dengan `issuer.root`: `PROOF_INVALID`.
5. Pulihkan alamat dari `issuer.signature`. Tidak sama dengan `issuer.signer`: `PROOF_INVALID`.
6. Hitung `superLeaf` dan telusuri `anchor.path`. Tidak sama dengan `anchor.superRoot`: `PROOF_INVALID`.
7. Untuk setiap jangkar, baca `anchorOf(batchId)` dengan kuorum beberapa RPC. Root berbeda atau batch tidak ada: `NOT_ANCHORED`. Tidak ada jangkar yang terbaca: `CHAIN_UNAVAILABLE`.
8. `issuedAt` lebih dari 300 detik setelah waktu jangkar paling awal: `PROOF_INVALID`.
9. Baca `keyStatusAt(issuerId, signer, waktuJangkar)`. Dikompromikan: `KEY_COMPROMISED`. Tidak dikenal atau pensiun: `ISSUER_UNTRUSTED`. Penerbit tidak terdaftar: `ISSUER_UNTRUSTED`. Penerbit ditangguhkan atau dicabut saat ini menghasilkan peringatan, bukan penolakan.
10. Baca `revocationOf(issuerId, leaf)` di setiap registry. Bila dicabut, baca `keyStatusAt(issuerId, revoker, revokedAt)`. Compromised: `REVOCATION_DISPUTED`, karena pencabutan dibuat dengan kunci yang dinyatakan bocor. Selain itu: `REVOKED`. Bila status kunci pencabut tidak terbaca, hasilnya `REVOKED` dengan peringatan.
11. Semua lolos: `VALID` bila PAdES sah, `VALID_UNSIGNED` bila PDF tidak bertanda tangan, `ANCHOR_VALID` bila PAdES belum diperiksa.

Pencabutan disimpan per pasangan `(issuerId, leaf)`, sehingga satu penerbit tidak dapat memblokir atau memalsukan pencabutan dokumen penerbit lain.

## Batasan

- Verifikasi lewat QR tanpa berkas PDF hanya membuktikan bahwa `docId` terdaftar, bukan bahwa salinan yang dipegang sama isinya.
- Domain EIP-712 tanpa `chainId` membuat tanda tangan batch dan pencabutan berlaku di semua rantai. Pemutaran ulang ke rantai lain tidak menciptakan dokumen baru, tetapi menyalin jangkar atau pencabutan yang sudah sah.
