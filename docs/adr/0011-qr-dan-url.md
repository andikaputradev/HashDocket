# ADR-0011: Isi QR dan URL verifikasi

- **Status:** Diusulkan

## Konteks

QR harus kecil, mudah dipindai, dan tidak membocorkan data pribadi.

## Keputusan

QR berisi `https://<domain-verifikasi>/d/<docId>` dengan `docId` base64url 22 karakter, dicetak sebelum penandatanganan PAdES. QR tidak memuat nama, NIK, nilai, atau salt.

## Konsekuensi

Halaman verifikasi menampilkan domain did:web penerbit dari bukti dan status dari registry, bukan teks dari dokumen.
