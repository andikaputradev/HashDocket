# Layanan validasi PAdES

Layanan Java kecil yang memeriksa tanda tangan elektronik PAdES pada PDF dengan pustaka [DSS](https://github.com/esig/dss) 6.5.2 dari Komisi Eropa. Hasilnya dipetakan ke nilai `signatureCheck` yang dipakai `verifyDocument` di `@hashdocket/proof-format`.

## API

`POST /v0/validate` dengan badan `application/pdf` (maksimum `MAX_BODY_BYTES`, bawaan 20 MiB) menjawab:

```json
{
  "docHash": "0x...",
  "signatureCheck": "valid",
  "validatedAt": "2026-12-22T05:24:08Z",
  "signatures": [
    {
      "id": "S-...",
      "indication": "TOTAL_PASSED",
      "format": "PAdES_BASELINE_B",
      "signedBy": "...",
      "signingTime": "..."
    }
  ]
}
```

| `signatureCheck` | Arti                                                                                                        |
| ---------------- | ----------------------------------------------------------------------------------------------------------- |
| `valid`          | Semua tanda tangan `TOTAL_PASSED` terhadap jangkar kepercayaan yang dikonfigurasi                           |
| `invalid`        | Setidaknya satu tanda tangan `TOTAL_FAILED`, misalnya isi yang ditandatangani berubah                       |
| `absent`         | PDF tidak memuat tanda tangan                                                                               |
| `indeterminate`  | Tanda tangan belum dapat dipastikan, misalnya rantai tidak tepercaya atau status sertifikat tidak diketahui |

Kode lain: `415` bila bukan `application/pdf`, `413` bila terlalu besar, `422` bila PDF tidak dapat dibaca atau terenkripsi, `503` bila semua pekerja sedang sibuk. `GET /healthz` untuk pemeriksaan kesehatan.

`docHash` adalah SHA-256 berkas yang diterima; verifier web menolak laporan bila nilainya tidak sama dengan hash yang dihitung di peramban.

## Konfigurasi

| Variabel             | Bawaan            | Keterangan                                                                                 |
| -------------------- | ----------------- | ------------------------------------------------------------------------------------------ |
| `TRUST_ANCHORS_PATH` | wajib             | Berkas PEM atau direktori berisi `.pem`, `.crt`, `.cer`; hanya sertifikat CA yang diterima |
| `ONLINE_REVOCATION`  | `true`            | Mengambil CRL, OCSP, dan sertifikat AIA dari jaringan                                      |
| `NETWORK_TIMEOUT_MS` | `10000`           | Batas waktu koneksi dan respons untuk CRL, OCSP, dan AIA                                   |
| `MAX_BODY_BYTES`     | `20971520`        | Ukuran PDF maksimum                                                                        |
| `WORKERS`            | jumlah CPU        | Validasi paralel maksimum; permintaan berlebih dijawab `503`                               |
| `ALLOWED_ORIGINS`    | kosong            | Daftar origin CORS dipisah koma, misalnya origin verifier web                              |
| `HOST`, `PORT`       | `0.0.0.0`, `8082` | Alamat dengar                                                                              |

Jangkar kepercayaan untuk PSrE Indonesia (sertifikat root CA yang menerbitkan sertifikat PSrE berinduk) disediakan operator dari sumber resmi dan diverifikasi sidik jarinya sebelum dipasang. Repositori ini tidak menyertakan sertifikat root apa pun.

Layanan tidak mencatat isi PDF maupun nama penanda tangan; log hanya memuat metode, jalur, kode status, dan durasi.

## Menjalankan

```bash
cd services/pades-validator
mvn -B verify
TRUST_ANCHORS_PATH=/etc/hashdocket/trust-anchors java -jar target/pades-validator-0.1.0.jar
```

Test membangkitkan PKI uji sendiri (root CA, sertifikat penanda tangan dengan titik distribusi CRL, CRL bersih dan CRL yang mencabut), menandatangani PDF dengan PAdES-B-B, lalu memeriksa hasil `valid`, `absent`, `invalid` (bita bertanda tangan diubah), `indeterminate` (root tidak tepercaya), tidak `valid` untuk sertifikat yang dicabut, serta penolakan masukan non-PDF. CRL disajikan dari memori sehingga test tidak memerlukan jaringan.

## Lisensi pustaka

DSS dirilis di bawah LGPL-2.1. Layanan ini memakai DSS sebagai pustaka tanpa modifikasi dan didistribusikan terpisah dari kode MIT lainnya; jar gabungan (`target/pades-validator-0.1.0.jar`) memuat DSS, sehingga distribusi jar tersebut perlu menyertakan teks LGPL-2.1 dan menyediakan cara memperoleh sumber DSS.
