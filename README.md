# HashDocket

Platform verifikasi keaslian dokumen (ijazah, sertifikat, kontrak, invoice, dan surat resmi) yang menggabungkan tanda tangan elektronik tersertifikasi dari PSrE Indonesia dengan jangkar Merkle root di blockchain L2 EVM. Dokumen dan data pribadi tidak pernah disimpan di blockchain.

Status: Fase 0. Kontrak belum diaudit dan belum di-deploy ke jaringan publik mana pun; baru diuji pada jaringan lokal anvil.

## Struktur repositori

```
contracts/              Foundry: AnchorRegistry, IssuerRegistry, RevocationRegistry
packages/proof-format/  Pustaka TypeScript: hashing, Merkle, EIP-712, skema dan verifikasi bukti
apps/api/               API Fastify untuk menyajikan berkas bukti dari PostgreSQL
apps/issuer/            Layanan penerbitan: API penerbit, worker batching dan anchoring, relayer, KMS
db/migrations/          Migrasi PostgreSQL bersama (dijalankan oleh apps/api)
services/pades-validator/ Layanan Java (DSS) untuk validasi tanda tangan PAdES
apps/verifier-web/      Halaman verifikasi statis (Vite)
apps/issuer-dashboard/  Dashboard penerbit statis (Vite) di atas API layanan penerbitan
spec/                   Spesifikasi format bukti v0 dan vektor uji
docs/                   Arsitektur, ADR, dan catatan keamanan
```

## Kebutuhan

- Node.js 22.12 atau lebih baru, dan pnpm 10 (versi dipin di `packageManager`)
- Foundry 1.7.1 dengan Solidity 0.8.39
- PostgreSQL 16 untuk API dan test integrasi
- Java 21 dan Maven 3.9 untuk layanan validasi PAdES
- Python 3 dengan Slither bila ingin menjalankan analisis statis lokal

## Menjalankan

```bash
git clone --recurse-submodules https://github.com/andikaputradev/HashDocket.git
cd HashDocket
pnpm install --frozen-lockfile
cp apps/verifier-web/.env.example apps/verifier-web/.env
cp apps/issuer-dashboard/.env.example apps/issuer-dashboard/.env
pnpm build
pnpm lint
pnpm typecheck
pnpm test
```

Test integrasi PostgreSQL berjalan bila `TEST_DATABASE_URL` diisi:

```bash
TEST_DATABASE_URL=postgresql://user:pass@localhost:5432/hashdocket_test pnpm --filter @hashdocket/api test
```

Kontrak:

```bash
cd contracts
forge build
forge test
FOUNDRY_PROFILE=ci forge test
slither .
```

API:

```bash
cp .env.example apps/api/.env
set -a && . apps/api/.env && set +a
pnpm --filter @hashdocket/api build
pnpm --filter @hashdocket/api migrate
pnpm --filter @hashdocket/api start
```

Deploy kontrak ke anvil lokal (tanpa biaya; hanya chain id 31337 yang diterima):

```bash
anvil &
contracts/script/deploy-local.sh
```

Alamat hasil deploy ditulis ke `contracts/deployments/31337.json` (diabaikan git). Skrip `contracts/script/deploy-testnet.sh` hanya menerima Base Sepolia, Arbitrum Sepolia, dan Sepolia, memakai keystore Foundry (`--account`), dan tidak pernah membaca kunci dari repositori. Deploy ke testnet publik membutuhkan dana gas dan belum dilakukan.

Layanan penerbitan:

```bash
cp apps/issuer/.env.example apps/issuer/.env
set -a && . apps/issuer/.env && set +a
pnpm --filter @hashdocket/issuer build
pnpm --filter @hashdocket/issuer issuer:create -- --did did:web:kampus.example --name "Kampus" --signer aws-kms --signer-ref alias/kampus-issuer
pnpm --filter @hashdocket/issuer start:api
pnpm --filter @hashdocket/issuer start:worker
```

Perintah `issuer:create` mencetak API key satu kali; yang disimpan hanya hash SHA-256-nya. API key ditujukan untuk integrasi sistem; staf memakai dashboard dengan passkey. Admin pertama dibuat dari server:

```bash
pnpm --filter @hashdocket/issuer staff:create -- --did did:web:kampus.example --name "Admin Kampus" --role admin --dashboard-url https://dashboard.kampus.example/
```

Perintah ini mencetak tautan undangan sekali pakai. Penerima membuka tautan itu, membuat passkey, lalu dapat mengundang staf lain dari dashboard. Pendaftaran penerbit dan kuncinya di `IssuerRegistry` dilakukan pemegang `GOVERNOR_ROLE` (`registerIssuer`, lalu `addKey` dengan alamat kunci KMS penerbit).

Test ujung ke ujung (anvil, kontrak, PostgreSQL, API, worker, verifikasi, pencabutan) berjalan bila `ANVIL_RPC_URL` dan `TEST_DATABASE_URL` diisi:

```bash
ANVIL_RPC_URL=http://127.0.0.1:8545 TEST_DATABASE_URL=postgresql://user:pass@localhost:5432/hashdocket_test pnpm --filter @hashdocket/issuer test
```

Layanan validasi PAdES: lihat [services/pades-validator](services/pades-validator/README.md). Bila `VITE_PADES_VALIDATOR_URL` diisi, verifier web menampilkan pilihan untuk memeriksa tanda tangan elektronik; PDF hanya dikirim ke layanan itu bila pengguna mencentang pilihan tersebut.

Dashboard penerbit untuk pengembangan (isi `ALLOWED_ORIGINS=http://localhost:5174` di `apps/issuer/.env`):

```bash
pnpm --filter @hashdocket/issuer-dashboard dev
```

Dashboard memesan nomor dokumen dan membuat kode QR, menghitung SHA-256 PDF final di peramban lalu hanya mengirim hash dan metadata, menampilkan daftar dokumen beserta statusnya, mengunduh `.hdproof.json`, mencabut dokumen setelah konfirmasi, mengelola staf, dan menampilkan riwayat audit. Staf masuk dengan passkey (WebAuthn) dengan peran admin, operator, atau pemeriksa.

Verifier web untuk pengembangan:

```bash
pnpm --filter @hashdocket/verifier-web dev
```

## Vektor uji

`spec/vectors/v0.json` dihasilkan oleh `pnpm --filter @hashdocket/proof-format run vectors` dan dipakai bersama oleh test Vitest dan Foundry. CI menolak perubahan bila berkas tersebut tidak sama dengan hasil generator. Kunci privat di berkas itu adalah kunci uji publik dan tidak boleh dipakai untuk dana apa pun.

## Dokumentasi

- [Arsitektur](docs/architecture.md)
- [ADR](docs/adr/README.md)
- [Spesifikasi format bukti v0](spec/proof-format-v0.md)
- [Catatan keamanan](docs/security.md)
- [Paket audit smart contract](docs/audit/README.md)
- [Runbook kunci dan peran](docs/operations/key-management.md)
- [Scope uji penetrasi](docs/operations/pentest-scope.md)

## Lisensi

Dirilis di bawah [Lisensi MIT](LICENSE).
