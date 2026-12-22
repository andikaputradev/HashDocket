# HashDocket

Platform verifikasi keaslian dokumen (ijazah, sertifikat, kontrak, invoice, dan surat resmi) yang menggabungkan tanda tangan elektronik tersertifikasi dari PSrE Indonesia dengan jangkar Merkle root di blockchain L2 EVM. Dokumen dan data pribadi tidak pernah disimpan di blockchain.

Status: fondasi Fase 0. Kontrak belum diaudit dan belum di-deploy ke jaringan mana pun.

## Struktur repositori

```
contracts/              Foundry: AnchorRegistry, IssuerRegistry, RevocationRegistry
packages/proof-format/  Pustaka TypeScript: hashing, Merkle, EIP-712, skema dan verifikasi bukti
apps/api/               API Fastify untuk menyajikan berkas bukti dari PostgreSQL
apps/verifier-web/      Halaman verifikasi statis (Vite)
spec/                   Spesifikasi format bukti v0 dan vektor uji
docs/                   Arsitektur, ADR, dan catatan keamanan
```

## Kebutuhan

- Node.js 22.12 atau lebih baru, dan pnpm 10 (versi dipin di `packageManager`)
- Foundry 1.7.1 dengan Solidity 0.8.39
- PostgreSQL 16 untuk API dan test integrasi
- Python 3 dengan Slither bila ingin menjalankan analisis statis lokal

## Menjalankan

```bash
git clone --recurse-submodules https://github.com/andikaputradev/HashDocket.git
cd HashDocket
pnpm install --frozen-lockfile
cp apps/verifier-web/.env.example apps/verifier-web/.env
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

## Lisensi

Belum ditentukan. Sampai pemilik repositori memilih lisensi, seluruh hak cipta dilindungi.
