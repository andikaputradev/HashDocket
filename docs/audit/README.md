# Paket audit smart contract HashDocket

Dokumen ini disiapkan untuk auditor independen. Isinya scope, cara mereproduksi hasil, invarian, model ancaman, dan hal yang sudah diketahui tim. Audit belum dilakukan; paket ini bukan pengganti audit.

## Isi paket

| Berkas            | Isi                                                                                   |
| ----------------- | ------------------------------------------------------------------------------------- |
| `README.md`       | Scope, versi, cara menjalankan, hasil alat otomatis                                   |
| `invariants.md`   | Properti yang harus selalu benar dan test yang menguji setiap properti                |
| `threat-model.md` | Aktor, aset, asumsi kepercayaan, analisis STRIDE, keputusan desain yang perlu dinilai |

## Scope

Commit yang diaudit dibekukan dengan tag git sebelum paket dikirim ke auditor. Perubahan setelah tag tersebut berada di luar scope kecuali disepakati ulang.

| Berkas                                 |   nSLOC | Peran                                                                                    |
| -------------------------------------- | ------: | ---------------------------------------------------------------------------------------- |
| `contracts/src/IssuerRegistry.sol`     |     171 | Daftar penerbit, status penerbit, riwayat kunci, jeda aktivasi, penolakan kunci tertunda |
| `contracts/src/AnchorRegistry.sol`     |      65 | Penyimpanan super root batch, dapat di-pause                                             |
| `contracts/src/RevocationRegistry.sol` |      82 | Pencabutan dokumen oleh kunci penerbit atau guardian                                     |
| `contracts/src/HashDocketHashes.sol`   |      69 | Konstanta tag, digest EIP-712, fungsi leaf                                               |
| **Total**                              | **387** |                                                                                          |

nSLOC dihitung sebagai baris yang tidak kosong dan bukan komentar.

Di luar scope: `contracts/script/`, `contracts/test/`, pustaka di `contracts/lib/`, serta seluruh kode off-chain (layanan penerbitan, verifier web, validator PAdES). Kode off-chain relevan sebagai konteks karena verifikasi tanda tangan batch dilakukan di luar kontrak; lihat `threat-model.md` dan `spec/proof-format-v0.md`.

## Lingkungan build

| Komponen               | Versi                                                                                                       |
| ---------------------- | ----------------------------------------------------------------------------------------------------------- |
| Solidity               | 0.8.39, `evm_version = "cancun"`, optimizer aktif 10000 runs, `bytecode_hash = "none"`, tanpa metadata CBOR |
| Foundry                | 1.7.1                                                                                                       |
| OpenZeppelin Contracts | v5.7.0, commit `cab19933c33c2ad1d4c7a84864a3601dddfd16f3`                                                   |
| forge-std              | v1.18.0, commit `429be6ed31a005436cf769b5919680a53d3cefac`                                                  |
| Slither                | 0.11.6                                                                                                      |

Kontrak tidak memakai proxy dan tidak dapat di-upgrade (ADR-0010). Komponen OpenZeppelin yang dipakai: `AccessControlDefaultAdminRules`, `Pausable`, `MerkleProof`, `ECDSA`.

## Menjalankan

```sh
cd contracts
forge build --sizes
forge test -vvv
FOUNDRY_PROFILE=ci forge test
forge coverage --report summary --no-match-coverage "(script|test)"
slither . --config-file slither.config.json --fail-low
```

Profil `ci` menjalankan 10000 run fuzz serta 512 run invarian dengan kedalaman 128.

Eksekusi simbolik dengan [halmos](https://github.com/a16z/halmos) memeriksa properti di `contracts/test/symbolic/` untuk semua nilai input. Fungsi berawalan `check_` tidak dijalankan `forge test`.

```sh
python3 -m venv ~/.venvs/halmos && ~/.venvs/halmos/bin/pip install halmos
cd contracts
~/.venvs/halmos/bin/halmos --contract RegistriesSymbolicTest
```

## Hasil alat otomatis

Diukur lokal pada 23 Desember 2026 di commit yang memuat dokumen ini.

- `forge test` dengan profil `ci`: 71 test lolos, termasuk 14 invarian dan 5 fuzz test.
- `forge coverage`: 100% baris (139/139), pernyataan (172/172), cabang (33/33), dan fungsi (32/32) untuk empat berkas dalam scope.
- halmos 0.3.3: 12 properti terbukti, antara lain jendela status kunci, dominasi status Compromised, waktu kompromi yang hanya dapat dimajukan, sifat permanen status Revoked, penolakan kunci baru untuk penerbit Suspended, dan pembatasan peran.
- Slither dengan konfigurasi repositori: 0 hasil. Dua detektor dikecualikan (`timestamp`, `incorrect-equality`); alasannya ada di `docs/security.md`.
- Uji mutasi manual: empat bug ditanam sementara di `IssuerRegistry` (status Revoked dapat dipulihkan; status Retired mengalahkan Compromised; kunci yang ditolak masih aktif satu detik; pensiun kunci tanpa jeda). Keempatnya terdeteksi oleh test, lalu kontrak dikembalikan. Mutasi ketiga awalnya lolos karena handler invarian jarang berhasil menolak kunci; handler diperbaiki sampai mutasi itu tertangkap.

Cakupan 100% berarti setiap cabang dieksekusi, bukan berarti setiap perilaku benar. Itulah alasan audit manual tetap diperlukan.

## Perkiraan gas eksekusi

Dari `forge test --gas-report` lokal. Angka ini gas eksekusi EVM saja; biaya data L1 pada rollup L2 belum termasuk dan harus diukur di testnet L2 terpilih. Median bergantung pada input fuzz dan invarian, sehingga dapat bergeser antar-run.

| Fungsi                              | Median |   Maks |
| ----------------------------------- | -----: | -----: |
| `AnchorRegistry.anchor`             | 101161 | 138173 |
| `RevocationRegistry.revoke`         |  67203 |  84303 |
| `IssuerRegistry.registerIssuer`     |  71223 |  71223 |
| `IssuerRegistry.addKey`             |  51621 |  51621 |
| `IssuerRegistry.retireKey`          |  32143 |  32143 |
| `IssuerRegistry.markCompromised`    |  32363 |  32506 |
| `IssuerRegistry.rejectPendingKey`   |  31469 |  43213 |
| `IssuerRegistry.keyStatusAt` (view) |   3119 |   3226 |

## Yang kami minta dari auditor

1. Tinjauan manual seluruh berkas dalam scope, termasuk kecocokan digest EIP-712 dan leaf dengan `spec/proof-format-v0.md` serta vektor di `spec/vectors/v0.json`.
2. Penilaian keputusan desain di bagian akhir `threat-model.md`, terutama domain EIP-712 tanpa `chainId` dan mekanisme jeda serta penolakan kunci (ADR-0012).
3. Penilaian apakah daftar invarian di `invariants.md` lengkap, dan properti tambahan yang menurut auditor perlu diuji.
4. Laporan dengan tingkat keparahan per temuan, rekomendasi perbaikan, dan verifikasi ulang setelah perbaikan.
