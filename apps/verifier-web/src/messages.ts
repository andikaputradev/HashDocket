import type { VerificationCode } from "@hashdocket/proof-format";

export type Tone = "ok" | "warn" | "bad";

export interface ResultMessage {
  readonly title: string;
  readonly body: string;
  readonly tone: Tone;
}

export const RESULT_MESSAGES: Readonly<Record<VerificationCode, ResultMessage>> = {
  VALID: {
    title: "Asli",
    body: "Dokumen diterbitkan oleh penerbit terdaftar dan tidak berubah sejak diterbitkan.",
    tone: "ok",
  },
  ANCHOR_VALID: {
    title: "Terdaftar dan utuh",
    body: "Isi dokumen cocok dengan catatan di blockchain dan penerbitnya terdaftar. Tanda tangan elektronik di PDF belum diperiksa oleh halaman ini.",
    tone: "ok",
  },
  VALID_UNSIGNED: {
    title: "Terdaftar",
    body: "Dokumen tercatat oleh penerbit terdaftar, tetapi tidak memiliki tanda tangan elektronik tersertifikasi.",
    tone: "warn",
  },
  REVOKED: {
    title: "Dicabut",
    body: "Penerbit telah mencabut dokumen ini.",
    tone: "bad",
  },
  REVOCATION_DISPUTED: {
    title: "Pencabutan disengketakan",
    body: "Dokumen ini dicabut memakai kunci penerbit yang kemudian dilaporkan bocor, sehingga pencabutannya belum tentu dilakukan penerbit. Konfirmasi status dokumen langsung kepada penerbit.",
    tone: "warn",
  },
  MODIFIED: {
    title: "Tidak cocok",
    body: "Berkas ini berbeda dari dokumen yang diterbitkan. Berkas mungkin diubah atau dikonversi ulang.",
    tone: "bad",
  },
  NOT_ANCHORED: {
    title: "Tidak terjangkar",
    body: "Bukti dokumen tidak cocok dengan catatan di blockchain.",
    tone: "bad",
  },
  PROOF_INVALID: {
    title: "Bukti rusak",
    body: "Jangan percayai dokumen ini sebelum dikonfirmasi langsung ke penerbit.",
    tone: "bad",
  },
  SIGNATURE_INVALID: {
    title: "Tanda tangan tidak sah",
    body: "Tanda tangan elektronik pada dokumen tidak sah.",
    tone: "bad",
  },
  ISSUER_UNTRUSTED: {
    title: "Penerbit tidak terverifikasi",
    body: "Penanda tangan dokumen tidak terdaftar sebagai kunci aktif penerbit pada waktu penerbitan.",
    tone: "bad",
  },
  KEY_COMPROMISED: {
    title: "Kunci penerbit dilaporkan bocor",
    body: "Konfirmasi keaslian dokumen langsung kepada penerbit.",
    tone: "bad",
  },
  CHAIN_UNAVAILABLE: {
    title: "Pemeriksaan belum bisa dilakukan",
    body: "Blockchain sedang tidak dapat dibaca. Coba lagi beberapa saat lagi.",
    tone: "warn",
  },
  UNSUPPORTED_PROOF: {
    title: "Berkas bukti tidak dikenali",
    body: "Berkas bukti rusak atau memakai versi yang belum didukung.",
    tone: "bad",
  },
};

export const NOT_FOUND_MESSAGE: ResultMessage = {
  title: "Tidak ditemukan",
  body: "Dokumen ini tidak tercatat di HashDocket.",
  tone: "bad",
};

const REASONS: Readonly<Record<number, string>> = {
  1: "dicabut oleh penerbit",
  2: "diganti dokumen baru",
  3: "diterbitkan karena kesalahan",
  4: "kunci penerbit dikompromikan",
};

export function revocationReasonText(reason: number): string {
  return REASONS[reason] ?? "alasan tidak dikenal";
}

export function formatTimestamp(seconds: bigint): string {
  return new Intl.DateTimeFormat("id-ID", {
    dateStyle: "long",
    timeStyle: "short",
    timeZone: "Asia/Jakarta",
  }).format(new Date(Number(seconds) * 1000));
}

export function issuerDomain(did: string): string | null {
  const match = /^did:web:([^:]+)/.exec(did);
  return match?.[1] === undefined ? null : decodeURIComponent(match[1]);
}

const WARNINGS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^issuer is currently suspended$/, "Penerbit saat ini sedang ditangguhkan."],
  [/^issuer registration is revoked$/, "Registrasi penerbit telah dicabut."],
  [
    /^revoker key status could not be read$/,
    "Status kunci yang mencabut dokumen tidak dapat dibaca, sehingga keabsahan pencabutan belum diperiksa.",
  ],
  [/^(\d+) anchor chain\(s\) could not be read$/, "Sebagian jaringan jangkar tidak dapat dibaca."],
  [
    /^revocation registry on .+ could not be read$/,
    "Sebagian registry pencabutan tidak dapat dibaca.",
  ],
  [
    /^signature validation was indeterminate$/,
    "Tanda tangan elektronik belum dapat dipastikan, misalnya karena status sertifikat penanda tangan tidak dapat diperiksa.",
  ],
  [
    /^signature validation service was unavailable$/,
    "Layanan pemeriksaan tanda tangan elektronik tidak dapat dihubungi, sehingga tanda tangan belum diperiksa.",
  ],
];

export function warningText(warning: string): string {
  for (const [pattern, text] of WARNINGS) if (pattern.test(warning)) return text;
  return warning;
}
