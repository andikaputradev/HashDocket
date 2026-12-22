import type { DocStatus, DocType, RevokeReason, StaffRole } from "./api";
import { ApiError } from "./api";

export const STATUS_LABELS: Readonly<Record<DocStatus, string>> = {
  reserved: "Menunggu PDF final",
  pending: "Menunggu batch",
  batched: "Menunggu jangkar",
  anchored: "Terjangkar",
  revoked: "Dicabut",
};

export const DOC_TYPE_LABELS: Readonly<Record<DocType, string>> = {
  ijazah: "Ijazah",
  sertifikat: "Sertifikat",
  transkrip: "Transkrip",
  kontrak: "Kontrak",
  invoice: "Invoice",
  surat: "Surat resmi",
};

export const REVOKE_REASONS: Readonly<Record<RevokeReason, string>> = {
  1: "Dicabut oleh penerbit",
  2: "Diganti dokumen baru",
  3: "Diterbitkan karena kekeliruan",
};

export const ROLE_LABELS: Readonly<Record<StaffRole, string>> = {
  admin: "Admin",
  operator: "Operator",
  viewer: "Pemeriksa",
};

export const ACTION_LABELS: Readonly<Record<string, string>> = {
  "document.reserved": "Memesan nomor dokumen",
  "document.finalized": "Mendaftarkan PDF final",
  "document.revoked": "Mencabut dokumen",
  "staff.invited": "Mengundang staf",
  "staff.deactivated": "Menonaktifkan staf",
  "staff.passkey_registered": "Mendaftarkan passkey",
  "staff.login": "Masuk",
  "staff.logout": "Keluar",
  "issuer.signer_changed": "Mengganti kunci penanda tangan",
  "issuer.key_expected": "Mendaftarkan kunci yang akan ditambahkan",
  "issuer.key_added_on_chain": "Kunci baru tercatat di blockchain",
  "issuer.unexpected_key_added": "Kunci tak dikenal ditambahkan ke penerbit ini",
  "issuer.key_rejected": "Menolak kunci yang belum aktif",
};

export function actorText(
  kind: "staff" | "api_key" | "cli" | "system",
  name: string | null,
): string {
  if (kind === "staff") return name ?? "Staf";
  if (kind === "system") return "Pemantau sistem";
  return kind === "api_key" ? "Integrasi API key" : "Operator server (CLI)";
}

const ERROR_TEXT: Readonly<Record<string, string>> = {
  unauthorized: "Sesi Anda sudah berakhir. Silakan masuk lagi.",
  forbidden: "Peran Anda tidak mengizinkan tindakan ini.",
  origin_not_allowed: "Permintaan ditolak karena asal halaman tidak diizinkan.",
  passkey_cancelled: "Passkey dibatalkan atau tidak tersedia di perangkat ini.",
  passkey_rejected: "Passkey tidak dikenali atau akun staf sudah dinonaktifkan.",
  challenge_invalid: "Permintaan masuk sudah kedaluwarsa. Silakan coba lagi.",
  invite_not_found: "Undangan tidak berlaku, sudah dipakai, atau kedaluwarsa.",
  cannot_deactivate_self: "Anda tidak dapat menonaktifkan akun sendiri.",
  network_error: "Layanan penerbitan tidak dapat dihubungi.",
  rate_limited: "Terlalu banyak permintaan. Coba lagi sebentar lagi.",
  duplicate_document: "PDF dengan hash yang sama sudah pernah didaftarkan.",
  already_finalized: "Dokumen ini sudah didaftarkan sebelumnya.",
  not_found: "Dokumen tidak ditemukan.",
  not_anchored: "Dokumen hanya dapat dicabut setelah terjangkar.",
  already_revoked: "Dokumen sudah dicabut.",
  revocation_reverted: "Transaksi pencabutan ditolak jaringan. Hubungi operator.",
  invalid_body: "Data yang dikirim tidak valid.",
};

export function errorText(error: unknown): string {
  if (error instanceof ApiError)
    return ERROR_TEXT[error.code] ?? "Terjadi kesalahan pada layanan penerbitan.";
  return "Terjadi kesalahan yang tidak terduga.";
}

export function proofFileName(docId: string): string {
  return `${docId}.hdproof.json`;
}

export function isIssuedOn(value: string, today: Date = new Date()): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) return false;
  return date.getTime() <= today.getTime() + 24 * 3600 * 1000;
}

export function formatDateTime(iso: string | null): string {
  if (iso === null) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat("id-ID", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "Asia/Jakarta",
  }).format(date);
}

export async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return `0x${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export function isPdf(bytes: ArrayBuffer): boolean {
  const head = new Uint8Array(bytes.slice(0, 1024));
  const magic = [0x25, 0x50, 0x44, 0x46, 0x2d];
  for (let i = 0; i + magic.length <= head.length; i++) {
    if (magic.every((m, j) => head[i + j] === m)) return true;
  }
  return false;
}
