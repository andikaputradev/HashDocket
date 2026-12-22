import { bytesToHex, hexToBytes, type Hex } from "viem";

const B64URL = /^[A-Za-z0-9_-]{22}$/;

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(encoded: string): Uint8Array {
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/").padEnd(24, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export function docIdToBase64Url(docId: Hex): string {
  const bytes = hexToBytes(docId);
  if (bytes.length !== 16) throw new RangeError("docId must be 16 bytes");
  return toBase64Url(bytes);
}

export function docIdFromBase64Url(encoded: string): Hex {
  if (!B64URL.test(encoded)) throw new RangeError("docId must be 22 base64url characters");
  const bytes = fromBase64Url(encoded);
  if (bytes.length !== 16) throw new RangeError("docId must decode to 16 bytes");
  return bytesToHex(bytes);
}
