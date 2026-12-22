import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { bytesToHex, type Hex } from "viem";

const PREFIX = "hdk_";
const KEY_PATTERN = /^hdk_[A-Za-z0-9_-]{43}$/;

export function generateApiKey(): string {
  return PREFIX + randomBytes(32).toString("base64url");
}

export function hashApiKey(key: string): Hex {
  return bytesToHex(createHash("sha256").update(key, "utf8").digest());
}

export function isWellFormedApiKey(key: string): boolean {
  return KEY_PATTERN.test(key);
}

export function constantTimeEqualHex(a: Hex, b: Hex): boolean {
  const x = Buffer.from(a.slice(2), "hex");
  const y = Buffer.from(b.slice(2), "hex");
  return x.length === y.length && timingSafeEqual(x, y);
}

export function randomBytes32(): Hex {
  return bytesToHex(randomBytes(32));
}

export function randomDocId(): Hex {
  return bytesToHex(randomBytes(16));
}
