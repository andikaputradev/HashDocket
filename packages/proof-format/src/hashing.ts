import { encodeAbiParameters, keccak256, sha256, stringToBytes, type Hex } from "viem";
import { LEAF_TAG, SUPER_TAG, AUDIT_TAG } from "./constants.js";

export interface DocumentLeafInput {
  readonly issuerId: Hex;
  readonly docId: Hex;
  readonly docHash: Hex;
  readonly salt: Hex;
  readonly metaHash: Hex;
}

export function issuerIdFromDid(did: string): Hex {
  if (!did.startsWith("did:")) throw new TypeError("issuer DID must start with did:");
  return keccak256(stringToBytes(did));
}

export function sha256Bytes(data: Uint8Array): Hex {
  return sha256(data);
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("non-finite numbers are not allowed");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => compareUtf16(a, b));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  throw new TypeError(`unsupported value type: ${typeof value}`);
}

function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

export function metaHash(meta: Record<string, unknown>): Hex {
  return sha256(stringToBytes(canonicalJson(meta)));
}

export function documentLeaf(input: DocumentLeafInput): Hex {
  const inner = keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes16" },
        { type: "bytes32" },
        { type: "bytes32" },
        { type: "bytes32" },
      ],
      [LEAF_TAG, input.issuerId, input.docId, input.docHash, input.salt, input.metaHash],
    ),
  );
  return keccak256(inner);
}

export function superLeaf(issuerId: Hex, issuerRoot: Hex, batchSeq: bigint): Hex {
  const inner = keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }],
      [SUPER_TAG, issuerId, issuerRoot, batchSeq],
    ),
  );
  return keccak256(inner);
}

export function auditLeaf(issuerId: Hex, headHash: Hex, seq: bigint): Hex {
  if (seq < 1n) throw new RangeError("audit seq starts at 1");
  const inner = keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }],
      [AUDIT_TAG, issuerId, headHash, seq],
    ),
  );
  return keccak256(inner);
}
