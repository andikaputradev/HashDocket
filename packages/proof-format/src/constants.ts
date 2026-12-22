import { keccak256, stringToBytes, type Hex } from "viem";

export const SPEC_VERSION = "hashdocket-proof/0.1.0";
export const SPEC_MAJOR = 0;

export const LEAF_TAG: Hex = keccak256(stringToBytes("hashdocket.leaf.v0"));
export const SUPER_TAG: Hex = keccak256(stringToBytes("hashdocket.super.v0"));
export const AUDIT_TAG: Hex = keccak256(stringToBytes("hashdocket.audit.v0"));

export const EIP712_DOMAIN = { name: "HashDocket", version: "0" } as const;

export const ISSUER_BATCH_TYPES = {
  IssuerBatch: [
    { name: "issuerId", type: "bytes32" },
    { name: "issuerRoot", type: "bytes32" },
    { name: "batchSeq", type: "uint64" },
    { name: "leafCount", type: "uint32" },
    { name: "issuedAt", type: "uint64" },
  ],
} as const;

export const REVOCATION_TYPES = {
  Revocation: [
    { name: "issuerId", type: "bytes32" },
    { name: "leaf", type: "bytes32" },
    { name: "reason", type: "uint8" },
  ],
} as const;

export const KEY_REJECTION_TYPES = {
  KeyRejection: [
    { name: "issuerId", type: "bytes32" },
    { name: "signer", type: "address" },
    { name: "validFrom", type: "uint64" },
  ],
} as const;

export const REVOCATION_REASONS = {
  1: "revoked_by_issuer",
  2: "superseded",
  3: "issued_in_error",
  4: "key_compromised",
} as const;

export type RevocationReason = keyof typeof REVOCATION_REASONS;

export const BATCH_TYPEHASH_SOURCE =
  "IssuerBatch(bytes32 issuerId,bytes32 issuerRoot,uint64 batchSeq,uint32 leafCount,uint64 issuedAt)";
