import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { Address, Hex } from "viem";
import type { Proof } from "../src/index.js";

export interface Vectors {
  constants: { leafTag: Hex; superTag: Hex; batchTypeHash: Hex };
  issuerA: {
    did: string;
    issuerId: Hex;
    privateKey: Hex;
    address: Hex;
    root: Hex;
    digest: Hex;
    signature: Hex;
  };
  issuerB: { did: string; issuerId: Hex; privateKey: Hex; address: Hex; root: Hex; signature: Hex };
  superRoot: Hex;
  revocation: { issuerId: Hex; leaf: Hex; reason: number; digest: Hex; signature: Hex };
  keyRejection: {
    issuerId: Hex;
    signer: Address;
    validFrom: number;
    approver: Address;
    digest: Hex;
    signature: Hex;
  };
  proofs: Proof[];
}

export const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../spec/vectors/v0.json"), "utf8"),
) as Vectors;

export function proofAt(index: number): Proof {
  const proof = vectors.proofs[index];
  if (proof === undefined) throw new RangeError(`no proof at ${index}`);
  return structuredClone(proof);
}
