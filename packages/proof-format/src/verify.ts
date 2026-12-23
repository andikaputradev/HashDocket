import { isAddressEqual, type Address, type Hex } from "viem";
import { ZodError } from "zod";
import { recoverIssuerBatchSigner } from "./eip712.js";
import { documentLeaf, issuerIdFromDid, metaHash, superLeaf } from "./hashing.js";
import { processProof } from "./merkle.js";
import { parseProof, type ChainAnchor, type Proof, type RegistryLocation } from "./schema.js";

export const KeyStatus = { Unknown: 0, Active: 1, Retired: 2, Compromised: 3 } as const;
export type KeyStatus = (typeof KeyStatus)[keyof typeof KeyStatus];

export const IssuerStatus = { None: 0, Active: 1, Suspended: 2, Revoked: 3 } as const;
export type IssuerStatus = (typeof IssuerStatus)[keyof typeof IssuerStatus];

export interface AnchorRecord {
  readonly superRoot: Hex;
  readonly timestamp: bigint;
}

export interface RevocationRecord {
  readonly reason: number;
  readonly revokedAt: bigint;
  readonly revoker: Address;
}

export interface ChainReader {
  getAnchor(anchor: ChainAnchor): Promise<AnchorRecord | null>;
  getIssuerStatus(registry: RegistryLocation, issuerId: Hex): Promise<IssuerStatus>;
  getKeyStatus(
    registry: RegistryLocation,
    issuerId: Hex,
    signer: Address,
    at: bigint,
  ): Promise<KeyStatus>;
  getRevocation(
    registry: RegistryLocation,
    issuerId: Hex,
    leaf: Hex,
  ): Promise<RevocationRecord | null>;
}

export type SignatureCheck = "valid" | "invalid" | "absent" | "unchecked";

export type VerificationCode =
  | "VALID"
  | "VALID_UNSIGNED"
  | "ANCHOR_VALID"
  | "REVOKED"
  | "REVOCATION_DISPUTED"
  | "MODIFIED"
  | "NOT_ANCHORED"
  | "PROOF_INVALID"
  | "SIGNATURE_INVALID"
  | "ISSUER_UNTRUSTED"
  | "KEY_COMPROMISED"
  | "CHAIN_UNAVAILABLE"
  | "UNSUPPORTED_PROOF";

export interface VerificationResult {
  readonly code: VerificationCode;
  readonly detail: string;
  readonly issuerDid?: string;
  readonly issuerId?: Hex;
  readonly leaf?: Hex;
  readonly anchoredAt?: bigint;
  readonly anchoredOn?: readonly string[];
  readonly revocation?: RevocationRecord;
  readonly warnings: readonly string[];
}

export interface VerifyInput {
  readonly proof: unknown;
  readonly fileHash?: Hex;
  readonly signatureCheck?: SignatureCheck;
  readonly maxClockSkewSeconds?: bigint;
}

const DEFAULT_SKEW = 300n;

export async function verifyDocument(
  input: VerifyInput,
  reader: ChainReader,
): Promise<VerificationResult> {
  const warnings: string[] = [];
  let proof: Proof;
  try {
    proof = parseProof(input.proof);
  } catch (error) {
    const detail =
      error instanceof ZodError ? "proof file does not match the schema" : String(error);
    return { code: "UNSUPPORTED_PROOF", detail, warnings };
  }

  if (input.fileHash !== undefined && input.fileHash.toLowerCase() !== proof.doc.docHash) {
    return { code: "MODIFIED", detail: "file hash differs from the hash in the proof", warnings };
  }

  const signatureCheck = input.signatureCheck ?? "unchecked";
  if (signatureCheck === "invalid") {
    return { code: "SIGNATURE_INVALID", detail: "PAdES signature validation failed", warnings };
  }

  const issuerId = issuerIdFromDid(proof.issuer.did);
  const leaf = documentLeaf({
    issuerId,
    docId: proof.doc.docId,
    docHash: proof.doc.docHash,
    salt: proof.doc.salt,
    metaHash: metaHash(proof.doc.meta),
  });
  const base = { issuerDid: proof.issuer.did, issuerId, leaf, warnings };

  if (processProof(leaf, proof.issuer.path) !== proof.issuer.root) {
    return { ...base, code: "PROOF_INVALID", detail: "document leaf is not in the issuer root" };
  }

  const message = {
    issuerId,
    issuerRoot: proof.issuer.root,
    batchSeq: BigInt(proof.issuer.batchSeq),
    leafCount: proof.issuer.leafCount,
    issuedAt: BigInt(proof.issuer.issuedAt),
  };
  let recovered: Address;
  try {
    recovered = await recoverIssuerBatchSigner(message, proof.issuer.signature);
  } catch {
    return { ...base, code: "PROOF_INVALID", detail: "issuer signature cannot be recovered" };
  }
  if (!isAddressEqual(recovered, proof.issuer.signer)) {
    return { ...base, code: "PROOF_INVALID", detail: "issuer signature does not match signer" };
  }

  const sl = superLeaf(issuerId, proof.issuer.root, BigInt(proof.issuer.batchSeq));
  if (processProof(sl, proof.anchor.path) !== proof.anchor.superRoot) {
    return { ...base, code: "PROOF_INVALID", detail: "issuer root is not in the super root" };
  }

  const confirmed: { chain: ChainAnchor; record: AnchorRecord }[] = [];
  let unavailable = 0;
  for (const chain of proof.anchor.chains) {
    let record: AnchorRecord | null;
    try {
      record = await reader.getAnchor(chain);
    } catch {
      unavailable += 1;
      continue;
    }
    if (record?.superRoot.toLowerCase() !== proof.anchor.superRoot) {
      return { ...base, code: "NOT_ANCHORED", detail: `super root not found on ${chain.caip2}` };
    }
    confirmed.push({ chain, record });
  }
  if (confirmed.length === 0) {
    return { ...base, code: "CHAIN_UNAVAILABLE", detail: "no anchor chain could be read" };
  }
  if (unavailable > 0) warnings.push(`${unavailable} anchor chain(s) could not be read`);

  const anchoredAt = confirmed.reduce(
    (min, c) => (c.record.timestamp < min ? c.record.timestamp : min),
    confirmed[0]?.record.timestamp ?? 0n,
  );
  const anchoredOn = confirmed.map((c) => c.chain.caip2);
  const skew = input.maxClockSkewSeconds ?? DEFAULT_SKEW;
  if (message.issuedAt > anchoredAt + skew) {
    return {
      ...base,
      anchoredAt,
      anchoredOn,
      code: "PROOF_INVALID",
      detail: "batch signing time is later than its anchor time",
    };
  }

  const registry =
    proof.registries.find((r) => anchoredOn.includes(r.caip2)) ?? proof.registries[0];
  if (registry === undefined) {
    return { ...base, code: "PROOF_INVALID", detail: "proof lists no registry" };
  }
  const anchored = { ...base, anchoredAt, anchoredOn };

  let keyStatus: KeyStatus;
  let issuerStatus: IssuerStatus;
  try {
    keyStatus = await reader.getKeyStatus(registry, issuerId, recovered, anchoredAt);
    issuerStatus = await reader.getIssuerStatus(registry, issuerId);
  } catch {
    return { ...anchored, code: "CHAIN_UNAVAILABLE", detail: "issuer registry could not be read" };
  }
  if (keyStatus === KeyStatus.Compromised) {
    return { ...anchored, code: "KEY_COMPROMISED", detail: "issuer key was reported compromised" };
  }
  if (keyStatus !== KeyStatus.Active) {
    return {
      ...anchored,
      code: "ISSUER_UNTRUSTED",
      detail: "signer was not an active key of the issuer at anchor time",
    };
  }
  if (issuerStatus === IssuerStatus.None) {
    return { ...anchored, code: "ISSUER_UNTRUSTED", detail: "issuer is not registered" };
  }
  if (issuerStatus === IssuerStatus.Suspended) warnings.push("issuer is currently suspended");
  if (issuerStatus === IssuerStatus.Revoked) warnings.push("issuer registration is revoked");

  for (const reg of proof.registries) {
    let revocation: RevocationRecord | null;
    try {
      revocation = await reader.getRevocation(reg, issuerId, leaf);
    } catch {
      if (reg === registry) {
        return {
          ...anchored,
          code: "CHAIN_UNAVAILABLE",
          detail: "revocation registry could not be read",
        };
      }
      warnings.push(`revocation registry on ${reg.caip2} could not be read`);
      continue;
    }
    if (revocation !== null) {
      let revokerStatus: KeyStatus;
      try {
        revokerStatus = await reader.getKeyStatus(
          reg,
          issuerId,
          revocation.revoker,
          revocation.revokedAt,
        );
      } catch {
        warnings.push("revoker key status could not be read");
        return { ...anchored, code: "REVOKED", detail: "document was revoked", revocation };
      }
      if (revokerStatus === KeyStatus.Compromised) {
        return {
          ...anchored,
          code: "REVOCATION_DISPUTED",
          detail: "document was revoked by an issuer key that was later reported compromised",
          revocation,
        };
      }
      return { ...anchored, code: "REVOKED", detail: "document was revoked", revocation };
    }
  }

  if (signatureCheck === "valid") {
    return { ...anchored, code: "VALID", detail: "document is authentic and unchanged" };
  }
  if (signatureCheck === "absent") {
    return {
      ...anchored,
      code: "VALID_UNSIGNED",
      detail: "document is registered but has no certified electronic signature",
    };
  }
  return {
    ...anchored,
    code: "ANCHOR_VALID",
    detail: "integrity and issuer verified; PAdES signature was not checked",
  };
}
