import type { Address, Hex } from "viem";
import {
  auditLeaf,
  processProof,
  verifyAuditChain,
  type AuditChainResult,
  type ChainReader,
} from "@hashdocket/proof-format";
import type { StaffStore } from "./staff-store.js";
import type { IssuanceStore } from "./store.js";

export type CheckpointStatus =
  | "anchored"
  | "proof_valid"
  | "pending"
  | "head_mismatch"
  | "proof_invalid"
  | "not_on_chain"
  | "chain_unavailable";

export interface CheckpointResult {
  readonly seq: number;
  readonly status: CheckpointStatus;
  readonly batchId?: number;
  readonly txHash?: Hex;
}

export interface AuditVerification {
  readonly ok: boolean;
  readonly chain: AuditChainResult;
  readonly legacyRows: number;
  readonly checkpoints: readonly CheckpointResult[];
  readonly lastAnchoredSeq: number | null;
}

const GOOD: ReadonlySet<CheckpointStatus> = new Set(["anchored", "proof_valid", "pending"]);

export async function verifyIssuerAudit(
  staff: StaffStore,
  store: IssuanceStore,
  issuerId: Hex,
  reader: ChainReader | null,
): Promise<AuditVerification> {
  const { rows, legacyRows } = await staff.auditChain(issuerId);
  const chain = verifyAuditChain(issuerId, rows);
  const checkpoints: CheckpointResult[] = [];
  let lastAnchoredSeq: number | null = null;
  for (const c of await store.checkpointsForIssuer(issuerId)) {
    const seq = Number(c.seq);
    const row = rows[seq - 1];
    if (
      row?.rowHash.toLowerCase() !== c.headHash ||
      auditLeaf(issuerId, c.headHash, c.seq) !== c.leaf
    ) {
      checkpoints.push({ seq, status: "head_mismatch" });
      continue;
    }
    if (c.proof === null) {
      checkpoints.push({ seq, status: "pending" });
      continue;
    }
    const where = { batchId: c.proof.batchId, txHash: c.proof.txHash };
    if (processProof(c.leaf, c.proof.path) !== c.proof.superRoot.toLowerCase()) {
      checkpoints.push({ seq, status: "proof_invalid", ...where });
      continue;
    }
    if (reader === null) {
      checkpoints.push({ seq, status: "proof_valid", ...where });
      continue;
    }
    let onChain;
    try {
      onChain = await reader.getAnchor({
        caip2: c.proof.caip2,
        contract: c.proof.contract.toLowerCase() as Address,
        batchId: c.proof.batchId,
      });
    } catch {
      checkpoints.push({ seq, status: "chain_unavailable", ...where });
      continue;
    }
    if (onChain?.superRoot.toLowerCase() !== c.proof.superRoot.toLowerCase()) {
      checkpoints.push({ seq, status: "not_on_chain", ...where });
      continue;
    }
    checkpoints.push({ seq, status: "anchored", ...where });
    lastAnchoredSeq = seq;
  }
  return {
    ok: chain.ok && checkpoints.every((c) => GOOD.has(c.status)),
    chain,
    legacyRows,
    checkpoints,
    lastAnchoredSeq,
  };
}
