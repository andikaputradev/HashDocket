import { concat, hexToBytes, sha256, stringToBytes, zeroHash, type Hex } from "viem";
import { canonicalJson } from "./hashing.js";

export const AUDIT_SPEC_VERSION = 0;
export const AUDIT_GENESIS: Hex = zeroHash;

export interface AuditPayload {
  readonly v: typeof AUDIT_SPEC_VERSION;
  readonly issuerId: Hex;
  readonly seq: number;
  readonly actorKind: "staff" | "api_key" | "cli" | "system";
  readonly staffId: string | null;
  readonly action: string;
  readonly docId: Hex | null;
  readonly details: Record<string, unknown>;
  readonly at: string;
}

export function auditPayloadText(payload: AuditPayload): string {
  return canonicalJson(payload);
}

export function auditRowHash(prevHash: Hex, payloadText: string): Hex {
  return sha256(concat([hexToBytes(prevHash), stringToBytes(payloadText)]));
}

export interface AuditChainRow {
  readonly seq: number;
  readonly prevHash: Hex;
  readonly rowHash: Hex;
  readonly payload: string;
}

export type AuditChainResult =
  | { readonly ok: true; readonly length: number; readonly head: Hex }
  | { readonly ok: false; readonly seq: number; readonly reason: string };

export function verifyAuditChain(issuerId: Hex, rows: readonly AuditChainRow[]): AuditChainResult {
  let prev = AUDIT_GENESIS;
  for (const [i, row] of rows.entries()) {
    const expectedSeq = i + 1;
    if (row.seq !== expectedSeq)
      return { ok: false, seq: row.seq, reason: `expected seq ${String(expectedSeq)}` };
    if (row.prevHash.toLowerCase() !== prev)
      return { ok: false, seq: row.seq, reason: "prev hash does not link" };
    if (auditRowHash(prev, row.payload) !== row.rowHash.toLowerCase()) {
      return { ok: false, seq: row.seq, reason: "row hash does not match payload" };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(row.payload);
    } catch {
      return { ok: false, seq: row.seq, reason: "payload is not JSON" };
    }
    const p = parsed as Partial<AuditPayload>;
    if (
      p.v !== AUDIT_SPEC_VERSION ||
      p.seq !== row.seq ||
      p.issuerId?.toLowerCase() !== issuerId.toLowerCase()
    ) {
      return { ok: false, seq: row.seq, reason: "payload does not describe this row" };
    }
    if (canonicalJson(parsed) !== row.payload)
      return { ok: false, seq: row.seq, reason: "payload is not canonical" };
    prev = row.rowHash.toLowerCase() as Hex;
  }
  return { ok: true, length: rows.length, head: prev };
}
