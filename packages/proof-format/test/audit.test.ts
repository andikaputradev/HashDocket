import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { keccak256, stringToBytes, type Hex } from "viem";
import {
  AUDIT_TAG,
  SUPER_TAG,
  auditLeaf,
  auditPayloadText,
  auditRowHash,
  processProof,
  superLeaf,
  verifyAuditChain,
  type AuditChainRow,
} from "../src/index.js";

interface AuditVectors {
  tag: Hex;
  rows: AuditChainRow[];
  checkpoint: { issuerId: Hex; seq: number; headHash: Hex; leaf: Hex; superRoot: Hex; path: Hex[] };
}

const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../spec/vectors/v0.json"), "utf8"),
) as { audit: AuditVectors };
const { audit } = vectors;
const issuerId = audit.checkpoint.issuerId;

const PYTHON_REFERENCE = {
  head: "0x10f889c9dff917ee17cc298f9870f7faea77277399d3f4f49e8186900e9a44a3",
  superRootWithAudit: "0xd52021aa3e2b717ea97471399900d6070ab43503798b30e86396dd737d4ed6d8",
} as const;

describe("audit hash chain", () => {
  it("verifies the vector chain and matches the Python reference", () => {
    expect(AUDIT_TAG).toBe(keccak256(stringToBytes("hashdocket.audit.v0")));
    expect(AUDIT_TAG).toBe(audit.tag);
    expect(verifyAuditChain(issuerId, audit.rows)).toEqual({
      ok: true,
      length: 2,
      head: PYTHON_REFERENCE.head,
    });
    expect(audit.checkpoint.headHash).toBe(PYTHON_REFERENCE.head);
  });

  it("detects edited, reordered, unlinked, foreign and non-canonical rows", () => {
    const [first, second] = audit.rows;
    if (first === undefined || second === undefined) throw new Error("missing rows");
    const edited = { ...second, payload: second.payload.replace('"reason":1', '"reason":2') };
    expect(verifyAuditChain(issuerId, [first, edited])).toMatchObject({ ok: false, seq: 2 });
    expect(verifyAuditChain(issuerId, [second, first])).toMatchObject({ ok: false });
    expect(verifyAuditChain(issuerId, [second])).toMatchObject({
      ok: false,
      reason: "expected seq 1",
    });
    expect(verifyAuditChain(`0x${"99".repeat(32)}`, [first, second])).toMatchObject({
      ok: false,
      reason: "payload does not describe this row",
    });
    const spaced = first.payload.replace('"seq":1', '"seq": 1');
    const respaced = { ...first, payload: spaced, rowHash: auditRowHash(first.prevHash, spaced) };
    expect(verifyAuditChain(issuerId, [respaced])).toMatchObject({
      ok: false,
      reason: "payload is not canonical",
    });
  });

  it("rebuilds payload text canonically from fields", () => {
    const first = audit.rows[0];
    if (first === undefined) throw new Error("missing row");
    const parsed = JSON.parse(first.payload) as Parameters<typeof auditPayloadText>[0];
    expect(auditPayloadText({ ...parsed })).toBe(first.payload);
  });

  it("anchors checkpoints as domain-separated leaves in the super tree", () => {
    const leaf = auditLeaf(issuerId, audit.checkpoint.headHash, BigInt(audit.checkpoint.seq));
    expect(leaf).toBe(audit.checkpoint.leaf);
    expect(processProof(leaf, audit.checkpoint.path)).toBe(PYTHON_REFERENCE.superRootWithAudit);
    expect(leaf).not.toBe(
      superLeaf(issuerId, audit.checkpoint.headHash, BigInt(audit.checkpoint.seq)),
    );
    expect(AUDIT_TAG).not.toBe(SUPER_TAG);
    expect(() => auditLeaf(issuerId, audit.checkpoint.headHash, 0n)).toThrow(RangeError);
  });
});
