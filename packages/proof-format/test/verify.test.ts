import { describe, expect, it } from "vitest";
import type { Address } from "viem";
import {
  IssuerStatus,
  KeyStatus,
  verifyDocument,
  type AnchorRecord,
  type ChainReader,
  type RevocationRecord,
} from "../src/index.js";
import { proofAt, vectors } from "./fixtures.js";

interface FakeState {
  anchor: AnchorRecord | null | "error";
  issuerStatus: IssuerStatus;
  keyStatus: KeyStatus;
  revocation: RevocationRecord | null;
  revokerKeyStatus: KeyStatus | "error";
  lastKeyQuery?: { signer: Address; at: bigint };
  revokerQuery?: { signer: Address; at: bigint };
}

function fakeReader(overrides: Partial<FakeState> = {}): ChainReader & { state: FakeState } {
  const state: FakeState = {
    anchor: { superRoot: vectors.superRoot, timestamp: 1797897700n },
    issuerStatus: IssuerStatus.Active,
    keyStatus: KeyStatus.Active,
    revocation: null,
    revokerKeyStatus: KeyStatus.Active,
    ...overrides,
  };
  return {
    state,
    getAnchor() {
      if (state.anchor === "error") return Promise.reject(new Error("rpc down"));
      return Promise.resolve(state.anchor);
    },
    getIssuerStatus() {
      return Promise.resolve(state.issuerStatus);
    },
    getKeyStatus(_registry, _issuerId, signer, at) {
      if (state.revocation !== null && signer === state.revocation.revoker) {
        state.revokerQuery = { signer, at };
        if (state.revokerKeyStatus === "error") return Promise.reject(new Error("rpc down"));
        return Promise.resolve(state.revokerKeyStatus);
      }
      state.lastKeyQuery = { signer, at };
      return Promise.resolve(state.keyStatus);
    },
    getRevocation() {
      return Promise.resolve(state.revocation);
    },
  };
}

describe("verifyDocument", () => {
  it("returns VALID for an intact document with a valid PAdES signature", async () => {
    const proof = proofAt(0);
    const reader = fakeReader();
    const result = await verifyDocument(
      { proof, fileHash: proof.doc.docHash, signatureCheck: "valid" },
      reader,
    );
    expect(result.code).toBe("VALID");
    expect(result.anchoredAt).toBe(1797897700n);
    expect(reader.state.lastKeyQuery?.at).toBe(1797897700n);
  });

  it("returns ANCHOR_VALID when the PAdES signature was not checked", async () => {
    const result = await verifyDocument({ proof: proofAt(3) }, fakeReader());
    expect(result.code).toBe("ANCHOR_VALID");
  });

  it("returns VALID_UNSIGNED when the PDF carries no signature", async () => {
    const result = await verifyDocument(
      { proof: proofAt(1), signatureCheck: "absent" },
      fakeReader(),
    );
    expect(result.code).toBe("VALID_UNSIGNED");
  });

  it("returns MODIFIED when the file hash differs", async () => {
    const result = await verifyDocument(
      { proof: proofAt(0), fileHash: `0x${"11".repeat(32)}` },
      fakeReader(),
    );
    expect(result.code).toBe("MODIFIED");
  });

  it("returns PROOF_INVALID when the salt is altered", async () => {
    const proof = proofAt(0);
    proof.doc.salt = `0x${"22".repeat(32)}`;
    expect((await verifyDocument({ proof }, fakeReader())).code).toBe("PROOF_INVALID");
  });

  it("returns PROOF_INVALID when the metadata is altered", async () => {
    const proof = proofAt(0);
    proof.doc.meta = { ...proof.doc.meta, docType: "ijazah" };
    expect((await verifyDocument({ proof }, fakeReader())).code).toBe("PROOF_INVALID");
  });

  it("returns PROOF_INVALID when the declared signer is not the real signer", async () => {
    const proof = proofAt(0);
    proof.issuer.signer = vectors.issuerB.address;
    expect((await verifyDocument({ proof }, fakeReader())).code).toBe("PROOF_INVALID");
  });

  it("returns PROOF_INVALID when the batch was signed after its anchor time", async () => {
    const reader = fakeReader({ anchor: { superRoot: vectors.superRoot, timestamp: 1797800000n } });
    expect((await verifyDocument({ proof: proofAt(0) }, reader)).code).toBe("PROOF_INVALID");
  });

  it("returns NOT_ANCHORED when the chain holds another root or no batch", async () => {
    const other = fakeReader({ anchor: { superRoot: `0x${"33".repeat(32)}`, timestamp: 1n } });
    expect((await verifyDocument({ proof: proofAt(0) }, other)).code).toBe("NOT_ANCHORED");
    expect((await verifyDocument({ proof: proofAt(0) }, fakeReader({ anchor: null }))).code).toBe(
      "NOT_ANCHORED",
    );
  });

  it("returns CHAIN_UNAVAILABLE when no anchor chain answers", async () => {
    const result = await verifyDocument({ proof: proofAt(0) }, fakeReader({ anchor: "error" }));
    expect(result.code).toBe("CHAIN_UNAVAILABLE");
  });

  it("returns ISSUER_UNTRUSTED for an unknown or retired key", async () => {
    for (const keyStatus of [KeyStatus.Unknown, KeyStatus.Retired]) {
      const result = await verifyDocument({ proof: proofAt(0) }, fakeReader({ keyStatus }));
      expect(result.code).toBe("ISSUER_UNTRUSTED");
    }
  });

  it("returns KEY_COMPROMISED for a compromised key", async () => {
    const result = await verifyDocument(
      { proof: proofAt(0) },
      fakeReader({ keyStatus: KeyStatus.Compromised }),
    );
    expect(result.code).toBe("KEY_COMPROMISED");
  });

  const revoker: Address = "0x00000000000000000000000000000000000000aa";

  it("returns REVOKED with the revocation record", async () => {
    const revocation = { reason: 1, revokedAt: 1797900000n, revoker };
    const reader = fakeReader({ revocation });
    const result = await verifyDocument({ proof: proofAt(1) }, reader);
    expect(result.code).toBe("REVOKED");
    expect(result.revocation).toEqual(revocation);
    expect(reader.state.revokerQuery).toEqual({ signer: revoker, at: 1797900000n });
  });

  it("returns REVOKED for a guardian revocation", async () => {
    const revocation = { reason: 4, revokedAt: 1797900000n, revoker };
    const result = await verifyDocument(
      { proof: proofAt(1) },
      fakeReader({ revocation, revokerKeyStatus: KeyStatus.Unknown }),
    );
    expect(result.code).toBe("REVOKED");
  });

  it("returns REVOCATION_DISPUTED when the revoking key was compromised at revocation time", async () => {
    const revocation = { reason: 1, revokedAt: 1797900000n, revoker };
    const result = await verifyDocument(
      { proof: proofAt(1) },
      fakeReader({ revocation, revokerKeyStatus: KeyStatus.Compromised }),
    );
    expect(result.code).toBe("REVOCATION_DISPUTED");
    expect(result.revocation).toEqual(revocation);
  });

  it("keeps REVOKED with a warning when the revoking key cannot be read", async () => {
    const revocation = { reason: 1, revokedAt: 1797900000n, revoker };
    const result = await verifyDocument(
      { proof: proofAt(1) },
      fakeReader({ revocation, revokerKeyStatus: "error" }),
    );
    expect(result.code).toBe("REVOKED");
    expect(result.warnings).toContain("revoker key status could not be read");
  });

  it("warns but still verifies when the issuer is suspended now", async () => {
    const result = await verifyDocument(
      { proof: proofAt(0), signatureCheck: "valid" },
      fakeReader({ issuerStatus: IssuerStatus.Suspended }),
    );
    expect(result.code).toBe("VALID");
    expect(result.warnings).toContain("issuer is currently suspended");
  });

  it("returns SIGNATURE_INVALID when the PAdES check failed", async () => {
    const result = await verifyDocument(
      { proof: proofAt(0), signatureCheck: "invalid" },
      fakeReader(),
    );
    expect(result.code).toBe("SIGNATURE_INVALID");
  });

  it("rejects malformed proofs and unsupported major versions", async () => {
    expect((await verifyDocument({ proof: { spec: "x" } }, fakeReader())).code).toBe(
      "UNSUPPORTED_PROOF",
    );
    const proof = proofAt(0);
    proof.spec = "hashdocket-proof/1.0.0";
    expect((await verifyDocument({ proof }, fakeReader())).code).toBe("UNSUPPORTED_PROOF");
  });
});
