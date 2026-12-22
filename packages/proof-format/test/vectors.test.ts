import { describe, expect, it } from "vitest";
import { keccak256, recoverAddress, stringToBytes } from "viem";
import {
  BATCH_TYPEHASH_SOURCE,
  LEAF_TAG,
  SUPER_TAG,
  documentLeaf,
  issuerBatchDigest,
  issuerIdFromDid,
  metaHash,
  processProof,
  recoverIssuerBatchSigner,
  revocationDigest,
  keyRejectionDigest,
  superLeaf,
} from "../src/index.js";
import { vectors } from "./fixtures.js";

const PYTHON_REFERENCE = {
  leafTag: "0xd2cc3dac6bac6c0df335d128d1016860ca79593a66d09dcb5ac6cb8bbdfbf888",
  superRoot: "0xc6638c8a714e7e9578eda525defcc4b5a20e64d7fc5fbfe486ce3c1a980d702c",
  batchDigestA: "0xf4679cf22006c09040319abd75ecb4e1543b96987e09a99e14590021cf1fab06",
  revocationDigest: "0x29843e647e6a917797f2285b7b207054c994e7c164549ad37845f9fe83856900",
  keyRejectionDigest: "0x8e913474396eb2d0b8ddb79023a6dd93c4d6b9cf4c6b9e1ba051de40f9d30224",
} as const;

describe("spec vectors v0", () => {
  it("matches constants and the independent Python reference", () => {
    expect(LEAF_TAG).toBe(vectors.constants.leafTag);
    expect(LEAF_TAG).toBe(PYTHON_REFERENCE.leafTag);
    expect(SUPER_TAG).toBe(vectors.constants.superTag);
    expect(keccak256(stringToBytes(BATCH_TYPEHASH_SOURCE))).toBe(vectors.constants.batchTypeHash);
    expect(vectors.superRoot).toBe(PYTHON_REFERENCE.superRoot);
    expect(vectors.issuerA.digest).toBe(PYTHON_REFERENCE.batchDigestA);
    expect(vectors.revocation.digest).toBe(PYTHON_REFERENCE.revocationDigest);
    expect(vectors.keyRejection.digest).toBe(PYTHON_REFERENCE.keyRejectionDigest);
  });

  it("binds a key rejection to the issuer, the pending key and its activation time", async () => {
    const k = vectors.keyRejection;
    const message = { issuerId: k.issuerId, signer: k.signer, validFrom: BigInt(k.validFrom) };
    expect(keyRejectionDigest(message)).toBe(k.digest);
    expect(await recoverAddress({ hash: k.digest, signature: k.signature })).toBe(k.approver);
    expect(keyRejectionDigest({ ...message, validFrom: message.validFrom + 1n })).not.toBe(
      k.digest,
    );
  });

  it("derives issuer ids from DIDs", () => {
    expect(issuerIdFromDid(vectors.issuerA.did)).toBe(vectors.issuerA.issuerId);
    expect(issuerIdFromDid(vectors.issuerB.did)).toBe(vectors.issuerB.issuerId);
  });

  it.each(vectors.proofs.map((p, i) => [i, p] as const))(
    "reproduces leaf, issuer root and super root for proof %i",
    (_, proof) => {
      const issuerId = issuerIdFromDid(proof.issuer.did);
      const leaf = documentLeaf({
        issuerId,
        docId: proof.doc.docId,
        docHash: proof.doc.docHash,
        salt: proof.doc.salt,
        metaHash: metaHash(proof.doc.meta),
      });
      expect(processProof(leaf, proof.issuer.path)).toBe(proof.issuer.root);
      const sl = superLeaf(issuerId, proof.issuer.root, BigInt(proof.issuer.batchSeq));
      expect(processProof(sl, proof.anchor.path)).toBe(vectors.superRoot);
    },
  );

  it("reproduces the EIP-712 batch digest and recovers the test signer", async () => {
    const message = {
      issuerId: vectors.issuerA.issuerId,
      issuerRoot: vectors.issuerA.root,
      batchSeq: 1n,
      leafCount: 3,
      issuedAt: 1797897600n,
    };
    expect(issuerBatchDigest(message)).toBe(vectors.issuerA.digest);
    const signer = await recoverIssuerBatchSigner(message, vectors.issuerA.signature);
    expect(signer.toLowerCase()).toBe(vectors.issuerA.address.toLowerCase());
  });

  it("reproduces the revocation digest", () => {
    const { issuerId, leaf, reason } = vectors.revocation;
    expect(revocationDigest({ issuerId, leaf: leaf, reason })).toBe(vectors.revocation.digest);
  });
});
