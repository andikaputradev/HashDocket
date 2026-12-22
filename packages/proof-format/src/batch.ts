import type { Address, Hex } from "viem";
import { documentLeaf, issuerIdFromDid, metaHash, superLeaf } from "./hashing.js";
import { buildTree, getProof, type MerkleTree } from "./merkle.js";
import { SPEC_VERSION } from "./constants.js";
import type { ChainAnchor, Proof, RegistryLocation } from "./schema.js";
import type { IssuerBatchMessage } from "./eip712.js";

export interface PendingDocument {
  readonly docId: Hex;
  readonly docHash: Hex;
  readonly salt: Hex;
  readonly meta: Record<string, unknown>;
}

export interface IssuerBatch {
  readonly did: string;
  readonly issuerId: Hex;
  readonly batchSeq: bigint;
  readonly issuedAt: bigint;
  readonly documents: readonly (PendingDocument & { readonly leaf: Hex })[];
  readonly tree: MerkleTree;
  readonly message: IssuerBatchMessage;
}

export function buildIssuerBatch(
  did: string,
  batchSeq: bigint,
  issuedAt: bigint,
  documents: readonly PendingDocument[],
): IssuerBatch {
  if (batchSeq < 1n) throw new RangeError("batchSeq starts at 1");
  if (documents.length === 0) throw new RangeError("a batch needs at least one document");
  const issuerId = issuerIdFromDid(did);
  const withLeaves = documents.map((d) => ({
    ...d,
    leaf: documentLeaf({
      issuerId,
      docId: d.docId,
      docHash: d.docHash,
      salt: d.salt,
      metaHash: metaHash(d.meta),
    }),
  }));
  const tree = buildTree(withLeaves.map((d) => d.leaf));
  return {
    did,
    issuerId,
    batchSeq,
    issuedAt,
    documents: withLeaves,
    tree,
    message: {
      issuerId,
      issuerRoot: tree.root,
      batchSeq,
      leafCount: documents.length,
      issuedAt,
    },
  };
}

export interface SignedIssuerBatch {
  readonly batch: IssuerBatch;
  readonly signer: Address;
  readonly signature: Hex;
}

export interface SuperBatch {
  readonly tree: MerkleTree;
  readonly members: readonly { readonly signed: SignedIssuerBatch; readonly superLeaf: Hex }[];
}

export function buildSuperBatch(
  signed: readonly SignedIssuerBatch[],
  extraLeaves: readonly Hex[] = [],
): SuperBatch {
  const members = signed.map((s) => ({
    signed: s,
    superLeaf: superLeaf(s.batch.issuerId, s.batch.tree.root, s.batch.batchSeq),
  }));
  return { tree: buildTree([...members.map((m) => m.superLeaf), ...extraLeaves]), members };
}

export function assembleProofs(
  superBatch: SuperBatch,
  chains: readonly ChainAnchor[],
  registries: readonly RegistryLocation[],
): Proof[] {
  return superBatch.members.flatMap(({ signed, superLeaf: sl }) =>
    signed.batch.documents.map((d) => ({
      spec: SPEC_VERSION,
      doc: { docId: d.docId, docHash: d.docHash, salt: d.salt, meta: d.meta },
      issuer: {
        did: signed.batch.did,
        batchSeq: Number(signed.batch.batchSeq),
        leafCount: signed.batch.documents.length,
        issuedAt: Number(signed.batch.issuedAt),
        root: signed.batch.tree.root,
        path: getProof(signed.batch.tree, d.leaf),
        signer: signed.signer,
        signature: signed.signature,
      },
      anchor: {
        superRoot: superBatch.tree.root,
        path: getProof(superBatch.tree, sl),
        chains: [...chains],
      },
      registries: [...registries],
    })),
  );
}
