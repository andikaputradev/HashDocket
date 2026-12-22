import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { keccak256, sha256, stringToBytes, toHex, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  BATCH_TYPEHASH_SOURCE,
  EIP712_DOMAIN,
  LEAF_TAG,
  SUPER_TAG,
  AUDIT_TAG,
  assembleProofs,
  auditLeaf,
  auditPayloadText,
  auditRowHash,
  AUDIT_GENESIS,
  getProof,
  buildIssuerBatch,
  buildSuperBatch,
  issuerBatchDigest,
  metaHash,
  issuerBatchTypedData,
  revocationDigest,
  revocationTypedData,
  keyRejectionDigest,
  keyRejectionTypedData,
  type PendingDocument,
  type SignedIssuerBatch,
} from "../src/index.js";

const ISSUED_AT = 1797897600n;
const META = { docType: "sertifikat", issuedAt: "2026-12-22" };

function testDoc(n: number): PendingDocument {
  return {
    docId: toHex(sha256(stringToBytes(`doc-${n}`), "bytes").slice(0, 16)),
    docHash: sha256(stringToBytes(`isi pdf contoh ${n}`)),
    salt: sha256(stringToBytes(`salt-${n}`)),
    meta: META,
  };
}

const issuers = [
  {
    did: "did:web:pelatihan.contoh.id",
    privateKey: keccak256(stringToBytes("hashdocket.test.issuer.a")),
  },
  {
    did: "did:web:kampus.contoh.ac.id",
    privateKey: keccak256(stringToBytes("hashdocket.test.issuer.b")),
  },
] as const;

async function main(): Promise<void> {
  const [a, b] = issuers;
  const accountA = privateKeyToAccount(a.privateKey);
  const accountB = privateKeyToAccount(b.privateKey);
  const batchA = buildIssuerBatch(a.did, 1n, ISSUED_AT, [testDoc(1), testDoc(2), testDoc(3)]);
  const batchB = buildIssuerBatch(b.did, 1n, ISSUED_AT, [testDoc(4)]);
  const signed: SignedIssuerBatch[] = [
    {
      batch: batchA,
      signer: accountA.address,
      signature: await accountA.signTypedData(issuerBatchTypedData(batchA.message)),
    },
    {
      batch: batchB,
      signer: accountB.address,
      signature: await accountB.signTypedData(issuerBatchTypedData(batchB.message)),
    },
  ];
  const superBatch = buildSuperBatch(signed);
  const proofs = assembleProofs(
    superBatch,
    [{ caip2: "eip155:31337", contract: "0x5fbdb2315678afecb367f032d93f642f64180aa3", batchId: 1 }],
    [
      {
        caip2: "eip155:31337",
        issuerRegistry: "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512",
        revocationRegistry: "0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0",
      },
    ],
  );
  const doc2Leaf = batchA.documents[1]?.leaf as Hex;
  const revocation = { issuerId: batchA.issuerId, leaf: doc2Leaf, reason: 1 };
  const keyRejection = {
    issuerId: batchA.issuerId,
    signer: accountB.address,
    validFrom: 1_797_843_200n,
  };
  const auditEntries = [
    {
      v: 0 as const,
      issuerId: batchA.issuerId,
      seq: 1,
      actorKind: "staff" as const,
      staffId: "00000000-0000-4000-8000-000000000001",
      action: "document.reserved",
      docId: batchA.documents[0]?.docId ?? null,
      details: {},
      at: "2026-12-22T05:00:00.000Z",
    },
    {
      v: 0 as const,
      issuerId: batchA.issuerId,
      seq: 2,
      actorKind: "staff" as const,
      staffId: "00000000-0000-4000-8000-000000000001",
      action: "document.revoked",
      docId: batchA.documents[1]?.docId ?? null,
      details: { reason: 1, txHash: keccak256(stringToBytes("revocation tx")) },
      at: "2026-12-22T06:00:00.000Z",
    },
  ];
  let head = AUDIT_GENESIS;
  const auditRows = auditEntries.map((entry) => {
    const payload = auditPayloadText(entry);
    const prevHash = head;
    head = auditRowHash(prevHash, payload);
    return { seq: entry.seq, prevHash, rowHash: head, payload };
  });
  const checkpointLeaf = auditLeaf(batchA.issuerId, head, 2n);
  const auditSuper = buildSuperBatch(signed, [checkpointLeaf]);
  const audit = {
    tag: AUDIT_TAG,
    rows: auditRows,
    checkpoint: {
      issuerId: batchA.issuerId,
      seq: 2,
      headHash: head,
      leaf: checkpointLeaf,
      superRoot: auditSuper.tree.root,
      path: getProof(auditSuper.tree, checkpointLeaf),
    },
  };
  const vectors = {
    description:
      "HashDocket proof format v0 test vectors. Keys below are public test keys and must never hold funds.",
    constants: {
      leafTag: LEAF_TAG,
      superTag: SUPER_TAG,
      domainName: EIP712_DOMAIN.name,
      domainVersion: EIP712_DOMAIN.version,
      batchTypeHash: keccak256(stringToBytes(BATCH_TYPEHASH_SOURCE)),
    },
    issuerA: {
      did: a.did,
      issuerId: batchA.issuerId,
      privateKey: a.privateKey,
      address: accountA.address,
      batchSeq: 1,
      issuedAt: Number(ISSUED_AT),
      leafCount: 3,
      root: batchA.tree.root,
      digest: issuerBatchDigest(batchA.message),
      signature: signed[0]?.signature,
    },
    issuerB: {
      did: b.did,
      issuerId: batchB.issuerId,
      privateKey: b.privateKey,
      address: accountB.address,
      root: batchB.tree.root,
      signature: signed[1]?.signature,
    },
    superRoot: superBatch.tree.root,
    documents: [...batchA.documents, ...batchB.documents].map((d) => ({
      docId: d.docId,
      docHash: d.docHash,
      salt: d.salt,
      metaHash: metaHash(d.meta),
      leaf: d.leaf,
    })),
    revocation: {
      ...revocation,
      digest: revocationDigest(revocation),
      signature: await accountA.signTypedData(revocationTypedData(revocation)),
    },
    keyRejection: {
      issuerId: keyRejection.issuerId,
      signer: keyRejection.signer,
      validFrom: Number(keyRejection.validFrom),
      approver: accountA.address,
      digest: keyRejectionDigest(keyRejection),
      signature: await accountA.signTypedData(keyRejectionTypedData(keyRejection)),
    },
    proofs,
    audit,
  };
  const out = resolve(import.meta.dirname, "../../../spec/vectors/v0.json");
  writeFileSync(out, `${JSON.stringify(vectors, null, 2)}\n`);
  process.stdout.write(`wrote ${out}\n`);
}

await main();
