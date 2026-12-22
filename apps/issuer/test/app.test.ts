import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { bytesToHex, keccak256, recoverAddress, toHex, type Hex } from "viem";
import { privateKeyToAddress } from "viem/accounts";
import {
  docIdFromBase64Url,
  documentLeaf,
  issuerBatchDigest,
  issuerIdFromDid,
  metaHash,
  parseProof,
  processProof,
  revocationDigest,
} from "@hashdocket/proof-format";
import { buildIssuerApp } from "../src/app.js";
import { generateApiKey, hashApiKey } from "../src/keys.js";
import { IssuancePipeline } from "../src/pipeline.js";
import { Revoker } from "../src/revoker.js";
import { SignerFactory } from "../src/signer-factory.js";
import { StaffStore } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { TEST_AUTH, createTestDb, type TestDb } from "./db.js";
import { FakeChain, silentLogger } from "./fakes.js";

const url = process.env.TEST_DATABASE_URL;

const KEY_A = keccak256(toHex("hashdocket.test.issuer.api.a"));
const KEY_B = keccak256(toHex("hashdocket.test.issuer.api.b"));
const DID_A = "did:web:kampus-a.example";
const DID_B = "did:web:kampus-b.example";

describe.skipIf(url === undefined)("issuer API and pipeline", () => {
  let db: TestDb;
  let app: FastifyInstance;
  let store: IssuanceStore;
  let pipeline: IssuancePipeline;
  const chain = new FakeChain();
  const keyA = generateApiKey();
  const keyB = generateApiKey();
  const auth = (key: string) => ({ authorization: `Bearer ${key}` });
  let clock = 1_766_400_000n;

  beforeAll(async () => {
    db = await createTestDb(url ?? "");
    store = new IssuanceStore(db.pool);
    const signers = new SignerFactory({
      nodeEnv: "test",
      env: { HD_TEST_KEY_A: KEY_A, HD_TEST_KEY_B: KEY_B },
    });
    for (const [did, name, ref, key] of [
      [DID_A, "Kampus A", "HD_TEST_KEY_A", keyA],
      [DID_B, "Kampus B", "HD_TEST_KEY_B", keyB],
    ] as const) {
      await store.createIssuer({
        issuerId: issuerIdFromDid(did),
        did,
        displayName: name,
        signerKind: "local-dev",
        signerRef: ref,
        apiKeyHash: hashApiKey(key),
      });
    }
    app = await buildIssuerApp({
      config: {
        NODE_ENV: "test",
        LOG_LEVEL: "silent",
        RATE_LIMIT_MAX: 1000,
        TRUST_PROXY: false,
        VERIFY_BASE_URL: "https://verify.example",
        ALLOWED_ORIGINS: ["https://dashboard.example"],
      },
      auth: TEST_AUTH,
      store,
      staff: new StaffStore(db.pool),
      revoker: new Revoker(store, new StaffStore(db.pool), signers, chain),
    });
    pipeline = new IssuancePipeline({
      store,
      signers,
      chain,
      registries: [
        {
          caip2: "eip155:31337",
          issuerRegistry: "0x5fbdb2315678afecb367f032d93f642f64180aa3",
          revocationRegistry: "0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0",
        },
      ],
      batchWindowSeconds: 3600,
      batchMaxDocuments: 1000,
      now: () => clock,
      log: silentLogger,
    });
  });

  afterAll(async () => {
    await app.close();
    await db.close();
  });

  async function reserve(key: string): Promise<string> {
    const res = await app.inject({ method: "POST", url: "/v0/documents", headers: auth(key) });
    expect(res.statusCode).toBe(201);
    const body = res.json<{ docId: string; verifyUrl: string }>();
    expect(body.verifyUrl).toBe(`https://verify.example/d/${body.docId}`);
    return body.docId;
  }

  async function finalize(key: string, docId: string, docHash: Hex) {
    return app.inject({
      method: "PUT",
      url: `/v0/documents/${docId}`,
      headers: auth(key),
      payload: { docHash, meta: { docType: "ijazah", issuedOn: "2026-12-20" } },
    });
  }

  it("describes the issuer and lists its documents newest first with paging", async () => {
    const me = await app.inject({ method: "GET", url: "/v0/issuer", headers: auth(keyB) });
    expect(me.json()).toEqual({
      issuerId: issuerIdFromDid(DID_B),
      did: DID_B,
      displayName: "Kampus B",
    });
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) ids.push(await reserve(keyB));
    const page1 = await app.inject({
      method: "GET",
      url: "/v0/documents?status=reserved&limit=2",
      headers: auth(keyB),
    });
    expect(page1.statusCode).toBe(200);
    const body1 = page1.json<{ items: { docId: string; status: string }[]; next: string | null }>();
    expect(body1.items.map((d) => d.docId)).toEqual([ids[2], ids[1]]);
    expect(body1.next).not.toBeNull();
    const page2 = await app.inject({
      method: "GET",
      url: `/v0/documents?status=reserved&limit=2&before=${encodeURIComponent(body1.next ?? "")}`,
      headers: auth(keyB),
    });
    expect(page2.json<{ items: { docId: string }[] }>().items.map((d) => d.docId)).toEqual([
      ids[0],
    ]);
    const otherIssuer = await app.inject({
      method: "GET",
      url: "/v0/documents",
      headers: auth(keyA),
    });
    const seen = otherIssuer.json<{ items: { docId: string }[] }>().items.map((d) => d.docId);
    expect(seen.some((d) => ids.includes(d))).toBe(false);
    expect(
      (await app.inject({ method: "GET", url: "/v0/documents?limit=999", headers: auth(keyB) }))
        .statusCode,
    ).toBe(400);
    expect(
      (
        await app.inject({
          method: "GET",
          url: "/v0/documents?before=2026-12-22",
          headers: auth(keyB),
        })
      ).statusCode,
    ).toBe(400);
  });

  it("allows CORS only for configured origins", async () => {
    const preflight = await app.inject({
      method: "OPTIONS",
      url: "/v0/documents",
      headers: {
        origin: "https://dashboard.example",
        "access-control-request-method": "POST",
        "access-control-request-headers": "authorization",
      },
    });
    expect(preflight.statusCode).toBe(204);
    expect(preflight.headers["access-control-allow-origin"]).toBe("https://dashboard.example");
    const foreign = await app.inject({
      method: "GET",
      url: "/v0/issuer",
      headers: { ...auth(keyA), origin: "https://evil.example" },
    });
    expect(foreign.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("rejects requests without a valid API key", async () => {
    expect((await app.inject({ method: "POST", url: "/v0/documents" })).statusCode).toBe(401);
    const forged = generateApiKey();
    expect(
      (await app.inject({ method: "POST", url: "/v0/documents", headers: auth(forged) }))
        .statusCode,
    ).toBe(401);
    expect(
      (await app.inject({ method: "POST", url: "/v0/documents", headers: auth("hdk_short") }))
        .statusCode,
    ).toBe(401);
    expect((await app.inject({ method: "GET", url: "/healthz" })).statusCode).toBe(200);
  });

  it("validates the finalize body and rejects personal data fields", async () => {
    const docId = await reserve(keyA);
    const bad = await app.inject({
      method: "PUT",
      url: `/v0/documents/${docId}`,
      headers: auth(keyA),
      payload: {
        docHash: keccak256(toHex("x")),
        meta: { docType: "ijazah", issuedOn: "2026-12-20", holderName: "Budi" },
      },
    });
    expect(bad.statusCode).toBe(400);
    const badHash = await app.inject({
      method: "PUT",
      url: `/v0/documents/${docId}`,
      headers: auth(keyA),
      payload: { docHash: "0x1234", meta: { docType: "ijazah", issuedOn: "2026-12-20" } },
    });
    expect(badHash.statusCode).toBe(400);
    expect((await finalize(keyA, "not-a-doc-id", keccak256(toHex("x")))).statusCode).toBe(400);
  });

  it("keeps issuers isolated from each other", async () => {
    const docId = await reserve(keyA);
    expect((await finalize(keyB, docId, keccak256(toHex("iso")))).statusCode).toBe(404);
    const read = await app.inject({
      method: "GET",
      url: `/v0/documents/${docId}`,
      headers: auth(keyB),
    });
    expect(read.statusCode).toBe(404);
  });

  it("finalizes once and refuses a duplicate hash from the same issuer", async () => {
    const first = await reserve(keyA);
    const hash = keccak256(toHex("dup"));
    expect((await finalize(keyA, first, hash)).statusCode).toBe(202);
    expect((await finalize(keyA, first, hash)).statusCode).toBe(409);
    const second = await reserve(keyA);
    const dup = await finalize(keyA, second, hash);
    expect(dup.statusCode).toBe(409);
    expect(dup.json<{ error: string }>().error).toBe("duplicate_document");
  });

  it("batches, signs and anchors documents, then serves proofs that check out", async () => {
    const docsA: { docId: string; hash: Hex }[] = [];
    for (let i = 0; i < 5; i++) {
      const docId = await reserve(keyA);
      const hash = keccak256(toHex(`a-${String(i)}`));
      expect((await finalize(keyA, docId, hash)).statusCode).toBe(202);
      docsA.push({ docId, hash });
    }
    const docB = await reserve(keyB);
    expect((await finalize(keyB, docB, keccak256(toHex("b-0")))).statusCode).toBe(202);

    expect(await pipeline.sealIssuerBatches()).toBe(0);
    clock += 1n;
    expect(await pipeline.sealIssuer(issuerIdFromDid(DID_A))).not.toBeNull();
    expect(await pipeline.sealIssuer(issuerIdFromDid(DID_B))).not.toBeNull();
    expect(await pipeline.sealIssuer(issuerIdFromDid(DID_B))).toBeNull();
    expect(await pipeline.buildPendingSuperBatch()).not.toBeNull();
    expect(await pipeline.buildPendingSuperBatch()).toBeNull();
    expect(await pipeline.advanceSuperBatches()).toBe(1);
    expect(chain.anchors).toHaveLength(1);

    const target = docsA[2];
    if (target === undefined) throw new Error("missing document");
    const res = await app.inject({
      method: "GET",
      url: `/v0/documents/${target.docId}`,
      headers: auth(keyA),
    });
    expect(res.statusCode).toBe(200);
    const body = res.json<{ status: string; proof: unknown }>();
    expect(body.status).toBe("anchored");
    const proof = parseProof(body.proof);
    expect(proof.doc.docId).toBe(docIdFromBase64Url(target.docId));
    expect(proof.doc.docHash).toBe(target.hash);
    expect(proof.issuer.leafCount).toBeGreaterThanOrEqual(5);
    expect(proof.anchor.chains[0]?.batchId).toBe(1);

    const issuerId = issuerIdFromDid(DID_A);
    const leaf = documentLeaf({
      issuerId,
      docId: proof.doc.docId,
      docHash: proof.doc.docHash,
      salt: proof.doc.salt,
      metaHash: metaHash(proof.doc.meta),
    });
    expect(processProof(leaf, proof.issuer.path)).toBe(proof.issuer.root);
    const digest = issuerBatchDigest({
      issuerId,
      issuerRoot: proof.issuer.root,
      batchSeq: BigInt(proof.issuer.batchSeq),
      leafCount: proof.issuer.leafCount,
      issuedAt: BigInt(proof.issuer.issuedAt),
    });
    expect(await recoverAddress({ hash: digest, signature: proof.issuer.signature })).toBe(
      privateKeyToAddress(KEY_A),
    );
    expect(chain.anchors[0]?.superRoot).toBe(proof.anchor.superRoot);
  });

  it("signs revocations with the issuer key and refuses documents that are not anchored", async () => {
    const pending = await reserve(keyA);
    const notAnchored = await app.inject({
      method: "POST",
      url: `/v0/documents/${pending}/revoke`,
      headers: auth(keyA),
      payload: { reason: 1 },
    });
    expect(notAnchored.statusCode).toBe(409);

    const docId = await reserve(keyA);
    expect((await finalize(keyA, docId, keccak256(toHex("to-revoke")))).statusCode).toBe(202);
    clock += 1n;
    await pipeline.sealIssuer(issuerIdFromDid(DID_A));
    await pipeline.buildPendingSuperBatch();
    await pipeline.advanceSuperBatches();

    const guardianOnly = await app.inject({
      method: "POST",
      url: `/v0/documents/${docId}/revoke`,
      headers: auth(keyA),
      payload: { reason: 4 },
    });
    expect(guardianOnly.statusCode).toBe(400);

    const ok = await app.inject({
      method: "POST",
      url: `/v0/documents/${docId}/revoke`,
      headers: auth(keyA),
      payload: { reason: 2 },
    });
    expect(ok.statusCode).toBe(200);
    const sent = chain.revocations.at(-1);
    if (sent === undefined) throw new Error("no revocation submitted");
    expect(sent.reason).toBe(2);
    expect(
      await recoverAddress({
        hash: revocationDigest({ issuerId: sent.issuerId, leaf: sent.leaf, reason: 2 }),
        signature: sent.signature,
      }),
    ).toBe(privateKeyToAddress(KEY_A));

    const again = await app.inject({
      method: "POST",
      url: `/v0/documents/${docId}/revoke`,
      headers: auth(keyA),
      payload: { reason: 2 },
    });
    expect(again.statusCode).toBe(409);
  });

  it("retries a reverted anchor and gives up after five attempts", async () => {
    const latest = async () =>
      (
        await db.pool.query<{ status: string; attempts: number }>(
          "SELECT status, attempts FROM super_batches ORDER BY id DESC LIMIT 1",
        )
      ).rows[0];

    const retried = await reserve(keyB);
    expect((await finalize(keyB, retried, keccak256(toHex("reverts-once")))).statusCode).toBe(202);
    clock += 1n;
    await pipeline.sealIssuer(issuerIdFromDid(DID_B));
    await pipeline.buildPendingSuperBatch();
    chain.revertNext = 1;
    expect(await pipeline.advanceSuperBatches()).toBe(0);
    expect(await latest()).toEqual({ status: "built", attempts: 1 });
    expect(await pipeline.advanceSuperBatches()).toBe(1);
    expect((await latest())?.status).toBe("confirmed");

    const doomed = await reserve(keyB);
    expect((await finalize(keyB, doomed, keccak256(toHex("reverts-always")))).statusCode).toBe(202);
    clock += 1n;
    await pipeline.sealIssuer(issuerIdFromDid(DID_B));
    await pipeline.buildPendingSuperBatch();
    chain.revertNext = 5;
    for (let i = 0; i < 5; i++) expect(await pipeline.advanceSuperBatches()).toBe(0);
    expect(await latest()).toEqual({ status: "failed", attempts: 5 });
  });

  it("adopts an anchor that is already on chain instead of sending it twice", async () => {
    const docId = await reserve(keyA);
    expect((await finalize(keyA, docId, keccak256(toHex("already-anchored")))).statusCode).toBe(
      202,
    );
    clock += 1n;
    await pipeline.sealIssuer(issuerIdFromDid(DID_A));
    const id = await pipeline.buildPendingSuperBatch();
    const row = await db.pool.query<{ super_root: Buffer }>(
      "SELECT super_root FROM super_batches WHERE id = $1",
      [String(id)],
    );
    const stored = row.rows[0]?.super_root;
    if (stored === undefined) throw new Error("super batch missing");
    const root = bytesToHex(new Uint8Array(stored));
    chain.onchain.set(root, {
      batchId: 99n,
      blockNumber: 500n,
      txHash: keccak256(toHex("earlier")),
    });
    const sentBefore = chain.anchors.length;
    expect(await pipeline.advanceSuperBatches()).toBe(1);
    expect(chain.anchors.length).toBe(sentBefore);
    const res = await app.inject({
      method: "GET",
      url: `/v0/documents/${docId}`,
      headers: auth(keyA),
    });
    expect(parseProof(res.json<{ proof: unknown }>().proof).anchor.chains[0]?.batchId).toBe(99);
  });
});
