import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { keccak256, toHex, type Hex } from "viem";
import {
  auditPayloadText,
  auditRowHash,
  issuerIdFromDid,
  type ChainReader,
} from "@hashdocket/proof-format";
import { verifyIssuerAudit } from "../src/audit-verify.js";
import { hashApiKey, generateApiKey } from "../src/keys.js";
import { IssuancePipeline } from "../src/pipeline.js";
import { SignerFactory } from "../src/signer-factory.js";
import { StaffStore } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { createTestDb, type TestDb } from "./db.js";
import { FakeChain, silentLogger } from "./fakes.js";

const url = process.env.TEST_DATABASE_URL;
const DID = "did:web:audit-chain.example";
const issuerId = issuerIdFromDid(DID);

describe.skipIf(url === undefined)("hash-chained audit log with anchored checkpoints", () => {
  let db: TestDb;
  let store: IssuanceStore;
  let staff: StaffStore;
  let pipeline: IssuancePipeline;
  const chain = new FakeChain();
  const reader: ChainReader = {
    getAnchor: (a) => {
      for (const [superRoot, r] of chain.onchain) {
        if (Number(r.batchId) === a.batchId) return Promise.resolve({ superRoot, timestamp: 1n });
      }
      return Promise.resolve(null);
    },
    getIssuerStatus: () => Promise.reject(new Error("unused")),
    getKeyStatus: () => Promise.reject(new Error("unused")),
    getRevocation: () => Promise.reject(new Error("unused")),
  };
  const actor = { kind: "api_key" } as const;

  beforeAll(async () => {
    db = await createTestDb(url ?? "");
    store = new IssuanceStore(db.pool);
    staff = new StaffStore(db.pool);
    await store.createIssuer({
      issuerId,
      did: DID,
      displayName: "Audit",
      signerKind: "local-dev",
      signerRef: "HD_AUDIT_KEY",
      apiKeyHash: hashApiKey(generateApiKey()),
    });
    pipeline = new IssuancePipeline({
      store,
      signers: new SignerFactory({
        nodeEnv: "test",
        env: { HD_AUDIT_KEY: keccak256(toHex("audit key")) },
      }),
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
      auditCheckpointSeconds: 0,
      now: () => 1_766_600_000n,
      log: silentLogger,
    });
  });

  afterAll(async () => {
    await db.close();
  });

  it("chains concurrent entries without gaps", async () => {
    await Promise.all(
      Array.from({ length: 12 }, (_, i) =>
        staff.audit(db.pool, { issuerId, actor, action: "document.reserved", details: { n: i } }),
      ),
    );
    const { rows } = await staff.auditChain(issuerId);
    expect(rows.map((r) => r.seq)).toEqual(Array.from({ length: 12 }, (_, i) => i + 1));
    const result = await verifyIssuerAudit(staff, store, issuerId, reader);
    expect(result).toMatchObject({ ok: true, chain: { ok: true, length: 12 }, checkpoints: [] });
  });

  it("anchors a checkpoint of the chain head even when no documents are pending", async () => {
    expect(await pipeline.runOnce()).toEqual({ sealed: 0, built: true, confirmed: 1 });
    const result = await verifyIssuerAudit(staff, store, issuerId, reader);
    expect(result.ok).toBe(true);
    expect(result.checkpoints).toHaveLength(1);
    expect(result.checkpoints[0]).toMatchObject({ seq: 12, status: "anchored", batchId: 1 });
    expect(result.checkpoints[0]?.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(result.lastAnchoredSeq).toBe(12);
    expect(await pipeline.runOnce()).toEqual({ sealed: 0, built: false, confirmed: 0 });

    const missing = await verifyIssuerAudit(staff, store, issuerId, {
      ...reader,
      getAnchor: () => Promise.resolve(null),
    });
    expect(missing.ok).toBe(false);
    expect(missing.checkpoints[0]?.status).toBe("not_on_chain");
    const down = await verifyIssuerAudit(staff, store, issuerId, {
      ...reader,
      getAnchor: () => Promise.reject(new Error("rpc down")),
    });
    expect(down.checkpoints[0]?.status).toBe("chain_unavailable");
  });

  it("refuses inserts that skip, fork or misdescribe the chain", async () => {
    const { rows } = await staff.auditChain(issuerId);
    const head = rows.at(-1);
    if (head === undefined) throw new Error("no head");
    const insert = (seq: number, prev: Hex, payloadAction: string, columnAction: string) => {
      const payload = auditPayloadText({
        v: 0,
        issuerId,
        seq,
        actorKind: "cli",
        staffId: null,
        action: payloadAction,
        docId: null,
        details: {},
        at: "2026-12-22T10:00:00.000Z",
      });
      return db.pool.query(
        `INSERT INTO audit_log (issuer_id, actor_kind, action, details, seq, prev_hash, row_hash, payload)
         VALUES ($1, 'cli', $2, '{}', $3, $4, $5, $6)`,
        [
          Buffer.from(issuerId.slice(2), "hex"),
          columnAction,
          seq,
          Buffer.from(prev.slice(2), "hex"),
          Buffer.from(auditRowHash(prev, payload).slice(2), "hex"),
          payload,
        ],
      );
    };
    await expect(insert(head.seq + 2, head.rowHash, "staff.login", "staff.login")).rejects.toThrow(
      /does not follow/,
    );
    await expect(
      insert(head.seq + 1, `0x${"00".repeat(32)}`, "staff.login", "staff.login"),
    ).rejects.toThrow(/does not link/);
    await expect(insert(head.seq + 1, head.rowHash, "staff.login", "staff.logout")).rejects.toThrow(
      /does not match its columns/,
    );
    await expect(
      db.pool.query(
        "INSERT INTO audit_log (issuer_id, actor_kind, action) VALUES ($1, 'cli', 'staff.login')",
        [Buffer.from(issuerId.slice(2), "hex")],
      ),
    ).rejects.toThrow(/hash-chained/);
  });

  it("detects a rewritten history against the anchored checkpoint", async () => {
    await db.pool.query("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update");
    const { rows } = await staff.auditChain(issuerId);
    let prev = rows[3]?.rowHash;
    if (prev === undefined) throw new Error("missing row");
    for (const row of rows.slice(4)) {
      const parsed = JSON.parse(row.payload) as Parameters<typeof auditPayloadText>[0];
      const payload = auditPayloadText({ ...parsed, details: { n: 999 } });
      const rowHash = auditRowHash(prev, payload);
      await db.pool.query(
        "UPDATE audit_log SET payload = $3, details = '{\"n\":999}', prev_hash = $4, row_hash = $5 WHERE issuer_id = $1 AND seq = $2",
        [
          Buffer.from(issuerId.slice(2), "hex"),
          row.seq,
          payload,
          Buffer.from(prev.slice(2), "hex"),
          Buffer.from(rowHash.slice(2), "hex"),
        ],
      );
      prev = rowHash;
    }
    await db.pool.query("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update");

    const result = await verifyIssuerAudit(staff, store, issuerId, reader);
    expect(result.chain.ok).toBe(true);
    expect(result.checkpoints).toEqual([{ seq: 12, status: "head_mismatch" }]);
    expect(result.ok).toBe(false);
  });
});
