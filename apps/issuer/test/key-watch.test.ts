import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { keccak256, recoverAddress, toHex, zeroAddress, type Address, type Hex } from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { issuerIdFromDid, keyRejectionDigest, verifyAuditChain } from "@hashdocket/proof-format";
import type { KeyAddedEvent, KeyRegistry, OnChainKey } from "../src/key-registry.js";
import { KeyWatcher, rejectPendingKey } from "../src/key-watch.js";
import { generateApiKey, hashApiKey } from "../src/keys.js";
import type { Logger } from "../src/pipeline.js";
import { SignerFactory } from "../src/signer-factory.js";
import { StaffStore } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { createTestDb, type TestDb } from "./db.js";

const url = process.env.TEST_DATABASE_URL;
const DID = "did:web:key-watch.example";
const issuerId = issuerIdFromDid(DID);
const ISSUER_KEY = keccak256(toHex("key watch issuer"));
const issuerAddress = privateKeyToAddress(ISSUER_KEY);
const expectedNext = privateKeyToAddress(keccak256(toHex("key watch planned rotation")));
const rogue = privateKeyToAddress(keccak256(toHex("key watch rogue")));
const outsiderIssuer = issuerIdFromDid("did:web:not-ours.example");

class FakeKeyRegistry implements KeyRegistry {
  readonly caip2 = "eip155:31337";
  readonly address: Address = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
  block = 100n;
  readonly events: KeyAddedEvent[] = [];
  readonly keys = new Map<string, OnChainKey>();
  readonly rejections: { issuerId: Hex; signer: Address; signature: Hex }[] = [];
  readonly ranges: [bigint, bigint][] = [];

  add(id: Hex, signer: Address, validFrom: bigint): void {
    this.block += 1n;
    this.events.push({
      issuerId: id,
      signer,
      validFrom,
      blockNumber: this.block,
      txHash: keccak256(toHex(`add-${signer}-${String(this.block)}`)),
    });
    this.keys.set(`${id}:${signer.toLowerCase()}`, {
      validFrom,
      validUntil: 0n,
      compromisedAt: 0n,
    });
  }

  latestBlock(): Promise<bigint> {
    return Promise.resolve(this.block);
  }

  keyAddedEvents(fromBlock: bigint, toBlock: bigint): Promise<KeyAddedEvent[]> {
    this.ranges.push([fromBlock, toBlock]);
    return Promise.resolve(
      this.events.filter((e) => e.blockNumber >= fromBlock && e.blockNumber <= toBlock),
    );
  }

  keyOf(id: Hex, signer: Address): Promise<OnChainKey> {
    return Promise.resolve(
      this.keys.get(`${id}:${signer.toLowerCase()}`) ?? {
        validFrom: 0n,
        validUntil: 0n,
        compromisedAt: 0n,
      },
    );
  }

  submitRejection(id: Hex, signer: Address, signature: Hex): Promise<Hex> {
    this.rejections.push({ issuerId: id, signer, signature });
    const key = this.keys.get(`${id}:${signer.toLowerCase()}`);
    if (key !== undefined) {
      this.keys.set(`${id}:${signer.toLowerCase()}`, { ...key, compromisedAt: key.validFrom });
    }
    return Promise.resolve(keccak256(toHex(`reject-${signer}`)));
  }

  waitForSuccess(): Promise<boolean> {
    return Promise.resolve(true);
  }
}

describe.skipIf(url === undefined)("watching key additions on chain", () => {
  let db: TestDb;
  let store: IssuanceStore;
  let staff: StaffStore;
  const signers = new SignerFactory({ nodeEnv: "test", env: { HD_KEY_WATCH: ISSUER_KEY } });
  const registry = new FakeKeyRegistry();
  const warnings: { obj: object; msg: string }[] = [];
  const log: Logger = {
    info: () => undefined,
    warn: (obj, msg) => warnings.push({ obj, msg }),
    error: () => undefined,
  };

  beforeAll(async () => {
    db = await createTestDb(url ?? "");
    store = new IssuanceStore(db.pool);
    staff = new StaffStore(db.pool);
    await store.createIssuer({
      issuerId,
      did: DID,
      displayName: "Key Watch",
      signerKind: "local-dev",
      signerRef: "HD_KEY_WATCH",
      apiKeyHash: hashApiKey(generateApiKey()),
    });
  });

  afterAll(async () => {
    await db.close();
  });

  it("starts at the current block, then records each key added to our issuers", async () => {
    const watcher = new KeyWatcher({ store, staff, signers, registry, log, maxBlockRange: 2n });
    registry.add(issuerId, zeroAddress, 1n);
    expect(await watcher.scan()).toBeNull();
    expect(await watcher.scan()).toBeNull();

    await store.withTransaction((tx) => store.expectKey(tx, issuerId, expectedNext));
    registry.add(issuerId, issuerAddress, 1_000n);
    registry.add(outsiderIssuer, rogue, 1_000n);
    registry.add(issuerId, expectedNext, 2_000n);
    registry.add(issuerId, rogue, 3_000n);

    const first = await watcher.scan();
    expect(first).toEqual({ fromBlock: 102n, toBlock: 103n, events: 1, unexpected: 0 });
    const second = await watcher.scan();
    expect(second).toEqual({ fromBlock: 104n, toBlock: 105n, events: 2, unexpected: 1 });
    expect(await watcher.scan()).toBeNull();

    const { rows } = await staff.auditChain(issuerId);
    const actions = rows.map((r) => JSON.parse(r.payload) as { action: string; actorKind: string });
    expect(actions.map((a) => a.action)).toEqual([
      "issuer.key_added_on_chain",
      "issuer.key_added_on_chain",
      "issuer.unexpected_key_added",
    ]);
    expect(actions.every((a) => a.actorKind === "system")).toBe(true);
    expect(verifyAuditChain(issuerId, rows)).toMatchObject({ ok: true, length: 3 });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.obj).toMatchObject({ signer: rogue });
  });

  it("rejects only a pending key that is not the issuer's own", async () => {
    const deps = { store, staff, signers, registry, now: () => 2_500n };
    const issuer = await store.issuerById(issuerId);
    if (issuer === null) throw new Error("issuer missing");
    const actor = { kind: "cli" } as const;

    expect(await rejectPendingKey(deps, issuer, issuerAddress, actor)).toEqual({
      kind: "own_key",
    });
    expect(
      await rejectPendingKey(deps, issuer, privateKeyToAddress(keccak256(toHex("x"))), actor),
    ).toEqual({ kind: "unknown_key" });
    expect(await rejectPendingKey(deps, issuer, expectedNext, actor)).toEqual({
      kind: "already_active",
      validFrom: 2_000n,
    });

    const outcome = await rejectPendingKey(deps, issuer, rogue, actor);
    expect(outcome).toMatchObject({ kind: "rejected", validFrom: 3_000n });
    const submitted = registry.rejections.at(-1);
    if (submitted === undefined) throw new Error("nothing submitted");
    const digest = keyRejectionDigest({ issuerId, signer: rogue, validFrom: 3_000n });
    expect(await recoverAddress({ hash: digest, signature: submitted.signature })).toBe(
      issuerAddress,
    );
    expect(await rejectPendingKey(deps, issuer, rogue, actor)).toEqual({
      kind: "already_rejected",
    });

    const { rows } = await staff.auditChain(issuerId);
    expect(JSON.parse(rows.at(-1)?.payload ?? "{}")).toMatchObject({
      action: "issuer.key_rejected",
      details: { signer: rogue, validFrom: 3000 },
    });
    expect(registry.rejections).toHaveLength(1);
  });
});
