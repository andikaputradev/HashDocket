import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { keccak256, toHex, type Address } from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { issuerIdFromDid } from "@hashdocket/proof-format";
import { buildIssuerApp } from "../src/app.js";
import { SESSION_COOKIE, hashToken, newToken } from "../src/auth.js";
import { KeyWatcher } from "../src/key-watch.js";
import { generateApiKey, hashApiKey } from "../src/keys.js";
import { Revoker } from "../src/revoker.js";
import { SignerFactory } from "../src/signer-factory.js";
import { StaffStore, type StaffRole } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { TEST_AUTH, createTestDb, type TestDb } from "./db.js";
import { FakeChain, FakeKeyRegistry, silentLogger } from "./fakes.js";

const url = process.env.TEST_DATABASE_URL;
const ORIGIN = "https://dashboard.example";
const DID = "did:web:key-alerts.example";
const issuerId = issuerIdFromDid(DID);
const ISSUER_KEY = keccak256(toHex("key alerts issuer"));
const rogue = privateKeyToAddress(keccak256(toHex("key alerts rogue")));
const late = privateKeyToAddress(keccak256(toHex("key alerts late")));
const planned = privateKeyToAddress(keccak256(toHex("key alerts planned")));

describe.skipIf(url === undefined)("unknown key alerts over the issuer API", () => {
  let db: TestDb;
  let app: FastifyInstance;
  let store: IssuanceStore;
  let staff: StaffStore;
  const registry = new FakeKeyRegistry();
  const signers = new SignerFactory({ nodeEnv: "test", env: { HD_ALERT_KEY: ISSUER_KEY } });
  const apiKey = generateApiKey();
  let clock = 5_000n;
  const cookies = new Map<StaffRole, string>();

  async function sessionFor(role: StaffRole): Promise<string> {
    const id = await staff.createStaff(db.pool, {
      issuerId,
      displayName: `Staf ${role}`,
      role,
      createdBy: null,
    });
    const token = newToken();
    await staff.createSession(db.pool, hashToken(token), id, 3600);
    return `${SESSION_COOKIE}=${token}`;
  }

  function call(method: "GET" | "POST", path: string, cookie: string, body?: unknown) {
    return app.inject({
      method,
      url: path,
      headers: { cookie, origin: ORIGIN },
      ...(body === undefined ? {} : { payload: body as Record<string, unknown> }),
    });
  }

  beforeAll(async () => {
    db = await createTestDb(url ?? "");
    store = new IssuanceStore(db.pool);
    staff = new StaffStore(db.pool);
    await store.createIssuer({
      issuerId,
      did: DID,
      displayName: "Key Alerts",
      signerKind: "local-dev",
      signerRef: "HD_ALERT_KEY",
      apiKeyHash: hashApiKey(apiKey),
    });
    for (const role of ["admin", "operator", "viewer"] as const) {
      cookies.set(role, await sessionFor(role));
    }
    app = await buildIssuerApp({
      config: {
        NODE_ENV: "test",
        LOG_LEVEL: "silent",
        RATE_LIMIT_MAX: 10_000,
        TRUST_PROXY: false,
        VERIFY_BASE_URL: "https://verify.example",
        ALLOWED_ORIGINS: [ORIGIN],
      },
      auth: TEST_AUTH,
      store,
      staff,
      revoker: new Revoker(store, staff, signers, new FakeChain()),
      keys: { registry, signers, now: () => clock },
    });
    const watcher = new KeyWatcher({ store, staff, signers, registry, log: silentLogger });
    await watcher.scan();
    await store.withTransaction((tx) => store.expectKey(tx, issuerId, planned));
    registry.add(issuerId, privateKeyToAddress(ISSUER_KEY), 1_000n);
    registry.add(issuerId, planned, 6_000n);
    registry.add(issuerId, rogue, 9_000n);
    registry.add(issuerId, late, 4_000n);
    await watcher.scan();
  });

  afterAll(async () => {
    await app.close();
    await db.close();
  });

  const admin = () => cookies.get("admin") ?? "";
  const viewer = () => cookies.get("viewer") ?? "";
  const operator = () => cookies.get("operator") ?? "";

  it("lists only unknown keys, with their live state, to every staff role", async () => {
    for (const cookie of [admin(), operator(), viewer()]) {
      const res = await call("GET", "/v0/keys/alerts", cookie);
      expect(res.statusCode).toBe(200);
      const body = res.json<{ now: number; alerts: { signer: Address; state: string }[] }>();
      expect(body.now).toBe(5000);
      expect(body.alerts.map((a) => [a.signer, a.state])).toEqual([
        [late, "active"],
        [rogue, "pending"],
      ]);
    }
  });

  it("lets only admins act on an alert", async () => {
    for (const cookie of [operator(), viewer()]) {
      expect((await call("POST", `/v0/keys/alerts/${rogue}/reject`, cookie, {})).statusCode).toBe(
        403,
      );
      expect(
        (await call("POST", `/v0/keys/alerts/${rogue}/dismiss`, cookie, { confirmSigner: rogue }))
          .statusCode,
      ).toBe(403);
    }
    const noOrigin = await app.inject({
      method: "POST",
      url: `/v0/keys/alerts/${rogue}/reject`,
      headers: { cookie: admin() },
      payload: {},
    });
    expect(noOrigin.statusCode).toBe(403);
    expect(registry.rejections).toHaveLength(0);
  });

  it("rejects a pending unknown key on chain and closes the alert", async () => {
    const res = await call("POST", `/v0/keys/alerts/${rogue}/reject`, admin(), {});
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ signer: rogue, state: "blocked" });
    expect(registry.rejections).toHaveLength(1);
    const after = await call("GET", "/v0/keys/alerts", admin());
    expect(after.json<{ alerts: { signer: Address }[] }>().alerts.map((a) => a.signer)).toEqual([
      late,
    ]);
    const { rows } = await staff.auditChain(issuerId);
    const last = JSON.parse(rows.at(-1)?.payload ?? "{}") as {
      action: string;
      actorKind: string;
    };
    expect(last).toMatchObject({ action: "issuer.key_rejected", actorKind: "staff" });
  });

  it("refuses to reject a key that is already active", async () => {
    const res = await call("POST", `/v0/keys/alerts/${late}/reject`, admin(), {});
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: "key_already_active" });
  });

  it("dismisses an alert only with a matching confirmation", async () => {
    const wrong = await call("POST", `/v0/keys/alerts/${late}/dismiss`, admin(), {
      confirmSigner: rogue,
    });
    expect(wrong.statusCode).toBe(400);
    const ok = await call("POST", `/v0/keys/alerts/${late}/dismiss`, admin(), {
      confirmSigner: late.toLowerCase(),
    });
    expect(ok.statusCode).toBe(200);
    expect(await store.isExpectedKey(issuerId, late)).toBe(true);
    const after = await call("GET", "/v0/keys/alerts", admin());
    expect(after.json<{ alerts: unknown[] }>().alerts).toHaveLength(0);
    const again = await call("POST", `/v0/keys/alerts/${late}/dismiss`, admin(), {
      confirmSigner: late,
    });
    expect(again.statusCode).toBe(404);
  });

  it("reports an unknown chain state instead of guessing when the registry fails", async () => {
    registry.add(issuerId, privateKeyToAddress(keccak256(toHex("key alerts outage"))), 9_500n);
    await new KeyWatcher({ store, staff, signers, registry, log: silentLogger }).scan();
    const original = registry.keyOf.bind(registry);
    registry.keyOf = () => Promise.reject(new Error("rpc down"));
    clock = 5_100n;
    const res = await call("GET", "/v0/keys/alerts", viewer());
    registry.keyOf = original;
    expect(res.json<{ alerts: { state: string }[] }>().alerts.map((a) => a.state)).toEqual([
      "unknown",
    ]);
  });
});
