import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { keccak256, toHex } from "viem";
import { issuerIdFromDid } from "@hashdocket/proof-format";
import { buildIssuerApp } from "../src/app.js";
import { SESSION_COOKIE, hashToken, newToken } from "../src/auth.js";
import { generateApiKey, hashApiKey } from "../src/keys.js";
import { IssuancePipeline } from "../src/pipeline.js";
import { Revoker } from "../src/revoker.js";
import { SignerFactory } from "../src/signer-factory.js";
import { StaffStore } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { SoftwareAuthenticator } from "./authenticator.js";
import { TEST_AUTH, createTestDb, type TestDb } from "./db.js";
import { FakeChain, silentLogger } from "./fakes.js";

const url = process.env.TEST_DATABASE_URL;
const ORIGIN = "https://dashboard.example";
const CLIENT = { origin: ORIGIN, rpId: "dashboard.example" };
const DID = "did:web:kampus-passkey.example";
const ISSUER_KEY = keccak256(toHex("hashdocket.test.issuer.passkey"));

interface Session {
  readonly cookie: string;
  readonly authenticator: SoftwareAuthenticator;
}

describe.skipIf(url === undefined)("passkey sign-in, roles and audit trail", () => {
  let db: TestDb;
  let app: FastifyInstance;
  let staffStore: StaffStore;
  let pipeline: IssuancePipeline;
  const apiKey = generateApiKey();
  const issuerId = issuerIdFromDid(DID);
  let admin: Session;
  let operator: Session;
  let viewer: Session;
  let clock = 1_766_500_000n;

  function cookieOf(res: LightMyRequestResponse): string {
    const raw = res.headers["set-cookie"];
    const header = Array.isArray(raw) ? raw.join(";") : (raw ?? "");
    const match = new RegExp(`${SESSION_COOKIE}=([A-Za-z0-9_-]{43})`).exec(header);
    if (match?.[1] === undefined) throw new Error(`no session cookie in ${String(res.statusCode)}`);
    return `${SESSION_COOKIE}=${match[1]}`;
  }

  function call(
    method: "GET" | "POST" | "PUT",
    path: string,
    opts: { cookie?: string; origin?: string | null; body?: unknown } = {},
  ) {
    const headers: Record<string, string> = {};
    if (opts.cookie !== undefined) headers.cookie = opts.cookie;
    const origin = opts.origin === undefined ? ORIGIN : opts.origin;
    if (origin !== null) headers.origin = origin;
    return app.inject({
      method,
      url: path,
      headers,
      ...(opts.body === undefined ? {} : { payload: opts.body as Record<string, unknown> }),
    });
  }

  async function enroll(inviteToken: string): Promise<Session> {
    const authenticator = new SoftwareAuthenticator();
    const opt = await call("POST", "/v0/auth/register/options", { body: { inviteToken } });
    expect(opt.statusCode).toBe(200);
    const { challengeId, options } = opt.json<{
      challengeId: string;
      options: { challenge: string; user: { id: string }; rp: { id: string } };
    }>();
    expect(options.rp.id).toBe("dashboard.example");
    const verify = await call("POST", "/v0/auth/register/verify", {
      body: { inviteToken, challengeId, response: authenticator.register(options, CLIENT) },
    });
    expect(verify.statusCode, verify.body).toBe(200);
    return { cookie: cookieOf(verify), authenticator };
  }

  async function login(authenticator: SoftwareAuthenticator, client = CLIENT) {
    const opt = await call("POST", "/v0/auth/login/options", { body: {} });
    const { challengeId, options } = opt.json<{
      challengeId: string;
      options: { challenge: string };
    }>();
    const res = await call("POST", "/v0/auth/login/verify", {
      body: { challengeId, response: authenticator.login(options, client) },
    });
    return { res, challengeId, options };
  }

  function tokenOf(inviteUrl: string): string {
    const token = new URL(inviteUrl).hash.replace("#invite=", "");
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    return token;
  }

  beforeAll(async () => {
    db = await createTestDb(url ?? "");
    const store = new IssuanceStore(db.pool);
    staffStore = new StaffStore(db.pool);
    await store.createIssuer({
      issuerId,
      did: DID,
      displayName: "Kampus Passkey",
      signerKind: "local-dev",
      signerRef: "HD_PASSKEY_ISSUER_KEY",
      apiKeyHash: hashApiKey(apiKey),
    });
    const signers = new SignerFactory({
      nodeEnv: "test",
      env: { HD_PASSKEY_ISSUER_KEY: ISSUER_KEY },
    });
    const chain = new FakeChain();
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
      staff: staffStore,
      revoker: new Revoker(store, staffStore, signers, chain),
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

  it("enrolls the first admin from a one-time invite and sets a hardened session cookie", async () => {
    const token = newToken();
    const adminId = await staffStore.createStaff(db.pool, {
      issuerId,
      displayName: "Admin Kampus",
      role: "admin",
      createdBy: null,
    });
    await staffStore.createInvite(db.pool, adminId, hashToken(token), 3600);

    const noOrigin = await call("POST", "/v0/auth/register/options", {
      origin: null,
      body: { inviteToken: token },
    });
    expect(noOrigin.statusCode).toBe(403);

    const authenticator = new SoftwareAuthenticator();
    const opt = await call("POST", "/v0/auth/register/options", { body: { inviteToken: token } });
    const { challengeId, options } = opt.json<{
      challengeId: string;
      options: { challenge: string; user: { id: string }; authenticatorSelection: unknown };
    }>();
    expect(options.authenticatorSelection).toMatchObject({
      residentKey: "required",
      userVerification: "required",
    });
    const res = await call("POST", "/v0/auth/register/verify", {
      body: { inviteToken: token, challengeId, response: authenticator.register(options, CLIENT) },
    });
    expect(res.statusCode, res.body).toBe(200);
    const setCookie = String(res.headers["set-cookie"]);
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/Secure/);
    expect(setCookie).toMatch(/SameSite=Strict/);
    admin = { cookie: cookieOf(res), authenticator };

    const reuse = await call("POST", "/v0/auth/register/options", { body: { inviteToken: token } });
    expect(reuse.statusCode).toBe(404);

    const me = await call("GET", "/v0/auth/me", { cookie: admin.cookie });
    expect(me.json()).toMatchObject({
      staff: { displayName: "Admin Kampus", role: "admin", passkeys: 1 },
      issuer: { did: DID },
    });
  });

  it("refuses a registration made for another origin", async () => {
    const created = await call("POST", "/v0/staff", {
      cookie: admin.cookie,
      body: { displayName: "Staf Asing", role: "viewer" },
    });
    const token = tokenOf(created.json<{ inviteUrl: string }>().inviteUrl);
    const opt = await call("POST", "/v0/auth/register/options", { body: { inviteToken: token } });
    const { challengeId, options } = opt.json<{
      challengeId: string;
      options: { challenge: string; user: { id: string } };
    }>();
    const res = await call("POST", "/v0/auth/register/verify", {
      body: {
        inviteToken: token,
        challengeId,
        response: new SoftwareAuthenticator().register(options, {
          origin: "https://phishing.example",
          rpId: "dashboard.example",
        }),
      },
    });
    expect(res.statusCode).toBe(400);
  });

  it("signs in with a passkey and rejects replays, wrong origins and cloned authenticators", async () => {
    const ok = await login(admin.authenticator);
    expect(ok.res.statusCode, ok.res.body).toBe(200);
    admin = { ...admin, cookie: cookieOf(ok.res) };

    const replay = await call("POST", "/v0/auth/login/verify", {
      body: {
        challengeId: ok.challengeId,
        response: admin.authenticator.login(ok.options, CLIENT),
      },
    });
    expect(replay.statusCode).toBe(400);

    const phishing = await login(admin.authenticator, {
      origin: "https://phishing.example",
      rpId: "dashboard.example",
    });
    expect(phishing.res.statusCode).toBe(401);

    const clone = admin.authenticator.clone();
    expect((await login(admin.authenticator)).res.statusCode).toBe(200);
    clone.counter = 0;
    expect((await login(clone)).res.statusCode).toBe(401);

    const noUv = await call("POST", "/v0/auth/login/options", { body: {} });
    const noUvBody = noUv.json<{ challengeId: string; options: { challenge: string } }>();
    const presenceOnly = await call("POST", "/v0/auth/login/verify", {
      body: {
        challengeId: noUvBody.challengeId,
        response: admin.authenticator.login(noUvBody.options, CLIENT, 0x01),
      },
    });
    expect(presenceOnly.statusCode).toBe(401);
  });

  it("lets the admin invite staff with roles and enforces those roles", async () => {
    const op = await call("POST", "/v0/staff", {
      cookie: admin.cookie,
      body: { displayName: "Operator Akademik", role: "operator" },
    });
    expect(op.statusCode).toBe(201);
    const opBody = op.json<{ inviteUrl: string; staff: { role: string; passkeys: number } }>();
    expect(opBody.staff).toMatchObject({ role: "operator", passkeys: 0 });
    expect(opBody.inviteUrl.startsWith("https://dashboard.example/#invite=")).toBe(true);
    operator = await enroll(tokenOf(opBody.inviteUrl));

    const vw = await call("POST", "/v0/staff", {
      cookie: admin.cookie,
      body: { displayName: "Pemeriksa", role: "viewer" },
    });
    viewer = await enroll(tokenOf(vw.json<{ inviteUrl: string }>().inviteUrl));

    expect((await call("POST", "/v0/documents", { cookie: viewer.cookie })).statusCode).toBe(403);
    expect((await call("GET", "/v0/documents", { cookie: viewer.cookie })).statusCode).toBe(200);
    expect((await call("GET", "/v0/staff", { cookie: operator.cookie })).statusCode).toBe(403);
    expect((await call("GET", "/v0/audit", { cookie: viewer.cookie })).statusCode).toBe(403);
    expect(
      (
        await call("POST", "/v0/staff", {
          cookie: operator.cookie,
          body: { displayName: "Penyusup", role: "admin" },
        })
      ).statusCode,
    ).toBe(403);
  });

  it("requires a trusted Origin for state-changing requests made with a session", async () => {
    expect(
      (await call("POST", "/v0/documents", { cookie: operator.cookie, origin: null })).statusCode,
    ).toBe(403);
    expect(
      (
        await call("POST", "/v0/documents", {
          cookie: operator.cookie,
          origin: "https://evil.example",
        })
      ).statusCode,
    ).toBe(403);
  });

  it("records who reserved, finalized and revoked each document", async () => {
    const reserved = await call("POST", "/v0/documents", { cookie: operator.cookie });
    expect(reserved.statusCode).toBe(201);
    const docId = reserved.json<{ docId: string }>().docId;
    const put = await call("PUT", `/v0/documents/${docId}`, {
      cookie: operator.cookie,
      body: {
        docHash: keccak256(toHex("passkey-doc")),
        meta: { docType: "ijazah", issuedOn: "2026-12-20" },
      },
    });
    expect(put.statusCode).toBe(202);
    clock += 1n;
    await pipeline.sealIssuer(issuerId);
    await pipeline.buildPendingSuperBatch();
    await pipeline.advanceSuperBatches();

    const byOperator = await call("POST", `/v0/documents/${docId}/revoke`, {
      cookie: operator.cookie,
      body: { reason: 1 },
    });
    expect(byOperator.statusCode).toBe(403);
    const byAdmin = await call("POST", `/v0/documents/${docId}/revoke`, {
      cookie: admin.cookie,
      body: { reason: 2 },
    });
    expect(byAdmin.statusCode).toBe(200);

    const viaKey = await app.inject({
      method: "POST",
      url: "/v0/documents",
      headers: { authorization: `Bearer ${apiKey}` },
    });
    expect(viaKey.statusCode).toBe(201);

    const audit = await call("GET", "/v0/audit?limit=200", { cookie: admin.cookie });
    expect(audit.statusCode).toBe(200);
    const items = audit.json<{
      items: {
        action: string;
        actorKind: string;
        staffName: string | null;
        docId: string | null;
        details: Record<string, unknown>;
      }[];
    }>().items;
    const forDoc = items.filter((a) => a.docId === docId).map((a) => [a.action, a.staffName]);
    expect(forDoc).toEqual([
      ["document.revoked", "Admin Kampus"],
      ["document.finalized", "Operator Akademik"],
      ["document.reserved", "Operator Akademik"],
    ]);
    expect(items.find((a) => a.action === "document.revoked")?.details).toMatchObject({
      reason: 2,
    });
    expect(items[0]).toMatchObject({
      action: "document.reserved",
      actorKind: "api_key",
      staffName: null,
    });
    const actions = new Set(items.map((a) => a.action));
    for (const a of ["staff.invited", "staff.passkey_registered", "staff.login"])
      expect(actions.has(a)).toBe(true);
  });

  it("keeps the audit log append-only in the database", async () => {
    await expect(db.pool.query("UPDATE audit_log SET action = 'staff.login'")).rejects.toThrow(
      /append-only/,
    );
    await expect(db.pool.query("DELETE FROM audit_log")).rejects.toThrow(/append-only/);
  });

  it("ends sessions on logout, idle timeout and deactivation", async () => {
    const self = await call("GET", "/v0/auth/me", { cookie: admin.cookie });
    const adminId = self.json<{ staff: { id: string } }>().staff.id;
    expect(
      (await call("POST", `/v0/staff/${adminId}/deactivate`, { cookie: admin.cookie })).statusCode,
    ).toBe(409);

    const staffList = await call("GET", "/v0/staff", { cookie: admin.cookie });
    const opId = staffList
      .json<{ items: { id: string; displayName: string }[] }>()
      .items.find((s) => s.displayName === "Operator Akademik")?.id;
    if (opId === undefined) throw new Error("operator missing");
    expect(
      (await call("POST", `/v0/staff/${opId}/deactivate`, { cookie: admin.cookie })).statusCode,
    ).toBe(200);
    expect((await call("GET", "/v0/auth/me", { cookie: operator.cookie })).statusCode).toBe(401);
    expect((await login(operator.authenticator)).res.statusCode).toBe(401);

    await db.pool.query("UPDATE staff_sessions SET last_seen_at = now() - interval '2 hours'");
    expect((await call("GET", "/v0/auth/me", { cookie: viewer.cookie })).statusCode).toBe(401);

    const fresh = await login(admin.authenticator);
    const cookie = cookieOf(fresh.res);
    expect((await call("POST", "/v0/auth/logout", { cookie })).statusCode).toBe(204);
    expect((await call("GET", "/v0/auth/me", { cookie })).statusCode).toBe(401);
  });
  it("throttles sign-in attempts per client address more tightly than the rest of the API", async () => {
    const limited = await buildIssuerApp({
      config: {
        NODE_ENV: "test",
        LOG_LEVEL: "silent",
        RATE_LIMIT_MAX: 10_000,
        TRUST_PROXY: false,
        VERIFY_BASE_URL: "https://verify.example",
        ALLOWED_ORIGINS: [ORIGIN],
      },
      auth: { ...TEST_AUTH, authRateLimitMax: 3 },
      store: new IssuanceStore(db.pool),
      staff: staffStore,
      revoker: new Revoker(
        new IssuanceStore(db.pool),
        staffStore,
        new SignerFactory({ nodeEnv: "test", env: {} }),
        new FakeChain(),
      ),
    });
    try {
      const attempt = (remoteAddress: string) =>
        limited.inject({
          method: "POST",
          url: "/v0/auth/login/options",
          headers: { origin: ORIGIN },
          remoteAddress,
          payload: {},
        });
      const codes: number[] = [];
      for (let i = 0; i < 4; i += 1) codes.push((await attempt("198.51.100.7")).statusCode);
      expect(codes).toEqual([200, 200, 200, 429]);
      expect((await attempt("198.51.100.8")).statusCode).toBe(200);
      const health = await limited.inject({
        method: "GET",
        url: "/healthz",
        remoteAddress: "198.51.100.7",
      });
      expect(health.statusCode).toBe(200);
    } finally {
      await limited.close();
    }
  });
});
