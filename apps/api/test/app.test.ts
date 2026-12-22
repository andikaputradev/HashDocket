import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { Hex } from "viem";
import { docIdToBase64Url, parseProof, type Proof } from "@hashdocket/proof-format";
import { buildApp, type AppDeps } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import type { ProofRepository } from "../src/proof-repository.js";

const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../spec/vectors/v0.json"), "utf8"),
) as { proofs: unknown[] };
const proof = parseProof(vectors.proofs[0]);

class MemoryProofRepository implements ProofRepository {
  readonly items: Proof[] = [];
  healthy = true;

  findByDocId(docId: Hex): Promise<Proof | null> {
    return Promise.resolve(this.items.find((p) => p.doc.docId === docId) ?? null);
  }
  findByDocHash(docHash: Hex): Promise<Proof | null> {
    return Promise.resolve(this.items.find((p) => p.doc.docHash === docHash) ?? null);
  }
  save(p: Proof): Promise<void> {
    this.items.push(p);
    return Promise.resolve();
  }
  ping(): Promise<void> {
    return this.healthy ? Promise.resolve() : Promise.reject(new Error("db down"));
  }
}

const config: AppDeps["config"] = {
  LOG_LEVEL: "error",
  CORS_ORIGINS: ["https://verify.hashdocket.example"],
  RATE_LIMIT_MAX: 1000,
  RATE_LIMIT_WINDOW: "1 minute",
  TRUST_PROXY: false,
};

let app: FastifyInstance | undefined;

async function start(repo: MemoryProofRepository, overrides: Partial<typeof config> = {}) {
  app = await buildApp({ config: { ...config, ...overrides }, proofs: repo, logger: false });
  return app;
}

afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe("api", () => {
  it("reports health and readiness", async () => {
    const repo = new MemoryProofRepository();
    const server = await start(repo);
    expect((await server.inject({ url: "/healthz" })).json()).toEqual({ status: "ok" });
    expect((await server.inject({ url: "/readyz" })).statusCode).toBe(200);
    repo.healthy = false;
    expect((await server.inject({ url: "/readyz" })).statusCode).toBe(503);
  });

  it("serves a proof by base64url docId, hex docId and docHash", async () => {
    const repo = new MemoryProofRepository();
    await repo.save(proof);
    const server = await start(repo);
    for (const url of [
      `/v0/proofs/${docIdToBase64Url(proof.doc.docId)}`,
      `/v0/proofs/${proof.doc.docId}`,
      `/v0/proofs/by-hash/${proof.doc.docHash}`,
    ]) {
      const res = await server.inject({ url });
      expect(res.statusCode).toBe(200);
      expect(res.headers["cache-control"]).toContain("max-age=60");
      expect(parseProof(res.json())).toEqual(proof);
    }
  });

  it("returns 404 for unknown documents and 400 for malformed ids", async () => {
    const server = await start(new MemoryProofRepository());
    expect((await server.inject({ url: `/v0/proofs/${"A".repeat(22)}` })).statusCode).toBe(404);
    expect((await server.inject({ url: "/v0/proofs/not-a-doc-id" })).statusCode).toBe(400);
    expect((await server.inject({ url: "/v0/proofs/by-hash/0x1234" })).statusCode).toBe(400);
  });

  it("sends security headers and restricts CORS to configured origins", async () => {
    const server = await start(new MemoryProofRepository());
    const allowed = await server.inject({
      url: "/healthz",
      headers: { origin: "https://verify.hashdocket.example" },
    });
    expect(allowed.headers["access-control-allow-origin"]).toBe(
      "https://verify.hashdocket.example",
    );
    expect(allowed.headers["x-content-type-options"]).toBe("nosniff");
    expect(allowed.headers["content-security-policy"]).toContain("default-src 'none'");
    const denied = await server.inject({
      url: "/healthz",
      headers: { origin: "https://evil.example" },
    });
    expect(denied.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("rate limits clients", async () => {
    const server = await start(new MemoryProofRepository(), { RATE_LIMIT_MAX: 2 });
    await server.inject({ url: "/healthz" });
    await server.inject({ url: "/healthz" });
    const limited = await server.inject({ url: "/healthz" });
    expect(limited.statusCode).toBe(429);
  });
});

describe("config", () => {
  it("parses a valid environment", () => {
    const c = loadConfig({
      DATABASE_URL: "postgres://user:pass@localhost:5432/hashdocket",
      CORS_ORIGINS: "https://a.example, https://b.example",
      PORT: "9000",
    });
    expect(c.PORT).toBe(9000);
    expect(c.CORS_ORIGINS).toEqual(["https://a.example", "https://b.example"]);
  });

  it("rejects a missing database URL without echoing values", () => {
    expect(() => loadConfig({ PORT: "9000" })).toThrow(/DATABASE_URL/);
  });
});
