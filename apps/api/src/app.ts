import Fastify, { type FastifyInstance } from "fastify";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import { z } from "zod";
import type { Hex } from "viem";
import { docIdFromBase64Url } from "@hashdocket/proof-format";
import type { Config } from "./config.js";
import type { ProofRepository } from "./proof-repository.js";

export interface AppDeps {
  readonly config: Pick<
    Config,
    "LOG_LEVEL" | "CORS_ORIGINS" | "RATE_LIMIT_MAX" | "RATE_LIMIT_WINDOW" | "TRUST_PROXY"
  >;
  readonly proofs: ProofRepository;
  readonly logger?: boolean;
}

const DocIdParam = z.object({
  docId: z.union([
    z
      .string()
      .regex(/^[A-Za-z0-9_-]{22}$/)
      .transform((s) => docIdFromBase64Url(s)),
    z
      .string()
      .regex(/^0x[0-9a-fA-F]{32}$/)
      .transform((s) => s.toLowerCase() as Hex),
  ]),
});

const DocHashParam = z.object({
  docHash: z
    .string()
    .regex(/^0x[0-9a-fA-F]{64}$/)
    .transform((s) => s.toLowerCase() as Hex),
});

const CACHE_FOUND = "public, max-age=60, stale-while-revalidate=300";
const CACHE_MISSING = "public, max-age=10";

export async function buildApp(deps: AppDeps): Promise<FastifyInstance> {
  const app = Fastify({
    logger:
      deps.logger === false
        ? false
        : {
            level: deps.config.LOG_LEVEL,
            redact: ["req.headers.authorization", "req.headers.cookie"],
          },
    trustProxy: deps.config.TRUST_PROXY,
    bodyLimit: 64 * 1024,
  });

  await app.register(helmet, {
    contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } },
  });
  await app.register(cors, { origin: deps.config.CORS_ORIGINS, methods: ["GET"] });
  await app.register(rateLimit, {
    max: deps.config.RATE_LIMIT_MAX,
    timeWindow: deps.config.RATE_LIMIT_WINDOW,
  });

  app.get("/healthz", () => ({ status: "ok" }));

  app.get("/readyz", async (_req, reply) => {
    try {
      await deps.proofs.ping();
      return { status: "ready" };
    } catch (error) {
      app.log.error({ err: error }, "readiness check failed");
      return reply.code(503).send({ status: "unavailable" });
    }
  });

  app.get("/v0/proofs/:docId", async (req, reply) => {
    const params = DocIdParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: "invalid_doc_id" });
    const proof = await deps.proofs.findByDocId(params.data.docId);
    if (proof === null) {
      return reply.header("cache-control", CACHE_MISSING).code(404).send({ error: "not_found" });
    }
    return reply.header("cache-control", CACHE_FOUND).send(proof);
  });

  app.get("/v0/proofs/by-hash/:docHash", async (req, reply) => {
    const params = DocHashParam.safeParse(req.params);
    if (!params.success) return reply.code(400).send({ error: "invalid_doc_hash" });
    const proof = await deps.proofs.findByDocHash(params.data.docHash);
    if (proof === null) {
      return reply.header("cache-control", CACHE_MISSING).code(404).send({ error: "not_found" });
    }
    return reply.header("cache-control", CACHE_FOUND).send(proof);
  });

  app.setErrorHandler((error: { statusCode?: number }, _req, reply) => {
    const status = typeof error.statusCode === "number" ? error.statusCode : 500;
    if (status >= 500) app.log.error({ err: error }, "request failed");
    return reply.code(status).send({ error: status === 429 ? "rate_limited" : "internal_error" });
  });

  return app;
}
