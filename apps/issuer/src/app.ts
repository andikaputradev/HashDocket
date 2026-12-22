import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import { z } from "zod";
import type { Hex } from "viem";
import {
  docIdFromBase64Url,
  docIdToBase64Url,
  documentLeaf,
  metaHash,
} from "@hashdocket/proof-format";
import { hashApiKey, isWellFormedApiKey, randomBytes32, randomDocId } from "./keys.js";
import type { Revoker } from "./revoker.js";
import type { IssuanceStore, IssuerRecord } from "./store.js";

export const DOC_TYPES = [
  "ijazah",
  "sertifikat",
  "transkrip",
  "kontrak",
  "invoice",
  "surat",
] as const;

const MetaSchema = z
  .object({
    docType: z.enum(DOC_TYPES),
    issuedOn: z.iso.date(),
    lang: z.enum(["id", "en"]).default("id"),
  })
  .strict();

const FinalizeSchema = z
  .object({
    docHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
    meta: MetaSchema,
  })
  .strict();

const DOC_STATUSES = ["reserved", "pending", "batched", "anchored", "revoked"] as const;

const ListQuerySchema = z
  .object({
    status: z.enum(DOC_STATUSES).optional(),
    limit: z.coerce.number().int().min(1).max(200).default(50),
    before: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z~[A-Za-z0-9_-]{22}$/)
      .optional(),
  })
  .strict();

const RevokeSchema = z
  .object({ reason: z.union([z.literal(1), z.literal(2), z.literal(3)]) })
  .strict();

export interface IssuerAppConfig {
  readonly NODE_ENV: "development" | "test" | "production";
  readonly LOG_LEVEL: string;
  readonly RATE_LIMIT_MAX: number;
  readonly TRUST_PROXY: boolean;
  readonly VERIFY_BASE_URL: string;
  readonly ALLOWED_ORIGINS: readonly string[];
}

export interface IssuerAppDeps {
  readonly config: IssuerAppConfig;
  readonly store: IssuanceStore;
  readonly revoker: Revoker;
}

declare module "fastify" {
  interface FastifyRequest {
    issuer: IssuerRecord | null;
  }
}

function parseDocId(raw: string): Hex | null {
  try {
    return docIdFromBase64Url(raw);
  } catch {
    return null;
  }
}

function parseCursor(cursor: string): { reservedAt: string; docId: Hex } {
  const [reservedAt, id] = cursor.split("~");
  if (reservedAt === undefined || id === undefined) throw new Error("invalid cursor");
  return { reservedAt, docId: docIdFromBase64Url(id) };
}

function bearer(request: FastifyRequest): string | null {
  const header = request.headers.authorization;
  if (header === undefined) return null;
  const match = /^Bearer (\S+)$/.exec(header);
  return match?.[1] ?? null;
}

export async function buildIssuerApp(deps: IssuerAppDeps): Promise<FastifyInstance> {
  const { config, store, revoker } = deps;
  const app = Fastify({
    logger:
      config.NODE_ENV === "test"
        ? false
        : { level: config.LOG_LEVEL, redact: ["req.headers.authorization"] },
    trustProxy: config.TRUST_PROXY,
    bodyLimit: 16 * 1024,
  });

  await app.register(helmet, { contentSecurityPolicy: { directives: { defaultSrc: ["'none'"] } } });
  await app.register(cors, {
    origin: [...config.ALLOWED_ORIGINS],
    methods: ["GET", "POST", "PUT"],
    allowedHeaders: ["authorization", "content-type"],
    maxAge: 600,
  });
  await app.register(rateLimit, {
    max: config.RATE_LIMIT_MAX,
    timeWindow: "1m",
    keyGenerator: (req) => bearer(req) ?? req.ip,
  });

  app.decorateRequest("issuer", null);
  app.addHook("onRequest", async (request, reply) => {
    if (request.url === "/healthz" || request.method === "OPTIONS") return;
    const key = bearer(request);
    if (key === null || !isWellFormedApiKey(key)) {
      return reply.code(401).send({ error: "unauthorized" });
    }
    const issuer = await store.issuerByApiKeyHash(hashApiKey(key));
    if (issuer === null) return reply.code(401).send({ error: "unauthorized" });
    request.issuer = issuer;
  });

  app.setErrorHandler((error: { statusCode?: number }, request, reply) => {
    const status = error.statusCode ?? 500;
    if (status >= 500) request.log.error({ err: error }, "request failed");
    return reply.code(status).send({
      error: status === 429 ? "rate_limited" : status >= 500 ? "internal_error" : "bad_request",
    });
  });

  const issuerOf = (request: FastifyRequest): IssuerRecord => {
    if (request.issuer === null)
      throw Object.assign(new Error("unauthorized"), { statusCode: 401 });
    return request.issuer;
  };

  app.get("/healthz", () => ({ status: "ok" }));

  app.get("/v0/issuer", (request) => {
    const issuer = issuerOf(request);
    return { issuerId: issuer.issuerId, did: issuer.did, displayName: issuer.displayName };
  });

  app.get("/v0/documents", async (request, reply) => {
    const issuer = issuerOf(request);
    const query = ListQuerySchema.safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: "invalid_query" });
    const items = await store.listDocuments(issuer.issuerId, {
      limit: query.data.limit,
      ...(query.data.status === undefined ? {} : { status: query.data.status }),
      ...(query.data.before === undefined ? {} : { before: parseCursor(query.data.before) }),
    });
    const last = items.at(-1);
    return {
      items: items.map((d) => ({
        docId: docIdToBase64Url(d.docId),
        status: d.status,
        docHash: d.docHash,
        meta: d.meta,
        reservedAt: d.reservedAt,
        finalizedAt: d.finalizedAt?.toISOString() ?? null,
      })),
      next:
        items.length === query.data.limit && last !== undefined
          ? `${last.reservedAt}~${docIdToBase64Url(last.docId)}`
          : null,
    };
  });

  app.post("/v0/documents", async (request, reply) => {
    const issuer = issuerOf(request);
    const docId = randomDocId();
    await store.reserveDocument(issuer.issuerId, docId);
    const id = docIdToBase64Url(docId);
    return reply.code(201).send({
      docId: id,
      verifyUrl: new URL(`/d/${id}`, config.VERIFY_BASE_URL).toString(),
    });
  });

  app.put<{ Params: { docId: string } }>("/v0/documents/:docId", async (request, reply) => {
    const issuer = issuerOf(request);
    const docId = parseDocId(request.params.docId);
    if (docId === null) return reply.code(400).send({ error: "invalid_doc_id" });
    const body = FinalizeSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "invalid_body" });
    const docHash = body.data.docHash.toLowerCase() as Hex;
    const salt = randomBytes32();
    const meta = body.data.meta;
    const leaf = documentLeaf({
      issuerId: issuer.issuerId,
      docId,
      docHash,
      salt,
      metaHash: metaHash(meta),
    });
    const result = await store.finalizeDocument(issuer.issuerId, {
      docId,
      docHash,
      salt,
      meta,
      leaf,
    });
    switch (result) {
      case "finalized":
        return reply.code(202).send({ docId: request.params.docId, status: "pending" });
      case "not_found":
        return reply.code(404).send({ error: "not_found" });
      case "not_reserved":
        return reply.code(409).send({ error: "already_finalized" });
      case "duplicate_hash":
        return reply.code(409).send({ error: "duplicate_document" });
    }
  });

  app.get<{ Params: { docId: string } }>("/v0/documents/:docId", async (request, reply) => {
    const issuer = issuerOf(request);
    const docId = parseDocId(request.params.docId);
    if (docId === null) return reply.code(400).send({ error: "invalid_doc_id" });
    const doc = await store.documentFor(issuer.issuerId, docId);
    if (doc === null) return reply.code(404).send({ error: "not_found" });
    const proof =
      doc.status === "anchored" || doc.status === "revoked" ? await store.proofFor(docId) : null;
    return { docId: request.params.docId, status: doc.status, docHash: doc.docHash, proof };
  });

  app.post<{ Params: { docId: string } }>("/v0/documents/:docId/revoke", async (request, reply) => {
    const issuer = issuerOf(request);
    const docId = parseDocId(request.params.docId);
    if (docId === null) return reply.code(400).send({ error: "invalid_doc_id" });
    const body = RevokeSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "invalid_body" });
    const outcome = await revoker.revoke(issuer, docId, body.data.reason);
    switch (outcome.kind) {
      case "revoked":
        return { docId: request.params.docId, status: "revoked", txHash: outcome.txHash };
      case "not_found":
        return reply.code(404).send({ error: "not_found" });
      case "not_anchored":
        return reply.code(409).send({ error: "not_anchored" });
      case "already_revoked":
        return reply.code(409).send({ error: "already_revoked" });
      case "reverted":
        return reply.code(502).send({ error: "revocation_reverted", txHash: outcome.txHash });
    }
  });

  return app;
}
