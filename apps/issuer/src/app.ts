import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import cookie from "@fastify/cookie";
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
  type ChainReader,
} from "@hashdocket/proof-format";
import {
  registerAuthRoutes,
  requireTrustedOrigin,
  resolveSession,
  type AuthConfig,
} from "./auth.js";
import { registerKeyAlertRoutes, type KeyAlertDeps } from "./key-alerts.js";
import { hashApiKey, isWellFormedApiKey, randomBytes32, randomDocId } from "./keys.js";
import { HttpError, actorOf, authorize } from "./principal.js";
import type { Revoker } from "./revoker.js";
import type { StaffStore } from "./staff-store.js";
import type { IssuanceStore } from "./store.js";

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
  readonly auth: AuthConfig;
  readonly store: IssuanceStore;
  readonly staff: StaffStore;
  readonly revoker: Revoker;
  readonly reader?: ChainReader;
  readonly keys?: KeyAlertDeps;
}

const PUBLIC_ROUTES = new Set([
  "/healthz",
  "/v0/auth/register/options",
  "/v0/auth/register/verify",
  "/v0/auth/login/options",
  "/v0/auth/login/verify",
]);
const OPTIONAL_AUTH_ROUTES = new Set(["/v0/auth/logout"]);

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
  const { config, store, staff, revoker } = deps;
  const app = Fastify({
    logger:
      config.NODE_ENV === "test"
        ? false
        : {
            level: config.LOG_LEVEL,
            redact: [
              "req.headers.authorization",
              "req.headers.cookie",
              'res.headers["set-cookie"]',
            ],
          },
    trustProxy: config.TRUST_PROXY,
    bodyLimit: 16 * 1024,
  });

  await app.register(helmet, { contentSecurityPolicy: { directives: { defaultSrc: ["'none'"] } } });
  await app.register(cookie);
  await app.register(cors, {
    origin: [...config.ALLOWED_ORIGINS],
    credentials: true,
    methods: ["GET", "POST", "PUT"],
    allowedHeaders: ["authorization", "content-type"],
    maxAge: 600,
  });
  await app.register(rateLimit, {
    max: config.RATE_LIMIT_MAX,
    timeWindow: "1m",
    keyGenerator: (req) => bearer(req) ?? req.ip,
  });

  app.decorateRequest("principal", null);
  app.addHook("onRequest", async (request, reply) => {
    const path = request.url.split("?")[0] ?? "";
    if (request.method === "OPTIONS" || PUBLIC_ROUTES.has(path)) return;
    const key = bearer(request);
    if (key !== null) {
      if (!isWellFormedApiKey(key)) return reply.code(401).send({ error: "unauthorized" });
      const issuer = await store.issuerByApiKeyHash(hashApiKey(key));
      if (issuer === null) return reply.code(401).send({ error: "unauthorized" });
      request.principal = { kind: "api_key", issuer };
      return;
    }
    const session = await resolveSession(request, { auth: deps.auth, store, staff });
    if (session !== null) {
      const issuer = await store.issuerById(session.staff.issuerId);
      if (issuer?.active === true) {
        if (request.method !== "GET" && request.method !== "HEAD") {
          requireTrustedOrigin(request, deps.auth.origins);
        }
        request.principal = { kind: "staff", issuer, staff: session.staff };
        return;
      }
    }
    if (OPTIONAL_AUTH_ROUTES.has(path)) return;
    return reply.code(401).send({ error: "unauthorized" });
  });

  app.setErrorHandler((error: { statusCode?: number }, request, reply) => {
    if (error instanceof HttpError) return reply.code(error.statusCode).send({ error: error.code });
    const status = error.statusCode ?? 500;
    if (status >= 500) request.log.error({ err: error }, "request failed");
    return reply.code(status).send({
      error: status === 429 ? "rate_limited" : status >= 500 ? "internal_error" : "bad_request",
    });
  });

  registerAuthRoutes(app, {
    auth: deps.auth,
    store,
    staff,
    ...(deps.reader === undefined ? {} : { reader: deps.reader }),
  });
  registerKeyAlertRoutes(app, {
    store,
    staff,
    ...(deps.keys === undefined ? {} : { keys: deps.keys }),
  });

  app.get("/healthz", () => ({ status: "ok" }));

  app.get("/v0/issuer", (request) => {
    const { issuer } = authorize(request, "read");
    return { issuerId: issuer.issuerId, did: issuer.did, displayName: issuer.displayName };
  });

  app.get("/v0/documents", async (request, reply) => {
    const { issuer } = authorize(request, "read");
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
    const principal = authorize(request, "issue");
    const { issuer } = principal;
    const docId = randomDocId();
    await store.withTransaction(async (db) => {
      await store.reserveDocument(issuer.issuerId, docId, db);
      await staff.audit(db, {
        issuerId: issuer.issuerId,
        actor: actorOf(principal),
        action: "document.reserved",
        docId,
      });
    });
    const id = docIdToBase64Url(docId);
    return reply.code(201).send({
      docId: id,
      verifyUrl: new URL(`/d/${id}`, config.VERIFY_BASE_URL).toString(),
    });
  });

  app.put<{ Params: { docId: string } }>("/v0/documents/:docId", async (request, reply) => {
    const principal = authorize(request, "issue");
    const { issuer } = principal;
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
    let result: Awaited<ReturnType<IssuanceStore["finalizeDocument"]>>;
    try {
      result = await store.withTransaction(async (db) => {
        const r = await store.finalizeDocument(
          issuer.issuerId,
          { docId, docHash, salt, meta, leaf },
          db,
        );
        if (r === "finalized") {
          await staff.audit(db, {
            issuerId: issuer.issuerId,
            actor: actorOf(principal),
            action: "document.finalized",
            docId,
            details: { docHash, docType: meta.docType },
          });
        }
        return r;
      });
    } catch (error) {
      if ((error as { code?: string }).code !== "23505") throw error;
      result = "duplicate_hash";
    }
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
    const { issuer } = authorize(request, "read");
    const docId = parseDocId(request.params.docId);
    if (docId === null) return reply.code(400).send({ error: "invalid_doc_id" });
    const doc = await store.documentFor(issuer.issuerId, docId);
    if (doc === null) return reply.code(404).send({ error: "not_found" });
    const proof =
      doc.status === "anchored" || doc.status === "revoked" ? await store.proofFor(docId) : null;
    return { docId: request.params.docId, status: doc.status, docHash: doc.docHash, proof };
  });

  app.post<{ Params: { docId: string } }>("/v0/documents/:docId/revoke", async (request, reply) => {
    const principal = authorize(request, "revoke");
    const docId = parseDocId(request.params.docId);
    if (docId === null) return reply.code(400).send({ error: "invalid_doc_id" });
    const body = RevokeSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "invalid_body" });
    const outcome = await revoker.revoke(
      principal.issuer,
      docId,
      body.data.reason,
      actorOf(principal),
    );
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
