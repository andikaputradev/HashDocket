import { createHash, randomBytes } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { bytesToHex, hexToBytes, type Hex } from "viem";
import { z } from "zod";
import { docIdToBase64Url, type ChainReader } from "@hashdocket/proof-format";
import { verifyIssuerAudit } from "./audit-verify.js";
import { HttpError, authorize } from "./principal.js";
import { STAFF_ROLES, type StaffRecord, type StaffStore } from "./staff-store.js";
import type { IssuanceStore } from "./store.js";

export const SESSION_COOKIE = "hd_session";
const CHALLENGE_TTL_SECONDS = 300;

export interface AuthConfig {
  readonly rpId: string;
  readonly rpName: string;
  readonly origins: readonly string[];
  readonly dashboardUrl: string;
  readonly sessionTtlSeconds: number;
  readonly sessionIdleSeconds: number;
  readonly inviteTtlSeconds: number;
  readonly authRateLimitMax: number;
}

export interface AuthDeps {
  readonly auth: AuthConfig;
  readonly store: IssuanceStore;
  readonly staff: StaffStore;
  readonly reader?: ChainReader;
}

const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function newToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashToken(token: string): Hex {
  return bytesToHex(createHash("sha256").update(token, "utf8").digest());
}

function uuidBytes(id: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(hexToBytes(`0x${id.replace(/-/g, "")}`));
}

const InviteToken = z.string().regex(TOKEN);
const CredentialJson = z.looseObject({
  id: z.string().regex(/^[A-Za-z0-9_-]{16,1366}$/),
  rawId: z.string(),
  type: z.literal("public-key"),
  response: z.looseObject({ clientDataJSON: z.string() }),
});
const RegisterOptionsBody = z.object({ inviteToken: InviteToken }).strict();
const RegisterVerifyBody = z
  .object({
    inviteToken: InviteToken,
    challengeId: z.string().regex(UUID),
    response: CredentialJson,
  })
  .strict();
const LoginVerifyBody = z
  .object({ challengeId: z.string().regex(UUID), response: CredentialJson })
  .strict();
const NewStaffBody = z
  .object({
    displayName: z.string().trim().min(1).max(120),
    role: z.enum(STAFF_ROLES as [string, ...string[]]),
  })
  .strict();
const AuditQuery = z
  .object({
    limit: z.coerce.number().int().min(1).max(200).default(50),
    before: z
      .string()
      .regex(/^[1-9][0-9]{0,18}$/)
      .optional(),
  })
  .strict();

function staffView(s: StaffRecord) {
  return {
    id: s.id,
    displayName: s.displayName,
    role: s.role,
    active: s.active,
    passkeys: s.passkeys,
    createdAt: s.createdAt,
  };
}

export function requireTrustedOrigin(request: FastifyRequest, origins: readonly string[]): void {
  const origin = request.headers.origin;
  if (origin === undefined || !origins.includes(origin))
    throw new HttpError(403, "origin_not_allowed");
}

export async function resolveSession(
  request: FastifyRequest,
  deps: AuthDeps,
): Promise<{ staff: StaffRecord } | null> {
  const token = request.cookies[SESSION_COOKIE];
  if (token === undefined || !TOKEN.test(token)) return null;
  const staff = await deps.staff.touchSession(hashToken(token), deps.auth.sessionIdleSeconds);
  return staff === null ? null : { staff };
}

async function startSession(
  reply: FastifyReply,
  deps: AuthDeps,
  staffId: string,
  db: Parameters<StaffStore["createSession"]>[0],
) {
  const token = newToken();
  await deps.staff.createSession(db, hashToken(token), staffId, deps.auth.sessionTtlSeconds);
  void reply.setCookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    path: "/",
    maxAge: deps.auth.sessionTtlSeconds,
  });
}

function inviteUrl(dashboardUrl: string, token: string): string {
  const url = new URL(dashboardUrl);
  url.hash = `invite=${token}`;
  return url.toString();
}

export function registerAuthRoutes(app: FastifyInstance, deps: AuthDeps): void {
  const { auth, store, staff } = deps;
  const strict = {
    config: {
      rateLimit: {
        max: auth.authRateLimitMax,
        timeWindow: "1m",
        keyGenerator: (request: FastifyRequest) => request.ip,
      },
    },
  };

  app.post("/v0/auth/register/options", strict, async (request) => {
    requireTrustedOrigin(request, auth.origins);
    const body = RegisterOptionsBody.safeParse(request.body);
    if (!body.success) throw new HttpError(400, "invalid_body");
    const member = await staff.activeInvite(hashToken(body.data.inviteToken));
    if (member === null) throw new HttpError(404, "invite_not_found");
    const issuer = await store.issuerById(member.issuerId);
    if (issuer === null) throw new HttpError(404, "invite_not_found");
    const existing = await staff.credentialsOf(member.id);
    const options = await generateRegistrationOptions({
      rpName: auth.rpName,
      rpID: auth.rpId,
      userName: `${member.displayName} (${issuer.displayName})`,
      userDisplayName: member.displayName,
      userID: uuidBytes(member.id),
      attestationType: "none",
      excludeCredentials: existing.map((c) => ({ id: c.id, transports: c.transports })),
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      supportedAlgorithmIDs: [-7, -257],
      timeout: CHALLENGE_TTL_SECONDS * 1000,
    });
    const challengeId = await staff.saveChallenge(
      options.challenge,
      "register",
      member.id,
      CHALLENGE_TTL_SECONDS,
    );
    return {
      challengeId,
      options,
      staff: { displayName: member.displayName, issuer: issuer.displayName },
    };
  });

  app.post("/v0/auth/register/verify", strict, async (request, reply) => {
    requireTrustedOrigin(request, auth.origins);
    const body = RegisterVerifyBody.safeParse(request.body);
    if (!body.success) throw new HttpError(400, "invalid_body");
    const challenge = await staff.takeChallenge(body.data.challengeId, "register");
    const tokenHash = hashToken(body.data.inviteToken);
    const member = await staff.activeInvite(tokenHash);
    if (challenge === null || member === null || challenge.staffId !== member.id) {
      throw new HttpError(400, "challenge_invalid");
    }
    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: body.data.response as unknown as RegistrationResponseJSON,
        expectedChallenge: challenge.challenge,
        expectedOrigin: [...auth.origins],
        expectedRPID: auth.rpId,
        requireUserVerification: true,
        supportedAlgorithmIDs: [-7, -257],
      });
    } catch {
      throw new HttpError(400, "passkey_rejected");
    }
    if (!verification.verified) throw new HttpError(400, "passkey_rejected");
    const info = verification.registrationInfo;
    await store.withTransaction(async (db) => {
      if (!(await staff.consumeInvite(db, tokenHash, member.id)))
        throw new HttpError(400, "challenge_invalid");
      await staff.saveCredential(db, {
        id: info.credential.id,
        staffId: member.id,
        publicKey: info.credential.publicKey,
        counter: info.credential.counter,
        transports: info.credential.transports ?? [],
        deviceType: info.credentialDeviceType,
        backedUp: info.credentialBackedUp,
      });
      await staff.audit(db, {
        issuerId: member.issuerId,
        actor: { kind: "staff", staffId: member.id },
        action: "staff.passkey_registered",
        details: { deviceType: info.credentialDeviceType, backedUp: info.credentialBackedUp },
      });
      await startSession(reply, deps, member.id, db);
    });
    return { staff: staffView({ ...member, passkeys: member.passkeys + 1 }) };
  });

  app.post("/v0/auth/login/options", strict, async (request) => {
    requireTrustedOrigin(request, auth.origins);
    const options = await generateAuthenticationOptions({
      rpID: auth.rpId,
      userVerification: "required",
      timeout: CHALLENGE_TTL_SECONDS * 1000,
    });
    const challengeId = await staff.saveChallenge(
      options.challenge,
      "login",
      null,
      CHALLENGE_TTL_SECONDS,
    );
    return { challengeId, options };
  });

  app.post("/v0/auth/login/verify", strict, async (request, reply) => {
    requireTrustedOrigin(request, auth.origins);
    const body = LoginVerifyBody.safeParse(request.body);
    if (!body.success) throw new HttpError(400, "invalid_body");
    const challenge = await staff.takeChallenge(body.data.challengeId, "login");
    if (challenge === null) throw new HttpError(400, "challenge_invalid");
    const credential = await staff.credential(body.data.response.id);
    if (credential === null) throw new HttpError(401, "passkey_rejected");
    const member = await staff.staffById(credential.staffId);
    const issuer = member === null ? null : await store.issuerById(member.issuerId);
    if (member === null || !member.active || issuer === null || !issuer.active) {
      throw new HttpError(401, "passkey_rejected");
    }
    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: body.data.response as unknown as AuthenticationResponseJSON,
        expectedChallenge: challenge.challenge,
        expectedOrigin: [...auth.origins],
        expectedRPID: auth.rpId,
        credential: {
          id: credential.id,
          publicKey: credential.publicKey,
          counter: credential.counter,
          transports: credential.transports,
        },
        requireUserVerification: true,
      });
    } catch {
      throw new HttpError(401, "passkey_rejected");
    }
    if (!verification.verified) throw new HttpError(401, "passkey_rejected");
    await store.withTransaction(async (db) => {
      const next = verification.authenticationInfo.newCounter;
      if (!(await staff.updateCounter(db, credential.id, credential.counter, next))) {
        throw new HttpError(401, "passkey_rejected");
      }
      await staff.audit(db, {
        issuerId: member.issuerId,
        actor: { kind: "staff", staffId: member.id },
        action: "staff.login",
      });
      await startSession(reply, deps, member.id, db);
    });
    return {
      staff: staffView(member),
      issuer: { did: issuer.did, displayName: issuer.displayName },
    };
  });

  app.post("/v0/auth/logout", async (request, reply) => {
    const token = request.cookies[SESSION_COOKIE];
    if (token !== undefined && TOKEN.test(token)) {
      const p = request.principal;
      if (p?.kind === "staff") {
        await staff.audit(staff.pool, {
          issuerId: p.issuer.issuerId,
          actor: { kind: "staff", staffId: p.staff.id },
          action: "staff.logout",
        });
      }
      await staff.deleteSession(hashToken(token));
    }
    void reply.clearCookie(SESSION_COOKIE, {
      path: "/",
      httpOnly: true,
      secure: true,
      sameSite: "strict",
    });
    return reply.code(204).send();
  });

  app.get("/v0/auth/me", (request) => {
    const p = authorize(request, "read");
    if (p.kind !== "staff") throw new HttpError(403, "forbidden");
    return {
      staff: staffView(p.staff),
      issuer: { did: p.issuer.did, displayName: p.issuer.displayName },
    };
  });

  app.get("/v0/staff", async (request) => {
    const p = authorize(request, "manage_staff");
    return { items: (await staff.listStaff(p.issuer.issuerId)).map(staffView) };
  });

  const issueInvite = async (
    issuerId: Hex,
    staffId: string,
    actorId: string,
    action: string,
    details: Record<string, unknown>,
  ) => {
    const token = newToken();
    const expiresAt = await store.withTransaction(async (db) => {
      const expires = await staff.createInvite(
        db,
        staffId,
        hashToken(token),
        auth.inviteTtlSeconds,
      );
      await staff.audit(db, {
        issuerId,
        actor: { kind: "staff", staffId: actorId },
        action,
        details: { ...details, staffId },
      });
      return expires;
    });
    return { inviteUrl: inviteUrl(auth.dashboardUrl, token), expiresAt };
  };

  app.post("/v0/staff", async (request, reply) => {
    const p = authorize(request, "manage_staff");
    if (p.kind !== "staff") throw new HttpError(403, "forbidden");
    const body = NewStaffBody.safeParse(request.body);
    if (!body.success) throw new HttpError(400, "invalid_body");
    const role = body.data.role as StaffRecord["role"];
    const staffId = await staff.createStaff(staff.pool, {
      issuerId: p.issuer.issuerId,
      displayName: body.data.displayName,
      role,
      createdBy: p.staff.id,
    });
    const invite = await issueInvite(p.issuer.issuerId, staffId, p.staff.id, "staff.invited", {
      role,
    });
    const created = await staff.staffById(staffId);
    if (created === null) throw new HttpError(500, "internal_error");
    return reply.code(201).send({ staff: staffView(created), ...invite });
  });

  app.post<{ Params: { id: string } }>("/v0/staff/:id/invite", async (request) => {
    const p = authorize(request, "manage_staff");
    if (p.kind !== "staff") throw new HttpError(403, "forbidden");
    if (!UUID.test(request.params.id)) throw new HttpError(400, "invalid_staff_id");
    const target = await staff.staffById(request.params.id);
    if (target?.issuerId !== p.issuer.issuerId || !target.active)
      throw new HttpError(404, "not_found");
    return issueInvite(p.issuer.issuerId, target.id, p.staff.id, "staff.invited", {
      role: target.role,
      reinvite: true,
    });
  });

  app.post<{ Params: { id: string } }>("/v0/staff/:id/deactivate", async (request) => {
    const p = authorize(request, "manage_staff");
    if (p.kind !== "staff") throw new HttpError(403, "forbidden");
    if (!UUID.test(request.params.id)) throw new HttpError(400, "invalid_staff_id");
    if (request.params.id === p.staff.id) throw new HttpError(409, "cannot_deactivate_self");
    const done = await store.withTransaction(async (db) => {
      const ok = await staff.deactivateStaff(db, p.issuer.issuerId, request.params.id);
      if (ok) {
        await staff.audit(db, {
          issuerId: p.issuer.issuerId,
          actor: { kind: "staff", staffId: p.staff.id },
          action: "staff.deactivated",
          details: { staffId: request.params.id },
        });
      }
      return ok;
    });
    if (!done) throw new HttpError(404, "not_found");
    return { id: request.params.id, active: false };
  });

  app.get("/v0/audit/verify", async (request) => {
    const p = authorize(request, "read_audit");
    return verifyIssuerAudit(staff, store, p.issuer.issuerId, deps.reader ?? null);
  });

  app.get("/v0/audit", async (request) => {
    const p = authorize(request, "read_audit");
    const q = AuditQuery.safeParse(request.query);
    if (!q.success) throw new HttpError(400, "invalid_query");
    const items = await staff.auditLog(
      p.issuer.issuerId,
      q.data.limit,
      q.data.before === undefined ? undefined : BigInt(q.data.before),
    );
    const last = items.at(-1);
    return {
      items: items.map((a) => ({
        ...a,
        docId: a.docId === null ? null : docIdToBase64Url(a.docId),
      })),
      next: items.length === q.data.limit && last !== undefined ? last.id : null,
    };
  });
}
