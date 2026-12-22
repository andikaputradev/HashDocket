import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { z } from "zod";

export const DOC_TYPES = [
  "ijazah",
  "sertifikat",
  "transkrip",
  "kontrak",
  "invoice",
  "surat",
] as const;
export const DOC_STATUSES = ["reserved", "pending", "batched", "anchored", "revoked"] as const;

export type DocType = (typeof DOC_TYPES)[number];
export type DocStatus = (typeof DOC_STATUSES)[number];
export type RevokeReason = 1 | 2 | 3;

const Hex32 = z.string().regex(/^0x[0-9a-f]{64}$/);
const DocId = z.string().regex(/^[A-Za-z0-9_-]{22}$/);

const IssuerSchema = z.object({ issuerId: Hex32, did: z.string(), displayName: z.string() });
const ReserveSchema = z.object({ docId: DocId, verifyUrl: z.url() });
const SummarySchema = z.object({
  docId: DocId,
  status: z.enum(DOC_STATUSES),
  docHash: Hex32.nullable(),
  meta: z.record(z.string(), z.unknown()).nullable(),
  reservedAt: z.string(),
  finalizedAt: z.string().nullable(),
});
const ListSchema = z.object({ items: z.array(SummarySchema), next: z.string().nullable() });
const DetailSchema = z.object({
  docId: DocId,
  status: z.enum(DOC_STATUSES),
  docHash: Hex32.nullable(),
  proof: z.unknown(),
});
const RevokeSchema = z.object({ status: z.literal("revoked"), txHash: Hex32 });
const ErrorSchema = z.object({ error: z.string() });
export const STAFF_ROLES = ["admin", "operator", "viewer"] as const;
export type StaffRole = (typeof STAFF_ROLES)[number];
const StaffSchema = z.object({
  id: z.string(),
  displayName: z.string(),
  role: z.enum(STAFF_ROLES),
  active: z.boolean(),
  passkeys: z.number(),
  createdAt: z.string(),
});
const MeSchema = z.object({
  staff: StaffSchema,
  issuer: z.object({ did: z.string(), displayName: z.string() }),
});
const ChallengeSchema = z.object({
  challengeId: z.string(),
  options: z.record(z.string(), z.unknown()),
});
const RegisterOptionsSchema = ChallengeSchema.extend({
  staff: z.object({ displayName: z.string(), issuer: z.string() }),
});
const StaffListSchema = z.object({ items: z.array(StaffSchema) });
const InviteSchema = z.object({ inviteUrl: z.url(), expiresAt: z.string() });
const NewStaffSchema = InviteSchema.extend({ staff: StaffSchema });
const AuditSchema = z.object({
  items: z.array(
    z.object({
      id: z.string(),
      actorKind: z.enum(["staff", "api_key", "cli", "system"]),
      staffId: z.string().nullable(),
      staffName: z.string().nullable(),
      action: z.string(),
      docId: DocId.nullable(),
      details: z.record(z.string(), z.unknown()),
      at: z.string(),
    }),
  ),
  next: z.string().nullable(),
});

export type IssuerInfo = z.infer<typeof IssuerSchema>;
export type DocumentSummary = z.infer<typeof SummarySchema>;
export type DocumentPage = z.infer<typeof ListSchema>;
export type DocumentDetail = z.infer<typeof DetailSchema>;
export type Reservation = z.infer<typeof ReserveSchema>;
export type StaffMember = z.infer<typeof StaffSchema>;
export type Me = z.infer<typeof MeSchema>;
export type AuditPage = z.infer<typeof AuditSchema>;
export type Invite = z.infer<typeof InviteSchema>;

export interface PasskeyBrowser {
  startRegistration: typeof startRegistration;
  startAuthentication: typeof startAuthentication;
}

const DEFAULT_PASSKEY_BROWSER: PasskeyBrowser = { startRegistration, startAuthentication };

const INVITE = /^[A-Za-z0-9_-]{43}$/;

export function inviteFromHash(hash: string): string | null {
  const match = /^#invite=([A-Za-z0-9_-]{43})$/.exec(hash);
  return match?.[1] ?? null;
}

export interface DocumentMeta {
  readonly docType: DocType;
  readonly issuedOn: string;
  readonly lang: "id" | "en";
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(`issuer API answered ${String(status)} ${code}`);
    this.name = "ApiError";
  }
}

const KeyAlertSchema = z.object({
  signer: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
  validFrom: z.number().int().positive(),
  txHash: z.string().regex(/^0x[0-9a-f]{64}$/),
  blockNumber: z.number().int().nonnegative(),
  detectedAt: z.string(),
  state: z.enum(["pending", "active", "blocked", "unknown"]),
});

const KeyAlertsSchema = z.object({
  now: z.number().int().positive(),
  alerts: z.array(KeyAlertSchema),
});

const KeyAlertResultSchema = z.object({
  signer: z.string(),
  state: z.enum(["blocked", "dismissed"]),
  txHash: z.string().optional(),
});

export type KeyAlert = z.infer<typeof KeyAlertSchema>;
export type KeyAlerts = z.infer<typeof KeyAlertsSchema>;

export class IssuerClient {
  constructor(
    private readonly baseUrl: string,
    private readonly fetcher: typeof fetch = (input, init) => fetch(input, init),
    private readonly passkeys: PasskeyBrowser = DEFAULT_PASSKEY_BROWSER,
  ) {}

  private async call<T>(
    schema: z.ZodType<T>,
    method: "GET" | "POST" | "PUT",
    path: string,
    body?: unknown,
  ): Promise<T> {
    let res: Response;
    try {
      res = await this.fetcher(`${this.baseUrl}${path}`, {
        method,
        headers: {
          accept: "application/json",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        credentials: "include",
        referrerPolicy: "no-referrer",
        cache: "no-store",
      });
    } catch {
      throw new ApiError(0, "network_error");
    }
    let payload: unknown;
    try {
      payload = await res.json();
    } catch {
      payload = null;
    }
    if (res.status === 204) payload = null;
    if (!res.ok) {
      const err = ErrorSchema.safeParse(payload);
      throw new ApiError(res.status, err.success ? err.data.error : "unexpected_response");
    }
    const parsed = schema.safeParse(payload);
    if (!parsed.success) throw new ApiError(res.status, "unexpected_response");
    return parsed.data;
  }

  issuer(): Promise<IssuerInfo> {
    return this.call(IssuerSchema, "GET", "/v0/issuer");
  }

  me(): Promise<Me> {
    return this.call(MeSchema, "GET", "/v0/auth/me");
  }

  async signIn(): Promise<Me> {
    const { challengeId, options } = await this.call(
      ChallengeSchema,
      "POST",
      "/v0/auth/login/options",
      {},
    );
    let response;
    try {
      response = await this.passkeys.startAuthentication({
        optionsJSON: options as unknown as Parameters<typeof startAuthentication>[0]["optionsJSON"],
      });
    } catch {
      throw new ApiError(0, "passkey_cancelled");
    }
    await this.call(z.unknown(), "POST", "/v0/auth/login/verify", { challengeId, response });
    return this.me();
  }

  async invitation(inviteToken: string): Promise<{ displayName: string; issuer: string }> {
    if (!INVITE.test(inviteToken)) throw new ApiError(400, "invite_not_found");
    const res = await this.call(RegisterOptionsSchema, "POST", "/v0/auth/register/options", {
      inviteToken,
    });
    return res.staff;
  }

  async enroll(inviteToken: string): Promise<Me> {
    if (!INVITE.test(inviteToken)) throw new ApiError(400, "invite_not_found");
    const { challengeId, options } = await this.call(
      RegisterOptionsSchema,
      "POST",
      "/v0/auth/register/options",
      { inviteToken },
    );
    let response;
    try {
      response = await this.passkeys.startRegistration({
        optionsJSON: options as unknown as Parameters<typeof startRegistration>[0]["optionsJSON"],
      });
    } catch {
      throw new ApiError(0, "passkey_cancelled");
    }
    await this.call(z.unknown(), "POST", "/v0/auth/register/verify", {
      inviteToken,
      challengeId,
      response,
    });
    return this.me();
  }

  async signOut(): Promise<void> {
    await this.call(z.unknown(), "POST", "/v0/auth/logout", {});
  }

  staff(): Promise<StaffMember[]> {
    return this.call(StaffListSchema, "GET", "/v0/staff").then((r) => r.items);
  }

  inviteStaff(displayName: string, role: StaffRole): Promise<z.infer<typeof NewStaffSchema>> {
    return this.call(NewStaffSchema, "POST", "/v0/staff", { displayName, role });
  }

  reinvite(staffId: string): Promise<Invite> {
    return this.call(InviteSchema, "POST", `/v0/staff/${encodeURIComponent(staffId)}/invite`, {});
  }

  deactivate(staffId: string): Promise<unknown> {
    return this.call(
      z.unknown(),
      "POST",
      `/v0/staff/${encodeURIComponent(staffId)}/deactivate`,
      {},
    );
  }

  audit(before?: string): Promise<AuditPage> {
    const q = new URLSearchParams({ limit: "50" });
    if (before !== undefined) q.set("before", before);
    return this.call(AuditSchema, "GET", `/v0/audit?${q.toString()}`);
  }

  keyAlerts(): Promise<KeyAlerts> {
    return this.call(KeyAlertsSchema, "GET", "/v0/keys/alerts");
  }

  rejectKey(signer: string): Promise<z.infer<typeof KeyAlertResultSchema>> {
    return this.call(
      KeyAlertResultSchema,
      "POST",
      `/v0/keys/alerts/${encodeURIComponent(signer)}/reject`,
      {},
    );
  }

  dismissKeyAlert(signer: string): Promise<z.infer<typeof KeyAlertResultSchema>> {
    return this.call(
      KeyAlertResultSchema,
      "POST",
      `/v0/keys/alerts/${encodeURIComponent(signer)}/dismiss`,
      { confirmSigner: signer },
    );
  }

  list(
    options: { status?: DocStatus; before?: string; limit?: number } = {},
  ): Promise<DocumentPage> {
    const q = new URLSearchParams();
    if (options.status !== undefined) q.set("status", options.status);
    if (options.before !== undefined) q.set("before", options.before);
    q.set("limit", String(options.limit ?? 50));
    return this.call(ListSchema, "GET", `/v0/documents?${q.toString()}`);
  }

  reserve(): Promise<Reservation> {
    return this.call(ReserveSchema, "POST", "/v0/documents");
  }

  finalize(docId: string, docHash: string, meta: DocumentMeta): Promise<unknown> {
    return this.call(z.unknown(), "PUT", `/v0/documents/${encodeURIComponent(docId)}`, {
      docHash,
      meta,
    });
  }

  get(docId: string): Promise<DocumentDetail> {
    return this.call(DetailSchema, "GET", `/v0/documents/${encodeURIComponent(docId)}`);
  }

  revoke(docId: string, reason: RevokeReason): Promise<{ status: "revoked"; txHash: string }> {
    return this.call(RevokeSchema, "POST", `/v0/documents/${encodeURIComponent(docId)}/revoke`, {
      reason,
    });
  }
}
