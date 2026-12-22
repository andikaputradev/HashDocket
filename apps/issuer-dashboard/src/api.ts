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

export type IssuerInfo = z.infer<typeof IssuerSchema>;
export type DocumentSummary = z.infer<typeof SummarySchema>;
export type DocumentPage = z.infer<typeof ListSchema>;
export type DocumentDetail = z.infer<typeof DetailSchema>;
export type Reservation = z.infer<typeof ReserveSchema>;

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

const API_KEY = /^hdk_[A-Za-z0-9_-]{43}$/;

export function isApiKey(value: string): boolean {
  return API_KEY.test(value);
}

export class IssuerClient {
  constructor(
    private readonly baseUrl: string,
    private readonly apiKey: string,
    private readonly fetcher: typeof fetch = (input, init) => fetch(input, init),
  ) {
    if (!isApiKey(apiKey)) throw new RangeError("API key format is not recognised");
  }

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
          authorization: `Bearer ${this.apiKey}`,
          accept: "application/json",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        credentials: "omit",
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
    if (!res.ok) {
      const err = ErrorSchema.safeParse(payload);
      throw new ApiError(res.status, err.success ? err.data.error : "unexpected_response");
    }
    const parsed = schema.safeParse(payload);
    if (!parsed.success) throw new ApiError(res.status, "unexpected_response");
    return parsed.data;
  }

  me(): Promise<IssuerInfo> {
    return this.call(IssuerSchema, "GET", "/v0/issuer");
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
