import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ApiError, IssuerClient, isApiKey } from "../src/api";
import { parseDashboardConfig } from "../src/config";
import {
  STATUS_LABELS,
  errorText,
  formatDateTime,
  isIssuedOn,
  isPdf,
  proofFileName,
  sha256Hex,
} from "../src/model";

const KEY = `hdk_${"A".repeat(43)}`;
const DOC_ID = "Uqp9FzYEOdnhqSrS5MWmug";
const HASH = `0x${"ab".repeat(32)}`;

interface Captured {
  url: string;
  init: RequestInit | undefined;
}

function fakeFetch(status: number, body: unknown, captured: Captured[] = []): typeof fetch {
  return ((url: string, init?: RequestInit) => {
    captured.push({ url, init });
    return Promise.resolve(
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      }),
    );
  }) as typeof fetch;
}

describe("IssuerClient", () => {
  it("refuses a malformed API key before any request", () => {
    expect(isApiKey(KEY)).toBe(true);
    expect(isApiKey("hdk_short")).toBe(false);
    expect(() => new IssuerClient("https://api.example", "secret")).toThrow(RangeError);
  });

  it("sends the bearer key without cookies and validates the response", async () => {
    const calls: Captured[] = [];
    const client = new IssuerClient(
      "https://api.example",
      KEY,
      fakeFetch(
        200,
        { issuerId: HASH, did: "did:web:kampus.example", displayName: "Kampus" },
        calls,
      ),
    );
    expect((await client.me()).displayName).toBe("Kampus");
    const call = calls[0];
    expect(call?.url).toBe("https://api.example/v0/issuer");
    expect(new Headers(call?.init?.headers).get("authorization")).toBe(`Bearer ${KEY}`);
    expect(call?.init?.credentials).toBe("omit");
    expect(call?.init?.cache).toBe("no-store");
  });

  it("builds list queries and finalize bodies", async () => {
    const calls: Captured[] = [];
    const client = new IssuerClient(
      "https://api.example",
      KEY,
      fakeFetch(200, { items: [], next: null }, calls),
    );
    await client.list({ status: "anchored", before: "2026-12-22T05:00:00.000000Z~" + DOC_ID });
    expect(calls[0]?.url).toBe(
      `https://api.example/v0/documents?status=anchored&before=2026-12-22T05%3A00%3A00.000000Z%7E${DOC_ID}&limit=50`,
    );
    const finalizeCalls: Captured[] = [];
    const finalizer = new IssuerClient(
      "https://api.example",
      KEY,
      fakeFetch(202, { docId: DOC_ID, status: "pending" }, finalizeCalls),
    );
    await finalizer.finalize(DOC_ID, HASH, {
      docType: "ijazah",
      issuedOn: "2026-12-20",
      lang: "id",
    });
    expect(finalizeCalls[0]?.init?.method).toBe("PUT");
    expect(JSON.parse(finalizeCalls[0]?.init?.body as string)).toEqual({
      docHash: HASH,
      meta: { docType: "ijazah", issuedOn: "2026-12-20", lang: "id" },
    });
  });

  it("turns API errors, malformed answers and network failures into ApiError", async () => {
    const conflict = new IssuerClient(
      "https://api.example",
      KEY,
      fakeFetch(409, { error: "duplicate_document" }),
    );
    await expect(
      conflict.finalize(DOC_ID, HASH, { docType: "surat", issuedOn: "2026-12-20", lang: "id" }),
    ).rejects.toMatchObject({ status: 409, code: "duplicate_document" });

    const malformed = new IssuerClient("https://api.example", KEY, fakeFetch(200, { docId: "x" }));
    await expect(malformed.reserve()).rejects.toMatchObject({ code: "unexpected_response" });

    const offline = new IssuerClient("https://api.example", KEY, () =>
      Promise.reject(new TypeError("offline")),
    );
    await expect(offline.me()).rejects.toMatchObject({ status: 0, code: "network_error" });
  });
});

describe("dashboard helpers", () => {
  it("parses configuration", () => {
    expect(parseDashboardConfig({ VITE_ISSUER_API_URL: "https://api.example/" }).apiBaseUrl).toBe(
      "https://api.example",
    );
    expect(() => parseDashboardConfig({})).toThrow(/VITE_ISSUER_API_URL/);
  });

  it("validates issue dates and recognises PDFs", () => {
    const today = new Date("2026-12-22T00:00:00Z");
    expect(isIssuedOn("2026-12-20", today)).toBe(true);
    expect(isIssuedOn("2026-02-30", today)).toBe(false);
    expect(isIssuedOn("2027-06-01", today)).toBe(false);
    expect(isIssuedOn("20-12-2026", today)).toBe(false);
    expect(isPdf(new TextEncoder().encode("%PDF-1.7\n").buffer)).toBe(true);
    expect(isPdf(new TextEncoder().encode("PK\u0003\u0004").buffer)).toBe(false);
  });

  it("hashes files with WebCrypto exactly like Node's SHA-256", async () => {
    const bytes = new TextEncoder().encode("isi pdf contoh 1");
    const expected = `0x${createHash("sha256").update(bytes).digest("hex")}`;
    expect(await sha256Hex(bytes.slice().buffer)).toBe(expected);
  });

  it("formats labels and messages in Indonesian", () => {
    expect(STATUS_LABELS.anchored).toBe("Terjangkar");
    expect(proofFileName(DOC_ID)).toBe(`${DOC_ID}.hdproof.json`);
    expect(errorText(new ApiError(409, "duplicate_document"))).toMatch(/sudah pernah didaftarkan/);
    expect(errorText(new ApiError(500, "internal_error"))).toMatch(/kesalahan/);
    expect(formatDateTime("2026-12-22T05:00:00.000000Z")).toMatch(/2026/);
    expect(formatDateTime(null)).toBe("");
  });
});
