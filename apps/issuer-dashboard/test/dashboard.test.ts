import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { ApiError, IssuerClient, inviteFromHash, type PasskeyBrowser } from "../src/api";
import { parseDashboardConfig } from "../src/config";
import {
  ACTION_LABELS,
  STATUS_LABELS,
  actorText,
  errorText,
  formatDateTime,
  isIssuedOn,
  isPdf,
  proofFileName,
  sha256Hex,
} from "../src/model";

const DOC_ID = "Uqp9FzYEOdnhqSrS5MWmug";
const HASH = `0x${"ab".repeat(32)}`;
const INVITE = "i".repeat(43);
const ME = {
  staff: {
    id: "8f8f6c3e-58a8-4a54-9d6c-7a3c8f1d2e11",
    displayName: "Admin Kampus",
    role: "admin",
    active: true,
    passkeys: 1,
    createdAt: "2026-12-22T05:00:00.000000Z",
  },
  issuer: { did: "did:web:kampus.example", displayName: "Kampus" },
};

interface Captured {
  url: string;
  init: RequestInit | undefined;
}

function router(
  routes: Record<string, [number, unknown]>,
  captured: Captured[] = [],
): typeof fetch {
  return ((url: string, init?: RequestInit) => {
    captured.push({ url, init });
    const key = `${init?.method ?? "GET"} ${new URL(url).pathname}`;
    const [status, body] = routes[key] ?? [404, { error: "not_found" }];
    return Promise.resolve(
      status === 204
        ? new Response(null, { status })
        : new Response(JSON.stringify(body), {
            status,
            headers: { "content-type": "application/json" },
          }),
    );
  }) as typeof fetch;
}

const unusedPasskeys: PasskeyBrowser = {
  startRegistration: () => Promise.reject(new Error("unused")),
  startAuthentication: () => Promise.reject(new Error("unused")),
};

describe("IssuerClient", () => {
  it("sends the session cookie, never a bearer key, and validates responses", async () => {
    const calls: Captured[] = [];
    const client = new IssuerClient(
      "https://api.example",
      router({ "GET /v0/auth/me": [200, ME] }, calls),
    );
    expect((await client.me()).staff.displayName).toBe("Admin Kampus");
    expect(calls[0]?.init?.credentials).toBe("include");
    expect(calls[0]?.init?.cache).toBe("no-store");
    expect(new Headers(calls[0]?.init?.headers).has("authorization")).toBe(false);
  });

  it("signs in by passing the server options to the passkey prompt", async () => {
    const calls: Captured[] = [];
    const startAuthentication = vi.fn(() =>
      Promise.resolve({ id: "cred", rawId: "cred", type: "public-key" } as never),
    );
    const client = new IssuerClient(
      "https://api.example",
      router(
        {
          "POST /v0/auth/login/options": [
            200,
            { challengeId: "c-1", options: { challenge: "abc", rpId: "kampus.example" } },
          ],
          "POST /v0/auth/login/verify": [200, {}],
          "GET /v0/auth/me": [200, ME],
        },
        calls,
      ),
      { ...unusedPasskeys, startAuthentication },
    );
    expect((await client.signIn()).staff.role).toBe("admin");
    expect(startAuthentication).toHaveBeenCalledWith({
      optionsJSON: { challenge: "abc", rpId: "kampus.example" },
    });
    const verify = calls.find((c) => c.url.endsWith("/v0/auth/login/verify"));
    expect(JSON.parse(verify?.init?.body as string)).toEqual({
      challengeId: "c-1",
      response: { id: "cred", rawId: "cred", type: "public-key" },
    });
  });

  it("reports a cancelled passkey prompt without contacting the verify endpoint", async () => {
    const calls: Captured[] = [];
    const client = new IssuerClient(
      "https://api.example",
      router(
        {
          "POST /v0/auth/login/options": [200, { challengeId: "c-2", options: { challenge: "x" } }],
        },
        calls,
      ),
      {
        ...unusedPasskeys,
        startAuthentication: () => Promise.reject(new Error("NotAllowedError")),
      },
    );
    await expect(client.signIn()).rejects.toMatchObject({ code: "passkey_cancelled" });
    expect(calls.some((c) => c.url.endsWith("/verify"))).toBe(false);
  });

  it("enrolls a passkey from an invite token", async () => {
    const calls: Captured[] = [];
    const startRegistration = vi.fn(() => Promise.resolve({ id: "new-cred" } as never));
    const client = new IssuerClient(
      "https://api.example",
      router(
        {
          "POST /v0/auth/register/options": [
            200,
            {
              challengeId: "c-3",
              options: { challenge: "r" },
              staff: { displayName: "Operator", issuer: "Kampus" },
            },
          ],
          "POST /v0/auth/register/verify": [200, {}],
          "GET /v0/auth/me": [200, ME],
        },
        calls,
      ),
      { ...unusedPasskeys, startRegistration },
    );
    expect(await client.invitation(INVITE)).toEqual({ displayName: "Operator", issuer: "Kampus" });
    await client.enroll(INVITE);
    const verify = calls.find((c) => c.url.endsWith("/v0/auth/register/verify"));
    expect(JSON.parse(verify?.init?.body as string)).toEqual({
      inviteToken: INVITE,
      challengeId: "c-3",
      response: { id: "new-cred" },
    });
    await expect(client.enroll("short")).rejects.toMatchObject({ code: "invite_not_found" });
  });

  it("builds document queries and maps errors", async () => {
    const calls: Captured[] = [];
    const client = new IssuerClient(
      "https://api.example",
      router(
        {
          "GET /v0/documents": [200, { items: [], next: null }],
          "PUT /v0/documents/Uqp9FzYEOdnhqSrS5MWmug": [409, { error: "duplicate_document" }],
          "POST /v0/auth/logout": [204, null],
        },
        calls,
      ),
    );
    await client.list({ status: "anchored", before: `2026-12-22T05:00:00.000000Z~${DOC_ID}` });
    expect(calls[0]?.url).toBe(
      `https://api.example/v0/documents?status=anchored&before=2026-12-22T05%3A00%3A00.000000Z%7E${DOC_ID}&limit=50`,
    );
    await expect(
      client.finalize(DOC_ID, HASH, { docType: "surat", issuedOn: "2026-12-20", lang: "id" }),
    ).rejects.toMatchObject({ status: 409, code: "duplicate_document" });
    await expect(client.signOut()).resolves.toBeUndefined();
    const offline = new IssuerClient("https://api.example", () =>
      Promise.reject(new TypeError("offline")),
    );
    await expect(offline.me()).rejects.toMatchObject({ status: 0, code: "network_error" });
  });
});

describe("dashboard helpers", () => {
  it("reads invite tokens only from a well-formed fragment", () => {
    expect(inviteFromHash(`#invite=${INVITE}`)).toBe(INVITE);
    expect(inviteFromHash("#invite=short")).toBeNull();
    expect(inviteFromHash("")).toBeNull();
  });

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
    expect(isPdf(new TextEncoder().encode("%PDF-1.7\n").buffer)).toBe(true);
    expect(isPdf(new TextEncoder().encode("PK\u0003\u0004").buffer)).toBe(false);
  });

  it("hashes files with WebCrypto exactly like Node's SHA-256", async () => {
    const bytes = new TextEncoder().encode("isi pdf contoh 1");
    expect(await sha256Hex(bytes.slice().buffer)).toBe(
      `0x${createHash("sha256").update(bytes).digest("hex")}`,
    );
  });

  it("formats labels and messages in Indonesian", () => {
    expect(STATUS_LABELS.anchored).toBe("Terjangkar");
    expect(ACTION_LABELS["document.revoked"]).toBe("Mencabut dokumen");
    expect(actorText("api_key", null)).toBe("Integrasi API key");
    expect(actorText("system", null)).toBe("Pemantau sistem");
    expect(ACTION_LABELS["issuer.key_added_on_chain"]).toBe("Kunci baru tercatat di blockchain");
    expect(proofFileName(DOC_ID)).toBe(`${DOC_ID}.hdproof.json`);
    expect(errorText(new ApiError(403, "forbidden"))).toMatch(/Peran Anda/);
    expect(errorText(new ApiError(500, "internal_error"))).toMatch(/kesalahan/);
    expect(formatDateTime("2026-12-22T05:00:00.000000Z")).toMatch(/2026/);
  });
});
