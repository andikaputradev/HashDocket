// @vitest-environment jsdom
import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FakeIssuerApi, el, mountDashboard, rows, typed } from "./fake-api";

const toCanvas = vi.fn(() => Promise.resolve());
vi.mock("qrcode", () => ({ default: { toCanvas } }));
const startAuthentication = vi.fn(() =>
  Promise.resolve({ id: "admin-cred", rawId: "admin-cred", type: "public-key" }),
);
vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication,
  startRegistration: vi.fn(() => Promise.reject(new Error("not used"))),
}));

const api = new FakeIssuerApi("admin");

beforeAll(async () => {
  mountDashboard();
  vi.stubEnv("VITE_ISSUER_API_URL", "https://api.example");
  vi.stubGlobal("fetch", vi.fn(api.fetch));
  await import("../src/main");
  await vi.waitFor(() => {
    expect(el("login-view").hidden).toBe(false);
  });
});

describe("dashboard signed in as admin", () => {
  it("signs in with a passkey and sends cookies on every request", async () => {
    typed("sign-in", HTMLButtonElement).click();
    await vi.waitFor(() => {
      expect(el("app-view").hidden).toBe(false);
    });
    expect(startAuthentication).toHaveBeenCalledWith({
      optionsJSON: { challenge: "login-challenge", rpId: "kampus.example" },
    });
    expect(el("session-name").textContent).toBe("Admin Kampus (Admin), Kampus Uji");
    expect(el("staff-section").hidden).toBe(false);
    expect(el("audit-section").hidden).toBe(false);
    await vi.waitFor(() => {
      expect(rows("docs-body")).toHaveLength(1);
    });
    expect(api.requests.every((r) => r.credentials === "include")).toBe(true);
  });

  it("reserves, finalizes with a locally computed hash, and revokes", async () => {
    typed("reserve", HTMLButtonElement).click();
    await vi.waitFor(() => {
      expect(el("reservation").hidden).toBe(false);
    });
    const docId = el("reserved-id").textContent;
    expect(toCanvas).toHaveBeenCalledWith(
      el("qr"),
      `https://verify.example/d/${docId}`,
      expect.anything(),
    );
    await vi.waitFor(() => {
      expect(typed("final-doc-id", HTMLSelectElement).value).toBe(docId);
    });

    const pdf = new TextEncoder().encode("%PDF-1.7\nisi bertanda tangan\n%%EOF\n");
    Object.defineProperty(typed("final-pdf", HTMLInputElement), "files", {
      value: [new File([pdf], "ijazah.pdf", { type: "application/pdf" })],
      configurable: true,
    });
    typed("final-type", HTMLSelectElement).value = "sertifikat";
    typed("final-date", HTMLInputElement).value = "2026-12-20";
    typed("finalize-form", HTMLFormElement).requestSubmit();
    await vi.waitFor(() => {
      expect(el("notice").textContent).toMatch(/terdaftar dan menunggu batch/);
    });
    expect(api.requests.find((r) => r.method === "PUT")?.body).toEqual({
      docHash: `0x${createHash("sha256").update(pdf).digest("hex")}`,
      meta: { docType: "sertifikat", issuedOn: "2026-12-20", lang: "id" },
    });

    const revokeButton = [...el("docs-body").querySelectorAll("button")].find(
      (b) => b.textContent === "Cabut",
    );
    if (revokeButton === undefined) throw new Error("no revoke button");
    revokeButton.click();
    typed("revoke-reason", HTMLSelectElement).value = "3";
    typed("revoke-form", HTMLFormElement).requestSubmit();
    await vi.waitFor(() => {
      expect(el("notice").textContent).toMatch(/sudah dicabut/);
    });
    expect(api.requests.find((r) => r.path.endsWith("/revoke"))?.body).toEqual({ reason: 3 });
    await vi.waitFor(() => {
      expect(rows("audit-body").map((r) => r[2])).toContain("Mencabut dokumen");
    });
    expect(rows("audit-body")[0]).toEqual([
      expect.any(String),
      "Admin Kampus",
      "Mencabut dokumen",
      "AAAAAAAAAAAAAAAAAAAAAA",
    ]);
  });

  it("invites staff, shows the one-time link and deactivates staff after confirmation", async () => {
    typed("invite-name", HTMLInputElement).value = "Operator Baru";
    typed("invite-role", HTMLSelectElement).value = "viewer";
    typed("invite-form", HTMLFormElement).requestSubmit();
    await vi.waitFor(() => {
      expect(el("invite-result").hidden).toBe(false);
    });
    expect(typed("invite-url", HTMLInputElement).value).toBe(
      `https://dashboard.example/#invite=${"t".repeat(43)}`,
    );
    expect(api.requests.find((r) => r.method === "POST" && r.path === "/v0/staff")?.body).toEqual({
      displayName: "Operator Baru",
      role: "viewer",
    });
    await vi.waitFor(() => {
      expect(rows("staff-body").map((r) => r[0])).toContain("Operator Baru");
    });
    expect(rows("staff-body").find((r) => r[0] === "Admin Kampus")?.[4]).toBe("");

    vi.stubGlobal("confirm", () => true);
    const row = [...typed("staff-body", HTMLTableSectionElement).rows].find(
      (r) => r.cells[0]?.textContent === "Operator Lama",
    );
    const button = [...(row?.querySelectorAll("button") ?? [])].find(
      (b) => b.textContent === "Nonaktifkan",
    );
    button?.click();
    await vi.waitFor(() => {
      expect(el("notice").textContent).toMatch(/Operator Lama sudah dinonaktifkan/);
    });
    expect(rows("staff-body").find((r) => r[0] === "Operator Lama")?.[3]).toBe("Nonaktif");
  });

  it("signs out and returns to the passkey sign-in", async () => {
    typed("logout", HTMLButtonElement).click();
    await vi.waitFor(() => {
      expect(el("login-view").hidden).toBe(false);
    });
    expect(el("app-view").hidden).toBe(true);
    expect(api.requests.at(-1)?.path).toBe("/v0/auth/logout");
  });
});
