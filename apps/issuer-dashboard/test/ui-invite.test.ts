// @vitest-environment jsdom
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FakeIssuerApi, el, mountDashboard, typed } from "./fake-api";

vi.mock("qrcode", () => ({ default: { toCanvas: vi.fn(() => Promise.resolve()) } }));
const startRegistration = vi.fn(() =>
  Promise.resolve({ id: "new-cred", rawId: "new-cred", type: "public-key" }),
);
vi.mock("@simplewebauthn/browser", () => ({
  startRegistration,
  startAuthentication: vi.fn(() => Promise.reject(new Error("not used"))),
}));

const TOKEN = "v".repeat(43);
const api = new FakeIssuerApi("operator", TOKEN, "operator");

beforeAll(async () => {
  mountDashboard();
  window.history.replaceState(null, "", `/#invite=${TOKEN}`);
  vi.stubEnv("VITE_ISSUER_API_URL", "https://api.example");
  vi.stubGlobal("fetch", vi.fn(api.fetch));
  await import("../src/main");
});

describe("dashboard opened from an invite link", () => {
  it("removes the token from the address bar and shows the invitation", async () => {
    expect(window.location.hash).toBe("");
    await vi.waitFor(() => {
      expect(el("enroll-view").hidden).toBe(false);
    });
    expect(el("enroll-text").textContent).toBe("Undangan untuk Staf Baru di Kampus Uji.");
  });

  it("creates a passkey and opens the dashboard with operator rights only", async () => {
    typed("enroll", HTMLButtonElement).click();
    await vi.waitFor(() => {
      expect(el("app-view").hidden).toBe(false);
    });
    expect(startRegistration).toHaveBeenCalledWith({ optionsJSON: { challenge: "reg-challenge" } });
    expect(api.requests.find((r) => r.path === "/v0/auth/register/verify")?.body).toMatchObject({
      inviteToken: TOKEN,
      challengeId: "reg-1",
    });
    expect(el("issue-section").hidden).toBe(false);
    expect(el("staff-section").hidden).toBe(true);
    expect(el("audit-section").hidden).toBe(true);
    await vi.waitFor(() => {
      expect(el("docs-body").querySelectorAll("button").length).toBeGreaterThan(0);
    });
    const labels = [...el("docs-body").querySelectorAll("button")].map((b) => b.textContent);
    expect(labels).toContain("Unduh bukti");
    expect(labels).not.toContain("Cabut");
    expect(api.requests.some((r) => r.path === "/v0/staff" || r.path === "/v0/audit")).toBe(false);
  });
});
