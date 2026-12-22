// @vitest-environment jsdom
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FakeIssuerApi, el, mountDashboard, typed } from "./fake-api";

vi.mock("qrcode", () => ({ default: { toCanvas: vi.fn(() => Promise.resolve()) } }));
vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication: vi.fn(() =>
    Promise.resolve({ id: "viewer-cred", rawId: "viewer-cred", type: "public-key" }),
  ),
  startRegistration: vi.fn(() => Promise.reject(new Error("not used"))),
}));

const api = new FakeIssuerApi("viewer");
api.staff.push({
  id: "00000000-0000-4000-8000-000000000009",
  displayName: "Pemeriksa Kampus",
  role: "viewer",
  active: true,
  passkeys: 1,
  createdAt: "2026-12-20T00:00:00.000000Z",
});
api.keyAlerts.push({
  signer: "0x657ECd53C1D6bc47281b84495324fEAC3e8d29C8",
  validFrom: api.now + 90,
  txHash: `0x${"44".repeat(32)}`,
  blockNumber: 120,
  detectedAt: "2026-12-22T06:00:00.000000Z",
  state: "pending",
});

beforeAll(async () => {
  mountDashboard();
  vi.stubEnv("VITE_ISSUER_API_URL", "https://api.example");
  vi.stubGlobal("fetch", vi.fn(api.fetch));
  await import("../src/main");
  await vi.waitFor(() => {
    expect(el("login-view").hidden).toBe(false);
  });
  typed("sign-in", HTMLButtonElement).click();
  await vi.waitFor(() => {
    expect(el("app-view").hidden).toBe(false);
  });
});

describe("unknown key warning for a viewer", () => {
  it("shows the warning to every staff member but leaves the decision to admins", async () => {
    await vi.waitFor(() => {
      expect(el("key-alerts").hidden).toBe(false);
    });
    const list = el("key-alerts-list");
    expect(list.textContent).toContain("tersisa 1 menit");
    expect(list.querySelectorAll("button")).toHaveLength(0);
    expect(el("key-alerts-help").hidden).toBe(false);
  });
});
