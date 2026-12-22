// @vitest-environment jsdom
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FakeIssuerApi, el, mountDashboard, typed } from "./fake-api";

vi.mock("qrcode", () => ({ default: { toCanvas: vi.fn(() => Promise.resolve()) } }));
vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication: vi.fn(() =>
    Promise.resolve({ id: "admin-cred", rawId: "admin-cred", type: "public-key" }),
  ),
  startRegistration: vi.fn(() => Promise.reject(new Error("not used"))),
}));

const PENDING = "0x657ECd53C1D6bc47281b84495324fEAC3e8d29C8";
const ACTIVE = "0x559D45a31c0d3A2dF943f66314F09Fb43bCf3E76";
const api = new FakeIssuerApi("admin");
api.keyAlerts.push(
  {
    signer: PENDING,
    validFrom: api.now + 5 * 3600 + 30 * 60,
    txHash: `0x${"44".repeat(32)}`,
    blockNumber: 120,
    detectedAt: "2026-12-22T06:00:00.000000Z",
    state: "pending",
  },
  {
    signer: ACTIVE,
    validFrom: api.now - 60,
    txHash: `0x${"55".repeat(32)}`,
    blockNumber: 110,
    detectedAt: "2026-12-22T05:00:00.000000Z",
    state: "active",
  },
);
const confirm = vi.fn(() => true);

function alertItems(): HTMLLIElement[] {
  return Array.from(el("key-alerts-list").querySelectorAll("li"));
}

function buttonIn(item: HTMLLIElement, label: RegExp): HTMLButtonElement {
  const found = Array.from(item.querySelectorAll("button")).find((b) => label.test(b.textContent));
  if (found === undefined) throw new Error(`no button matching ${String(label)}`);
  return found;
}

beforeAll(async () => {
  mountDashboard();
  vi.stubEnv("VITE_ISSUER_API_URL", "https://api.example");
  vi.stubGlobal("fetch", vi.fn(api.fetch));
  vi.stubGlobal("confirm", confirm);
  await import("../src/main");
  await vi.waitFor(() => {
    expect(el("login-view").hidden).toBe(false);
  });
  typed("sign-in", HTMLButtonElement).click();
  await vi.waitFor(() => {
    expect(el("app-view").hidden).toBe(false);
  });
});

describe("unknown key warning for an admin", () => {
  it("shows a prominent banner with the deadline for each unknown key", async () => {
    await vi.waitFor(() => {
      expect(el("key-alerts").hidden).toBe(false);
    });
    const items = alertItems();
    expect(items).toHaveLength(2);
    expect(items[0]?.textContent).toContain(PENDING);
    expect(items[0]?.textContent).toContain("tersisa 5 jam 30 menit");
    expect(items[0]?.textContent).toContain("tolak sebelum waktu itu");
    expect(items[1]?.textContent).toContain("sudah aktif");
    expect(items[1]?.textContent).toContain("guardian HashDocket");
    expect(() => buttonIn(items[1] as HTMLLIElement, /^Tolak/)).toThrow();
    expect(el("key-alerts-help").hidden).toBe(true);
  });

  it("asks for confirmation, rejects the pending key, and refreshes the banner", async () => {
    const item = alertItems()[0] as HTMLLIElement;
    confirm.mockReturnValueOnce(false);
    buttonIn(item, /^Tolak kunci 0x657E\.\.\.29C8$/).click();
    expect(api.requests.some((r) => r.path.endsWith("/reject"))).toBe(false);

    buttonIn(item, /^Tolak kunci/).click();
    await vi.waitFor(() => {
      expect(alertItems()).toHaveLength(1);
    });
    const call = api.requests.find((r) => r.path.endsWith("/reject"));
    expect(call).toMatchObject({
      method: "POST",
      path: `/v0/keys/alerts/${PENDING}/reject`,
      credentials: "include",
    });
    expect(confirm).toHaveBeenLastCalledWith(expect.stringContaining("tidak dapat dibatalkan"));
    expect(el("notice").textContent).toBe("Kunci 0x657E...29C8 sudah ditolak di blockchain.");
  });

  it("marks a key as the institution's own only after confirmation", async () => {
    const item = alertItems()[0] as HTMLLIElement;
    buttonIn(item, /^Ini kunci kami$/).click();
    await vi.waitFor(() => {
      expect(el("key-alerts").hidden).toBe(true);
    });
    const call = api.requests.find((r) => r.path.endsWith("/dismiss"));
    expect(call?.body).toEqual({ confirmSigner: ACTIVE });
    expect(api.audit.map((a) => a.action)).toContain("issuer.key_alert_dismissed");
  });
});
