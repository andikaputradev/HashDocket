// @vitest-environment jsdom
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { beforeAll, describe, expect, it, vi } from "vitest";

const toCanvas = vi.fn(() => Promise.resolve());
vi.mock("qrcode", () => ({ default: { toCanvas } }));

const KEY = `hdk_${"B".repeat(43)}`;
const ISSUER = {
  issuerId: `0x${"11".repeat(32)}`,
  did: "did:web:kampus.example",
  displayName: "Kampus Uji",
};

interface Doc {
  docId: string;
  status: "reserved" | "pending" | "batched" | "anchored" | "revoked";
  docHash: string | null;
  meta: Record<string, unknown> | null;
  reservedAt: string;
  finalizedAt: string | null;
}

const docs: Doc[] = [
  {
    docId: "AAAAAAAAAAAAAAAAAAAAAA",
    status: "anchored",
    docHash: `0x${"22".repeat(32)}`,
    meta: { docType: "ijazah", issuedOn: "2026-12-01", lang: "id" },
    reservedAt: "2026-12-01T01:00:00.000000Z",
    finalizedAt: "2026-12-01T02:00:00.000000Z",
  },
];
const requests: { method: string; path: string; auth: string | null; body: unknown }[] = [];
let rejectKey = false;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function fakeApi(input: string, init?: RequestInit): Promise<Response> {
  const url = new URL(input);
  const method = init?.method ?? "GET";
  const auth = new Headers(init?.headers).get("authorization");
  const body = typeof init?.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
  requests.push({ method, path: url.pathname, auth, body });
  if (rejectKey || auth !== `Bearer ${KEY}`)
    return Promise.resolve(json(401, { error: "unauthorized" }));
  if (method === "GET" && url.pathname === "/v0/issuer") return Promise.resolve(json(200, ISSUER));
  if (method === "GET" && url.pathname === "/v0/documents") {
    const status = url.searchParams.get("status");
    const items = docs.filter((d) => status === null || d.status === status);
    return Promise.resolve(json(200, { items, next: null }));
  }
  if (method === "POST" && url.pathname === "/v0/documents") {
    const docId = `R${String(docs.length).padStart(21, "0")}`;
    docs.unshift({
      docId,
      status: "reserved",
      docHash: null,
      meta: null,
      reservedAt: "2026-12-22T05:00:00.000000Z",
      finalizedAt: null,
    });
    return Promise.resolve(json(201, { docId, verifyUrl: `https://verify.example/d/${docId}` }));
  }
  const put = /^\/v0\/documents\/([A-Za-z0-9_-]{22})$/.exec(url.pathname);
  if (method === "PUT" && put) {
    const doc = docs.find((d) => d.docId === put[1]);
    if (doc === undefined) return Promise.resolve(json(404, { error: "not_found" }));
    const b = body as { docHash: string; meta: Record<string, unknown> };
    doc.status = "pending";
    doc.docHash = b.docHash;
    doc.meta = b.meta;
    return Promise.resolve(json(202, { docId: doc.docId, status: "pending" }));
  }
  const revoke = /^\/v0\/documents\/([A-Za-z0-9_-]{22})\/revoke$/.exec(url.pathname);
  if (method === "POST" && revoke) {
    const doc = docs.find((d) => d.docId === revoke[1]);
    if (doc === undefined) return Promise.resolve(json(404, { error: "not_found" }));
    doc.status = "revoked";
    return Promise.resolve(
      json(200, { docId: doc.docId, status: "revoked", txHash: `0x${"33".repeat(32)}` }),
    );
  }
  return Promise.resolve(json(404, { error: "not_found" }));
}

function el(id: string): HTMLElement {
  const found = document.getElementById(id);
  if (found === null) throw new Error(`missing #${id}`);
  return found;
}

function typed<T extends HTMLElement>(id: string, type: new () => T): T {
  const found = el(id);
  if (!(found instanceof type)) throw new Error(`#${id} has an unexpected type`);
  return found;
}

function rows(): string[][] {
  return [...typed("docs-body", HTMLTableSectionElement).rows].map((r) =>
    [...r.cells].map((c) => c.textContent),
  );
}

beforeAll(async () => {
  const html = readFileSync(resolve(import.meta.dirname, "../index.html"), "utf8");
  const bodyMatch = /<body>([\s\S]*)<\/body>/.exec(html);
  document.body.innerHTML = (bodyMatch?.[1] ?? "").replace(/<script[\s\S]*?<\/script>/g, "");
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.open = false;
  };
  vi.stubEnv("VITE_ISSUER_API_URL", "https://api.example");
  vi.stubGlobal("fetch", vi.fn(fakeApi));
  await import("../src/main");
});

describe("issuer dashboard", () => {
  it("rejects a malformed key without calling the API", () => {
    typed("api-key", HTMLInputElement).value = "kunci-salah";
    typed("login-form", HTMLFormElement).requestSubmit();
    expect(el("notice").textContent).toMatch(/Format API key/);
    expect(requests).toHaveLength(0);
  });

  it("signs in, shows the issuer and lists documents", async () => {
    typed("api-key", HTMLInputElement).value = KEY;
    typed("login-form", HTMLFormElement).requestSubmit();
    await vi.waitFor(() => {
      expect(el("app-view").hidden).toBe(false);
    });
    expect(el("issuer-name").textContent).toBe("Kampus Uji (did:web:kampus.example)");
    expect(typed("api-key", HTMLInputElement).value).toBe("");
    await vi.waitFor(() => {
      expect(rows()).toHaveLength(1);
    });
    expect(rows()[0]?.slice(0, 3)).toEqual(["AAAAAAAAAAAAAAAAAAAAAA", "Ijazah", "Terjangkar"]);
    expect(requests.every((r) => r.auth === `Bearer ${KEY}`)).toBe(true);
  });

  it("reserves a document number and draws its QR code", async () => {
    typed("reserve", HTMLButtonElement).click();
    await vi.waitFor(() => {
      expect(el("reservation").hidden).toBe(false);
    });
    const reserved = el("reserved-id").textContent;
    expect(el("reserved-url").textContent).toBe(`https://verify.example/d/${reserved}`);
    expect(toCanvas).toHaveBeenCalledWith(
      el("qr"),
      `https://verify.example/d/${reserved}`,
      expect.objectContaining({ errorCorrectionLevel: "M" }),
    );
    await vi.waitFor(() => {
      expect(typed("final-doc-id", HTMLSelectElement).value).toBe(reserved);
    });
  });

  it("hashes the final PDF locally and sends only the hash and metadata", async () => {
    const docId = el("reserved-id").textContent;
    const pdf = new TextEncoder().encode("%PDF-1.7\nisi dokumen bertanda tangan\n%%EOF\n");
    const file = new File([pdf], "ijazah.pdf", { type: "application/pdf" });
    Object.defineProperty(typed("final-pdf", HTMLInputElement), "files", {
      value: [file],
      configurable: true,
    });
    typed("final-type", HTMLSelectElement).value = "sertifikat";
    typed("final-date", HTMLInputElement).value = "2026-12-20";
    typed("finalize-form", HTMLFormElement).requestSubmit();
    await vi.waitFor(() => {
      expect(el("notice").textContent).toMatch(/terdaftar dan menunggu batch/);
    });
    const put = requests.find((r) => r.method === "PUT");
    expect(put?.path).toBe(`/v0/documents/${docId}`);
    expect(put?.body).toEqual({
      docHash: `0x${createHash("sha256").update(pdf).digest("hex")}`,
      meta: { docType: "sertifikat", issuedOn: "2026-12-20", lang: "id" },
    });
  });

  it("revokes an anchored document after confirmation", async () => {
    const button = [...el("docs-body").querySelectorAll("button")].find(
      (b) => b.textContent === "Cabut",
    );
    if (button === undefined) throw new Error("no revoke button");
    button.click();
    expect(typed("revoke-dialog", HTMLDialogElement).open).toBe(true);
    typed("revoke-reason", HTMLSelectElement).value = "3";
    typed("revoke-form", HTMLFormElement).requestSubmit();
    await vi.waitFor(() => {
      expect(el("notice").textContent).toMatch(/sudah dicabut/);
    });
    const revoke = requests.find((r) => r.path.endsWith("/revoke"));
    expect(revoke?.body).toEqual({ reason: 3 });
    expect(typed("revoke-dialog", HTMLDialogElement).open).toBe(false);
  });

  it("signs out when the API key stops being accepted", async () => {
    rejectKey = true;
    typed("refresh", HTMLButtonElement).click();
    await vi.waitFor(() => {
      expect(el("login-view").hidden).toBe(false);
    });
    expect(el("app-view").hidden).toBe(true);
    expect(el("notice").textContent).toMatch(/Sesi berakhir/);
  });
});
