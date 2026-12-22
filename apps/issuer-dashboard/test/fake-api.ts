import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export type Role = "admin" | "operator" | "viewer";

interface Doc {
  docId: string;
  status: "reserved" | "pending" | "batched" | "anchored" | "revoked";
  docHash: string | null;
  meta: Record<string, unknown> | null;
  reservedAt: string;
  finalizedAt: string | null;
}

interface Member {
  id: string;
  displayName: string;
  role: Role;
  active: boolean;
  passkeys: number;
  createdAt: string;
}

export interface Request {
  method: string;
  path: string;
  credentials: RequestCredentials | undefined;
  body: unknown;
}

const json = (status: number, body: unknown): Response =>
  status === 204
    ? new Response(null, { status })
    : new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      });

export class FakeIssuerApi {
  readonly requests: Request[] = [];
  readonly audit: { action: string; staffName: string | null; docId: string | null }[] = [];
  signedIn: Member | null = null;
  readonly docs: Doc[] = [
    {
      docId: "AAAAAAAAAAAAAAAAAAAAAA",
      status: "anchored",
      docHash: `0x${"22".repeat(32)}`,
      meta: { docType: "ijazah", issuedOn: "2026-12-01", lang: "id" },
      reservedAt: "2026-12-01T01:00:00.000000Z",
      finalizedAt: "2026-12-01T02:00:00.000000Z",
    },
  ];
  readonly staff: Member[];
  readonly invites = new Map<string, Member>();
  now = 1_797_900_000;
  readonly keyAlerts: {
    signer: string;
    validFrom: number;
    txHash: string;
    blockNumber: number;
    detectedAt: string;
    state: "pending" | "active" | "blocked" | "unknown";
  }[] = [];

  constructor(loginAs: Role, inviteToken?: string, inviteRole: Role = "operator") {
    const base = { active: true, createdAt: "2026-12-20T00:00:00.000000Z" };
    this.staff = [
      {
        ...base,
        id: "00000000-0000-4000-8000-000000000001",
        displayName: "Admin Kampus",
        role: "admin",
        passkeys: 1,
      },
      {
        ...base,
        id: "00000000-0000-4000-8000-000000000002",
        displayName: "Operator Lama",
        role: "operator",
        passkeys: 1,
      },
    ];
    this.loginRole = loginAs;
    if (inviteToken !== undefined) {
      const member: Member = {
        ...base,
        id: "00000000-0000-4000-8000-000000000003",
        displayName: "Staf Baru",
        role: inviteRole,
        passkeys: 0,
      };
      this.staff.push(member);
      this.invites.set(inviteToken, member);
    }
  }

  private readonly loginRole: Role;

  private me() {
    if (this.signedIn === null) return json(401, { error: "unauthorized" });
    return json(200, {
      staff: this.signedIn,
      issuer: { did: "did:web:kampus.example", displayName: "Kampus Uji" },
    });
  }

  private record(action: string, docId: string | null = null) {
    this.audit.unshift({ action, staffName: this.signedIn?.displayName ?? null, docId });
  }

  readonly fetch = (input: string, init?: RequestInit): Promise<Response> => {
    const url = new URL(input);
    const method = init?.method ?? "GET";
    const body =
      typeof init?.body === "string"
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;
    this.requests.push({ method, path: url.pathname, credentials: init?.credentials, body });
    return Promise.resolve(this.route(method, url, body));
  };

  private route(method: string, url: URL, body: Record<string, unknown> | undefined): Response {
    const path = url.pathname;
    if (method === "POST" && path === "/v0/auth/login/options") {
      return json(200, {
        challengeId: "login-1",
        options: { challenge: "login-challenge", rpId: "kampus.example" },
      });
    }
    if (method === "POST" && path === "/v0/auth/login/verify") {
      this.signedIn = this.staff.find((s) => s.role === this.loginRole) ?? null;
      this.record("staff.login");
      return json(200, {});
    }
    if (method === "POST" && path === "/v0/auth/register/options") {
      const member = this.invites.get(String(body?.inviteToken));
      if (member === undefined) return json(404, { error: "invite_not_found" });
      return json(200, {
        challengeId: "reg-1",
        options: { challenge: "reg-challenge" },
        staff: { displayName: member.displayName, issuer: "Kampus Uji" },
      });
    }
    if (method === "POST" && path === "/v0/auth/register/verify") {
      const member = this.invites.get(String(body?.inviteToken));
      if (member === undefined) return json(400, { error: "challenge_invalid" });
      this.invites.delete(String(body?.inviteToken));
      member.passkeys += 1;
      this.signedIn = member;
      this.record("staff.passkey_registered");
      return json(200, {});
    }
    if (method === "POST" && path === "/v0/auth/logout") {
      this.signedIn = null;
      return json(204, null);
    }
    if (method === "GET" && path === "/v0/auth/me") return this.me();
    if (this.signedIn === null) return json(401, { error: "unauthorized" });
    const role = this.signedIn.role;

    if (method === "GET" && path === "/v0/keys/alerts") {
      return json(200, { now: this.now, alerts: this.keyAlerts });
    }
    const keyAction = /^\/v0\/keys\/alerts\/(0x[0-9a-fA-F]{40})\/(reject|dismiss)$/.exec(path);
    if (method === "POST" && keyAction) {
      if (role !== "admin") return json(403, { error: "forbidden" });
      const index = this.keyAlerts.findIndex((a) => a.signer === keyAction[1]);
      if (index < 0) return json(404, { error: "not_found" });
      if (keyAction[2] === "dismiss" && body?.confirmSigner !== keyAction[1]) {
        return json(400, { error: "confirmation_mismatch" });
      }
      this.keyAlerts.splice(index, 1);
      this.record(keyAction[2] === "reject" ? "issuer.key_rejected" : "issuer.key_alert_dismissed");
      return json(200, {
        signer: keyAction[1],
        state: keyAction[2] === "reject" ? "blocked" : "dismissed",
      });
    }
    if (method === "GET" && path === "/v0/documents") {
      const status = url.searchParams.get("status");
      return json(200, {
        items: this.docs.filter((d) => status === null || d.status === status),
        next: null,
      });
    }
    if (method === "POST" && path === "/v0/documents") {
      if (role === "viewer") return json(403, { error: "forbidden" });
      const docId = `R${String(this.docs.length).padStart(21, "0")}`;
      this.docs.unshift({
        docId,
        status: "reserved",
        docHash: null,
        meta: null,
        reservedAt: "2026-12-22T05:00:00.000000Z",
        finalizedAt: null,
      });
      this.record("document.reserved", docId);
      return json(201, { docId, verifyUrl: `https://verify.example/d/${docId}` });
    }
    const put = /^\/v0\/documents\/([A-Za-z0-9_-]{22})$/.exec(path);
    if (method === "PUT" && put) {
      const doc = this.docs.find((d) => d.docId === put[1]);
      if (doc === undefined) return json(404, { error: "not_found" });
      doc.status = "pending";
      doc.docHash = String(body?.docHash);
      doc.meta = body?.meta as Record<string, unknown>;
      this.record("document.finalized", doc.docId);
      return json(202, { docId: doc.docId, status: "pending" });
    }
    const revoke = /^\/v0\/documents\/([A-Za-z0-9_-]{22})\/revoke$/.exec(path);
    if (method === "POST" && revoke) {
      if (role !== "admin") return json(403, { error: "forbidden" });
      const doc = this.docs.find((d) => d.docId === revoke[1]);
      if (doc === undefined) return json(404, { error: "not_found" });
      doc.status = "revoked";
      this.record("document.revoked", doc.docId);
      return json(200, { docId: doc.docId, status: "revoked", txHash: `0x${"33".repeat(32)}` });
    }
    if (path.startsWith("/v0/staff") || path === "/v0/audit") {
      if (role !== "admin") return json(403, { error: "forbidden" });
    }
    if (method === "GET" && path === "/v0/staff") return json(200, { items: this.staff });
    if (method === "POST" && path === "/v0/staff") {
      const member: Member = {
        id: `00000000-0000-4000-8000-${String(this.staff.length + 1).padStart(12, "0")}`,
        displayName: String(body?.displayName),
        role: body?.role as Role,
        active: true,
        passkeys: 0,
        createdAt: "2026-12-22T06:00:00.000000Z",
      };
      this.staff.push(member);
      this.record("staff.invited");
      return json(201, {
        staff: member,
        inviteUrl: `https://dashboard.example/#invite=${"t".repeat(43)}`,
        expiresAt: "2026-12-25T06:00:00.000000Z",
      });
    }
    const deactivate = /^\/v0\/staff\/([0-9a-f-]{36})\/deactivate$/.exec(path);
    if (method === "POST" && deactivate) {
      const member = this.staff.find((s) => s.id === deactivate[1]);
      if (member === undefined) return json(404, { error: "not_found" });
      member.active = false;
      this.record("staff.deactivated");
      return json(200, { id: member.id, active: false });
    }
    if (method === "GET" && path === "/v0/audit") {
      return json(200, {
        items: this.audit.map((a, i) => ({
          id: String(this.audit.length - i),
          actorKind: "staff",
          staffId: null,
          staffName: a.staffName,
          action: a.action,
          docId: a.docId,
          details: {},
          at: "2026-12-22T06:00:00.000000Z",
        })),
        next: null,
      });
    }
    return json(404, { error: "not_found" });
  }
}

export function mountDashboard(): void {
  const html = readFileSync(resolve(import.meta.dirname, "../index.html"), "utf8");
  const bodyMatch = /<body>([\s\S]*)<\/body>/.exec(html);
  document.body.innerHTML = (bodyMatch?.[1] ?? "").replace(/<script[\s\S]*?<\/script>/g, "");
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.open = false;
  };
}

export function el(id: string): HTMLElement {
  const found = document.getElementById(id);
  if (found === null) throw new Error(`missing #${id}`);
  return found;
}

export function typed<T extends HTMLElement>(id: string, type: new () => T): T {
  const found = el(id);
  if (!(found instanceof type)) throw new Error(`#${id} has an unexpected type`);
  return found;
}

export function rows(id: string): string[][] {
  return [...typed(id, HTMLTableSectionElement).rows].map((r) =>
    [...r.cells].map((c) => c.textContent),
  );
}
