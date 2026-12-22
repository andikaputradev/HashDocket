import type { FastifyRequest } from "fastify";
import type { StaffRecord, StaffRole, AuditActor } from "./staff-store.js";
import type { IssuerRecord } from "./store.js";

export type Principal =
  | { readonly kind: "api_key"; readonly issuer: IssuerRecord }
  | { readonly kind: "staff"; readonly issuer: IssuerRecord; readonly staff: StaffRecord };

declare module "fastify" {
  interface FastifyRequest {
    principal: Principal | null;
  }
}

export class HttpError extends Error {
  constructor(
    readonly statusCode: number,
    readonly code: string,
  ) {
    super(code);
  }
}

export type Capability =
  "read" | "issue" | "revoke" | "manage_staff" | "read_audit" | "manage_keys";

const ROLE_CAPABILITIES: Readonly<Record<StaffRole, readonly Capability[]>> = {
  admin: ["read", "issue", "revoke", "manage_staff", "read_audit", "manage_keys"],
  operator: ["read", "issue"],
  viewer: ["read"],
};

const API_KEY_CAPABILITIES: readonly Capability[] = ["read", "issue", "revoke"];

export function can(principal: Principal, capability: Capability): boolean {
  const caps =
    principal.kind === "api_key" ? API_KEY_CAPABILITIES : ROLE_CAPABILITIES[principal.staff.role];
  return caps.includes(capability);
}

export function authorize(request: FastifyRequest, capability: Capability): Principal {
  const principal = request.principal;
  if (principal === null) throw new HttpError(401, "unauthorized");
  if (!can(principal, capability)) throw new HttpError(403, "forbidden");
  return principal;
}

export function actorOf(principal: Principal): AuditActor {
  return principal.kind === "staff"
    ? { kind: "staff", staffId: principal.staff.id }
    : { kind: "api_key" };
}
