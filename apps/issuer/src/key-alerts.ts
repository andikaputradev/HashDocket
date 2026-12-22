import type { FastifyInstance } from "fastify";
import { getAddress, isAddress, type Address } from "viem";
import { z } from "zod";
import type { KeyRegistry } from "./key-registry.js";
import { rejectPendingKey } from "./key-watch.js";
import { HttpError, actorOf, authorize } from "./principal.js";
import type { SignerFactory } from "./signer-factory.js";
import type { StaffStore } from "./staff-store.js";
import type { IssuanceStore, KeyAlertRecord } from "./store.js";

export interface KeyAlertDeps {
  readonly registry: KeyRegistry;
  readonly signers: SignerFactory;
  readonly now: () => bigint;
}

export type KeyAlertState = "pending" | "active" | "blocked" | "unknown";

const DismissBody = z.object({ confirmSigner: z.string() }).strict();

function parseSigner(raw: string): Address {
  if (!isAddress(raw, { strict: false })) throw new HttpError(400, "invalid_signer");
  return getAddress(raw);
}

async function stateOf(
  keys: KeyAlertDeps | undefined,
  issuerId: `0x${string}`,
  alert: KeyAlertRecord,
): Promise<KeyAlertState> {
  if (keys === undefined) return "unknown";
  try {
    const key = await keys.registry.keyOf(issuerId, alert.signer);
    if (key.compromisedAt !== 0n) return "blocked";
    return keys.now() < key.validFrom ? "pending" : "active";
  } catch {
    return "unknown";
  }
}

export function registerKeyAlertRoutes(
  app: FastifyInstance,
  deps: {
    readonly store: IssuanceStore;
    readonly staff: StaffStore;
    readonly keys?: KeyAlertDeps;
  },
): void {
  const { store, staff, keys } = deps;

  app.get("/v0/keys/alerts", async (request) => {
    const p = authorize(request, "read");
    const alerts = await store.openKeyAlerts(p.issuer.issuerId);
    const now = keys?.now() ?? BigInt(Math.floor(Date.now() / 1000));
    return {
      now: Number(now),
      alerts: await Promise.all(
        alerts.map(async (a) => ({
          signer: getAddress(a.signer),
          validFrom: Number(a.validFrom),
          txHash: a.txHash,
          blockNumber: Number(a.blockNumber),
          detectedAt: a.createdAt,
          state: await stateOf(keys, p.issuer.issuerId, a),
        })),
      ),
    };
  });

  app.post<{ Params: { signer: string } }>("/v0/keys/alerts/:signer/reject", async (request) => {
    const p = authorize(request, "manage_keys");
    if (keys === undefined) throw new HttpError(503, "key_registry_unavailable");
    const signer = parseSigner(request.params.signer);
    const open = await store.openKeyAlerts(p.issuer.issuerId);
    if (!open.some((a) => a.signer.toLowerCase() === signer.toLowerCase())) {
      throw new HttpError(404, "not_found");
    }
    const outcome = await rejectPendingKey(
      { store, staff, signers: keys.signers, registry: keys.registry, now: keys.now },
      p.issuer,
      signer,
      actorOf(p),
    );
    switch (outcome.kind) {
      case "rejected":
        return { signer, state: "blocked", txHash: outcome.txHash };
      case "already_rejected":
        return { signer, state: "blocked" };
      case "already_active":
        throw new HttpError(409, "key_already_active");
      case "own_key":
        throw new HttpError(409, "own_key");
      case "unknown_key":
        throw new HttpError(404, "not_found");
      case "reverted":
        throw new HttpError(502, "chain_reverted");
    }
  });

  app.post<{ Params: { signer: string } }>("/v0/keys/alerts/:signer/dismiss", async (request) => {
    const p = authorize(request, "manage_keys");
    const signer = parseSigner(request.params.signer);
    const body = DismissBody.safeParse(request.body);
    if (!body.success) throw new HttpError(400, "invalid_body");
    if (body.data.confirmSigner.toLowerCase() !== signer.toLowerCase()) {
      throw new HttpError(400, "confirmation_mismatch");
    }
    const done = await store.withTransaction(async (db) => {
      const ok = await store.resolveKeyAlert(
        db,
        p.issuer.issuerId,
        signer,
        "dismissed",
        p.kind === "staff" ? p.staff.id : null,
        null,
      );
      if (ok) {
        await store.expectKey(db, p.issuer.issuerId, signer);
        await staff.audit(db, {
          issuerId: p.issuer.issuerId,
          actor: actorOf(p),
          action: "issuer.key_alert_dismissed",
          details: { signer },
        });
      }
      return ok;
    });
    if (!done) throw new HttpError(404, "not_found");
    return { signer, state: "dismissed" };
  });
}
