import { keyRejectionDigest } from "@hashdocket/proof-format";
import { getAddress, type Address, type Hex } from "viem";
import type { KeyAddedEvent, KeyRegistry } from "./key-registry.js";
import type { Logger } from "./pipeline.js";
import type { SignerFactory } from "./signer-factory.js";
import { toSignatureHex } from "./signers.js";
import type { AuditActor, StaffStore } from "./staff-store.js";
import type { IssuanceStore, IssuerRecord } from "./store.js";

export interface KeyWatchResult {
  readonly fromBlock: bigint;
  readonly toBlock: bigint;
  readonly events: number;
  readonly unexpected: number;
}

export interface KeyWatcherOptions {
  readonly store: IssuanceStore;
  readonly staff: StaffStore;
  readonly signers: SignerFactory;
  readonly registry: KeyRegistry;
  readonly log: Logger;
  readonly maxBlockRange?: bigint;
}

export class KeyWatcher {
  private readonly cursorKey: string;
  private readonly maxBlockRange: bigint;

  constructor(private readonly options: KeyWatcherOptions) {
    this.cursorKey = `${options.registry.caip2}:${options.registry.address.toLowerCase()}`;
    this.maxBlockRange = options.maxBlockRange ?? 5_000n;
  }

  async scan(): Promise<KeyWatchResult | null> {
    const { store, staff, registry, log } = this.options;
    const latest = await registry.latestBlock();
    const cursor = await store.keyWatchCursor(this.cursorKey);
    if (cursor === null) {
      await store.setKeyWatchCursor(store.pool, this.cursorKey, latest);
      log.info({ registry: this.cursorKey, block: latest.toString() }, "key watch started");
      return null;
    }
    if (cursor >= latest) return null;
    const fromBlock = cursor + 1n;
    const toBlock = latest < cursor + this.maxBlockRange ? latest : cursor + this.maxBlockRange;
    const events = await registry.keyAddedEvents(fromBlock, toBlock);
    const relevant: { issuer: IssuerRecord; event: KeyAddedEvent; expected: boolean }[] = [];
    const current = new Map<Hex, Address>();
    for (const event of events) {
      const issuer = await store.issuerById(event.issuerId);
      if (issuer === null) continue;
      let signer = current.get(issuer.issuerId);
      if (signer === undefined) {
        signer = await this.options.signers.get(issuer.signerKind, issuer.signerRef).getAddress();
        current.set(issuer.issuerId, signer);
      }
      const expected =
        signer.toLowerCase() === event.signer.toLowerCase() ||
        (await store.isExpectedKey(issuer.issuerId, event.signer));
      relevant.push({ issuer, event, expected });
    }
    await store.withTransaction(async (db) => {
      for (const { issuer, event, expected } of relevant) {
        if (!expected) {
          await store.openKeyAlert(db, {
            issuerId: issuer.issuerId,
            signer: event.signer,
            validFrom: event.validFrom,
            txHash: event.txHash,
            blockNumber: event.blockNumber,
          });
        }
        await staff.audit(db, {
          issuerId: issuer.issuerId,
          actor: { kind: "system" },
          action: expected ? "issuer.key_added_on_chain" : "issuer.unexpected_key_added",
          details: {
            signer: getAddress(event.signer),
            validFrom: Number(event.validFrom),
            blockNumber: Number(event.blockNumber),
            txHash: event.txHash,
          },
        });
      }
      await store.setKeyWatchCursor(db, this.cursorKey, toBlock);
    });
    const unexpected = relevant.filter((r) => !r.expected);
    for (const { issuer, event } of unexpected) {
      log.warn(
        {
          issuerId: issuer.issuerId,
          signer: getAddress(event.signer),
          validFrom: event.validFrom.toString(),
          txHash: event.txHash,
        },
        "unexpected key added for issuer; reject it before it becomes active if it is not yours",
      );
    }
    return { fromBlock, toBlock, events: relevant.length, unexpected: unexpected.length };
  }
}

export type RejectOutcome =
  | { readonly kind: "rejected"; readonly txHash: Hex; readonly validFrom: bigint }
  | { readonly kind: "unknown_key" }
  | { readonly kind: "already_active"; readonly validFrom: bigint }
  | { readonly kind: "already_rejected" }
  | { readonly kind: "own_key" }
  | { readonly kind: "reverted"; readonly txHash: Hex };

export async function rejectPendingKey(
  deps: {
    readonly store: IssuanceStore;
    readonly staff: StaffStore;
    readonly signers: SignerFactory;
    readonly registry: KeyRegistry;
    readonly now: () => bigint;
  },
  issuer: IssuerRecord,
  pending: Address,
  actor: AuditActor,
): Promise<RejectOutcome> {
  const approver = deps.signers.get(issuer.signerKind, issuer.signerRef);
  if ((await approver.getAddress()).toLowerCase() === pending.toLowerCase()) {
    return { kind: "own_key" };
  }
  const key = await deps.registry.keyOf(issuer.issuerId, pending);
  if (key.validFrom === 0n) return { kind: "unknown_key" };
  if (key.compromisedAt !== 0n) {
    await deps.store.withTransaction((db) =>
      deps.store.resolveKeyAlert(
        db,
        issuer.issuerId,
        pending,
        "rejected",
        actor.kind === "staff" ? actor.staffId : null,
        null,
      ),
    );
    return { kind: "already_rejected" };
  }
  if (deps.now() >= key.validFrom) return { kind: "already_active", validFrom: key.validFrom };
  const sig = await approver.signDigest(
    keyRejectionDigest({ issuerId: issuer.issuerId, signer: pending, validFrom: key.validFrom }),
  );
  const txHash = await deps.registry.submitRejection(issuer.issuerId, pending, toSignatureHex(sig));
  if (!(await deps.registry.waitForSuccess(txHash))) return { kind: "reverted", txHash };
  await deps.store.withTransaction(async (db) => {
    await deps.store.resolveKeyAlert(
      db,
      issuer.issuerId,
      pending,
      "rejected",
      actor.kind === "staff" ? actor.staffId : null,
      txHash,
    );
    await deps.staff.audit(db, {
      issuerId: issuer.issuerId,
      actor,
      action: "issuer.key_rejected",
      details: { signer: getAddress(pending), validFrom: Number(key.validFrom), txHash },
    });
  });
  return { kind: "rejected", txHash, validFrom: key.validFrom };
}
