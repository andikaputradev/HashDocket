import { revocationDigest } from "@hashdocket/proof-format";
import type { Hex } from "viem";
import type { ChainWriter } from "./chain.js";
import type { SignerFactory } from "./signer-factory.js";
import { toSignatureHex } from "./signers.js";
import type { AuditActor, StaffStore } from "./staff-store.js";
import type { IssuanceStore, IssuerRecord } from "./store.js";

export type RevokeOutcome =
  | { readonly kind: "revoked"; readonly txHash: Hex }
  | { readonly kind: "not_found" }
  | { readonly kind: "not_anchored" }
  | { readonly kind: "already_revoked" }
  | { readonly kind: "reverted"; readonly txHash: Hex };

export class Revoker {
  constructor(
    private readonly store: IssuanceStore,
    private readonly staff: StaffStore,
    private readonly signers: SignerFactory,
    private readonly chain: ChainWriter,
  ) {}

  async revoke(
    issuer: IssuerRecord,
    docId: Hex,
    reason: 1 | 2 | 3,
    actor: AuditActor,
  ): Promise<RevokeOutcome> {
    const doc = await this.store.documentFor(issuer.issuerId, docId);
    if (doc === null) return { kind: "not_found" };
    if (doc.status === "revoked") return { kind: "already_revoked" };
    if (doc.status !== "anchored" || doc.leaf === null) return { kind: "not_anchored" };
    const signer = this.signers.get(issuer.signerKind, issuer.signerRef);
    const sig = await signer.signDigest(
      revocationDigest({ issuerId: issuer.issuerId, leaf: doc.leaf, reason }),
    );
    const txHash = await this.chain.submitRevocation(
      issuer.issuerId,
      doc.leaf,
      reason,
      toSignatureHex(sig),
    );
    if (!(await this.chain.waitForSuccess(txHash))) return { kind: "reverted", txHash };
    await this.store.withTransaction(async (db) => {
      await this.store.markRevoked(issuer.issuerId, docId, txHash, db);
      await this.staff.audit(db, {
        issuerId: issuer.issuerId,
        actor,
        action: "document.revoked",
        docId,
        details: { reason, txHash },
      });
    });
    return { kind: "revoked", txHash };
  }
}
