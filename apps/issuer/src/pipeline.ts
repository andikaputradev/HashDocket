import { zeroHash, type Address, type Hex } from "viem";
import {
  assembleProofs,
  buildIssuerBatch,
  buildSuperBatch,
  getProof,
  issuerBatchDigest,
  type IssuerBatch,
  type RegistryLocation,
  type SignedIssuerBatch,
} from "@hashdocket/proof-format";
import type { AnchorReceipt, ChainWriter } from "./chain.js";
import type { KeyGuard } from "./key-guard.js";
import type { SignerFactory } from "./signer-factory.js";
import { toSignatureHex } from "./signers.js";
import type { IssuanceStore, StoredIssuerBatch } from "./store.js";

export interface Logger {
  info(obj: object, msg: string): void;
  warn(obj: object, msg: string): void;
  error(obj: object, msg: string): void;
}

export interface PipelineOptions {
  readonly store: IssuanceStore;
  readonly signers: SignerFactory;
  readonly chain: ChainWriter;
  readonly registries: readonly RegistryLocation[];
  readonly batchWindowSeconds: number;
  readonly batchMaxDocuments: number;
  readonly auditCheckpointSeconds?: number;
  readonly keyGuard?: KeyGuard;
  readonly now: () => bigint;
  readonly log: Logger;
}

const MAX_ISSUER_BATCHES_PER_ANCHOR = 512;
const MAX_ANCHOR_ATTEMPTS = 5;

export class IssuancePipeline {
  constructor(private readonly o: PipelineOptions) {}

  async sealIssuerBatches(): Promise<number> {
    const due = await this.o.store.issuersDueForBatch(
      this.o.batchWindowSeconds,
      this.o.batchMaxDocuments,
    );
    let sealed = 0;
    for (const issuerId of due) {
      const result = await this.sealIssuer(issuerId);
      if (result !== null) sealed += 1;
    }
    return sealed;
  }

  async sealIssuer(issuerId: Hex): Promise<bigint | null> {
    const issuer = await this.o.store.issuerById(issuerId);
    if (issuer === null || !issuer.active) return null;
    const signer = this.o.signers.get(issuer.signerKind, issuer.signerRef);
    const signerAddress = await signer.getAddress();
    if (this.o.keyGuard !== undefined) {
      const verdict = await this.o.keyGuard(issuerId, signerAddress);
      if (verdict !== "ok") {
        this.o.log.error({ issuerId, signer: signerAddress, verdict }, "issuer batch not sealed");
        return null;
      }
    }
    return this.o.store.withTransaction(async (client) => {
      const docs = await this.o.store.lockPendingDocs(client, issuerId, this.o.batchMaxDocuments);
      if (docs.length === 0) return null;
      const batchSeq = await this.o.store.takeBatchSeq(client, issuerId);
      const batch = buildIssuerBatch(issuer.did, batchSeq, this.o.now(), docs);
      for (const d of batch.documents) {
        const stored = docs.find((x) => x.docId === d.docId);
        if (stored?.leaf !== d.leaf) throw new Error(`stored leaf mismatch for ${d.docId}`);
      }
      const sig = await signer.signDigest(issuerBatchDigest(batch.message));
      const id = await this.o.store.insertIssuerBatch(
        client,
        {
          issuerId,
          batchSeq,
          issuedAt: batch.issuedAt,
          issuerRoot: batch.tree.root,
          leafCount: batch.documents.length,
          signer: signerAddress,
          signature: toSignatureHex(sig),
        },
        docs.map((d) => d.docId),
      );
      this.o.log.info(
        { issuerId, batchSeq: batchSeq.toString(), leaves: docs.length },
        "issuer batch sealed",
      );
      return id;
    });
  }

  async buildPendingSuperBatch(): Promise<bigint | null> {
    return this.o.store.withTransaction(async (client) => {
      const batches = await this.o.store.unanchoredBatches(client, MAX_ISSUER_BATCHES_PER_ANCHOR);
      const checkpoints = await this.o.store.pendingCheckpoints(client);
      if (batches.length === 0 && checkpoints.length === 0) return null;
      const signed = await Promise.all(
        batches.map(async (b) => this.rebuild(b, await this.o.store.batchDocuments(client, b.id))),
      );
      const superBatch = buildSuperBatch(
        signed,
        checkpoints.map((c) => c.leaf),
      );
      const id = await this.o.store.insertSuperBatch(
        client,
        superBatch.tree.root,
        this.o.chain.caip2,
        this.o.chain.anchorRegistry,
        batches.map((b) => b.id),
      );
      await this.o.store.attachCheckpoints(
        client,
        id,
        checkpoints.map((c) => c.id),
      );
      this.o.log.info(
        {
          superBatchId: id.toString(),
          members: batches.length,
          auditCheckpoints: checkpoints.length,
        },
        "super batch built",
      );
      return id;
    });
  }

  async advanceSuperBatches(): Promise<number> {
    const open = await this.o.store.openSuperBatches();
    let confirmed = 0;
    for (const sb of open) {
      let receipt: AnchorReceipt | "reverted" | null;
      if (sb.status === "built" || sb.txHash === null) {
        receipt = await this.o.chain.findAnchor(sb.superRoot);
        if (receipt === null) {
          const txHash = await this.o.chain.submitAnchor(sb.superRoot, zeroHash);
          await this.o.store.markSubmitted(sb.id, txHash);
          this.o.log.info({ superBatchId: sb.id.toString(), txHash }, "anchor submitted");
          receipt = await this.o.chain.waitForAnchor(txHash, sb.superRoot);
        }
      } else {
        receipt = await this.o.chain.waitForAnchor(sb.txHash, sb.superRoot);
      }
      if (receipt === "reverted") {
        receipt = await this.o.chain.findAnchor(sb.superRoot);
      }
      if (receipt === null) {
        const next = await this.o.store.markReverted(
          sb.id,
          "anchor transaction reverted",
          MAX_ANCHOR_ATTEMPTS,
        );
        const detail = { superBatchId: sb.id.toString(), next };
        if (next === "failed") this.o.log.error(detail, "anchor reverted");
        else this.o.log.warn(detail, "anchor reverted");
        continue;
      }
      const confirmedReceipt = receipt;
      await this.o.store.withTransaction(async (client) => {
        const members = await this.o.store.superBatchMembers(client, sb.id);
        const signed = await Promise.all(
          members.map(async (m) =>
            this.rebuild(m, await this.o.store.batchDocuments(client, m.id)),
          ),
        );
        const checkpoints = await this.o.store.checkpointsOf(client, sb.id);
        const superBatch = buildSuperBatch(
          signed,
          checkpoints.map((c) => c.leaf),
        );
        if (superBatch.tree.root !== sb.superRoot) {
          throw new Error("rebuilt super root differs from stored root");
        }
        for (const c of checkpoints) {
          await this.o.store.saveCheckpointProof(client, c.id, {
            caip2: this.o.chain.caip2,
            contract: this.o.chain.anchorRegistry.toLowerCase() as Address,
            batchId: Number(confirmedReceipt.batchId),
            txHash: confirmedReceipt.txHash,
            blockNumber: Number(confirmedReceipt.blockNumber),
            superRoot: sb.superRoot,
            path: getProof(superBatch.tree, c.leaf),
          });
        }
        const proofs = assembleProofs(
          superBatch,
          [
            {
              caip2: this.o.chain.caip2,
              contract: this.o.chain.anchorRegistry.toLowerCase() as Address,
              batchId: Number(confirmedReceipt.batchId),
              txHash: confirmedReceipt.txHash,
              blockNumber: Number(confirmedReceipt.blockNumber),
            },
          ],
          this.o.registries,
        );
        await this.o.store.confirmSuperBatch(
          client,
          sb.id,
          confirmedReceipt.batchId,
          confirmedReceipt.blockNumber,
          proofs,
        );
      });
      confirmed += 1;
      this.o.log.info(
        { superBatchId: sb.id.toString(), batchId: receipt.batchId.toString() },
        "anchor confirmed",
      );
    }
    return confirmed;
  }

  async runOnce(): Promise<{ sealed: number; built: boolean; confirmed: number }> {
    const sealed = await this.sealIssuerBatches();
    if (this.o.auditCheckpointSeconds !== undefined) {
      await this.o.store.createDueCheckpoints(this.o.auditCheckpointSeconds);
    }
    const built = (await this.buildPendingSuperBatch()) !== null;
    const confirmed = await this.advanceSuperBatches();
    return { sealed, built, confirmed };
  }

  private rebuild(
    stored: StoredIssuerBatch,
    docs: Awaited<ReturnType<IssuanceStore["batchDocuments"]>>,
  ): SignedIssuerBatch {
    const ordered = [...docs];
    const batch: IssuerBatch = buildIssuerBatch(
      stored.did,
      stored.batchSeq,
      stored.issuedAt,
      ordered,
    );
    if (batch.tree.root !== stored.issuerRoot) {
      throw new Error(`issuer batch ${stored.id.toString()} root does not rebuild`);
    }
    return { batch, signer: stored.signer, signature: stored.signature };
  }
}
