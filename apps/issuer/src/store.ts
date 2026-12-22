import type { Pool, PoolClient } from "pg";
import type { Queryable } from "./staff-store.js";
import { bytesToHex, hexToBytes, type Address, type Hex } from "viem";
import { auditLeaf, issuerIdFromDid, type Proof } from "@hashdocket/proof-format";

export type SignerKind = "aws-kms" | "local-dev";

export interface IssuerRecord {
  readonly issuerId: Hex;
  readonly did: string;
  readonly displayName: string;
  readonly signerKind: SignerKind;
  readonly signerRef: string;
  readonly active: boolean;
}

export interface KeyAlertRecord {
  readonly signer: Address;
  readonly validFrom: bigint;
  readonly txHash: Hex;
  readonly blockNumber: bigint;
  readonly createdAt: string;
}

export interface PendingDoc {
  readonly docId: Hex;
  readonly docHash: Hex;
  readonly salt: Hex;
  readonly meta: Record<string, unknown>;
  readonly leaf: Hex;
}

export interface StoredIssuerBatch {
  readonly id: bigint;
  readonly issuerId: Hex;
  readonly did: string;
  readonly batchSeq: bigint;
  readonly issuedAt: bigint;
  readonly issuerRoot: Hex;
  readonly leafCount: number;
  readonly signer: Address;
  readonly signature: Hex;
}

export type DocStatus = "reserved" | "pending" | "batched" | "anchored" | "revoked";

export interface DocumentSummary {
  readonly docId: Hex;
  readonly status: DocStatus;
  readonly docHash: Hex | null;
  readonly meta: Record<string, unknown> | null;
  readonly reservedAt: string;
  readonly finalizedAt: Date | null;
}

export interface DocumentRecord {
  readonly docId: Hex;
  readonly issuerId: Hex;
  readonly status: DocStatus;
  readonly docHash: Hex | null;
  readonly leaf: Hex | null;
}

const b = (h: Hex): Buffer => Buffer.from(hexToBytes(h));
const h = (buf: Buffer): Hex => bytesToHex(new Uint8Array(buf));

interface IssuerRow {
  issuer_id: Buffer;
  did: string;
  display_name: string;
  signer_kind: SignerKind;
  signer_ref: string;
  active: boolean;
}

function toIssuer(row: IssuerRow): IssuerRecord {
  return {
    issuerId: h(row.issuer_id),
    did: row.did,
    displayName: row.display_name,
    signerKind: row.signer_kind,
    signerRef: row.signer_ref,
    active: row.active,
  };
}

export interface CheckpointProof {
  readonly caip2: string;
  readonly contract: Hex;
  readonly batchId: number;
  readonly txHash: Hex;
  readonly blockNumber: number;
  readonly superRoot: Hex;
  readonly path: readonly Hex[];
}

export interface CheckpointRecord {
  readonly id: bigint;
  readonly issuerId: Hex;
  readonly seq: bigint;
  readonly headHash: Hex;
  readonly leaf: Hex;
}

interface CheckpointRow {
  id: string;
  issuer_id: Buffer;
  seq: string;
  head_hash: Buffer;
  leaf: Buffer;
}

function toCheckpoint(r: CheckpointRow): CheckpointRecord {
  return {
    id: BigInt(r.id),
    issuerId: h(r.issuer_id),
    seq: BigInt(r.seq),
    headHash: h(r.head_hash),
    leaf: h(r.leaf),
  };
}

export class IssuanceStore {
  constructor(readonly pool: Pool) {}

  async createIssuer(input: {
    issuerId: Hex;
    did: string;
    displayName: string;
    signerKind: SignerKind;
    signerRef: string;
    apiKeyHash: Hex;
  }): Promise<void> {
    await this.pool.query(
      `INSERT INTO issuers (issuer_id, did, display_name, signer_kind, signer_ref, api_key_hash)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        b(input.issuerId),
        input.did,
        input.displayName,
        input.signerKind,
        input.signerRef,
        b(input.apiKeyHash),
      ],
    );
  }

  async updateSigner(
    db: Queryable,
    issuerId: Hex,
    kind: SignerKind,
    ref: string,
  ): Promise<boolean> {
    const res = await db.query(
      "UPDATE issuers SET signer_kind = $2, signer_ref = $3 WHERE issuer_id = $1",
      [b(issuerId), kind, ref],
    );
    return res.rowCount === 1;
  }

  async issuerByApiKeyHash(hash: Hex): Promise<IssuerRecord | null> {
    const res = await this.pool.query<IssuerRow>(
      "SELECT * FROM issuers WHERE api_key_hash = $1 AND active",
      [b(hash)],
    );
    const row = res.rows[0];
    return row === undefined ? null : toIssuer(row);
  }

  async issuerById(issuerId: Hex): Promise<IssuerRecord | null> {
    const res = await this.pool.query<IssuerRow>("SELECT * FROM issuers WHERE issuer_id = $1", [
      b(issuerId),
    ]);
    const row = res.rows[0];
    return row === undefined ? null : toIssuer(row);
  }

  async reserveDocument(issuerId: Hex, docId: Hex, db: Queryable = this.pool): Promise<void> {
    await db.query(
      "INSERT INTO documents (doc_id, issuer_id, status) VALUES ($1, $2, 'reserved')",
      [b(docId), b(issuerId)],
    );
  }

  async finalizeDocument(
    issuerId: Hex,
    doc: PendingDoc,
    db: Queryable = this.pool,
  ): Promise<"finalized" | "not_found" | "not_reserved" | "duplicate_hash"> {
    const dup = await db.query(
      "SELECT 1 FROM documents WHERE issuer_id = $1 AND doc_hash = $2 AND doc_id <> $3",
      [b(issuerId), b(doc.docHash), b(doc.docId)],
    );
    if (dup.rowCount !== null && dup.rowCount > 0) return "duplicate_hash";
    const res = await db.query<{ status: DocStatus }>(
      `UPDATE documents SET status = 'pending', doc_hash = $3, salt = $4, meta = $5, leaf = $6,
         finalized_at = now()
       WHERE doc_id = $1 AND issuer_id = $2 AND status = 'reserved'
       RETURNING status`,
      [
        b(doc.docId),
        b(issuerId),
        b(doc.docHash),
        b(doc.salt),
        JSON.stringify(doc.meta),
        b(doc.leaf),
      ],
    );
    if (res.rowCount === 1) return "finalized";
    const existing = await db.query(
      "SELECT 1 FROM documents WHERE doc_id = $1 AND issuer_id = $2",
      [b(doc.docId), b(issuerId)],
    );
    return existing.rowCount === 1 ? "not_reserved" : "not_found";
  }

  async documentFor(issuerId: Hex, docId: Hex): Promise<DocumentRecord | null> {
    const res = await this.pool.query<{
      doc_id: Buffer;
      issuer_id: Buffer;
      status: DocStatus;
      doc_hash: Buffer | null;
      leaf: Buffer | null;
    }>(
      "SELECT doc_id, issuer_id, status, doc_hash, leaf FROM documents WHERE doc_id = $1 AND issuer_id = $2",
      [b(docId), b(issuerId)],
    );
    const row = res.rows[0];
    if (row === undefined) return null;
    return {
      docId: h(row.doc_id),
      issuerId: h(row.issuer_id),
      status: row.status,
      docHash: row.doc_hash === null ? null : h(row.doc_hash),
      leaf: row.leaf === null ? null : h(row.leaf),
    };
  }

  async listDocuments(
    issuerId: Hex,
    options: { status?: DocStatus; limit: number; before?: { reservedAt: string; docId: Hex } },
  ): Promise<DocumentSummary[]> {
    const res = await this.pool.query<{
      doc_id: Buffer;
      status: DocStatus;
      doc_hash: Buffer | null;
      meta: Record<string, unknown> | null;
      reserved_at: string;
      finalized_at: Date | null;
    }>(
      `SELECT doc_id, status, doc_hash, meta, finalized_at,
              to_char(reserved_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS reserved_at
       FROM documents
       WHERE issuer_id = $1 AND ($2::text IS NULL OR status = $2)
         AND ($3::timestamptz IS NULL OR (reserved_at, doc_id) < ($3::timestamptz, $4::bytea))
       ORDER BY reserved_at DESC, doc_id DESC LIMIT $5`,
      [
        b(issuerId),
        options.status ?? null,
        options.before?.reservedAt ?? null,
        options.before === undefined ? null : b(options.before.docId),
        options.limit,
      ],
    );
    return res.rows.map((r) => ({
      docId: h(r.doc_id),
      status: r.status,
      docHash: r.doc_hash === null ? null : h(r.doc_hash),
      meta: r.meta,
      reservedAt: r.reserved_at,
      finalizedAt: r.finalized_at,
    }));
  }

  async proofFor(docId: Hex): Promise<unknown> {
    const res = await this.pool.query<{ proof: unknown }>(
      "SELECT proof FROM proofs WHERE doc_id = $1",
      [b(docId)],
    );
    return res.rows[0]?.proof ?? null;
  }

  async issuersDueForBatch(windowSeconds: number, maxDocs: number): Promise<Hex[]> {
    const res = await this.pool.query<{ issuer_id: Buffer }>(
      `SELECT issuer_id FROM documents WHERE status = 'pending'
       GROUP BY issuer_id
       HAVING min(finalized_at) <= now() - make_interval(secs => $1) OR count(*) >= $2`,
      [windowSeconds, maxDocs],
    );
    return res.rows.map((r) => h(r.issuer_id));
  }

  async keyWatchCursor(registry: string): Promise<bigint | null> {
    const res = await this.pool.query<{ last_block: string }>(
      "SELECT last_block FROM key_watch_cursor WHERE registry = $1",
      [registry],
    );
    const row = res.rows[0];
    return row === undefined ? null : BigInt(row.last_block);
  }

  async setKeyWatchCursor(db: Queryable, registry: string, lastBlock: bigint): Promise<void> {
    await db.query(
      `INSERT INTO key_watch_cursor (registry, last_block) VALUES ($1, $2)
       ON CONFLICT (registry) DO UPDATE SET last_block = EXCLUDED.last_block, updated_at = now()`,
      [registry, lastBlock.toString()],
    );
  }

  async expectKey(db: Queryable, issuerId: Hex, signer: Address): Promise<void> {
    await db.query(
      "INSERT INTO expected_keys (issuer_id, signer) VALUES ($1, $2) ON CONFLICT DO NOTHING",
      [b(issuerId), signer.toLowerCase()],
    );
  }

  async isExpectedKey(issuerId: Hex, signer: Address): Promise<boolean> {
    const res = await this.pool.query(
      "SELECT 1 FROM expected_keys WHERE issuer_id = $1 AND signer = $2",
      [b(issuerId), signer.toLowerCase()],
    );
    return res.rowCount === 1;
  }

  async openKeyAlert(
    db: Queryable,
    alert: {
      issuerId: Hex;
      signer: Address;
      validFrom: bigint;
      txHash: Hex;
      blockNumber: bigint;
    },
  ): Promise<void> {
    await db.query(
      `INSERT INTO key_alerts (issuer_id, signer, valid_from, tx_hash, block_number)
       VALUES ($1, $2, $3, $4, $5) ON CONFLICT (issuer_id, signer) DO NOTHING`,
      [
        b(alert.issuerId),
        alert.signer.toLowerCase(),
        alert.validFrom.toString(),
        alert.txHash.toLowerCase(),
        alert.blockNumber.toString(),
      ],
    );
  }

  async openKeyAlerts(issuerId: Hex): Promise<KeyAlertRecord[]> {
    const res = await this.pool.query<{
      signer: Address;
      valid_from: string;
      tx_hash: Hex;
      block_number: string;
      created_at: string;
    }>(
      `SELECT signer, valid_from, tx_hash, block_number,
              to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
       FROM key_alerts WHERE issuer_id = $1 AND status = 'open' ORDER BY valid_from, signer`,
      [b(issuerId)],
    );
    return res.rows.map((r) => ({
      signer: r.signer,
      validFrom: BigInt(r.valid_from),
      txHash: r.tx_hash,
      blockNumber: BigInt(r.block_number),
      createdAt: r.created_at,
    }));
  }

  async resolveKeyAlert(
    db: Queryable,
    issuerId: Hex,
    signer: Address,
    status: "rejected" | "dismissed",
    staffId: string | null,
    txHash: Hex | null,
  ): Promise<boolean> {
    const res = await db.query(
      `UPDATE key_alerts SET status = $3, resolved_at = now(), resolved_by = $4, resolution_tx = $5
       WHERE issuer_id = $1 AND signer = $2 AND status = 'open'`,
      [b(issuerId), signer.toLowerCase(), status, staffId, txHash?.toLowerCase() ?? null],
    );
    return res.rowCount === 1;
  }

  async withTransaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async lockPendingDocs(client: PoolClient, issuerId: Hex, limit: number): Promise<PendingDoc[]> {
    const res = await client.query<{
      doc_id: Buffer;
      doc_hash: Buffer;
      salt: Buffer;
      meta: Record<string, unknown>;
      leaf: Buffer;
    }>(
      `SELECT doc_id, doc_hash, salt, meta, leaf FROM documents
       WHERE issuer_id = $1 AND status = 'pending'
       ORDER BY finalized_at LIMIT $2 FOR UPDATE SKIP LOCKED`,
      [b(issuerId), limit],
    );
    return res.rows.map((r) => ({
      docId: h(r.doc_id),
      docHash: h(r.doc_hash),
      salt: h(r.salt),
      meta: r.meta,
      leaf: h(r.leaf),
    }));
  }

  async takeBatchSeq(client: PoolClient, issuerId: Hex): Promise<bigint> {
    const res = await client.query<{ seq: string }>(
      `UPDATE issuers SET next_batch_seq = next_batch_seq + 1 WHERE issuer_id = $1
       RETURNING next_batch_seq - 1 AS seq`,
      [b(issuerId)],
    );
    const seq = res.rows[0]?.seq;
    if (seq === undefined) throw new Error("issuer not found");
    return BigInt(seq);
  }

  async insertIssuerBatch(
    client: PoolClient,
    batch: Omit<StoredIssuerBatch, "id" | "did">,
    docIds: readonly Hex[],
  ): Promise<bigint> {
    const res = await client.query<{ id: string }>(
      `INSERT INTO issuer_batches (issuer_id, batch_seq, issued_at, issuer_root, leaf_count, signer, signature)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
      [
        b(batch.issuerId),
        batch.batchSeq.toString(),
        batch.issuedAt.toString(),
        b(batch.issuerRoot),
        batch.leafCount,
        b(batch.signer),
        b(batch.signature),
      ],
    );
    const id = res.rows[0]?.id;
    if (id === undefined) throw new Error("issuer batch insert failed");
    await client.query(
      `UPDATE documents SET status = 'batched', issuer_batch_id = $1 WHERE doc_id = ANY($2::bytea[])`,
      [id, docIds.map(b)],
    );
    return BigInt(id);
  }

  async unanchoredBatches(client: PoolClient, limit: number): Promise<StoredIssuerBatch[]> {
    const res = await client.query<{
      id: string;
      issuer_id: Buffer;
      did: string;
      batch_seq: string;
      issued_at: string;
      issuer_root: Buffer;
      leaf_count: number;
      signer: Buffer;
      signature: Buffer;
    }>(
      `SELECT ib.id, ib.issuer_id, i.did, ib.batch_seq, ib.issued_at, ib.issuer_root, ib.leaf_count,
              ib.signer, ib.signature
       FROM issuer_batches ib JOIN issuers i USING (issuer_id)
       WHERE ib.super_batch_id IS NULL ORDER BY ib.id LIMIT $1 FOR UPDATE OF ib SKIP LOCKED`,
      [limit],
    );
    return res.rows.map((r) => ({
      id: BigInt(r.id),
      issuerId: h(r.issuer_id),
      did: r.did,
      batchSeq: BigInt(r.batch_seq),
      issuedAt: BigInt(r.issued_at),
      issuerRoot: h(r.issuer_root),
      leafCount: r.leaf_count,
      signer: h(r.signer),
      signature: h(r.signature),
    }));
  }

  async batchDocuments(client: PoolClient, issuerBatchId: bigint): Promise<PendingDoc[]> {
    const res = await client.query<{
      doc_id: Buffer;
      doc_hash: Buffer;
      salt: Buffer;
      meta: Record<string, unknown>;
      leaf: Buffer;
    }>("SELECT doc_id, doc_hash, salt, meta, leaf FROM documents WHERE issuer_batch_id = $1", [
      issuerBatchId.toString(),
    ]);
    return res.rows.map((r) => ({
      docId: h(r.doc_id),
      docHash: h(r.doc_hash),
      salt: h(r.salt),
      meta: r.meta,
      leaf: h(r.leaf),
    }));
  }

  async insertSuperBatch(
    client: PoolClient,
    superRoot: Hex,
    caip2: string,
    contract: Address,
    issuerBatchIds: readonly bigint[],
  ): Promise<bigint> {
    const res = await client.query<{ id: string }>(
      `INSERT INTO super_batches (super_root, caip2, contract, status) VALUES ($1, $2, $3, 'built')
       RETURNING id`,
      [b(superRoot), caip2, b(contract)],
    );
    const id = res.rows[0]?.id;
    if (id === undefined) throw new Error("super batch insert failed");
    await client.query(
      "UPDATE issuer_batches SET super_batch_id = $1 WHERE id = ANY($2::bigint[])",
      [id, issuerBatchIds.map((x) => x.toString())],
    );
    return BigInt(id);
  }

  async openSuperBatches(): Promise<
    { id: bigint; superRoot: Hex; status: "built" | "submitted"; txHash: Hex | null }[]
  > {
    const res = await this.pool.query<{
      id: string;
      super_root: Buffer;
      status: "built" | "submitted";
      tx_hash: Buffer | null;
    }>(
      "SELECT id, super_root, status, tx_hash FROM super_batches WHERE status IN ('built', 'submitted') ORDER BY id",
    );
    return res.rows.map((r) => ({
      id: BigInt(r.id),
      superRoot: h(r.super_root),
      status: r.status,
      txHash: r.tx_hash === null ? null : h(r.tx_hash),
    }));
  }

  async markSubmitted(id: bigint, txHash: Hex): Promise<void> {
    await this.pool.query(
      "UPDATE super_batches SET status = 'submitted', tx_hash = $2, updated_at = now() WHERE id = $1",
      [id.toString(), b(txHash)],
    );
  }

  async markReverted(id: bigint, error: string, maxAttempts: number): Promise<"retry" | "failed"> {
    const res = await this.pool.query<{ status: "built" | "failed" }>(
      `UPDATE super_batches SET attempts = attempts + 1, tx_hash = NULL, error = $2, updated_at = now(),
         status = CASE WHEN attempts + 1 >= $3 THEN 'failed' ELSE 'built' END
       WHERE id = $1 RETURNING status`,
      [id.toString(), error.slice(0, 500), maxAttempts],
    );
    return res.rows[0]?.status === "built" ? "retry" : "failed";
  }

  async superBatchMembers(client: PoolClient, superBatchId: bigint): Promise<StoredIssuerBatch[]> {
    const res = await client.query<{ id: string }>(
      "SELECT id FROM issuer_batches WHERE super_batch_id = $1 ORDER BY id FOR UPDATE",
      [superBatchId.toString()],
    );
    const ids = res.rows.map((r) => r.id);
    const full = await client.query<{
      id: string;
      issuer_id: Buffer;
      did: string;
      batch_seq: string;
      issued_at: string;
      issuer_root: Buffer;
      leaf_count: number;
      signer: Buffer;
      signature: Buffer;
    }>(
      `SELECT ib.id, ib.issuer_id, i.did, ib.batch_seq, ib.issued_at, ib.issuer_root, ib.leaf_count,
              ib.signer, ib.signature
       FROM issuer_batches ib JOIN issuers i USING (issuer_id) WHERE ib.id = ANY($1::bigint[]) ORDER BY ib.id`,
      [ids],
    );
    return full.rows.map((r) => ({
      id: BigInt(r.id),
      issuerId: h(r.issuer_id),
      did: r.did,
      batchSeq: BigInt(r.batch_seq),
      issuedAt: BigInt(r.issued_at),
      issuerRoot: h(r.issuer_root),
      leafCount: r.leaf_count,
      signer: h(r.signer),
      signature: h(r.signature),
    }));
  }

  async confirmSuperBatch(
    client: PoolClient,
    superBatchId: bigint,
    onchainBatchId: bigint,
    blockNumber: bigint,
    proofs: readonly Proof[],
  ): Promise<void> {
    for (const proof of proofs) {
      await client.query(
        `INSERT INTO proofs (doc_id, doc_hash, issuer_id, proof) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING`,
        [b(proof.doc.docId), b(proof.doc.docHash), b(proofIssuerId(proof)), JSON.stringify(proof)],
      );
    }
    await client.query(
      `UPDATE documents SET status = 'anchored' WHERE issuer_batch_id IN
         (SELECT id FROM issuer_batches WHERE super_batch_id = $1) AND status = 'batched'`,
      [superBatchId.toString()],
    );
    await client.query(
      `UPDATE super_batches SET status = 'confirmed', onchain_batch_id = $2, block_number = $3,
         updated_at = now() WHERE id = $1`,
      [superBatchId.toString(), onchainBatchId.toString(), blockNumber.toString()],
    );
  }

  async markRevoked(
    issuerId: Hex,
    docId: Hex,
    txHash: Hex,
    db: Queryable = this.pool,
  ): Promise<void> {
    await db.query(
      "UPDATE documents SET status = 'revoked', revocation_tx = $3 WHERE doc_id = $1 AND issuer_id = $2",
      [b(docId), b(issuerId), b(txHash)],
    );
  }

  async createDueCheckpoints(intervalSeconds: number): Promise<number> {
    const due = await this.pool.query<{ issuer_id: Buffer; seq: string; row_hash: Buffer }>(
      `SELECT h.issuer_id, h.seq, h.row_hash FROM (
         SELECT DISTINCT ON (issuer_id) issuer_id, seq, row_hash FROM audit_log
         WHERE seq IS NOT NULL ORDER BY issuer_id, seq DESC
       ) h
       WHERE NOT EXISTS (
         SELECT 1 FROM audit_checkpoints c WHERE c.issuer_id = h.issuer_id
           AND (c.seq >= h.seq OR c.created_at > now() - make_interval(secs => $1))
       )`,
      [intervalSeconds],
    );
    let created = 0;
    for (const row of due.rows) {
      const issuerId = h(row.issuer_id);
      const headHash = h(row.row_hash);
      const seq = BigInt(row.seq);
      const res = await this.pool.query(
        `INSERT INTO audit_checkpoints (issuer_id, seq, head_hash, leaf) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING`,
        [row.issuer_id, row.seq, row.row_hash, b(auditLeaf(issuerId, headHash, seq))],
      );
      created += res.rowCount ?? 0;
    }
    return created;
  }

  async pendingCheckpoints(client: PoolClient): Promise<CheckpointRecord[]> {
    const res = await client.query<CheckpointRow>(
      `SELECT id, issuer_id, seq, head_hash, leaf FROM audit_checkpoints
       WHERE super_batch_id IS NULL ORDER BY id FOR UPDATE SKIP LOCKED`,
    );
    return res.rows.map(toCheckpoint);
  }

  async attachCheckpoints(
    client: PoolClient,
    superBatchId: bigint,
    ids: readonly bigint[],
  ): Promise<void> {
    if (ids.length === 0) return;
    await client.query(
      "UPDATE audit_checkpoints SET super_batch_id = $1 WHERE id = ANY($2::bigint[])",
      [superBatchId.toString(), ids.map((x) => x.toString())],
    );
  }

  async checkpointsOf(client: PoolClient, superBatchId: bigint): Promise<CheckpointRecord[]> {
    const res = await client.query<CheckpointRow>(
      `SELECT id, issuer_id, seq, head_hash, leaf FROM audit_checkpoints
       WHERE super_batch_id = $1 ORDER BY id FOR UPDATE`,
      [superBatchId.toString()],
    );
    return res.rows.map(toCheckpoint);
  }

  async saveCheckpointProof(client: PoolClient, id: bigint, proof: CheckpointProof): Promise<void> {
    await client.query("UPDATE audit_checkpoints SET proof = $2 WHERE id = $1", [
      id.toString(),
      JSON.stringify(proof),
    ]);
  }

  async checkpointsForIssuer(
    issuerId: Hex,
  ): Promise<(CheckpointRecord & { proof: CheckpointProof | null })[]> {
    const res = await this.pool.query<CheckpointRow & { proof: CheckpointProof | null }>(
      `SELECT id, issuer_id, seq, head_hash, leaf, proof FROM audit_checkpoints
       WHERE issuer_id = $1 ORDER BY seq`,
      [b(issuerId)],
    );
    return res.rows.map((r) => ({ ...toCheckpoint(r), proof: r.proof }));
  }

  async tryAdvisoryLock(client: PoolClient, key: number): Promise<boolean> {
    const res = await client.query<{ ok: boolean }>("SELECT pg_try_advisory_lock($1) AS ok", [key]);
    return res.rows[0]?.ok === true;
  }
}

function proofIssuerId(proof: Proof): Hex {
  return issuerIdFromDid(proof.issuer.did);
}
