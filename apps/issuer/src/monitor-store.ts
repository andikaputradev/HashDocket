import type { Pool, PoolClient } from "pg";
import { hexToBytes, type Hex } from "viem";
import type { Queryable } from "./staff-store.js";
import { SEVERITY_RANK, type Severity } from "./monitor-events.js";

export interface MonitorEventInput {
  readonly chain: string;
  readonly contract: Hex | null;
  readonly contractName: string;
  readonly blockNumber: bigint | null;
  readonly logIndex: number | null;
  readonly txHash: Hex | null;
  readonly event: string;
  readonly severity: Severity;
  readonly summary: string;
  readonly details: Record<string, unknown>;
}

export interface StoredMonitorEvent {
  readonly id: string;
  readonly chain: string;
  readonly contract: string | null;
  readonly contractName: string;
  readonly blockNumber: string | null;
  readonly logIndex: number | null;
  readonly txHash: string | null;
  readonly event: string;
  readonly severity: Severity;
  readonly summary: string;
  readonly details: Record<string, unknown>;
  readonly attempts: number;
  readonly createdAt: string;
}

interface EventRow {
  id: string;
  chain: string;
  contract: string | null;
  contract_name: string;
  block_number: string | null;
  log_index: number | null;
  tx_hash: string | null;
  event: string;
  severity: Severity;
  summary: string;
  details: Record<string, unknown>;
  attempts: number;
  created_at: string;
}

const b = (h: Hex): Buffer => Buffer.from(hexToBytes(h));

export class MonitorStore {
  constructor(readonly pool: Pool) {}

  async cursor(name: string): Promise<bigint | null> {
    const res = await this.pool.query<{ last_block: string }>(
      "SELECT last_block FROM monitor_cursor WHERE name = $1",
      [name],
    );
    const row = res.rows[0];
    return row === undefined ? null : BigInt(row.last_block);
  }

  async setCursor(db: Queryable, name: string, lastBlock: bigint): Promise<void> {
    await db.query(
      `INSERT INTO monitor_cursor (name, last_block) VALUES ($1, $2)
       ON CONFLICT (name) DO UPDATE SET last_block = EXCLUDED.last_block, updated_at = now()`,
      [name, lastBlock.toString()],
    );
  }

  async state(key: string): Promise<string | null> {
    const res = await this.pool.query<{ value: string }>(
      "SELECT value FROM monitor_state WHERE key = $1",
      [key],
    );
    return res.rows[0]?.value ?? null;
  }

  async setState(db: Queryable, key: string, value: string): Promise<void> {
    await db.query(
      `INSERT INTO monitor_state (key, value) VALUES ($1, $2)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
      [key, value],
    );
  }

  async insertEvent(
    db: Queryable,
    e: MonitorEventInput,
    minSeverity: Severity,
    alwaysDeliver = false,
  ): Promise<void> {
    const delivery =
      alwaysDeliver || SEVERITY_RANK[e.severity] >= SEVERITY_RANK[minSeverity]
        ? "pending"
        : "skipped";
    await db.query(
      `INSERT INTO monitor_events
         (chain, contract, contract_name, block_number, log_index, tx_hash, event, severity,
          summary, details, delivery)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
       ON CONFLICT DO NOTHING`,
      [
        e.chain,
        e.contract?.toLowerCase() ?? null,
        e.contractName,
        e.blockNumber?.toString() ?? null,
        e.logIndex,
        e.txHash?.toLowerCase() ?? null,
        e.event,
        e.severity,
        e.summary,
        JSON.stringify(e.details),
        delivery,
      ],
    );
  }

  async knownRoot(root: Hex): Promise<boolean> {
    const res = await this.pool.query("SELECT 1 FROM super_batches WHERE super_root = $1", [
      b(root),
    ]);
    return res.rowCount === 1;
  }

  async knownRevocationTx(txHash: Hex): Promise<boolean> {
    const res = await this.pool.query("SELECT 1 FROM documents WHERE revocation_tx = $1 LIMIT 1", [
      b(txHash),
    ]);
    return res.rowCount === 1;
  }

  async claimPending(client: PoolClient, limit: number): Promise<StoredMonitorEvent[]> {
    const res = await client.query<EventRow>(
      `SELECT id, chain, contract, contract_name, block_number, log_index, tx_hash, event,
              severity, summary, details, attempts,
              to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
       FROM monitor_events
       WHERE delivery = 'pending' AND next_attempt_at <= now()
       ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`,
      [limit],
    );
    return res.rows.map((r) => ({
      id: r.id,
      chain: r.chain,
      contract: r.contract,
      contractName: r.contract_name,
      blockNumber: r.block_number,
      logIndex: r.log_index,
      txHash: r.tx_hash,
      event: r.event,
      severity: r.severity,
      summary: r.summary,
      details: r.details,
      attempts: r.attempts,
      createdAt: r.created_at,
    }));
  }

  async markSent(db: Queryable, id: string): Promise<void> {
    await db.query(
      "UPDATE monitor_events SET delivery = 'sent', delivered_at = now(), last_error = NULL, attempts = attempts + 1 WHERE id = $1",
      [id],
    );
  }

  async markRetry(
    db: Queryable,
    id: string,
    error: string,
    retryInSeconds: number,
    giveUp: boolean,
  ): Promise<void> {
    await db.query(
      `UPDATE monitor_events
       SET attempts = attempts + 1, last_error = $2,
           delivery = CASE WHEN $4 THEN 'failed' ELSE delivery END,
           next_attempt_at = now() + make_interval(secs => $3)
       WHERE id = $1`,
      [id, error.slice(0, 500), retryInSeconds, giveUp],
    );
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
}
