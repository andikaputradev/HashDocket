import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { bytesToHex, hexToBytes, type Hex } from "viem";
import {
  AUDIT_GENESIS,
  auditPayloadText,
  auditRowHash,
  type AuditChainRow,
} from "@hashdocket/proof-format";

export type Queryable = Pick<Pool | PoolClient, "query">;
export type StaffRole = "admin" | "operator" | "viewer";
export const STAFF_ROLES: readonly StaffRole[] = ["admin", "operator", "viewer"];

export interface StaffRecord {
  readonly id: string;
  readonly issuerId: Hex;
  readonly displayName: string;
  readonly role: StaffRole;
  readonly active: boolean;
  readonly createdAt: string;
  readonly passkeys: number;
}

export interface StoredCredential {
  readonly id: string;
  readonly staffId: string;
  readonly publicKey: Uint8Array<ArrayBuffer>;
  readonly counter: number;
  readonly transports: string[];
}

export type AuditActor =
  | { readonly kind: "staff"; readonly staffId: string }
  | { readonly kind: "api_key" }
  | { readonly kind: "cli" }
  | { readonly kind: "system" };

export interface AuditEntry {
  readonly issuerId: Hex;
  readonly actor: AuditActor;
  readonly action: string;
  readonly docId?: Hex;
  readonly details?: Record<string, unknown>;
}

export interface AuditRecord {
  readonly id: string;
  readonly actorKind: AuditActor["kind"];
  readonly staffId: string | null;
  readonly staffName: string | null;
  readonly action: string;
  readonly docId: Hex | null;
  readonly details: Record<string, unknown>;
  readonly at: string;
}

const b = (h: Hex): Buffer => Buffer.from(hexToBytes(h));
const h = (buf: Buffer): Hex => bytesToHex(new Uint8Array(buf));
const ISO = `to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;
const iso = (col: string) => ISO.replace("%s", col);

interface StaffRow {
  id: string;
  issuer_id: Buffer;
  display_name: string;
  role: StaffRole;
  active: boolean;
  created_at: string;
  passkeys: string;
}

function toStaff(r: StaffRow): StaffRecord {
  return {
    id: r.id,
    issuerId: h(r.issuer_id),
    displayName: r.display_name,
    role: r.role,
    active: r.active,
    createdAt: r.created_at,
    passkeys: Number(r.passkeys),
  };
}

const STAFF_SELECT = `SELECT s.id, s.issuer_id, s.display_name, s.role, s.active, ${iso("s.created_at")} AS created_at,
  (SELECT count(*) FROM webauthn_credentials c WHERE c.staff_id = s.id) AS passkeys FROM staff s`;

export class StaffStore {
  constructor(readonly pool: Pool) {}

  async createStaff(
    db: Queryable,
    input: { issuerId: Hex; displayName: string; role: StaffRole; createdBy: string | null },
  ): Promise<string> {
    const id = randomUUID();
    await db.query(
      "INSERT INTO staff (id, issuer_id, display_name, role, created_by) VALUES ($1, $2, $3, $4, $5)",
      [id, b(input.issuerId), input.displayName, input.role, input.createdBy],
    );
    return id;
  }

  async staffById(id: string): Promise<StaffRecord | null> {
    const res = await this.pool.query<StaffRow>(`${STAFF_SELECT} WHERE s.id = $1`, [id]);
    const row = res.rows[0];
    return row === undefined ? null : toStaff(row);
  }

  async listStaff(issuerId: Hex): Promise<StaffRecord[]> {
    const res = await this.pool.query<StaffRow>(
      `${STAFF_SELECT} WHERE s.issuer_id = $1 ORDER BY s.created_at, s.id`,
      [b(issuerId)],
    );
    return res.rows.map(toStaff);
  }

  async deactivateStaff(db: Queryable, issuerId: Hex, staffId: string): Promise<boolean> {
    const res = await db.query(
      "UPDATE staff SET active = false WHERE id = $1 AND issuer_id = $2 AND active",
      [staffId, b(issuerId)],
    );
    await db.query("DELETE FROM staff_sessions WHERE staff_id = $1", [staffId]);
    await db.query(
      "UPDATE staff_invites SET used_at = now() WHERE staff_id = $1 AND used_at IS NULL",
      [staffId],
    );
    return res.rowCount === 1;
  }

  async createInvite(
    db: Queryable,
    staffId: string,
    tokenHash: Hex,
    ttlSeconds: number,
  ): Promise<string> {
    const res = await db.query<{ expires_at: string }>(
      `INSERT INTO staff_invites (token_hash, staff_id, expires_at)
       VALUES ($1, $2, now() + make_interval(secs => $3)) RETURNING ${iso("expires_at")} AS expires_at`,
      [b(tokenHash), staffId, ttlSeconds],
    );
    const expires = res.rows[0]?.expires_at;
    if (expires === undefined) throw new Error("invite insert failed");
    return expires;
  }

  async activeInvite(tokenHash: Hex): Promise<StaffRecord | null> {
    const res = await this.pool.query<StaffRow>(
      `${STAFF_SELECT} JOIN staff_invites i ON i.staff_id = s.id
       JOIN issuers iss ON iss.issuer_id = s.issuer_id
       WHERE i.token_hash = $1 AND i.used_at IS NULL AND i.expires_at > now() AND s.active AND iss.active`,
      [b(tokenHash)],
    );
    const row = res.rows[0];
    return row === undefined ? null : toStaff(row);
  }

  async consumeInvite(db: Queryable, tokenHash: Hex, staffId: string): Promise<boolean> {
    const res = await db.query(
      `UPDATE staff_invites SET used_at = now()
       WHERE token_hash = $1 AND staff_id = $2 AND used_at IS NULL AND expires_at > now()`,
      [b(tokenHash), staffId],
    );
    return res.rowCount === 1;
  }

  async saveChallenge(
    challenge: string,
    purpose: "register" | "login",
    staffId: string | null,
    ttlSeconds: number,
  ): Promise<string> {
    const id = randomUUID();
    await this.pool.query("DELETE FROM webauthn_challenges WHERE expires_at < now()");
    await this.pool.query(
      `INSERT INTO webauthn_challenges (id, challenge, purpose, staff_id, expires_at)
       VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))`,
      [id, challenge, purpose, staffId, ttlSeconds],
    );
    return id;
  }

  async takeChallenge(
    id: string,
    purpose: "register" | "login",
  ): Promise<{ challenge: string; staffId: string | null } | null> {
    const res = await this.pool.query<{ challenge: string; staff_id: string | null }>(
      `DELETE FROM webauthn_challenges WHERE id = $1 AND purpose = $2 AND expires_at > now()
       RETURNING challenge, staff_id`,
      [id, purpose],
    );
    const row = res.rows[0];
    return row === undefined ? null : { challenge: row.challenge, staffId: row.staff_id };
  }

  async credentialsOf(staffId: string): Promise<{ id: string; transports: string[] }[]> {
    const res = await this.pool.query<{ credential_id: string; transports: string[] }>(
      "SELECT credential_id, transports FROM webauthn_credentials WHERE staff_id = $1",
      [staffId],
    );
    return res.rows.map((r) => ({ id: r.credential_id, transports: r.transports }));
  }

  async saveCredential(
    db: Queryable,
    input: {
      id: string;
      staffId: string;
      publicKey: Uint8Array;
      counter: number;
      transports: readonly string[];
      deviceType: "singleDevice" | "multiDevice";
      backedUp: boolean;
    },
  ): Promise<void> {
    await db.query(
      `INSERT INTO webauthn_credentials (credential_id, staff_id, public_key, counter, transports, device_type, backed_up)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        input.id,
        input.staffId,
        Buffer.from(input.publicKey),
        input.counter,
        [...input.transports],
        input.deviceType,
        input.backedUp,
      ],
    );
  }

  async credential(id: string): Promise<StoredCredential | null> {
    const res = await this.pool.query<{
      credential_id: string;
      staff_id: string;
      public_key: Buffer;
      counter: string;
      transports: string[];
    }>(
      "SELECT credential_id, staff_id, public_key, counter, transports FROM webauthn_credentials WHERE credential_id = $1",
      [id],
    );
    const row = res.rows[0];
    if (row === undefined) return null;
    return {
      id: row.credential_id,
      staffId: row.staff_id,
      publicKey: new Uint8Array(row.public_key),
      counter: Number(row.counter),
      transports: row.transports,
    };
  }

  async updateCounter(db: Queryable, id: string, previous: number, next: number): Promise<boolean> {
    const res = await db.query(
      `UPDATE webauthn_credentials SET counter = $3, last_used_at = now()
       WHERE credential_id = $1 AND counter = $2`,
      [id, previous, next],
    );
    return res.rowCount === 1;
  }

  async createSession(
    db: Queryable,
    tokenHash: Hex,
    staffId: string,
    ttlSeconds: number,
  ): Promise<void> {
    await db.query(
      `INSERT INTO staff_sessions (token_hash, staff_id, expires_at)
       VALUES ($1, $2, now() + make_interval(secs => $3))`,
      [b(tokenHash), staffId, ttlSeconds],
    );
  }

  async touchSession(tokenHash: Hex, idleSeconds: number): Promise<StaffRecord | null> {
    const res = await this.pool.query<{ staff_id: string }>(
      `UPDATE staff_sessions SET last_seen_at = now()
       WHERE token_hash = $1 AND expires_at > now() AND last_seen_at > now() - make_interval(secs => $2)
       RETURNING staff_id`,
      [b(tokenHash), idleSeconds],
    );
    const staffId = res.rows[0]?.staff_id;
    if (staffId === undefined) return null;
    const staff = await this.staffById(staffId);
    return staff?.active === true ? staff : null;
  }

  async deleteSession(tokenHash: Hex): Promise<void> {
    await this.pool.query("DELETE FROM staff_sessions WHERE token_hash = $1", [b(tokenHash)]);
  }

  async audit(db: Queryable, entry: AuditEntry): Promise<void> {
    if (db !== this.pool) {
      await this.appendAudit(db, entry);
      return;
    }
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await this.appendAudit(client, entry);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  private async appendAudit(db: Queryable, entry: AuditEntry): Promise<void> {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended(encode($1, 'hex'), 4844))", [
      b(entry.issuerId),
    ]);
    const head = await db.query<{ seq: string; row_hash: Buffer }>(
      `SELECT seq, row_hash FROM audit_log WHERE issuer_id = $1 AND seq IS NOT NULL
       ORDER BY seq DESC LIMIT 1`,
      [b(entry.issuerId)],
    );
    const last = head.rows[0];
    const seq = last === undefined ? 1 : Number(last.seq) + 1;
    const prevHash = last === undefined ? AUDIT_GENESIS : h(last.row_hash);
    const at = new Date().toISOString();
    const staffId = entry.actor.kind === "staff" ? entry.actor.staffId : null;
    const details = entry.details ?? {};
    const payload = auditPayloadText({
      v: 0,
      issuerId: entry.issuerId,
      seq,
      actorKind: entry.actor.kind,
      staffId,
      action: entry.action,
      docId: entry.docId ?? null,
      details,
      at,
    });
    await db.query(
      `INSERT INTO audit_log
         (issuer_id, actor_kind, staff_id, action, doc_id, details, at, seq, prev_hash, row_hash, payload)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        b(entry.issuerId),
        entry.actor.kind,
        staffId,
        entry.action,
        entry.docId === undefined ? null : b(entry.docId),
        JSON.stringify(details),
        at,
        seq,
        b(prevHash),
        b(auditRowHash(prevHash, payload)),
        payload,
      ],
    );
  }

  async auditChain(issuerId: Hex): Promise<{ rows: AuditChainRow[]; legacyRows: number }> {
    const res = await this.pool.query<{
      seq: string;
      prev_hash: Buffer;
      row_hash: Buffer;
      payload: string;
    }>(
      `SELECT seq, prev_hash, row_hash, payload FROM audit_log
       WHERE issuer_id = $1 AND seq IS NOT NULL ORDER BY seq`,
      [b(issuerId)],
    );
    const legacy = await this.pool.query<{ n: string }>(
      "SELECT count(*) AS n FROM audit_log WHERE issuer_id = $1 AND seq IS NULL",
      [b(issuerId)],
    );
    return {
      rows: res.rows.map((r) => ({
        seq: Number(r.seq),
        prevHash: h(r.prev_hash),
        rowHash: h(r.row_hash),
        payload: r.payload,
      })),
      legacyRows: Number(legacy.rows[0]?.n ?? "0"),
    };
  }

  async auditLog(issuerId: Hex, limit: number, beforeId?: bigint): Promise<AuditRecord[]> {
    const res = await this.pool.query<{
      id: string;
      actor_kind: AuditActor["kind"];
      staff_id: string | null;
      display_name: string | null;
      action: string;
      doc_id: Buffer | null;
      details: Record<string, unknown>;
      at: string;
    }>(
      `SELECT a.id, a.actor_kind, a.staff_id, s.display_name, a.action, a.doc_id, a.details, ${iso("a.at")} AS at
       FROM audit_log a LEFT JOIN staff s ON s.id = a.staff_id
       WHERE a.issuer_id = $1 AND ($2::bigint IS NULL OR a.id < $2)
       ORDER BY a.id DESC LIMIT $3`,
      [b(issuerId), beforeId === undefined ? null : beforeId.toString(), limit],
    );
    return res.rows.map((r) => ({
      id: r.id,
      actorKind: r.actor_kind,
      staffId: r.staff_id,
      staffName: r.display_name,
      action: r.action,
      docId: r.doc_id === null ? null : h(r.doc_id),
      details: r.details,
      at: r.at,
    }));
  }
}
