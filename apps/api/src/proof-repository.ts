import type { Pool } from "pg";
import { hexToBytes, type Hex } from "viem";
import { issuerIdFromDid, parseProof, type Proof } from "@hashdocket/proof-format";

export interface ProofRepository {
  findByDocId(docId: Hex): Promise<Proof | null>;
  findByDocHash(docHash: Hex): Promise<Proof | null>;
  save(proof: Proof): Promise<void>;
  ping(): Promise<void>;
}

interface ProofRow {
  proof: unknown;
}

export class PgProofRepository implements ProofRepository {
  constructor(private readonly pool: Pool) {}

  async findByDocId(docId: Hex): Promise<Proof | null> {
    const res = await this.pool.query<ProofRow>("SELECT proof FROM proofs WHERE doc_id = $1", [
      Buffer.from(hexToBytes(docId)),
    ]);
    const row = res.rows[0];
    return row === undefined ? null : parseProof(row.proof);
  }

  async findByDocHash(docHash: Hex): Promise<Proof | null> {
    const res = await this.pool.query<ProofRow>("SELECT proof FROM proofs WHERE doc_hash = $1", [
      Buffer.from(hexToBytes(docHash)),
    ]);
    const row = res.rows[0];
    return row === undefined ? null : parseProof(row.proof);
  }

  async save(proof: Proof): Promise<void> {
    const valid = parseProof(proof);
    await this.pool.query(
      `INSERT INTO proofs (doc_id, doc_hash, issuer_id, proof) VALUES ($1, $2, $3, $4)
       ON CONFLICT (doc_id) DO NOTHING`,
      [
        Buffer.from(hexToBytes(valid.doc.docId)),
        Buffer.from(hexToBytes(valid.doc.docHash)),
        Buffer.from(hexToBytes(issuerIdFromDid(valid.issuer.did))),
        JSON.stringify(valid),
      ],
    );
  }

  async ping(): Promise<void> {
    await this.pool.query("SELECT 1");
  }
}
