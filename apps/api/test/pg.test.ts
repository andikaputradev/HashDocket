import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { parseProof } from "@hashdocket/proof-format";
import { PgProofRepository } from "../src/proof-repository.js";

const url = process.env.TEST_DATABASE_URL;
const vectors = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../spec/vectors/v0.json"), "utf8"),
) as { proofs: unknown[] };

describe.skipIf(url === undefined)("PgProofRepository", () => {
  let pool: pg.Pool;
  let repo: PgProofRepository;

  beforeAll(async () => {
    pool = new pg.Pool({ connectionString: url, max: 2 });
    await pool.query("DROP TABLE IF EXISTS proofs");
    await pool.query(
      readFileSync(resolve(import.meta.dirname, "../../../db/migrations/001_proofs.sql"), "utf8"),
    );
    repo = new PgProofRepository(pool);
  });

  afterAll(async () => {
    await pool.end();
  });

  it("stores proofs and finds them by docId and docHash", async () => {
    const proofs = vectors.proofs.map((p) => parseProof(p));
    for (const p of proofs) await repo.save(p);
    for (const p of proofs) {
      expect(await repo.findByDocId(p.doc.docId)).toEqual(p);
      expect(await repo.findByDocHash(p.doc.docHash)).toEqual(p);
    }
    expect(await repo.findByDocId(`0x${"ab".repeat(16)}`)).toBeNull();
  });

  it("ignores a second save of the same document", async () => {
    const p = parseProof(vectors.proofs[0]);
    await repo.save(p);
    const res = await pool.query<{ n: string }>("SELECT count(*)::text AS n FROM proofs");
    expect(res.rows[0]?.n).toBe(String(vectors.proofs.length));
  });

  it("answers ping", async () => {
    await expect(repo.ping()).resolves.toBeUndefined();
  });
});
