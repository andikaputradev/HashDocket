import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { randomBytes } from "node:crypto";
import pg from "pg";
import type { AuthConfig } from "../src/auth.js";

export const TEST_AUTH: AuthConfig = {
  rpId: "dashboard.example",
  rpName: "HashDocket",
  origins: ["https://dashboard.example"],
  dashboardUrl: "https://dashboard.example/",
  sessionTtlSeconds: 8 * 3600,
  sessionIdleSeconds: 30 * 60,
  inviteTtlSeconds: 72 * 3600,
  authRateLimitMax: 1000,
};

const MIGRATIONS = resolve(import.meta.dirname, "../../../db/migrations");

export interface TestDb {
  readonly pool: pg.Pool;
  close(): Promise<void>;
}

export async function createTestDb(url: string): Promise<TestDb> {
  const schema = `t_${randomBytes(6).toString("hex")}`;
  const admin = new pg.Client({ connectionString: url });
  await admin.connect();
  await admin.query(`CREATE SCHEMA ${schema}`);
  await admin.end();
  const pool = new pg.Pool({ connectionString: url, max: 4, options: `-c search_path=${schema}` });
  for (const file of readdirSync(MIGRATIONS)
    .filter((f) => f.endsWith(".sql"))
    .sort()) {
    await pool.query(readFileSync(resolve(MIGRATIONS, file), "utf8"));
  }
  return {
    pool,
    async close() {
      await pool.end();
      const c = new pg.Client({ connectionString: url });
      await c.connect();
      await c.query(`DROP SCHEMA ${schema} CASCADE`);
      await c.end();
    },
  };
}
