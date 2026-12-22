import { parseArgs } from "node:util";
import pg from "pg";
import { issuerIdFromDid } from "@hashdocket/proof-format";
import { hashToken, newToken } from "./auth.js";
import { generateApiKey, hashApiKey } from "./keys.js";
import { STAFF_ROLES, StaffStore, type StaffRole } from "./staff-store.js";
import { IssuanceStore } from "./store.js";

const USAGE = `usage:
  hashdocket-issuer create-issuer --did <did> --name <display name> \\
    --signer aws-kms|local-dev --signer-ref <kms key id | ENV_VAR_NAME>
  hashdocket-issuer create-staff --did <issuer did> --name <staff name> --role admin|operator|viewer \\
    --dashboard-url <dashboard url> [--invite-hours <1..168>]`;

const DID = /^did:[a-z0-9]+:[A-Za-z0-9.%:_-]{1,500}$/;

function databaseUrl(): string {
  const url = process.env.DATABASE_URL;
  if (url === undefined) throw new Error("DATABASE_URL is required");
  return url;
}

async function createIssuer(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      did: { type: "string" },
      name: { type: "string" },
      signer: { type: "string" },
      "signer-ref": { type: "string" },
    },
    strict: true,
  });
  const { did, name, signer } = values;
  const signerRef = values["signer-ref"];
  if (did === undefined || name === undefined || signer === undefined || signerRef === undefined) {
    throw new Error(USAGE);
  }
  if (!DID.test(did)) throw new Error("invalid DID");
  if (signer !== "aws-kms" && signer !== "local-dev")
    throw new Error("signer must be aws-kms or local-dev");
  if (signer === "local-dev" && process.env.NODE_ENV === "production") {
    throw new Error("local-dev signers are not allowed in production");
  }
  const pool = new pg.Pool({ connectionString: databaseUrl(), max: 1 });
  try {
    const apiKey = generateApiKey();
    const issuerId = issuerIdFromDid(did);
    await new IssuanceStore(pool).createIssuer({
      issuerId,
      did,
      displayName: name,
      signerKind: signer,
      signerRef,
      apiKeyHash: hashApiKey(apiKey),
    });
    process.stdout.write(
      `${JSON.stringify({ issuerId, did, apiKey, note: "the API key is shown only once" }, null, 2)}\n`,
    );
  } finally {
    await pool.end();
  }
}

async function createStaff(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      did: { type: "string" },
      name: { type: "string" },
      role: { type: "string" },
      "dashboard-url": { type: "string" },
      "invite-hours": { type: "string", default: "72" },
    },
    strict: true,
  });
  const { did, name, role } = values;
  const dashboardUrl = values["dashboard-url"];
  if (did === undefined || name === undefined || role === undefined || dashboardUrl === undefined) {
    throw new Error(USAGE);
  }
  if (!DID.test(did)) throw new Error("invalid DID");
  if (!STAFF_ROLES.includes(role as StaffRole))
    throw new Error("role must be admin, operator or viewer");
  const trimmed = name.trim();
  if (trimmed.length === 0 || trimmed.length > 120)
    throw new Error("name must be 1 to 120 characters");
  const hours = Number(values["invite-hours"]);
  if (!Number.isInteger(hours) || hours < 1 || hours > 168)
    throw new Error("invite-hours must be 1 to 168");
  const url = new URL(dashboardUrl);
  if (url.protocol !== "https:" && url.hostname !== "localhost") {
    throw new Error("dashboard-url must use https outside localhost");
  }

  const pool = new pg.Pool({ connectionString: databaseUrl(), max: 1 });
  try {
    const store = new IssuanceStore(pool);
    const staff = new StaffStore(pool);
    const issuerId = issuerIdFromDid(did);
    if ((await store.issuerById(issuerId)) === null) throw new Error("issuer not found");
    const token = newToken();
    const { staffId, expiresAt } = await store.withTransaction(async (db) => {
      const id = await staff.createStaff(db, {
        issuerId,
        displayName: trimmed,
        role: role as StaffRole,
        createdBy: null,
      });
      const expires = await staff.createInvite(db, id, hashToken(token), hours * 3600);
      await staff.audit(db, {
        issuerId,
        actor: { kind: "cli" },
        action: "staff.invited",
        details: { staffId: id, role },
      });
      return { staffId: id, expiresAt: expires };
    });
    url.hash = `invite=${token}`;
    process.stdout.write(
      `${JSON.stringify(
        {
          staffId,
          role,
          inviteUrl: url.toString(),
          expiresAt,
          note: "the invite link is shown only once",
        },
        null,
        2,
      )}\n`,
    );
  } finally {
    await pool.end();
  }
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "create-issuer") return createIssuer(rest);
  if (command === "create-staff") return createStaff(rest);
  throw new Error(USAGE);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
