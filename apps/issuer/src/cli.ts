import { parseArgs } from "node:util";
import pg from "pg";
import { isAddress } from "viem";
import { ViemChainReader, issuerIdFromDid } from "@hashdocket/proof-format";
import { chainKeyGuard } from "./key-guard.js";
import { SignerFactory } from "./signer-factory.js";
import { hashToken, newToken } from "./auth.js";
import { generateApiKey, hashApiKey } from "./keys.js";
import { STAFF_ROLES, StaffStore, type StaffRole } from "./staff-store.js";
import { IssuanceStore } from "./store.js";

const USAGE = `usage:
  hashdocket-issuer create-issuer --did <did> --name <display name> \\
    --signer aws-kms|local-dev --signer-ref <kms key id | ENV_VAR_NAME>
  hashdocket-issuer create-staff --did <issuer did> --name <staff name> --role admin|operator|viewer \\
    --dashboard-url <dashboard url> [--invite-hours <1..168>]
  hashdocket-issuer set-signer --did <issuer did> --signer aws-kms|local-dev --signer-ref <ref> \\
    --rpc-url <url> --chain-id <id> --issuer-registry <address>`;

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

async function setSigner(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      did: { type: "string" },
      signer: { type: "string" },
      "signer-ref": { type: "string" },
      "rpc-url": { type: "string" },
      "chain-id": { type: "string" },
      "issuer-registry": { type: "string" },
    },
    strict: true,
  });
  const { did, signer } = values;
  const signerRef = values["signer-ref"];
  const rpcUrl = values["rpc-url"];
  const chainId = Number(values["chain-id"]);
  const registryAddress = values["issuer-registry"];
  if (
    did === undefined ||
    signer === undefined ||
    signerRef === undefined ||
    rpcUrl === undefined ||
    registryAddress === undefined ||
    !Number.isInteger(chainId) ||
    chainId < 1
  ) {
    throw new Error(USAGE);
  }
  if (!DID.test(did)) throw new Error("invalid DID");
  if (signer !== "aws-kms" && signer !== "local-dev")
    throw new Error("signer must be aws-kms or local-dev");
  if (!isAddress(registryAddress)) throw new Error("invalid issuer registry address");
  const nodeEnv = process.env.NODE_ENV ?? "development";
  const factory = new SignerFactory({
    nodeEnv,
    env: process.env,
    ...(process.env.AWS_REGION === undefined ? {} : { awsRegion: process.env.AWS_REGION }),
  });
  const address = await factory.get(signer, signerRef).getAddress();
  const issuerId = issuerIdFromDid(did);
  const caip2 = `eip155:${String(chainId)}`;
  const guard = chainKeyGuard(
    new ViemChainReader({ endpoints: { [caip2]: [rpcUrl] }, minAgreement: 1 }),
    { caip2, issuerRegistry: registryAddress, revocationRegistry: registryAddress },
    () => BigInt(Math.floor(Date.now() / 1000)),
  );
  const verdict = await guard(issuerId, address);
  if (verdict !== "ok") {
    throw new Error(
      `refusing to switch: on-chain check for ${address} answered ${verdict}; run addKey first`,
    );
  }
  const pool = new pg.Pool({ connectionString: databaseUrl(), max: 1 });
  try {
    const store = new IssuanceStore(pool);
    const staff = new StaffStore(pool);
    await store.withTransaction(async (db) => {
      if (!(await store.updateSigner(db, issuerId, signer, signerRef)))
        throw new Error("issuer not found");
      await staff.audit(db, {
        issuerId,
        actor: { kind: "cli" },
        action: "issuer.signer_changed",
        details: { signer: address, kind: signer },
      });
    });
    process.stdout.write(
      `${JSON.stringify({ issuerId, signer: address, kind: signer }, null, 2)}\n`,
    );
  } finally {
    await pool.end();
  }
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "create-issuer") return createIssuer(rest);
  if (command === "create-staff") return createStaff(rest);
  if (command === "set-signer") return setSigner(rest);
  throw new Error(USAGE);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
