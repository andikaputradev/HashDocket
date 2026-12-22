import { parseArgs } from "node:util";
import pg from "pg";
import { issuerIdFromDid } from "@hashdocket/proof-format";
import { generateApiKey, hashApiKey } from "./keys.js";
import { IssuanceStore } from "./store.js";

const USAGE = `usage: hashdocket-issuer create-issuer --did <did> --name <display name> \\
  --signer aws-kms|local-dev --signer-ref <kms key id | ENV_VAR_NAME>`;

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (command !== "create-issuer") throw new Error(USAGE);
  const { values } = parseArgs({
    args: rest,
    options: {
      did: { type: "string" },
      name: { type: "string" },
      signer: { type: "string" },
      "signer-ref": { type: "string" },
    },
    strict: true,
  });
  const did = values.did;
  const name = values.name;
  const signer = values.signer;
  const signerRef = values["signer-ref"];
  if (did === undefined || name === undefined || signer === undefined || signerRef === undefined) {
    throw new Error(USAGE);
  }
  if (!/^did:[a-z0-9]+:[A-Za-z0-9.%:_-]{1,500}$/.test(did)) throw new Error("invalid DID");
  if (signer !== "aws-kms" && signer !== "local-dev")
    throw new Error("signer must be aws-kms or local-dev");
  if (signer === "local-dev" && process.env.NODE_ENV === "production") {
    throw new Error("local-dev signers are not allowed in production");
  }
  const databaseUrl = process.env.DATABASE_URL;
  if (databaseUrl === undefined) throw new Error("DATABASE_URL is required");

  const pool = new pg.Pool({ connectionString: databaseUrl, max: 1 });
  try {
    const store = new IssuanceStore(pool);
    const apiKey = generateApiKey();
    const issuerId = issuerIdFromDid(did);
    await store.createIssuer({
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

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
