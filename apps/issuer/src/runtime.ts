import pg from "pg";
import type { Address } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { accountFromSigner } from "./accounts.js";
import { ViemChainWriter } from "./chain.js";
import type { IssuerConfig } from "./config.js";
import { SignerFactory } from "./signer-factory.js";
import { StaffStore } from "./staff-store.js";
import { IssuanceStore } from "./store.js";

export interface Runtime {
  readonly pool: pg.Pool;
  readonly store: IssuanceStore;
  readonly staff: StaffStore;
  readonly signers: SignerFactory;
  readonly chain: ViemChainWriter;
}

export async function createRuntime(config: IssuerConfig): Promise<Runtime> {
  const pool = new pg.Pool({
    connectionString: config.DATABASE_URL,
    max: config.DATABASE_POOL_MAX,
  });
  const store = new IssuanceStore(pool);
  const signers = new SignerFactory({
    nodeEnv: config.NODE_ENV,
    env: process.env,
    ...(config.AWS_REGION === undefined ? {} : { awsRegion: config.AWS_REGION }),
  });
  let account;
  if (config.RELAYER_SIGNER === "aws-kms") {
    if (config.RELAYER_KMS_KEY_ID === undefined) throw new Error("RELAYER_KMS_KEY_ID missing");
    account = await accountFromSigner(signers.get("aws-kms", config.RELAYER_KMS_KEY_ID));
  } else {
    if (config.RELAYER_DEV_PRIVATE_KEY === undefined)
      throw new Error("RELAYER_DEV_PRIVATE_KEY missing");
    account = privateKeyToAccount(config.RELAYER_DEV_PRIVATE_KEY as `0x${string}`);
  }
  const chain = new ViemChainWriter({
    rpcUrl: config.CHAIN_RPC_URL,
    chainId: config.CHAIN_ID,
    anchorRegistry: config.ANCHOR_REGISTRY as Address,
    revocationRegistry: config.REVOCATION_REGISTRY as Address,
    account,
    confirmations: config.CONFIRMATIONS,
  });
  return { pool, store, staff: new StaffStore(pool), signers, chain };
}

export function registriesOf(config: IssuerConfig) {
  return [
    {
      caip2: `eip155:${String(config.CHAIN_ID)}`,
      issuerRegistry: config.ISSUER_REGISTRY.toLowerCase() as Address,
      revocationRegistry: config.REVOCATION_REGISTRY.toLowerCase() as Address,
    },
  ];
}
