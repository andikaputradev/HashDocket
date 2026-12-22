import pg from "pg";
import type { Address, LocalAccount } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { accountFromSigner } from "./accounts.js";
import { ViemChainWriter } from "./chain.js";
import type { IssuerConfig } from "./config.js";
import { ViemKeyRegistry } from "./key-registry.js";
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
  const account = await relayerAccountOf(config, signers);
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

export async function relayerAccountOf(
  config: IssuerConfig,
  signers: SignerFactory,
): Promise<LocalAccount> {
  if (config.RELAYER_SIGNER === "aws-kms") {
    if (config.RELAYER_KMS_KEY_ID === undefined) throw new Error("RELAYER_KMS_KEY_ID missing");
    return accountFromSigner(signers.get("aws-kms", config.RELAYER_KMS_KEY_ID));
  }
  if (config.RELAYER_DEV_PRIVATE_KEY === undefined)
    throw new Error("RELAYER_DEV_PRIVATE_KEY missing");
  return privateKeyToAccount(config.RELAYER_DEV_PRIVATE_KEY as `0x${string}`);
}

export function keyRegistryOf(config: IssuerConfig, account?: LocalAccount): ViemKeyRegistry {
  return new ViemKeyRegistry({
    rpcUrl: config.CHAIN_RPC_URL,
    chainId: config.CHAIN_ID,
    issuerRegistry: config.ISSUER_REGISTRY as Address,
    confirmations: config.CONFIRMATIONS,
    ...(account === undefined ? {} : { account }),
  });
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
