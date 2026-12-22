import { buildIssuerApp } from "./app.js";
import { authConfigOf, loadIssuerConfig } from "./config.js";
import { ViemChainReader } from "@hashdocket/proof-format";
import { Revoker } from "./revoker.js";
import { createRuntime, keyRegistryOf } from "./runtime.js";

async function main(): Promise<void> {
  const config = loadIssuerConfig();
  const runtime = await createRuntime(config);
  const app = await buildIssuerApp({
    config,
    auth: authConfigOf(config),
    store: runtime.store,
    staff: runtime.staff,
    revoker: new Revoker(runtime.store, runtime.staff, runtime.signers, runtime.chain),
    reader: new ViemChainReader({
      endpoints: { [`eip155:${String(config.CHAIN_ID)}`]: [config.CHAIN_RPC_URL] },
      minAgreement: 1,
    }),
    keys: {
      registry: keyRegistryOf(config, runtime.chain.account),
      signers: runtime.signers,
      now: () => BigInt(Math.floor(Date.now() / 1000)),
    },
  });
  const shutdown = async (signal: string) => {
    app.log.info({ signal }, "shutting down");
    await app.close();
    await runtime.pool.end();
    process.exit(0);
  };
  process.once("SIGTERM", () => void shutdown("SIGTERM"));
  process.once("SIGINT", () => void shutdown("SIGINT"));
  await app.listen({ host: config.HOST, port: config.PORT });
}

main().catch((error: unknown) => {
  process.stderr.write(
    `startup failed: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exit(1);
});
