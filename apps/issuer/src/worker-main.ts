import { setTimeout as sleep } from "node:timers/promises";
import { loadIssuerConfig } from "./config.js";
import { IssuancePipeline, type Logger } from "./pipeline.js";
import { ViemChainReader } from "@hashdocket/proof-format";
import { chainKeyGuard } from "./key-guard.js";
import { KeyWatcher } from "./key-watch.js";
import { ContractMonitor, ViemMonitorChain } from "./monitor.js";
import { MonitorStore } from "./monitor-store.js";
import { WebhookNotifier } from "./notifier.js";
import { createRuntime, keyRegistryOf, registriesOf } from "./runtime.js";

const WORKER_LOCK_KEY = 0x4844_0001;

function jsonLogger(): Logger {
  const write = (level: string, obj: object, msg: string) => {
    process.stdout.write(
      `${JSON.stringify({ level, time: new Date().toISOString(), msg, ...obj })}\n`,
    );
  };
  return {
    info: (o, m) => {
      write("info", o, m);
    },
    warn: (o, m) => {
      write("warn", o, m);
    },
    error: (o, m) => {
      write("error", o, m);
    },
  };
}

async function main(): Promise<void> {
  const config = loadIssuerConfig();
  const runtime = await createRuntime(config);
  const log = jsonLogger();
  const now = () => BigInt(Math.floor(Date.now() / 1000));
  const [registry] = registriesOf(config);
  if (registry === undefined) throw new Error("no registry configured");
  const pipeline = new IssuancePipeline({
    store: runtime.store,
    signers: runtime.signers,
    chain: runtime.chain,
    registries: registriesOf(config),
    batchWindowSeconds: config.BATCH_WINDOW_SECONDS,
    batchMaxDocuments: config.BATCH_MAX_DOCUMENTS,
    auditCheckpointSeconds: config.AUDIT_CHECKPOINT_MINUTES * 60,
    keyGuard: chainKeyGuard(
      new ViemChainReader({
        endpoints: { [`eip155:${String(config.CHAIN_ID)}`]: [config.CHAIN_RPC_URL] },
        minAgreement: 1,
      }),
      registry,
      now,
      BigInt(config.KEY_GUARD_MARGIN_MINUTES * 60),
    ),
    now,
    log,
  });

  const keyWatcher = new KeyWatcher({
    store: runtime.store,
    staff: runtime.staff,
    signers: runtime.signers,
    registry: keyRegistryOf(config),
    log,
  });

  const monitorStore = new MonitorStore(runtime.pool);
  const monitor = new ContractMonitor({
    store: monitorStore,
    chain: new ViemMonitorChain({ rpcUrl: config.CHAIN_RPC_URL, chainId: config.CHAIN_ID }),
    contracts: {
      IssuerRegistry: config.ISSUER_REGISTRY as `0x${string}`,
      AnchorRegistry: config.ANCHOR_REGISTRY as `0x${string}`,
      RevocationRegistry: config.REVOCATION_REGISTRY as `0x${string}`,
    },
    relayer: runtime.chain.account.address,
    minRelayerBalanceWei: config.RELAYER_MIN_BALANCE_WEI,
    minSeverity: config.MONITOR_MIN_SEVERITY,
    lagBlocks: BigInt(config.MONITOR_LAG_BLOCKS),
    ...(config.MONITOR_START_BLOCK === undefined
      ? {}
      : { startBlock: BigInt(config.MONITOR_START_BLOCK) }),
    log,
  });
  const notifier =
    config.MONITOR_WEBHOOK_URL === undefined || config.MONITOR_WEBHOOK_SECRET === undefined
      ? null
      : new WebhookNotifier({
          store: monitorStore,
          url: config.MONITOR_WEBHOOK_URL,
          secret: config.MONITOR_WEBHOOK_SECRET,
          format: config.MONITOR_WEBHOOK_FORMAT,
          log,
        });
  if (notifier === null)
    log.warn({}, "MONITOR_WEBHOOK_URL is not set; contract alerts stay in the database");

  const controller = new AbortController();
  process.once("SIGTERM", () => {
    controller.abort();
  });
  process.once("SIGINT", () => {
    controller.abort();
  });

  const lockClient = await runtime.pool.connect();
  try {
    while (!(await runtime.store.tryAdvisoryLock(lockClient, WORKER_LOCK_KEY))) {
      log.info({}, "another worker holds the lock; waiting");
      await sleep(config.WORKER_INTERVAL_SECONDS * 1000, undefined, { signal: controller.signal });
    }
    log.info({}, "worker started");
    while (!controller.signal.aborted) {
      try {
        const result = await pipeline.runOnce();
        if (result.sealed > 0 || result.built || result.confirmed > 0)
          log.info(result, "cycle done");
      } catch (error) {
        log.error({ err: error instanceof Error ? error.message : String(error) }, "cycle failed");
      }
      try {
        const watched = await keyWatcher.scan();
        if (watched !== null && watched.events > 0) {
          log.info(
            {
              fromBlock: watched.fromBlock.toString(),
              toBlock: watched.toBlock.toString(),
              events: watched.events,
              unexpected: watched.unexpected,
            },
            "key watch",
          );
        }
      } catch (error) {
        log.error(
          { err: error instanceof Error ? error.message : String(error) },
          "key watch failed",
        );
      }
      try {
        await monitor.scan();
        await monitor.checkRelayerBalance();
        if (notifier !== null) await notifier.deliver();
      } catch (error) {
        log.error(
          { err: error instanceof Error ? error.message : String(error) },
          "contract monitor failed",
        );
      }
      await sleep(config.WORKER_INTERVAL_SECONDS * 1000, undefined, {
        signal: controller.signal,
      }).catch(() => undefined);
    }
  } catch (error) {
    if (!controller.signal.aborted) throw error;
  } finally {
    lockClient.release();
    await runtime.pool.end();
  }
  log.info({}, "worker stopped");
}

main().catch((error: unknown) => {
  process.stderr.write(
    `worker failed: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exit(1);
});
