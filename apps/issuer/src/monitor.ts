import {
  createPublicClient,
  formatEther,
  getAddress,
  http,
  type Address,
  type Chain,
  type PublicClient,
} from "viem";
import {
  MONITOR_EVENTS,
  classify,
  jsonArgs,
  type ChainLog,
  type ContractName,
  type Severity,
} from "./monitor-events.js";
import type { MonitorEventInput, MonitorStore } from "./monitor-store.js";
import type { Logger } from "./pipeline.js";

export interface MonitorChain {
  readonly caip2: string;
  latestBlock(): Promise<bigint>;
  logs(addresses: readonly Address[], fromBlock: bigint, toBlock: bigint): Promise<ChainLog[]>;
  balance(address: Address): Promise<bigint>;
}

export class ViemMonitorChain implements MonitorChain {
  readonly caip2: string;
  private readonly client: PublicClient;

  constructor(options: { rpcUrl: string; chainId: number }) {
    this.caip2 = `eip155:${String(options.chainId)}`;
    const chain: Chain = {
      id: options.chainId,
      name: this.caip2,
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [options.rpcUrl] } },
    };
    this.client = createPublicClient({
      chain,
      transport: http(options.rpcUrl, { retryCount: 2, timeout: 20_000 }),
    });
  }

  latestBlock(): Promise<bigint> {
    return this.client.getBlockNumber({ cacheTime: 0 });
  }

  async logs(addresses: readonly Address[], fromBlock: bigint, toBlock: bigint) {
    const logs = await this.client.getLogs({
      address: [...addresses],
      events: MONITOR_EVENTS,
      fromBlock,
      toBlock,
      strict: true,
    });
    return logs.map((log) => ({
      address: getAddress(log.address),
      eventName: log.eventName,
      args: log.args as Readonly<Record<string, unknown>>,
      blockNumber: log.blockNumber,
      logIndex: log.logIndex,
      txHash: log.transactionHash,
    }));
  }

  balance(address: Address): Promise<bigint> {
    return this.client.getBalance({ address });
  }
}

export interface ContractMonitorOptions {
  readonly store: MonitorStore;
  readonly chain: MonitorChain;
  readonly contracts: Readonly<Record<ContractName, Address>>;
  readonly relayer: Address;
  readonly minRelayerBalanceWei: bigint;
  readonly minSeverity: Severity;
  readonly lagBlocks: bigint;
  readonly startBlock?: bigint;
  readonly maxBlockRange?: bigint;
  readonly log: Logger;
}

export interface ScanResult {
  readonly fromBlock: bigint;
  readonly toBlock: bigint;
  readonly events: number;
}

export class ContractMonitor {
  private readonly cursorName: string;
  private readonly names: ReadonlyMap<string, ContractName>;

  constructor(private readonly o: ContractMonitorOptions) {
    const addresses = Object.values(o.contracts)
      .map((a) => a.toLowerCase())
      .sort()
      .join(",");
    this.cursorName = `${o.chain.caip2}:${addresses}`;
    this.names = new Map(
      (Object.entries(o.contracts) as [ContractName, Address][]).map(([name, address]) => [
        address.toLowerCase(),
        name,
      ]),
    );
  }

  async scan(): Promise<ScanResult | null> {
    const { store, chain, log } = this.o;
    const latest = await chain.latestBlock();
    const safe = latest > this.o.lagBlocks ? latest - this.o.lagBlocks : 0n;
    const cursor = await store.cursor(this.cursorName);
    if (cursor === null) {
      const start = this.o.startBlock === undefined ? safe : this.o.startBlock - 1n;
      await store.setCursor(store.pool, this.cursorName, start < 0n ? 0n : start);
      log.info({ cursor: this.cursorName, block: start.toString() }, "contract monitor started");
      if (this.o.startBlock === undefined) return null;
      return this.scan();
    }
    if (cursor >= safe) return null;
    const range = this.o.maxBlockRange ?? 5_000n;
    const fromBlock = cursor + 1n;
    const toBlock = safe < cursor + range ? safe : cursor + range;
    const logs = await chain.logs(Object.values(this.o.contracts), fromBlock, toBlock);
    const ctx = {
      knownRoot: (root: `0x${string}`) => store.knownRoot(root),
      knownRevocationTx: (tx: `0x${string}`) => store.knownRevocationTx(tx),
    };
    const rows: MonitorEventInput[] = [];
    for (const entry of logs) {
      const contractName = this.names.get(entry.address.toLowerCase());
      if (contractName === undefined) continue;
      const verdict = await classify(entry, { ...ctx, contractName });
      rows.push({
        chain: chain.caip2,
        contract: entry.address,
        contractName,
        blockNumber: entry.blockNumber,
        logIndex: entry.logIndex,
        txHash: entry.txHash,
        event: entry.eventName,
        severity: verdict.severity,
        summary: verdict.summary,
        details: jsonArgs(entry.args),
      });
    }
    await store.withTransaction(async (db) => {
      for (const row of rows) await store.insertEvent(db, row, this.o.minSeverity);
      await store.setCursor(db, this.cursorName, toBlock);
    });
    for (const row of rows) {
      if (row.severity !== "info") {
        log.warn(
          { severity: row.severity, event: row.event, txHash: row.txHash },
          `contract event: ${row.summary}`,
        );
      }
    }
    return { fromBlock, toBlock, events: rows.length };
  }

  async checkRelayerBalance(): Promise<"low" | "ok" | "unchanged"> {
    const { store, chain, relayer, minRelayerBalanceWei } = this.o;
    const balance = await chain.balance(relayer);
    const key = `${chain.caip2}:relayer_low:${relayer.toLowerCase()}`;
    const wasLow = (await store.state(key)) === "true";
    const isLow = balance < minRelayerBalanceWei;
    if (wasLow === isLow) return "unchanged";
    await store.withTransaction(async (db) => {
      await store.setState(db, key, String(isLow));
      await store.insertEvent(
        db,
        {
          chain: chain.caip2,
          contract: null,
          contractName: "Relayer",
          blockNumber: null,
          logIndex: null,
          txHash: null,
          event: isLow ? "RelayerBalanceLow" : "RelayerBalanceRestored",
          severity: isLow ? (balance === 0n ? "critical" : "warning") : "info",
          summary: isLow
            ? `Saldo relayer ${relayer} tinggal ${formatEther(balance)} ETH, di bawah ambang ${formatEther(minRelayerBalanceWei)} ETH. Jangkar dan pencabutan akan gagal bila habis.`
            : `Saldo relayer ${relayer} kembali ${formatEther(balance)} ETH.`,
          details: {
            relayer,
            balanceWei: balance.toString(),
            thresholdWei: minRelayerBalanceWei.toString(),
          },
        },
        this.o.minSeverity,
        !isLow,
      );
    });
    return isLow ? "low" : "ok";
  }
}
