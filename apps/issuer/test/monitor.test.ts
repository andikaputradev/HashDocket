import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { keccak256, stringToBytes, toHex, zeroHash, type Address } from "viem";
import type { ChainLog } from "../src/monitor-events.js";
import { ContractMonitor, type MonitorChain } from "../src/monitor.js";
import { MonitorStore } from "../src/monitor-store.js";
import { WebhookNotifier, signWebhook } from "../src/notifier.js";
import { createTestDb, type TestDb } from "./db.js";
import { silentLogger } from "./fakes.js";

const url = process.env.TEST_DATABASE_URL;
const ISSUERS: Address = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const ANCHORS: Address = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
const REVOCATIONS: Address = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0";
const RELAYER: Address = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const SECRET = "monitor-test-secret-0123456789abcdef";

class FakeMonitorChain implements MonitorChain {
  readonly caip2 = "eip155:31337";
  block = 100n;
  balanceWei = 10n ** 18n;
  readonly entries: ChainLog[] = [];
  readonly ranges: [bigint, bigint][] = [];

  emit(address: Address, eventName: string, args: Record<string, unknown>): void {
    this.block += 1n;
    this.entries.push({
      address,
      eventName,
      args,
      blockNumber: this.block,
      logIndex: 0,
      txHash: keccak256(toHex(`${eventName}-${String(this.block)}`)),
    });
  }

  latestBlock(): Promise<bigint> {
    return Promise.resolve(this.block);
  }

  logs(_addresses: readonly Address[], fromBlock: bigint, toBlock: bigint): Promise<ChainLog[]> {
    this.ranges.push([fromBlock, toBlock]);
    return Promise.resolve(
      this.entries.filter((e) => e.blockNumber >= fromBlock && e.blockNumber <= toBlock),
    );
  }

  balance(): Promise<bigint> {
    return Promise.resolve(this.balanceWei);
  }
}

interface Posted {
  url: string;
  headers: Record<string, string>;
  body: string;
}

describe.skipIf(url === undefined)("contract monitor with a durable notification queue", () => {
  let db: TestDb;
  let store: MonitorStore;
  const chain = new FakeMonitorChain();
  let monitor: ContractMonitor;
  const posted: Posted[] = [];
  let failNext = 0;
  const fetcher: typeof fetch = (input, init) => {
    const headers = Object.fromEntries(
      Object.entries((init?.headers ?? {}) as Record<string, string>),
    );
    posted.push({
      url: input instanceof URL ? input.href : typeof input === "string" ? input : input.url,
      headers,
      body: typeof init?.body === "string" ? init.body : "",
    });
    if (failNext > 0) {
      failNext -= 1;
      return Promise.resolve(new Response("down", { status: 503 }));
    }
    return Promise.resolve(new Response("ok", { status: 200 }));
  };

  beforeAll(async () => {
    db = await createTestDb(url ?? "");
    store = new MonitorStore(db.pool);
    monitor = new ContractMonitor({
      store,
      chain,
      contracts: {
        IssuerRegistry: ISSUERS,
        AnchorRegistry: ANCHORS,
        RevocationRegistry: REVOCATIONS,
      },
      relayer: RELAYER,
      minRelayerBalanceWei: 10n ** 16n,
      minSeverity: "warning",
      lagBlocks: 2n,
      maxBlockRange: 3n,
      log: silentLogger,
    });
  });

  afterAll(async () => {
    await db.close();
  });

  async function rows() {
    const res = await db.pool.query<{ event: string; severity: string; delivery: string }>(
      "SELECT event, severity, delivery FROM monitor_events ORDER BY id",
    );
    return res.rows;
  }

  it("starts behind the confirmation lag, then records events in bounded ranges", async () => {
    expect(await monitor.scan()).toBeNull();
    chain.emit(ISSUERS, "IssuerRegistered", { issuerId: zeroHash, kybHash: zeroHash });
    chain.emit(ANCHORS, "RoleGranted", {
      role: keccak256(stringToBytes("RELAYER_ROLE")),
      account: RELAYER,
      sender: RELAYER,
    });
    chain.emit(ANCHORS, "Anchored", {
      batchId: 1n,
      superRoot: `0x${"cd".repeat(32)}`,
      statusListHash: zeroHash,
      timestamp: 1n,
    });
    chain.emit(ANCHORS, "Paused", { account: RELAYER });
    chain.emit(ISSUERS, "IssuerStatusChanged", { issuerId: zeroHash, status: 2 });
    expect(await monitor.scan()).toEqual({ fromBlock: 99n, toBlock: 101n, events: 1 });
    expect(await monitor.scan()).toEqual({ fromBlock: 102n, toBlock: 103n, events: 2 });
    expect(await monitor.scan()).toBeNull();
    chain.block += 2n;
    expect(await monitor.scan()).toEqual({ fromBlock: 104n, toBlock: 105n, events: 2 });
    expect(await rows()).toEqual([
      { event: "IssuerRegistered", severity: "info", delivery: "skipped" },
      { event: "RoleGranted", severity: "critical", delivery: "pending" },
      { event: "Anchored", severity: "critical", delivery: "pending" },
      { event: "Paused", severity: "critical", delivery: "pending" },
      { event: "IssuerStatusChanged", severity: "warning", delivery: "pending" },
    ]);
  });

  it("delivers pending alerts with a verifiable signature and retries failures", async () => {
    const notifier = new WebhookNotifier({
      store,
      url: "https://hooks.example/hashdocket",
      secret: SECRET,
      format: "json",
      log: silentLogger,
      fetcher,
      now: () => 1_797_900_000_000,
      maxAttempts: 2,
    });
    failNext = 1;
    expect(await notifier.deliver()).toEqual({ sent: 3, failed: 1 });
    expect(posted).toHaveLength(4);
    for (const p of posted) {
      expect(p.headers["x-hashdocket-timestamp"]).toBe("1797900000");
      expect(p.headers["x-hashdocket-signature"]).toBe(signWebhook(SECRET, "1797900000", p.body));
    }
    const first = JSON.parse(posted[1]?.body ?? "{}") as Record<string, unknown>;
    expect(first).toMatchObject({ severity: "critical", contractName: "AnchorRegistry" });
    expect(await notifier.deliver()).toEqual({ sent: 0, failed: 0 });

    await db.pool.query(
      "UPDATE monitor_events SET next_attempt_at = now() WHERE delivery = 'pending'",
    );
    failNext = 1;
    expect(await notifier.deliver()).toEqual({ sent: 0, failed: 1 });
    const delivery = await rows();
    expect(delivery.filter((r) => r.delivery === "failed")).toHaveLength(1);
    expect(delivery.filter((r) => r.delivery === "sent")).toHaveLength(3);
  });

  it("reports a low relayer balance once and its recovery once", async () => {
    expect(await monitor.checkRelayerBalance()).toBe("unchanged");
    chain.balanceWei = 10n ** 15n;
    expect(await monitor.checkRelayerBalance()).toBe("low");
    expect(await monitor.checkRelayerBalance()).toBe("unchanged");
    chain.balanceWei = 10n ** 17n;
    expect(await monitor.checkRelayerBalance()).toBe("ok");
    const balance = (await rows()).filter((r) => r.event.startsWith("RelayerBalance"));
    expect(balance).toEqual([
      { event: "RelayerBalanceLow", severity: "warning", delivery: "pending" },
      { event: "RelayerBalanceRestored", severity: "info", delivery: "pending" },
    ]);
  });

  it("sends Slack formatted text when configured", async () => {
    posted.length = 0;
    const notifier = new WebhookNotifier({
      store,
      url: "https://hooks.slack.example/services/x",
      secret: SECRET,
      format: "slack",
      log: silentLogger,
      fetcher,
    });
    expect(await notifier.deliver()).toEqual({ sent: 2, failed: 0 });
    const texts = posted.map((p) => (JSON.parse(p.body) as { text: string }).text);
    expect(texts[0]).toMatch(/^\[HashDocket PERINGATAN\] Saldo relayer/);
    expect(texts[1]).toMatch(/^\[HashDocket INFO\] Saldo relayer .* kembali/);
  });
});
