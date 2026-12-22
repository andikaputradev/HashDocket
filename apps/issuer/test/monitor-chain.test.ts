import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  keccak256,
  parseAbi,
  parseEther,
  stringToBytes,
  toHex,
  type Abi,
  type Address,
  type Chain,
  type EncodeFunctionDataParameters,
  type Hex,
  type PublicClient,
  type WalletClient,
} from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { randomBytes32 } from "../src/keys.js";
import { ContractMonitor, ViemMonitorChain } from "../src/monitor.js";
import { MonitorStore } from "../src/monitor-store.js";
import { WebhookNotifier, signWebhook } from "../src/notifier.js";
import { createTestDb, type TestDb } from "./db.js";
import { silentLogger } from "./fakes.js";

const dbUrl = process.env.TEST_DATABASE_URL;
const rpcUrl = process.env.ANVIL_RPC_URL;
const SECRET = "chain-monitor-secret-0123456789abcdef";

function artifact(name: string): { abi: Abi; bytecode: Hex } {
  const path = resolve(import.meta.dirname, `../../../contracts/out/${name}.sol/${name}.json`);
  if (!existsSync(path)) throw new Error(`run forge build first: ${path}`);
  const json = JSON.parse(readFileSync(path, "utf8")) as { abi: Abi; bytecode: { object: Hex } };
  return { abi: json.abi, bytecode: json.bytecode.object };
}

const calls = parseAbi([
  "function grantRole(bytes32 role, address account)",
  "function pause()",
  "function anchor(bytes32 superRoot, bytes32 statusListHash) returns (uint64)",
  "function registerIssuer(bytes32 issuerId, bytes32 kybHash)",
  "function addKey(bytes32 issuerId, address signer)",
  "function markCompromised(bytes32 issuerId, address signer, uint64 since)",
]);

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((ok) => {
    const parts: Buffer[] = [];
    req.on("data", (c: Buffer) => parts.push(c));
    req.on("end", () => {
      ok(Buffer.concat(parts).toString("utf8"));
    });
  });
}

describe.skipIf(dbUrl === undefined || rpcUrl === undefined)(
  "contract monitor against freshly deployed registries",
  () => {
    let db: TestDb;
    let server: Server;
    let hookUrl: string;
    const received: { headers: IncomingMessage["headers"]; body: string }[] = [];
    let publicClient: PublicClient;
    let wallet: WalletClient;
    let admin: Address;
    let governor: Address;
    let guardian: Address;
    const relayer = privateKeyToAddress(randomBytes32());
    const contracts = {} as Record<
      "IssuerRegistry" | "AnchorRegistry" | "RevocationRegistry",
      Address
    >;
    const chain: Chain = {
      id: 31337,
      name: "anvil",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl ?? ""] } },
    };

    async function deploy(name: string, args: readonly unknown[]): Promise<Address> {
      const { abi, bytecode } = artifact(name);
      const hash = await wallet.deployContract({ account: admin, chain, abi, bytecode, args });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      if (receipt.contractAddress == null) throw new Error(`${name} not deployed`);
      return receipt.contractAddress;
    }

    async function send(
      account: Address,
      address: Address,
      functionName: (typeof calls)[number]["name"],
      args: readonly unknown[],
    ): Promise<void> {
      const data = encodeFunctionData({
        abi: calls,
        functionName,
        args,
      } as unknown as EncodeFunctionDataParameters<typeof calls>);
      const hash = await wallet.sendTransaction({ account, chain, to: address, data });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      expect(receipt.status).toBe("success");
    }

    beforeAll(async () => {
      publicClient = createPublicClient({ chain, transport: http(rpcUrl) });
      wallet = createWalletClient({ chain, transport: http(rpcUrl) });
      const [a, g, gu] = await wallet.getAddresses();
      if (a === undefined || g === undefined || gu === undefined) {
        throw new Error("anvil must expose unlocked accounts");
      }
      admin = a;
      governor = g;
      guardian = gu;
      contracts.IssuerRegistry = await deploy("IssuerRegistry", [0, admin, governor, guardian, 0n]);
      contracts.AnchorRegistry = await deploy("AnchorRegistry", [0, admin, admin, guardian]);
      contracts.RevocationRegistry = await deploy("RevocationRegistry", [
        0,
        admin,
        guardian,
        contracts.IssuerRegistry,
      ]);
      await publicClient.request({
        method: "anvil_setBalance" as never,
        params: [relayer, toHex(parseEther("1"))] as never,
      });
      server = createServer((req, res) => {
        void readBody(req).then((body) => {
          received.push({ headers: req.headers, body });
          res.writeHead(204).end();
        });
      });
      await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
      hookUrl = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/hook`;
      db = await createTestDb(dbUrl ?? "");
    });

    afterAll(async () => {
      await new Promise<void>((ok) =>
        server.close(() => {
          ok();
        }),
      );
      await db.close();
    });

    it("alerts on role changes, pauses, unknown anchors and key compromise", async () => {
      const store = new MonitorStore(db.pool);
      const monitor = new ContractMonitor({
        store,
        chain: new ViemMonitorChain({ rpcUrl: rpcUrl ?? "", chainId: 31337 }),
        contracts,
        relayer,
        minRelayerBalanceWei: parseEther("0.5"),
        minSeverity: "warning",
        lagBlocks: 0n,
        log: silentLogger,
      });
      expect(await monitor.scan()).toBeNull();

      const issuerId = keccak256(stringToBytes("did:web:monitor.example"));
      const signer = privateKeyToAddress(randomBytes32());
      await send(admin, contracts.AnchorRegistry, "grantRole", [
        keccak256(stringToBytes("RELAYER_ROLE")),
        relayer,
      ]);
      await send(admin, contracts.AnchorRegistry, "anchor", [randomBytes32(), randomBytes32()]);
      await send(guardian, contracts.AnchorRegistry, "pause", []);
      await send(governor, contracts.IssuerRegistry, "registerIssuer", [issuerId, randomBytes32()]);
      await send(governor, contracts.IssuerRegistry, "addKey", [issuerId, signer]);
      const now = (await publicClient.getBlock()).timestamp;
      await send(guardian, contracts.IssuerRegistry, "markCompromised", [issuerId, signer, now]);

      const scanned = await monitor.scan();
      expect(scanned?.events).toBe(6);
      const { rows } = await db.pool.query<{
        event: string;
        severity: string;
        contract_name: string;
      }>(
        "SELECT event, severity, contract_name FROM monitor_events ORDER BY block_number, log_index",
      );
      expect(rows).toEqual([
        { event: "RoleGranted", severity: "critical", contract_name: "AnchorRegistry" },
        { event: "Anchored", severity: "critical", contract_name: "AnchorRegistry" },
        { event: "Paused", severity: "critical", contract_name: "AnchorRegistry" },
        { event: "IssuerRegistered", severity: "info", contract_name: "IssuerRegistry" },
        { event: "KeyAdded", severity: "warning", contract_name: "IssuerRegistry" },
        { event: "KeyCompromised", severity: "critical", contract_name: "IssuerRegistry" },
      ]);

      await publicClient.request({
        method: "anvil_setBalance" as never,
        params: [relayer, toHex(parseEther("0.1"))] as never,
      });
      expect(await monitor.checkRelayerBalance()).toBe("low");

      const notifier = new WebhookNotifier({
        store,
        url: hookUrl,
        secret: SECRET,
        format: "json",
        log: silentLogger,
      });
      expect(await notifier.deliver()).toEqual({ sent: 6, failed: 0 });
      expect(received).toHaveLength(6);
      for (const r of received) {
        const ts = String(r.headers["x-hashdocket-timestamp"]);
        expect(r.headers["x-hashdocket-signature"]).toBe(signWebhook(SECRET, ts, r.body));
      }
      const events = received.map((r) => (JSON.parse(r.body) as { event: string }).event);
      expect(events).toEqual([
        "RoleGranted",
        "Anchored",
        "Paused",
        "KeyAdded",
        "KeyCompromised",
        "RelayerBalanceLow",
      ]);
    }, 30_000);
  },
);
