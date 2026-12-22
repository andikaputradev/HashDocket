import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  createPublicClient,
  createWalletClient,
  http,
  parseAbi,
  parseEther,
  toHex,
  type Address,
  type Chain,
  type Hex,
} from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { ViemChainReader, issuerIdFromDid } from "@hashdocket/proof-format";
import { accountFromSigner } from "../src/accounts.js";
import { chainKeyGuard } from "../src/key-guard.js";
import { ViemKeyRegistry } from "../src/key-registry.js";
import { KeyWatcher, rejectPendingKey } from "../src/key-watch.js";
import { generateApiKey, hashApiKey, randomBytes32 } from "../src/keys.js";
import { SignerFactory } from "../src/signer-factory.js";
import { LocalKeySigner } from "../src/signers.js";
import { StaffStore } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { createTestDb, type TestDb } from "./db.js";
import { silentLogger } from "./fakes.js";

const dbUrl = process.env.TEST_DATABASE_URL;
const rpcUrl = process.env.ANVIL_RPC_URL;
const artifactPath = resolve(
  import.meta.dirname,
  "../../../contracts/out/IssuerRegistry.sol/IssuerRegistry.json",
);
const DELAY = 3600n;

const abi = parseAbi([
  "constructor(uint48 adminDelay, address admin, address governor, address guardian, uint64 keyActivationDelay)",
  "function registerIssuer(bytes32 issuerId, bytes32 kybHash)",
  "function addKey(bytes32 issuerId, address signer)",
  "function keyActivationDelay() view returns (uint64)",
]);

describe.skipIf(dbUrl === undefined || rpcUrl === undefined)(
  "key activation delay on a local chain",
  () => {
    let db: TestDb;
    let store: IssuanceStore;
    let staff: StaffStore;
    let registryAddress: Address;
    const did = `did:web:delay-${randomBytes32().slice(2, 14)}.example`;
    const issuerId = issuerIdFromDid(did);
    const issuerKey = randomBytes32();
    const rogue = privateKeyToAddress(randomBytes32());
    const relayerKey = randomBytes32();
    const signers = new SignerFactory({ nodeEnv: "test", env: { HD_DELAY_KEY: issuerKey } });
    const chain: Chain = {
      id: 31337,
      name: "anvil",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl ?? ""] } },
    };
    const publicClient = createPublicClient({ chain, transport: http(rpcUrl) });
    const wallet = createWalletClient({ chain, transport: http(rpcUrl) });
    let governor: Address;
    let registry: ViemKeyRegistry;
    let snapshot: Hex;

    let chainTime = 0n;
    const chainNow = () => chainTime;

    async function syncTime(): Promise<void> {
      chainTime = (await publicClient.getBlock()).timestamp;
    }

    async function advance(seconds: bigint): Promise<void> {
      await publicClient.request({
        method: "evm_increaseTime" as never,
        params: [toHex(seconds)] as never,
      });
      await publicClient.request({ method: "evm_mine" as never, params: [] as never });
      await syncTime();
    }

    async function send(functionName: "registerIssuer" | "addKey", args: readonly [Hex, Hex]) {
      const hash = await wallet.writeContract({
        account: governor,
        chain,
        address: registryAddress,
        abi,
        functionName,
        args,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      expect(receipt.status).toBe("success");
      await syncTime();
    }

    beforeAll(async () => {
      if (!existsSync(artifactPath)) throw new Error(`run forge build first: ${artifactPath}`);
      snapshot = await publicClient.request({
        method: "evm_snapshot" as never,
        params: [] as never,
      });
      const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as {
        bytecode: { object: Hex };
      };
      const accounts = await wallet.getAddresses();
      const [admin, gov, guardian] = accounts;
      if (admin === undefined || gov === undefined || guardian === undefined) {
        throw new Error("anvil must expose unlocked accounts");
      }
      governor = gov;
      const deployHash = await wallet.deployContract({
        account: admin,
        chain,
        abi,
        bytecode: artifact.bytecode.object,
        args: [0, admin, governor, guardian, DELAY],
      });
      const deployed = await publicClient.waitForTransactionReceipt({ hash: deployHash });
      if (deployed.contractAddress == null) throw new Error("registry not deployed");
      registryAddress = deployed.contractAddress;

      const relayer = await accountFromSigner(new LocalKeySigner(relayerKey, "test"));
      await publicClient.request({
        method: "anvil_setBalance" as never,
        params: [relayer.address, toHex(parseEther("1"))] as never,
      });
      registry = new ViemKeyRegistry({
        rpcUrl: rpcUrl ?? "",
        chainId: 31337,
        issuerRegistry: registryAddress,
        confirmations: 1,
        account: relayer,
      });

      db = await createTestDb(dbUrl ?? "");
      store = new IssuanceStore(db.pool);
      staff = new StaffStore(db.pool);
      await store.createIssuer({
        issuerId,
        did,
        displayName: "Delay",
        signerKind: "local-dev",
        signerRef: "HD_DELAY_KEY",
        apiKeyHash: hashApiKey(generateApiKey()),
      });
      await send("registerIssuer", [issuerId, randomBytes32()]);
    });

    afterAll(async () => {
      await publicClient.request({ method: "evm_revert" as never, params: [snapshot] as never });
      await db.close();
    });

    it("keeps new keys inactive for the delay and lets the issuer reject a rogue one", async () => {
      expect(
        await publicClient.readContract({
          address: registryAddress,
          abi,
          functionName: "keyActivationDelay",
        }),
      ).toBe(DELAY);
      const caip2 = "eip155:31337";
      const guard = chainKeyGuard(
        new ViemChainReader({ endpoints: { [caip2]: [rpcUrl ?? ""] }, minAgreement: 1 }),
        { caip2, issuerRegistry: registryAddress, revocationRegistry: registryAddress },
        chainNow,
      );
      const watcher = new KeyWatcher({ store, staff, signers, registry, log: silentLogger });
      expect(await watcher.scan()).toBeNull();

      const issuerAddress = privateKeyToAddress(issuerKey);
      await send("addKey", [issuerId, issuerAddress]);
      expect(await guard(issuerId, issuerAddress)).toBe("key_inactive");
      await advance(DELAY);
      expect(await guard(issuerId, issuerAddress)).toBe("ok");

      await send("addKey", [issuerId, rogue]);
      const watched = await watcher.scan();
      expect(watched).toMatchObject({ events: 2, unexpected: 1 });

      const issuer = await store.issuerById(issuerId);
      if (issuer === null) throw new Error("issuer missing");
      const outcome = await rejectPendingKey(
        { store, staff, signers, registry, now: chainNow },
        issuer,
        rogue,
        { kind: "cli" },
      );
      expect(outcome.kind).toBe("rejected");
      const key = await registry.keyOf(issuerId, rogue);
      expect(key.compromisedAt).toBe(key.validFrom);

      await advance(DELAY * 2n);
      expect(await guard(issuerId, rogue)).toBe("key_inactive");
      expect(await guard(issuerId, issuerAddress)).toBe("ok");

      const { rows } = await staff.auditChain(issuerId);
      expect(rows.map((r) => (JSON.parse(r.payload) as { action: string }).action)).toEqual([
        "issuer.key_added_on_chain",
        "issuer.unexpected_key_added",
        "issuer.key_rejected",
      ]);
    });
  },
);
