import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import {
  createPublicClient,
  createWalletClient,
  http,
  keccak256,
  parseAbi,
  parseEther,
  toHex,
  type Address,
  type Chain,
  type Hex,
} from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { ViemChainReader, issuerIdFromDid, verifyDocument } from "@hashdocket/proof-format";
import { accountFromSigner } from "../src/accounts.js";
import { buildIssuerApp } from "../src/app.js";
import { ViemChainWriter } from "../src/chain.js";
import { generateApiKey, hashApiKey, randomBytes32 } from "../src/keys.js";
import { IssuancePipeline } from "../src/pipeline.js";
import { Revoker } from "../src/revoker.js";
import { SignerFactory } from "../src/signer-factory.js";
import { LocalKeySigner } from "../src/signers.js";
import { StaffStore } from "../src/staff-store.js";
import { IssuanceStore } from "../src/store.js";
import { TEST_AUTH, createTestDb, type TestDb } from "./db.js";
import { silentLogger } from "./fakes.js";

const dbUrl = process.env.TEST_DATABASE_URL;
const rpcUrl = process.env.ANVIL_RPC_URL;
const deploymentPath =
  process.env.HASHDOCKET_DEPLOYMENT ??
  resolve(import.meta.dirname, "../../../contracts/deployments/31337.json");

interface Deployment {
  admin: Address;
  governor: Address;
  issuerRegistry: Address;
  anchorRegistry: Address;
  revocationRegistry: Address;
}

const registryAbi = parseAbi([
  "function registerIssuer(bytes32 issuerId, bytes32 kybHash)",
  "function addKey(bytes32 issuerId, address signer)",
  "function grantRole(bytes32 role, address account)",
  "function RELAYER_ROLE() view returns (bytes32)",
]);

describe.skipIf(dbUrl === undefined || rpcUrl === undefined)("end to end on a local chain", () => {
  let db: TestDb;
  let app: FastifyInstance;
  let pipeline: IssuancePipeline;
  let reader: ViemChainReader;
  const apiKey = generateApiKey();
  const did = `did:web:e2e-${randomBytes32().slice(2, 14)}.example`;
  const issuerKey = randomBytes32();
  const relayerKey = randomBytes32();
  const docs: { docId: string; hash: Hex }[] = [];
  const auth = { authorization: `Bearer ${apiKey}` };

  beforeAll(async () => {
    const deployment = JSON.parse(readFileSync(deploymentPath, "utf8")) as Deployment;
    const chain: Chain = {
      id: 31337,
      name: "anvil",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl ?? ""] } },
    };
    const transport = http(rpcUrl);
    const publicClient = createPublicClient({ chain, transport });
    const wallet = createWalletClient({ chain, transport });

    const relayerAccount = await accountFromSigner(new LocalKeySigner(relayerKey, "test"));
    await publicClient.request({
      method: "anvil_setBalance" as never,
      params: [relayerAccount.address, toHex(parseEther("10"))] as never,
    });
    const relayerRole = await publicClient.readContract({
      address: deployment.anchorRegistry,
      abi: registryAbi,
      functionName: "RELAYER_ROLE",
    });
    const issuerId = issuerIdFromDid(did);
    for (const call of [
      {
        account: deployment.admin,
        address: deployment.anchorRegistry,
        fn: "grantRole" as const,
        args: [relayerRole, relayerAccount.address] as const,
      },
      {
        account: deployment.governor,
        address: deployment.issuerRegistry,
        fn: "registerIssuer" as const,
        args: [issuerId, randomBytes32()] as const,
      },
      {
        account: deployment.governor,
        address: deployment.issuerRegistry,
        fn: "addKey" as const,
        args: [issuerId, privateKeyToAddress(issuerKey)] as const,
      },
    ]) {
      const hash = await wallet.writeContract({
        account: call.account,
        chain,
        address: call.address,
        abi: registryAbi,
        functionName: call.fn,
        args: call.args,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      expect(receipt.status).toBe("success");
    }

    db = await createTestDb(dbUrl ?? "");
    const store = new IssuanceStore(db.pool);
    await store.createIssuer({
      issuerId,
      did,
      displayName: "Lembaga Uji",
      signerKind: "local-dev",
      signerRef: "HD_E2E_ISSUER_KEY",
      apiKeyHash: hashApiKey(apiKey),
    });
    const signers = new SignerFactory({ nodeEnv: "test", env: { HD_E2E_ISSUER_KEY: issuerKey } });
    const writer = new ViemChainWriter({
      rpcUrl: rpcUrl ?? "",
      chainId: 31337,
      anchorRegistry: deployment.anchorRegistry,
      revocationRegistry: deployment.revocationRegistry,
      account: relayerAccount,
      confirmations: 1,
    });
    app = await buildIssuerApp({
      config: {
        NODE_ENV: "test",
        LOG_LEVEL: "silent",
        RATE_LIMIT_MAX: 1000,
        TRUST_PROXY: false,
        VERIFY_BASE_URL: "https://verify.example",
        ALLOWED_ORIGINS: [],
      },
      auth: TEST_AUTH,
      store,
      staff: new StaffStore(db.pool),
      revoker: new Revoker(store, new StaffStore(db.pool), signers, writer),
    });
    pipeline = new IssuancePipeline({
      store,
      signers,
      chain: writer,
      registries: [
        {
          caip2: "eip155:31337",
          issuerRegistry: deployment.issuerRegistry,
          revocationRegistry: deployment.revocationRegistry,
        },
      ],
      batchWindowSeconds: 0,
      batchMaxDocuments: 1000,
      now: () => BigInt(Math.floor(Date.now() / 1000)),
      log: silentLogger,
    });
    reader = new ViemChainReader({
      endpoints: { "eip155:31337": [rpcUrl ?? ""] },
      minAgreement: 1,
    });
  });

  afterAll(async () => {
    await app.close();
    await db.close();
  });

  it("issues, anchors and verifies documents against the deployed contracts", async () => {
    for (let i = 0; i < 3; i++) {
      const res = await app.inject({ method: "POST", url: "/v0/documents", headers: auth });
      const { docId } = res.json<{ docId: string }>();
      const hash = keccak256(toHex(`${did}-${String(i)}`));
      const put = await app.inject({
        method: "PUT",
        url: `/v0/documents/${docId}`,
        headers: auth,
        payload: { docHash: hash, meta: { docType: "sertifikat", issuedOn: "2026-12-22" } },
      });
      expect(put.statusCode).toBe(202);
      docs.push({ docId, hash });
    }
    const result = await pipeline.runOnce();
    expect(result).toEqual({ sealed: 1, built: true, confirmed: 1 });

    for (const d of docs) {
      const res = await app.inject({
        method: "GET",
        url: `/v0/documents/${d.docId}`,
        headers: auth,
      });
      const body = res.json<{ status: string; proof: unknown }>();
      expect(body.status).toBe("anchored");
      const verdict = await verifyDocument({ proof: body.proof, fileHash: d.hash }, reader);
      expect(verdict.code).toBe("ANCHOR_VALID");
      const absent = await verifyDocument(
        { proof: body.proof, fileHash: d.hash, signatureCheck: "absent" },
        reader,
      );
      expect(absent.code).toBe("VALID_UNSIGNED");
    }

    const first = docs[0];
    if (first === undefined) throw new Error("no document");
    const res = await app.inject({
      method: "GET",
      url: `/v0/documents/${first.docId}`,
      headers: auth,
    });
    const tampered = await verifyDocument(
      { proof: res.json<{ proof: unknown }>().proof, fileHash: keccak256(toHex("tampered")) },
      reader,
    );
    expect(tampered.code).toBe("MODIFIED");
  });

  it("revokes a document on chain so verification reports it", async () => {
    const target = docs[1];
    if (target === undefined) throw new Error("no document");
    const revoke = await app.inject({
      method: "POST",
      url: `/v0/documents/${target.docId}/revoke`,
      headers: auth,
      payload: { reason: 3 },
    });
    expect(revoke.statusCode).toBe(200);
    const res = await app.inject({
      method: "GET",
      url: `/v0/documents/${target.docId}`,
      headers: auth,
    });
    const body = res.json<{ status: string; proof: unknown }>();
    expect(body.status).toBe("revoked");
    const verdict = await verifyDocument({ proof: body.proof, fileHash: target.hash }, reader);
    expect(verdict.code).toBe("REVOKED");
    expect(verdict.revocation?.reason).toBe(3);

    const other = docs[2];
    if (other === undefined) throw new Error("no document");
    const otherRes = await app.inject({
      method: "GET",
      url: `/v0/documents/${other.docId}`,
      headers: auth,
    });
    const stillValid = await verifyDocument(
      { proof: otherRes.json<{ proof: unknown }>().proof, fileHash: other.hash },
      reader,
    );
    expect(stillValid.code).toBe("ANCHOR_VALID");
  });
});
