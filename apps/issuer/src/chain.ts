import {
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  http,
  type Address,
  type Chain,
  type Hex,
  type LocalAccount,
  type PublicClient,
  type WalletClient,
} from "viem";

export const anchorWriteAbi = [
  {
    type: "function",
    name: "anchor",
    stateMutability: "nonpayable",
    inputs: [
      { name: "superRoot", type: "bytes32" },
      { name: "statusListHash", type: "bytes32" },
    ],
    outputs: [{ name: "batchId", type: "uint64" }],
  },
  {
    type: "event",
    name: "Anchored",
    inputs: [
      { name: "batchId", type: "uint64", indexed: true },
      { name: "superRoot", type: "bytes32", indexed: true },
      { name: "statusListHash", type: "bytes32", indexed: false },
      { name: "timestamp", type: "uint64", indexed: false },
    ],
  },
] as const;

export const anchorReadAbi = [
  {
    type: "function",
    name: "batchIdOf",
    stateMutability: "view",
    inputs: [{ name: "superRoot", type: "bytes32" }],
    outputs: [{ name: "", type: "uint64" }],
  },
] as const;

export const revokeWriteAbi = [
  {
    type: "function",
    name: "revoke",
    stateMutability: "nonpayable",
    inputs: [
      { name: "issuerId", type: "bytes32" },
      { name: "leaf", type: "bytes32" },
      { name: "reason", type: "uint8" },
      { name: "signature", type: "bytes" },
    ],
    outputs: [],
  },
] as const;

export interface AnchorReceipt {
  readonly batchId: bigint;
  readonly blockNumber: bigint;
  readonly txHash: Hex;
}

export interface ChainWriter {
  readonly caip2: string;
  readonly anchorRegistry: Address;
  findAnchor(superRoot: Hex): Promise<AnchorReceipt | null>;
  submitAnchor(superRoot: Hex, statusListHash: Hex): Promise<Hex>;
  waitForAnchor(txHash: Hex, superRoot: Hex): Promise<AnchorReceipt | "reverted">;
  submitRevocation(issuerId: Hex, leaf: Hex, reason: number, signature: Hex): Promise<Hex>;
  waitForSuccess(txHash: Hex): Promise<boolean>;
}

export interface ViemChainWriterOptions {
  readonly rpcUrl: string;
  readonly chainId: number;
  readonly anchorRegistry: Address;
  readonly revocationRegistry: Address;
  readonly account: LocalAccount;
  readonly confirmations: number;
}

export class ViemChainWriter implements ChainWriter {
  readonly caip2: string;
  readonly anchorRegistry: Address;
  private readonly revocationRegistry: Address;
  private readonly publicClient: PublicClient;
  private readonly walletClient: WalletClient;
  private readonly chain: Chain;
  private readonly account: LocalAccount;
  private readonly confirmations: number;

  constructor(options: ViemChainWriterOptions) {
    this.caip2 = `eip155:${String(options.chainId)}`;
    this.anchorRegistry = options.anchorRegistry;
    this.revocationRegistry = options.revocationRegistry;
    this.account = options.account;
    this.confirmations = options.confirmations;
    this.chain = {
      id: options.chainId,
      name: this.caip2,
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [options.rpcUrl] } },
    };
    const transport = http(options.rpcUrl, { retryCount: 2, timeout: 20_000 });
    this.publicClient = createPublicClient({ chain: this.chain, transport });
    this.walletClient = createWalletClient({ chain: this.chain, transport, account: this.account });
  }

  async findAnchor(superRoot: Hex): Promise<AnchorReceipt | null> {
    const batchId = await this.publicClient.readContract({
      address: this.anchorRegistry,
      abi: anchorReadAbi,
      functionName: "batchIdOf",
      args: [superRoot],
    });
    if (batchId === 0n) return null;
    const logs = await this.publicClient.getContractEvents({
      address: this.anchorRegistry,
      abi: anchorWriteAbi,
      eventName: "Anchored",
      args: { batchId, superRoot },
      fromBlock: 0n,
      strict: true,
    });
    const log = logs[0];
    if (log === undefined) throw new Error("anchored root has no Anchored event");
    return { batchId, blockNumber: log.blockNumber, txHash: log.transactionHash };
  }

  async submitAnchor(superRoot: Hex, statusListHash: Hex): Promise<Hex> {
    const { request } = await this.publicClient.simulateContract({
      address: this.anchorRegistry,
      abi: anchorWriteAbi,
      functionName: "anchor",
      args: [superRoot, statusListHash],
      account: this.account,
    });
    return this.walletClient.writeContract(request);
  }

  async waitForAnchor(txHash: Hex, superRoot: Hex): Promise<AnchorReceipt | "reverted"> {
    const receipt = await this.publicClient.waitForTransactionReceipt({
      hash: txHash,
      confirmations: this.confirmations,
      timeout: 300_000,
    });
    if (receipt.status !== "success") return "reverted";
    for (const log of receipt.logs) {
      if (log.address.toLowerCase() !== this.anchorRegistry.toLowerCase()) continue;
      let event;
      try {
        event = decodeEventLog({ abi: anchorWriteAbi, data: log.data, topics: log.topics });
      } catch {
        continue;
      }
      if (event.args.superRoot.toLowerCase() === superRoot.toLowerCase()) {
        return { batchId: event.args.batchId, blockNumber: receipt.blockNumber, txHash };
      }
    }
    throw new Error("anchor transaction succeeded without an Anchored event for this root");
  }

  async submitRevocation(issuerId: Hex, leaf: Hex, reason: number, signature: Hex): Promise<Hex> {
    const { request } = await this.publicClient.simulateContract({
      address: this.revocationRegistry,
      abi: revokeWriteAbi,
      functionName: "revoke",
      args: [issuerId, leaf, reason, signature],
      account: this.account,
    });
    return this.walletClient.writeContract(request);
  }

  async waitForSuccess(txHash: Hex): Promise<boolean> {
    const receipt = await this.publicClient.waitForTransactionReceipt({
      hash: txHash,
      confirmations: this.confirmations,
      timeout: 300_000,
    });
    return receipt.status === "success";
  }
}
