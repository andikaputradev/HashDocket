import {
  createPublicClient,
  createWalletClient,
  http,
  type Address,
  type Chain,
  type Hex,
  type LocalAccount,
  type PublicClient,
  type WalletClient,
} from "viem";

export const keyRegistryAbi = [
  {
    type: "event",
    name: "KeyAdded",
    inputs: [
      { name: "issuerId", type: "bytes32", indexed: true },
      { name: "signer", type: "address", indexed: true },
      { name: "validFrom", type: "uint64", indexed: false },
    ],
  },
  {
    type: "function",
    name: "keyOf",
    stateMutability: "view",
    inputs: [
      { name: "issuerId", type: "bytes32" },
      { name: "signer", type: "address" },
    ],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "validFrom", type: "uint64" },
          { name: "validUntil", type: "uint64" },
          { name: "compromisedAt", type: "uint64" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "rejectPendingKey",
    stateMutability: "nonpayable",
    inputs: [
      { name: "issuerId", type: "bytes32" },
      { name: "signer", type: "address" },
      { name: "signature", type: "bytes" },
    ],
    outputs: [],
  },
] as const;

export interface KeyAddedEvent {
  readonly issuerId: Hex;
  readonly signer: Address;
  readonly validFrom: bigint;
  readonly blockNumber: bigint;
  readonly txHash: Hex;
}

export interface OnChainKey {
  readonly validFrom: bigint;
  readonly validUntil: bigint;
  readonly compromisedAt: bigint;
}

export interface KeyRegistry {
  readonly caip2: string;
  readonly address: Address;
  latestBlock(): Promise<bigint>;
  keyAddedEvents(fromBlock: bigint, toBlock: bigint): Promise<KeyAddedEvent[]>;
  keyOf(issuerId: Hex, signer: Address): Promise<OnChainKey>;
  submitRejection(issuerId: Hex, signer: Address, signature: Hex): Promise<Hex>;
  waitForSuccess(txHash: Hex): Promise<boolean>;
}

export interface ViemKeyRegistryOptions {
  readonly rpcUrl: string;
  readonly chainId: number;
  readonly issuerRegistry: Address;
  readonly confirmations: number;
  readonly account?: LocalAccount;
}

export class ViemKeyRegistry implements KeyRegistry {
  readonly caip2: string;
  readonly address: Address;
  private readonly publicClient: PublicClient;
  private readonly walletClient: WalletClient | null;
  private readonly account: LocalAccount | null;
  private readonly confirmations: number;

  constructor(options: ViemKeyRegistryOptions) {
    this.caip2 = `eip155:${String(options.chainId)}`;
    this.address = options.issuerRegistry;
    this.confirmations = options.confirmations;
    const chain: Chain = {
      id: options.chainId,
      name: this.caip2,
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [options.rpcUrl] } },
    };
    const transport = http(options.rpcUrl, { retryCount: 2, timeout: 20_000 });
    this.publicClient = createPublicClient({ chain, transport });
    this.account = options.account ?? null;
    this.walletClient =
      options.account === undefined
        ? null
        : createWalletClient({ chain, transport, account: options.account });
  }

  latestBlock(): Promise<bigint> {
    return this.publicClient.getBlockNumber({ cacheTime: 0 });
  }

  async keyAddedEvents(fromBlock: bigint, toBlock: bigint): Promise<KeyAddedEvent[]> {
    const logs = await this.publicClient.getContractEvents({
      address: this.address,
      abi: keyRegistryAbi,
      eventName: "KeyAdded",
      fromBlock,
      toBlock,
      strict: true,
    });
    return logs.map((log) => ({
      issuerId: log.args.issuerId,
      signer: log.args.signer,
      validFrom: log.args.validFrom,
      blockNumber: log.blockNumber,
      txHash: log.transactionHash,
    }));
  }

  async keyOf(issuerId: Hex, signer: Address): Promise<OnChainKey> {
    const key = await this.publicClient.readContract({
      address: this.address,
      abi: keyRegistryAbi,
      functionName: "keyOf",
      args: [issuerId, signer],
    });
    return {
      validFrom: key.validFrom,
      validUntil: key.validUntil,
      compromisedAt: key.compromisedAt,
    };
  }

  async submitRejection(issuerId: Hex, signer: Address, signature: Hex): Promise<Hex> {
    if (this.walletClient === null || this.account === null) {
      throw new Error("a relayer account is required to submit a key rejection");
    }
    const { request } = await this.publicClient.simulateContract({
      address: this.address,
      abi: keyRegistryAbi,
      functionName: "rejectPendingKey",
      args: [issuerId, signer, signature],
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
