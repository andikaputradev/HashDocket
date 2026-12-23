import { createPublicClient, http, type Address, type Hex, type PublicClient } from "viem";
import type {
  AnchorRecord,
  ChainReader,
  IssuerStatus,
  KeyStatus,
  RevocationRecord,
} from "./verify.js";
import type { ChainAnchor, RegistryLocation } from "./schema.js";

export const anchorRegistryAbi = [
  {
    type: "function",
    name: "anchorOf",
    stateMutability: "view",
    inputs: [{ name: "batchId", type: "uint64" }],
    outputs: [
      {
        name: "a",
        type: "tuple",
        components: [
          { name: "superRoot", type: "bytes32" },
          { name: "statusListHash", type: "bytes32" },
          { name: "timestamp", type: "uint64" },
          { name: "blockNumber", type: "uint64" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "batchCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint64" }],
  },
] as const;

export const issuerRegistryAbi = [
  {
    type: "function",
    name: "keyStatusAt",
    stateMutability: "view",
    inputs: [
      { name: "issuerId", type: "bytes32" },
      { name: "signer", type: "address" },
      { name: "timestamp", type: "uint64" },
    ],
    outputs: [{ name: "", type: "uint8" }],
  },
  {
    type: "function",
    name: "issuerOf",
    stateMutability: "view",
    inputs: [{ name: "issuerId", type: "bytes32" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "status", type: "uint8" },
          { name: "registeredAt", type: "uint64" },
          { name: "kybHash", type: "bytes32" },
        ],
      },
    ],
  },
] as const;

export const revocationRegistryAbi = [
  {
    type: "function",
    name: "revocationOf",
    stateMutability: "view",
    inputs: [
      { name: "issuerId", type: "bytes32" },
      { name: "leaf", type: "bytes32" },
    ],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "reason", type: "uint8" },
          { name: "revokedAt", type: "uint64" },
          { name: "revoker", type: "address" },
        ],
      },
    ],
  },
] as const;

export type RpcEndpoints = Readonly<Record<string, readonly string[]>>;

export interface ViemReaderOptions {
  readonly endpoints: RpcEndpoints;
  readonly minAgreement?: number;
  readonly timeoutMs?: number;
}

export class QuorumError extends Error {
  override readonly name = "QuorumError";
}

function chainIdOf(caip2: string): number {
  const id = Number(caip2.slice("eip155:".length));
  if (!Number.isSafeInteger(id) || id <= 0) throw new RangeError(`invalid CAIP-2 id: ${caip2}`);
  return id;
}

export class ViemChainReader implements ChainReader {
  private readonly clients = new Map<string, PublicClient[]>();
  private readonly minAgreement: number;

  constructor(options: ViemReaderOptions) {
    this.minAgreement = options.minAgreement ?? 2;
    if (this.minAgreement < 1) throw new RangeError("minAgreement must be at least 1");
    for (const [caip2, urls] of Object.entries(options.endpoints)) {
      chainIdOf(caip2);
      if (urls.length < this.minAgreement) {
        throw new RangeError(`${caip2} needs at least ${this.minAgreement} RPC endpoints`);
      }
      this.clients.set(
        caip2,
        urls.map((url) =>
          createPublicClient({ transport: http(url, { timeout: options.timeoutMs ?? 8_000 }) }),
        ),
      );
    }
  }

  private async quorum<T>(caip2: string, read: (c: PublicClient) => Promise<T>): Promise<T> {
    const clients = this.clients.get(caip2);
    if (clients === undefined) throw new QuorumError(`no RPC endpoints configured for ${caip2}`);
    const settled = await Promise.allSettled(clients.map(read));
    const values = settled.flatMap((s) => (s.status === "fulfilled" ? [s.value] : []));
    if (values.length < this.minAgreement) {
      throw new QuorumError(`only ${values.length} of ${clients.length} RPC endpoints answered`);
    }
    const key = (v: T) =>
      JSON.stringify(v, (_, x: unknown) => (typeof x === "bigint" ? `${x}n` : x));
    const first = values[0] as T;
    if (!values.every((v) => key(v) === key(first))) {
      throw new QuorumError(`RPC endpoints for ${caip2} disagree`);
    }
    return first;
  }

  async getAnchor(anchor: ChainAnchor): Promise<AnchorRecord | null> {
    return this.quorum(anchor.caip2, async (client) => {
      const count = await client.readContract({
        address: anchor.contract,
        abi: anchorRegistryAbi,
        functionName: "batchCount",
      });
      if (BigInt(anchor.batchId) > count) return null;
      const a = await client.readContract({
        address: anchor.contract,
        abi: anchorRegistryAbi,
        functionName: "anchorOf",
        args: [BigInt(anchor.batchId)],
      });
      return { superRoot: a.superRoot, timestamp: a.timestamp };
    });
  }

  async getIssuerStatus(registry: RegistryLocation, issuerId: Hex): Promise<IssuerStatus> {
    return this.quorum(registry.caip2, async (client) => {
      const issuer = await client.readContract({
        address: registry.issuerRegistry,
        abi: issuerRegistryAbi,
        functionName: "issuerOf",
        args: [issuerId],
      });
      return toEnum(issuer.status, 3) as IssuerStatus;
    });
  }

  async getKeyStatus(
    registry: RegistryLocation,
    issuerId: Hex,
    signer: Address,
    at: bigint,
  ): Promise<KeyStatus> {
    return this.quorum(registry.caip2, async (client) => {
      const status = await client.readContract({
        address: registry.issuerRegistry,
        abi: issuerRegistryAbi,
        functionName: "keyStatusAt",
        args: [issuerId, signer, at],
      });
      return toEnum(status, 3) as KeyStatus;
    });
  }

  async getRevocation(
    registry: RegistryLocation,
    issuerId: Hex,
    leaf: Hex,
  ): Promise<RevocationRecord | null> {
    return this.quorum(registry.caip2, async (client) => {
      const r = await client.readContract({
        address: registry.revocationRegistry,
        abi: revocationRegistryAbi,
        functionName: "revocationOf",
        args: [issuerId, leaf],
      });
      return r.revokedAt === 0n
        ? null
        : { reason: r.reason, revokedAt: r.revokedAt, revoker: r.revoker };
    });
  }
}

function toEnum(value: number, max: number): number {
  if (!Number.isInteger(value) || value < 0 || value > max) {
    throw new RangeError(`unexpected enum value ${value}`);
  }
  return value;
}
