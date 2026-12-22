import { isAddress, type Address, type Hex } from "viem";
import { z } from "zod";

const hexBytes = (bytes: number) =>
  z
    .string()
    .regex(new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`), `expected ${bytes}-byte hex`)
    .transform((s) => s.toLowerCase() as Hex);

export const Bytes16 = hexBytes(16);
export const Bytes32 = hexBytes(32);
export const Signature = hexBytes(65);
export const AddressSchema = z
  .string()
  .refine((s) => isAddress(s, { strict: false }), "invalid EVM address")
  .transform((s) => s.toLowerCase() as Address);

const Caip2Evm = z.string().regex(/^eip155:[1-9][0-9]{0,18}$/, "expected eip155:<chainId>");
const SafeUint = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);

export const ChainAnchorSchema = z.object({
  caip2: Caip2Evm,
  contract: AddressSchema,
  batchId: SafeUint.min(1),
  txHash: Bytes32.optional(),
  blockNumber: SafeUint.optional(),
});

export const RegistryLocationSchema = z.object({
  caip2: Caip2Evm,
  issuerRegistry: AddressSchema,
  revocationRegistry: AddressSchema,
});

export const ProofSchema = z.object({
  spec: z.string().regex(/^hashdocket-proof\/\d+\.\d+\.\d+$/),
  doc: z.object({
    docId: Bytes16,
    docHash: Bytes32,
    salt: Bytes32,
    meta: z.record(z.string(), z.unknown()),
  }),
  issuer: z.object({
    did: z.string().min(5).max(512).startsWith("did:"),
    batchSeq: SafeUint.min(1),
    leafCount: z.number().int().min(1).max(4_294_967_295),
    issuedAt: SafeUint,
    root: Bytes32,
    path: z.array(Bytes32).max(64),
    signer: AddressSchema,
    signature: Signature,
  }),
  anchor: z.object({
    superRoot: Bytes32,
    path: z.array(Bytes32).max(64),
    chains: z.array(ChainAnchorSchema).min(1).max(8),
  }),
  registries: z.array(RegistryLocationSchema).min(1).max(8),
});

export type Proof = z.infer<typeof ProofSchema>;
export type ChainAnchor = z.infer<typeof ChainAnchorSchema>;
export type RegistryLocation = z.infer<typeof RegistryLocationSchema>;

export function parseProof(input: unknown): Proof {
  const proof = ProofSchema.parse(input);
  const major = Number(proof.spec.split("/")[1]?.split(".")[0]);
  if (major !== 0) throw new RangeError(`unsupported proof spec major version: ${major}`);
  return proof;
}
