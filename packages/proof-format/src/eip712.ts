import { hashTypedData, recoverTypedDataAddress, type Address, type Hex } from "viem";
import {
  EIP712_DOMAIN,
  ISSUER_BATCH_TYPES,
  KEY_REJECTION_TYPES,
  REVOCATION_TYPES,
} from "./constants.js";

export interface IssuerBatchMessage {
  readonly issuerId: Hex;
  readonly issuerRoot: Hex;
  readonly batchSeq: bigint;
  readonly leafCount: number;
  readonly issuedAt: bigint;
}

export interface RevocationMessage {
  readonly issuerId: Hex;
  readonly leaf: Hex;
  readonly reason: number;
}

export interface KeyRejectionMessage {
  readonly issuerId: Hex;
  readonly signer: Address;
  readonly validFrom: bigint;
}

export function issuerBatchTypedData(message: IssuerBatchMessage) {
  return {
    domain: EIP712_DOMAIN,
    types: ISSUER_BATCH_TYPES,
    primaryType: "IssuerBatch",
    message,
  } as const;
}

export function revocationTypedData(message: RevocationMessage) {
  return {
    domain: EIP712_DOMAIN,
    types: REVOCATION_TYPES,
    primaryType: "Revocation",
    message,
  } as const;
}

export function issuerBatchDigest(message: IssuerBatchMessage): Hex {
  return hashTypedData(issuerBatchTypedData(message));
}

export function revocationDigest(message: RevocationMessage): Hex {
  return hashTypedData(revocationTypedData(message));
}

export function keyRejectionTypedData(message: KeyRejectionMessage) {
  return {
    domain: EIP712_DOMAIN,
    types: KEY_REJECTION_TYPES,
    primaryType: "KeyRejection",
    message,
  } as const;
}

export function keyRejectionDigest(message: KeyRejectionMessage): Hex {
  return hashTypedData(keyRejectionTypedData(message));
}

export async function recoverIssuerBatchSigner(
  message: IssuerBatchMessage,
  signature: Hex,
): Promise<Address> {
  return recoverTypedDataAddress({ ...issuerBatchTypedData(message), signature });
}
