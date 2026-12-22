import type { Address, Hex } from "viem";
import {
  IssuerStatus,
  KeyStatus,
  type ChainReader,
  type RegistryLocation,
} from "@hashdocket/proof-format";

export type KeyGuardVerdict = "ok" | "issuer_inactive" | "key_inactive" | "chain_unavailable";

export type KeyGuard = (issuerId: Hex, signer: Address) => Promise<KeyGuardVerdict>;

export function chainKeyGuard(
  reader: ChainReader,
  registry: RegistryLocation,
  now: () => bigint,
): KeyGuard {
  return async (issuerId, signer) => {
    try {
      const [issuer, key] = await Promise.all([
        reader.getIssuerStatus(registry, issuerId),
        reader.getKeyStatus(registry, issuerId, signer, now()),
      ]);
      if (issuer !== IssuerStatus.Active) return "issuer_inactive";
      if (key !== KeyStatus.Active) return "key_inactive";
      return "ok";
    } catch {
      return "chain_unavailable";
    }
  };
}
