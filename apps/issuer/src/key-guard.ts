import type { Address, Hex } from "viem";
import {
  IssuerStatus,
  KeyStatus,
  type ChainReader,
  type RegistryLocation,
} from "@hashdocket/proof-format";

export type KeyGuardVerdict =
  "ok" | "issuer_inactive" | "key_inactive" | "key_expiring" | "chain_unavailable";

export type KeyGuard = (issuerId: Hex, signer: Address) => Promise<KeyGuardVerdict>;

export function chainKeyGuard(
  reader: ChainReader,
  registry: RegistryLocation,
  now: () => bigint,
  marginSeconds = 0n,
): KeyGuard {
  return async (issuerId, signer) => {
    try {
      const at = now();
      const [issuer, key, later] = await Promise.all([
        reader.getIssuerStatus(registry, issuerId),
        reader.getKeyStatus(registry, issuerId, signer, at),
        marginSeconds === 0n
          ? Promise.resolve(KeyStatus.Active)
          : reader.getKeyStatus(registry, issuerId, signer, at + marginSeconds),
      ]);
      if (issuer !== IssuerStatus.Active) return "issuer_inactive";
      if (key !== KeyStatus.Active) return "key_inactive";
      if (later !== KeyStatus.Active) return "key_expiring";
      return "ok";
    } catch {
      return "chain_unavailable";
    }
  };
}
