import { describe, expect, it } from "vitest";
import type { Address, Hex } from "viem";
import { IssuerStatus, KeyStatus, type ChainReader } from "@hashdocket/proof-format";
import { chainKeyGuard } from "../src/key-guard.js";

const registry = {
  caip2: "eip155:31337",
  issuerRegistry: "0x5fbdb2315678afecb367f032d93f642f64180aa3",
  revocationRegistry: "0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0",
} as const;
const issuerId: Hex = `0x${"11".repeat(32)}`;
const signer: Address = "0x000000000000000000000000000000000000bEEF";

function reader(issuer: IssuerStatus, key: KeyStatus, fail = false): ChainReader {
  return {
    getAnchor: () => Promise.reject(new Error("unused")),
    getRevocation: () => Promise.reject(new Error("unused")),
    getIssuerStatus: () => (fail ? Promise.reject(new Error("rpc down")) : Promise.resolve(issuer)),
    getKeyStatus: (_r, _i, _s, at) => {
      expect(at).toBe(1_766_700_000n);
      return Promise.resolve(key);
    },
  };
}

describe("chainKeyGuard", () => {
  const now = () => 1_766_700_000n;

  it("allows sealing only for an active issuer with an active key", async () => {
    expect(
      await chainKeyGuard(
        reader(IssuerStatus.Active, KeyStatus.Active),
        registry,
        now,
      )(issuerId, signer),
    ).toBe("ok");
    expect(
      await chainKeyGuard(
        reader(IssuerStatus.Suspended, KeyStatus.Active),
        registry,
        now,
      )(issuerId, signer),
    ).toBe("issuer_inactive");
    for (const key of [KeyStatus.Unknown, KeyStatus.Retired, KeyStatus.Compromised]) {
      expect(
        await chainKeyGuard(reader(IssuerStatus.Active, key), registry, now)(issuerId, signer),
      ).toBe("key_inactive");
    }
  });

  it("refuses a key that stops being active within the safety margin", async () => {
    const asked: bigint[] = [];
    const expiring: ChainReader = {
      ...reader(IssuerStatus.Active, KeyStatus.Active),
      getKeyStatus: (_r, _i, _s, at) => {
        asked.push(at);
        return Promise.resolve(at >= 1_766_701_000n ? KeyStatus.Retired : KeyStatus.Active);
      },
    };
    expect(await chainKeyGuard(expiring, registry, now, 3600n)(issuerId, signer)).toBe(
      "key_expiring",
    );
    expect(asked.sort()).toEqual([1_766_700_000n, 1_766_703_600n]);
    expect(await chainKeyGuard(expiring, registry, now, 600n)(issuerId, signer)).toBe("ok");
  });

  it("fails closed when the chain cannot be read", async () => {
    expect(
      await chainKeyGuard(
        reader(IssuerStatus.Active, KeyStatus.Active, true),
        registry,
        now,
      )(issuerId, signer),
    ).toBe("chain_unavailable");
  });
});
