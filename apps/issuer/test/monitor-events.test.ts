import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { keccak256, stringToBytes, zeroHash, type Hex } from "viem";
import { classify, roleName, type ChainLog } from "../src/monitor-events.js";
import { retryDelaySeconds, signWebhook, slackPayload } from "../src/notifier.js";

const tx: Hex = `0x${"ab".repeat(32)}`;
const issuer: Hex = `0x${"11".repeat(32)}`;
const who = "0x000000000000000000000000000000000000bEEF";

function log(eventName: string, args: Record<string, unknown>): ChainLog {
  return {
    address: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    eventName,
    args,
    blockNumber: 10n,
    logIndex: 0,
    txHash: tx,
  };
}

const ctx = (known: boolean) => ({
  contractName: "AnchorRegistry" as const,
  knownRoot: () => Promise.resolve(known),
  knownRevocationTx: () => Promise.resolve(known),
});

describe("contract event classification", () => {
  it("names the registry roles", () => {
    expect(roleName(zeroHash)).toBe("DEFAULT_ADMIN_ROLE");
    expect(roleName(keccak256(stringToBytes("RELAYER_ROLE")))).toBe("RELAYER_ROLE");
    expect(roleName(`0x${"99".repeat(32)}`)).toBe(`0x${"99".repeat(32)}`);
  });

  it("treats changes to who controls the contracts as critical", async () => {
    const role = keccak256(stringToBytes("RELAYER_ROLE"));
    for (const [name, args] of [
      ["RoleGranted", { role, account: who, sender: who }],
      ["RoleRevoked", { role, account: who, sender: who }],
      ["RoleAdminChanged", { role, previousAdminRole: zeroHash, newAdminRole: role }],
      ["DefaultAdminTransferScheduled", { newAdmin: who, acceptSchedule: 1_800_000_000n }],
      ["DefaultAdminDelayChangeScheduled", { newDelay: 60n, effectSchedule: 1_800_000_000n }],
      ["Paused", { account: who }],
      ["KeyCompromised", { issuerId: issuer, signer: who, compromisedAt: 1_800_000_000n }],
      ["KeyRejected", { issuerId: issuer, signer: who, approver: who }],
      ["IssuerStatusChanged", { issuerId: issuer, status: 3 }],
    ] as const) {
      expect((await classify(log(name, args), ctx(true))).severity, name).toBe("critical");
    }
    const granted = await classify(
      log("RoleGranted", { role, account: who, sender: who }),
      ctx(true),
    );
    expect(granted.summary).toContain("RELAYER_ROLE");
    expect(granted.summary).toContain(who);
  });

  it("flags anchors and revocations that this service did not make", async () => {
    const anchored = log("Anchored", {
      batchId: 7n,
      superRoot: `0x${"cd".repeat(32)}`,
      statusListHash: zeroHash,
      timestamp: 1n,
    });
    expect((await classify(anchored, ctx(true))).severity).toBe("info");
    const unknown = await classify(anchored, ctx(false));
    expect(unknown.severity).toBe("critical");
    expect(unknown.summary).toContain("tidak dibuat layanan ini");

    const revoked = (reason: number) =>
      log("Revoked", { issuerId: issuer, leaf: issuer, reason, revoker: who, revokedAt: 1n });
    expect((await classify(revoked(1), ctx(true))).severity).toBe("info");
    expect((await classify(revoked(1), ctx(false))).severity).toBe("warning");
    expect((await classify(revoked(4), ctx(true))).severity).toBe("warning");
  });

  it("keeps routine events below the default notification threshold", async () => {
    expect(
      (await classify(log("IssuerRegistered", { issuerId: issuer, kybHash: zeroHash }), ctx(true)))
        .severity,
    ).toBe("info");
    expect(
      (await classify(log("IssuerStatusChanged", { issuerId: issuer, status: 1 }), ctx(true)))
        .severity,
    ).toBe("info");
    expect(
      (await classify(log("IssuerStatusChanged", { issuerId: issuer, status: 2 }), ctx(true)))
        .severity,
    ).toBe("warning");
  });
});

describe("webhook helpers", () => {
  it("signs the timestamp and body with HMAC-SHA256", () => {
    const expected = createHmac("sha256", "s".repeat(32)).update("1700.{}").digest("hex");
    expect(signWebhook("s".repeat(32), "1700", "{}")).toBe(`sha256=${expected}`);
    expect(signWebhook("t".repeat(32), "1700", "{}")).not.toBe(`sha256=${expected}`);
  });

  it("backs off exponentially up to an hour", () => {
    expect([0, 1, 2, 3, 10].map(retryDelaySeconds)).toEqual([30, 60, 120, 240, 3600]);
  });

  it("formats a readable Slack message", () => {
    const text = slackPayload({
      id: "1",
      chain: "eip155:8453",
      contract: "0x5fbdb2315678afecb367f032d93f642f64180aa3",
      contractName: "AnchorRegistry",
      blockNumber: "10",
      logIndex: 0,
      txHash: tx,
      event: "Paused",
      severity: "critical",
      summary: "AnchorRegistry di-pause.",
      details: {},
      attempts: 0,
      createdAt: "2026-12-22T00:00:00.000000Z",
    }).text;
    expect(text.startsWith("[HashDocket KRITIS] AnchorRegistry di-pause.")).toBe(true);
    expect(text).toContain(`Transaksi: ${tx}`);
  });
});
