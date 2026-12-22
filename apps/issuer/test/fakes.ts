import { keccak256, toHex, type Address, type Hex } from "viem";
import type { AnchorReceipt, ChainWriter } from "../src/chain.js";
import type { Logger } from "../src/pipeline.js";

export class FakeChain implements ChainWriter {
  readonly caip2 = "eip155:31337";
  readonly anchorRegistry: Address = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
  readonly anchors: { superRoot: Hex; txHash: Hex }[] = [];
  readonly revocations: { issuerId: Hex; leaf: Hex; reason: number; signature: Hex }[] = [];
  revertNext = 0;
  readonly onchain = new Map<Hex, AnchorReceipt>();

  findAnchor(superRoot: Hex): Promise<AnchorReceipt | null> {
    return Promise.resolve(this.onchain.get(superRoot) ?? null);
  }

  submitAnchor(superRoot: Hex): Promise<Hex> {
    const txHash = keccak256(toHex(`anchor-${String(this.anchors.length)}`));
    this.anchors.push({ superRoot, txHash });
    return Promise.resolve(txHash);
  }

  waitForAnchor(txHash: Hex): Promise<AnchorReceipt | "reverted"> {
    if (this.revertNext > 0) {
      this.revertNext -= 1;
      return Promise.resolve("reverted");
    }
    const index = this.anchors.findIndex((a) => a.txHash === txHash);
    const anchor = this.anchors[index];
    if (anchor === undefined) throw new Error("unknown transaction");
    const receipt = {
      batchId: BigInt(this.onchain.size + 1),
      blockNumber: 100n + BigInt(index),
      txHash,
    };
    this.onchain.set(anchor.superRoot, receipt);
    return Promise.resolve(receipt);
  }

  submitRevocation(issuerId: Hex, leaf: Hex, reason: number, signature: Hex): Promise<Hex> {
    this.revocations.push({ issuerId, leaf, reason, signature });
    return Promise.resolve(keccak256(toHex(`revoke-${String(this.revocations.length)}`)));
  }

  waitForSuccess(): Promise<boolean> {
    return Promise.resolve(true);
  }
}

export const silentLogger: Logger = {
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
};
