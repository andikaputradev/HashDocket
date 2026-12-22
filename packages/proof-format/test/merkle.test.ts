import { describe, expect, it } from "vitest";
import { keccak256, numberToHex, type Hex } from "viem";
import { buildTree, getProof, hashPair, processProof, verifyProof } from "../src/index.js";

const leaf = (n: number): Hex => keccak256(numberToHex(n, { size: 32 }));

describe("merkle", () => {
  it("hashPair is commutative", () => {
    expect(hashPair(leaf(1), leaf(2))).toBe(hashPair(leaf(2), leaf(1)));
  });

  it("a single-leaf tree has the leaf as root and an empty proof", () => {
    const tree = buildTree([leaf(7)]);
    expect(tree.root).toBe(leaf(7));
    expect(getProof(tree, leaf(7))).toEqual([]);
  });

  it("rejects empty input and duplicate leaves", () => {
    expect(() => buildTree([])).toThrow(RangeError);
    expect(() => buildTree([leaf(1), leaf(1)])).toThrow(RangeError);
  });

  it("produces the same root regardless of input order", () => {
    const leaves = Array.from({ length: 9 }, (_, i) => leaf(i));
    expect(buildTree(leaves).root).toBe(buildTree([...leaves].reverse()).root);
  });

  it("every leaf of trees with 1 to 33 leaves verifies, and a foreign leaf does not", () => {
    for (let size = 1; size <= 33; size++) {
      const leaves = Array.from({ length: size }, (_, i) => leaf(i + size * 100));
      const tree = buildTree(leaves);
      for (const l of leaves) {
        expect(verifyProof(l, getProof(tree, l), tree.root)).toBe(true);
      }
      expect(verifyProof(leaf(1_000_000), getProof(tree, leaves[0] as Hex), tree.root)).toBe(false);
    }
  });

  it("a tampered proof element fails", () => {
    const leaves = Array.from({ length: 8 }, (_, i) => leaf(i));
    const tree = buildTree(leaves);
    const proof = getProof(tree, leaf(3));
    proof[0] = leaf(999);
    expect(processProof(leaf(3), proof)).not.toBe(tree.root);
  });
});
