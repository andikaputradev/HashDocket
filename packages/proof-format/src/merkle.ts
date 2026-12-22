import { concat, hexToBigInt, keccak256, type Hex } from "viem";

export interface MerkleTree {
  readonly root: Hex;
  readonly leaves: readonly Hex[];
  readonly layers: readonly (readonly Hex[])[];
}

function compareHex(a: Hex, b: Hex): number {
  const x = hexToBigInt(a);
  const y = hexToBigInt(b);
  if (x === y) return 0;
  return x < y ? -1 : 1;
}

export function hashPair(a: Hex, b: Hex): Hex {
  return compareHex(a, b) < 0 ? keccak256(concat([a, b])) : keccak256(concat([b, a]));
}

export function buildTree(leaves: readonly Hex[]): MerkleTree {
  if (leaves.length === 0) throw new RangeError("a Merkle tree needs at least one leaf");
  const normalized = leaves.map((l) => l.toLowerCase() as Hex);
  if (new Set(normalized).size !== normalized.length) {
    throw new RangeError("duplicate leaves are not allowed");
  }
  let layer = [...normalized].sort(compareHex);
  const layers: Hex[][] = [layer];
  while (layer.length > 1) {
    const next: Hex[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i] as Hex;
      const right = layer[i + 1];
      next.push(right === undefined ? left : hashPair(left, right));
    }
    layers.push(next);
    layer = next;
  }
  return { root: layer[0] as Hex, leaves: layers[0] as Hex[], layers };
}

export function getProof(tree: MerkleTree, leaf: Hex): Hex[] {
  let index = tree.leaves.indexOf(leaf.toLowerCase() as Hex);
  if (index < 0) throw new RangeError("leaf is not part of the tree");
  const proof: Hex[] = [];
  for (const layer of tree.layers.slice(0, -1)) {
    const sibling = layer[index ^ 1];
    if (sibling !== undefined) proof.push(sibling);
    index = Math.floor(index / 2);
  }
  return proof;
}

export function processProof(leaf: Hex, proof: readonly Hex[]): Hex {
  return proof.reduce<Hex>((acc, sibling) => hashPair(acc, sibling), leaf.toLowerCase() as Hex);
}

export function verifyProof(leaf: Hex, proof: readonly Hex[], root: Hex): boolean {
  return processProof(leaf, proof) === root.toLowerCase();
}
