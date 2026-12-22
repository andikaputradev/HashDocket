import { describe, expect, it } from "vitest";
import { secp256k1 } from "@noble/curves/secp256k1";
import { GetPublicKeyCommand, SignCommand } from "@aws-sdk/client-kms";
import {
  bytesToHex,
  concat,
  keccak256,
  parseGwei,
  recoverAddress,
  recoverTransactionAddress,
  recoverTypedDataAddress,
  toHex,
  type Hex,
  type TransactionSerialized,
} from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { issuerBatchTypedData } from "@hashdocket/proof-format";
import { accountFromSigner } from "../src/accounts.js";
import {
  AwsKmsSigner,
  LocalKeySigner,
  toSignatureHex,
  type KmsLikeClient,
} from "../src/signers.js";

const KEY = keccak256(toHex("hashdocket.test.signer"));
const SPKI_PREFIX = "0x3056301006072a8648ce3d020106052b8104000a034200" as const;

class FakeKms implements KmsLikeClient {
  calls = 0;
  constructor(
    private readonly key: Hex,
    private readonly opts: { forceHighS?: boolean; keySpec?: string; wrongKey?: Hex } = {},
  ) {}
  send(command: GetPublicKeyCommand | SignCommand) {
    this.calls += 1;
    if (command instanceof GetPublicKeyCommand) {
      const point = secp256k1.getPublicKey(this.key.slice(2), false);
      return Promise.resolve({
        PublicKey: Uint8Array.from(
          Buffer.from(concat([SPKI_PREFIX, bytesToHex(point)]).slice(2), "hex"),
        ),
        KeySpec: this.opts.keySpec ?? "ECC_SECG_P256K1",
      });
    }
    const message = command.input.Message;
    if (!(message instanceof Uint8Array)) throw new Error("expected bytes");
    const signingKey = (this.opts.wrongKey ?? this.key).slice(2);
    const lowS = secp256k1.sign(message, signingKey, { lowS: true });
    const sig =
      this.opts.forceHighS === true
        ? new secp256k1.Signature(lowS.r, secp256k1.CURVE.n - lowS.s)
        : lowS;
    return Promise.resolve({ Signature: sig.toDERRawBytes() });
  }
}

const digest = keccak256(toHex("digest under test"));

describe("LocalKeySigner", () => {
  it("produces a signature that recovers to its address", async () => {
    const signer = new LocalKeySigner(KEY, "test");
    const sig = await signer.signDigest(digest);
    expect(await recoverAddress({ hash: digest, signature: toSignatureHex(sig) })).toBe(
      privateKeyToAddress(KEY),
    );
    expect(await signer.getAddress()).toBe(privateKeyToAddress(KEY));
  });

  it("refuses to run in production", () => {
    expect(() => new LocalKeySigner(KEY, "production")).toThrow(/not allowed in production/);
  });

  it("rejects digests that are not 32 bytes", async () => {
    await expect(new LocalKeySigner(KEY, "test").signDigest("0x1234")).rejects.toThrow(/32 bytes/);
  });
});

describe("AwsKmsSigner", () => {
  it("derives the address from the KMS public key and caches it", async () => {
    const kms = new FakeKms(KEY);
    const signer = new AwsKmsSigner(kms, "alias/test");
    expect(await signer.getAddress()).toBe(privateKeyToAddress(KEY));
    await signer.getAddress();
    expect(kms.calls).toBe(1);
  });

  it("turns a DER signature into a recoverable low-s signature", async () => {
    for (const forceHighS of [false, true]) {
      const signer = new AwsKmsSigner(new FakeKms(KEY, { forceHighS }), "alias/test");
      const sig = await signer.signDigest(digest);
      expect(BigInt(sig.s) <= secp256k1.CURVE.n >> 1n).toBe(true);
      expect(await recoverAddress({ hash: digest, signature: toSignatureHex(sig) })).toBe(
        privateKeyToAddress(KEY),
      );
    }
  });

  it("rejects a key that is not secp256k1", async () => {
    const signer = new AwsKmsSigner(new FakeKms(KEY, { keySpec: "ECC_NIST_P256" }), "alias/test");
    await expect(signer.getAddress()).rejects.toThrow(/ECC_SECG_P256K1/);
  });

  it("rejects a signature made by another key", async () => {
    const other = keccak256(toHex("another key"));
    const signer = new AwsKmsSigner(new FakeKms(KEY, { wrongKey: other }), "alias/test");
    await expect(signer.signDigest(digest)).rejects.toThrow(/does not recover/);
  });
});

describe("accountFromSigner", () => {
  it("signs transactions and typed data that recover to the signer", async () => {
    const account = await accountFromSigner(new AwsKmsSigner(new FakeKms(KEY), "alias/test"));
    const signed = await account.signTransaction({
      chainId: 31337,
      type: "eip1559",
      nonce: 7,
      to: "0x000000000000000000000000000000000000dEaD",
      value: 1n,
      gas: 21_000n,
      maxFeePerGas: parseGwei("2"),
      maxPriorityFeePerGas: parseGwei("1"),
    });
    expect(
      await recoverTransactionAddress({ serializedTransaction: signed as TransactionSerialized }),
    ).toBe(account.address);

    const typed = issuerBatchTypedData({
      issuerId: keccak256(toHex("did:web:example.ac.id")),
      issuerRoot: digest,
      batchSeq: 1n,
      leafCount: 3,
      issuedAt: 1_766_000_000n,
    });
    const signature = await account.signTypedData(typed);
    expect(await recoverTypedDataAddress({ ...typed, signature })).toBe(account.address);
  });
});
