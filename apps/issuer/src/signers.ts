import { secp256k1 } from "@noble/curves/secp256k1";
import { GetPublicKeyCommand, SignCommand } from "@aws-sdk/client-kms";
import {
  bytesToHex,
  hexToBytes,
  numberToHex,
  serializeSignature,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAddress, publicKeyToAddress } from "viem/accounts";

export interface RecoverableSignature {
  readonly r: Hex;
  readonly s: Hex;
  readonly yParity: 0 | 1;
}

export interface DigestSigner {
  getAddress(): Promise<Address>;
  signDigest(digest: Hex): Promise<RecoverableSignature>;
}

export function toSignatureHex(sig: RecoverableSignature): Hex {
  return serializeSignature({ r: sig.r, s: sig.s, yParity: sig.yParity });
}

const CURVE_N = secp256k1.CURVE.n;
const HALF_N = CURVE_N >> 1n;

function assertDigest(digest: Hex): Uint8Array {
  const bytes = hexToBytes(digest);
  if (bytes.length !== 32) throw new RangeError("digest must be 32 bytes");
  return bytes;
}

export class LocalKeySigner implements DigestSigner {
  private readonly key: Uint8Array;
  private readonly address: Address;

  constructor(privateKey: Hex, nodeEnv: string) {
    if (nodeEnv === "production") {
      throw new Error("local signing keys are not allowed in production; use aws-kms");
    }
    this.key = hexToBytes(privateKey);
    if (this.key.length !== 32) throw new RangeError("private key must be 32 bytes");
    this.address = privateKeyToAddress(privateKey);
  }

  getAddress(): Promise<Address> {
    return Promise.resolve(this.address);
  }

  signDigest(digest: Hex): Promise<RecoverableSignature> {
    try {
      const sig = secp256k1.sign(assertDigest(digest), this.key, { lowS: true });
      return Promise.resolve({
        r: numberToHex(sig.r, { size: 32 }),
        s: numberToHex(sig.s, { size: 32 }),
        yParity: sig.recovery === 1 ? 1 : 0,
      });
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  }
}

export interface KmsLikeClient {
  send(command: GetPublicKeyCommand | SignCommand): Promise<{
    PublicKey?: Uint8Array;
    Signature?: Uint8Array;
    KeySpec?: string;
  }>;
}

function uncompressedPointFromSpki(spki: Uint8Array): Uint8Array {
  const point = spki.slice(spki.length - 65);
  if (point[0] !== 0x04) throw new Error("KMS public key is not an uncompressed secp256k1 point");
  secp256k1.ProjectivePoint.fromHex(point).assertValidity();
  return point;
}

export class AwsKmsSigner implements DigestSigner {
  private publicKey: Uint8Array | undefined;
  private address: Address | undefined;

  constructor(
    private readonly client: KmsLikeClient,
    private readonly keyId: string,
  ) {
    if (keyId.length === 0) throw new RangeError("KMS key id is required");
  }

  private async loadPublicKey(): Promise<Uint8Array> {
    if (this.publicKey !== undefined) return this.publicKey;
    const res = await this.client.send(new GetPublicKeyCommand({ KeyId: this.keyId }));
    if (res.KeySpec !== undefined && res.KeySpec !== "ECC_SECG_P256K1") {
      throw new Error(`KMS key spec must be ECC_SECG_P256K1, got ${res.KeySpec}`);
    }
    if (res.PublicKey === undefined) throw new Error("KMS returned no public key");
    this.publicKey = uncompressedPointFromSpki(res.PublicKey);
    this.address = publicKeyToAddress(bytesToHex(this.publicKey));
    return this.publicKey;
  }

  async getAddress(): Promise<Address> {
    await this.loadPublicKey();
    if (this.address === undefined) throw new Error("KMS address unavailable");
    return this.address;
  }

  async signDigest(digest: Hex): Promise<RecoverableSignature> {
    const message = assertDigest(digest);
    const publicKey = await this.loadPublicKey();
    const res = await this.client.send(
      new SignCommand({
        KeyId: this.keyId,
        Message: message,
        MessageType: "DIGEST",
        SigningAlgorithm: "ECDSA_SHA_256",
      }),
    );
    if (res.Signature === undefined) throw new Error("KMS returned no signature");
    let sig = secp256k1.Signature.fromDER(res.Signature);
    if (sig.s > HALF_N) sig = new secp256k1.Signature(sig.r, CURVE_N - sig.s);
    const expected = bytesToHex(publicKey);
    for (const bit of [0, 1] as const) {
      const candidate = sig.addRecoveryBit(bit).recoverPublicKey(message).toRawBytes(false);
      if (bytesToHex(candidate) === expected) {
        return {
          r: numberToHex(sig.r, { size: 32 }),
          s: numberToHex(sig.s, { size: 32 }),
          yParity: bit,
        };
      }
    }
    throw new Error("KMS signature does not recover to the key's public key");
  }
}
