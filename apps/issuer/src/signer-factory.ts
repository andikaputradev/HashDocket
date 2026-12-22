import { KMSClient } from "@aws-sdk/client-kms";
import type { Hex } from "viem";
import { AwsKmsSigner, LocalKeySigner, type DigestSigner, type KmsLikeClient } from "./signers.js";
import type { SignerKind } from "./store.js";

const ENV_NAME = /^[A-Z][A-Z0-9_]{2,63}$/;
const PRIVATE_KEY = /^0x[0-9a-fA-F]{64}$/;

export interface SignerFactoryOptions {
  readonly nodeEnv: string;
  readonly env: NodeJS.ProcessEnv;
  readonly kmsClient?: KmsLikeClient;
  readonly awsRegion?: string;
}

export class SignerFactory {
  private readonly cache = new Map<string, DigestSigner>();
  private kms: KmsLikeClient | undefined;

  constructor(private readonly options: SignerFactoryOptions) {
    this.kms = options.kmsClient;
  }

  private kmsClient(): KmsLikeClient {
    if (this.kms === undefined) {
      if (this.options.awsRegion === undefined)
        throw new Error("AWS_REGION is required for aws-kms");
      this.kms = new KMSClient({ region: this.options.awsRegion });
    }
    return this.kms;
  }

  get(kind: SignerKind, ref: string): DigestSigner {
    const cacheKey = `${kind}:${ref}`;
    const cached = this.cache.get(cacheKey);
    if (cached !== undefined) return cached;
    let signer: DigestSigner;
    if (kind === "aws-kms") {
      signer = new AwsKmsSigner(this.kmsClient(), ref);
    } else {
      if (!ENV_NAME.test(ref))
        throw new Error("local-dev signer_ref must name an environment variable");
      const value = this.options.env[ref];
      if (value === undefined || !PRIVATE_KEY.test(value)) {
        throw new Error(`environment variable ${ref} does not hold a 32-byte hex key`);
      }
      signer = new LocalKeySigner(value as Hex, this.options.nodeEnv);
    }
    this.cache.set(cacheKey, signer);
    return signer;
  }
}
