import { z } from "zod";

const hex = (bytes: number) => z.string().regex(new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`));
const address = hex(20);

const Schema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  HOST: z.string().default("0.0.0.0"),
  PORT: z.coerce.number().int().min(1).max(65535).default(8081),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),
  DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }),
  DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
  VERIFY_BASE_URL: z.url({ protocol: /^https?$/ }),
  CHAIN_RPC_URL: z.url({ protocol: /^https?$/ }),
  CHAIN_ID: z.coerce.number().int().positive(),
  ANCHOR_REGISTRY: address,
  ISSUER_REGISTRY: address,
  REVOCATION_REGISTRY: address,
  CONFIRMATIONS: z.coerce.number().int().min(1).max(64).default(2),
  RELAYER_SIGNER: z.enum(["aws-kms", "local-dev"]),
  RELAYER_KMS_KEY_ID: z.string().optional(),
  RELAYER_DEV_PRIVATE_KEY: hex(32).optional(),
  AWS_REGION: z.string().optional(),
  BATCH_WINDOW_SECONDS: z.coerce.number().int().min(1).max(86_400).default(600),
  BATCH_MAX_DOCUMENTS: z.coerce.number().int().min(1).max(100_000).default(5000),
  WORKER_INTERVAL_SECONDS: z.coerce.number().int().min(1).max(3600).default(15),
  RATE_LIMIT_MAX: z.coerce.number().int().min(1).default(300),
  ALLOWED_ORIGINS: z
    .string()
    .default("")
    .transform((raw) =>
      raw
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0),
    )
    .pipe(
      z.array(
        z
          .url({ protocol: /^https?$/ })
          .refine((u) => new URL(u).origin === u, "expected an origin"),
      ),
    ),
  TRUST_PROXY: z
    .enum(["true", "false"])
    .default("false")
    .transform((v) => v === "true"),
});

export type IssuerConfig = z.infer<typeof Schema>;

export function loadIssuerConfig(env: NodeJS.ProcessEnv = process.env): IssuerConfig {
  const parsed = Schema.safeParse(env);
  if (!parsed.success) {
    const fields = [...new Set(parsed.error.issues.map((i) => i.path.join(".")))].join(", ");
    throw new Error(`invalid configuration: ${fields}`);
  }
  const c = parsed.data;
  if (
    c.RELAYER_SIGNER === "aws-kms" &&
    (c.RELAYER_KMS_KEY_ID === undefined || c.AWS_REGION === undefined)
  ) {
    throw new Error(
      "invalid configuration: RELAYER_KMS_KEY_ID and AWS_REGION are required for aws-kms",
    );
  }
  if (c.RELAYER_SIGNER === "local-dev") {
    if (c.NODE_ENV === "production") {
      throw new Error(
        "invalid configuration: RELAYER_SIGNER=local-dev is not allowed in production",
      );
    }
    if (c.RELAYER_DEV_PRIVATE_KEY === undefined) {
      throw new Error("invalid configuration: RELAYER_DEV_PRIVATE_KEY is required for local-dev");
    }
  }
  return c;
}
