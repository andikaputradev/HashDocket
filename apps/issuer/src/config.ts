import { z } from "zod";
import type { AuthConfig } from "./auth.js";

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
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(1000).default(20),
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
  WEBAUTHN_RP_ID: z
    .string()
    .regex(/^(localhost|([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})$/, "expected a host name"),
  WEBAUTHN_RP_NAME: z.string().min(1).max(64).default("HashDocket"),
  DASHBOARD_URL: z.url({ protocol: /^https?$/ }),
  SESSION_TTL_MINUTES: z.coerce.number().int().min(5).max(1440).default(480),
  SESSION_IDLE_MINUTES: z.coerce.number().int().min(5).max(240).default(30),
  INVITE_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(72),
  AUDIT_CHECKPOINT_MINUTES: z.coerce.number().int().min(1).max(10_080).default(60),
  KEY_GUARD_MARGIN_MINUTES: z.coerce.number().int().min(0).max(1440).default(60),
  MONITOR_WEBHOOK_URL: z.preprocess(
    (v) => (v === "" ? undefined : v),
    z.url({ protocol: /^https?$/ }).optional(),
  ),
  MONITOR_WEBHOOK_SECRET: z.preprocess(
    (v) => (v === "" ? undefined : v),
    z.string().min(32).max(512).optional(),
  ),
  MONITOR_WEBHOOK_FORMAT: z.enum(["json", "slack"]).default("json"),
  MONITOR_MIN_SEVERITY: z.enum(["info", "warning", "critical"]).default("warning"),
  MONITOR_LAG_BLOCKS: z.coerce.number().int().min(0).max(10_000).default(12),
  MONITOR_START_BLOCK: z.coerce.number().int().min(0).optional(),
  RELAYER_MIN_BALANCE_WEI: z
    .string()
    .regex(/^[0-9]{1,30}$/)
    .default("10000000000000000")
    .transform((v) => BigInt(v)),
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
  if (c.MONITOR_WEBHOOK_URL !== undefined) {
    if (c.MONITOR_WEBHOOK_SECRET === undefined) {
      throw new Error(
        "invalid configuration: MONITOR_WEBHOOK_SECRET is required with MONITOR_WEBHOOK_URL",
      );
    }
    if (c.NODE_ENV === "production" && new URL(c.MONITOR_WEBHOOK_URL).protocol !== "https:") {
      throw new Error("invalid configuration: MONITOR_WEBHOOK_URL must use https in production");
    }
  }
  const dashboardOrigin = new URL(c.DASHBOARD_URL).origin;
  if (!c.ALLOWED_ORIGINS.includes(dashboardOrigin)) {
    throw new Error("invalid configuration: ALLOWED_ORIGINS must include the DASHBOARD_URL origin");
  }
  const host = new URL(c.DASHBOARD_URL).hostname;
  if (host !== c.WEBAUTHN_RP_ID && !host.endsWith(`.${c.WEBAUTHN_RP_ID}`)) {
    throw new Error(
      "invalid configuration: WEBAUTHN_RP_ID must be the dashboard host or a parent domain",
    );
  }
  return c;
}

export function authConfigOf(c: IssuerConfig): AuthConfig {
  return {
    rpId: c.WEBAUTHN_RP_ID,
    rpName: c.WEBAUTHN_RP_NAME,
    origins: c.ALLOWED_ORIGINS,
    dashboardUrl: c.DASHBOARD_URL,
    sessionTtlSeconds: c.SESSION_TTL_MINUTES * 60,
    sessionIdleSeconds: c.SESSION_IDLE_MINUTES * 60,
    inviteTtlSeconds: c.INVITE_TTL_HOURS * 3600,
    authRateLimitMax: c.AUTH_RATE_LIMIT_MAX,
  };
}
