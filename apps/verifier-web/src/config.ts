import { z } from "zod";

const Endpoints = z
  .string()
  .transform((raw, ctx) => {
    try {
      return JSON.parse(raw) as unknown;
    } catch {
      ctx.addIssue({ code: "custom", message: "VITE_RPC_ENDPOINTS must be JSON" });
      return z.NEVER;
    }
  })
  .pipe(
    z.record(
      z.string().regex(/^eip155:[1-9][0-9]*$/),
      z.array(z.url({ protocol: /^https?$/ })).min(1),
    ),
  );

const WebConfigSchema = z.object({
  VITE_API_BASE_URL: z.url({ protocol: /^https?$/ }),
  VITE_RPC_ENDPOINTS: Endpoints,
  VITE_MIN_RPC_AGREEMENT: z.coerce.number().int().min(1).max(5).default(2),
  VITE_PADES_VALIDATOR_URL: z.union([z.literal(""), z.url({ protocol: /^https?$/ })]).optional(),
});

export interface WebConfig {
  readonly apiBaseUrl: string;
  readonly rpcEndpoints: Readonly<Record<string, readonly string[]>>;
  readonly minAgreement: number;
  readonly padesValidatorUrl: string | null;
}

export function parseWebConfig(env: Record<string, string | undefined>): WebConfig {
  const parsed = WebConfigSchema.safeParse(env);
  if (!parsed.success) {
    const fields = parsed.error.issues.map((i) => i.path.join(".")).join(", ");
    throw new Error(`invalid verifier configuration: ${fields}`);
  }
  const {
    VITE_API_BASE_URL,
    VITE_RPC_ENDPOINTS,
    VITE_MIN_RPC_AGREEMENT,
    VITE_PADES_VALIDATOR_URL,
  } = parsed.data;
  for (const [chain, urls] of Object.entries(VITE_RPC_ENDPOINTS)) {
    if (urls.length < VITE_MIN_RPC_AGREEMENT) {
      throw new Error(`${chain} needs at least ${VITE_MIN_RPC_AGREEMENT} RPC endpoints`);
    }
  }
  return {
    apiBaseUrl: VITE_API_BASE_URL.replace(/\/+$/, ""),
    rpcEndpoints: VITE_RPC_ENDPOINTS,
    minAgreement: VITE_MIN_RPC_AGREEMENT,
    padesValidatorUrl:
      VITE_PADES_VALIDATOR_URL === undefined || VITE_PADES_VALIDATOR_URL === ""
        ? null
        : VITE_PADES_VALIDATOR_URL.replace(/\/+$/, ""),
  };
}
