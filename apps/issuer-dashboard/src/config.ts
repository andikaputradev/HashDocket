import { z } from "zod";

const Schema = z.object({
  VITE_ISSUER_API_URL: z.url({ protocol: /^https?$/ }),
});

export interface DashboardConfig {
  readonly apiBaseUrl: string;
}

export function parseDashboardConfig(env: Record<string, string | undefined>): DashboardConfig {
  const parsed = Schema.safeParse(env);
  if (!parsed.success) {
    throw new Error("invalid dashboard configuration: VITE_ISSUER_API_URL");
  }
  return { apiBaseUrl: parsed.data.VITE_ISSUER_API_URL.replace(/\/+$/, "") };
}
