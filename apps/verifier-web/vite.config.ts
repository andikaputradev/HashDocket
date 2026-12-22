import { defineConfig, loadEnv, type Plugin } from "vite";
import { parseWebConfig } from "./src/config";

function contentSecurityPolicy(connectSrc: readonly string[]): Plugin {
  const policy = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    `connect-src 'self' ${connectSrc.join(" ")}`.trim(),
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
  return {
    name: "hashdocket-csp",
    transformIndexHtml(html) {
      return html.replace("%CSP%", policy);
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const config = parseWebConfig(env);
  const origins = new Set<string>([new URL(config.apiBaseUrl).origin]);
  if (config.padesValidatorUrl !== null) origins.add(new URL(config.padesValidatorUrl).origin);
  for (const urls of Object.values(config.rpcEndpoints)) {
    for (const u of urls) origins.add(new URL(u).origin);
  }
  return {
    plugins: [contentSecurityPolicy([...origins])],
    build: { target: "es2022", sourcemap: true },
  };
});
