import { defineConfig, loadEnv, type Plugin } from "vite";
import { parseDashboardConfig } from "./src/config";

function contentSecurityPolicy(apiOrigin: string): Plugin {
  const policy = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    `connect-src 'self' ${apiOrigin}`,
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
  const config = parseDashboardConfig(loadEnv(mode, process.cwd(), "VITE_"));
  return {
    plugins: [contentSecurityPolicy(new URL(config.apiBaseUrl).origin)],
    build: { target: "es2022", sourcemap: true },
  };
});
