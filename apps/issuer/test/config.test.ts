import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { keccak256, toHex } from "viem";
import { describe, expect, it } from "vitest";
import { loadIssuerConfig } from "../src/config.js";

function exampleEnv(): Record<string, string> {
  const text = readFileSync(resolve(import.meta.dirname, "../.env.example"), "utf8");
  const env: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const match = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (match?.[1] !== undefined) env[match[1]] = match[2] ?? "";
  }
  env.RELAYER_DEV_PRIVATE_KEY = keccak256(toHex("config test relayer"));
  return env;
}

describe("issuer configuration for the contract monitor", () => {
  it("accepts the example file, leaving the webhook unset", () => {
    const config = loadIssuerConfig(exampleEnv());
    expect(config.MONITOR_WEBHOOK_URL).toBeUndefined();
    expect(config.MONITOR_MIN_SEVERITY).toBe("warning");
    expect(config.RELAYER_MIN_BALANCE_WEI).toBe(10n ** 16n);
  });

  it("requires a signing secret of at least 32 characters with a webhook", () => {
    const env = { ...exampleEnv(), MONITOR_WEBHOOK_URL: "https://hooks.example/hashdocket" };
    expect(() => loadIssuerConfig(env)).toThrow(/MONITOR_WEBHOOK_SECRET/);
    expect(() => loadIssuerConfig({ ...env, MONITOR_WEBHOOK_SECRET: "short" })).toThrow(
      /MONITOR_WEBHOOK_SECRET/,
    );
    expect(
      loadIssuerConfig({ ...env, MONITOR_WEBHOOK_SECRET: "x".repeat(32) }).MONITOR_WEBHOOK_URL,
    ).toBe("https://hooks.example/hashdocket");
  });

  it("refuses a plain http webhook in production", () => {
    const env = {
      ...exampleEnv(),
      NODE_ENV: "production",
      RELAYER_SIGNER: "aws-kms",
      RELAYER_KMS_KEY_ID: "alias/relayer",
      AWS_REGION: "ap-southeast-3",
      MONITOR_WEBHOOK_URL: "http://hooks.example/hashdocket",
      MONITOR_WEBHOOK_SECRET: "x".repeat(32),
    };
    expect(() => loadIssuerConfig(env)).toThrow(/https in production/);
    expect(
      loadIssuerConfig({ ...env, MONITOR_WEBHOOK_URL: "https://hooks.example/hashdocket" })
        .MONITOR_WEBHOOK_FORMAT,
    ).toBe("json");
  });
});
