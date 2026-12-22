import { createHmac } from "node:crypto";
import type { MonitorStore, StoredMonitorEvent } from "./monitor-store.js";
import type { Logger } from "./pipeline.js";

export type WebhookFormat = "json" | "slack";

export interface WebhookNotifierOptions {
  readonly store: MonitorStore;
  readonly url: string;
  readonly secret: string;
  readonly format: WebhookFormat;
  readonly log: Logger;
  readonly fetcher?: typeof fetch;
  readonly now?: () => number;
  readonly maxAttempts?: number;
  readonly batchSize?: number;
  readonly timeoutMs?: number;
}

const SEVERITY_LABEL = { info: "INFO", warning: "PERINGATAN", critical: "KRITIS" } as const;

export function eventPayload(e: StoredMonitorEvent): Record<string, unknown> {
  return {
    id: e.id,
    severity: e.severity,
    event: e.event,
    chain: e.chain,
    contract: e.contract,
    contractName: e.contractName,
    blockNumber: e.blockNumber === null ? null : Number(e.blockNumber),
    logIndex: e.logIndex,
    txHash: e.txHash,
    summary: e.summary,
    details: e.details,
    detectedAt: e.createdAt,
  };
}

export function slackPayload(e: StoredMonitorEvent): { text: string } {
  const where = [
    `Jaringan: ${e.chain}`,
    `Sumber: ${e.contractName}${e.contract === null ? "" : ` (${e.contract})`}`,
    ...(e.txHash === null ? [] : [`Transaksi: ${e.txHash}`]),
  ];
  return {
    text: `[HashDocket ${SEVERITY_LABEL[e.severity]}] ${e.summary}\n${where.join("\n")}`,
  };
}

export function signWebhook(secret: string, timestamp: string, body: string): string {
  return `sha256=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
}

export function retryDelaySeconds(attempt: number): number {
  return Math.min(30 * 2 ** attempt, 3600);
}

export class WebhookNotifier {
  private readonly fetcher: typeof fetch;
  private readonly now: () => number;

  constructor(private readonly o: WebhookNotifierOptions) {
    this.fetcher = o.fetcher ?? ((input, init) => fetch(input, init));
    this.now = o.now ?? (() => Date.now());
  }

  async deliver(): Promise<{ sent: number; failed: number }> {
    const { store, log } = this.o;
    const maxAttempts = this.o.maxAttempts ?? 10;
    let sent = 0;
    let failed = 0;
    await store.withTransaction(async (client) => {
      const events = await store.claimPending(client, this.o.batchSize ?? 20);
      for (const event of events) {
        const error = await this.post(event);
        if (error === null) {
          await store.markSent(client, event.id);
          sent += 1;
        } else {
          const giveUp = event.attempts + 1 >= maxAttempts;
          await store.markRetry(client, event.id, error, retryDelaySeconds(event.attempts), giveUp);
          failed += 1;
          log.error(
            { eventId: event.id, attempts: event.attempts + 1, giveUp, error },
            "monitor notification failed",
          );
        }
      }
    });
    return { sent, failed };
  }

  private async post(event: StoredMonitorEvent): Promise<string | null> {
    const body = JSON.stringify(
      this.o.format === "slack" ? slackPayload(event) : eventPayload(event),
    );
    const timestamp = String(Math.floor(this.now() / 1000));
    try {
      const res = await this.fetcher(this.o.url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "user-agent": "HashDocket-Monitor/0",
          "x-hashdocket-event-id": event.id,
          "x-hashdocket-timestamp": timestamp,
          "x-hashdocket-signature": signWebhook(this.o.secret, timestamp, body),
        },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(this.o.timeoutMs ?? 10_000),
      });
      if (res.status >= 200 && res.status < 300) return null;
      return `HTTP ${String(res.status)}`;
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
  }
}
