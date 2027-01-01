import { createTraceLoomClient } from "./node.js";
import type { NodeClientConfig, TraceLoomClient } from "./node.js";
import { adaptClientToReporter, FLEET_PILOT_QUEUE_CAPACITY } from "./report-common.js";
import type { ReportConfigLike, TraceLoomReporter } from "./report-common.js";

export * from "./report-common.js";
export { createBrowserRelayReporter } from "./browser.js";
export type { BrowserRelayConfig, BrowserRelayReporter, BrowserRelayReporterConfig } from "./browser.js";
export type { ClientStats, NodeClientConfig, TraceLoomClient } from "./node.js";
export type { ProblemDetails } from "./wire.js";

export interface CreateReporterFromConfigOptions {
  defaultService?: string;
  fetch?: typeof globalThis.fetch;
  maxRetries?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  requestTimeoutMs?: number;
}

/**
 * trySpans admits consecutive spans of the same service in order, up to 128 per batch.
 * A false result can mean partial admission. Retrying the whole input can duplicate spans.
 */
export function createTraceLoomReporter(clientOrConfig: TraceLoomClient | NodeClientConfig): TraceLoomReporter {
  return adaptClientToReporter("captureEnvelope" in clientOrConfig
    ? clientOrConfig : createTraceLoomClient(clientOrConfig));
}

/** Accept the result of obs-kit-ts/report's parseReportConfig without loading it here. */
export function createReporterFromConfig(
  config: ReportConfigLike | null | undefined,
  options: CreateReporterFromConfigOptions = {},
): TraceLoomReporter | null {
  if (config == null) return null;
  const { driver } = config;
  if (driver.trim().toLowerCase() === "noop") return null;
  if (driver !== "traceloom") throw new TypeError("Expected the traceloom report driver");

  const { key } = config;
  const ingestKey = typeof key === "string" ? key : key?.exposeSecret();
  if (ingestKey === undefined) throw new TypeError("Missing TraceLoom ingest key");
  const service = config.service ?? options.defaultService;
  if (service === undefined) throw new TypeError("Missing TraceLoom service");

  // Keep key format and literal loopback authority checks in the Node client.
  return createTraceLoomReporter({
    endpoint: config.url,
    ingestKey,
    service,
    releaseSha: config.release,
    queueCapacity: config.queue_capacity ?? FLEET_PILOT_QUEUE_CAPACITY,
    allowInsecureHttpLoopback: config.allow_insecure_loopback_http === true,
    fetch: options.fetch,
    maxRetries: options.maxRetries,
    baseBackoffMs: options.baseBackoffMs,
    maxBackoffMs: options.maxBackoffMs,
    requestTimeoutMs: options.requestTimeoutMs,
  });
}
