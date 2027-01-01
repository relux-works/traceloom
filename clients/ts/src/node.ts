import { AsyncLocalStorage } from "node:async_hooks";
import { createQueuedClient } from "./retry.js";
import type { ClientOptions, TraceLoomClient } from "./retry.js";

export type { ClientStats, TraceLoomClient } from "./retry.js";

export interface NodeClientConfig extends ClientOptions {
  endpoint: string;
  ingestKey: string;
  allowInsecureHttpLoopback?: boolean;
}

function collectorOrigin(endpoint: string, allowLoopback: boolean): string {
  const invalid = new TypeError("Expected an HTTPS collector or explicitly enabled loopback HTTP");
  if (typeof endpoint !== "string" || /[\\?#\s\x00-\x1f\x7f]/.test(endpoint)) throw invalid;
  const authority = /^https?:\/\/([^/]+)/i.exec(endpoint)?.[1];
  if (!authority || authority.includes("@")) throw invalid;
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw invalid;
  }
  // Check the literal authority before URL normalization can turn an abbreviated
  // or numeric IPv4 address into 127.0.0.1.
  if (url.protocol !== "https:" && !(allowLoopback && url.protocol === "http:"
    && /^(?:127\.0\.0\.1|\[::1\]|localhost)(?::\d+)?$/i.test(authority))) throw invalid;
  return url.origin;
}

export function createTraceLoomClient(config: NodeClientConfig): TraceLoomClient {
  const origin = collectorOrigin(config.endpoint, config.allowInsecureHttpLoopback === true);
  const key = config.ingestKey;
  if (typeof key !== "string" || key.length !== 64 || !/^tlk_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}$/.test(key)) {
    throw new TypeError("Invalid TraceLoom ingest key");
  }
  // The bearer lives only in the transport closure. Async instrumentation of
  // this fetch inherits the guard even after its first await.
  const exporting = new AsyncLocalStorage<boolean>();
  return createQueuedClient(config, (kind, body, signal) => exporting.run(true, () =>
    fetch(origin + "/v1/ingest/" + kind, {
      method: "POST",
      headers: { "Authorization": "Bearer " + key, "Content-Type": "application/json" },
      body,
      signal,
      redirect: "error",
    })
  ), () => exporting.getStore() === true);
}

export function installUncaughtExceptionMonitor(client: Pick<TraceLoomClient, "captureError">): () => void {
  let active = false;
  function monitor(error: Error): void {
    if (active) return;
    active = true;
    try {
      client.captureError(error?.name || "UncaughtException", error?.message ?? String(error), { level: "fatal" });
    } catch {
      // Observing a fatal exception must leave the original crash untouched.
    } finally {
      active = false;
    }
  }
  process.on("uncaughtExceptionMonitor", monitor);
  return () => { process.off("uncaughtExceptionMonitor", monitor); };
}
