import { AsyncLocalStorage } from "node:async_hooks";
import { spawn } from "node:child_process";
import { isMainThread } from "node:worker_threads";
import { createQueuedClient } from "./retry.js";
import type { ClientOptions, TraceLoomClient } from "./retry.js";
import { prepareEnvelope } from "./wire.js";

export type { ClientStats, TraceLoomClient } from "./retry.js";

const FATAL_HANDOFF = Symbol("traceloom.fatalHandoff");
const FATAL_HANDOFF_SENT = Symbol.for("traceloom.fatalHandoffSent");
const MAX_CRASH_BYTES = 32 * 1024;

// Static source only. Neither the bearer nor application data belongs in argv.
const CRASH_SENDER = `
try {
  const timeoutMs = Number(process.env.TRACELOOM_CRASH_TIMEOUT_MS);
  setTimeout(() => process.exit(0), timeoutMs).unref();
  const payload = Buffer.alloc(${MAX_CRASH_BYTES});
  let used = 0;
  for await (const chunk of process.stdin) {
    if (chunk.length > payload.length - used) process.exit(0);
    used += chunk.copy(payload, used);
  }
  if (used) await fetch(process.env.TRACELOOM_CRASH_URL, {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + process.env.TRACELOOM_CRASH_KEY,
      "Content-Type": "application/json",
    },
    body: payload.subarray(0, used),
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });
} catch {}
process.exit(0);
`;

export interface NodeClientConfig extends ClientOptions {
  endpoint: string;
  ingestKey: string;
  allowInsecureHttpLoopback?: boolean;
  /** In-process transport. Defaults to the global fetch at each attempt. */
  fetch?: typeof globalThis.fetch;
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
  // A 32-byte secret leaves two zero bits in the final base64url character.
  if (typeof key !== "string" || key.length !== 64 || !/^tlk_[0-9a-f]{16}\.[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(key)) {
    throw new TypeError("Invalid TraceLoom ingest key");
  }
  const options: ClientOptions = {
    service: config.service,
    releaseSha: config.releaseSha,
    queueCapacity: config.queueCapacity,
    maxRetries: config.maxRetries,
    baseBackoffMs: config.baseBackoffMs,
    maxBackoffMs: config.maxBackoffMs,
    requestTimeoutMs: config.requestTimeoutMs,
  };
  const transportFetch = config.fetch;
  // Async instrumentation of this fetch inherits the guard after its first await.
  const exporting = new AsyncLocalStorage<boolean>();
  const client = createQueuedClient(options, (kind, body, signal) => exporting.run(true, () =>
    (transportFetch ?? globalThis.fetch)(origin + "/v1/ingest/" + kind, {
      method: "POST",
      headers: { "Authorization": "Bearer " + key, "Content-Type": "application/json" },
      body,
      signal,
      redirect: "error",
    })
  ), () => exporting.getStore() === true);

  function handoff(errorType: string, message: string): void {
    const fatal = { level: "fatal", timestamp_ns: Date.now() * 1_000_000 } as const;
    const eventId = client.captureError(errorType, message, fatal);
    // Only the main thread owns process termination. Share the latch across
    // clients and independently loaded copies of the SDK, even if spawn fails.
    if (!eventId || !isMainThread || Object.hasOwn(process, FATAL_HANDOFF_SENT)) {
      return;
    }
    Object.defineProperty(process, FATAL_HANDOFF_SENT, { value: true });
    // The wire projection scrubs and truncates the message to 2048 UTF-8 bytes
    // before JSON escaping. Enforce the pipe budget on the final encoding too.
    const { body: payload } = prepareEnvelope({
      ...fatal, event_id: eventId, error_type: errorType, message,
    }, options.service, options.releaseSha);
    if (Buffer.byteLength(payload) > MAX_CRASH_BYTES) return;
    const timeout = options.requestTimeoutMs ?? 5000;
    const child = spawn(process.execPath, ["--input-type=module", "-e", CRASH_SENDER], {
      detached: true,
      stdio: ["pipe", "ignore", "ignore"],
      env: {
        TRACELOOM_CRASH_URL: origin + "/v1/ingest/envelope",
        TRACELOOM_CRASH_KEY: key,
        TRACELOOM_CRASH_TIMEOUT_MS: String(Math.min(timeout, 2000)),
        ...(process.env.NODE_EXTRA_CA_CERTS ? { NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS } : {}),
      },
    });
    child.on("error", () => {});
    child.stdin.on("error", () => {});
    child.stdin.end(payload);
    child.unref();
  }
  Object.defineProperty(client, FATAL_HANDOFF, { value: handoff, enumerable: false });
  return client;
}

export interface UncaughtExceptionMonitorOptions {
  /** Defaults to true. Set to false for queue-only capture of simulated crashes. */
  detachedHandoff?: boolean;
}

/**
 * Observe fatal exceptions without handling them or changing Node's exit code.
 * The queue may not drain before exit. By default the first admitted main-thread
 * crash per process also gets one detached POST, independent of fetch wrappers
 * or a custom client transport. Set detachedHandoff to false to use only the queue.
 * The sender allows at most 32 KiB and 2 seconds, with no retries or redirects.
 * Delivery is best effort. A surviving process may export the same event ID
 * from its queue. Client stats and flush only track the in-process queue.
 */
export function installUncaughtExceptionMonitor(
  client: Pick<TraceLoomClient, "captureError">, options?: UncaughtExceptionMonitorOptions,
): () => void {
  const detachedHandoff = options?.detachedHandoff ?? true;
  let active = false;
  function monitor(error: Error): void {
    if (active) return;
    active = true;
    try {
      const type = error?.name || "UncaughtException";
      const message = error?.message ?? String(error);
      const handoff = detachedHandoff
        && (client as { [FATAL_HANDOFF]?: (type: string, message: string) => void })[FATAL_HANDOFF];
      if (handoff) handoff(type, message);
      else client.captureError(type, message, { level: "fatal" });
    } catch {
      // Observing a fatal exception must leave the original crash untouched.
    } finally {
      active = false;
    }
  }
  process.on("uncaughtExceptionMonitor", monitor);
  return () => { process.off("uncaughtExceptionMonitor", monitor); };
}
