import { createQueuedClient } from "./retry.js";
import type { ClientOptions, TraceLoomClient } from "./retry.js";

export type { ClientStats } from "./retry.js";
export type BrowserRelayClient = TraceLoomClient;

export interface BrowserRelayConfig extends Omit<ClientOptions, "service"> {
  relayUrl: string;
  origin?: string;
  service?: string;
  headers?: HeadersInit;
  fetch?: typeof globalThis.fetch;
}

interface ExportContext {
  run<T>(active: boolean, callback: () => T): T;
  getStore(): boolean | undefined;
}

// Use host async context when available without importing Node in browser bundles.
function exportContext(): ExportContext | undefined {
  const host = globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } };
  const hooks = host.process?.getBuiltinModule?.("node:async_hooks") as
    { AsyncLocalStorage?: new () => ExportContext } | undefined;
  return hooks?.AsyncLocalStorage ? new hooks.AsyncLocalStorage() : undefined;
}

function checkString(value: string, field = false): void {
  if (/tlk_|x-traceloom-key/i.test(value) || (field && /^(?:ingest[_-]?key|api[_-]?key|token)$/i.test(value))) {
    throw new TypeError("Ingest credentials are forbidden in browser relay configuration");
  }
}

function rejectCredentials(value: unknown, seen = new WeakSet<object>()): void {
  if (typeof value === "string") return checkString(value);
  if (!value || typeof value !== "object" || seen.has(value)) return;
  seen.add(value);
  if (value instanceof Headers) {
    value.forEach((entry, name) => {
      checkString(name, true);
      checkString(entry);
    });
    return;
  }
  for (const name of Object.getOwnPropertyNames(value)) {
    checkString(name, true);
    rejectCredentials(Reflect.get(value, name), seen);
  }
}

function sameOriginUrl(relay: string, origin: string | undefined): string {
  const invalid = new TypeError("Expected a same-origin HTTP(S) relay URL");
  if (!origin || typeof relay !== "string" || /[\\\x00-\x20\x7f]/.test(relay)
    || !/^(?:\/(?!\/)|https?:\/\/[^/])/i.test(relay)) throw invalid;
  let base: URL;
  let url: URL;
  try {
    base = new URL(origin);
    url = new URL(relay, base);
  } catch {
    throw invalid;
  }
  if ((base.protocol !== "https:" && base.protocol !== "http:") || url.origin !== base.origin
    || base.username || base.password || url.username || url.password) throw invalid;
  return url.href;
}

export function createBrowserRelayClient(config: BrowserRelayConfig): BrowserRelayClient {
  rejectCredentials(config);
  const options = { ...config, service: config.service ?? "browser" };
  const url = sameOriginUrl(options.relayUrl, options.origin ?? globalThis.location?.origin);
  const headers = new Headers(options.headers);
  // Validate the effective values too, including normalized tuple headers.
  rejectCredentials(url);
  rejectCredentials(options.service);
  rejectCredentials(options.releaseSha);
  rejectCredentials(headers);
  headers.set("Content-Type", "application/json");
  const exporting = exportContext();
  return createQueuedClient(options, (_kind, body, signal) => {
    const fetchFn = options.fetch ?? globalThis.fetch;
    const send = () => fetchFn(url, {
      method: "POST",
      headers,
      body,
      signal,
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
    });
    return exporting ? exporting.run(true, send) : send();
  }, exporting ? () => exporting.getStore() === true : undefined);
}

export function installBrowserErrorHandlers(
  client: Pick<BrowserRelayClient, "captureError">, target: EventTarget = globalThis,
): () => void {
  let active = false;
  function report(event: Event): void {
    if (active) return;
    active = true;
    try {
      const rejection = event.type === "unhandledrejection";
      const error = rejection ? (event as PromiseRejectionEvent).reason : (event as ErrorEvent).error;
      const fallback = rejection ? "UnhandledRejection" : "Error";
      const message = typeof error === "string" ? error : (event as ErrorEvent).message ?? fallback;
      client.captureError(error instanceof Error ? error.name : fallback, error instanceof Error ? error.message : message);
    } catch {
      // Preserve the host's listeners and default event handling.
    } finally {
      active = false;
    }
  }
  target.addEventListener("error", report);
  target.addEventListener("unhandledrejection", report);
  return () => {
    target.removeEventListener("error", report);
    target.removeEventListener("unhandledrejection", report);
  };
}
