import { isSensitiveKey } from "./redact.js";
import { adaptClientToReporter, DEFAULT_BROWSER_RELAY_PATH, FLEET_PILOT_QUEUE_CAPACITY } from "./report-common.js";
import type { TraceLoomReporter } from "./report-common.js";
import { createQueuedClient } from "./retry.js";
import type { ClientOptions, TraceLoomClient } from "./retry.js";

export type { ClientStats } from "./retry.js";

export type BrowserRelayClient = TraceLoomClient;

export const TRACELOOM_INTERNAL_REQUEST = Symbol.for("traceloom.internalRequest");

function hasInternalMarker(value: unknown): boolean {
  try {
    return typeof value === "object" && value !== null && Object.hasOwn(value, TRACELOOM_INTERNAL_REQUEST)
      && Reflect.get(value, TRACELOOM_INTERNAL_REQUEST) === true;
  } catch {
    return false;
  }
}

/** Check the original fetch arguments before cloning the request or attaching hooks. */
export function isTraceLoomRequest(input: unknown, init?: unknown): boolean {
  return hasInternalMarker(init) || hasInternalMarker(input);
}

export interface BrowserRelayConfig extends Omit<ClientOptions, "service"> {
  relayUrl: string;
  origin?: string;
  service?: string;
  headers?: HeadersInit;
  /** Without host AsyncLocalStorage, pass raw fetch or a wrapper that excludes relay calls via isTraceLoomRequest. */
  fetch?: typeof globalThis.fetch;
}

export interface BrowserRelayReporterConfig extends Omit<BrowserRelayConfig, "relayUrl"> {
  relayUrl?: string;
  /** obs-kit-ts/report's release label. An explicit releaseSha takes precedence. */
  release?: string;
}

export interface BrowserRelayReporter extends TraceLoomReporter {
  readonly relayUrl: string;
}

const relayConfigKeys = new Set<string>([
  "relayUrl", "origin", "service", "releaseSha", "release", "headers", "fetch",
  "queueCapacity", "maxRetries", "baseBackoffMs", "maxBackoffMs", "requestTimeoutMs",
] satisfies (keyof BrowserRelayReporterConfig)[]);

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
  // Application relays may require a CSRF header, but never an ingest credential.
  const credential = field && !/^x-(?:csrf|xsrf)-token$/i.test(value)
    && (isSensitiveKey(value) || /^(?:key|sig|signature|x-.+-key)$/i.test(value));
  if (credential || /tlk_|x-traceloom-key|OBS_KEY(?:_FILE)?/i.test(value)
    || /[a-z]{2,8}_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,}/i.test(value)
    || /\b(?:bearer|basic)\s+/i.test(value)) {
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
  // Read inherited accessors on the instance, including non-enumerable class
  // getters. Shared prototypes may expose different values on each instance.
  const names = new Set<string>();
  const chain = new Set<object>();
  for (let owner: object | null = value; owner && owner !== Object.prototype && owner !== Array.prototype;
    owner = Object.getPrototypeOf(owner)) {
    if (chain.has(owner)) break;
    chain.add(owner);
    for (const name of Object.getOwnPropertyNames(owner)) names.add(name);
  }
  for (const name of names) {
    checkString(name, true);
    let entry: unknown;
    if (Object.hasOwn(value, name) || relayConfigKeys.has(name)) {
      entry = Reflect.get(value, name);
    } else {
      // Unrelated prototype accessors may require state this instance lacks.
      try {
        entry = Reflect.get(value, name);
      } catch {
        continue;
      }
    }
    rejectCredentials(entry, seen);
  }
}

function checkParams(params: URLSearchParams): void {
  params.forEach((value, name) => {
    checkString(name, true);
    checkString(value);
  });
}

function sameOriginUrl(relay: string, origin: string | undefined): string {
  const invalid = new TypeError("Expected a same-origin HTTP(S) relay URL");
  if (!origin || typeof relay !== "string" || /[\\\x00-\x20\x7f]/.test(relay)
    || !/^(?:\/(?!\/)|https?:\/\/[^/])/i.test(relay)) throw invalid;
  let base: URL;
  let url: URL;
  let decoded: string;
  try {
    base = new URL(origin);
    url = new URL(relay, base);
    decoded = decodeURIComponent(relay);
  } catch {
    throw invalid;
  }
  if ((base.protocol !== "https:" && base.protocol !== "http:") || url.origin !== base.origin
    || base.username || base.password || url.username || url.password) throw invalid;
  checkString(decoded);
  checkParams(url.searchParams);
  if (url.hash.includes("=")) checkParams(new URLSearchParams(url.hash.slice(1)));
  return url.href;
}

function relayOptions(config: BrowserRelayReporterConfig): ClientOptions {
  return {
    service: config.service ?? "browser",
    releaseSha: config.releaseSha,
    queueCapacity: config.queueCapacity,
    maxRetries: config.maxRetries,
    baseBackoffMs: config.baseBackoffMs,
    maxBackoffMs: config.maxBackoffMs,
    requestTimeoutMs: config.requestTimeoutMs,
  };
}

export function createBrowserRelayClient(config: BrowserRelayConfig): BrowserRelayClient & { readonly relayUrl: string } {
  rejectCredentials(config);
  const options = relayOptions(config);
  const url = sameOriginUrl(config.relayUrl, config.origin ?? globalThis.location?.origin);
  const headers = new Headers(config.headers);
  // Validate the effective values too, including normalized tuple headers.
  rejectCredentials(url);
  rejectCredentials(options.service);
  rejectCredentials(options.releaseSha);
  rejectCredentials(headers);
  headers.set("Content-Type", "application/json");
  const exporting = exportContext();
  // Check and use the same value even when fetch is an accessor.
  const configuredFetch = config.fetch;
  if (exporting === undefined && typeof configuredFetch !== "function") {
    throw new TypeError("Browser relay requires an explicit unwrapped or isTraceLoomRequest-excluding fetch option when host async context is unavailable");
  }
  const transportFetch = configuredFetch ?? globalThis.fetch;
  const client = createQueuedClient(options, (_kind, body, signal) => {
    if (typeof transportFetch !== "function") throw new TypeError("Browser fetch unavailable");
    const init: RequestInit = {
      method: "POST",
      headers,
      body,
      signal,
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
    };
    Object.defineProperty(init, TRACELOOM_INTERNAL_REQUEST, { value: true });
    const send = () => transportFetch.call(globalThis, url, init);
    return exporting ? exporting.run(true, send) : send();
  }, exporting ? () => exporting.getStore() === true : undefined);
  return Object.defineProperty(client, "relayUrl", { value: url }) as BrowserRelayClient & { readonly relayUrl: string };
}

export function createBrowserRelayReporter(config: BrowserRelayReporterConfig = {}): BrowserRelayReporter {
  // Inspect the original object before projecting options so hidden or inherited
  // credentials cannot disappear when applying reporter defaults.
  rejectCredentials(config);
  const options = relayOptions(config);
  const client = createBrowserRelayClient({
    ...options,
    releaseSha: options.releaseSha ?? config.release,
    queueCapacity: options.queueCapacity ?? FLEET_PILOT_QUEUE_CAPACITY,
    relayUrl: config.relayUrl ?? DEFAULT_BROWSER_RELAY_PATH,
    origin: config.origin,
    headers: config.headers,
    fetch: config.fetch,
  });
  return { ...adaptClientToReporter(client), get relayUrl() { return client.relayUrl; } };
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
