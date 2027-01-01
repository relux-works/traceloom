import { encodeSpanBatch, prepareEnvelope } from "./wire.js";
import type { CaptureOptions, EnvelopeInput, SpanBatch } from "./wire.js";

// Internal metadata for adapters that project an envelope before capture.
export const CLIENT_SERVICE = Symbol("traceloom.service");
export const CLIENT_RELEASE_SHA = Symbol("traceloom.releaseSha");

export type RetryAction = "success" | "retry" | "permanent_drop";

export function classifyHttpStatus(status: number): RetryAction {
  if (status >= 200 && status < 300) return "success";
  if (status >= 400 && status < 500 && status !== 408 && status !== 429) return "permanent_drop";
  return "retry";
}

export function parseRetryAfterMs(header: string | null | undefined, maxBackoffMs: number, nowMs = Date.now()): number | null {
  if (!header || /[\r\n]/.test(header)) return null;
  const value = header.trim();
  const cap = Math.max(0, maxBackoffMs);
  if (/^\d+$/.test(value)) return Math.min(Number(value) * 1000, cap);
  // Reject Date.parse's permissive interpretation of signed/decimal numbers.
  const imf = /^[A-Za-z]{3}, \d\d [A-Za-z]{3} \d{4} \d\d:\d\d:\d\d GMT$/;
  const rfc850 = /^[A-Za-z]+, \d\d-[A-Za-z]{3}-\d\d \d\d:\d\d:\d\d GMT$/;
  const asctime = /^[A-Za-z]{3} [A-Za-z]{3} [ \d]\d \d\d:\d\d:\d\d \d{4}$/;
  if (!imf.test(value) && !rfc850.test(value) && !asctime.test(value)) return null;
  const date = Date.parse(asctime.test(value) ? value + " GMT" : value);
  return Number.isFinite(date) ? Math.min(cap, Math.max(0, date - nowMs)) : null;
}

/** Retry zero uses baseMs. Jitter spans ceil(ceiling/2)..ceiling, inclusive. */
export function computeBackoffMs(
  attempt: number, baseMs: number, maxBackoffMs: number, retryAfterMs: number | null, jitterByte: number,
): number {
  if (retryAfterMs !== null) return Math.min(maxBackoffMs, Math.max(0, retryAfterMs));
  const ceiling = Math.min(maxBackoffMs, baseMs * 2 ** Math.min(attempt, 63));
  const floor = Math.ceil(ceiling / 2);
  return floor + Math.floor((ceiling - floor) * jitterByte / 255);
}

export interface ClientOptions {
  service: string;
  releaseSha?: string;
  queueCapacity?: number;
  maxRetries?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  requestTimeoutMs?: number;
}

export interface ClientStats {
  enqueued: number;
  sent: number;
  deduplicated: number;
  droppedQueueFull: number;
  droppedPermanent4xx: number;
  droppedTransportFailed: number;
  droppedReentrant: number;
}

export interface TraceLoomClient {
  /** Returns the assigned ID, or null if admission failed. */
  captureError(errorType: string, message: string, opts?: CaptureOptions): string | null;
  captureEnvelope(envelope: EnvelopeInput): boolean;
  captureSpans(batch: SpanBatch): boolean;
  stats(): ClientStats;
  /** False means the deadline elapsed. Pending work can still settle. */
  flush(timeoutMs: number): Promise<boolean>;
  shutdown(timeoutMs: number): Promise<boolean>;
}

interface Item {
  kind: "envelope" | "spans";
  body: string;
}

type Transport = (kind: Item["kind"], body: string, signal: AbortSignal) => Promise<Response>;

function discard(response: Response): void {
  void response.body?.cancel().catch(() => {});
}

// Success is settled by the HTTP status. Missing, malformed, or oversized
// receipts must never trigger a replay of an accepted payload.
async function deduplicated(response: Response, kind: Item["kind"]): Promise<number> {
  try {
    const reader = response.body?.getReader();
    if (!reader) return 0;
    const bytes = new Uint8Array(4096);
    let used = 0;
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      if (chunk.value.length > bytes.length - used) {
        void reader.cancel().catch(() => {});
        return 0;
      }
      bytes.set(chunk.value, used);
      used += chunk.value.length;
    }
    const receipt = JSON.parse(new TextDecoder().decode(bytes.subarray(0, used)));
    if (kind === "envelope") return Number(receipt.deduplicated === true);
    const { accepted, deduplicated: count } = receipt;
    if (Number.isSafeInteger(accepted) && accepted >= 0 && Number.isSafeInteger(count) && count >= 0) return count;
  } catch {
    // A truncated receipt conveys no deduplication information.
  }
  return 0;
}

const MAX_TIMER = 2_147_483_647;

function integer(value: number, min: number, max = MAX_TIMER): number {
  if (!Number.isInteger(value) || value < min || value > max) throw new RangeError("Invalid TraceLoom client limit");
  return value;
}

function metadata(value: string): string {
  if (typeof value !== "string" || value.length > 64 || !value.trim() || new TextEncoder().encode(value).length > 64) {
    throw new TypeError("Invalid TraceLoom service or release");
  }
  return value;
}

/** One FIFO consumer per client. The in-flight item has its own retry budget. */
export function createQueuedClient(
  options: ClientOptions, post: Transport, inExportContext?: () => boolean,
): TraceLoomClient {
  const service = metadata(options.service);
  const release = options.releaseSha === undefined ? undefined : metadata(options.releaseSha);
  const capacity = integer(options.queueCapacity ?? 1024, 16, 16384);
  const retries = integer(options.maxRetries ?? 3, 0);
  const base = integer(options.baseBackoffMs ?? 100, 0);
  const cap = integer(options.maxBackoffMs ?? 30_000, 0);
  const timeout = integer(options.requestTimeoutMs ?? 5000, 1);
  const counters: ClientStats = {
    enqueued: 0, sent: 0, deduplicated: 0, droppedQueueFull: 0,
    droppedPermanent4xx: 0, droppedTransportFailed: 0, droppedReentrant: 0,
  };
  const ring = new Array<Item | undefined>(capacity);
  const waiters = new Set<() => void>();
  let head = 0;
  let size = 0;
  let running = false;
  let closed = false;
  let capturing = false;
  let inExport = false;
  let inFlightExports = 0;

  // Keep the named await frame for engines with async stacks but no async storage.
  async function traceloomExportTransport(item: Item): Promise<Response> {
    inFlightExports++;
    try {
      let pending: Promise<Response>;
      inExport = true;
      try {
        pending = post(item.kind, item.body, AbortSignal.timeout(timeout));
      } finally {
        inExport = false;
      }
      return await pending;
    } finally {
      inFlightExports--;
    }
  }

  async function send(item: Item): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      let retryAfter: number | null = null;
      try {
        const response = await traceloomExportTransport(item);
        const action = classifyHttpStatus(response.status);
        if (action === "success") {
          counters.deduplicated += await deduplicated(response, item.kind);
          counters.sent++;
          return;
        }
        discard(response);
        if (action === "permanent_drop") {
          counters.droppedPermanent4xx++;
          return;
        }
        retryAfter = parseRetryAfterMs(response.headers.get("Retry-After"), cap);
      } catch {
        // Timeouts and network errors consume the same bounded retry budget.
      }
      if (attempt === retries) {
        counters.droppedTransportFailed++;
        return;
      }
      const jitter = globalThis.crypto.getRandomValues(new Uint8Array(1))[0];
      const delay = computeBackoffMs(attempt, base, cap, retryAfter, jitter);
      await new Promise<void>(resolve => setTimeout(resolve, delay));
    }
  }

  async function drain(): Promise<void> {
    while (size > 0) {
      const item = ring[head];
      ring[head] = undefined;
      head = (head + 1) % capacity;
      size--;
      if (item) {
        try {
          await send(item);
        } catch {
          counters.droppedTransportFailed++;
        }
      }
    }
    running = false;
    for (const finish of waiters) finish();
  }

  function enqueue(build: () => Item): boolean {
    if (capturing || inExport || Boolean(inExportContext?.())
      || (inFlightExports > 0 && Boolean(new Error().stack?.includes("traceloomExportTransport")))) {
      counters.droppedReentrant++;
      return false;
    }
    if (closed) return false;
    if (size === capacity) {
      counters.droppedQueueFull++;
      return false;
    }
    capturing = true;
    try {
      const item = build();
      if (closed) return false;
      ring[(head + size) % capacity] = item;
      size++;
      counters.enqueued++;
      if (!running) {
        running = true;
        queueMicrotask(drain);
      }
      return true;
    } catch {
      return false;
    } finally {
      capturing = false;
    }
  }

  function flush(timeoutMs: number): Promise<boolean> {
    if (!running) return Promise.resolve(true);
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return Promise.resolve(false);
    return new Promise(resolve => {
      const finish = () => {
        clearTimeout(timer);
        waiters.delete(finish);
        resolve(true);
      };
      const timer = setTimeout(() => {
        waiters.delete(finish);
        resolve(false);
      }, Math.min(timeoutMs, MAX_TIMER));
      waiters.add(finish);
    });
  }

  const client: TraceLoomClient = {
    captureError(errorType, message, opts: CaptureOptions = {}) {
      let id: string | null = null;
      const accepted = enqueue(() => {
        const { eventId, body } = prepareEnvelope({
          error_type: errorType || "Error", message, level: opts.level, timestamp_ns: opts.timestamp_ns,
          trace_id: opts.trace_id, span_id: opts.span_id, release_sha: opts.release_sha, problem: opts.problem,
          frames: opts.frames, breadcrumbs: opts.breadcrumbs, tags: opts.tags,
          fingerprint_hint: opts.fingerprint_hint, debug_meta: opts.debug_meta,
        }, service, release);
        id = eventId;
        return { kind: "envelope", body };
      });
      return accepted ? id : null;
    },
    captureEnvelope(input) {
      return enqueue(() => ({ kind: "envelope", body: prepareEnvelope(input, service, release).body }));
    },
    captureSpans(batch) {
      return enqueue(() => ({ kind: "spans", body: encodeSpanBatch(batch) }));
    },
    stats: () => ({ ...counters }),
    flush,
    shutdown(timeoutMs) {
      closed = true;
      return flush(timeoutMs);
    },
  };
  Object.defineProperty(client, CLIENT_SERVICE, { value: service, enumerable: false });
  Object.defineProperty(client, CLIENT_RELEASE_SHA, { value: release, enumerable: false });
  return client;
}
