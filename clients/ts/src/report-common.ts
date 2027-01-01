import { exceedsKeyLimit, isSensitiveKey, REDACTED_MARKER, REDACTED_OVERSIZED, scrubString } from "./redact.js";
import { CLIENT_RELEASE_SHA, CLIENT_SERVICE } from "./retry.js";
import type { ClientStats, TraceLoomClient } from "./retry.js";
import { SPANS_SCHEMA } from "./wire.js";
import type { ProblemDetails, SpanRecord } from "./wire.js";

export const FLEET_PILOT_QUEUE_CAPACITY = 64;
export const DEFAULT_BROWSER_RELAY_PATH = "/api/v1/diagnostics";

// Structural subset of obs-kit-ts/report so applications can use their own installation.
export type ReportSeverity = "debug" | "info" | "warn" | "error" | "fatal";
export type ReportSpanStatus = "unset" | "ok" | "error";

export interface SafeFrameLike {
  readonly module?: string;
  readonly function?: string;
  readonly path?: string;
  readonly line?: number;
  readonly column?: number;
  readonly col?: number;
  readonly in_app?: boolean;
}

export interface SafeErrorLike {
  readonly code: string;
  readonly severity: ReportSeverity;
  readonly message: string;
  readonly problem?: ProblemDetails;
  readonly trace_id?: string;
  readonly span_id?: string;
  readonly request_id?: string;
  readonly service?: string;
  readonly release?: string;
  readonly timestamp_ns: number;
  readonly frames: readonly SafeFrameLike[];
  readonly tags: Readonly<Record<string, string>>;
  readonly fingerprint_hint: readonly string[];
}

export interface SafeSpanLike {
  readonly trace_id: string;
  readonly span_id: string;
  readonly parent_span_id?: string;
  readonly operation: string;
  readonly service?: string;
  readonly release?: string;
  readonly start_ns: number;
  readonly end_ns: number;
  readonly status: ReportSpanStatus;
  readonly attributes: Readonly<Record<string, string>>;
}

export interface Reporter {
  tryError(event: SafeErrorLike): boolean;
  trySpans(spans: readonly SafeSpanLike[]): boolean;
}

export interface RedactedSecretLike {
  exposeSecret(): string;
}

export interface ReportConfigLike {
  readonly driver: string;
  readonly url: string;
  readonly key?: RedactedSecretLike | string;
  readonly service?: string;
  readonly release?: string;
  readonly queue_capacity?: number;
  readonly allow_insecure_loopback_http?: boolean;
}

export interface TraceLoomReporter extends Reporter {
  readonly client: TraceLoomClient;
  stats(): ClientStats;
  flush(timeoutMs: number): Promise<boolean>;
  shutdown(timeoutMs: number): Promise<boolean>;
}

function projectProblem(problem: ProblemDetails): ProblemDetails {
  // Only the seven wire fields cross the boundary, even on structural extensions.
  const { title, status, detail, code, trace_id, request_id } = problem;
  return { type: "about:blank", title, status, detail, code, trace_id, request_id };
}

function copyBoundedLabels(input: Readonly<Record<string, string>>, maxEntries: number): Record<string, string> | null {
  // Reject oversized maps before invoking any value getters.
  const keys: string[] = [];
  for (const key in input) {
    if (!Object.hasOwn(input, key)) continue;
    if (keys.length === maxEntries) return null;
    keys.push(key);
  }
  const labels: Record<string, string> = Object.create(null);
  for (const raw of keys) {
    const oversized = exceedsKeyLimit(raw);
    const key = oversized ? REDACTED_OVERSIZED : scrubString(raw, 256, true);
    if (!key || Object.hasOwn(labels, key)) return null;
    if (oversized || isSensitiveKey(raw) || (key !== raw && isSensitiveKey(key))) {
      labels[key] = REDACTED_MARKER;
      continue;
    }
    const value = input[raw];
    if (typeof value !== "string") return null;
    labels[key] = value;
  }
  return labels;
}

function projectSpan(span: SafeSpanLike): SpanRecord | null {
  const attributes = copyBoundedLabels(span.attributes, 32);
  if (attributes === null) return null;
  const { trace_id, span_id, parent_span_id, operation, start_ns, end_ns, status } = span;
  return { trace_id, span_id, parent_span_id, name: operation, start_ns, end_ns, status, attributes };
}

const SPANS_PER_BATCH = 128;

function captureBatch(client: TraceLoomClient, service: string | undefined, spans: readonly SpanRecord[]): boolean {
  if (service === undefined) return false;
  try {
    return client.captureSpans({ schema: SPANS_SCHEMA, service, spans });
  } catch {
    // A failed capture must not suppress later batches.
    return false;
  }
}

/** Synchronous admission only. The client scrubs and encodes before enqueueing. */
export function adaptClientToReporter(client: TraceLoomClient): TraceLoomReporter {
  const metadata = client as TraceLoomClient & {
    readonly [CLIENT_SERVICE]?: string;
    readonly [CLIENT_RELEASE_SHA]?: string;
  };
  return {
    client,
    stats: () => client.stats(),
    flush: timeoutMs => client.flush(timeoutMs),
    shutdown: timeoutMs => client.shutdown(timeoutMs),
    tryError(event) {
      try {
        const { frames, problem, request_id } = event;
        if (frames.length > 64) return false;
        const tags = copyBoundedLabels(event.tags, 32);
        if (tags === null) return false;
        if (request_id !== undefined && !Object.hasOwn(tags, "request_id") && Object.keys(tags).length < 32) {
          tags.request_id = request_id;
        }
        const hints: string[] = [];
        const source = event.fingerprint_hint;
        const scanLimit = Math.min(source.length, 64);
        for (let i = 0; i < scanLimit && hints.length < 4; i++) {
          const hint = source[i];
          const trimmed = typeof hint === "string" ? hint.trim() : "";
          if (trimmed) hints.push(trimmed);
        }
        return client.captureEnvelope({
          service: event.service ?? metadata[CLIENT_SERVICE],
          release_sha: event.release ?? metadata[CLIENT_RELEASE_SHA],
          error_type: event.code || "INTERNAL_ERROR",
          message: event.message,
          level: event.severity,
          timestamp_ns: event.timestamp_ns,
          trace_id: event.trace_id,
          span_id: event.span_id,
          problem: problem && projectProblem(problem),
          frames: frames.map(frame => ({
            module: frame.module ?? "", function: frame.function ?? "", path: frame.path ?? "",
            line: frame.line, col: frame.col ?? frame.column, in_app: frame.in_app === true,
          })),
          tags,
          fingerprint_hint: hints,
        });
      } catch {
        return false;
      }
    },
    trySpans(spans) {
      try {
        if (!Array.isArray(spans)) return false;
        const count = spans.length;
        if (!Number.isInteger(count) || count <= 0 || count > 0xffffffff) return false;
        const defaultService = metadata[CLIENT_SERVICE];
        let accepted = true;
        let service: string | undefined;
        let batch: SpanRecord[] = [];
        const submitBatch = () => {
          if (!batch.length) return;
          if (!captureBatch(client, service, batch)) accepted = false;
          batch = [];
        };
        for (let i = 0; i < count; i++) {
          let effectiveService: string | undefined;
          let record: SpanRecord | null;
          try {
            const span: SafeSpanLike = spans[i];
            effectiveService = span.service || defaultService;
            record = projectSpan(span);
          } catch {
            record = null;
          }
          if (record === null) {
            submitBatch();
            accepted = false;
            continue;
          }
          if (effectiveService !== service) submitBatch();
          service = effectiveService;
          batch.push(record);
          if (batch.length === SPANS_PER_BATCH) submitBatch();
        }
        submitBatch();
        return accepted;
      } catch {
        return false;
      }
    },
  };
}
