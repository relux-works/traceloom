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
  const { type, title, status, detail, code, trace_id, request_id } = problem;
  return { type, title, status, detail, code, trace_id, request_id };
}

function projectSpan(span: SafeSpanLike): SpanRecord {
  const { trace_id, span_id, parent_span_id, operation, start_ns, end_ns, status, attributes } = span;
  return { trace_id, span_id, parent_span_id, name: operation, start_ns, end_ns, status, attributes: { ...attributes } };
}

const SPANS_PER_BATCH = 128;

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
        const tags = { ...event.tags };
        if (request_id !== undefined && !Object.hasOwn(tags, "request_id") && Object.keys(tags).length < 32) {
          tags.request_id = request_id;
        }
        const hints: string[] = [];
        for (const hint of event.fingerprint_hint) {
          if (typeof hint === "string" && hint.trim()) hints.push(hint);
          if (hints.length === 4) break;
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
      if (!Array.isArray(spans) || spans.length === 0) return false;
      let accepted = true;
      // Each chunk is admitted independently. A failed chunk must not skip later ones.
      const count = spans.length;
      for (let i = 0; i < count; i += SPANS_PER_BATCH) {
        try {
          const chunk: readonly SafeSpanLike[] = spans.slice(i, i + SPANS_PER_BATCH);
          const service = chunk.find(span => span.service)?.service ?? metadata[CLIENT_SERVICE];
          if (service === undefined || !client.captureSpans({
            schema: SPANS_SCHEMA, service, spans: chunk.map(projectSpan),
          })) accepted = false;
        } catch {
          accepted = false;
        }
      }
      return accepted;
    },
  };
}
