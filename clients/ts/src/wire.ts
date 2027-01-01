import { exceedsKeyLimit, isSensitiveKey, REDACTED_MARKER, REDACTED_OVERSIZED, scrubString } from "./redact.js";

export const ENVELOPE_SCHEMA = "traceloom-envelope/v1";
export const SPANS_SCHEMA = "traceloom-spans/v1";
export const MASKED_5XX_DETAIL = "An internal error occurred. Reference trace_id when contacting support.";

const serverTitles: Record<number, string> = {
  500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
  504: "Gateway Timeout", 505: "HTTP Version Not Supported", 506: "Variant Also Negotiates",
  507: "Insufficient Storage", 508: "Loop Detected", 510: "Not Extended", 511: "Network Authentication Required",
};

export interface ProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
  readonly trace_id: string;
  readonly request_id: string;
}

/** Structural result of obs-kit-ts parseTraceparent. */
export interface TraceContext {
  version: number;
  traceId: string;
  parentId: string;
  flagsRaw: number;
  emittedV00Flags: number;
  isSampled: boolean;
}

export class TraceParseError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "TraceParseError";
  }
}

const encoder = new TextEncoder();

export function parseTraceparent(raw: string): TraceContext {
  if (raw.length > 256 || encoder.encode(raw).length > 256) throw new TraceParseError("HEADER_TOO_LONG");
  if (raw.length < 55 || /[^\x21-\x7e]/.test(raw) || raw[2] !== "-" || raw[35] !== "-" || raw[52] !== "-") {
    throw new TraceParseError("INVALID_FORMAT");
  }
  const traceId = raw.slice(3, 35);
  const parentId = raw.slice(36, 52);
  const flags = raw.slice(53, 55);
  if (/[^0-9a-f]/.test(raw.slice(0, 2) + traceId + parentId + flags)) throw new TraceParseError("INVALID_HEX");
  const version = Number.parseInt(raw.slice(0, 2), 16);
  if (version === 255) throw new TraceParseError("INVALID_VERSION");
  if (raw.length > 55 && (version === 0 || raw.length < 57 || raw[55] !== "-")) {
    throw new TraceParseError("INVALID_FORMAT");
  }
  if (/^0+$/.test(traceId)) throw new TraceParseError("ZERO_TRACE_ID");
  if (/^0+$/.test(parentId)) throw new TraceParseError("ZERO_PARENT_ID");
  const flagsRaw = Number.parseInt(flags, 16);
  const emittedV00Flags = flagsRaw & 1;
  return { version, traceId, parentId, flagsRaw, emittedV00Flags, isSampled: emittedV00Flags === 1 };
}

export function formatTraceparent(parent: Pick<TraceContext, "traceId" | "parentId" | "flagsRaw">): string {
  const value = ["00", parent.traceId, parent.parentId, parent.flagsRaw & 1 ? "01" : "00"].join("-");
  parseTraceparent(value);
  return value;
}

export type Level = "debug" | "info" | "warn" | "error" | "fatal";
export type DebugMeta = Record<string, string>;

export interface Frame {
  module: string;
  function: string;
  path: string;
  line?: number;
  col?: number;
  in_app: boolean;
}

export interface Breadcrumb {
  timestamp_ns: number;
  category: string;
  message: string;
  level: Level;
}

export interface Envelope {
  schema: typeof ENVELOPE_SCHEMA;
  event_id: string;
  timestamp_ns: number;
  service: string;
  error_type: string;
  message: string;
  level: Level;
  release_sha?: string;
  trace_id?: string;
  span_id?: string;
  problem?: ProblemDetails;
  frames?: readonly Frame[];
  breadcrumbs?: readonly Breadcrumb[];
  tags?: Record<string, string>;
  fingerprint_hint?: readonly string[];
  debug_meta?: DebugMeta;
}

export interface SpanRecord {
  trace_id: string;
  span_id: string;
  parent_span_id?: string;
  name: string;
  start_ns: number;
  end_ns: number;
  status: string;
  attributes?: Record<string, string>;
}

export interface SpanBatch {
  schema: typeof SPANS_SCHEMA;
  service: string;
  spans: readonly SpanRecord[];
}

export type EnvelopeInput = Pick<Envelope, "error_type" | "message"> & Partial<Envelope>;
export type CaptureOptions = Omit<EnvelopeInput, "schema" | "event_id" | "service" | "error_type" | "message">;

export function generateEventId(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

function check(condition: boolean): asserts condition {
  if (!condition) throw new TypeError("Invalid or oversized TraceLoom payload");
}

// serde_json expects a decimal integer token for u64. The largest admissible
// Number is below 2^64, well below JSON.stringify's 1e21 exponent threshold.
// Date.now() has millisecond resolution. Number cannot preserve arbitrary low ns bits.
function nanos(value: number): number {
  check(Number.isInteger(value) && value >= 0 && value < 2 ** 64);
  return value;
}

function id(value: string, size: 16 | 32): string {
  check(typeof value === "string" && value.length === size && !/[^a-f0-9]/.test(value) && !/^0+$/.test(value));
  return value;
}

function token(value: string, limit: number): string {
  check(typeof value === "string" && value.length > 0 && value.length <= limit
    && !/[^a-zA-Z0-9._-]/.test(value) && scrubString(value) === value);
  return value;
}

function level(value: Level): Level {
  check(["debug", "info", "warn", "error", "fatal"].includes(value));
  return value;
}

function position(value?: number): number | undefined {
  if (value !== undefined) check(Number.isInteger(value) && value >= 0 && value <= 0xffffffff);
  return value;
}

function list<T, U>(items: readonly T[], max: number, project: (item: T) => U): U[] {
  check(Array.isArray(items) && items.length <= max);
  const result: U[] = [];
  const length = items.length;
  for (let i = 0; i < length; i++) result.push(project(items[i]));
  return result;
}

function encode(value: object, max: number): string {
  const body = JSON.stringify(value);
  check(body.length <= max && encoder.encode(body).length <= max);
  return body;
}

// Budget input text before matching or truncation. Only freshly projected DTOs
// reach JSON.stringify, never application objects, extensions, or toJSON hooks.
class TextBudget {
  constructor(private remaining: number) {}

  private charge(raw: string): void {
    check(typeof raw === "string" && raw.length <= this.remaining);
    this.remaining -= encoder.encode(raw).length;
    check(this.remaining >= 0);
  }

  text(raw: string, max: number, singleLine = true): string {
    this.charge(raw);
    return scrubString(raw, max, singleLine);
  }

  label(raw: string, max: number): string {
    const clean = this.text(raw, max);
    check(clean.length > 0);
    return clean;
  }

  labels(input?: Record<string, string>, debug = false): Record<string, string> | undefined {
    if (input === undefined) return;
    check(input !== null && typeof input === "object" && !Array.isArray(input));
    const limit = debug ? 16 : 32;
    const output: Record<string, string> = Object.create(null);
    const original: Record<string, string> | undefined = debug ? Object.create(null) : undefined;
    let count = 0;
    for (const raw in input) {
      if (!Object.hasOwn(input, raw)) continue;
      check(++count <= limit);
      if (debug) check(raw.length <= 4096);
      const oversized = !debug && exceedsKeyLimit(raw);
      const key = this.label(oversized ? REDACTED_OVERSIZED : raw, 256);
      check(!Object.hasOwn(output, key));
      if (oversized || isSensitiveKey(raw) || (key !== raw && isSensitiveKey(key))) {
        output[key] = REDACTED_MARKER;
        // Retain the raw debug key for size checks without reading its value.
        if (original) original[raw] = REDACTED_MARKER;
        continue;
      }
      const value = input[raw];
      if (debug) check(value.length <= 4096);
      this.charge(value);
      output[key] = scrubString(value, debug ? 4096 : 2048, true);
      if (original) original[raw] = value;
    }
    if (original) {
      encode(original, 4096);
      encode(output, 4096);
    }
    return output;
  }

  problem(input: ProblemDetails): ProblemDetails {
    const { status, code, trace_id, request_id } = input;
    check(Number.isInteger(status) && status >= 400 && status <= 599);
    check(typeof code === "string" && /^[A-Z][A-Z0-9_]{1,63}$/.test(code));
    const server = status >= 500;
    return {
      // The collector's default registry accepts only the standard problem type.
      type: "about:blank",
      title: server ? serverTitles[status] ?? "Server Error" : this.label(input.title, 256),
      status,
      detail: server ? MASKED_5XX_DETAIL : this.text(input.detail, 1024),
      code,
      trace_id: id(trace_id, 32),
      request_id: token(request_id, 128),
    };
  }
}

const ENVELOPE_LIMIT = 256 * 1024;
const SPANS_LIMIT = 512 * 1024;

export function sanitizeEnvelope(input: EnvelopeInput, service: string, releaseSha?: string): Envelope {
  const budget = new TextBudget(ENVELOPE_LIMIT);
  const { schema = ENVELOPE_SCHEMA, event_id, timestamp_ns = Date.now() * 1_000_000,
    release_sha = releaseSha, trace_id, span_id, frames, breadcrumbs, problem, fingerprint_hint } = input;
  check(schema === ENVELOPE_SCHEMA);
  return {
    schema,
    event_id: event_id === undefined || event_id === "" ? generateEventId() : token(event_id, 64),
    timestamp_ns: nanos(timestamp_ns),
    service: budget.label(input.service ?? service, 64),
    error_type: budget.label(input.error_type, 128),
    message: budget.text(input.message, 2048, false),
    level: level(input.level ?? "error"),
    release_sha: release_sha === undefined ? undefined : budget.label(release_sha, 64),
    trace_id: trace_id === undefined ? undefined : id(trace_id, 32),
    span_id: span_id === undefined ? undefined : id(span_id, 16),
    problem: problem === undefined ? undefined : budget.problem(problem),
    frames: frames === undefined ? undefined : list(frames, 64, frame => ({
      module: budget.text(frame.module, 256),
      function: budget.text(frame.function, 256),
      path: budget.text(frame.path, 2048),
      line: position(frame.line),
      col: position(frame.col),
      in_app: frame.in_app === true,
    })),
    breadcrumbs: breadcrumbs === undefined ? undefined : list(breadcrumbs, 32, crumb => ({
      timestamp_ns: nanos(crumb.timestamp_ns),
      category: budget.text(crumb.category, 256),
      message: budget.text(crumb.message, 2048, false),
      level: level(crumb.level),
    })),
    tags: budget.labels(input.tags),
    fingerprint_hint: fingerprint_hint === undefined ? undefined : list(fingerprint_hint, 4, hint => budget.label(hint, 64)),
    debug_meta: budget.labels(input.debug_meta, true),
  };
}

export function prepareEnvelope(input: EnvelopeInput, service: string, releaseSha?: string) {
  const envelope = sanitizeEnvelope(input, service, releaseSha);
  return { eventId: envelope.event_id, body: encode(envelope, ENVELOPE_LIMIT) };
}

export function encodeSpanBatch(input: SpanBatch): string {
  const budget = new TextBudget(SPANS_LIMIT);
  const { schema, service, spans } = input;
  check(schema === SPANS_SCHEMA && spans.length > 0);
  const batch: SpanBatch = {
    schema,
    service: budget.label(service, 64),
    spans: list(spans, 128, span => {
      const { start_ns, end_ns, parent_span_id } = span;
      check(start_ns <= end_ns);
      return {
        trace_id: id(span.trace_id, 32),
        span_id: id(span.span_id, 16),
        parent_span_id: parent_span_id === undefined ? undefined : id(parent_span_id, 16),
        name: budget.label(span.name, 256),
        start_ns: nanos(start_ns),
        end_ns: nanos(end_ns),
        status: budget.text(span.status, 64),
        attributes: budget.labels(span.attributes),
      };
    }),
  };
  return encode(batch, SPANS_LIMIT);
}
