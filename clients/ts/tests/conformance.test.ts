import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import { describe, test } from "node:test";
import type { TestContext } from "node:test";
import { format, inspect } from "node:util";
import { createBrowserRelayClient } from "../src/browser.js";
import {
  ENVELOPE_SCHEMA, SPANS_SCHEMA, classifyHttpStatus, computeBackoffMs, createTraceLoomClient,
  formatTraceparent, installUncaughtExceptionMonitor, parseRetryAfterMs, parseTraceparent, sanitizeEnvelope,
} from "../src/index.js";
import type { EnvelopeInput, NodeClientConfig, RetryAction, SpanRecord } from "../src/index.js";
import { createObsErrorBoundaryHandler } from "../src/react.js";

const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
const spanId = "00f067aa0ba902b7";
const ingestKey = "tlk_" + randomBytes(8).toString("hex") + "." + randomBytes(32).toString("base64url");
const service = "test-service";
const span: SpanRecord = {
  trace_id: traceId, span_id: spanId, name: "query", start_ns: 10, end_ns: 15, status: "ok",
  attributes: { api_key: "hidden", region: "north" },
};

interface Received {
  method?: string;
  url?: string;
  headers: IncomingHttpHeaders;
  body: string;
  time: number;
}

interface Reply {
  status: number;
  receipt?: object;
  retryAfter?: string;
  location?: string;
}

async function loopback(t: TestContext, replies: Reply[] = []) {
  const requests: Received[] = [];
  let received!: (request: Received) => void;
  const firstRequest = new Promise<Received>(resolve => { received = resolve; });
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => { body += chunk; });
    req.on("end", () => {
      const reply = replies[requests.length] ?? { status: 202 };
      requests.push({ method: req.method, url: req.url, headers: req.headers, body, time: performance.now() });
      if (requests.length === 1) received(requests[0]);
      res.statusCode = reply.status;
      if (reply.retryAfter !== undefined) res.setHeader("Retry-After", reply.retryAfter);
      if (reply.location) res.setHeader("Location", reply.location);
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(reply.receipt ?? {}));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
    server.closeAllConnections();
  }));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const config: NodeClientConfig = {
    endpoint: "http://127.0.0.1:" + address.port, allowInsecureHttpLoopback: true, service, ingestKey,
    baseBackoffMs: 2, maxBackoffMs: 40,
  };
  return { requests, config, firstRequest };
}

function checkPost(request: Received, kind: "envelope" | "spans") {
  assert.equal(request.method, "POST");
  assert.equal(request.url, "/v1/ingest/" + kind);
  assert.ok(request.headers.authorization === "Bearer " + ingestKey);
  assert.equal(request.headers["content-type"], "application/json");
  assert.ok(!request.body.includes(ingestKey));
}

interface RetryCase {
  id: string;
  status: number;
  expected_action: RetryAction;
  retry_after?: string | null;
  max_backoff_ms?: number;
  expected_min_delay_ms?: number;
  expected_max_delay_ms?: number;
}

type RingCase =
  | { id: "rg001-bounded-ring-drops-newest-on-overflow"; capacity: number; enqueue_count: number;
      expected_queued: number; expected_dropped_queue_full: number }
  | { id: "rg002-stable-event-id-across-retries"; attempts: number; expect_identical_event_id: boolean }
  | { id: "rg003-reentrant-panic-guard-skips-nested-capture"; reentrant: boolean; expected_dropped_reentrant: number };

// Compiled tests live in clients/ts/dist-test/tests.
const vectors: {
  suite_id: string;
  default_queue_capacity: number;
  retry_cases: RetryCase[];
  ring_cases: RingCase[];
} = JSON.parse(readFileSync(new URL("../../../../vectors/conf-005-client-contract.json", import.meta.url), "utf8"));
assert.equal(vectors.suite_id, "CONF-005");
assert.equal(vectors.retry_cases.length, 15);
assert.equal(vectors.ring_cases.length, 3);
assert.equal(new Set([...vectors.retry_cases, ...vectors.ring_cases].map(c => c.id)).size, 18);

test("CONF-005 default capacity bounds both adapters before the first drain", async t => {
  const capacity = vectors.default_queue_capacity;
  assert.equal(capacity, 1024);
  t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 202 }));
  for (const client of [
    createTraceLoomClient({ service, ingestKey, endpoint: "https://collector.example.test" }),
    createBrowserRelayClient({ origin: "https://app.example.test", relayUrl: "/telemetry" }),
  ]) {
    for (let i = 0; i <= capacity; i++) {
      assert.equal(client.captureError("Queue", String(i)) !== null, i < capacity);
    }
    assert.equal(client.stats().enqueued, capacity);
    assert.equal(client.stats().droppedQueueFull, 1);
    assert.equal(await client.shutdown(5000), true);
    assert.equal(client.stats().sent, capacity);
  }
});

test("both adapters read service, release and queue limits from prototype getters", async t => {
  const { config, requests } = await loopback(t);
  class Options {
    get service() { return service; }
    get releaseSha() { return "v3"; }
    get queueCapacity() { return 16; }
  }
  class NodeConfig extends Options {
    get endpoint() { return config.endpoint; }
    get ingestKey() { return ingestKey; }
    get allowInsecureHttpLoopback() { return true; }
  }
  class RelayConfig extends Options {
    get origin() { return config.endpoint; }
    get relayUrl() { return "/telemetry"; }
    get headers() { return { "X-Client": "relay" }; }
  }
  for (const client of [createTraceLoomClient(new NodeConfig()), createBrowserRelayClient(new RelayConfig())]) {
    const start = requests.length;
    for (let i = 0; i < 17; i++) {
      assert.equal(client.captureError("Queue", String(i)) !== null, i < 16);
    }
    assert.equal(client.stats().enqueued, 16);
    assert.equal(client.stats().droppedQueueFull, 1);
    assert.equal(await client.shutdown(5000), true);
    assert.equal(requests.length - start, 16);
    for (const [i, request] of requests.slice(start).entries()) {
      if ("relayUrl" in client) {
        assert.equal(request.url, "/telemetry");
        assert.equal(request.headers["x-client"], "relay");
        assert.ok(!request.headers.authorization);
      } else {
        checkPost(request, "envelope");
      }
      const envelope = JSON.parse(request.body);
      assert.equal(envelope.service, service);
      assert.equal(envelope.release_sha, "v3");
      assert.equal(envelope.message, String(i));
    }
  }
});

for (const c of vectors.retry_cases) {
  test(c.id, () => {
    assert.equal(classifyHttpStatus(c.status), c.expected_action);
    if (c.expected_action !== "retry") return;
    const cap = c.max_backoff_ms;
    assert.ok(cap !== undefined);
    const retryAfter = parseRetryAfterMs(c.retry_after, cap);
    for (const attempt of [0, 1, 4, 63, 0xffffffff]) {
      const ceiling = Math.min(100 * 2 ** attempt, cap);
      const min = c.expected_min_delay_ms ?? Math.ceil(ceiling / 2);
      const max = c.expected_max_delay_ms ?? ceiling;
      for (const jitter of [0, 128, 255]) {
        const delay = computeBackoffMs(attempt, 100, cap, retryAfter, jitter);
        assert.equal(delay, min + Math.floor((max - min) * jitter / 255));
      }
    }
  });
}

for (const c of vectors.ring_cases) {
  test(c.id, async t => {
    switch (c.id) {
      case "rg001-bounded-ring-drops-newest-on-overflow": {
        const { config, requests } = await loopback(t);
        const client = createTraceLoomClient({ ...config, queueCapacity: c.capacity });
        for (let i = 0; i < c.enqueue_count; i++) {
          assert.equal(client.captureEnvelope({ event_id: "queue-" + i, error_type: "Queue", message: "" }),
            i < c.expected_queued);
        }
        assert.equal(client.stats().enqueued, c.expected_queued);
        assert.equal(client.stats().droppedQueueFull, c.expected_dropped_queue_full);
        assert.equal(await client.shutdown(5000), true);
        assert.deepEqual(requests.map(r => JSON.parse(r.body).event_id),
          Array.from({ length: c.expected_queued }, (_, i) => "queue-" + i));
        break;
      }
      case "rg002-stable-event-id-across-retries": {
        const replies = Array.from({ length: c.attempts - 1 }, (_, i): Reply =>
          ({ status: 503, retryAfter: i === 0 ? "1" : undefined }));
        replies.push({ status: 202, receipt: { deduplicated: true } });
        const { config, requests } = await loopback(t, replies);
        const client = createTraceLoomClient(config);
        const tags = { state: "initial" };
        const id = client.captureError("Timeout", "key=" + ingestKey, { tags });
        tags.state = "mutated";
        assert.ok(id && /^[0-9a-f]{32}$/.test(id));
        assert.equal(await client.flush(5000), true);
        assert.equal(requests.length, c.attempts);
        for (const request of requests) checkPost(request, "envelope");
        assert.equal(requests.every(r => JSON.parse(r.body).event_id === id), c.expect_identical_event_id);
        assert.ok(requests.every(r => r.body === requests[0].body));
        assert.equal(JSON.parse(requests[0].body).tags.state, "initial");
        assert.ok(requests[1].time - requests[0].time >= 35);
        assert.equal(client.stats().deduplicated, 1);
        assert.equal(client.stats().sent, 1);
        assert.equal(await client.shutdown(0), true);
        break;
      }
      case "rg003-reentrant-panic-guard-skips-nested-capture": {
        const client = createTraceLoomClient({ service, ingestKey, endpoint: "https://collector.example.test" });
        const uninstall = installUncaughtExceptionMonitor(client, { detachedHandoff: false });
        t.after(uninstall);
        let calls = 0;
        t.mock.method(globalThis, "fetch", async () => {
          await Promise.resolve();
          if (++calls === 1 && c.reentrant) {
            (process as NodeJS.EventEmitter).emit(
              "uncaughtExceptionMonitor",
              new Error("nested"),
              "uncaughtException",
            );
          }
          return new Response(null, { status: 202 });
        });
        client.captureError("Outer", "trigger");
        assert.equal(await client.flush(1000), true);
        assert.equal(calls, 1);
        assert.equal(client.stats().droppedReentrant, c.expected_dropped_reentrant);
        assert.equal(await client.shutdown(1000), true);
        break;
      }
      default: assert.fail("Unhandled CONF-005 ring case");
    }
  });
}

test("HTTP-date, clamping, malformed Retry-After and odd backoff ceilings", () => {
  const now = Date.UTC(2027, 0, 1);
  const date = new Date(now + 3000).toUTCString();
  assert.equal(parseRetryAfterMs(date, 5000, now), 3000);
  assert.equal(parseRetryAfterMs(date, 50, now), 50);
  assert.equal(parseRetryAfterMs(date, 5000, now + 4000), 0);
  assert.equal(parseRetryAfterMs("9".repeat(400), 5000), 5000);
  assert.equal(parseRetryAfterMs(" 0\t", 5000), 0);
  for (const invalid of [undefined, null, "", "-1", "1.2", "1e3", "+3", "1\n", "invalid"]) {
    assert.equal(parseRetryAfterMs(invalid, 5000), null);
  }
  assert.equal(computeBackoffMs(0, 101, 500, null, 0), 51);
  assert.equal(computeBackoffMs(1, 101, 500, null, 255), 202);
  assert.equal(computeBackoffMs(3, 101, 500, 0, 128), 0);
  assert.equal(classifyHttpStatus(408), "retry");
  assert.equal(classifyHttpStatus(599), "retry");
  assert.equal(classifyHttpStatus(299), "success");
});

test("loopback 503 then 202, spans, scrubbed fields, terminal 400 and exhaustion", async t => {
  const { config, requests } = await loopback(t, [
    { status: 503, retryAfter: "0" }, { status: 202, receipt: { deduplicated: false } },
    { status: 202, receipt: { accepted: 0, deduplicated: 1 } },
    { status: 400 }, { status: 500 }, { status: 503 },
  ]);
  const client = createTraceLoomClient({ ...config, maxRetries: 1, releaseSha: "build-1" });
  const id = client.captureError("TestError", "Bearer hidden https://user:pass@db.example.test ops@example.test", {
    timestamp_ns: 1798761600000000000,
    trace_id: traceId, span_id: spanId,
    tags: { private_key: "hidden", authorization: "hidden", note: "a\u202eb\x1b[31mc" },
    debug_meta: { password: "hidden" },
    frames: [{ module: "app", path: "/src/" + ingestKey, function: "run", in_app: true }],
    breadcrumbs: [{ timestamp_ns: 1, message: ingestKey, category: "http", level: "info" }],
    fingerprint_hint: ["stable"],
  });
  assert.equal(client.captureSpans({ schema: SPANS_SCHEMA, service, spans: [span] }), true);
  client.captureError("Refusal", "permanent");
  client.captureError("Transient", "exhausted");
  assert.equal(await client.shutdown(5000), true);
  assert.equal(requests.length, 6);
  requests.forEach((request, i) => checkPost(request, i === 2 ? "spans" : "envelope"));
  const first = requests[0].body;
  assert.equal(first, requests[1].body);
  assert.match(first, /"timestamp_ns":1798761600000000000,/);
  assert.doesNotMatch(first, /hidden|user:pass|ops@|\\u001b|\u202e/);
  const env = JSON.parse(first);
  assert.equal(env.event_id, id);
  assert.equal(env.schema, ENVELOPE_SCHEMA);
  assert.equal(env.release_sha, "build-1");
  assert.equal(env.tags.note, "abc");
  assert.equal(env.debug_meta.password, "[REDACTED]");
  const batch = JSON.parse(requests[2].body);
  assert.equal(batch.schema, SPANS_SCHEMA);
  assert.deepEqual(batch.spans[0].attributes, { api_key: "[REDACTED]", region: "north" });
  assert.equal(JSON.parse(requests[3].body).message, "permanent");
  assert.equal(requests[4].body, requests[5].body);
  assert.deepEqual(client.stats(), {
    enqueued: 4, sent: 2, deduplicated: 1, droppedQueueFull: 0,
    droppedPermanent4xx: 1, droppedTransportFailed: 1, droppedReentrant: 0,
  });
});

test("collector URL and key validation, private credentials and redirect refusal", async t => {
  const { config, requests } = await loopback(t, [{ status: 307, location: "/other" }]);
  for (const endpoint of ["http://example.test", "http://127.0.0.2", "http://127.1", "http://2130706433",
    "http://localhost.", "http://localhost@other.test", "https://@example.test", "https://a:b@example.test",
    "https://example.test?", "https://example.test/#", "file:///tmp/collector"]) {
    assert.throws(() => createTraceLoomClient({ ...config, endpoint }), /HTTPS/);
  }
  assert.throws(() => createTraceLoomClient({ ...config, allowInsecureHttpLoopback: false }), /HTTPS/);
  for (const endpoint of ["http://[::1]", "http://localhost:8080", "https://collector.example.test"]) {
    assert.doesNotThrow(() => createTraceLoomClient({ ...config, endpoint }));
  }
  for (const key of ["", "invalid", ingestKey + "x", ingestKey.slice(0, -1), ingestKey + "\n"]) {
    assert.throws(() => createTraceLoomClient({ ...config, ingestKey: key }), /ingest key/);
  }
  const client = createTraceLoomClient({ ...config, maxRetries: 0 });
  for (const representation of [JSON.stringify(client), format(client), inspect(client, { showHidden: true, depth: null })]) {
    assert.ok(!representation.includes(ingestKey));
  }
  client.captureError("Redirect", "refuse");
  assert.equal(await client.shutdown(5000), true);
  assert.equal(requests.length, 1);
  assert.equal(client.stats().droppedTransportFailed, 1);
});

test("monitor is opt-in, fatal, non-suppressing and removable", async t => {
  const { config, requests } = await loopback(t);
  const client = createTraceLoomClient(config);
  const capture = t.mock.method(client, "captureError");
  const before = process.listenerCount("uncaughtException");
  const monitors = process.listenerCount("uncaughtExceptionMonitor");
  const uninstall = installUncaughtExceptionMonitor(client, { detachedHandoff: false });
  t.after(uninstall);
  assert.equal(process.listenerCount("uncaughtException"), before);
  assert.equal(process.listenerCount("uncaughtExceptionMonitor"), monitors + 1);
  (process as NodeJS.EventEmitter).emit(
    "uncaughtExceptionMonitor",
    new Error("fatal " + ingestKey),
    "uncaughtException",
  );
  uninstall();
  assert.equal(process.listenerCount("uncaughtExceptionMonitor"), monitors);
  assert.deepEqual(capture.mock.calls[0].arguments[2], { level: "fatal" });
  assert.equal(client.stats().enqueued, 1);
  assert.equal(await client.shutdown(5000), true);
  assert.equal(requests.length, 1);
  checkPost(requests[0], "envelope");
  assert.equal(JSON.parse(requests[0].body).level, "fatal");
  assert.match(requests[0].body, /"timestamp_ns":\d{19},/);
});

async function checkFatalHandoff(t: TestContext, wrapFetch: boolean) {
  const { config, firstRequest } = await loopback(t);
  const sdk = new URL("../src/index.js", import.meta.url).href;
  const message = wrapFetch ? "fatal_wrapped_fetch_canary" : "fatal_subprocess_canary";
  const source = `
    import { writeSync } from "node:fs";
    import { createTraceLoomClient, installUncaughtExceptionMonitor } from ${JSON.stringify(sdk)};
    if (${wrapFetch}) {
      const orig = globalThis.fetch;
      globalThis.fetch = (input, init) => orig(input, init);
    }
    const client = createTraceLoomClient({
      endpoint: process.env.COLLECTOR_URL, ingestKey: process.env.INGEST_KEY,
      service: "crash-test", allowInsecureHttpLoopback: true,
    });
    const capture = client.captureError;
    client.captureError = (...args) => {
      const id = capture(...args);
      if (id) writeSync(1, id);
      return id;
    };
    installUncaughtExceptionMonitor(client);
    throw new Error(${JSON.stringify(message)});
  `;
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], {
    env: { COLLECTOR_URL: config.endpoint, INGEST_KEY: ingestKey },
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 5000,
  });
  let capturedId = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => { capturedId += chunk; });
  const [code, signal] = await once(child, "close");
  assert.equal(signal, null);
  assert.equal(code, 1);
  assert.match(capturedId, /^[0-9a-f]{32}$/);
  const request = await firstRequest;
  checkPost(request, "envelope");
  assert.ok(Buffer.byteLength(request.body) <= 32 * 1024);
  const env = JSON.parse(request.body);
  assert.equal(env.event_id, capturedId);
  assert.equal(env.level, "fatal");
  assert.equal(env.message, message);
  assert.equal(env.service, "crash-test");
}

test("uncaught exception exits 1 and hands the same fatal event to a detached sender",
  { timeout: 10000 }, t => checkFatalHandoff(t, false));
test("wrapping global fetch after import preserves fatal handoff and exit code 1",
  { timeout: 10000 }, t => checkFatalHandoff(t, true));

test("u64, structural and encoded byte limits apply before enqueue", async t => {
  const { config, requests } = await loopback(t);
  const client = createTraceLoomClient(config);
  const input = { error_type: "Limit", message: "" };
  for (const timestamp_ns of [-1, 1.5, Infinity, NaN, 2 ** 64, 1e21]) {
    assert.equal(client.captureEnvelope({ ...input, timestamp_ns }), false);
  }
  const exact = '"'.repeat(2044);
  assert.equal(client.captureEnvelope({ ...input, debug_meta: { k: exact } }), true);
  assert.equal(client.captureEnvelope({ ...input, debug_meta: { k: exact + "x" } }), false);
  assert.equal(client.captureEnvelope({ ...input, debug_meta: { password: "x", k: "a".repeat(4070) } }), false);
  const many = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [String(i), "v"]));
  assert.equal(client.captureEnvelope({ ...input, debug_meta: many }), false);
  const frame = { module: "app", function: "fn", path: '"'.repeat(2048), in_app: true };
  assert.equal(client.captureEnvelope({ ...input, frames: Array(64).fill(frame) }), false);
  assert.equal(client.captureEnvelope({ ...input, message: "a".repeat(262145) }), false);
  assert.equal(client.captureEnvelope({ ...input, event_id: ingestKey }), false);
  assert.equal(client.captureSpans({ service, schema: SPANS_SCHEMA, spans: [{ ...span, end_ns: 0 }] }), false);
  const big = { ...span, attributes: { k: '"'.repeat(2048) } };
  assert.equal(client.captureSpans({ service, schema: SPANS_SCHEMA, spans: Array(128).fill(big) }), false);
  assert.equal(await client.shutdown(5000), true);
  assert.equal(requests.length, 1);
});

describe("obs-kit-ts@7b25d49 wire parity", () => {
  const ids = traceId + "-" + spanId;
  const masked = "An internal error occurred. Reference trace_id when contacting support.";

  test("traceparent keeps raw flags and emits only the sampled bit in v00", () => {
    const v00 = parseTraceparent("00-" + ids + "-00");
    assert.deepEqual(v00, { version: 0, traceId, parentId: spanId, flagsRaw: 0, emittedV00Flags: 0, isSampled: false });
    assert.equal(formatTraceparent(v00), "00-" + ids + "-00");
    const v01 = parseTraceparent("01-" + ids + "-ab-extra");
    assert.deepEqual(v01, { version: 1, traceId, parentId: spanId, flagsRaw: 171, emittedV00Flags: 1, isSampled: true });
    assert.equal(formatTraceparent(v01), "00-" + ids + "-01");
  });

  test("traceparent rejects invalid IDs, versions, encodings and oversized headers", () => {
    const longest = ("01-" + ids + "-01-").padEnd(256, "x");
    assert.equal(parseTraceparent(longest).version, 1);
    for (const [raw, code] of [
      ["ff-" + ids + "-01", "INVALID_VERSION"],
      ["00-" + ids + "-01-more", "INVALID_FORMAT"],
      ["00-" + ids.toUpperCase() + "-00", "INVALID_HEX"],
      ["00-" + "0".repeat(32) + "-" + spanId + "-00", "ZERO_TRACE_ID"],
      ["00-" + traceId + "-" + "0".repeat(16) + "-00", "ZERO_PARENT_ID"],
      [longest + "x", "HEADER_TOO_LONG"],
    ]) {
      assert.throws(() => parseTraceparent(raw), { name: "TraceParseError", code });
    }
  });

  test("5xx ProblemDetails mask private text and omit field_errors", () => {
    const problem = {
      type: "/internal", title: "private title", status: 503, detail: "private detail", code: "UNAVAILABLE",
      trace_id: traceId, request_id: "req-1", field_errors: [{ field: "email", code: "BAD", message: "private" }],
    };
    const env = sanitizeEnvelope({ error_type: problem.code, message: "ops@example.test", problem }, service);
    assert.deepEqual(env.problem, {
      type: "about:blank", title: "Service Unavailable", status: 503, detail: masked,
      code: "UNAVAILABLE", trace_id: traceId, request_id: "req-1",
    });
    assert.equal(env.message, "[REDACTED]");
  });

  test("ObsErrorBoundary forwards a frozen render diagnostic with component names", () => {
    const diagnostic = Object.freeze({
      code: "CLIENT_RENDER_ERROR", title: "Unexpected application error", detail: masked,
      traceId, requestId: "req-2",
    });
    const info = Object.freeze({ ...diagnostic, diagnostic, problem: null, componentStack: ["Checkout", "App"] as const });
    const captured: EnvelopeInput[] = [];
    const handler = createObsErrorBoundaryHandler({
      captureEnvelope(input) { captured.push(input); return true; },
    });
    handler(info);
    assert.equal(captured.length, 1);
    const [env] = captured;
    assert.equal(env.error_type, diagnostic.code);
    assert.equal(env.message, masked);
    assert.equal(env.trace_id, traceId);
    assert.equal(env.tags?.request_id, diagnostic.requestId);
    assert.equal(env.service, "browser");
    assert.equal(env.release_sha, undefined);
    assert.equal(env.problem, undefined);
    assert.deepEqual(env.frames?.map(frame => frame.function), info.componentStack);
  });
});
