import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import {
  TRACELOOM_INTERNAL_REQUEST, createBrowserRelayClient, installBrowserErrorHandlers, isTraceLoomRequest,
} from "../src/browser.js";
import type { BrowserRelayClient } from "../src/browser.js";
import { createTraceLoomClient } from "../src/index.js";
import { createObsErrorBoundaryHandler } from "../src/react.js";
import type { ObsErrorInfo } from "../src/react.js";
import { CLIENT_RELEASE_SHA, CLIENT_SERVICE, createQueuedClient } from "../src/retry.js";
import { ENVELOPE_SCHEMA, SPANS_SCHEMA } from "../src/wire.js";
import type { EnvelopeInput } from "../src/wire.js";

const origin = "https://app.example.test";
const relayUrl = "/telemetry";
const config = { origin, relayUrl, service: "web" };
const traceId = "4bf92f3577b34da6a3ce929d0e0e4736";

test("relative and absolute same-origin POST, credentials and immutable headers", async t => {
  const calls: { url: string; init?: RequestInit; receiver: unknown }[] = [];
  t.mock.method(globalThis, "fetch", async function (this: unknown, url: unknown, init?: RequestInit) {
    calls.push({ url: String(url), init, receiver: this });
    return new Response(null, { status: 204 });
  });
  for (const url of [relayUrl, origin + relayUrl]) {
    const headers = new Headers({ "x-csrf-token": "app-csrf" });
    const client = createBrowserRelayClient({ ...config, relayUrl: url, headers });
    assert.equal(client.relayUrl, origin + relayUrl);
    assert.equal(Reflect.set(client, "relayUrl", "/other"), false);
    headers.set("Authorization", "Bearer tlk_forbidden");
    assert.ok(client.captureError("Render", "failed"));
    assert.equal(await client.shutdown(1000), true);
    assert.equal(client.stats().sent, 1);
  }
  assert.equal(calls.length, 2);
  for (const { url, init, receiver } of calls) {
    assert.equal(url, origin + relayUrl);
    assert.ok(receiver === globalThis);
    assert.ok(init);
    assert.equal(isTraceLoomRequest(url, init), true);
    assert.equal(Object.getOwnPropertyDescriptor(init, TRACELOOM_INTERNAL_REQUEST)?.enumerable, false);
    assert.equal(isTraceLoomRequest(url, { ...init }), false);
    assert.equal(init.method, "POST");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.mode, "same-origin");
    assert.equal(init.redirect, "error");
    assert.ok(init.signal instanceof AbortSignal);
    const headers = new Headers(init.headers);
    assert.equal(headers.get("content-type"), "application/json");
    assert.equal(headers.get("x-csrf-token"), "app-csrf");
    assert.equal(headers.has("authorization"), false);
    assert.equal(JSON.parse(String(init.body)).schema, ENVELOPE_SCHEMA);
  }
});

test("method-only relay delegates remain compatible and the factory exposes a string URL", async () => {
  const client = createBrowserRelayClient({ ...config, fetch: globalThis.fetch });
  const url: string = client.relayUrl;
  const delegate: BrowserRelayClient = {
    captureError: client.captureError,
    captureEnvelope: client.captureEnvelope,
    captureSpans: client.captureSpans,
    stats: client.stats,
    flush: client.flush,
    shutdown: client.shutdown,
  };
  assert.equal(url, origin + relayUrl);
  assert.equal(await delegate.shutdown(0), true);
});

test("only an explicit internal request marker excludes fetch instrumentation", () => {
  assert.equal(TRACELOOM_INTERNAL_REQUEST, Symbol.for("traceloom.internalRequest"));
  const marked = { [TRACELOOM_INTERNAL_REQUEST]: true };
  const throwing = { get [TRACELOOM_INTERNAL_REQUEST]() { throw new Error("unreadable"); } };
  assert.equal(isTraceLoomRequest(origin + relayUrl, { method: "POST" }), false);
  assert.equal(isTraceLoomRequest({ [TRACELOOM_INTERNAL_REQUEST]: 1 }), false);
  assert.equal(isTraceLoomRequest(Object.create(marked)), false);
  assert.equal(isTraceLoomRequest(null, throwing), false);
  assert.equal(isTraceLoomRequest(marked, throwing), true);
  assert.equal(isTraceLoomRequest(throwing, marked), true);
});

test("missing fetch settles as a transport failure without adopting a later wrapper", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  Reflect.set(globalThis, "fetch", undefined);
  const client = createBrowserRelayClient({ ...config, maxRetries: 0 });
  globalThis.fetch = async () => new Response(null, { status: 202 });
  assert.ok(client.captureError("Error", "no transport"));
  assert.equal(await client.shutdown(1000), true);
  assert.equal(client.stats().droppedTransportFailed, 1);
});

test("cross-origin, non-HTTP, ambiguous and credential-bearing URLs are refused", () => {
  for (const url of ["https://other.example.test/x", "https://app.example.test:8443/x",
    "http://app.example.test/x", "//evil.test/x", "//app.example.test/x", "/\\evil.test/x",
    "javascript:alert(1)", "data:text/plain,hi", "telemetry", "https://user@app.example.test/x",
    "blob:" + origin + "/id", "/\n/evil.test/x"]) {
    assert.throws(() => createBrowserRelayClient({ ...config, relayUrl: url }), /same-origin/);
  }
});

test("refuse key properties, names and values anywhere in relay config", () => {
  const refused: object[] = [
    { ingestKey: undefined }, { apiKey: "" }, { token: "secret" }, { relayUrl: "/x?key=tlk_forbidden" },
    { service: "tlk_forbidden" }, { nested: { list: ["tlk_forbidden"] } },
    { headers: { "X-TraceLoom-Key": "forbidden" } }, { headers: { "x-custom": "prefix tlk_forbidden" } },
    { headers: { "x-tlk_forbidden": "anything" } }, { headers: { Authorization: "Bearer tlk_forbidden" } },
    { headers: new Headers({ "X-TraceLoom-Key": "anything" }) },
    { headers: new Headers({ "X-Other": "x-traceloom-key" }) },
    { headers: [["Authorization", "Bearer tlk_forbidden"]] },
  ];
  for (const extra of refused) {
    const input = Object.assign({}, config, extra);
    assert.throws(() => createBrowserRelayClient(input), /credentials are forbidden/);
  }
});

test("relay credential checks cover inherited properties and tolerate cycles", () => {
  class Relay {
    get origin() { return origin; }
    get relayUrl() { return relayUrl; }
    get self() { return this; }
  }
  class WithKey extends Relay { get ingestKey() { return undefined; } }
  class WithHeader extends Relay { get headers() { return { "X-TraceLoom-Key": "forbidden" }; } }
  class WithValue extends Relay { get other() { return "tlk_forbidden"; } }
  assert.doesNotThrow(() => createBrowserRelayClient(new Relay()));
  for (const input of [new WithKey(), new WithHeader(), new WithValue()]) {
    assert.throws(() => createBrowserRelayClient(input), /credentials are forbidden/);
  }
});

test("only unreadable unrelated inherited values are skipped during credential checks", () => {
  class Relay {
    origin = origin;
    relayUrl = relayUrl;
    fetch = globalThis.fetch;
    get unrelated(): never { throw new Error("unrelated"); }
  }
  class WithValue extends Relay { get other() { return "tlk_forbidden"; } }
  class WithKey extends Relay { get token(): never { throw new Error("unreadable"); } }
  class WithBrokenOption extends Relay { get service(): string { throw new Error("service unavailable"); } }
  assert.doesNotThrow(() => createBrowserRelayClient(new Relay()));
  for (const input of [new WithValue(), new WithKey()]) {
    assert.throws(() => createBrowserRelayClient(input), /credentials are forbidden/);
  }
  assert.throws(() => createBrowserRelayClient(new WithBrokenOption()), /service unavailable/);
  const own = Object.defineProperty(new Relay(), "extra", { get() { throw new Error("own getter"); } });
  assert.throws(() => createBrowserRelayClient(own), /own getter/);
});

test("relay retries are byte-stable, re-entrant capture is dropped and permanent errors settle", async t => {
  t.mock.method(process, "getBuiltinModule", () => undefined);
  const bodies: string[] = [];
  const times: number[] = [];
  t.mock.method(globalThis, "fetch", async (_url: unknown, init?: RequestInit) => {
    bodies.push(String(init?.body));
    times.push(performance.now());
    if (bodies.length === 1) {
      client.captureError("Nested", "from fetch");
      return new Response(null, { status: 429, headers: { "Retry-After": "1" } });
    }
    if (bodies.length === 2) return new Response('{"deduplicated":true}', { status: 202 });
    return new Response(null, { status: 400 });
  });
  const client = createBrowserRelayClient({ ...config, fetch: globalThis.fetch, maxBackoffMs: 40, baseBackoffMs: 1 });
  const id = client.captureError("Error", "retry me");
  client.captureError("BadRequest", "permanent");
  assert.equal(await client.flush(2000), true);
  assert.equal(bodies.length, 3);
  assert.equal(bodies[0], bodies[1]);
  assert.equal(JSON.parse(bodies[0]).event_id, id);
  assert.ok(times[1] - times[0] >= 35);
  assert.deepEqual(client.stats(), {
    enqueued: 2, sent: 1, deduplicated: 1, droppedPermanent4xx: 1,
    droppedQueueFull: 0, droppedReentrant: 1, droppedTransportFailed: 0,
  });
  assert.equal(await client.shutdown(0), true);
});

test("host async storage drops a relay hook after await but admits unrelated captures", async t => {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  const messages: string[] = [];
  t.mock.method(globalThis, "fetch", async (_url: unknown, init?: RequestInit) => {
    messages.push(JSON.parse(String(init?.body)).message);
    if (messages.length === 1) {
      await pending;
      client.captureError("HookAfterAwait", "drop");
    }
    return new Response(null, { status: 202 });
  });
  const client = createBrowserRelayClient(config);
  assert.ok(client.captureError("Error", "first"));
  await Promise.resolve();
  assert.deepEqual(messages, ["first"]);
  assert.ok(client.captureError("Unrelated", "ok"));
  release();
  assert.equal(await client.flush(1000), true);
  assert.deepEqual(messages, ["first", "ok"]);
  assert.equal(client.stats().sent, 2);
  assert.equal(client.stats().droppedReentrant, 1);
  assert.equal(await client.shutdown(1000), true);
});

test("without host async storage a preinstalled global fetch wrapper is refused before any POST", t => {
  t.mock.method(process, "getBuiltinModule", () => undefined);
  let posts = 0;
  let client: BrowserRelayClient;
  t.mock.method(globalThis, "fetch", () => {
    posts++;
    return Promise.resolve(new Response(null, { status: 202 })).then(response => {
      client.captureError("ThenHook", "reported fetch");
      return response;
    });
  });
  assert.throws(() => { client = createBrowserRelayClient({ origin, relayUrl }); }, {
    name: "TypeError",
    message: "Browser relay requires an explicit unwrapped or isTraceLoomRequest-excluding fetch option when host async context is unavailable",
  });
  assert.equal(posts, 0);
});

for (const mode of ["explicit raw fetch", "marker check"]) {
  test(mode + " excludes relay POSTs from then, timer and await hooks without async storage", async t => {
    t.mock.method(process, "getBuiltinModule", () => undefined);
    const original = globalThis.fetch;
    t.after(() => { globalThis.fetch = original; });
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    const posts: string[] = [];
    const observed: string[] = [];
    const reports: Promise<string | null>[] = [];
    let skipped = 0;
    const rawFetch: typeof globalThis.fetch = async (input, init) => {
      if (String(input) === origin + relayUrl) {
        posts.push(JSON.parse(String(init?.body)).error_type);
        if (posts.length === 2) await pending;
      }
      return new Response(null, { status: 202 });
    };
    const wrappedFetch: typeof globalThis.fetch = async (input, init) => {
      if (mode === "marker check" && isTraceLoomRequest(input, init)) {
        skipped++;
        return rawFetch(input, init);
      }
      observed.push(String(input));
      const response = rawFetch(input, init);
      reports.push(response.then(() => client.captureError("ThenHook", String(input))));
      reports.push(new Promise(resolve => {
        setTimeout(() => resolve(client.captureError("TimerHook", String(input))), 0);
      }));
      const result = await response;
      reports.push(Promise.resolve(client.captureError("AwaitHook", String(input))));
      return result;
    };
    globalThis.fetch = wrappedFetch;
    const client = createBrowserRelayClient({ ...config, fetch: mode === "explicit raw fetch" ? rawFetch : wrappedFetch });

    assert.ok(client.captureError("Initial", "first"));
    assert.equal(await client.flush(1000), true);
    assert.deepEqual(posts, ["Initial"]);
    assert.deepEqual(observed, []);
    assert.equal(client.stats().sent, 1);

    // Hold a second POST open while all three application hooks report.
    assert.ok(client.captureError("Pending", "second"));
    await Promise.resolve();
    assert.deepEqual(posts, ["Initial", "Pending"]);
    const appUrl = origin + "/app";
    await globalThis.fetch(appUrl);
    assert.equal(reports.length, 3);
    assert.ok((await Promise.all(reports)).every(Boolean));
    assert.equal(client.stats().enqueued, 5);
    assert.deepEqual(posts, ["Initial", "Pending"]);
    release();
    assert.equal(await client.shutdown(1000), true);
    assert.deepEqual(observed, [appUrl]);
    assert.deepEqual(posts, ["Initial", "Pending", "ThenHook", "AwaitHook", "TimerHook"]);
    assert.equal(skipped, mode === "marker check" ? 5 : 0);
    assert.equal(client.stats().sent, 5);
    assert.equal(client.stats().droppedReentrant, 0);
  });
}

test("throwing host context lookup cannot escape any capture method", async () => {
  let broken = true;
  const client = createQueuedClient(config, async () => new Response(null, { status: 202 }), () => {
    if (broken) throw new Error("context unavailable");
    return false;
  });
  assert.equal(client.captureError("Error", "first"), null);
  assert.equal(client.captureEnvelope({ error_type: "Error", message: "second" }), false);
  assert.equal(client.captureSpans({
    schema: SPANS_SCHEMA, service: config.service,
    spans: [{ trace_id: traceId, span_id: "00f067aa0ba902b7", name: "load", start_ns: 1, end_ns: 2, status: "ok" }],
  }), false);
  broken = false;
  assert.ok(client.captureError("Error", "recovered"));
  assert.equal(await client.shutdown(1000), true);
  assert.equal(client.stats().sent, 1);
});

test("structured and throwing stack formatters cannot disrupt pending Node or browser exports", async t => {
  t.mock.method(process, "getBuiltinModule", () => undefined);
  const original = Error.prepareStackTrace;
  t.after(() => { Error.prepareStackTrace = original; });
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  let calls = 0;
  const transport = async () => {
    calls++;
    await pending;
    return new Response(null, { status: 202 });
  };
  const clients = [
    createBrowserRelayClient({ ...config, fetch: transport }),
    createTraceLoomClient({
      service: "node", endpoint: "https://collector.example.test", fetch: transport,
      ingestKey: "tlk_" + randomBytes(8).toString("hex") + "." + randomBytes(32).toString("base64url"),
    }),
  ];
  for (const client of clients) assert.ok(client.captureError("First", "pending"));
  await Promise.resolve();
  assert.equal(calls, 2);
  try {
    Error.prepareStackTrace = () => ({ structured: true });
    for (const client of clients) assert.ok(client.captureError("Structured", "unrelated"));
    Error.prepareStackTrace = () => { throw new Error("boom"); };
    for (const client of clients) assert.ok(client.captureError("Throwing", "unrelated"));
  } finally {
    Error.prepareStackTrace = original;
    release();
  }
  for (const client of clients) {
    assert.equal(await client.shutdown(1000), true);
    assert.equal(client.stats().sent, 3);
    assert.equal(client.stats().droppedReentrant, 0);
  }
});

test("flush and shutdown count in-flight work and honor independent deadlines", async t => {
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  t.mock.method(globalThis, "fetch", async () => {
    await gate;
    return new Response(null, { status: 202 });
  });
  const client = createBrowserRelayClient(config);
  client.captureError("First", "in flight");
  assert.ok(client.captureError("Second", "queued"));
  assert.equal(await client.flush(5), false);
  const pending = client.flush(2000);
  assert.equal(await client.shutdown(5), false);
  assert.equal(client.captureError("Closed", "refused"), null);
  assert.equal(client.captureEnvelope({ error_type: "Closed", message: "refused" }), false);
  release();
  assert.equal(await pending, true);
  assert.equal(await client.shutdown(1000), true);
  assert.equal(client.stats().sent, 2);
});

test("request timeout retries with a fresh signal then drops once", async t => {
  const signals: AbortSignal[] = [];
  t.mock.method(globalThis, "fetch", (_url: unknown, init?: RequestInit) => new Promise<Response>((_, reject) => {
    const signal = init?.signal;
    if (!signal) return reject(new Error("missing signal"));
    signals.push(signal);
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  }));
  const client = createBrowserRelayClient({ ...config, requestTimeoutMs: 10, maxRetries: 1, baseBackoffMs: 0 });
  client.captureError("Timeout", "");
  assert.equal(await client.shutdown(2000), true);
  assert.equal(signals.length, 2);
  assert.notEqual(signals[0], signals[1]);
  assert.ok(signals.every(signal => signal.aborted));
  assert.equal(client.stats().droppedTransportFailed, 1);
});

test("browser listeners coexist, preserve defaults and uninstall cleanly", async t => {
  const bodies: string[] = [];
  t.mock.method(globalThis, "fetch", async (_url: unknown, init?: RequestInit) => {
    bodies.push(String(init?.body));
    return new Response(null, { status: 202 });
  });
  const client = createBrowserRelayClient(config);
  const target = new EventTarget();
  let existing = 0;
  target.addEventListener("error", () => { existing++; });
  target.addEventListener("unhandledrejection", () => { existing++; });
  const uninstall = installBrowserErrorHandlers(client, target);
  function fire() {
    assert.equal(target.dispatchEvent(Object.assign(new Event("error", { cancelable: true }),
      { error: new TypeError("Bearer hidden") })), true);
    assert.equal(target.dispatchEvent(Object.assign(new Event("unhandledrejection", { cancelable: true }),
      { reason: "ops@example.test" })), true);
  }
  fire();
  uninstall();
  fire();
  assert.equal(await client.shutdown(1000), true);
  assert.equal(existing, 4);
  assert.deepEqual(bodies.map(body => JSON.parse(body).error_type), ["TypeError", "UnhandledRejection"]);
  assert.doesNotMatch(bodies.join(""), /hidden|ops@/);
});

const diagnostic = {
  title: "Invalid input", detail: "Rejected ops@example.test", code: "CLIENT_ERROR",
  traceId, requestId: "req-1",
};
const problem = {
  type: "about:blank", title: diagnostic.title, detail: diagnostic.detail, status: 400, code: diagnostic.code,
  trace_id: traceId, request_id: diagnostic.requestId, field_errors: [{ field: "name", code: "BAD", message: "hidden" }],
};
const info = {
  ...diagnostic, diagnostic, problem, componentStack: ["App", "Bearer hidden", "user@example.test", "\x1b[31mForm\u202e"],
} as const;

test("ObsErrorBoundary inherits the relay service and release unless overridden", async () => {
  const captured: EnvelopeInput[] = [];
  const client = createBrowserRelayClient({
    origin, relayUrl, service: "checkout", releaseSha: "sha-9",
    fetch: async (_url: unknown, init?: RequestInit) => {
      captured.push(JSON.parse(String(init?.body)));
      return new Response(null, { status: 202 });
    },
  });
  for (const key of [CLIENT_SERVICE, CLIENT_RELEASE_SHA]) {
    assert.equal(Object.getOwnPropertyDescriptor(client, key)?.enumerable, false);
  }
  assert.equal(JSON.stringify(client), "{}");
  assert.doesNotMatch(Object.keys(client).join(","), /service|release/i);
  assert.ok(client.captureError("Error", "direct"));
  createObsErrorBoundaryHandler(client)(info);
  createObsErrorBoundaryHandler(client, { service: "override", releaseSha: "sha-10" })(info);
  assert.equal(await client.shutdown(1000), true);
  assert.deepEqual(captured.map(e => [e.service, e.release_sha]), [
    ["checkout", "sha-9"], ["checkout", "sha-9"], ["override", "sha-10"],
  ]);
});

test("ObsErrorBoundary callback projects a scrubbed envelope before capture and chains onError", () => {
  const captured: EnvelopeInput[] = [];
  const forwarded: ObsErrorInfo[] = [];
  const handler = createObsErrorBoundaryHandler({
    captureEnvelope(envelope) { captured.push(envelope); return true; },
  }, {
    service: "render", releaseSha: "build-7",
    onError(value) { forwarded.push(value); throw new Error("wrapped callback failed"); },
  });
  assert.doesNotThrow(() => handler(info));
  assert.equal(forwarded[0], info);
  assert.equal(captured.length, 1);
  const envelope = captured[0];
  assert.equal(envelope.schema, ENVELOPE_SCHEMA);
  assert.equal(envelope.error_type, info.code);
  assert.equal(envelope.service, "render");
  assert.equal(envelope.release_sha, "build-7");
  assert.equal(envelope.trace_id, traceId);
  assert.equal(envelope.problem?.request_id, info.requestId);
  assert.equal(Object.keys(envelope.problem ?? {}).length, 7);
  assert.equal(envelope.frames?.[0].function, "App");
  assert.equal(envelope.frames?.[3].function, "Form");
  assert.doesNotMatch(JSON.stringify(envelope), /hidden|@example|\\u001b|\u202e|field_errors/);
});

test("a throwing capture cannot suppress the wrapped handler", () => {
  let called = false;
  const handler = createObsErrorBoundaryHandler({
    captureEnvelope() { throw new Error("capture failed"); },
  }, { onError() { called = true; } });
  assert.doesNotThrow(() => handler({ ...diagnostic, problem: null }));
  assert.equal(called, true);
});

test("5xx diagnostics stay masked when projected into the envelope message", () => {
  const captured: EnvelopeInput[] = [];
  const handler = createObsErrorBoundaryHandler({
    captureEnvelope(envelope) { captured.push(envelope); return true; },
  });
  handler({
    ...diagnostic, detail: "internal diagnostic",
    problem: { ...problem, status: 503, title: "internal title", detail: "internal diagnostic" },
  });
  assert.equal(captured[0].problem?.title, "Service Unavailable");
  assert.equal(captured[0].message, captured[0].problem?.detail);
  assert.doesNotMatch(JSON.stringify(captured), /internal diagnostic|internal title/);
});
