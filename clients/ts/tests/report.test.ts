import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { createBrowserRelayReporter, isTraceLoomRequest } from "../src/browser.js";
import {
  createTraceLoomClient, createTraceLoomReporter, ENVELOPE_SCHEMA, isSensitiveKey, isSensitiveKeyWithExtras,
  REDACTED_MARKER, SPANS_SCHEMA, tokenizeKey,
} from "../src/index.js";
import type { Envelope, SpanBatch } from "../src/index.js";
import {
  adaptClientToReporter, createBrowserRelayReporter as browserFactory, createReporterFromConfig,
  DEFAULT_BROWSER_RELAY_PATH, FLEET_PILOT_QUEUE_CAPACITY,
} from "../src/report.js";
import type { Reporter, SafeErrorLike, SafeSpanLike, TraceLoomReporter } from "../src/report.js";

const key = "tlk_" + randomBytes(8).toString("hex") + "." + randomBytes(32).toString("base64url");
const config = { driver: "traceloom", url: "https://collector.example.test", service: "api", key };
const origin = "https://app.example.test";
const trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
const span_id = "00f067aa0ba902b7";
const event: SafeErrorLike = {
  code: "BAD_INPUT", severity: "warn", message: "invalid", timestamp_ns: 1798761600000000000,
  trace_id, span_id, request_id: "req-1", frames: [], tags: {}, fingerprint_hint: [],
};
const span: SafeSpanLike = {
  trace_id, span_id, operation: "query", start_ns: 10, end_ns: 15, status: "ok", attributes: {},
};
const accept: typeof globalThis.fetch = () => Promise.resolve(new Response(null, { status: 202 }));

interface Post {
  method?: string;
  url?: string;
  headers: IncomingHttpHeaders;
  body: string;
}

async function loopback(t: TestContext) {
  const posts: Post[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => { body += chunk; });
    req.on("end", () => {
      posts.push({ method: req.method, url: req.url, headers: req.headers, body });
      res.writeHead(202).end();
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
  return { posts, url: "http://127.0.0.1:" + address.port };
}

test("disabled and unsupported drivers never read credentials or transport options", () => {
  const unused = (driver: string) => ({
    driver,
    get key(): never { throw new Error("unused key"); },
    get url(): never { throw new Error("unused URL"); },
  });
  const options = { get fetch(): never { throw new Error("unused transport"); } };
  assert.equal(createReporterFromConfig(null, options), null);
  assert.equal(createReporterFromConfig(undefined, options), null);
  for (const driver of ["noop", " NoOp "]) {
    assert.equal(createReporterFromConfig(unused(driver), options), null);
  }
  for (const driver of ["", "other", "TRACELOOM", " traceloom "]) {
    assert.throws(() => createReporterFromConfig(unused(driver), options), TypeError);
  }
});

test("active configs require a valid key, service and explicit loopback opt-in", () => {
  for (const invalid of [undefined, "", key.slice(1), key + "x", { exposeSecret: () => "invalid" }]) {
    assert.throws(() => createReporterFromConfig({ ...config, key: invalid }), TypeError);
  }
  assert.throws(() => createReporterFromConfig({ ...config, service: undefined }), TypeError);
  assert.throws(() => createReporterFromConfig({ ...config, service: "" }, { defaultService: "fallback" }), TypeError);
  assert.throws(() => createReporterFromConfig({ ...config, queue_capacity: 0 }), RangeError);
  assert.throws(() => createReporterFromConfig({ ...config, url: "http://127.0.0.1" }), TypeError);
  for (const url of ["http://127.1", "http://example.test"]) {
    assert.throws(() => createReporterFromConfig({ ...config, url, allow_insecure_loopback_http: true }), TypeError);
  }
});

test("non-canonical base64url padding bits are refused even for a 64-character key", () => {
  const nonCanonical = key.slice(0, -1) + "B";
  assert.throws(() => createReporterFromConfig({ ...config, key: nonCanonical }), {
    name: "TypeError", message: "Invalid TraceLoom ingest key",
  });
});

async function checkCapacity(reporter: TraceLoomReporter, capacity: number) {
  // All admissions happen before the queue's first drain microtask.
  for (let i = 0; i < capacity; i++) assert.equal(reporter.tryError(event), true);
  assert.equal(reporter.tryError(event), false);
  assert.equal(reporter.stats().enqueued, capacity);
  assert.equal(reporter.stats().droppedQueueFull, 1);
  assert.equal(await reporter.shutdown(5000), true);
  assert.equal(reporter.stats().sent, capacity);
  assert.equal(reporter.tryError(event), false);
  assert.equal(reporter.trySpans([span]), false);
}

test("Node and browser reporters use the pilot queue limit and preserve explicit limits", async () => {
  assert.equal(FLEET_PILOT_QUEUE_CAPACITY, 64);
  for (const queueCapacity of [undefined, 16]) {
    const node = createReporterFromConfig({ ...config, queue_capacity: queueCapacity }, { fetch: accept });
    assert.ok(node);
    await checkCapacity(node, queueCapacity ?? 64);
    await checkCapacity(createBrowserRelayReporter({ origin, queueCapacity, fetch: accept }), queueCapacity ?? 64);
  }
});

test("Node keeps the configured service and honors a zero retry budget", async () => {
  const services: string[] = [];
  const reporter = createReporterFromConfig(config, {
    defaultService: "fallback", maxRetries: 0,
    fetch: (_input, init) => {
      services.push(JSON.parse(String(init?.body)).service);
      return Promise.resolve(new Response(null, { status: 503 }));
    },
  });
  assert.ok(reporter);
  assert.equal(reporter.tryError(event), true);
  assert.equal(await reporter.shutdown(5000), true);
  assert.deepEqual(services, [config.service]);
  assert.equal(reporter.stats().droppedTransportFailed, 1);
});

test("Node delivers a scrubbed error and 129 same-service spans in two ordered batches over HTTP", async t => {
  const { posts, url } = await loopback(t);
  let exposures = 0;
  const active = Object.freeze({
    driver: "traceloom", url, key: { exposeSecret() { exposures++; return key; } },
    release: "build-1", allow_insecure_loopback_http: true,
  });
  const node = createReporterFromConfig(active, { defaultService: "fallback", maxRetries: 0 });
  assert.ok(node);
  const reporter: Reporter = node;
  assert.ok(!JSON.stringify(node).includes(key));
  const problem = {
    type: "about:blank", title: "Invalid input", status: 400, detail: "Try again",
    code: event.code, trace_id, request_id: "req-1",
  };
  const extended = {
    ...problem, type: "/problems/bad-input", field_errors: [{ field: "form", code: "BAD", message: "private" }],
  };
  const tags = Object.freeze({ OBS_KEY: "private", OBS_KEY_FILE: "private", ingestKey: "private", region: "west" });
  const bearer = ["Bearer", randomBytes(16).toString("hex")].join(" ");
  const input = Object.freeze({
    ...event, problem: extended, tags, message: ["ops@example.test", bearer, key].join(" "),
    frames: [{ column: 3 }, { module: "app", function: "run", path: "/src/app", line: 5, column: 9, col: 0, in_app: true }],
    fingerprint_hint: ["", "a", " ", "b", "c", "d", "e"],
  });
  assert.equal(reporter.tryError(input), true);
  const spans = Array.from({ length: 129 }, (_, i) => ({
    ...span, span_id: (i + 1).toString(16).padStart(16, "0"), parent_span_id: span_id,
    service: i === 0 ? "" : i === 1 ? "fallback" : undefined,
    attributes: { OBS_KEY_FILE: "private", contact: "ops@example.test", region: "west" },
  }));
  assert.equal(reporter.trySpans(spans), true);
  spans[0].attributes.region = "changed";
  assert.equal(node.stats().enqueued, 3);
  assert.equal(await node.flush(5000), true);
  assert.equal(await node.shutdown(0), true);
  assert.equal(node.stats().sent, 3);
  assert.equal(exposures, 1);
  assert.deepEqual(posts.map(p => p.url), ["/v1/ingest/envelope", "/v1/ingest/spans", "/v1/ingest/spans"]);
  for (const post of posts) {
    assert.equal(post.method, "POST");
    assert.equal(post.headers["content-type"], "application/json");
    assert.ok(post.headers.authorization === ["Bearer", key].join(" "));
    assert.ok(!post.body.includes(key) && !post.body.includes(bearer));
    assert.doesNotMatch(post.body, /private|field_errors|ops@|changed/);
  }
  const [envelope, batch, tail] = posts.map(p => JSON.parse(p.body));
  assert.match(envelope.event_id, /^[a-f0-9]{32}$/);
  assert.deepEqual(envelope, {
    schema: ENVELOPE_SCHEMA, event_id: envelope.event_id, timestamp_ns: event.timestamp_ns,
    service: "fallback", release_sha: "build-1", trace_id, span_id, level: "warn", error_type: event.code,
    message: "[REDACTED] Bearer [REDACTED] [REDACTED]", problem,
    frames: [
      { module: "", function: "", path: "", col: 3, in_app: false },
      { module: "app", function: "run", path: "/src/app", line: 5, col: 0, in_app: true },
    ],
    tags: { OBS_KEY: REDACTED_MARKER, OBS_KEY_FILE: REDACTED_MARKER, ingestKey: REDACTED_MARKER,
      region: "west", request_id: "req-1" },
    fingerprint_hint: ["a", "b", "c", "d"],
  });
  assert.deepEqual([batch.schema, tail.schema], [SPANS_SCHEMA, SPANS_SCHEMA]);
  assert.deepEqual([batch.service, tail.service], ["fallback", "fallback"]);
  assert.deepEqual([batch.spans.length, tail.spans.length], [128, 1]);
  assert.deepEqual([...batch.spans, ...tail.spans], spans.map(s => ({
    trace_id, span_id: s.span_id, parent_span_id: span_id, name: "query", status: "ok", start_ns: 10, end_ns: 15,
    attributes: { OBS_KEY_FILE: REDACTED_MARKER, contact: REDACTED_MARKER, region: "west" },
  })));
});

function recordingReporter<T extends Envelope | SpanBatch>(target: "node" | "browser" = "node") {
  const bodies: T[] = [];
  const fetch: typeof globalThis.fetch = (input, init) => {
    bodies.push(JSON.parse(String(init?.body)));
    return accept(input, init);
  };
  const reporter = target === "browser"
    ? createBrowserRelayReporter({ origin, fetch })
    : createReporterFromConfig(config, { fetch });
  assert.ok(reporter);
  return { reporter, bodies };
}

test("trySpans preserves service boundaries and order within a single call", async () => {
  const { reporter, bodies: batches } = recordingReporter<SpanBatch>();
  assert.equal(reporter.trySpans([
    span, { ...span, service: "billing", operation: "charge" }, { ...span, service: "orders", operation: "fulfill" },
  ]), true);
  assert.equal(await reporter.shutdown(1000), true);
  assert.deepEqual(batches.map(b => [b.service, b.spans.map(s => s.name)]), [
    ["api", ["query"]], ["billing", ["charge"]], ["orders", ["fulfill"]],
  ]);
});

test("trySpans admits both later batches after a throwing first service getter", async () => {
  const { reporter, bodies } = recordingReporter<SpanBatch>();
  const throwingServiceSpan = { ...span, get service(): never { throw new Error("unavailable"); } };
  const billing = { ...span, service: "billing", operation: "charge" };
  assert.equal(reporter.trySpans([
    throwingServiceSpan, ...Array<SafeSpanLike>(127).fill(span), billing,
  ]), false);
  assert.equal(await reporter.shutdown(1000), true);
  assert.deepEqual(bodies.map(b => [b.service, b.spans.length]), [[config.service, 127], ["billing", 1]]);
  assert.equal(bodies[1].spans[0].name, "charge");
});

test("trySpans flushes valid runs around throwing array and projection getters", async () => {
  const { reporter, bodies } = recordingReporter<SpanBatch>();
  const spans = [
    span, span, { ...span, operation: "middle" },
    { ...span, get operation(): never { throw new Error("unavailable"); } },
    { ...span, operation: "last" },
  ];
  Object.defineProperty(spans, 1, { get() { throw new Error("unavailable"); } });
  assert.equal(reporter.trySpans(spans), false);
  assert.equal(await reporter.shutdown(1000), true);
  assert.deepEqual(bodies.map(b => b.spans.map(s => s.name)), [["query"], ["middle"], ["last"]]);
});

test("native captureEnvelope normalizes registered problems and scrubs controls, tokens and URLs", async () => {
  let body = "";
  const client = createTraceLoomClient({
    endpoint: config.url, service: "api", ingestKey: key,
    fetch: (_input, init) => {
      body = String(init?.body);
      return Promise.resolve(new Response(null, { status: 202 }));
    },
  });
  const problem = {
    type: "https://errors.example.test/problems/rate-limited", title: "Too Many Requests", status: 429,
    detail: "Retry after 30 seconds.", code: "RATE_LIMITED", trace_id, request_id: "req-1",
    get field_errors(): never { throw new Error("extension must not be read"); },
  };
  const structured = "app_" + randomBytes(8).toString("hex") + "." + "z".repeat(19) + "-";
  const nonCanonical = key.slice(0, -1) + "B";
  assert.equal(client.captureEnvelope({
    error_type: problem.code, problem,
    message: "connect https://user:private@db.example.test:5432/app?token=private&ok=1&api_key=private#frag",
    tags: {
      note: "\x1b]0;private\x07\x1b[31ma\x1b[0m\u202eb\u200bc\x1b(B",
      sample: "(" + structured + ") prefix" + nonCanonical + "suffix",
    },
  }), true);
  assert.equal(await client.shutdown(1000), true);
  const envelope = JSON.parse(body);
  assert.deepEqual(envelope.problem, {
    type: "about:blank", title: problem.title, status: 429, detail: problem.detail,
    code: problem.code, trace_id, request_id: "req-1",
  });
  assert.equal(envelope.message,
    "connect https://[REDACTED]@db.example.test:5432/app?token=[REDACTED]&ok=1&api_key=[REDACTED]#frag");
  assert.deepEqual(envelope.tags, { note: "abc", sample: "([REDACTED]) prefix[REDACTED]suffix" });
});

test("adapting an existing client projects only wire fields and respects request ID tag limits", async t => {
  const client = createTraceLoomClient({
    endpoint: config.url, service: "app", releaseSha: "v1", ingestKey: key, fetch: accept,
  });
  const capture = t.mock.method(client, "captureEnvelope");
  const reporter = createTraceLoomReporter(client);
  assert.equal(reporter.client, client);
  const problem = {
    type: "/problems/bad-input", title: "Invalid input", status: 400, detail: "Try again",
    code: event.code, trace_id, request_id: "req-1",
    get field_errors(): never { throw new Error("extension must not be read"); },
  };
  const tags = Object.freeze({ request_id: "existing" });
  assert.equal(reporter.tryError({ ...event, code: "", problem, tags, service: "worker", release: "v2" }), true);
  const full = Object.fromEntries(Array.from({ length: 32 }, (_, i) => ["tag-" + i, "value"]));
  assert.equal(adaptClientToReporter(client).tryError({ ...event, tags: full }), true);
  const [first, second] = capture.mock.calls.map(call => call.arguments[0]);
  assert.deepEqual([first.service, first.release_sha, first.error_type], ["worker", "v2", "INTERNAL_ERROR"]);
  assert.equal(Object.keys(first.problem ?? {}).length, 7);
  assert.equal(first.problem?.type, "about:blank");
  assert.notEqual(first.tags, tags);
  assert.ok(first.tags && Object.getPrototypeOf(first.tags) === null);
  assert.deepEqual({ ...first.tags }, tags);
  assert.deepEqual([second.service, second.release_sha], ["app", "v1"]);
  assert.deepEqual({ ...second.tags }, full);
  assert.equal(await reporter.shutdown(1000), true);
  assert.equal(client.stats().sent, 2);
});

test("CONF-003 k001..k010 classify whole words, acronym and digit boundaries, and extra keys", () => {
  const cases: [key: string, tokens: string[], sensitive: boolean, extra?: string[]][] = [
    ["userPassword", ["user", "password"], true],
    ["xAPIKey", ["x", "api", "key"], true],
    ["HTTPStatus", ["http", "status"], false],
    ["oauth2Token", ["oauth2", "token"], true],
    ["shipping", ["shipping"], false],
    ["spinner", ["spinner"], false],
    ["user_pin", ["user", "pin"], true],
    ["email.person@example.test", ["email", "person@example", "test"], true],
    ["email:person@example.test", ["email", "person@example", "test"], true],
    ["custom-Tenant-Code", ["custom", "tenant", "code"], true, ["custom_tenant_code"]],
  ];
  for (const [raw, tokens, sensitive, extra] of cases) {
    assert.deepEqual(tokenizeKey(raw), tokens);
    assert.equal(extra ? isSensitiveKeyWithExtras(raw, extra) : isSensitiveKey(raw), sensitive, raw);
  }
  assert.equal(isSensitiveKey("custom-Tenant-Code"), false);
  assert.equal(isSensitiveKeyWithExtras("custom-Tenant-Code", ["other"]), false);
  assert.equal(isSensitiveKeyWithExtras("dbpassword", []), true);
  // @ts-expect-error JavaScript callers may pass a non-array.
  assert.equal(isSensitiveKeyWithExtras("status", 1), false);
});

test("isSensitiveKey is a unary filter callback", () => {
  assert.equal(isSensitiveKey.length, 1);
  assert.deepEqual(["status", "password"].filter(isSensitiveKey), ["password"]);
  assert.deepEqual(["status", "password", "dbpassword", "shipping", "user_pin"].filter(isSensitiveKey),
    ["password", "dbpassword", "user_pin"]);
});

test("TraceLoom exact keys and embedded compounds extend CONF-003", () => {
  for (const raw of ["auth", "key", "sig", "session", "OBS_KEY_FILE", "clientIngestKey", "x-traceloom-key",
    "app.obs_key", "awsAccessKeyId", "AppSessionID", "user_auth_key", "requestSignature"]) {
    assert.equal(isSensitiveKey(raw), true, raw);
  }
  assert.equal(isSensitiveKey("a".repeat(65536)), false);
  assert.equal(isSensitiveKey("a".repeat(65537)), true);
  assert.equal(isSensitiveKey("é".repeat(32768)), false);
  assert.equal(isSensitiveKey("é".repeat(32768) + "a"), true);
});

const safeLabels = {
  status: "ok", HTTPStatus: "200", httpStatus: "200", shipping: "ground", spinner: "idle",
  region: "west", env: "test", service: "api",
};
// Use separate maps for keys that collide after scrubbing.
const sensitiveLabelCases: [raw: string, wireKey?: string][] = [
  ["OBS_KEY"], ["token"], ["password"], ["dbpassword"], ["x-authtoken"], ["form[password]"], ["api#key"],
  ["my_secret_val"], ["userEmailAddr"], ["clientPhoneNum"], ["userPassword"], ["xAPIKey"], ["oauth2Token"],
  ["user_pin"], ["email.person@example.test", "[REDACTED]"], ["email:person@example.test", "email:[REDACTED]"],
  ["pass\u200bword", "password"], ["form[pass\u200bword]", "form[password]"], ["pass\u200bphrase", "passphrase"],
  ["a".repeat(65537), "[REDACTED_OVERSIZED]"], ["é".repeat(32768) + "a", "[REDACTED_OVERSIZED]"],
];

test("legacy folded keys and CONF-003 both classify sensitive labels", () => {
  for (const [raw] of sensitiveLabelCases) assert.equal(isSensitiveKey(raw), true, raw.slice(0, 64));
  for (const raw of Object.keys(safeLabels)) assert.equal(isSensitiveKey(raw), false, raw);
  for (const part of ["password", "passwd", "passphrase", "secret", "token", "apikey", "authorization", "cookie",
    "privatekey", "signingkey", "encryptionkey", "masterkey", "credential", "ingestkey", "traceloomkey",
    "sessionid", "creditcard", "cardnumber", "email", "phone"]) {
    assert.equal(isSensitiveKey("prefix" + part + "suffix"), true, part);
  }
  for (const exact of ["obskey", "obskeyfile", "pwd", "auth", "bearer", "session", "ssn", "cvv", "cvc", "pin", "iban"]) {
    assert.equal(isSensitiveKey("[" + exact + "]"), true, exact);
  }
});

function sensitiveLabels(keys: string[], safe: Record<string, string> = safeLabels) {
  let reads = 0;
  const labels: Record<string, string> = { ...safe };
  for (const key of keys) {
    Object.defineProperty(labels, key, {
      enumerable: true, get(): never { reads++; throw new Error("sensitive value accessed"); },
    });
  }
  return { labels, get reads() { return reads; } };
}

function redactionCases() {
  // The last key becomes a sensitive word only after the format control is removed.
  const cases: typeof sensitiveLabelCases = [...sensitiveLabelCases, ["user_p\u200bin", "user_pin"]];
  return cases.map(([raw, wireKey = raw]) => ({
    input: sensitiveLabels([raw]), expected: { ...safeLabels, [wireKey]: "[REDACTED]" },
  }));
}

for (const target of ["node", "browser"] as const) {
  test(target + " tryError redacts legacy and CONF-003 tags without getter reads", async () => {
    const { reporter, bodies } = recordingReporter<Envelope>(target);
    const cases = redactionCases();
    for (const { input } of cases) assert.equal(reporter.tryError({ ...event, tags: input.labels }), true);
    assert.equal(await reporter.shutdown(1000), true);
    for (const { input } of cases) assert.equal(input.reads, 0);
    assert.deepEqual(bodies.map(b => b.tags), cases.map(c => ({ ...c.expected, request_id: event.request_id })));
  });

  test(target + " trySpans redacts legacy and CONF-003 attributes without getter reads", async () => {
    const { reporter, bodies } = recordingReporter<SpanBatch>(target);
    const cases = redactionCases();
    assert.equal(reporter.trySpans(cases.map(c => ({ ...span, attributes: c.input.labels }))), true);
    assert.equal(await reporter.shutdown(1000), true);
    for (const { input } of cases) assert.equal(input.reads, 0);
    assert.deepEqual(bodies.map(b => b.spans.map(s => s.attributes)), [cases.map(c => c.expected)]);
  });
}

test("native captureEnvelope redacts legacy and CONF-003 tags and debug_meta without getter reads", async () => {
  const { reporter, bodies } = recordingReporter<Envelope>();
  const cases = redactionCases();
  const debugCases = cases.filter(c => !Object.hasOwn(c.expected, "[REDACTED_OVERSIZED]"));
  for (const { input } of cases) {
    assert.equal(reporter.client.captureEnvelope({
      error_type: event.code, message: event.message, tags: input.labels,
    }), true);
  }
  for (const { input } of debugCases) {
    assert.equal(reporter.client.captureEnvelope({
      error_type: event.code, message: event.message, debug_meta: input.labels,
    }), true);
  }
  assert.equal(await reporter.shutdown(1000), true);
  for (const { input } of cases) assert.equal(input.reads, 0);
  assert.deepEqual(bodies.slice(0, cases.length).map(b => b.tags), cases.map(c => c.expected));
  assert.deepEqual(bodies.slice(cases.length).map(b => b.debug_meta), debugCases.map(c => c.expected));
});

test("oversized UTF-8 keys cost only the marker in tags and remain refused in debug metadata", async () => {
  const { reporter, bodies } = recordingReporter<Envelope>();
  const tags = sensitiveLabels(["é".repeat(32768) + "a"], {});
  // Leave exactly enough of the envelope's input text budget for the marker.
  const remaining = 256 * 1024 - config.service.length - event.code.length - "[REDACTED_OVERSIZED]".length;
  const input = { error_type: event.code, message: "a".repeat(remaining) };
  assert.equal(reporter.client.captureEnvelope({ error_type: event.code, message: "", debug_meta: tags.labels }), false);
  assert.equal(reporter.client.captureEnvelope({ ...input, message: input.message + "a", tags: tags.labels }), false);
  assert.equal(reporter.client.captureEnvelope({ ...input, tags: tags.labels }), true);
  assert.equal(reporter.tryError({ ...event, tags: tags.labels }), true);
  assert.equal(await reporter.shutdown(1000), true);
  assert.equal(tags.reads, 0);
  const expected = { "[REDACTED_OVERSIZED]": "[REDACTED]" };
  assert.deepEqual(bodies.map(b => b.tags), [expected, { ...expected, request_id: event.request_id }]);
});

test("empty or colliding sanitized keys decline admission without getter reads", async () => {
  const { reporter, bodies } = recordingReporter<Envelope>();
  for (const keys of [["\u200b"], ["password", "pass\u200bword"], ["a".repeat(65537), "b".repeat(65537)]]) {
    const tags = sensitiveLabels(keys);
    assert.equal(reporter.tryError({ ...event, tags: tags.labels }), false);
    assert.equal(reporter.client.captureEnvelope({ error_type: event.code, message: "", tags: tags.labels }), false);
    assert.equal(reporter.client.captureEnvelope({ error_type: event.code, message: "", debug_meta: tags.labels }), false);
    assert.equal(tags.reads, 0);
  }
  assert.equal(await reporter.shutdown(1000), true);
  assert.deepEqual(bodies, []);
});

test("debug metadata monotonically refuses keys over 4096 bytes without getter reads", async () => {
  const { reporter, bodies } = recordingReporter<Envelope>();
  for (const length of [4096, 4097, 65536, 65537]) {
    const debug = sensitiveLabels(["password".padEnd(length, "a")], {});
    assert.equal(reporter.client.captureEnvelope({ error_type: event.code, message: "", debug_meta: debug.labels }), false);
    assert.equal(debug.reads, 0);
  }
  assert.equal(await reporter.shutdown(1000), true);
  assert.deepEqual(bodies, []);
});

test("oversized tags and span attributes stop before any reporter reads or the 33rd native read", async () => {
  const reporter = createReporterFromConfig(config, { fetch: accept });
  assert.ok(reporter);
  for (const size of [33, 64]) {
    let reads = 0;
    const labels: Record<string, string> = {};
    for (let i = 0; i < size; i++) {
      Object.defineProperty(labels, "tag-" + i, {
        enumerable: true, get() { reads++; return "value"; },
      });
    }
    assert.equal(reporter.tryError({ ...event, tags: labels }), false);
    assert.equal(reads, 0);
    assert.equal(reporter.trySpans([{ ...span, attributes: labels }]), false);
    assert.equal(reads, 0);
    assert.equal(reporter.client.captureEnvelope({ error_type: event.code, message: "", tags: labels }), false);
    assert.ok(reads <= 32);
  }
  assert.equal(reporter.stats().enqueued, 0);
  assert.equal(await reporter.shutdown(1000), true);
});

test("tryError trims at most four hints from the first 64 entries", async t => {
  const reporter = createReporterFromConfig(config, { fetch: accept });
  assert.ok(reporter);
  const capture = t.mock.method(reporter.client, "captureEnvelope");
  const hints = Array<string>(64).fill(" ");
  hints[63] = " last ";
  Object.defineProperty(hints, 64, { get() { throw new Error("scan exceeded 64"); } });
  assert.equal(reporter.tryError({ ...event, fingerprint_hint: hints }), true);
  const four = [" a ", "b", "c", " d "];
  Object.defineProperty(four, 4, { get() { throw new Error("already collected four"); } });
  assert.equal(reporter.tryError({ ...event, fingerprint_hint: four }), true);
  assert.deepEqual(capture.mock.calls.map(call => call.arguments[0].fingerprint_hint), [
    ["last"], ["a", "b", "c", "d"],
  ]);
  assert.equal(await reporter.shutdown(1000), true);
});

test("trySpans contains a throwing length getter and a revoked array proxy", async () => {
  const reporter = createReporterFromConfig(config, { fetch: accept });
  assert.ok(reporter);
  const throwing = new Proxy([span], {
    get(target, name) {
      if (name === "length") throw new Error("length unavailable");
      return Reflect.get(target, name);
    },
  });
  assert.equal(reporter.trySpans(throwing), false);
  const { proxy, revoke } = Proxy.revocable([span], {});
  revoke();
  assert.equal(reporter.trySpans(proxy), false);
  assert.equal(reporter.stats().enqueued, 0);
  assert.equal(await reporter.shutdown(1000), true);
});

test("malformed input declines admission and one refused chunk does not suppress later chunks", async () => {
  const reporter = createTraceLoomReporter({
    endpoint: config.url, service: "api", ingestKey: key, fetch: accept,
  });
  assert.equal(reporter.tryError({ ...event, timestamp_ns: -1 }), false);
  assert.equal(reporter.tryError({ ...event, get frames(): never { throw new Error("unavailable"); } }), false);
  assert.equal(reporter.trySpans([]), false);
  // @ts-expect-error JavaScript callers may pass non-arrays.
  assert.equal(reporter.trySpans(null), false);
  const invalid = { ...span, end_ns: 0 };
  assert.equal(reporter.trySpans([invalid, ...Array<SafeSpanLike>(128).fill(span)]), false);
  assert.equal(reporter.stats().enqueued, 1);
  assert.equal(await reporter.shutdown(1000), true);
  assert.equal(reporter.stats().sent, 1);
});

test("browser reporter refuses unsafe destinations and credentials before creating a queue", () => {
  assert.equal(browserFactory, createBrowserRelayReporter);
  for (const relayUrl of ["https://other.example.test/relay", "//app.example.test/relay", "/\\other.test/relay"]) {
    assert.throws(() => browserFactory({ origin, relayUrl, fetch: accept }), /same-origin/);
  }
  const structured = "app_" + randomBytes(8).toString("hex") + "." + "z".repeat(20);
  const forbidden: object[] = [
    { OBS_KEY: undefined }, { OBS_KEY_FILE: "" }, { ingestKey: undefined }, { nested: { key } },
    { headers: { Authorization: "unused" } }, { headers: [["OBS_KEY", "unused"]] },
    { headers: new Headers({ "X-Note": "OBS_KEY_FILE" }) }, { headers: { "X-Note": key } },
    { headers: { "X-Note": structured } }, { service: key }, { release: structured },
    { relayUrl: "/relay?OBS_KEY_FILE=unused" }, { relayUrl: "/relay?api%4Bey=unused" },
    { relayUrl: "/relay/" + structured.replace("_", "%5F") },
  ];
  for (const name of ["dbpassword", "x-authtoken", "form[password]", "api#key", "user_pin"]) {
    const fields = { [name]: "unused" };
    forbidden.push(fields, { headers: fields });
  }
  for (const extra of forbidden) {
    assert.throws(() => browserFactory({ origin, fetch: accept, ...extra }), {
      name: "TypeError", message: "Ingest credentials are forbidden in browser relay configuration",
    });
  }
  class Options {
    get origin() { return origin; }
    get fetch() { return accept; }
    get OBS_KEY_FILE() { return undefined; }
  }
  assert.throws(() => browserFactory(new Options()), /credentials are forbidden/);
  const hidden = Object.defineProperty({ origin, fetch: accept }, "OBS_KEY", { value: undefined });
  assert.throws(() => browserFactory(hidden), /credentials are forbidden/);
});

test("browser relay forwards both CSRF token headers", async () => {
  const sent: Headers[] = [];
  const reporter = createBrowserRelayReporter({
    origin, headers: { "x-csrf-token": "app-csrf", "X-XSRF-Token": "app-xsrf" },
    fetch: (input, init) => {
      sent.push(new Headers(init?.headers));
      return accept(input, init);
    },
  });
  assert.equal(reporter.tryError(event), true);
  assert.equal(await reporter.shutdown(1000), true);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].get("x-csrf-token"), "app-csrf");
  assert.equal(sent[0].get("X-XSRF-Token"), "app-xsrf");
});

test("without async context the browser reporter requires an explicit fetch", async t => {
  t.mock.method(process, "getBuiltinModule", () => undefined);
  assert.throws(() => createBrowserRelayReporter({ origin }), /requires an explicit/);
  const parsed = Object.freeze({
    relayUrl: origin + "/custom", headers: new Headers(), service: "app", release: "v3",
  });
  let body = "";
  const reporter = createBrowserRelayReporter({
    ...parsed, origin,
    fetch: (_input, init) => {
      body = String(init?.body);
      return Promise.resolve(new Response(null, { status: 202 }));
    },
  });
  assert.equal(reporter.relayUrl, parsed.relayUrl);
  assert.equal(reporter.tryError(event), true);
  assert.equal(await reporter.shutdown(1000), true);
  const envelope = JSON.parse(body);
  assert.equal(envelope.service, parsed.service);
  assert.equal(envelope.release_sha, parsed.release);
});

test("browser sends both reports to the default same-origin HTTP relay without ingest credentials", async t => {
  const { url, posts } = await loopback(t);
  const calls: RequestInit[] = [];
  const reporter = createBrowserRelayReporter({
    origin: url, headers: { "X-CSRF-Token": "app-csrf", "X-XSRF-Token": "app-xsrf" }, maxRetries: 0,
    fetch: (input, init) => {
      if (init && isTraceLoomRequest(input, init)) calls.push(init);
      return globalThis.fetch(input, init);
    },
  });
  assert.equal(DEFAULT_BROWSER_RELAY_PATH, "/api/v1/diagnostics");
  assert.equal(reporter.relayUrl, url + DEFAULT_BROWSER_RELAY_PATH);
  assert.equal(Reflect.set(reporter, "relayUrl", "/other"), false);
  const message = ["OBS_KEY", "OBS_KEY_FILE", "ingestKey"].map(name => name + "=private").join(" ");
  assert.equal(reporter.tryError({ ...event, message }), true);
  assert.equal(reporter.trySpans([span]), true);
  assert.equal(await reporter.shutdown(5000), true);
  assert.equal(reporter.stats().sent, 2);
  assert.equal(calls.length, 2);
  for (const init of calls) {
    assert.equal(init.mode, "same-origin");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.redirect, "error");
  }
  assert.equal(posts.length, 2);
  for (const post of posts) {
    assert.equal(post.url, DEFAULT_BROWSER_RELAY_PATH);
    assert.equal(post.method, "POST");
    assert.equal(post.headers.authorization, undefined);
    assert.equal(post.headers["x-traceloom-key"], undefined);
    assert.equal(post.headers["x-csrf-token"], "app-csrf");
    assert.equal(post.headers["x-xsrf-token"], "app-xsrf");
    assert.equal(post.headers["content-type"], "application/json");
    assert.equal(JSON.parse(post.body).service, "browser");
  }
  const [envelope, batch] = posts.map(p => JSON.parse(p.body));
  assert.equal(envelope.schema, ENVELOPE_SCHEMA);
  assert.equal(envelope.message, "OBS_KEY=[REDACTED] OBS_KEY_FILE=[REDACTED] ingestKey=[REDACTED]");
  assert.equal(batch.schema, SPANS_SCHEMA);
  assert.equal(batch.spans[0].name, span.operation);
});
