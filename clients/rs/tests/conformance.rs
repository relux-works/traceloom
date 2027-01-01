#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    error::Error,
    io,
    net::TcpListener,
    panic::{self, PanicHookInfo},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use traceloom_rs::{
    Breadcrumb, ClientConfig, ClientError, Envelope, Frame, Level, RetryAction, SpanBatch,
    SpanRecord, TraceLoomClient, TraceLoomLayer, classify_http_status, compute_backoff_ms,
    generate_event_id, install_panic_hook, parse_retry_after_ms, simulate_ring_enqueue,
};
use tracing_subscriber::prelude::*;
use url::Url;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
const WAIT: Duration = Duration::from_secs(5);
const KEY: &str = "tlk_0123456789abcdef.AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const SPAN_ID: &str = "00f067aa0ba902b7";

#[derive(Deserialize)]
struct Vectors {
    suite_id: String,
    default_queue_capacity: usize,
    retry_cases: Vec<RetryCase>,
    ring_cases: Vec<RingCase>,
}

#[derive(Deserialize)]
struct RetryCase {
    id: String,
    status: u16,
    expected_action: String,
    retry_after: Option<String>,
    max_backoff_ms: Option<u64>,
    expected_min_delay_ms: Option<u64>,
    expected_max_delay_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(tag = "id")]
enum RingCase {
    #[serde(rename = "rg001-bounded-ring-drops-newest-on-overflow")]
    Overflow {
        capacity: usize,
        enqueue_count: usize,
        expected_queued: usize,
        expected_dropped_queue_full: usize,
    },
    #[serde(rename = "rg002-stable-event-id-across-retries")]
    StableId {
        attempts: usize,
        expect_identical_event_id: bool,
    },
    #[serde(rename = "rg003-reentrant-panic-guard-skips-nested-capture")]
    Panic {
        reentrant: bool,
        expected_dropped_reentrant: u64,
    },
}

fn vectors() -> TestResult<Vectors> {
    Ok(serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/conf-005-client-contract.json"
    )))?)
}

#[test]
fn conf_005_all_cases() -> TestResult {
    let vectors = vectors()?;
    assert_eq!(vectors.suite_id, "CONF-005");
    let defaults = ClientConfig::new(Url::parse("https://example.test")?, key(), "test");
    assert_eq!(vectors.default_queue_capacity, 1024);
    assert_eq!(defaults.queue_capacity, vectors.default_queue_capacity);
    assert_eq!(vectors.retry_cases.len(), 15);
    assert_eq!(vectors.ring_cases.len(), 3);
    for case in vectors.retry_cases {
        let action = classify_http_status(case.status);
        let name = match action {
            RetryAction::Accept => "success",
            RetryAction::Retry => "retry",
            RetryAction::DropPermanent4xx => "permanent_drop",
        };
        assert_eq!(name, case.expected_action, "{}", case.id);
        if action == RetryAction::Retry {
            let cap = case.max_backoff_ms.ok_or("missing cap")?;
            let retry_after = parse_retry_after_ms(case.retry_after.as_deref(), cap);
            for attempt in [0_u32, 1, 4, 63, u32::MAX] {
                let ceiling = 100_u64
                    .saturating_mul(2_u64.saturating_pow(attempt))
                    .min(cap);
                let min = case.expected_min_delay_ms.unwrap_or(ceiling.div_ceil(2));
                let max = case.expected_max_delay_ms.unwrap_or(ceiling);
                for jitter in [0, 128, 255] {
                    let delay = compute_backoff_ms(attempt, 100, cap, retry_after, jitter);
                    assert!((min..=max).contains(&delay), "{}: {delay}", case.id);
                }
            }
        }
    }
    let mut groups = [0; 3];
    for case in vectors.ring_cases {
        match case {
            RingCase::Overflow {
                capacity,
                enqueue_count,
                expected_queued,
                expected_dropped_queue_full,
            } => {
                groups[0] += 1;
                assert_eq!(
                    simulate_ring_enqueue(capacity, enqueue_count),
                    (expected_queued, expected_dropped_queue_full)
                );
                overflow_loopback(
                    capacity,
                    enqueue_count,
                    expected_queued,
                    expected_dropped_queue_full,
                )?;
            }
            RingCase::StableId {
                attempts,
                expect_identical_event_id,
            } => {
                groups[1] += 1;
                assert_eq!(stable_retry_loopback(attempts)?, expect_identical_event_id);
            }
            RingCase::Panic {
                reentrant,
                expected_dropped_reentrant,
            } => {
                groups[2] += 1;
                panic_capture(reentrant, expected_dropped_reentrant)?;
            }
        }
    }
    assert_eq!(groups, [1; 3]);
    Ok(())
}

#[test]
fn retries_unavailable_once_then_counts_dedup() -> TestResult {
    assert!(stable_retry_loopback(2)?);
    Ok(())
}

fn stable_retry_loopback(attempts: usize) -> TestResult<bool> {
    assert!(attempts >= 2);
    let mut replies = (1..attempts).map(|_| Reply::new(503)).collect::<Vec<_>>();
    replies.push(Reply {
        body: r#"{"deduplicated":true}"#,
        ..Reply::new(202)
    });
    let server = Mock::start(replies)?;
    let client = TraceLoomClient::new(config(&server))?;
    let event_id = client.capture_error("DatabaseError", format!("key={KEY}"));
    assert!(client.flush(WAIT));
    let first = server.request()?;
    first.assert_transport("/v1/ingest/envelope");
    assert_eq!(first.body["schema"], "traceloom-envelope/v1");
    assert_eq!(first.body["event_id"], event_id);
    assert!(first.body["timestamp_ns"].as_u64().is_some_and(|ns| ns > 0));
    assert_eq!(first.body["message"], "key=[REDACTED]");
    let mut identical = true;
    for _ in 1..attempts {
        let retry = server.request()?;
        retry.assert_transport("/v1/ingest/envelope");
        identical &= retry.body["event_id"] == first.body["event_id"];
        assert_eq!(retry.raw_body, first.raw_body);
    }
    assert_eq!(client.stats().enqueued, 1);
    assert_eq!(client.stats().sent, 1);
    assert_eq!(client.stats().deduplicated, 1);
    assert!(client.shutdown(WAIT));
    server.finish()?;
    Ok(identical)
}

#[test]
fn retries_throttled_request_after_header_delay() -> TestResult {
    let server = Mock::start(vec![
        Reply {
            retry_after: Some("1"),
            ..Reply::new(429)
        },
        Reply::new(202),
    ])?;
    let mut config = config(&server);
    config.max_backoff_ms = 1_500;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let client = runtime.block_on(async { TraceLoomClient::new(config) })?;
    let event_id = client.capture_error("Throttled", "retry later");
    let first = server.request()?;
    assert!(!client.flush(Duration::from_millis(20)));
    let second = server.request()?;
    assert!(second.received.duration_since(first.received) >= Duration::from_secs(1));
    assert_eq!(second.body["event_id"], event_id);
    assert!(client.shutdown(WAIT));
    assert_eq!(client.stats().sent, 1);
    server.finish()
}

#[test]
fn permanent_refusals_and_exhaustion_update_distinct_counters() -> TestResult {
    for status in [400, 401, 422] {
        let server = Mock::start(vec![Reply::new(status)])?;
        let client = TraceLoomClient::new(config(&server))?;
        client.capture_error("TestError", "permanent");
        assert!(client.shutdown(WAIT));
        assert_eq!(client.stats().dropped_permanent_4xx, 1);
        assert_eq!(client.stats().dropped_transport_failed, 0);
        assert_eq!(client.stats().sent, 0);
        server.request()?.assert_transport("/v1/ingest/envelope");
        server.finish()?;
    }
    let server = Mock::start(vec![Reply::new(500), Reply::new(503)])?;
    let mut config = config(&server);
    config.max_retries = 1;
    let client = TraceLoomClient::new(config)?;
    let id = client.capture_error("TestError", "exhaust retry budget");
    assert!(client.shutdown(WAIT));
    for _ in 0..2 {
        assert_eq!(server.request()?.body["event_id"], id);
    }
    assert_eq!(client.stats().dropped_transport_failed, 1);
    assert_eq!(client.stats().dropped_permanent_4xx, 0);
    server.finish()
}

fn overflow_loopback(
    capacity: usize,
    enqueue_count: usize,
    queued: usize,
    dropped: usize,
) -> TestResult {
    let (release, blocked) = tokio::sync::oneshot::channel();
    let mut replies = vec![Reply {
        gate: Some(blocked),
        ..Reply::new(202)
    }];
    replies.extend((0..queued).map(|_| Reply::new(202)));
    let server = Mock::start(replies)?;
    let mut config = config(&server);
    config.queue_capacity = capacity;
    let client = TraceLoomClient::new(config)?;
    let trigger = client.capture_error("TestError", "in flight");
    assert_eq!(server.request()?.body["event_id"], trigger);
    for index in 0..enqueue_count {
        let mut envelope = Envelope::new("test", "TestError", "queued");
        envelope.event_id = format!("queue-{index}");
        assert_eq!(client.capture_envelope(envelope), index < queued);
    }
    assert_eq!(client.stats().dropped_queue_full, dropped as u64);
    assert!(!client.shutdown(Duration::from_millis(10)));
    assert!(!client.capture_envelope(Envelope::new("test", "Closed", "")));
    release.send(()).map_err(|_| "mock closed before release")?;
    assert!(client.shutdown(WAIT));
    for index in 0..queued {
        assert_eq!(server.request()?.body["event_id"], format!("queue-{index}"));
    }
    assert_eq!(client.stats().sent, queued as u64 + 1);
    server.finish()
}

fn panic_capture(reentrant: bool, expected_drops: u64) -> TestResult {
    type Hook = Box<dyn Fn(&PanicHookInfo<'_>) + Send + Sync>;
    let server = Mock::start(vec![Reply::new(202), Reply::new(202)])?;
    let first = TraceLoomClient::new(config(&server))?;
    let client = TraceLoomClient::new(config(&server))?;
    let chained = Arc::new(AtomicUsize::new(0));
    let hook = Arc::new(OnceLock::<Hook>::new());
    let weak_hook = Arc::downgrade(&hook);
    let calling_thread = thread::current().id();
    let original = panic::take_hook();
    panic::set_hook(Box::new({
        let chained = Arc::clone(&chained);
        move |info| {
            if thread::current().id() == calling_thread
                && chained.fetch_add(1, Ordering::Relaxed) == 0
                && reentrant
                && let Some(installed) = weak_hook.upgrade()
                && let Some(installed) = installed.get()
            {
                // Invoke the hook directly. A nested Rust panic would abort before the hook.
                installed(info);
            }
        }
    }));
    install_panic_hook(Arc::clone(&first));
    install_panic_hook(Arc::clone(&client));
    let first_count = Arc::strong_count(&first);
    if hook.set(panic::take_hook()).is_err() {
        panic::set_hook(original);
        return Err("could not retain installed hook".into());
    }
    panic::set_hook(Box::new(move |info| {
        if let Some(installed) = hook.get() {
            installed(info);
        }
    }));
    #[allow(clippy::panic)]
    let trigger = |message: &'static str| panic::catch_unwind(|| panic::panic_any(message));
    let caught = trigger("captured test panic");
    panic::set_hook(original);
    assert_eq!(Arc::strong_count(&client), 1);
    assert_eq!(first_count, 1);
    assert!(caught.is_err());
    assert_eq!(chained.load(Ordering::Relaxed), 1);
    assert!(first.shutdown(WAIT));
    assert_eq!(first.stats().enqueued, 0);
    assert_eq!(first.stats().dropped_reentrant, 0);
    assert_eq!(client.stats().dropped_reentrant, expected_drops);
    assert!(client.shutdown(WAIT));
    assert_eq!(client.stats().enqueued, 1);
    let event = server.request()?.body;
    assert_eq!(event["error_type"], "Panic");
    assert_eq!(event["level"], "fatal");
    assert_eq!(event["message"], "captured test panic");
    assert!(event["frames"][0]["line"].is_u64());

    let reinstalled = TraceLoomClient::new(config(&server))?;
    let original = panic::take_hook();
    panic::set_hook(Box::new({
        let chained = Arc::clone(&chained);
        move |_| {
            if thread::current().id() == calling_thread {
                chained.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    install_panic_hook(Arc::clone(&reinstalled));
    let caught = trigger("reinstalled test panic");
    panic::set_hook(original);
    assert_eq!(Arc::strong_count(&reinstalled), 1);
    assert!(caught.is_err());
    assert_eq!(chained.load(Ordering::Relaxed), 2);
    assert!(reinstalled.shutdown(WAIT));
    assert_eq!(reinstalled.stats().enqueued, 1);
    let event = server.request()?.body;
    assert_eq!(event["error_type"], "Panic");
    assert_eq!(event["message"], "reinstalled test panic");
    server.finish()
}

#[test]
fn tracing_layer_drops_nested_debug_event() -> TestResult {
    use std::fmt;

    use tracing::Callsite;

    struct Nested;

    impl fmt::Debug for Nested {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            tracing::error!("nested");
            f.write_str("outer")
        }
    }

    let server = Mock::start(vec![Reply::new(202)])?;
    let client = TraceLoomClient::new(config(&server))?;
    let subscriber = tracing_subscriber::registry().with(TraceLoomLayer::new(Arc::clone(&client)));
    let dispatch = tracing::Dispatch::new(subscriber);
    tracing::dispatcher::with_default(&dispatch, || {
        // Dispatch directly so tracing's scoped default lookup doesn't itself
        // suppress the nested macro before it reaches the layer.
        let meta = tracing::callsite!(
            name: "outer",
            kind: tracing::metadata::Kind::EVENT,
            level: tracing::Level::ERROR,
            fields: message
        )
        .metadata();
        dispatch.event(&tracing::Event::new(
            meta,
            &meta
                .fields()
                .value_set_all(&[Some(&tracing::field::debug(Nested))]),
        ));
    });
    assert!(client.shutdown(WAIT));
    let stats = client.stats();
    assert_eq!(stats.enqueued, 1);
    assert_eq!(stats.sent, 1);
    assert_eq!(stats.dropped_reentrant, 1);
    assert_eq!(server.request()?.body["message"], "outer");
    server.finish()
}

#[test]
fn tracing_layer_exports_explicit_parent_and_updated_fields() -> TestResult {
    let server = Mock::start(vec![Reply::new(202)])?;
    let client = TraceLoomClient::new(config(&server))?;
    let subscriber = tracing_subscriber::registry().with(TraceLoomLayer::new(Arc::clone(&client)));
    tracing::subscriber::with_default(subscriber, || {
        let root = tracing::info_span!(
            "request",
            trace_id = tracing::field::Empty,
            from_root = true
        );
        let span = tracing::info_span!(parent: &root, "child", span_id = tracing::field::Empty, request_id = tracing::field::Empty, error_type = "old", site = "span");
        root.record("trace_id", TRACE_ID);
        span.record("span_id", SPAN_ID);
        span.record("request_id", "req-17");
        span.record("error_type", "Updated");
        tracing::warn!(parent: &span, "uncaptured warning");
        tracing::error!(parent: &span, site = "event", "captured error");
    });
    assert!(client.shutdown(WAIT));
    assert_eq!(client.stats().enqueued, 1);
    let request = server.request()?;
    request.assert_transport("/v1/ingest/envelope");
    assert_eq!(request.body["trace_id"], TRACE_ID);
    assert_eq!(request.body["span_id"], SPAN_ID);
    assert_eq!(request.body["error_type"], "Updated");
    assert_eq!(request.body["message"], "captured error");
    assert_eq!(request.body["tags"]["request_id"], "req-17");
    assert_eq!(request.body["tags"]["from_root"], "true");
    assert_eq!(request.body["tags"]["site"], "event");
    server.finish()
}

#[test]
fn debug_meta_is_a_bounded_string_map() -> TestResult {
    let server = Mock::start(vec![Reply::new(202), Reply::new(202)])?;
    let client = TraceLoomClient::new(config(&server))?;
    let capture = |map| {
        let mut env = Envelope::new("test", "Error", "metadata");
        env.debug_meta = Some(map);
        client.capture_envelope(env)
    };
    let mut keys: BTreeMap<_, _> = (0..16).map(|i| (format!("k{i}"), "x".to_owned())).collect();
    assert!(capture(keys.clone()));
    keys.insert("overflow".into(), "x".into());
    assert!(!capture(keys));
    // Eight bytes of JSON framing, two bytes per escaped quote.
    let mut exact = BTreeMap::from([("k".to_owned(), "\"".repeat(2044))]);
    assert_eq!(serde_json::to_vec(&exact)?.len(), 4096);
    assert!(capture(exact.clone()));
    exact.get_mut("k").ok_or("missing metadata")?.push('x');
    assert!(!capture(exact));
    assert!(client.shutdown(WAIT));
    assert_eq!(client.stats().sent, 2);
    let first = server.request()?;
    assert_eq!(first.body["debug_meta"].as_object().ok_or("map")?.len(), 16);
    assert_eq!(
        serde_json::to_vec(&server.request()?.body["debug_meta"])?.len(),
        4096
    );
    server.finish()
}

#[test]
fn span_receipts_count_deduplicated_spans_only_on_the_span_endpoint() -> TestResult {
    let receipt = r#"{"accepted":2,"deduplicated":3}"#;
    let server = Mock::start(vec![
        Reply {
            body: receipt,
            ..Reply::new(202)
        },
        Reply {
            body: receipt,
            ..Reply::new(202)
        },
        Reply {
            body: r#"{"deduplicated":true}"#,
            ..Reply::new(202)
        },
    ])?;
    let client = TraceLoomClient::new(config(&server))?;
    let span = SpanRecord {
        trace_id: TRACE_ID.to_owned(),
        span_id: SPAN_ID.to_owned(),
        parent_span_id: None,
        name: "fetch".into(),
        start_ns: 1,
        end_ns: 2,
        status: "ok".into(),
        attributes: BTreeMap::new(),
    };
    let batch = SpanBatch::new("test", vec![span; 5]);
    assert!(client.capture_spans(batch.clone()));
    assert!(client.flush(WAIT));
    assert_eq!(client.stats().deduplicated, 3);
    assert!(client.capture_envelope(Envelope::new("test", "Error", "message")));
    assert!(client.capture_spans(batch));
    assert!(client.shutdown(WAIT));
    assert_eq!(client.stats().sent, 3);
    assert_eq!(client.stats().deduplicated, 3);
    server.request()?.assert_transport("/v1/ingest/spans");
    server.request()?.assert_transport("/v1/ingest/envelope");
    server.request()?.assert_transport("/v1/ingest/spans");
    server.finish()
}

#[test]
fn full_payloads_use_native_shapes_and_scrub_before_transport() -> TestResult {
    let server = Mock::start(vec![Reply::new(202), Reply::new(202)])?;
    let client = TraceLoomClient::new(config(&server))?;
    let problem = obs_kit_rs::problem::ProblemDetails::from_json_str(&format!(
        r#"{{"type":"about:blank","title":"A failure","status":500,"detail":"hidden","code":"TEST_ERROR","trace_id":"{TRACE_ID}","request_id":"req-17"}}"#
    ))?;
    let mut env = Envelope::new("test", "TestError", "user@example.test");
    env.problem = Some(problem);
    env.frames.push(Frame {
        module: "tests".to_owned(),
        function: "capture".to_owned(),
        path: format!("/src/{KEY}/example.rs"),
        line: Some(8),
        col: None,
        in_app: true,
    });
    env.breadcrumbs.push(Breadcrumb {
        timestamp_ns: env.timestamp_ns,
        category: "queue".to_owned(),
        message: format!("token={KEY}"),
        level: Level::Info,
    });
    env.tags
        .insert("authorization".to_owned(), "hidden".to_owned());
    env.debug_meta = Some(BTreeMap::from([("password".into(), "hidden".into())]));
    assert!(client.capture_envelope(env));
    let spans = SpanBatch::new(
        "test",
        vec![SpanRecord {
            trace_id: TRACE_ID.to_owned(),
            span_id: SPAN_ID.to_owned(),
            parent_span_id: Some("1122334455667788".to_owned()),
            name: "export".to_owned(),
            start_ns: 1,
            end_ns: 2,
            status: "ok".to_owned(),
            attributes: BTreeMap::from([("note".to_owned(), format!("key={KEY}"))]),
        }],
    );
    assert!(client.capture_spans(spans));
    assert!(client.shutdown(WAIT));
    let envelope = server.request()?;
    envelope.assert_transport("/v1/ingest/envelope");
    assert!(!envelope.raw_body.contains(KEY));
    assert!(!envelope.raw_body.contains("hidden"));
    assert_eq!(envelope.body["problem"]["status"], 500);
    assert_eq!(envelope.body["problem"]["title"], "Internal Server Error");
    assert_eq!(
        envelope.body["frames"][0]["path"],
        "/src/[REDACTED]/example.rs"
    );
    assert_eq!(
        envelope.body["breadcrumbs"][0]["message"],
        "token=[REDACTED]"
    );
    assert_eq!(envelope.body["tags"]["authorization"], "[REDACTED]");
    assert_eq!(envelope.body["debug_meta"]["password"], "[REDACTED]");
    let spans = server.request()?;
    spans.assert_transport("/v1/ingest/spans");
    assert_eq!(spans.body["schema"], "traceloom-spans/v1");
    assert_eq!(spans.body["spans"][0]["parent_span_id"], "1122334455667788");
    assert_eq!(
        spans.body["spans"][0]["attributes"]["note"],
        "key=[REDACTED]"
    );
    assert_eq!(client.stats().sent, 2);
    server.finish()
}

#[test]
fn config_debug_redacts_key_and_http_requires_exact_loopback() -> TestResult {
    let mut config = ClientConfig::new(Url::parse("https://example.test")?, key(), "test");
    let debug = format!("{config:?}");
    assert!(debug.contains("ingest_key: [REDACTED]"));
    assert!(!debug.contains(KEY));
    assert!(config.validate().is_ok());
    for url in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        config.endpoint = Url::parse(url)?;
        config.allow_insecure_http_loopback = false;
        assert!(matches!(
            config.validate(),
            Err(ClientError::InvalidEndpoint)
        ));
        config.allow_insecure_http_loopback = true;
        assert!(config.validate().is_ok(), "{url}");
    }
    for url in [
        "http://example.test",
        "http://localhost.example.test",
        "http://127.0.0.2",
        "http://[::ffff:127.0.0.1]",
        "ftp://localhost",
        "http://user@localhost",
    ] {
        config.endpoint = Url::parse(url)?;
        assert!(
            matches!(config.validate(), Err(ClientError::InvalidEndpoint)),
            "{url}"
        );
    }
    assert_eq!(config.max_retries, 3);
    assert_eq!(config.base_backoff_ms, 100);
    assert_eq!(config.max_backoff_ms, 30_000);
    assert_eq!(config.request_timeout_ms, 5_000);
    Ok(())
}

#[test]
fn retry_and_event_id_edges() {
    assert_eq!(classify_http_status(418), RetryAction::DropPermanent4xx);
    assert_eq!(classify_http_status(505), RetryAction::Retry);
    for header in [
        "",
        "-1",
        "+1",
        "1.0",
        "1 2",
        "Wed, 21 Oct 2015 07:28:00 GMT",
    ] {
        assert_eq!(parse_retry_after_ms(Some(header), 5_000), None);
    }
    assert_eq!(parse_retry_after_ms(Some(" 0\t"), 5_000), Some(0));
    assert_eq!(
        parse_retry_after_ms(Some("123456789012345678901"), 5_000),
        Some(5_000)
    );
    assert_eq!(
        compute_backoff_ms(u32::MAX, u64::MAX, u64::MAX, None, 255),
        u64::MAX
    );
    assert_eq!(compute_backoff_ms(0, 101, 10_000, None, 0), 51);
    let id = generate_event_id();
    assert_eq!(id.len(), 32);
    assert!(
        id.bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_ne!(id, generate_event_id());
}

fn key() -> obs_kit_rs::redact::RedactedString {
    Zeroizing::new(KEY.to_owned()).into()
}

fn config(server: &Mock) -> ClientConfig {
    let mut config = ClientConfig::new(server.endpoint.clone(), key(), "test");
    config.allow_insecure_http_loopback = true;
    config.base_backoff_ms = 2;
    config.max_backoff_ms = 10;
    config.request_timeout_ms = 2_000;
    config
}

struct Reply {
    status: u16,
    body: &'static str,
    retry_after: Option<&'static str>,
    gate: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl Reply {
    fn new(status: u16) -> Self {
        Self {
            status,
            body: "{}",
            retry_after: None,
            gate: None,
        }
    }
}

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Value,
    raw_body: String,
    received: Instant,
}

impl Request {
    fn assert_transport(&self, path: &str) {
        assert_eq!(self.line, format!("POST {path} HTTP/1.1"));
        assert_eq!(
            self.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert!(
            self.headers
                .get("authorization")
                .is_some_and(|value| value.strip_prefix("Bearer ") == Some(KEY))
        );
        assert!(!self.headers.contains_key("content-encoding"));
    }
}

struct Mock {
    endpoint: Url,
    requests: mpsc::Receiver<Request>,
    worker: thread::JoinHandle<TestResult>,
}

impl Mock {
    fn start(replies: Vec<Reply>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let endpoint = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let (report, requests) = mpsc::channel();
        let worker = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                for reply in replies {
                    tokio::time::timeout(WAIT, exchange(&listener, &report, reply)).await??;
                }
                Ok(())
            })
        });
        Ok(Self {
            endpoint,
            requests,
            worker,
        })
    }

    fn request(&self) -> TestResult<Request> {
        Ok(self.requests.recv_timeout(WAIT)?)
    }

    fn finish(self) -> TestResult {
        self.worker.join().map_err(|_| "mock server panicked")?
    }
}

async fn exchange(
    listener: &tokio::net::TcpListener,
    report: &mpsc::Sender<Request>,
    reply: Reply,
) -> TestResult {
    let (stream, _) = listener.accept().await?;
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    let line = line.trim_end().to_owned();
    let mut headers = BTreeMap::new();
    loop {
        let mut header = String::new();
        let bytes = stream.read_line(&mut header).await?;
        if bytes == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if header == "\r\n" {
            break;
        }
        let (name, value) = header
            .split_once(':')
            .ok_or("malformed header in mock request")?;
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let length = headers
        .get("content-length")
        .ok_or("missing content length")?
        .parse()?;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    let raw_body = String::from_utf8(payload)?;
    let body = serde_json::from_str(&raw_body)?;
    report
        .send(Request {
            line,
            headers,
            body,
            raw_body,
            received: Instant::now(),
        })
        .map_err(|_| "mock request receiver dropped")?;
    if let Some(gate) = reply.gate {
        gate.await?;
    }
    let retry_after = reply
        .retry_after
        .map_or_else(String::new, |value| format!("Retry-After: {value}\r\n"));
    let response = format!(
        "HTTP/1.1 {} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{retry_after}\r\n{}",
        reply.status,
        reply.body.len(),
        reply.body,
    );
    stream.get_mut().write_all(response.as_bytes()).await?;
    Ok(())
}
