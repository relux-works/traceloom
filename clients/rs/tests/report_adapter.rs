#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    error::Error,
    fmt, panic,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use obs_kit_rs::{
    problem::ProblemDetails,
    report::{
        ReportConfig, ReportConfigError, Reporter, SafeError, SafeFrame, SafeSpan, Severity,
        SpanStatus,
    },
    trace::TraceId,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use traceloom_rs::{
    ClientConfig, ClientError, Envelope, FLEET_PILOT_QUEUE_CAPACITY, Frame, SpanBatch,
    SpanLayerConfig, SpanRecord, TraceLoomClient, TraceLoomLayer, TraceLoomSpanLayer,
};
use tracing_subscriber::prelude::*;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
const WAIT: Duration = Duration::from_secs(5);
const TRACE: &str = "0123456789abcdef0123456789abcdef";
const SPAN: &str = "0102030405060708";
const PARENT: &str = "1234567890abcdef";

fn key() -> String {
    format!("tlk_{:016x}.{}A", 42, "-_".repeat(21))
}

fn settings() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("OBS_DRIVER".into(), "traceloom".into()),
        ("OBS_URL".into(), "https://collector.example.test".into()),
        ("OBS_KEY".into(), key()),
    ])
}

fn enabled(env: &BTreeMap<String, String>) -> TestResult<ReportConfig> {
    ReportConfig::from_map(env)?.ok_or_else(|| "reporting unexpectedly disabled".into())
}

#[test]
fn disabled_and_invalid_configurations() -> TestResult {
    assert!(TraceLoomClient::from_report_config(None, "")?.is_none());
    let mut env = settings();
    env.insert("OBS_DRIVER".into(), "NoOp".into());
    let noop = ReportConfig::from_map(&env)?;
    assert!(noop.is_none());
    assert!(TraceLoomClient::from_report_config(noop.as_ref(), "")?.is_none());

    env.remove("OBS_KEY");
    env.insert("OBS_DRIVER".into(), "other".into());
    assert!(matches!(
        TraceLoomClient::from_report_config(Some(&enabled(&env)?), ""),
        Err(ClientError::UnsupportedDriver)
    ));
    env.insert("OBS_DRIVER".into(), "traceloom".into());
    assert!(matches!(
        ClientConfig::from_report_config(&enabled(&env)?, "demo"),
        Err(ClientError::MissingIngestKey)
    ));
    for invalid in [
        "malformed".to_owned(),
        key().replace("tlk_", "oth_"),
        key().replace('a', "A"),
        key().replace('-', "+"),
        key().replace('A', "B"), // Nonzero trailing bits.
        key().replace('A', "="),
        key().replace('A', ""),
        format!("{}=", key()),
    ] {
        env.insert("OBS_KEY".into(), invalid);
        assert!(matches!(
            ClientConfig::from_report_config(&enabled(&env)?, "demo"),
            Err(ClientError::InvalidIngestKey)
        ));
    }
    Ok(())
}

#[test]
fn config_defaults_overrides_and_loopback_policy() -> TestResult {
    let mut env = settings();
    let cfg = enabled(&env)?;
    for invalid in ["", "   ", "a\nb", &"x".repeat(65)] {
        assert!(matches!(
            ClientConfig::from_report_config(&cfg, invalid),
            Err(ClientError::InvalidServiceMetadata)
        ));
    }
    let defaults = ClientConfig::from_report_config(&cfg, "fallback")?.ok_or("config")?;
    assert_eq!(defaults.service, "fallback");
    assert_eq!(defaults.queue_capacity, FLEET_PILOT_QUEUE_CAPACITY);
    assert_eq!(FLEET_PILOT_QUEUE_CAPACITY, 64);
    assert!(!defaults.allow_insecure_http_loopback);
    assert!(defaults.release_sha.is_none());
    assert!(!format!("{defaults:?}").contains(&key()));
    let direct = ClientConfig::new(defaults.endpoint, defaults.ingest_key, "demo");
    assert_eq!(direct.queue_capacity, 1024);

    env.insert("OBS_URL".into(), "http://127.0.0.1:8080/".into());
    assert!(matches!(
        ReportConfig::from_map(&env),
        Err(ReportConfigError::InvalidUrl)
    ));
    env.insert("OBS_ALLOW_INSECURE_LOOPBACK_HTTP".into(), "1".into());
    env.insert("OBS_SERVICE".into(), "override".into());
    env.insert("OBS_RELEASE".into(), "r1".into());
    env.insert("OBS_QUEUE_CAPACITY".into(), "256".into());
    let config = ClientConfig::from_report_config(&enabled(&env)?, "")?.ok_or("config")?;
    assert_eq!(config.queue_capacity, 256);
    assert_eq!(config.service, "override");
    assert_eq!(config.release_sha.as_deref(), Some("r1"));
    assert!(config.allow_insecure_http_loopback);
    assert_eq!(config.endpoint.as_str(), "http://127.0.0.1:8080/");
    env.insert("OBS_URL".into(), "http://collector.example.test".into());
    assert!(matches!(
        ReportConfig::from_map(&env),
        Err(ReportConfigError::InvalidUrl)
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn key_file_round_trip() -> TestResult {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };

    let dir = std::env::temp_dir().join(traceloom_rs::generate_event_id());
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let path = dir.join("key");
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    writeln!(file, "{}", key())?;
    drop(file);
    let mut env = settings();
    env.remove("OBS_KEY");
    env.insert(
        "OBS_KEY_FILE".into(),
        path.to_str().ok_or("invalid path")?.to_owned(),
    );
    let parsed = enabled(&env);
    fs::remove_file(path)?;
    fs::remove_dir(dir)?;
    let config = ClientConfig::from_report_config(&parsed?, "demo")?.ok_or("config")?;
    assert!(config.ingest_key.expose_secret().as_str() == key());
    Ok(())
}

// The production exporter has its own thread. Reading on the test runtime
// lets each test inspect admission before the collector responds.
struct Collector {
    listener: TcpListener,
    client: Arc<TraceLoomClient>,
}

impl Collector {
    async fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut env = settings();
        env.insert(
            "OBS_URL".into(),
            format!("http://{}", listener.local_addr()?),
        );
        env.insert("OBS_ALLOW_INSECURE_LOOPBACK_HTTP".into(), "true".into());
        env.insert("OBS_RELEASE".into(), "default-release".into());
        let client = TraceLoomClient::from_report_config(Some(&enabled(&env)?), "default-service")?
            .ok_or("missing client")?;
        Ok(Self { listener, client })
    }

    async fn receive(&self, endpoint: &str) -> TestResult<Value> {
        Ok(serde_json::from_slice(
            &self.receive_bytes(endpoint).await?,
        )?)
    }

    async fn receive_bytes(&self, endpoint: &str) -> TestResult<Vec<u8>> {
        tokio::time::timeout(WAIT, self.exchange(endpoint)).await?
    }

    async fn exchange(&self, endpoint: &str) -> TestResult<Vec<u8>> {
        let (socket, _) = self.listener.accept().await?;
        let mut stream = BufReader::new(socket);
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        assert_eq!(line, format!("POST /v1/ingest/{endpoint} HTTP/1.1\r\n"));
        let mut length = None;
        let mut authorized = false;
        loop {
            line.clear();
            stream.read_line(&mut line).await?;
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').ok_or("invalid HTTP header")?;
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse::<usize>()?);
            } else if name.eq_ignore_ascii_case("authorization") {
                authorized = value.trim() == format!("Bearer {}", key());
            }
        }
        assert!(authorized);
        let length = length.ok_or("missing content length")?;
        assert!(length <= 512 * 1024);
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await?;
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .await?;
        assert!(!std::str::from_utf8(&body)?.contains(&key()));
        Ok(body)
    }

    fn finish(self, count: u64) {
        assert!(self.client.shutdown(WAIT));
        let stats = self.client.stats();
        assert_eq!(stats.enqueued, count);
        assert_eq!(stats.sent, count);
        assert_eq!(stats.dropped_transport_failed, 0);
    }
}

#[tokio::test]
async fn error_reporter_preserves_metadata_and_respects_tag_budget() -> TestResult {
    let server = Collector::start().await?;
    let problem = ProblemDetails::from_json_str(
        &json!({
            "type": "about:blank", "title": "Missing", "status": 404, "detail": "gone",
            "code": "MISSING", "trace_id": TRACE, "request_id": "req-1"
        })
        .to_string(),
    )?;
    let event = SafeError::new("MISSING", "record missing")
        .with_severity(Severity::Warn)
        .with_timestamp_ns(123)
        .with_problem(problem.clone())
        .with_trace_id_str(TRACE)
        .with_span_id_str(SPAN)
        .with_request_id_str("req-1")
        .with_tag("region", "east")
        .with_fingerprint_hint("storage")
        .with_frame(SafeFrame::new(
            "db",
            "read",
            concat!("/ho", "me/sample/lib.rs"),
            Some(2),
            Some(3),
            true,
        ));
    let reporter: &dyn Reporter = server.client.as_ref();
    assert!(reporter.try_error(event.clone()));
    let body = server.receive("envelope").await?;
    assert_eq!(body["error_type"], "MISSING");
    assert_eq!(body["message"], "record missing");
    assert_eq!(body["level"], "warn");
    assert_eq!(body["timestamp_ns"], 123);
    assert_eq!(body["trace_id"], TRACE);
    assert_eq!(body["span_id"], SPAN);
    assert_eq!(body["problem"], json!(problem));
    assert_eq!(body["tags"], json!({"region":"east", "request_id":"req-1"}));
    assert_eq!(body["fingerprint_hint"], json!(["storage"]));
    assert_eq!(
        body["frames"],
        json!([{
            "module":"db", "function":"read", "path":"<HOME>/lib.rs", "line":2, "col":3, "in_app":true
        }])
    );
    assert_eq!(body["service"], "default-service");
    assert_eq!(body["release_sha"], "default-release");

    assert!(
        reporter.try_error(
            event
                .with_tag("request_id", "existing")
                .with_service("custom")
                .with_release("custom-release")
                .with_severity(Severity::Fatal)
        )
    );
    let body = server.receive("envelope").await?;
    assert_eq!(body["tags"]["request_id"], "existing");
    assert_eq!(body["service"], "custom");
    assert_eq!(body["release_sha"], "custom-release");
    assert_eq!(body["level"], "fatal");

    let full = SafeError::new("FULL", "")
        .with_request_id_str("extra")
        .with_tags((0..32).map(|i| (format!("tag{i}"), "value")));
    assert!(reporter.try_error(full));
    let body = server.receive("envelope").await?;
    assert_eq!(body["tags"].as_object().ok_or("missing tags")?.len(), 32);
    assert!(body["tags"].get("request_id").is_none());
    server.finish(3);
    Ok(())
}

fn safe_span() -> TestResult<SafeSpan> {
    Ok(SafeSpan::try_from_ids(TRACE, SPAN, "lookup", 13, 15)?
        .try_with_parent_span_id_str(PARENT)?
        .with_status(SpanStatus::Error)
        .with_attribute("region", "east"))
}

#[tokio::test]
async fn span_reporter_chunks_at_128_and_service_boundaries() -> TestResult {
    let server = Collector::start().await?;
    let mut spans = vec![safe_span()?; 129];
    spans.push(safe_span()?.with_service("other"));
    assert!(!server.client.try_spans(&[]));
    assert!(server.client.try_spans(&spans));
    for (count, service) in [
        (128, "default-service"),
        (1, "default-service"),
        (1, "other"),
    ] {
        let batch = server.receive("spans").await?;
        assert_eq!(batch["service"], service);
        assert_eq!(
            batch["spans"].as_array().ok_or("missing spans")?.len(),
            count
        );
        assert_eq!(
            batch["spans"][0],
            json!({
                "trace_id":TRACE, "span_id":SPAN, "parent_span_id":PARENT,
                "name":"lookup", "start_ns":13, "end_ns":15, "status":"error",
                "attributes":{"region":"east"}
            })
        );
    }
    assert!(server.client.shutdown(WAIT));
    assert!(!server.client.try_spans(&spans));
    server.finish(3);
    Ok(())
}

#[tokio::test]
async fn partial_batch_refusal_does_not_hide_a_drop_or_skip_later_chunks() -> TestResult {
    let server = Collector::start().await?;
    let large = safe_span()?
        .with_attribute("first", "x".repeat(2048))
        .with_attribute("second", "y".repeat(2048));
    let mut spans = vec![large; 128];
    spans.push(safe_span()?);
    assert!(!server.client.try_spans(&spans));
    let body = server.receive("spans").await?;
    assert_eq!(body["spans"].as_array().ok_or("spans")?.len(), 1);
    server.finish(1);
    Ok(())
}

#[tokio::test]
async fn pre_queue_refusal_and_scrubbing_on_native_capture() -> TestResult {
    let server = Collector::start().await?;
    let client = &server.client;
    assert!(!client.capture_envelope(Envelope::new("svc", "Large", "x".repeat(256 * 1024))));
    let mut large = SpanRecord::from(&safe_span()?);
    large.name = "x".repeat(512 * 1024);
    assert!(!client.capture_spans(SpanBatch::new("svc", vec![large])));
    let mut credential_id = Envelope::new("svc", "BadId", "");
    credential_id.event_id = key();
    assert!(!client.capture_envelope(credential_id));

    // These inputs fit the initial bounds. Only scrubbing/encoding can
    // discover the collapsed keys and the expanded wire size.
    let mut collision = Envelope::new("svc", "Duplicate", "");
    collision.debug_meta = Some(BTreeMap::from([
        ("one@example.test".into(), "one".into()),
        ("two@example.test".into(), "two".into()),
    ]));
    assert!(!client.capture_envelope(collision));
    let mut expanded = Envelope::new("svc", "Expanded", "");
    expanded.debug_meta = Some(BTreeMap::from([
        ("OBS_KEY".into(), "x".into()),
        ("x".into(), "x".repeat(4070)),
    ]));
    assert!(!client.capture_envelope(expanded));
    assert_eq!(client.stats().enqueued, 0);

    let mut env = Envelope::new("svc", "Failure", format!("{} user@example.test", key()));
    env.problem = Some(ProblemDetails::from_json_str(
        &json!({
            "type":"about:blank", "title":"Missing", "status":404, "detail":key(),
            "code":"MISSING", "trace_id":TRACE, "request_id":key()
        })
        .to_string(),
    )?);
    env.frames = [
        concat!("/Us", "ers/sample/src/a.rs"),
        concat!("/ho", "me/sample/src/a.rs"),
        concat!(r"C:\Us", r"ers\sample\src\a.rs"),
    ]
    .map(|path| Frame {
        module: format!("module{}", key()),
        function: "run".into(),
        path: path.into(),
        line: None,
        col: None,
        in_app: true,
    })
    .into();
    env.tags = ["OBS_KEY", "OBS_KEY_FILE", "ingestKey"]
        .map(|k| (k.to_owned(), "private-value".to_owned()))
        .into();
    let mut span = SpanRecord::from(&safe_span()?);
    span.attributes = env.tags.clone();
    assert!(client.capture_envelope(env));
    assert!(client.capture_spans(SpanBatch::new("svc", vec![span])));
    let event = server.receive("envelope").await?;
    assert_eq!(event["message"], "[REDACTED] [REDACTED]");
    assert_eq!(event["problem"]["detail"], "[REDACTED]");
    assert_eq!(event["problem"]["request_id"], "REDACTED");
    let frames = event["frames"].as_array().ok_or("frames")?;
    assert_eq!(frames.len(), 3);
    for frame in frames {
        assert_eq!(frame["module"], "module[REDACTED]");
        assert_eq!(frame["path"], "<HOME>/src/a.rs");
    }
    let batch = server.receive("spans").await?;
    for name in ["OBS_KEY", "OBS_KEY_FILE", "ingestKey"] {
        assert_eq!(event["tags"][name], "[REDACTED]");
        assert_eq!(batch["spans"][0]["attributes"][name], "[REDACTED]");
    }
    server.finish(2);
    Ok(())
}

#[tokio::test]
async fn native_capture_scrubs_conf_003_s011_and_conf_004_err001_before_export() -> TestResult {
    let server = Collector::start().await?;
    let url = concat!(
        "connect https://alice:CANARY_PASS@db.example.test:5432/app",
        "?token=CANARY_TOK&ok=1&api_key=CANARY_KEY#frag"
    );
    let expected_url = concat!(
        "connect https://[REDACTED]@db.example.test:5432/app",
        "?token=[REDACTED]&ok=1&api_key=[REDACTED]#frag"
    );
    let hyphen = format!("Ab_{}.{}", "01ab".repeat(4), "Z-".repeat(10));
    let scheme = concat!("Bea", "rer");
    let text = format!(
        "auth {scheme} secret_tok_1234567890 user ops@example.test \
         url https://admin:pw@db.example.test/q?token=xyz \
         key abc_0123456789abcdef.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcde \
         hyph {hyphen} \x1b[31mred\x1b[0m\u{202e} {}\r\n{url}",
        key()
    );
    let mut env = Envelope::new("svc", "DB_TIMEOUT", &text);
    env.tags = [
        ("password", "hidden_password"),
        ("authorization", "hidden_auth"),
        ("x-api-key", "hidden_api"),
        ("region", "eu-west-1"),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .into();
    assert!(server.client.capture_envelope(env));
    let mut span = SpanRecord::from(&safe_span()?);
    span.trace_id = trace_number(1);
    span.attributes.insert("note".into(), text.clone());
    assert!(
        server
            .client
            .capture_spans(SpanBatch::new("svc", vec![span]))
    );
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomLayer::new(server.client.clone()));
    tracing::subscriber::with_default(subscriber, || tracing::error!(message = text.as_str()));

    // The exporter sends the queued byte vector unchanged. Check JSON escapes
    // as well as literal controls, then verify the surviving text.
    for (endpoint, error_type) in [
        ("envelope", Some("DB_TIMEOUT")),
        ("spans", None),
        ("envelope", Some("TracingError")),
    ] {
        let bytes = server.receive_bytes(endpoint).await?;
        let raw = std::str::from_utf8(&bytes)?;
        for forbidden in [
            "CANARY_PASS",
            "CANARY_TOK",
            "CANARY_KEY",
            "secret_tok_1234567890",
            "ops@example.test",
            "admin:pw",
            "xyz",
            "0123456789abcdef",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "01ab01ab01ab01ab",
            "Z-Z-Z-Z-Z-Z-Z-Z-Z-Z-",
            "hidden_password",
            "hidden_auth",
            "hidden_api",
            "\x1b",
            "\u{202e}",
            r"\u001b",
            r"\u202e",
            "tlk_",
        ] {
            assert!(!raw.contains(forbidden), "unscrubbed {endpoint} payload");
        }
        let body: Value = serde_json::from_slice(&bytes)?;
        let message = if let Some(expected) = error_type {
            assert_eq!(body["error_type"], expected);
            &body["message"]
        } else {
            &body["spans"][0]["attributes"]["note"]
        };
        let message = message.as_str().ok_or("missing scrubbed text")?;
        assert!(message.contains("hyph [REDACTED] red [REDACTED]"));
        assert!(message.ends_with(expected_url));
        if error_type == Some("DB_TIMEOUT") {
            assert_eq!(
                body["tags"],
                json!({
                    "password":"[REDACTED]", "authorization":"[REDACTED]",
                    "x-api-key":"[REDACTED]", "region":"eu-west-1"
                })
            );
        }
    }
    server.finish(3);
    Ok(())
}

#[derive(Default)]
struct Recorded(Mutex<Vec<SafeSpan>>);

impl Recorded {
    fn take(&self) -> Vec<SafeSpan> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Reporter for Recorded {
    fn try_error(&self, _: SafeError) -> bool {
        false
    }

    fn try_spans(&self, spans: &[SafeSpan]) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(spans);
        true
    }
}

fn trace_number(i: u128) -> String {
    format!("{:032x}", i * 0x9e3779b97f4a7c15)
}

#[tokio::test]
async fn default_sampling_is_deterministic_for_ten_thousand_traces() -> TestResult {
    let server = Collector::start().await?;
    let recorded = Arc::new(Recorded::default());
    let subscriber = tracing_subscriber::registry()
        .with(TraceLoomLayer::new(server.client.clone()))
        .with(TraceLoomSpanLayer::new(
            recorded.clone(),
            SpanLayerConfig::default(),
        ));
    tracing::subscriber::with_default(subscriber, || {
        for i in 1..=10_000 {
            let id = trace_number(i);
            let parent = tracing::info_span!("parent", trace_id = id.as_str());
            parent.in_scope(|| drop(tracing::info_span!("child")));
        }
    });
    let spans = recorded.take();
    // Independent FNV-1a fixture over the 16 big-endian bytes per ID.
    assert_eq!(spans.len(), 2 * 97);
    assert_eq!(spans[0].trace_id().to_string(), trace_number(219));
    assert_eq!(
        spans[spans.len() - 1].trace_id().to_string(),
        trace_number(9969)
    );
    let (pairs, remainder) = spans.as_chunks::<2>();
    assert!(remainder.is_empty());
    for [child, parent] in pairs {
        assert_eq!((child.operation(), parent.operation()), ("child", "parent"));
        assert_eq!(child.trace_id(), parent.trace_id());
        assert_eq!(child.parent_span_id(), Some(parent.span_id()));
        assert!(parent.parent_span_id().is_none());
        assert_ne!(child.span_id(), parent.span_id());
        assert!(
            [child, parent]
                .into_iter()
                .all(|s| s.status() == SpanStatus::Ok && s.end_ns() >= s.start_ns())
        );
    }
    server.finish(0);
    Ok(())
}

#[tokio::test]
async fn late_errors_and_allowlisted_updates_compose_with_error_capture() -> TestResult {
    let server = Collector::start().await?;
    let recorded = Arc::new(Recorded::default());
    let config = SpanLayerConfig::default()
        .with_ok_sample_rate(0.0)
        .with_service("gateway")
        .with_release("v2")
        .with_attribute_allowlist([
            "http.route",
            "http.status_code",
            "note",
            "OBS_KEY",
            "error",
            "trace_id",
            "span_id",
            "parent_span_id",
            "status",
            "otel.status_code",
        ]);
    let subscriber = tracing_subscriber::registry()
        .with(TraceLoomLayer::new(server.client.clone()))
        .with(TraceLoomSpanLayer::new(recorded.clone(), config));
    tracing::subscriber::with_default(subscriber, || {
        let active = tracing::info_span!("active", trace_id = TRACE, span_id = SPAN);
        active.in_scope(|| tracing::error!("captured"));
        drop(active);

        let http = tracing::info_span!(
            "http",
            http.status_code = 200,
            http.route = "old",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
            note = tracing::field::Empty,
            OBS_KEY = "private-value",
            excluded = "unused"
        );
        http.record("trace_id", TRACE);
        http.record("span_id", SPAN);
        http.record("parent_span_id", PARENT);
        http.record("http.status_code", 503_u64);
        http.record("http.route", "/orders");
        http.record("note", "sample@example.test");
        drop(http);

        drop(tracing::info_span!("status", status = "error"));
        let otel = tracing::info_span!("otel", otel.status_code = "ok");
        otel.record("otel.status_code", "ErRoR");
        drop(otel);
        let flag = tracing::info_span!("flag", error = false);
        flag.record("error", true);
        drop(flag);
        drop(tracing::info_span!("client-error", http.status_code = 499));
        drop(tracing::info_span!("ok", status = "ok"));
    });

    let spans = recorded.take();
    assert_eq!(
        spans.iter().map(SafeSpan::operation).collect::<Vec<_>>(),
        ["active", "http", "status", "otel", "flag"]
    );
    for span in &spans {
        assert_eq!(span.status(), SpanStatus::Error);
        assert_eq!(span.service(), Some("gateway"));
        assert_eq!(span.release(), Some("v2"));
        assert!(span.start_ns() > 0 && span.end_ns() >= span.start_ns());
        if span.operation() != "http" {
            assert!(span.attributes().is_empty());
        }
    }
    let http = &spans[1];
    assert_eq!(http.trace_id().to_string(), TRACE);
    assert_eq!(http.span_id().to_string(), SPAN);
    assert_eq!(http.parent_span_id().ok_or("parent")?.to_string(), PARENT);
    assert_eq!(
        json!(http.attributes()),
        json!({
            "http.route": "/orders", "http.status_code": "503",
            "note": "[REDACTED]", "OBS_KEY": "[REDACTED]"
        })
    );
    let event = server.receive("envelope").await?;
    assert_eq!(event["trace_id"], TRACE);
    assert_eq!(event["span_id"], SPAN);
    assert_eq!(event["message"], "captured");
    server.finish(1);
    Ok(())
}

#[tokio::test]
async fn client_layer_ignores_transport_targets_and_honors_custom_filter() -> TestResult {
    let server = Collector::start().await?;
    let config = SpanLayerConfig::default()
        .with_ok_sample_rate(1.0)
        .with_span_filter(|meta| meta.name() != "filtered");
    let subscriber = tracing_subscriber::registry()
        .with(TraceLoomLayer::new(server.client.clone()))
        .with(TraceLoomSpanLayer::from_client(
            server.client.clone(),
            config,
        ));
    tracing::subscriber::with_default(subscriber, || {
        drop(tracing::info_span!(target: "traceloom_rs::client", "export"));
        drop(tracing::info_span!(target: "reqwest::connect", "connect"));
        drop(tracing::info_span!(target: "hyper_util", "connection"));
        drop(tracing::info_span!(target: "h2::proto", "send"));
        drop(tracing::info_span!(target: "rustls", "handshake"));
        drop(tracing::info_span!("filtered", error = true));
        let parent = tracing::info_span!(
            "generated",
            trace_id = "invalid",
            span_id = "0000000000000000"
        );
        drop(tracing::info_span!(parent: &parent, "explicit", http.route = "/ok"));
    });
    let child = server.receive("spans").await?;
    let parent = server.receive("spans").await?;
    let (child, parent) = (&child["spans"][0], &parent["spans"][0]);
    assert_eq!(child["name"], "explicit");
    assert_eq!(child["attributes"]["http.route"], "/ok");
    assert_eq!(parent["name"], "generated");
    TraceId::parse(parent["trace_id"].as_str().ok_or("trace")?)?;
    assert_eq!(child["trace_id"], parent["trace_id"]);
    assert_eq!(child["parent_span_id"], parent["span_id"]);
    server.finish(2);
    Ok(())
}

#[test]
fn sample_rate_edges_and_explicit_context() -> TestResult {
    let rates = SpanLayerConfig::default()
        .with_ok_sample_rate(f64::NAN)
        .with_error_sample_rate(2.0);
    assert_eq!((rates.ok_sample_rate, rates.error_sample_rate), (0.0, 1.0));
    let rates = rates
        .with_ok_sample_rate(f64::INFINITY)
        .with_error_sample_rate(-1.0);
    assert_eq!((rates.ok_sample_rate, rates.error_sample_rate), (1.0, 0.0));
    let recorded = Arc::new(Recorded::default());
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(recorded.clone(), rates));
    tracing::subscriber::with_default(subscriber, || {
        let root = tracing::info_span!("parent");
        let child = tracing::info_span!(parent: &root, "child",
            trace_id = TRACE, span_id = SPAN, parent_span_id = PARENT);
        tracing::error!(parent: &root, "explicit parent");
        drop(child);
    });
    let spans = recorded.take();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].operation(), "child");
    assert_eq!(spans[0].trace_id().to_string(), TRACE);
    assert_eq!(spans[0].span_id().to_string(), SPAN);
    assert_eq!(
        spans[0].parent_span_id().ok_or("parent")?.to_string(),
        PARENT
    );
    assert!(spans[0].attributes().is_empty());
    Ok(())
}

#[test]
fn reporter_instrumentation_cannot_reenter_span_collection() {
    #[derive(Default)]
    struct Instrumented(AtomicUsize);

    impl Reporter for Instrumented {
        fn try_error(&self, _: SafeError) -> bool {
            false
        }
        fn try_spans(&self, _: &[SafeSpan]) -> bool {
            if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                drop(tracing::info_span!("reporter-internal"));
            }
            true
        }
    }

    let reporter = Arc::new(Instrumented::default());
    let config = SpanLayerConfig::default().with_ok_sample_rate(1.0);
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(reporter.clone(), config));
    tracing::subscriber::with_default(subscriber, || drop(tracing::info_span!("application")));
    assert_eq!(reporter.0.load(Ordering::Relaxed), 1);
}

#[test]
fn http_status_controls_sampling_even_when_excluded_from_attributes() {
    let recorded = Arc::new(Recorded::default());
    let config = SpanLayerConfig::default()
        .with_ok_sample_rate(0.0)
        .with_attribute_allowlist(["http.route"]);
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(recorded.clone(), config));
    tracing::subscriber::with_default(subscriber, || {
        drop(tracing::info_span!("legacy", http.status_code = 500_i64));
        drop(tracing::info_span!(
            "string",
            http.response.status_code = "503"
        ));
        drop(tracing::info_span!("debug", http.response.status_code = ?502_u64));
        drop(tracing::info_span!("display", http.status_code = %504_u64));
        drop(tracing::info_span!(
            "client",
            http.response.status_code = 499_u64
        ));
        drop(tracing::info_span!("negative", http.status_code = -1_i64));
        let corrected = tracing::info_span!("corrected", http.response.status_code = 503_u64);
        corrected.record("http.response.status_code", 200_u64);
    });
    let spans = recorded.take();
    assert_eq!(
        spans.iter().map(SafeSpan::operation).collect::<Vec<_>>(),
        ["legacy", "string", "debug", "display"]
    );
    assert!(
        spans
            .iter()
            .all(|span| span.status() == SpanStatus::Error && span.attributes().is_empty())
    );
}

#[test]
fn panicking_filter_skips_only_the_affected_span() {
    let recorded = Arc::new(Recorded::default());
    let config = SpanLayerConfig::default()
        .with_ok_sample_rate(1.0)
        .with_span_filter(|meta| {
            if meta.name() == "bad-filter" {
                panic::resume_unwind(Box::new("filter failure"));
            }
            true
        });
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(recorded.clone(), config));
    tracing::subscriber::with_default(subscriber, || {
        let parent = tracing::info_span!("bad-filter");
        parent.in_scope(|| drop(tracing::info_span!("healthy")));
    });
    let spans = recorded.take();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].operation(), "healthy");
}

#[test]
fn panicking_debug_at_creation_and_update_leaves_registry_usable() {
    struct Broken(AtomicUsize);

    impl fmt::Debug for Broken {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fetch_add(1, Ordering::Relaxed);
            panic::resume_unwind(Box::new("formatter failure"));
        }
    }

    let broken = Broken(AtomicUsize::new(0));
    let recorded = Arc::new(Recorded::default());
    let config = SpanLayerConfig::default().with_ok_sample_rate(1.0);
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(recorded.clone(), config));
    tracing::subscriber::with_default(subscriber, || {
        drop(tracing::info_span!("bad-new", note = ?broken));
        let span = tracing::info_span!("update", note = "before", other = tracing::field::Empty);
        span.record("note", tracing::field::debug(&broken));
        span.record("other", "after");
        drop(span);
        drop(tracing::info_span!("healthy"));
    });
    assert_eq!(broken.0.load(Ordering::Relaxed), 2);
    let spans = recorded.take();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].operation(), "update");
    assert_eq!(
        json!(spans[0].attributes()),
        json!({"note":"before", "other":"after"})
    );
    assert_eq!(spans[1].operation(), "healthy");
}

#[test]
fn panicking_reporter_does_not_interrupt_later_exports() {
    #[derive(Default)]
    struct FailOnce {
        calls: AtomicUsize,
        recorded: Recorded,
    }

    impl Reporter for FailOnce {
        fn try_error(&self, _: SafeError) -> bool {
            false
        }

        fn try_spans(&self, spans: &[SafeSpan]) -> bool {
            if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                panic::resume_unwind(Box::new("reporter failure"));
            }
            self.recorded.try_spans(spans)
        }
    }

    let reporter = Arc::new(FailOnce::default());
    let config = SpanLayerConfig::default().with_ok_sample_rate(1.0);
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(reporter.clone(), config));
    tracing::subscriber::with_default(subscriber, || {
        drop(tracing::info_span!("bad-close"));
        drop(tracing::info_span!("healthy"));
    });
    assert_eq!(reporter.calls.load(Ordering::Relaxed), 2);
    let spans = reporter.recorded.take();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].operation(), "healthy");
}
