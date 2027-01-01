#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    routing::{get, post},
};
use http::{HeaderMap, Request, StatusCode, header};
use obs_kit_rs::{
    axum::ObsTraceLayer,
    problem::{MASKED_5XX_DETAIL, ProblemDetails, ProblemTypeRegistry},
    redact::RedactedString,
    report::{Reporter, SafeError, SafeSpan, SpanStatus},
    trace::{RequestContext, SpanId, TraceId, X_TRACE_ID},
};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::mpsc};
use tower::ServiceExt;
use traceloom_core::SanitizedEnvelope;
use traceloom_rs::{ClientConfig, Envelope, SpanLayerConfig, TraceLoomClient, TraceLoomSpanLayer};
use tracing_subscriber::prelude::*;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const WAIT: Duration = Duration::from_secs(5);

fn problem_cases() -> Test<[(ProblemDetails, Value); 3]> {
    // CONF-001 p004 with an application-registered relative type.
    let registry = ProblemTypeRegistry::try_new(["/errors/validation"])?;
    let mut registered = json!({
        "type": "/errors/validation", "status": 422, "code": "VALIDATION_FAILED",
        "title": "Invalid input", "detail": "Check the submitted fields.",
        "trace_id": TRACE, "request_id": "req-004"
    });
    let p004 = ProblemDetails::from_json_str_with_registry(&registered.to_string(), &registry)?;
    assert_eq!(p004.problem_type(), "/errors/validation");
    registered["type"] = json!("about:blank");

    // CONF-001 p005 with an additional structured credential in the request ID.
    let credential = format!("tlk_{:016x}.{}", 42, "A".repeat(43));
    let invalid = json!({
        "type": "about:blank", "status": 400, "code": "INVALID_INPUT",
        "title": concat!("Rejected \u{202e}token Bea", "rer CANARY_AUTH for help@example.test."),
        "detail": format!(
            "Failed auth with {}hbGciOiJkaXIi..YWJjZGVmZ2hpamts.YWI.CANARY_JWE and {credential}.",
            "eyJ"
        ),
        "trace_id": TRACE, "request_id": credential,
        "field_errors": [{
            "field": "auth_header", "code": "INVALID_TOKEN", "message": "CANARY_FIELD"
        }]
    });
    let p005 = ProblemDetails::from_json_str(&invalid.to_string())?;
    assert_eq!(p005.field_errors().len(), 1);
    let scrubbed = json!({
        "type": "about:blank", "status": 400, "code": "INVALID_INPUT",
        "title": "Rejected token Bearer [REDACTED] for [REDACTED].",
        "detail": "Failed auth with [REDACTED] and [REDACTED].",
        "trace_id": TRACE, "request_id": "REDACTED"
    });

    let unavailable = ProblemDetails::from_json_str(
        &json!({
            "type": "about:blank", "status": 503, "code": "UNAVAILABLE",
            "title": "CANARY_TITLE", "detail": "CANARY_DETAIL",
            "trace_id": TRACE, "request_id": "req-503"
        })
        .to_string(),
    )?;
    let masked = json!({
        "type": "about:blank", "status": 503, "code": "UNAVAILABLE",
        "title": "Service Unavailable", "detail": MASKED_5XX_DETAIL,
        "trace_id": TRACE, "request_id": "req-503"
    });
    Ok([(p004, registered), (p005, scrubbed), (unavailable, masked)])
}

#[tokio::test]
async fn reporter_and_native_problems_reach_the_collector_in_its_seven_field_schema() -> Test {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?).parse()?;
    let key = RedactedString::new("test-ingest".to_owned().into());
    let mut config = ClientConfig::new(endpoint, key, "gateway");
    config.allow_insecure_http_loopback = true;
    config.max_retries = 0;
    let (tx, mut rx) = mpsc::channel(2);
    let collector = Router::new().route(
        "/v1/ingest/envelope",
        post(move |headers: HeaderMap, bytes: Bytes| {
            let tx = tx.clone();
            async move {
                assert_eq!(headers[header::CONTENT_TYPE], "application/json");
                assert!(headers[header::AUTHORIZATION] == "Bearer test-ingest");
                assert!(tx.try_send(bytes).is_ok());
                (StatusCode::ACCEPTED, r#"{"deduplicated":false}"#)
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, collector).await });
    let client = TraceLoomClient::new(config)?;
    for (problem, expected) in problem_cases()? {
        let event = SafeError::new("Failure", "reporter").with_problem(problem.clone());
        assert!(client.try_error(event));
        let mut envelope = Envelope::new("gateway", "Failure", "native");
        envelope.problem = Some(problem);
        assert!(client.capture_envelope(envelope));

        for source in ["reporter", "native"] {
            let bytes = tokio::time::timeout(WAIT, rx.recv())
                .await?
                .ok_or("missing envelope")?;
            let accepted = SanitizedEnvelope::parse_and_sanitize(&bytes)?;
            assert_eq!(accepted.message(), source);
            let problem = accepted.problem().ok_or("missing problem")?;
            assert_eq!(problem.problem_type(), "about:blank");
            assert!(problem.field_errors().is_empty());
            let raw = std::str::from_utf8(&bytes)?;
            for forbidden in [
                "CANARY_",
                "help@example.test",
                "eyJhbGci",
                "tlk_",
                "field_errors",
                "/errors/validation",
                "test-ingest",
            ] {
                assert!(
                    !raw.contains(forbidden),
                    "unexpected data in {source} envelope"
                );
            }
            let wire: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(
                wire["problem"]
                    .as_object()
                    .ok_or("missing wire problem")?
                    .len(),
                7
            );
            assert_eq!(wire["problem"], expected);
            assert_eq!(json!(problem), expected);
        }
    }
    let stats = tokio::task::spawn_blocking(move || {
        assert!(client.shutdown(WAIT));
        client.stats()
    })
    .await?;
    server.abort();
    assert_eq!((stats.enqueued, stats.sent), (6, 6));
    Ok(())
}

struct Capture(mpsc::Sender<SafeSpan>);

impl Reporter for Capture {
    fn try_error(&self, _: SafeError) -> bool {
        false
    }

    fn try_spans(&self, spans: &[SafeSpan]) -> bool {
        spans
            .iter()
            .all(|span| self.0.try_send(span.clone()).is_ok())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn obs_trace_layer_samples_only_the_503_without_exporting_status() -> Test {
    let (tx, mut rx) = mpsc::channel(8);
    let config = SpanLayerConfig::default()
        .with_ok_sample_rate(0.0)
        .with_error_sample_rate(1.0)
        .with_attribute_allowlist(["http.route"]);
    let subscriber =
        tracing_subscriber::registry().with(TraceLoomSpanLayer::new(Arc::new(Capture(tx)), config));
    let _guard = tracing::subscriber::set_default(subscriber);
    let app = Router::new()
        .route("/ok", get(|| async { StatusCode::OK }))
        .route(
            "/fail",
            get(|ctx: RequestContext| async move {
                (StatusCode::SERVICE_UNAVAILABLE, ctx.span_id().to_string())
            }),
        )
        .layer(ObsTraceLayer::edge());

    let ok = app
        .clone()
        .oneshot(Request::get("/ok").body(Body::empty())?)
        .await?;
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(rx.is_empty());
    let fail = app
        .oneshot(Request::get("/fail").body(Body::empty())?)
        .await?;
    assert_eq!(fail.status(), StatusCode::SERVICE_UNAVAILABLE);
    let trace_id = TraceId::parse(fail.headers()[X_TRACE_ID].to_str()?)?;
    let body = to_bytes(fail.into_body(), 16).await?;
    let span_id = SpanId::parse(std::str::from_utf8(&body)?)?;
    let span = rx.try_recv()?;
    assert!(rx.is_empty());
    assert_eq!(span.operation(), "http.request");
    assert_eq!(span.status(), SpanStatus::Error);
    assert_eq!(json!(span.attributes()), json!({"http.route": "/fail"}));
    assert_eq!((span.trace_id(), span.span_id()), (trace_id, span_id));
    Ok(())
}
