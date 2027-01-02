#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{io, time::Duration};

use seallink_sdk::{
    Clock, SystemClock,
    cli_auth::{CacheOptions, CachedSession, SessionCacheStore},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpListener,
    time::timeout,
};
use traceloom_cli::{CliError, CliOutput, run_with_args};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TOKEN: &str = "test-session-value";
const KEY_ID: &str = "0123456789abcdef";
const MUTATION: &str = "resolve(issue_id=i1, expected_version=1)";

fn args<'a>(base: &'a str, tail: &'a [&'a str]) -> impl Iterator<Item = String> + 'a {
    ["traceloom", "--url", base]
        .into_iter()
        .chain(tail.iter().copied())
        .map(str::to_owned)
}

#[tokio::test]
async fn rejects_cross_registry_and_fts_operators_before_transport() -> TestResult {
    for (command, input) in [
        ("q", MUTATION),
        ("m", "issues()"),
        ("grep", "timeout OR retry"),
        ("grep", "message:timeout"),
        ("grep", "retry*"),
        ("grep", "NEAR(timeout retry)"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let error = run_with_args(args(
            &base,
            &["--product", "demo", "--token", TOKEN, command, input],
        ))
        .await
        .err()
        .ok_or_else(|| io::Error::other("expected query refusal"))?;
        assert_eq!(error.exit_code(), 2);
        assert_eq!(error.code(), "INVALID_QUERY");
        assert_eq!(error.status(), None);
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn read_query_errors_list_allowed_ops_without_echoing_input() -> TestResult {
    let secret = concat!("tlk_", "canary_secret_value");
    let invalid_cases = [
        "schema()".to_owned(),
        "detail()".to_owned(),
        "events()".to_owned(),
        "trace()".to_owned(),
        format!("issues() where token=\"{secret}\""),
        MUTATION.to_owned(),
    ];
    for input in &invalid_cases {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let error = run_with_args(args(
            &base,
            &["--product", "demo", "--token", TOKEN, "q", input],
        ))
        .await
        .err()
        .ok_or_else(|| io::Error::other("expected read query refusal"))?;
        assert_eq!(error.exit_code(), 2);
        assert_eq!(error.code(), "INVALID_QUERY");
        assert_eq!(error.status(), None);
        let rendered = error.to_string();
        assert!(!rendered.contains("schema"));
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("resolve"));
        let envelope: Value = serde_json::from_str(&rendered)?;
        let obj = envelope
            .as_object()
            .ok_or_else(|| io::Error::other("expected JSON error object"))?;
        assert_eq!(obj.len(), 2);
        assert_eq!(obj["code"], "INVALID_QUERY");
        let message = obj["message"]
            .as_str()
            .ok_or_else(|| io::Error::other("expected message string"))?;
        for hint in [
            "issues()",
            "detail(issue_id=\"...\")",
            "events(issue_id=\"...\")",
            "trace(trace_id=\"...\")",
            "regressions()",
            "stats()",
        ] {
            assert!(message.contains(hint), "missing hint {hint} in {message}");
        }
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }

    // Leave m and grep INVALID_QUERY messages unchanged.
    for (command, input) in [("m", "issues()"), ("grep", "timeout OR retry")] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let error = run_with_args(args(
            &base,
            &["--product", "demo", "--token", TOKEN, command, input],
        ))
        .await
        .err()
        .ok_or_else(|| io::Error::other("expected refusal"))?;
        assert_eq!(error.exit_code(), 2);
        assert_eq!(error.code(), "INVALID_QUERY");
        let envelope: Value = serde_json::from_str(&error.to_string())?;
        assert_eq!(
            envelope,
            json!({"code": "INVALID_QUERY", "message": "Invalid query."})
        );
    }

    // Positive: all 6 documented read operations pass validation and reach transport.
    for dsl in [
        "issues()",
        "detail(issue_id=\"iss_01\")",
        "events(issue_id=\"iss_01\")",
        "trace(trace_id=\"4bf92f3577b34da6a3ce929d0e0e4736\")",
        "regressions()",
        "stats()",
    ] {
        let (result, captured) = exchange(
            &["--product", "demo", "--token", TOKEN, "q", dsl],
            "200 OK",
            "application/json",
            json!({"data": []}),
        )
        .await?;
        result?;
        assert_eq!(
            captured.request_line,
            "POST /v1/products/demo/query HTTP/1.1"
        );
        assert_eq!(captured.body, Some(json!({"dsl": dsl})));
    }
    Ok(())
}

#[tokio::test]
async fn refuses_plaintext_non_loopback_even_with_insecure_flag() -> TestResult {
    for extra in [&[][..], &["--allow-insecure-http"][..]] {
        for base in ["http://example.invalid", "http://127.0.0.2", "http://[::2]"] {
            let mut tail = extra.to_vec();
            tail.extend(["--token", TOKEN, "--product", "demo", "q", "issues()"]);
            let error = run_with_args(args(base, &tail))
                .await
                .err()
                .ok_or_else(|| io::Error::other("expected URL refusal"))?;
            assert_eq!(error.exit_code(), 2);
            assert_eq!(error.code(), "INVALID_URL");
        }
    }
    Ok(())
}

struct Captured {
    request_line: String,
    authorization: Option<String>,
    content_type: Option<String>,
    body: Option<Value>,
}

async fn serve(
    listener: TcpListener,
    status: &str,
    content_type: &str,
    reply: Value,
) -> TestResult<Captured> {
    let (socket, _) = listener.accept().await?;
    let mut reader = BufReader::new(socket);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).await?;
    let mut authorization = None;
    let mut request_type = None;
    let mut content_length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            return Err(io::Error::other("truncated request").into());
        }
        if line == "\r\n" {
            break;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("invalid header"))?;
        let value = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "authorization" => authorization = Some(value.to_owned()),
            "content-type" => request_type = Some(value.to_owned()),
            "content-length" => content_length = value.parse()?,
            _ => {}
        }
    }
    let body = if content_length == 0 {
        None
    } else {
        let mut bytes = vec![0; content_length];
        reader.read_exact(&mut bytes).await?;
        Some(serde_json::from_slice(&bytes)?)
    };
    let reply = reply.to_string();
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len(),
    );
    let socket = reader.get_mut();
    socket.write_all(headers.as_bytes()).await?;
    if reply.len() <= 4 * 1024 * 1024 {
        socket.write_all(reply.as_bytes()).await?;
    }
    Ok(Captured {
        request_line: request_line.trim_end().to_owned(),
        authorization,
        content_type: request_type,
        body,
    })
}

async fn exchange(
    tail: &[&str],
    status: &str,
    content_type: &str,
    reply: Value,
) -> TestResult<(Result<CliOutput, CliError>, Captured)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    exchange_on(listener, tail, status, content_type, reply).await
}

async fn exchange_on(
    listener: TcpListener,
    tail: &[&str],
    status: &str,
    content_type: &str,
    reply: Value,
) -> TestResult<(Result<CliOutput, CliError>, Captured)> {
    let base = format!("http://{}", listener.local_addr()?);
    let (result, captured) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            run_with_args(args(&base, tail)),
            serve(listener, status, content_type, reply)
        )
    })
    .await?;
    Ok((result, captured?))
}

#[tokio::test]
async fn sends_exact_product_and_admin_requests() -> TestResult {
    let cases: &[(&[&str], &str, Option<Value>)] = &[
        (
            &["q", "issues() take 2"],
            "POST /v1/products/demo/query",
            Some(json!({"dsl":"issues() take 2"})),
        ),
        (
            &["m", MUTATION],
            "POST /v1/products/demo/mutate",
            Some(json!({"dsl":MUTATION})),
        ),
        (
            &["grep", "pool timeout"],
            "POST /v1/products/demo/grep",
            Some(json!({"query":"pool timeout","env":null,"take":50})),
        ),
        (
            &[
                "grep",
                "\"pool timeout\" retry",
                "--env",
                "prod",
                "--take",
                "9",
            ],
            "POST /v1/products/demo/grep",
            Some(json!({"query":"\"pool timeout\" retry","env":"prod","take":9})),
        ),
        (
            &[
                "admin",
                "products",
                "create",
                "demo",
                "--display-name",
                "Demo Service",
            ],
            "POST /v1/admin/products",
            Some(json!({"product_id":"demo","display_name":"Demo Service"})),
        ),
        (
            &["admin", "products", "list"],
            "GET /v1/admin/products",
            None,
        ),
        (
            &["admin", "products", "archive", "demo"],
            "POST /v1/admin/products/demo/archive",
            Some(json!({})),
        ),
        (
            &["admin", "keys", "create", "--env", "prod", "--label", "SDK"],
            "POST /v1/products/demo/keys",
            Some(json!({"env":"prod","label":"SDK"})),
        ),
        (
            &["admin", "webhook", "get"],
            "GET /v1/products/demo/webhook",
            None,
        ),
        (
            &[
                "admin",
                "webhook",
                "set",
                "--url",
                "https://hooks.example.test/one",
            ],
            "PUT /v1/products/demo/webhook",
            Some(json!({
                "enabled":true, "url":"https://hooks.example.test/one",
                "cooldown_secs":300, "max_per_hour":60
            })),
        ),
        (
            &[
                "admin",
                "webhook",
                "set",
                "--url=https://hooks.example.test/two",
                "--cooldown-secs",
                "0",
                "--max-per-hour",
                "7",
                "--disabled",
            ],
            "PUT /v1/products/demo/webhook",
            Some(json!({
                "enabled":false, "url":"https://hooks.example.test/two",
                "cooldown_secs":0, "max_per_hour":7
            })),
        ),
        (
            &["admin", "webhook", "delete"],
            "DELETE /v1/products/demo/webhook",
            None,
        ),
        (
            &["admin", "keys", "list"],
            "GET /v1/products/demo/keys",
            None,
        ),
        (
            &["admin", "keys", "rotate", KEY_ID],
            "POST /v1/products/demo/keys/0123456789abcdef/rotate",
            Some(json!({"drain_secs":3600})),
        ),
        (
            &["admin", "keys", "rotate", KEY_ID, "--drain-secs", "0"],
            "POST /v1/products/demo/keys/0123456789abcdef/rotate",
            Some(json!({"drain_secs":0})),
        ),
        (
            &["admin", "keys", "revoke", KEY_ID],
            "POST /v1/products/demo/keys/0123456789abcdef/revoke",
            Some(json!({})),
        ),
    ];
    for (command, route, body) in cases {
        let mut tail = command.to_vec();
        tail.extend(["--product", "demo", "--token", TOKEN]);
        let reply = if command.starts_with(&["admin", "keys", "create"]) {
            json!({"plaintext_key":"tlk_fixture"})
        } else {
            json!({"ok":true})
        };
        let (result, captured) =
            exchange(&tail, "200 OK", "application/json", reply.clone()).await?;
        assert_eq!(captured.request_line, format!("{route} HTTP/1.1"));
        assert_eq!(
            captured.authorization.as_deref(),
            Some("Bearer test-session-value")
        );
        assert_eq!(
            captured.content_type.as_deref(),
            body.as_ref().map(|_| "application/json")
        );
        assert_eq!(&captured.body, body);
        assert_eq!(serde_json::from_str::<Value>(result?.as_str())?, reply);
    }
    Ok(())
}

#[tokio::test]
async fn maps_problem_statuses_and_scrubs_diagnostics() -> TestResult {
    for (status_line, status, code, exit) in [
        ("401 Unauthorized", 401, "UNAUTHORIZED", 3),
        ("403 Forbidden", 403, "FORBIDDEN", 3),
        ("404 Not Found", 404, "NOT_FOUND", 4),
        ("409 Conflict", 409, "KEY_STATE_CONFLICT", 5),
        ("503 Service Unavailable", 503, "OVERLOADED", 1),
    ] {
        let (result, _) = exchange(
            &["q", "issues()", "--product", "demo", "--token", TOKEN],
            status_line,
            "application/problem+json",
            json!({
                "type": "about:blank",
                "title": "Request failed",
                "status": status,
                "code": code,
                "detail": format!("Refused {TOKEN}\u{1b}[31m\u{202e}"),
            }),
        )
        .await?;
        let error = result
            .err()
            .ok_or_else(|| io::Error::other("expected HTTP refusal"))?;
        assert_eq!(error.status(), Some(status));
        assert_eq!(error.exit_code(), exit);
        assert_eq!(
            serde_json::from_str::<Value>(&error.to_string())?,
            json!({
                "status": status, "code": code, "message": "Refused [REDACTED][31m",
            })
        );
    }
    Ok(())
}

#[tokio::test]
async fn auth_methods_are_public_and_status_prints_only_summary() -> TestResult {
    let (result, captured) = exchange(
        &["auth", "methods", "--token", TOKEN],
        "200 OK",
        "application/json",
        json!({"service_id":"trace"}),
    )
    .await?;
    assert_eq!(captured.request_line, "GET /v1/auth/methods HTTP/1.1");
    assert_eq!(captured.authorization, None);
    assert_eq!(
        serde_json::from_str::<Value>(result?.as_str())?,
        json!({"service_id":"trace"})
    );

    let (result, captured) = exchange(
        &["auth", "status", "--token", TOKEN, "--format", "compact"],
        "200 OK",
        "application/json",
        json!({"name":"id/user\u{202e}","role":"viewer","scopes":[],"token":"another-value"}),
    )
    .await?;
    assert_eq!(captured.request_line, "GET /auth/me HTTP/1.1");
    assert_eq!(
        captured.authorization.as_deref(),
        Some("Bearer test-session-value")
    );
    assert_eq!(
        result?.as_str(),
        r#"{"name":"id/user","role":"viewer","scopes":[]}"#
    );
    Ok(())
}

#[tokio::test]
async fn logout_removes_matching_cached_session() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let session_dir = tmp.path().canonicalize()?.join("private-cache");
    let store = SessionCacheStore::new(CacheOptions {
        path: Some(session_dir.join("sessions.json")),
        ..CacheOptions::default()
    })?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    store.save(CachedSession {
        host_alias: String::new(),
        host_url: format!("http://{}", listener.local_addr()?),
        service_id: "trace".into(),
        name: "id/user".into(),
        role: "viewer".into(),
        token: Zeroizing::new(TOKEN.into()),
        expires_at: SystemClock.now_unix() + 300,
        updated_at: 0,
        auth_method: String::new(),
        provider_id: String::new(),
        session_probe_path: String::new(),
        logout_path: String::new(),
        login_hint: String::new(),
        cache_key: String::new(),
    })?;
    let session_dir = session_dir
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF-8 path"))?;
    let (result, captured) = exchange_on(
        listener,
        &[
            "auth",
            "logout",
            "--token",
            TOKEN,
            "--session-dir",
            session_dir,
        ],
        "200 OK",
        "application/json",
        json!({"status":"logged_out"}),
    )
    .await?;
    result?;
    assert_eq!(captured.request_line, "POST /auth/logout HTTP/1.1");
    assert_eq!(
        captured.authorization.as_deref(),
        Some("Bearer test-session-value")
    );
    assert_eq!(captured.body, Some(json!({})));
    assert!(store.load()?.sessions.is_empty());
    Ok(())
}

#[tokio::test]
async fn caps_responses_before_json_parsing() -> TestResult {
    let (result, _) = exchange(
        &["q", "issues()", "--product", "demo", "--token", TOKEN],
        "200 OK",
        "application/json",
        Value::String("a".repeat(4 * 1024 * 1024)),
    )
    .await?;
    let error = result
        .err()
        .ok_or_else(|| io::Error::other("expected response size refusal"))?;
    assert_eq!(error.exit_code(), 1);
    assert_eq!(error.code(), "RESPONSE_LIMIT");
    Ok(())
}
