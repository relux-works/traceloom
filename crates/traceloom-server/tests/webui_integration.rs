#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{fs, time::Duration};

use http::{HeaderMap, Method, StatusCode, header};
use reqwest::{Client, RequestBuilder, Response};
use seallink_sdk::{
    SdkError, SigAlg, SigningKey,
    model::ApproveInput,
    seallink_wire::schema::{AuthChallengePayload, ChallengeResponse},
    sso::sign_auth_challenge,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use traceloom_core::CoreError;
use traceloom_server::{
    AppState, ServerConfig, StartupError, guarded_listener, router,
    webui::{CSP_VALUE, validate_cookie_origin, validate_host_header},
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const VECTORS: &str = include_str!("../../../vectors/conf-006-webui-security.json");
const OVERVIEW: &str = "/v1/ui/overview";
const HOUR: u64 = 3_600_000_000_000;
const NOW: u64 = 48 * HOUR;
const PRODUCTS: &str = "/v1/ui/products";
const QUERY: &str = "/v1/products/prod-a/query";
const OTHER: &str = "https://other.example.test";

// Fixed sizes make omission of a case a fixture error.
#[derive(Deserialize)]
struct Suite {
    expected_csp: String,
    csp_header_cases: [Asset; 6],
    origin_cookie_cases: [Origin; 8],
    host_allowlist_cases: [Host; 7],
    static_asset_hygiene_cases: [Hygiene; 5],
}

#[derive(Deserialize)]
struct Asset {
    path: String,
    expected_status: u16,
    expected_content_type: String,
}

#[derive(Deserialize)]
struct Origin {
    id: String,
    method: String,
    has_cookie: bool,
    has_bearer: bool,
    host: String,
    origin: Option<String>,
    scheme: String,
    expect_allow: bool,
    expected_status: u16,
    expected_code: String,
}

#[derive(Deserialize)]
struct Host {
    id: String,
    host: Option<String>,
    loopback: bool,
    allowlist: Vec<String>,
    expect_allow: bool,
}

#[derive(Deserialize)]
struct Hygiene {
    id: String,
    forbidden_patterns: Vec<String>,
}

fn config(dir: &TempDir) -> Test<ServerConfig> {
    Ok(ServerConfig {
        listen: "127.0.0.1:0".parse()?,
        allowed_hosts: vec![],
        data_dir: dir.path().canonicalize()?.join("collector"),
        seallink_service_id: "traceloom".into(),
        seallink_network: "seallink-mainnet".into(),
        seallink_genesis: "ab".repeat(32),
        seallink_registry_url: None,
        bootstrap_admin: vec!["id/root".into()],
        loopback_static_identities_file: None,
        allow_insecure_cookies: true,
        allow_loopback_webhook_http: false,
        public_base_url: None,
        rate_events_per_sec: 2000,
        rate_bytes_per_sec: 32 << 20,
        max_event_rows: 100,
        min_free_disk_mb: 0,
    })
}

struct Server {
    base: String,
    http: Client,
    state: AppState,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
    dir: TempDir,
}

impl Server {
    async fn start(
        insecure: bool,
        allowed_hosts: Vec<String>,
        keys: &[(&str, SigningKey)],
    ) -> Test<Self> {
        Self::with_clock(insecure, allowed_hosts, keys, || NOW).await
    }

    async fn with_clock(
        insecure: bool,
        allowed_hosts: Vec<String>,
        keys: &[(&str, SigningKey)],
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Test<Self> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(&dir)?;
        cfg.allow_insecure_cookies = insecure;
        cfg.allowed_hosts = allowed_hosts;
        if !keys.is_empty() {
            let identities: Vec<_> = keys
                .iter()
                .map(|(name, key)| {
                    json!({"name": name, "alg": "ed25519", "public_key_hex": key.public_key_hex()})
                })
                .collect();
            let path = dir.path().join("identities.json");
            fs::write(
                &path,
                serde_json::to_vec(&json!({"identities": identities}))?,
            )?;
            cfg.loopback_static_identities_file = Some(path);
        }
        let state = AppState::open(&cfg).await?.with_clock_ns(clock);
        let listener = TcpListener::bind(cfg.listen).await?;
        let base = format!("http://{}", listener.local_addr()?);
        let app = router(state.clone());
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(guarded_listener(listener), app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown.await;
                })
                .await
        });
        Ok(Self {
            base,
            state,
            stop,
            task,
            dir,
            http: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
        })
    }

    fn get(&self, path: &str) -> RequestBuilder {
        self.http.get(format!("{}{path}", self.base))
    }

    fn post(&self, path: &str) -> RequestBuilder {
        self.http.post(format!("{}{path}", self.base))
    }

    async fn shutdown(self) -> Test {
        self.stop.send(()).map_err(|_| "server stopped early")?;
        self.task.await??;
        self.state.store().shutdown().await?;
        self.dir.close()?;
        Ok(())
    }
}

fn security_headers(headers: &HeaderMap) {
    for (name, value) in [
        ("content-security-policy", CSP_VALUE),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cache-control", "no-store"),
    ] {
        assert_eq!(headers.get_all(name).iter().count(), 1, "{name}");
        assert_eq!(headers[name], value, "{name}");
    }
    assert!(
        !headers
            .keys()
            .any(|h| h.as_str().starts_with("access-control-"))
    );
}

async fn checked(request: RequestBuilder, status: u16) -> Test<Response> {
    let response = request.send().await?;
    assert_eq!(response.status().as_u16(), status);
    security_headers(response.headers());
    Ok(response)
}

async fn refusal(request: RequestBuilder, error: CoreError) -> Test {
    let response = checked(request, error.http_status()).await?;
    let h = response.headers();
    assert_eq!(h[header::CONTENT_TYPE], "application/problem+json");
    if error == CoreError::Forbidden {
        assert_eq!(h[header::CONNECTION], "close");
    }
    let expected = json!({
        "type": "about:blank",
        "title": response.status().canonical_reason(),
        "status": error.http_status(),
        "code": error.error_code(),
        "detail": error.safe_message(),
        "trace_id": h["x-trace-id"].to_str()?,
        "request_id": h["x-request-id"].to_str()?,
    });
    assert_eq!(response.json::<Value>().await?, expected);
    Ok(())
}

#[tokio::test]
async fn conf_006_embedded_assets_and_hygiene() -> Test {
    let suite: Suite = serde_json::from_str(VECTORS)?;
    assert_eq!(CSP_VALUE, suite.expected_csp);
    let server = Server::start(true, vec![], &[]).await?;
    for case in suite.csp_header_cases {
        let response = checked(server.get(&case.path), case.expected_status).await?;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            case.expected_content_type.as_str()
        );
        let source = match case.path.as_str() {
            "/" | "/ui" => include_str!("../../../webui/index.html"),
            "/assets/app.js" => include_str!("../../../webui/app.js"),
            "/assets/tokens.css" => include_str!("../../../webui/tokens.css"),
            "/assets/styles.css" => include_str!("../../../webui/styles.css"),
            "/assets/favicon.svg" => include_str!("../../../webui/favicon.svg"),
            _ => return Err("unexpected asset vector".into()),
        };
        assert_eq!(response.bytes().await?.as_ref(), source.as_bytes());
        for check in &suite.static_asset_hygiene_cases {
            for pattern in &check.forbidden_patterns {
                assert!(
                    !source.contains(pattern.as_str()),
                    "{} {}",
                    check.id,
                    case.path
                );
            }
        }
        if case.path == "/" {
            assert_eq!(source.matches("<script").count(), 1);
            assert!(source.contains(r#"<script type="module" src="/assets/app.js"></script>"#));
            assert!(source.contains(r#"href="/assets/tokens.css""#));
            assert!(source.contains(r#"href="/assets/styles.css""#));
            assert!(!source.contains(" style="));
            assert!(!source.contains("<form"));
        }
        if case.path == "/assets/app.js" {
            assert_eq!(source.matches("localStorage").count(), 2);
            assert!(source.contains(r#"const themeKey = "traceloom_ui_theme_v1";"#));
            assert!(source.contains("localStorage.setItem(themeKey, theme)"));
            assert!(source.contains("localStorage.getItem(themeKey)"));
        }
    }
    // A webhook link must serve the same static shell before sign-in.
    let link = server.get("/ui?product=prod-a&issue=iss_0123456789abcdef");
    assert_eq!(
        checked(link, 200).await?.bytes().await?.as_ref(),
        include_str!("../../../webui/index.html").as_bytes()
    );
    for path in [
        "/assets/foo.js",
        "/assets/nested/file",
        "/assets/..%2Findex.html",
    ] {
        refusal(server.get(path), CoreError::NotFound).await?;
    }
    server.shutdown().await
}

#[tokio::test]
async fn conf_006_cookie_origin() -> Test {
    let suite: Suite = serde_json::from_str(VECTORS)?;
    let dev = Server::start(true, vec![], &[]).await?;
    let secure = Server::start(false, vec!["app.example.test".into()], &[]).await?;
    for case in suite.origin_cookie_cases {
        let method = case.method.parse::<Method>()?;
        let verdict = validate_cookie_origin(
            &method,
            case.has_cookie,
            case.has_bearer,
            &case.host,
            case.origin.as_deref(),
            &case.scheme,
        );
        let expected = if case.expect_allow {
            Ok(())
        } else {
            Err(CoreError::Forbidden)
        };
        assert_eq!(verdict, expected, "{}", case.id);
        let server = match case.scheme.as_str() {
            "http" => &dev,
            "https" => &secure,
            _ => return Err("unexpected scheme".into()),
        };
        // Both routes work without a session, isolating the middleware verdict.
        let mut req = match method {
            Method::GET => server.get("/"),
            Method::POST => server.post("/auth/challenge").json(&json!({})),
            _ => return Err("unexpected method".into()),
        }
        .header(header::HOST, case.host);
        if case.has_cookie {
            req = req.header(header::COOKIE, "probe=1");
        }
        if case.has_bearer {
            req = req.bearer_auth("probe");
        }
        if let Some(origin) = case.origin {
            req = req.header(header::ORIGIN, origin);
        }
        if case.expect_allow {
            assert_eq!(case.expected_code, "OK");
            checked(req, case.expected_status).await?;
        } else {
            assert_eq!(case.expected_status, CoreError::Forbidden.http_status());
            assert_eq!(case.expected_code, CoreError::Forbidden.error_code());
            refusal(req, CoreError::Forbidden).await?;
        }
    }
    secure.shutdown().await?;
    dev.shutdown().await
}

#[tokio::test]
async fn conf_006_host_allowlist() -> Test {
    let suite: Suite = serde_json::from_str(VECTORS)?;
    let local = Server::start(true, vec![], &[]).await?;
    for case in suite.host_allowlist_cases {
        let verdict = validate_host_header(case.host.as_deref(), case.loopback, &case.allowlist);
        assert_eq!(verdict.is_ok(), case.expect_allow, "{}", case.id);
        let explicit = if case.allowlist.is_empty() {
            None
        } else {
            Some(Server::start(false, case.allowlist, &[]).await?)
        };
        let server = explicit.as_ref().unwrap_or(&local);
        let req = server
            .get("/healthz")
            .header(header::HOST, case.host.ok_or("host")?);
        if case.expect_allow {
            checked(req, 200).await?;
        } else {
            assert_eq!(verdict, Err(CoreError::Forbidden));
            refusal(req, CoreError::Forbidden).await?;
        }
        if let Some(server) = explicit {
            server.shutdown().await?;
        }
    }
    for request in [
        local.get("/"),
        local.get("/auth/me"),
        local.get(PRODUCTS),
        local.post("/v1/ingest/envelope"),
    ] {
        let duplicate = request
            .header(header::HOST, "localhost")
            .header(header::HOST, "localhost");
        refusal(duplicate, CoreError::Forbidden).await?;
    }
    local.shutdown().await
}

#[test]
fn strict_authorities_and_effective_ports() -> Test {
    use CoreError::Forbidden;

    for host in [
        None,
        Some(""),
        Some(" localhost"),
        Some("localhost "),
        Some("localhost,localhost"),
        Some("localhost:"),
        Some("localhost:65536"),
        Some("localhost:+80"),
        Some("localhost:abc"),
        Some("localhost/path"),
        Some("[localhost]"),
        Some("::1"),
        Some("[::1]extra"),
        Some("user@localhost"),
    ] {
        assert_eq!(validate_host_header(host, true, &[]), Err(Forbidden));
    }
    assert_eq!(
        validate_host_header(Some("localhost"), false, &[]),
        Err(Forbidden)
    );
    validate_host_header(Some("127.0.0.7:8000"), true, &[])?;
    validate_host_header(Some("[::1]:8080"), false, &["::1".into()])?;
    let hosts = ["UI.Example.Test:443".to_owned(), "[::1]:8080".to_owned()];
    validate_host_header(Some("ui.example.test:443"), false, &hosts)?;
    validate_host_header(Some("[0:0:0:0:0:0:0:1]:8080"), false, &hosts)?;
    for host in [
        "localhost",
        "ui.example.test",
        "ui.example.test:80",
        "[::1]",
    ] {
        assert_eq!(
            validate_host_header(Some(host), true, &hosts),
            Err(Forbidden)
        );
    }

    let origin = |method: Method, value: Option<&str>| {
        validate_cookie_origin(&method, true, true, "UI.example.test:443", value, "https")
    };
    for method in [Method::HEAD, Method::OPTIONS, Method::GET] {
        origin(method.clone(), None)?;
        assert_eq!(origin(method, Some(OTHER)), Err(Forbidden));
    }
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert_eq!(origin(method.clone(), None), Err(Forbidden));
        origin(method, Some("https://ui.example.test"))?;
    }
    for raw in [
        "",
        "null",
        "ui.example.test",
        "https://ui.example.test/",
        "https://ui.example.test/a",
        "https://ui.example.test?q",
        "https://ui.example.test#fragment",
        "https://ui.example.test:",
        "https://user@ui.example.test",
        "https://ui.example.test https://ui.example.test",
    ] {
        assert_eq!(origin(Method::GET, Some(raw)), Err(Forbidden), "{raw}");
    }
    validate_cookie_origin(
        &Method::POST,
        true,
        false,
        "[::1]",
        Some("http://[::1]:80"),
        "http",
    )?;
    Ok(())
}

#[tokio::test]
async fn absolute_request_target_must_match_host() -> Test {
    use std::{
        io::{self, Read, Write},
        net::{SocketAddr, TcpStream},
    };

    let server = Server::start(true, vec![], &[]).await?;
    let addr: SocketAddr = server
        .base
        .strip_prefix("http://")
        .ok_or("loopback URL")?
        .parse()?;
    for (scheme, authority, status) in [
        ("http", "evil.test".to_owned(), 403),
        ("http", "127.0.0.1".to_owned(), 403),
        ("https", addr.to_string(), 403),
        ("ftp", addr.to_string(), 403),
        ("javascript", addr.to_string(), 403),
        ("http", addr.to_string(), 200),
    ] {
        let raw = tokio::task::spawn_blocking(move || -> io::Result<String> {
            let timeout = Duration::from_secs(5);
            let mut socket = TcpStream::connect_timeout(&addr, timeout)?;
            socket.set_read_timeout(Some(timeout))?;
            socket.set_write_timeout(Some(timeout))?;
            write!(
                socket,
                "GET {scheme}://{authority}/healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )?;
            let mut raw = String::new();
            socket.take(8192).read_to_string(&mut raw)?;
            Ok(raw)
        })
        .await??;
        let (head, body) = raw.split_once("\r\n\r\n").ok_or("missing response head")?;
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")));
        let body: Value = serde_json::from_str(body)?;
        if status == 403 {
            assert_eq!(body["code"], "FORBIDDEN");
        } else {
            assert_eq!(body, json!({"status":"ok"}));
        }
    }
    server.shutdown().await
}

#[tokio::test]
async fn startup_rejects_missing_or_malformed_allowlist_before_storage() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.listen = "0.0.0.0:8080".parse()?;
    cfg.allow_insecure_cookies = false;
    cfg.seallink_registry_url = Some("https://registry.example.test".into());
    assert!(matches!(
        AppState::open(&cfg).await,
        Err(StartupError::AllowedHostsRequired)
    ));
    for bad in ["", "user@localhost", "host ", "app.example.test:bad", "[x]"] {
        cfg.allowed_hosts = vec!["localhost".into(), bad.into()];
        assert!(matches!(
            AppState::open(&cfg).await,
            Err(StartupError::InvalidAllowedHost)
        ));
    }
    assert!(!cfg.data_dir.exists());
    Ok(())
}

#[tokio::test]
async fn missing_host_is_rejected_even_in_process() -> Test {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    let dir = tempfile::tempdir()?;
    let state = AppState::open(&config(&dir)?).await?;
    let request = http::Request::get("/").body(Body::empty())?;
    let response = router(state.clone()).oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    security_headers(response.headers());
    assert_eq!(response.headers()[header::CONNECTION], "close");
    let body = to_bytes(response.into_body(), 4096).await?;
    assert_eq!(serde_json::from_slice::<Value>(&body)?["code"], "FORBIDDEN");
    state.store().shutdown().await?;
    Ok(())
}

fn signing_key() -> Test<SigningKey> {
    Ok(SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?)
}

async fn login(server: &Server, name: &str, key: &SigningKey, secure: bool) -> Test<String> {
    let origin = if secure {
        server.base.replacen("http://", "https://", 1)
    } else {
        server.base.clone()
    };
    let challenge = server
        .post("/auth/challenge")
        .header(header::ORIGIN, &origin)
        .json(&json!({"audience": "traceloom"}));
    let draft: ChallengeResponse = checked(challenge, 200).await?.json().await?;
    let signed = sign_auth_challenge(
        key,
        AuthChallengePayload {
            type_: String::new(),
            network: draft.network,
            genesis: draft.genesis,
            service_id: draft.service_id,
            audience: draft.audience,
            channel_binding: draft.channel_binding,
            name: Some(name.into()),
            nonce: draft.nonce,
            issued_at: draft.issued_at.try_into()?,
            expires_at: draft.expires_at.try_into()?,
            auth_alg: key.alg().as_str().into(),
            auth_pubkey: key.public_key_hex(),
        },
    )?;
    let challenge = String::from_utf8(signed)?;
    let verify = server
        .post("/auth/verify")
        .header(header::ORIGIN, origin)
        .json(&json!({"challenge": challenge, "set_cookie": true}));
    let response = checked(verify, 200).await?;
    let raw = response.headers()[header::SET_COOKIE].to_str()?;
    let (cookie, flags) = raw.split_once(';').ok_or("missing cookie flags")?;
    let flags = flags.to_ascii_lowercase();
    assert!(flags.contains("httponly"));
    assert!(flags.contains("samesite=strict") || flags.contains("samesite=lax"));
    assert_eq!(flags.contains("secure"), secure);
    let cookie = cookie.to_owned();
    let body: Value = response.json().await?;
    assert!(body["token"].as_str().is_none_or(str::is_empty));
    Ok(cookie)
}

#[tokio::test]
async fn secure_cookie_behind_https_termination() -> Test {
    let keys = [("id/root", signing_key()?)];
    let server = Server::start(false, vec![], &keys).await?;
    let cookie = login(&server, keys[0].0, &keys[0].1, true).await?;
    let get = || server.get(PRODUCTS).header(header::COOKIE, &cookie);
    refusal(
        get().header(header::ORIGIN, &server.base),
        CoreError::Forbidden,
    )
    .await?;
    let origin = server.base.replacen("http://", "https://", 1);
    checked(get().header(header::ORIGIN, origin), 200).await?;
    server.shutdown().await
}

#[tokio::test]
async fn live_product_isolation_and_cookie_origin() -> Test {
    use CoreError::{Forbidden, IngestUnauthorized, Unauthorized};

    let keys = [
        ("id/root", signing_key()?),
        ("id/viewer-a", signing_key()?),
        ("id/triager-a", signing_key()?),
    ];
    let server = Server::start(true, vec![], &keys).await?;
    let store = server.state.store();
    for (id, display) in [("prod-a", "Alpha"), ("prod-b", "Beta"), ("retired", "Old")] {
        store.create_product(id, display, 1).await?;
    }
    let methods: Value = checked(server.get("/v1/auth/methods"), 200)
        .await?
        .json()
        .await?;
    assert_eq!(methods["service_id"], "traceloom");
    refusal(server.get(PRODUCTS), Unauthorized).await?;
    refusal(server.get(PRODUCTS).bearer_auth("invalid"), Unauthorized).await?;
    refusal(
        server.get(PRODUCTS).header("x-traceloom-key", "probe"),
        Unauthorized,
    )
    .await?;

    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    let mut sessions = Vec::new();
    for ((name, key), role) in keys[1..].iter().zip(["viewer", "triager"]) {
        let cookie = login(&server, name, key, false).await?;
        let before = server.get(PRODUCTS).header(header::COOKIE, &cookie);
        assert_eq!(
            checked(before, 200).await?.json::<Value>().await?,
            json!({"products": []})
        );
        let overview = server.get(OVERVIEW).header(header::COOKIE, &cookie);
        assert_eq!(
            checked(overview, 200).await?.json::<Value>().await?,
            json!({
                "window_hours":24, "generated_at_ns":NOW, "env":null, "total_authorized":0,
                "truncated":false, "products":[],
                "fleet_totals":{"authorized_products":0,"attention_count":0,"open_issues":0,"regressed_issues":0,"events_24h":0}
            })
        );
        // Grant on the existing sessions, including a product archived below.
        for id in ["prod-a", "retired"] {
            let grant = ApproveInput {
                name: (*name).into(),
                project_id: id.into(),
                level: role.into(),
                ..ApproveInput::default()
            };
            let req = server
                .post("/v1/sso/approve")
                .header(header::COOKIE, &root)
                .header(header::ORIGIN, &server.base)
                .json(&grant);
            checked(req, 200).await?;
        }
        let granted = server.get(PRODUCTS).header(header::COOKIE, &cookie);
        let active: Value = checked(granted, 200).await?.json().await?;
        assert_eq!(
            active,
            json!({"products": [
                {"product_id": "prod-a", "display_name": "Alpha"},
                {"product_id": "retired", "display_name": "Old"}
            ]})
        );
        sessions.push((*name, cookie));
    }
    store.archive_product("retired").await?;
    for (name, cookie) in sessions {
        let get = |path| server.get(path).header(header::COOKIE, &cookie);
        let me = checked(get("/auth/me"), 200).await?.json::<Value>().await?;
        let session = me["session_id"].as_str().ok_or("missing session id")?;
        for path in [PRODUCTS, OVERVIEW, "/auth/me"] {
            refusal(get(path).header(header::ORIGIN, OTHER), Forbidden).await?;
            for req in [get(path), get(path).header(header::ORIGIN, &server.base)] {
                let response = checked(req, 200).await?;
                if path != "/auth/me" {
                    assert_eq!(response.headers()["x-traceloom-session"], session);
                }
                let data: Value = response.json().await?;
                if path == OVERVIEW {
                    assert_eq!(data["total_authorized"], 1);
                    assert_eq!(data["products"].as_array().ok_or("products")?.len(), 1);
                    assert_eq!(data["products"][0]["product_id"], "prod-a");
                    assert_eq!(data["products"][0]["top_issue"], Value::Null);
                    assert_eq!(data["products"][0]["last_event_at"], Value::Null);
                } else if path == PRODUCTS {
                    assert_eq!(
                        data,
                        json!({"products": [{"product_id": "prod-a", "display_name": "Alpha"}]})
                    );
                } else {
                    assert_eq!(data["name"], name);
                }
            }
        }
        refusal(
            get(PRODUCTS).header("x-traceloom-key", "probe"),
            Unauthorized,
        )
        .await?;
        let duplicate = get(PRODUCTS)
            .header(header::ORIGIN, &server.base)
            .header(header::ORIGIN, &server.base);
        refusal(duplicate, Forbidden).await?;
        for path in ["/v1/ingest/envelope", "/v1/ingest/spans"] {
            let req = server.post(path).header(header::COOKIE, &cookie);
            refusal(req, IngestUnauthorized).await?;
        }
        for (path, body) in [
            (QUERY, json!({"dsl": "stats()"})),
            ("/v1/products/prod-a/grep", json!({"query": "timeout"})),
            ("/auth/logout", json!({})),
        ] {
            let post = || {
                server
                    .post(path)
                    .header(header::COOKIE, &cookie)
                    .json(&body)
            };
            refusal(post(), Forbidden).await?;
            refusal(post().bearer_auth("probe"), Forbidden).await?;
            refusal(post().header(header::ORIGIN, OTHER), Forbidden).await?;
            let allowed = post().header(header::ORIGIN, &server.base);
            let response = checked(allowed, 200).await?;
            if path != "/auth/logout" {
                assert_eq!(response.headers()["x-traceloom-session"], session);
            }
            let result: Value = response.json().await?;
            if path == QUERY {
                assert_eq!(result["data"]["issues"], 0);
            }
        }
        refusal(get(PRODUCTS), Unauthorized).await?;
        refusal(get(OVERVIEW), Unauthorized).await?;
    }
    server.shutdown().await
}

#[tokio::test]
async fn overview_query_session_and_exact_hourly_window() -> Test {
    let keys = [("id/root", signing_key()?)];
    let server = Server::start(true, vec![], &keys).await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    let get = |path: &str| server.get(path).header(header::COOKIE, &root);
    refusal(server.get(OVERVIEW), CoreError::Unauthorized).await?;
    refusal(server.get("/v1/ui/overview?env="), CoreError::Unauthorized).await?;
    refusal(
        get(OVERVIEW).header("x-traceloom-key", "probe"),
        CoreError::Unauthorized,
    )
    .await?;
    for query in [
        "env=",
        "env",
        "env=prod&env=prod",
        "env=%20",
        "env=Prod",
        "env=prod&",
        "env=prod&x=y",
        "project_id=prod-a",
        "env=bad%2Fenv",
        "env=123456789012345678901234567890123",
    ] {
        refusal(get(&format!("{OVERVIEW}?{query}")), CoreError::InvalidQuery).await?;
    }
    let store = server.state.store();
    store.create_product("prod-a", "Alpha", 1).await?;
    let scope = traceloom_core::AuthorizedProductScope::from_verified_rbac("prod-a")?;
    let start = NOW - 24 * HOUR;
    let times = [
        (start - 1).to_string(),
        start.to_string(),
        (start + HOUR - 1).to_string(),
        format!("{:020}", start + HOUR),
        (NOW - 1).to_string(),
        NOW.to_string(),
        (NOW + 1).to_string(),
        "1x".to_owned(),
        "18446744073709551616".to_owned(),
        format!("{start}x"),
        format!("+{start}"),
        String::new(),
    ];
    let db = rusqlite::Connection::open(config(&server.dir)?.data_dir.join("traceloom.db"))?;
    for env in ["prod", "staging"] {
        let key = store.create_ingest_key(&scope, env, "ingest", 1).await?;
        let count = if env == "prod" { times.len() } else { 1 };
        for (i, text) in times.iter().take(count).enumerate() {
            let event_id = format!("event-{i}");
            let event = json!({
                "schema":"traceloom-envelope/v1", "event_id":event_id, "timestamp_ns":NOW,
                "service":"gateway", "level":"error", "error_type":"Timeout", "message":"failure",
                "release_sha":format!("build{i}")
            });
            checked(
                server
                    .post("/v1/ingest/envelope")
                    .header("x-traceloom-key", key.plaintext_key.as_str())
                    .json(&event),
                202,
            )
            .await?;
            if env == "prod" {
                // Inject retained pre-existing text without normalizing it at ingest.
                assert_eq!(db.execute("UPDATE events SET timestamp_ns=?1 WHERE product_id='prod-a' AND env='prod' AND event_id=?2", [text,&event_id])?,1);
            }
        }
    }
    let read = |env: &str| get(&format!("{OVERVIEW}?env={env}"));
    let result = checked(read("pr%6Fd"), 200).await?.json::<Value>().await?;
    assert_eq!(result["env"], "prod");
    assert_eq!(result["generated_at_ns"], NOW);
    assert_eq!(result["window_hours"], 24);
    assert_eq!(result["total_authorized"], 1);
    assert_eq!(result["truncated"], false);
    let product = &result["products"][0];
    let mut buckets = [0_u64; 24];
    buckets[0] = 2;
    buckets[1] = 1;
    buckets[23] = 2;
    assert_eq!(product["hourly_24h"], json!(buckets));
    assert_eq!(product["events_24h"], buckets.iter().sum::<u64>());
    assert_eq!(product["last_event_at"], "1970-01-03T00:00:00Z");
    assert_eq!(product["latest_release_sha"], "build11");
    assert_eq!(product["total_issues"], 1);
    assert_eq!(product["top_issue"]["occurrence_count"], times.len());
    assert_eq!(product["top_issue"]["env"], "prod");
    assert_eq!(product["top_issue"]["service"], "gateway");
    assert_eq!(product["top_issue"]["error_type"], "Timeout");
    assert_eq!(product["top_issue"]["state"], "open");
    assert_eq!(product["top_issue"]["last_release_sha"], "build11");
    let all = checked(get(OVERVIEW), 200).await?.json::<Value>().await?;
    assert_eq!(
        all["fleet_totals"],
        json!({"authorized_products":1,"attention_count":1,"regressed_issues":0,"open_issues":2,"events_24h":6})
    );
    let quiet = checked(read("other"), 200).await?.json::<Value>().await?;
    assert_eq!(quiet["total_authorized"], 1);
    assert_eq!(quiet["products"][0]["events_24h"], 0);
    assert_eq!(quiet["products"][0]["top_issue"], Value::Null);
    assert_eq!(quiet["products"][0]["latest_release_sha"], Value::Null);
    db.execute("UPDATE events SET release_sha='' WHERE env='prod'", [])?;
    let fallback = checked(read("prod"), 200).await?.json::<Value>().await?;
    assert_eq!(fallback["products"][0]["latest_release_sha"], "build11");
    drop(db);
    server.shutdown().await
}

#[tokio::test]
async fn overview_ranks_before_truncation_and_counts_the_omitted_product() -> Test {
    let keys = [("id/root", signing_key()?)];
    let server = Server::start(true, vec![], &keys).await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    for i in 0..257 {
        server
            .state
            .store()
            .create_product(&format!("p{i:03}"), "Example", 1)
            .await?;
    }
    let db = rusqlite::Connection::open(config(&server.dir)?.data_dir.join("traceloom.db"))?;
    db.execute_batch(
        "INSERT INTO issues(product_id,issue_id,env,fingerprint,service,error_type,message,
          state,issue_version,transition_gen,first_seq,last_seq,occurrence_count)
         SELECT product_id,'i','prod','f','api','Timeout','failure',
          CASE product_id WHEN 'p256' THEN 'regressed' ELSE 'open' END,1,1,1,1,1 FROM products;",
    )?;
    drop(db);
    let response = checked(server.get(OVERVIEW).header(header::COOKIE, root), 200).await?;
    let result = response.json::<Value>().await?;
    assert_eq!(result["total_authorized"], 257);
    assert_eq!(result["truncated"], true);
    assert_eq!(
        result["fleet_totals"],
        json!({
            "authorized_products":257,"attention_count":257,"regressed_issues":1,"open_issues":256,"events_24h":0
        })
    );
    let products = result["products"].as_array().ok_or("missing products")?;
    assert_eq!(products.len(), 256);
    assert_eq!(products[0]["product_id"], "p256");
    assert_eq!(products[0]["top_issue"]["state"], "regressed");
    for (i, p) in products.iter().skip(1).enumerate() {
        assert_eq!(p["product_id"], format!("p{i:03}"));
    }
    server.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overview_saturation_is_immediate_and_after_authentication_and_validation() -> Test {
    use std::sync::{Arc, Mutex, mpsc};
    let keys = [("id/root", signing_key()?)];
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = entered.clone();
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    let server = Server::with_clock(true, vec![], &keys, move || {
        signal.notify_one();
        tokio::task::block_in_place(|| {
            if let Ok(receiver) = wait.lock() {
                let _ = receiver.recv_timeout(Duration::from_secs(5));
            }
        });
        NOW
    })
    .await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    let get = |path: &str| server.get(path).header(header::COOKIE, &root);
    server
        .state
        .store()
        .create_product("prod-a", "Alpha", 1)
        .await?;
    let first = tokio::spawn(get(OVERVIEW).send());
    tokio::time::timeout(Duration::from_secs(3), entered.notified()).await?;
    refusal(server.get(OVERVIEW), CoreError::Unauthorized).await?;
    refusal(get("/v1/ui/overview?unknown=x"), CoreError::InvalidQuery).await?;
    let busy = checked(get(OVERVIEW), 503).await?;
    assert_eq!(busy.headers()[header::RETRY_AFTER], "1");
    assert!(busy.headers().contains_key("x-traceloom-session"));
    assert_eq!(busy.json::<Value>().await?["code"], "OVERLOADED");
    checked(get(PRODUCTS), 200).await?;
    // The admitted request has authenticated but has not yet asked the
    // registry about prod-a. A registry failure cannot become an empty fleet.
    let file = config(&server.dir)?
        .data_dir
        .join("seallink-auth/state.json");
    let offline = file.with_extension("offline");
    fs::rename(&file, &offline)?;
    release.send(())?;
    drop(release);
    let failed = first.await??;
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(failed.json::<Value>().await?["code"], "OVERLOADED");
    for path in [OVERVIEW, PRODUCTS] {
        let unavailable = checked(get(path), 503).await?;
        assert_eq!(unavailable.json::<Value>().await?["code"], "OVERLOADED");
    }
    fs::rename(offline, file)?;
    let recovered = checked(get(OVERVIEW), 200).await?.json::<Value>().await?;
    assert_eq!(recovered["total_authorized"], 1);
    server.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overview_releases_permit_under_registry_contention() -> Test {
    use axum::extract::FromRef;
    use seallink_sdk::SsoState;
    use std::sync::{Arc, Mutex, mpsc};
    use tokio::sync::Notify;

    let keys = [(
        "id/root",
        SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
    )];
    let entered = Arc::new(Notify::new());
    let signal = Arc::clone(&entered);
    let (resume_tx, resume_rx) = mpsc::channel::<()>();
    let wait = Arc::new(Mutex::new(resume_rx));

    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.allow_insecure_cookies = true;
    let id_path = dir.path().join("identities.json");
    fs::write(
        &id_path,
        serde_json::to_vec(
            &json!({"identities":[{"name":keys[0].0,"alg":"ed25519","public_key_hex":keys[0].1.public_key_hex()}]}),
        )?,
    )?;
    cfg.loopback_static_identities_file = Some(id_path);
    let state = AppState::open(&cfg)
        .await?
        .with_overview_timeout(Duration::from_millis(80))
        .with_clock_ns(move || {
            signal.notify_one();
            tokio::task::block_in_place(|| {
                if let Ok(rx) = wait.lock() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            });
            NOW
        });
    let listener = TcpListener::bind(cfg.listen).await?;
    let base = format!("http://{}", listener.local_addr()?);
    let (stop, shutdown) = oneshot::channel();
    let task = tokio::spawn({
        let app = router(state.clone());
        async move {
            axum::serve(guarded_listener(listener), app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown.await;
                })
                .await
        }
    });
    let server = Server {
        base,
        state,
        stop,
        task,
        dir,
        http: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?,
    };
    server
        .state
        .store()
        .create_product("prod-a", "Alpha", 1)
        .await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;

    // Pause request inside overview() AFTER auth & permit acquisition, right before build_auth_snapshot.
    let req = tokio::spawn(server.get(OVERVIEW).header(header::COOKIE, &root).send());
    tokio::time::timeout(Duration::from_secs(3), entered.notified()).await?;
    assert_eq!(server.state.overview_permits_available(), 0);

    // Hold sso_store write lock so build_auth_snapshot contends on the async store read lock.
    let sso = SsoState::from_ref(&server.state);
    let store = sso.sdk.store().clone();
    let (locked_tx, locked_rx) = oneshot::channel::<()>();
    let (unlock_tx, unlock_rx) = mpsc::channel::<()>();
    let blocker = tokio::spawn(async move {
        let mut tx = Some(locked_tx);
        let _ = store
            .mutate(move |_| {
                if let Some(t) = tx.take() {
                    let _ = t.send(());
                }
                let _ = unlock_rx.recv_timeout(Duration::from_secs(5));
                Ok(())
            })
            .await;
    });
    tokio::time::timeout(Duration::from_secs(2), locked_rx).await??;

    // Release clock pause -> overview enters build_auth_snapshot -> hits 80ms timeout -> releases permit immediately!
    let started = std::time::Instant::now();
    resume_tx.send(())?;
    drop(resume_tx);
    let resp = req.await??;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_millis(400));
    assert_eq!(resp.json::<Value>().await?["code"], "OVERLOADED");
    // Permit MUST already be reclaimed while sso_store.mutate is STILL holding the lock.
    assert_eq!(server.state.overview_permits_available(), 1);

    // Release registry contention -> subsequent overview succeeds cleanly.
    let _ = unlock_tx.send(());
    blocker.await?;
    let ok = checked(server.get(OVERVIEW).header(header::COOKIE, &root), 200)
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(ok["total_authorized"], 1);
    server.shutdown().await
}

#[tokio::test]
async fn overview_ignores_noncanonical_seallink_project_grants() -> Test {
    use axum::extract::FromRef;
    use seallink_sdk::{SsoState, model::ProjectScope};

    let keys = [
        (
            "id/root",
            SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
        ),
        (
            "id/mixed",
            SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
        ),
    ];
    let server = Server::start(true, vec![], &keys).await?;
    server
        .state
        .store()
        .create_product("prod-a", "Alpha", 1)
        .await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    checked(
        server
            .post("/v1/sso/approve")
            .header(header::COOKIE, &root)
            .header(header::ORIGIN, &server.base)
            .json(&json!({"name":"id/mixed","project_id":"prod-a","level":"viewer"})),
        200,
    )
    .await?;
    // Inject a printable SealLink project ID that is non-canonical in TraceLoom ("legacy.project").
    let sso = SsoState::from_ref(&server.state);
    sso.sdk
        .store()
        .mutate(|st| {
            let rec = st
                .records
                .values_mut()
                .find(|r| r.name == "id/mixed")
                .ok_or_else(|| SdkError::not_found("mixed"))?;
            rec.scopes.push(ProjectScope {
                project_id: "legacy.project".into(),
                level: "read".into(),
                preset: "viewer".into(),
                dimensions: None,
            });
            Ok(())
        })
        .await?;
    let mixed = login(&server, keys[1].0, &keys[1].1, false).await?;
    let overview = checked(server.get(OVERVIEW).header(header::COOKIE, &mixed), 200)
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(overview["total_authorized"], 1);
    assert_eq!(overview["products"][0]["product_id"], "prod-a");
    let products = checked(server.get(PRODUCTS).header(header::COOKIE, &mixed), 200)
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(products["products"].as_array().ok_or("products")?.len(), 1);
    assert_eq!(products["products"][0]["product_id"], "prod-a");
    server.shutdown().await
}

#[tokio::test]
async fn spec_006_overview_fixture_matches_live_schema() -> Test {
    use std::collections::BTreeSet;

    let spec = include_str!("../../../.spec/specs/SPEC-006.md");
    let start = spec.find("```json\n").ok_or("missing json block")? + "```json\n".len();
    let end = spec[start..]
        .find("\n```")
        .ok_or("unterminated json block")?
        + start;
    let fixture: Value = serde_json::from_str(&spec[start..end])?;

    // Arithmetic parity on the normative fixture itself.
    let f_prod = &fixture["products"][0];
    let buckets = f_prod["hourly_24h"].as_array().ok_or("hourly_24h")?;
    assert_eq!(buckets.len(), 24);
    let sum: u64 = buckets.iter().filter_map(Value::as_u64).sum();
    assert_eq!(sum, f_prod["events_24h"].as_u64().ok_or("events_24h")?);
    assert_eq!(
        sum,
        fixture["fleet_totals"]["events_24h"]
            .as_u64()
            .ok_or("fleet events_24h")?
    );

    // Compare key sets at every level against a real serialized /v1/ui/overview response.
    let keys = [(
        "id/root",
        SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
    )];
    let server = Server::start(true, vec![], &keys).await?;
    server
        .state
        .store()
        .create_product("orders-core", "Orders Core", 1)
        .await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    let key = checked(
        server
            .post("/v1/products/orders-core/keys")
            .header(header::COOKIE, &root)
            .header(header::ORIGIN, &server.base)
            .json(&json!({"env":"prod"})),
        201,
    )
    .await?
    .json::<Value>()
    .await?;
    let secret = key["plaintext_key"].as_str().ok_or("plaintext_key")?;
    checked(
        server
            .post("/v1/ingest/envelope")
            .bearer_auth(secret)
            .json(&json!({
                "schema":"traceloom-envelope/v1","event_id":"evt-schema-1","timestamp_ns":NOW,
                "service":"orders-api","level":"error","error_type":"CheckoutPanicError",
                "message":"schema parity","release_sha":"434fb2683eda8f96dccd3169da13be55215977d1"
            })),
        202,
    )
    .await?;
    let live = checked(server.get(OVERVIEW).header(header::COOKIE, &root), 200)
        .await?
        .json::<Value>()
        .await?;

    let keys_of = |v: &Value| -> Test<BTreeSet<String>> {
        Ok(v.as_object().ok_or("object")?.keys().cloned().collect())
    };
    assert_eq!(keys_of(&fixture)?, keys_of(&live)?);
    assert_eq!(
        keys_of(&fixture["fleet_totals"])?,
        keys_of(&live["fleet_totals"])?
    );
    assert_eq!(keys_of(f_prod)?, keys_of(&live["products"][0])?);
    assert_eq!(
        keys_of(&f_prod["top_issue"])?,
        keys_of(&live["products"][0]["top_issue"])?
    );
    server.shutdown().await
}

#[tokio::test]
async fn overview_preserves_legacy_digit_leading_preset_parity() -> Test {
    use axum::extract::FromRef;
    use seallink_sdk::{RolePreset, SsoState, model::ProjectScope};

    let keys = [
        (
            "id/root",
            SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
        ),
        (
            "id/legacy",
            SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
        ),
    ];
    let server = Server::start(true, vec![], &keys).await?;
    server
        .state
        .store()
        .create_product("prod-a", "Alpha", 1)
        .await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    checked(
        server
            .post("/v1/sso/approve")
            .header(header::COOKIE, &root)
            .header(header::ORIGIN, &server.base)
            .json(&json!({"name":"id/legacy","role":"user"})),
        200,
    )
    .await?;
    // Seed a stored legacy digit-leading preset ("9legacy") directly as in SDK store_concurrency.
    let sso = SsoState::from_ref(&server.state);
    sso.sdk
        .store()
        .mutate(|st| {
            st.role_presets.insert(
                "9legacy".into(),
                RolePreset {
                    slug: "9legacy".into(),
                    scope: "project".into(),
                    description: "legacy stored preset".into(),
                    capabilities: vec!["issues.read".into()],
                    builtin: false,
                },
            );
            let rec = st
                .records
                .values_mut()
                .find(|r| r.name == "id/legacy")
                .ok_or_else(|| SdkError::not_found("legacy"))?;
            rec.scopes.push(ProjectScope {
                project_id: "prod-a".into(),
                level: "read".into(),
                preset: "9legacy".into(),
                dimensions: None,
            });
            Ok(())
        })
        .await?;
    let legacy = login(&server, keys[1].0, &keys[1].1, false).await?;
    let overview = checked(server.get(OVERVIEW).header(header::COOKIE, &legacy), 200)
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(overview["total_authorized"], 1);
    assert_eq!(overview["products"][0]["product_id"], "prod-a");
    let products = checked(server.get(PRODUCTS).header(header::COOKIE, &legacy), 200)
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(products["products"].as_array().ok_or("products")?.len(), 1);
    assert_eq!(products["products"][0]["product_id"], "prod-a");
    server.shutdown().await
}

#[tokio::test]
async fn overview_scales_linearly_with_large_role_registry() -> Test {
    use axum::extract::FromRef;
    use seallink_sdk::{RolePreset, SsoState, model::ProjectScope};

    let keys = [
        (
            "id/root",
            SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
        ),
        (
            "id/scale",
            SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?,
        ),
    ];
    let server = Server::start(true, vec![], &keys).await?;
    server
        .state
        .store()
        .create_product("prod-a", "Alpha", 1)
        .await?;
    let root = login(&server, keys[0].0, &keys[0].1, false).await?;
    checked(
        server
            .post("/v1/sso/approve")
            .header(header::COOKIE, &root)
            .header(header::ORIGIN, &server.base)
            .json(&json!({"name":"id/scale","role":"user"})),
        200,
    )
    .await?;
    let sso = SsoState::from_ref(&server.state);
    sso.sdk
        .store()
        .mutate(|st| {
            for i in 0..1024u32 {
                let slug = format!("custom_{i:04}");
                st.role_presets.insert(
                    slug.clone(),
                    RolePreset {
                        slug,
                        scope: "project".into(),
                        description: "bulk preset".into(),
                        capabilities: vec!["issues.read".into()],
                        builtin: false,
                    },
                );
            }
            let rec = st
                .records
                .values_mut()
                .find(|r| r.name == "id/scale")
                .ok_or_else(|| SdkError::not_found("scale"))?;
            rec.scopes.push(ProjectScope {
                project_id: "prod-a".into(),
                level: "read".into(),
                preset: "custom_1023".into(),
                dimensions: None,
            });
            Ok(())
        })
        .await?;
    let scale = login(&server, keys[1].0, &keys[1].1, false).await?;
    let started = std::time::Instant::now();
    let overview = checked(server.get(OVERVIEW).header(header::COOKIE, &scale), 200)
        .await?
        .json::<Value>()
        .await?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "1024-preset overview took {:?}",
        started.elapsed()
    );
    assert_eq!(overview["total_authorized"], 1);
    assert_eq!(overview["products"][0]["product_id"], "prod-a");
    server.shutdown().await
}
