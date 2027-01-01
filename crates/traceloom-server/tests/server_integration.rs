#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering::Relaxed},
    },
    time::Duration,
};

use axum::extract::FromRef;
use http::{StatusCode, header};
use obs_kit_rs::{problem::ProblemDetails, trace::TraceId};
use reqwest::{Client, RequestBuilder};
use seallink_sdk::{
    SdkError, SigAlg, SigningKey, SsoState,
    axum::{MAX_JSON_BODY, MAX_VERIFY_BODY},
    model::ApproveInput,
    seallink_wire::schema::{AuthChallengePayload, ChallengeResponse},
    sso::sign_auth_challenge,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use traceloom_core::{
    CoreError,
    envelope::{MAX_ENVELOPE_BYTES, MAX_SPANS_BYTES},
};
use traceloom_server::{
    AppState, ServerConfig, StartupError, guarded_listener, rbac::traceloom_catalog, router,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TRACE: &str = "0123456789abcdef0123456789abcdef";
const INGEST: &str = "/v1/ingest/envelope";
const SPANS: &str = "/v1/ingest/spans";
const PRODUCTS: &str = "/v1/admin/products";
const KEYS: &str = "/v1/products/prod-a/keys";
const QUERY: &str = "/v1/products/prod-a/query";
const MUTATE: &str = "/v1/products/prod-a/mutate";
const GREP: &str = "/v1/products/prod-a/grep";

fn event(id: &str) -> Value {
    json!({
        "schema":"traceloom-envelope/v1", "event_id":id, "timestamp_ns":100,
        "service":"gateway", "error_type":"Timeout", "level":"error",
        "message":"connection pool deadline", "trace_id":TRACE,
    })
}

fn string<'a>(value: &'a Value, field: &str) -> Test<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| "expected string field".into())
}

async fn response(req: RequestBuilder, code: u16) -> Test<Value> {
    let response = req.send().await?;
    assert_eq!(response.status().as_u16(), code);
    let path = response.url().path();
    if path.starts_with(PRODUCTS)
        || path.starts_with("/v1/products/")
        || path.starts_with("/v1/ui/")
    {
        assert!(!response.headers()["x-traceloom-session"].is_empty());
    }
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    let trace = response.headers()["x-trace-id"].to_str()?.to_owned();
    TraceId::parse(&trace)?;
    assert_ne!(trace, TRACE);
    Ok(response.json().await?)
}

async fn refusal(req: RequestBuilder, error: CoreError) -> Test {
    let response = req.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    check_refusal(status, &headers, &response.bytes().await?, error)
}

fn check_refusal(
    status: StatusCode,
    headers: &http::HeaderMap,
    bytes: &[u8],
    error: CoreError,
) -> Test {
    assert_eq!(status.as_u16(), error.http_status());
    assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    if error.requires_retry_after() {
        assert_eq!(headers[header::RETRY_AFTER], "1");
    } else {
        assert!(!headers.contains_key(header::RETRY_AFTER));
    }
    let trace = headers["x-trace-id"].to_str()?;
    let request = headers["x-request-id"].to_str()?;
    let problem = ProblemDetails::from_json_bytes(bytes)?;
    assert_eq!(problem.code().as_str(), error.error_code());
    let detail = if error.http_status() >= 500 {
        obs_kit_rs::problem::MASKED_5XX_DETAIL
    } else {
        error.safe_message()
    };
    assert_eq!(
        serde_json::from_slice::<Value>(bytes)?,
        json!({
            "type": "about:blank", "title": StatusCode::from_u16(error.http_status())?.canonical_reason(),
            "status": error.http_status(), "code": error.error_code(), "detail": detail,
            "trace_id": trace, "request_id": request,
        })
    );
    Ok(())
}

struct Server {
    state: AppState,
    ingest_status: Arc<AtomicU16>,
    base: String,
    http: Client,
    root: String,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
    dir: TempDir,
}

fn config(dir: &TempDir) -> Test<ServerConfig> {
    let root = dir.path().canonicalize()?;
    Ok(ServerConfig {
        listen: "127.0.0.1:0".parse()?,
        allowed_hosts: Vec::new(),
        data_dir: root.join("collector"),
        seallink_service_id: "traceloom".into(),
        seallink_network: "seallink-mainnet".into(),
        seallink_genesis: "ab".repeat(32),
        seallink_registry_url: None,
        bootstrap_admin: vec!["id/root".into()],
        loopback_static_identities_file: Some(root.join("identities.json")),
        allow_insecure_cookies: false,
        allow_loopback_webhook_http: false,
        public_base_url: None,
        rate_events_per_sec: 2000,
        rate_bytes_per_sec: 32 * 1024 * 1024,
        max_event_rows: 100,
        min_free_disk_mb: 0,
    })
}

impl Server {
    async fn start(events: u64, bytes: u64) -> Test<(Self, String, String)> {
        Self::with_products(events, bytes, &["prod-a", "prod-b"]).await
    }

    async fn with_admin() -> Test<(Self, String, String)> {
        let (server, admin, user) = Self::with_products(2000, 32 << 20, &["prod-b"]).await?;
        response(
            server
                .as_root("/v1/sso/approve")
                .json(&json!({"name":"id/triage", "role":"admin"})),
            200,
        )
        .await?;
        let sso = SsoState::from_ref(&server.state);
        let caller = sso.admin.principal(&admin).await?;
        assert_eq!(caller.global_role, "admin");
        assert!(!caller.is_superadmin());
        assert!(caller.scopes.is_empty());
        Ok((server, admin, user))
    }

    async fn with_products(
        events: u64,
        bytes: u64,
        products: &[&str],
    ) -> Test<(Self, String, String)> {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(&dir)?;
        cfg.rate_events_per_sec = events;
        cfg.rate_bytes_per_sec = bytes;
        let mut identities = Vec::new();
        let mut keys = Vec::new();
        for name in ["id/root", "id/triage", "id/view"] {
            let key = SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?;
            identities
                .push(json!({"name":name, "alg":"ed25519", "public_key_hex":key.public_key_hex()}));
            keys.push((name, key));
        }
        fs::write(
            cfg.loopback_static_identities_file
                .as_ref()
                .ok_or("identity path")?,
            serde_json::to_vec(&json!({"identities":identities}))?,
        )?;
        let state = AppState::open(&cfg).await?;
        let auth = cfg.data_dir.join("seallink-auth");
        for (path, mode) in [(&auth, 0o700), (&auth.join("state.json"), 0o600)] {
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o7777, mode);
        }
        let listener = TcpListener::bind(cfg.listen).await?;
        let base = format!("http://{}", listener.local_addr()?);
        let ingest_status = Arc::new(AtomicU16::new(0));
        let observed = Arc::clone(&ingest_status);
        let app = router(state.clone()).layer(axum::middleware::map_response(
            move |uri: http::Uri, response: axum::response::Response| {
                let status = Arc::clone(&observed);
                async move {
                    if uri.path() == INGEST {
                        status.store(response.status().as_u16(), Relaxed);
                    }
                    response
                }
            },
        ));
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(guarded_listener(listener), app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown.await;
                })
                .await
        });
        let mut server = Self {
            state,
            ingest_status,
            base,
            http: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
            root: String::new(),
            stop,
            task,
            dir,
        };
        let mut sessions = Vec::new();
        for (name, key) in keys {
            let draft: ChallengeResponse = serde_json::from_value(
                response(
                    server
                        .post("/auth/challenge")
                        .json(&json!({"audience":"traceloom"})),
                    200,
                )
                .await?,
            )?;
            assert_eq!(draft.network, "main");
            assert_eq!(draft.genesis, cfg.seallink_genesis);
            assert_eq!(draft.service_id, cfg.seallink_service_id);
            assert_eq!(draft.audience.as_deref(), Some("traceloom"));
            let signed = sign_auth_challenge(
                &key,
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
            let login = response(
                server
                    .post("/auth/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(signed),
                200,
            )
            .await?;
            sessions.push(string(&login, "token")?.to_owned());
        }
        let viewer = sessions.pop().ok_or("viewer session")?;
        let triager = sessions.pop().ok_or("triager session")?;
        server.root = sessions.pop().ok_or("root session")?;
        for &id in products {
            let created = response(
                server.as_root(PRODUCTS).json(&json!({"product_id":id})),
                201,
            )
            .await?;
            assert_eq!(created["display_name"], id);
            assert_eq!(created["status"], "active");
        }
        Ok((server, triager, viewer))
    }

    fn post(&self, path: &str) -> RequestBuilder {
        self.http.post(format!("{}{path}", self.base))
    }

    fn get(&self, path: &str) -> RequestBuilder {
        self.http.get(format!("{}{path}", self.base))
    }

    fn as_root(&self, path: &str) -> RequestBuilder {
        self.post(path).bearer_auth(&self.root)
    }

    async fn key(&self) -> Test<Value> {
        response(self.as_root(KEYS).json(&json!({"env":"prod"})), 201).await
    }

    async fn grant(&self, name: &str, role: &str) -> Test {
        let sso = SsoState::from_ref(&self.state);
        let admin = sso.admin;
        let roles = admin.roles();
        assert!(Arc::ptr_eq(
            roles,
            sso.sdk.role_registry().ok_or("missing roles")?
        ));
        let caller = admin.principal(&self.root).await?;
        assert!(roles.is_superadmin(&caller));
        let input = ApproveInput {
            name: name.into(),
            project_id: "prod-a".into(),
            level: role.into(),
            ..ApproveInput::default()
        };
        let result = self.as_root("/v1/sso/approve").json(&input).send().await?;
        assert_eq!(result.status(), StatusCode::OK);
        let record = admin.sdk().get_record_by_name(name).await?;
        assert!(
            record
                .scopes
                .iter()
                .any(|grant| grant.project_id == "prod-a" && grant.preset == role)
        );
        assert_eq!(roles.catalog().capabilities.len(), 16);
        Ok(())
    }

    async fn shutdown(self) -> Test {
        self.stop.send(()).map_err(|_| "server stopped early")?;
        self.task.await??;
        self.state.store().shutdown().await?;
        self.dir.close()?;
        Ok(())
    }
}

#[tokio::test]
async fn real_sessions_live_grants_isolation_and_regression() -> Test {
    use CoreError::*;
    let (s, triager, viewer) = Server::start(2000, 32 << 20).await?;
    assert_eq!(
        response(s.get("/healthz"), 200).await?,
        json!({"status":"ok"})
    );
    let listed = response(s.get(PRODUCTS).bearer_auth(&s.root), 200).await?;
    assert_eq!(listed["products"][0]["product_id"], "prod-a");
    assert_eq!(listed["products"][1]["product_id"], "prod-b");
    let issues = json!({"dsl":"issues() take 20"});
    refusal(s.post(QUERY).bearer_auth(&viewer).json(&issues), NotFound).await?;
    s.grant("id/triage", "triager").await?;
    s.grant("id/view", "viewer").await?;
    let created = s.key().await?;
    let key = string(&created, "plaintext_key")?;
    let first = response(s.post(INGEST).bearer_auth(key).json(&event("first")), 202).await?;
    let id = string(&first, "issue_id")?;
    assert_eq!(
        first,
        json!({
            "status":"accepted","deduplicated":false,"server_seq":1,
            "issue_id":id,"issue_state":"open","issue_version":1
        })
    );
    for token in [&triager, &viewer] {
        let q = response(s.post(QUERY).bearer_auth(token).json(&issues), 200).await?;
        assert_eq!(q["data"][0]["issue_id"], id);
        let grep = response(
            s.post(GREP)
                .bearer_auth(token)
                .json(&json!({"query":"connection pool","take":10,"env":"prod"})),
            200,
        )
        .await?;
        assert_eq!(grep["match_expr"], r#""connection" "pool""#);
        assert_eq!(grep["items"][0]["event_id"], "first");
        for product in ["prod-b", "prod-z", "INVALID"] {
            for route in ["query", "mutate", "grep", "keys"] {
                let path = format!("/v1/products/{product}/{route}");
                refusal(
                    s.post(&path)
                        .bearer_auth(token)
                        .json(&json!({"dsl":"bad("})),
                    NotFound,
                )
                .await?;
            }
        }
    }
    let change = |op: &str, version: u64| {
        json!({
            "dsl":format!("{op}(issue_id={id}, expected_version={version})")
        })
    };
    refusal(
        s.post(MUTATE)
            .bearer_auth(&viewer)
            .json(&change("resolve", 1)),
        Forbidden,
    )
    .await?;
    refusal(s.get(KEYS).bearer_auth(&viewer), Forbidden).await?;
    refusal(
        s.post(KEYS)
            .bearer_auth(&viewer)
            .json(&json!({"env":"prod"})),
        Forbidden,
    )
    .await?;
    refusal(s.get(PRODUCTS).bearer_auth(&triager), Forbidden).await?;
    refusal(
        s.post(QUERY)
            .bearer_auth(&viewer)
            .json(&change("resolve", 1)),
        InvalidQuery,
    )
    .await?;
    refusal(
        s.post(GREP)
            .bearer_auth(&viewer)
            .json(&json!({"query":"pool OR *"})),
        InvalidQuery,
    )
    .await?;
    let triaged = response(
        s.post(MUTATE)
            .bearer_auth(&triager)
            .json(&change("triage", 1)),
        200,
    )
    .await?;
    assert_eq!(triaged["issue"]["state"], "triaged");
    let resolve = || {
        s.post(MUTATE)
            .bearer_auth(&triager)
            .json(&change("resolve", 2))
    };
    let resolved = response(resolve(), 200).await?;
    assert_eq!(resolved["issue"]["resolved_watermark_seq"], 1);
    let duplicate = response(s.post(INGEST).bearer_auth(key).json(&event("first")), 202).await?;
    assert_eq!(duplicate["deduplicated"], true);
    assert_eq!(duplicate["issue_state"], "resolved");
    let next = response(
        s.post(INGEST)
            .header("x-traceloom-key", key)
            .json(&event("second")),
        202,
    )
    .await?;
    assert_eq!(next["issue_state"], "regressed");
    assert_eq!(next["server_seq"], 2);
    refusal(resolve(), VersionConflict).await?;
    let history = response(
        s.post(QUERY)
            .bearer_auth(&viewer)
            .json(&json!({"dsl":format!("events(issue_id={id})")})),
        200,
    )
    .await?;
    assert_eq!(history["data"][0]["payload"]["trace_id"], TRACE);
    let spans = json!({
        "schema":"traceloom-spans/v1", "service":"gateway",
        "spans":[{"trace_id":TRACE,"span_id":"0123456789abcdef","start_ns":1,"end_ns":2,"name":"lookup"}]
    });
    for accepted in [1, 0] {
        let receipt = response(s.post(SPANS).bearer_auth(key).json(&spans), 202).await?;
        assert_eq!(
            receipt,
            json!({"status":"accepted","accepted":accepted,"deduplicated":1-accepted})
        );
    }
    let trace = response(
        s.post(QUERY)
            .bearer_auth(&viewer)
            .json(&json!({"dsl":format!(r#"trace(trace_id="{TRACE}")"#)})),
        200,
    )
    .await?;
    assert_eq!(trace["data"][0]["name"], "lookup");
    let archived = response(
        s.as_root("/v1/admin/products/prod-a/archive")
            .json(&json!({})),
        200,
    )
    .await?;
    assert_eq!(archived["status"], "archived");
    refusal(s.post(QUERY).bearer_auth(&viewer).json(&issues), NotFound).await?;
    refusal(
        s.post(INGEST).bearer_auth(key).json(&event("third")),
        IngestUnauthorized,
    )
    .await?;
    s.shutdown().await
}

#[tokio::test]
async fn separate_credentials_rotation_and_transport_refusals() -> Test {
    use CoreError::*;
    let (s, _, _) = Server::start(2000, 32 << 20).await?;
    let created = s.key().await?;
    let key = string(&created, "plaintext_key")?;
    let id = string(&created, "key_id")?;
    let listed = response(s.get(KEYS).bearer_auth(&s.root), 200).await?;
    assert_eq!(listed["keys"][0]["key_id"], id);
    assert!(!listed.to_string().contains(key));
    for route in [QUERY, MUTATE, GREP, KEYS, PRODUCTS] {
        refusal(
            s.post(route).bearer_auth(key).json(&json!({})),
            Unauthorized,
        )
        .await?;
    }
    refusal(s.get(KEYS).header("x-traceloom-key", key), Unauthorized).await?;
    let unknown = traceloom_core::keys::generate_ingest_key()?.into_plaintext();
    for auth in [
        s.post(INGEST),
        s.post(INGEST).bearer_auth(&s.root),
        s.post(INGEST)
            .header(header::COOKIE, format!("session={}", s.root)),
        s.post(INGEST).bearer_auth("tlk_malformed"),
        s.post(INGEST).bearer_auth(unknown.as_str()),
        s.post(INGEST)
            .bearer_auth(key)
            .header("x-traceloom-key", key),
    ] {
        refusal(
            auth.header(header::CONTENT_ENCODING, "gzip")
                .body("invalid"),
            IngestUnauthorized,
        )
        .await?;
    }
    let send = || s.post(INGEST).bearer_auth(key);
    refusal(
        send()
            .header(header::CONTENT_ENCODING, "gzip")
            .json(&event("gzip")),
        UnsupportedContentEncoding,
    )
    .await?;
    refusal(
        send()
            .header(header::CONTENT_TYPE, "text/plain")
            .body("body"),
        UnsupportedMediaType,
    )
    .await?;
    let mut bad = event("bad");
    bad["private_field"] = json!("untrusted-content");
    refusal(send().json(&bad), UnknownField).await?;
    refusal(
        send()
            .header(header::CONTENT_TYPE, "application/json")
            .body("{"),
        InvalidJson,
    )
    .await?;
    refusal(send().json(&json!({})), ValidationFailed).await?;
    for (path, cap) in [(INGEST, MAX_ENVELOPE_BYTES), (SPANS, MAX_SPANS_BYTES)] {
        refusal(
            s.post(path)
                .bearer_auth(key)
                .header(header::CONTENT_TYPE, "application/json")
                .body(vec![b' '; cap + 1]),
            PayloadTooLarge,
        )
        .await?;
    }
    // A streamed body with no size hint must hit the frame-by-frame cap.
    let stream =
        http_body_util::BodyStream::new(http_body_util::Full::new(bytes::Bytes::from(vec![
            b' ';
            MAX_ENVELOPE_BYTES
                + 1
        ])));
    refusal(
        send()
            .header(header::CONTENT_TYPE, "application/json")
            .body(reqwest::Body::wrap(http_body_util::StreamBody::new(stream))),
        PayloadTooLarge,
    )
    .await?;
    let mut exact = serde_json::to_vec(&event("exact"))?;
    exact.resize(MAX_ENVELOPE_BYTES, b' ');
    response(
        send()
            .header(header::CONTENT_TYPE, "application/json")
            .body(exact),
        202,
    )
    .await?;
    let rotate = || {
        s.as_root(&format!("{KEYS}/{id}/rotate"))
            .json(&json!({"drain_secs":0}))
    };
    let rotated = response(rotate(), 200).await?;
    assert_eq!(rotated["old_state"], "draining");
    assert_eq!(rotated["new_state"], "active");
    refusal(rotate(), KeyStateConflict).await?;
    refusal(send().json(&event("expired")), IngestUnauthorized).await?;
    let fresh = string(&rotated, "plaintext_key")?;
    let new_id = string(&rotated, "new_key_id")?;
    response(s.post(INGEST).bearer_auth(fresh).json(&event("fresh")), 202).await?;
    let revoked = response(
        s.as_root(&format!("{KEYS}/{new_id}/revoke"))
            .json(&json!({})),
        200,
    )
    .await?;
    assert_eq!(revoked["state"], "revoked");
    assert!(revoked["revoked_at"].is_i64());
    refusal(
        s.post(INGEST).bearer_auth(fresh).json(&event("fresh")),
        IngestUnauthorized,
    )
    .await?;
    s.shutdown().await
}

#[tokio::test]
async fn rich_rust_client_envelope_is_accepted() -> Test {
    use traceloom_rs::{Breadcrumb, ClientConfig, Envelope, Frame, Level, TraceLoomClient};

    let (s, _, _) = Server::start(2000, 32 << 20).await?;
    let key = serde_json::from_value(s.key().await?["plaintext_key"].take())?;
    let mut cfg = ClientConfig::new(s.base.parse()?, key, "gateway");
    cfg.allow_insecure_http_loopback = true;
    cfg.max_retries = 0;
    let mut event = Envelope::new("gateway", "Timeout", "pool deadline");
    event.event_id = "rich".into();
    event.trace_id = Some(TRACE.into());
    event.debug_meta = Some(
        (0..16)
            .map(|i| (format!("unit{i}"), "worker".into()))
            .collect(),
    );
    event.frames.push(Frame {
        module: "db".into(),
        function: "checkout".into(),
        path: "src/pool.rs".into(),
        line: Some(8),
        col: Some(3),
        in_app: true,
    });
    event.breadcrumbs.push(Breadcrumb {
        timestamp_ns: event.timestamp_ns,
        category: "pool".into(),
        message: "waiting".into(),
        level: Level::Info,
    });
    event.tags.insert("route".into(), "lookup".into());
    event.fingerprint_hint.push("pool".into());
    event.problem = Some(
        CoreError::ValidationFailed
            .to_problem_details(&obs_kit_rs::trace::RequestContext::new_root()?),
    );
    let stats = tokio::task::spawn_blocking(move || {
        let client = TraceLoomClient::new(cfg)?;
        assert!(client.capture_envelope(event));
        assert!(client.shutdown(Duration::from_secs(5)));
        Ok::<_, traceloom_rs::ClientError>(client.stats())
    })
    .await??;
    assert_eq!(s.ingest_status.load(Relaxed), 202);
    assert_eq!(
        (
            stats.sent,
            stats.dropped_permanent_4xx,
            stats.dropped_transport_failed
        ),
        (1, 0, 0)
    );
    let issues = response(
        s.as_root(QUERY).json(&json!({"dsl":"issues() take 1"})),
        200,
    )
    .await?;
    let id = string(&issues["data"][0], "issue_id")?;
    let dsl = format!(r#"events(issue_id="{id}") take 1"#);
    let events = response(s.as_root(QUERY).json(&json!({"dsl":dsl})), 200).await?;
    let saved = &events["data"][0]["payload"];
    assert_eq!(saved["debug_meta"]["unit15"], "worker");
    assert_eq!(saved["frames"][0]["function"], "checkout");
    assert_eq!(saved["breadcrumbs"][0]["message"], "waiting");
    assert_eq!(saved["tags"]["route"], "lookup");
    assert_eq!(saved["fingerprint_hint"][0], "pool");
    assert_eq!(saved["problem"]["code"], "VALIDATION_FAILED");
    s.shutdown().await
}

#[tokio::test]
async fn sdk_content_encoding_is_identity_only() -> Test {
    let (s, _, _) = Server::start(2000, 32 << 20).await?;
    let challenge = || {
        s.post("/auth/challenge")
            .json(&json!({"audience":"traceloom"}))
    };
    for request in [
        challenge().header(header::CONTENT_ENCODING, "gzip"),
        challenge().header(header::CONTENT_ENCODING, ""),
        challenge()
            .header(header::CONTENT_ENCODING, "identity")
            .header(header::CONTENT_ENCODING, "identity"),
    ] {
        let response = request.send().await?;
        let headers = response.headers().clone();
        assert_eq!(headers[header::CONNECTION], "close");
        check_refusal(
            response.status(),
            &headers,
            &response.bytes().await?,
            CoreError::UnsupportedContentEncoding,
        )?;
    }
    response(
        challenge().header(header::CONTENT_ENCODING, "Identity"),
        200,
    )
    .await?;
    s.shutdown().await
}

#[tokio::test]
async fn strict_framing_on_live_keep_alive_connections() -> Test {
    use std::{
        io::{self, BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpStream},
    };

    fn read_success(reader: &mut BufReader<TcpStream>) -> io::Result<bool> {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        assert_eq!(line, "HTTP/1.1 200 OK\r\n");
        let mut length = None;
        let mut close = false;
        loop {
            line.clear();
            reader.read_line(&mut line)?;
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').ok_or(io::ErrorKind::InvalidData)?;
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<u64>().ok();
            }
            if name.eq_ignore_ascii_case("connection") {
                close = value.trim().eq_ignore_ascii_case("close");
            }
        }
        let len = length.ok_or(io::ErrorKind::InvalidData)?;
        assert_eq!(io::copy(&mut reader.take(len), &mut io::sink())?, len);
        Ok(close)
    }

    fn read_refusal(reader: &mut BufReader<TcpStream>) -> io::Result<()> {
        let body = r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"Invalid JSON request body.","code":"INVALID_JSON"}"#;
        let csp = traceloom_server::webui::CSP_VALUE;
        let expected = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\n\
             Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
             Content-Security-Policy: {csp}\r\nX-Frame-Options: DENY\r\n\
             Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut raw = String::new();
        reader.take(4096).read_to_string(&mut raw)?;
        assert_eq!(raw, expected);
        Ok(())
    }

    let (s, _, _) = Server::start(2000, 32 << 20).await?;
    let addr: SocketAddr = s
        .base
        .strip_prefix("http://")
        .ok_or("loopback URL")?
        .parse()?;
    let query = format!(
        "POST {QUERY} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\n",
        s.root
    );
    tokio::task::spawn_blocking(move || -> io::Result<()> {
        let connect = || -> io::Result<_> {
            let timeout = Duration::from_secs(5);
            let socket = TcpStream::connect_timeout(&addr, timeout)?;
            socket.set_read_timeout(Some(timeout))?;
            socket.set_write_timeout(Some(timeout))?;
            Ok(BufReader::new(socket))
        };
        let health = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        let duplicate = format!("{query}Content-Length: 17\r\ncontent-length: 17\r\n\r\n");
        let ambiguous = format!(
            "POST {INGEST} HTTP/1.1\r\nHost: {addr}\r\n\
             Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
        );
        for invalid in [
            ambiguous,
            duplicate.clone(),
            format!("{query}Content-Length: \r\n\r\n"),
            format!("{query}Content-Length: +1\r\n\r\n"),
            format!("{query}Content-Length: 18446744073709551616\r\n\r\n"),
            "x".repeat(64 * 1024),
        ] {
            let mut socket = connect()?;
            socket.get_mut().write_all(invalid.as_bytes())?;
            read_refusal(&mut socket)?;
        }

        let mut socket = connect()?;
        socket.get_mut().write_all(health.as_bytes())?;
        assert!(!read_success(&mut socket)?);
        socket.get_mut().write_all(duplicate.as_bytes())?;
        read_refusal(&mut socket)?;

        // Send both fixed bodies and the following bad head together. The
        // listener must preserve read-ahead bytes and response order.
        let body = r#"{"dsl":"issues()"}"#;
        let fixed = format!("{query}Content-Length: {}\r\n\r\n{body}", body.len());
        let mut socket = connect()?;
        let pipeline = format!("{fixed}{fixed}{duplicate}");
        socket.get_mut().write_all(pipeline.as_bytes())?;
        assert!(!read_success(&mut socket)?);
        assert!(!read_success(&mut socket)?);
        read_refusal(&mut socket)?;

        let mut socket = connect()?;
        write!(
            socket.get_mut(),
            "{query}Content-Length: {}\r\nExpect: 100-continue\r\n\r\n",
            body.len()
        )?;
        let mut interim = [0; 25];
        socket.read_exact(&mut interim)?;
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        socket.get_mut().write_all(body.as_bytes())?;
        assert!(!read_success(&mut socket)?);

        let chunked = format!(
            "{query}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n{health}",
            body.len()
        );
        socket.get_mut().write_all(chunked.as_bytes())?;
        assert!(read_success(&mut socket)?);
        assert!(socket.fill_buf()?.is_empty());
        Ok(())
    })
    .await??;
    s.shutdown().await
}

async fn hold_bodies(
    address: std::net::SocketAddr,
    request: String,
    count: usize,
) -> Test<Vec<std::net::TcpStream>> {
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };

    // Hyper sends Continue only after the handler has reserved the body and
    // polled its first frame. No timing sleeps or test-only server hooks.
    let held = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<TcpStream>> {
        let mut held = Vec::new();
        let deadline = Duration::from_secs(2);
        for _ in 0..count {
            let mut stream = TcpStream::connect_timeout(&address, deadline)?;
            stream.set_read_timeout(Some(deadline))?;
            stream.set_write_timeout(Some(deadline))?;
            stream.write_all(request.as_bytes())?;
            let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
            let mut reply = [0; 25];
            stream.read_exact(&mut reply)?;
            assert_eq!(&reply, expected);
            held.push(stream);
        }
        Ok(held)
    })
    .await??;
    Ok(held)
}

// Exercise ambiguous headers directly because the HTTP transport can reject them before routing.
async fn sdk_framing_under_load(s: &Server) -> Test {
    use CoreError::{InvalidJson, Overloaded, PayloadTooLarge};
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    let app = router(s.state.clone());
    let challenge = || http::Request::post("/auth/challenge");
    let length = |len: &str| challenge().header(header::CONTENT_LENGTH, len);
    for (request, error) in [
        (length(""), InvalidJson),
        (length("+1"), InvalidJson),
        (length("1").header(header::CONTENT_LENGTH, "1"), InvalidJson),
        (
            length("1").header(header::TRANSFER_ENCODING, "chunked"),
            InvalidJson,
        ),
        (
            challenge().header(header::CONTENT_LENGTH, MAX_JSON_BODY + 1),
            PayloadTooLarge,
        ),
        (
            http::Request::post("/auth/verify").header(header::CONTENT_LENGTH, MAX_VERIFY_BODY + 1),
            PayloadTooLarge,
        ),
        (challenge(), Overloaded),
        (
            challenge().header(header::TRANSFER_ENCODING, "chunked"),
            Overloaded,
        ),
    ] {
        let request = request.header(header::HOST, "127.0.0.1:8080");
        let response = app.clone().oneshot(request.body(Body::empty())?).await?;
        let (parts, body) = response.into_parts();
        assert_eq!(parts.headers[header::CONNECTION], "close");
        let bytes = to_bytes(body, 4096).await?;
        check_refusal(parts.status, &parts.headers, &bytes, error)?;
    }
    Ok(())
}

#[tokio::test]
async fn pending_spans_exhaust_the_shared_ingest_and_api_budget() -> Test {
    let (s, _, _) = Server::start(2000, 32 << 20).await?;
    let created = s.key().await?;
    let key = string(&created, "plaintext_key")?;
    let address = s
        .base
        .strip_prefix("http://")
        .ok_or("loopback URL")?
        .parse()?;
    let spans = format!(
        "POST {SPANS} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\nContent-Length: {MAX_SPANS_BYTES}\r\nExpect: 100-continue\r\n\r\n"
    );
    let verify = format!(
        "POST /auth/verify HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {MAX_VERIFY_BODY}\r\nExpect: 100-continue\r\n\r\n"
    );
    let challenge = || {
        s.post("/auth/challenge")
            .json(&json!({"audience":"traceloom"}))
    };
    for (request, count) in [(spans, 8), (verify, 16)] {
        let held = hold_bodies(address, request, count).await?;
        for request in [
            s.post(INGEST).bearer_auth(key).json(&event("overload")),
            s.as_root(QUERY).json(&json!({"dsl":"issues() take 1"})),
            challenge(),
            s.post("/auth/verify").json(&json!({})),
        ] {
            refusal(request, CoreError::Overloaded).await?;
        }
        response(s.get("/v1/auth/methods"), 200).await?;
        sdk_framing_under_load(&s).await?;

        // Wait for the peer to observe each abandoned body before testing recovery.
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            for mut stream in held {
                stream.shutdown(std::net::Shutdown::Write)?;
                std::io::copy(&mut stream, &mut std::io::sink())?;
            }
            Ok(())
        })
        .await??;
        response(challenge(), 200).await?;
    }
    s.shutdown().await
}

#[tokio::test]
async fn product_rate_and_storage_guards() -> Test {
    for (events, bytes) in [(1, 1 << 20), (1000, 1)] {
        let (s, _, _) = Server::start(events, bytes).await?;
        let created = s.key().await?;
        let key = string(&created, "plaintext_key")?;
        if events == 1 {
            for id in ["one", "two"] {
                response(s.post(INGEST).bearer_auth(key).json(&event(id)), 202).await?;
            }
        }
        refusal(
            s.post(INGEST).bearer_auth(key).json(&event("limited")),
            CoreError::RateLimited,
        )
        .await?;
        if events == 1 {
            let b = response(
                s.as_root("/v1/products/prod-b/keys")
                    .json(&json!({"env":"prod"})),
                201,
            )
            .await?;
            response(
                s.post(INGEST)
                    .bearer_auth(string(&b, "plaintext_key")?)
                    .json(&event("other")),
                202,
            )
            .await?;
        }
        s.state.store().shutdown().await?;
        refusal(
            s.post(INGEST).bearer_auth(key).json(&event("closed")),
            CoreError::Overloaded,
        )
        .await?;
        s.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn loopback_guards_precede_storage() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.listen = "0.0.0.0:8080".parse()?;
    assert!(matches!(
        AppState::open(&cfg).await,
        Err(StartupError::LoopbackOnly)
    ));
    cfg.loopback_static_identities_file = None;
    assert!(matches!(
        AppState::open(&cfg).await,
        Err(StartupError::RegistryRequired)
    ));
    cfg.seallink_registry_url = Some("https://registry.example.test".into());
    cfg.allow_insecure_cookies = true;
    assert!(matches!(
        AppState::open(&cfg).await,
        Err(StartupError::LoopbackOnly)
    ));
    assert!(!cfg.data_dir.exists());
    Ok(())
}

#[test]
fn exact_catalog() -> Test {
    let catalog = traceloom_catalog();
    catalog.validate()?;
    assert_eq!(
        catalog.capabilities,
        [
            "issues.read",
            "events.read",
            "traces.read",
            "search.read",
            "issues.triage",
            "keys.manage",
            "retention.manage",
            "webhook.manage",
            "products.read",
            "products.create",
            "products.archive",
            "superadmin.manage",
            "sso.approve",
            "sso.invite",
            "users.manage",
            "roles.manage",
        ]
    );
    assert_eq!(catalog.builtins.len(), 7);
    let expected: [(&str, &str, &[&str]); 7] = [
        (
            "viewer",
            "project",
            &["issues.read", "events.read", "traces.read", "search.read"],
        ),
        (
            "triager",
            "project",
            &[
                "issues.read",
                "events.read",
                "traces.read",
                "search.read",
                "issues.triage",
            ],
        ),
        (
            "product_admin",
            "project",
            &[
                "issues.read",
                "events.read",
                "traces.read",
                "search.read",
                "issues.triage",
                "keys.manage",
                "retention.manage",
                "webhook.manage",
            ],
        ),
        (
            "admin",
            "global",
            &[
                "products.create",
                "products.read",
                "sso.approve",
                "sso.invite",
                "users.manage",
            ],
        ),
        ("superadmin", "global", &["*"]),
        ("user", "global", &[]),
        ("guest", "global", &[]),
    ];
    for (preset, (slug, scope, caps)) in catalog.builtins.iter().zip(expected) {
        assert!(preset.builtin);
        assert_eq!(preset.slug, slug);
        assert_eq!(preset.scope, scope);
        assert_eq!(preset.capabilities, caps);
    }
    assert_eq!(
        catalog.break_glass_capabilities,
        ["superadmin.manage", "roles.manage", "products.archive"]
    );
    assert_eq!(
        catalog
            .capability_level_order
            .iter()
            .map(|v| v.level.as_str())
            .collect::<Vec<_>>(),
        [
            "admin", "admin", "admin", "write", "read", "read", "read", "read"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn admin_onboarding_does_not_confer_fleet_or_break_glass_access() -> Test {
    use CoreError::{Forbidden, NotFound, ProductExists};
    let (s, admin, member) = Server::with_admin().await?;
    let post = |path: &str| s.post(path).bearer_auth(&admin);
    let get = |path: &str| s.get(path).bearer_auth(&admin);
    let create = || post(PRODUCTS).json(&json!({"product_id":"prod-a","display_name":"Alpha"}));
    let created = response(create(), 201).await?;
    assert_eq!(created["display_name"], "Alpha");
    assert!(created.get("created_by_sub").is_none());
    assert!(created.get("creator_grant_pending").is_none());
    refusal(create(), ProductExists).await?;
    refusal(
        s.as_root(PRODUCTS).json(&json!({"product_id":"prod-a"})),
        ProductExists,
    )
    .await?;
    refusal(
        post(PRODUCTS).json(&json!({"product_id":"prod-b"})),
        ProductExists,
    )
    .await?;
    let sso = SsoState::from_ref(&s.state);
    let creator = sso.admin.principal(&admin).await?;
    assert_eq!(creator.scopes.len(), 1);
    let grant = &creator.scopes[0];
    assert_eq!(grant.project_id, "prod-a");
    assert_eq!(grant.role, "product_admin");
    assert_eq!(grant.level, "admin");
    assert!(grant.dimensions.is_none());
    let list = response(get(PRODUCTS), 200).await?;
    assert_eq!(list["products"].as_array().ok_or("products")?.len(), 2);
    assert_eq!(list["products"][1]["product_id"], "prod-b");

    let key = response(post(KEYS).json(&json!({"env":"prod"})), 201).await?;
    let id = string(&key, "key_id")?;
    let replacement = response(
        post(&format!("{KEYS}/{id}/rotate")).json(&json!({"drain_secs":0})),
        200,
    )
    .await?;
    let next = string(&replacement, "new_key_id")?;
    let revoked = response(post(&format!("{KEYS}/{next}/revoke")).json(&json!({})), 200).await?;
    assert_eq!(revoked["state"], "revoked");
    response(get(KEYS), 200).await?;
    response(get("/v1/products/prod-a/webhook"), 200).await?;
    for path in ["/v1/ui/overview", "/v1/ui/products"] {
        let view = response(get(path), 200).await?;
        let products = view["products"].as_array().ok_or("missing products")?;
        assert_eq!(products.len(), 1);
        assert_eq!(products[0]["product_id"], "prod-a");
    }
    for id in ["prod-a", "prod-b", "ghost"] {
        refusal(
            post(&format!("{PRODUCTS}/{id}/archive")).json(&json!({})),
            Forbidden,
        )
        .await?;
    }
    refusal(
        s.as_root(&format!("{PRODUCTS}/ghost/archive"))
            .json(&json!({})),
        NotFound,
    )
    .await?;
    for id in ["prod-b", "ghost"] {
        for op in ["query", "grep", "mutate", "keys"] {
            refusal(
                post(&format!("/v1/products/{id}/{op}")).json(&json!({})),
                NotFound,
            )
            .await?;
        }
        for op in ["keys", "webhook"] {
            refusal(get(&format!("/v1/products/{id}/{op}")), NotFound).await?;
        }
    }
    for level in ["viewer", "triager", "product_admin"] {
        let input = json!({"name":"id/view","project_id":"prod-a","level":level});
        response(post("/v1/sso/approve").json(&input), 200).await?;
        let p = sso.admin.principal(&member).await?;
        assert_eq!(p.scopes[0].role, level);
        response(
            s.post(QUERY)
                .bearer_auth(&member)
                .json(&json!({"dsl":"stats()"})),
            200,
        )
        .await?;
        if level == "product_admin" {
            response(s.get(KEYS).bearer_auth(&member), 200).await?;
        } else {
            refusal(s.get(KEYS).bearer_auth(&member), Forbidden).await?;
        }
        for request in [
            s.get(PRODUCTS),
            s.post(PRODUCTS).json(&json!({"product_id":"another"})),
            s.post(&format!("{PRODUCTS}/prod-a/archive"))
                .json(&json!({})),
        ] {
            refusal(request.bearer_auth(&member), Forbidden).await?;
        }
    }
    for path in ["/v1/sso/approve", "/auth/admin/approve"] {
        for body in [
            json!({"name":"id/view","role":"superadmin"}),
            json!({"name":"id/root","role":"user"}),
        ] {
            refusal(post(path).json(&body), Forbidden).await?;
        }
    }
    refusal(
        post("/v1/sso/revoke").json(&json!({"name":"id/root"})),
        Forbidden,
    )
    .await?;
    refusal(
        post("/v1/sso/approve")
            .json(&json!({"name":"id/view","project_id":"prod-b","level":"product_admin"})),
        Forbidden,
    )
    .await?;
    for base in ["/v1/roles", "/auth/admin/presets"] {
        for path in [base.to_owned(), format!("{base}/viewer")] {
            response(get(&path), 200).await?;
            refusal(
                post(&path).json(
                    &json!({"slug":"custom","scope":"project","capabilities":["issues.read"]}),
                ),
                Forbidden,
            )
            .await?;
            refusal(
                s.http
                    .delete(format!("{}{path}", s.base))
                    .bearer_auth(&admin)
                    .json(&json!({"slug":"custom"})),
                Forbidden,
            )
            .await?;
        }
    }
    response(
        post("/v1/sso/revoke").json(&json!({"name":"id/view","project_id":"prod-a"})),
        200,
    )
    .await?;
    refusal(s.get(KEYS).bearer_auth(&member), NotFound).await?;
    refusal(
        s.post("/auth/invites/revoke")
            .bearer_auth(&member)
            .json(&json!({"jti":"missing"})),
        Forbidden,
    )
    .await?;
    for path in [
        "/v1/sso/identities",
        "/v1/sso/invites",
        "/v1/roles",
        "/v1/roles/viewer",
    ] {
        refusal(s.get(path).bearer_auth(&member), Forbidden).await?;
    }
    assert!(sso.admin.principal(&s.root).await?.is_superadmin());
    s.shutdown().await
}

#[tokio::test]
async fn global_admin_can_delegate_only_held_invite_grants() -> Test {
    let (s, admin, _) = Server::with_admin().await?;
    let post = |path: &str| s.post(path).bearer_auth(&admin);
    response(post(PRODUCTS).json(&json!({"product_id":"prod-a"})), 201).await?;
    let invites = "/v1/sso/invites";
    for body in [
        json!({"project_id":"prod-a","level":"viewer","role":"superadmin"}),
        json!({"project_id":"prod-b","level":"product_admin"}),
    ] {
        refusal(post(invites).json(&body), CoreError::Forbidden).await?;
    }
    for revoke in ["/v1/sso/invites/revoke", "/auth/invites/revoke"] {
        let draft = response(
            post(invites).json(&json!({"project_id":"prod-a","level":"viewer"})),
            200,
        )
        .await?;
        let jti = string(&draft, "jti")?;
        assert_eq!(draft["status"], "draft");
        let list = || {
            s.get("/v1/sso/invites?project_id=prod-a")
                .bearer_auth(&admin)
        };
        for status in ["draft", "revoked"] {
            if status == "revoked" {
                response(post(revoke).json(&json!({"jti":jti})), 200).await?;
            }
            let body = response(list(), 200).await?;
            assert!(
                body["invites"]
                    .as_array()
                    .ok_or("invites")?
                    .iter()
                    .any(|e| e["jti"] == jti && e["status"] == status)
            );
        }
    }
    s.shutdown().await
}

#[tokio::test]
async fn creator_retries_reconcile_pending_without_restoring_revoked_or_reduced_grants() -> Test {
    const RECEIPTS: &str = "traceloom_creator_grants_v1";
    let (s, admin, _) = Server::with_admin().await?;
    let sso = SsoState::from_ref(&s.state);
    let actor = sso.admin.principal(&admin).await?.actor_id;
    let data = config(&s.dir)?.data_dir;
    let db = rusqlite::Connection::open(data.join("traceloom.db"))?;
    let root = sso.admin.principal(&s.root).await?;
    let provenance: (String, bool) = db.query_row(
        "SELECT created_by_sub,creator_grant_pending FROM products WHERE product_id='prod-b'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(provenance, (root.actor_id, false));
    let create = || {
        s.post(PRODUCTS)
            .bearer_auth(&admin)
            .json(&json!({"product_id":"prod-a","display_name":"Retry"}))
    };
    // Interrupt before the SSO commit. A malformed journal must fail closed.
    s.state
        .store()
        .begin_admin_product_create("prod-a", "Original", 1, &actor)
        .await?;
    sso.sdk
        .store()
        .mutate(|st| {
            st.system_state.insert(RECEIPTS.into(), Value::Null);
            Ok(())
        })
        .await?;
    refusal(create(), CoreError::Overloaded).await?;
    assert!(sso.admin.principal(&admin).await?.scopes.is_empty());
    sso.sdk
        .store()
        .mutate(|st| {
            st.system_state.remove(RECEIPTS);
            Ok(())
        })
        .await?;
    let granted = response(create(), 201).await?;
    assert_eq!(granted["display_name"], "Original");
    assert_eq!(granted["created_at"], 1);
    let reopened = seallink_sdk::Store::open_async(&data.join("seallink-auth")).await?;
    let (receipt, scopes) = reopened
        .try_read(|st| {
            (
                st.system_state[RECEIPTS]["prod-a"].clone(),
                st.records[&actor].scopes.clone(),
            )
        })
        .await?;
    assert_eq!(receipt, true);
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].preset, "product_admin");
    response(s.get(KEYS).bearer_auth(&admin), 200).await?;

    for (path, input, denied) in [
        (
            "/v1/sso/approve",
            json!({"name":"id/triage","project_id":"prod-a","level":"viewer"}),
            CoreError::Forbidden,
        ),
        (
            "/v1/sso/revoke",
            json!({"name":"id/triage","project_id":"prod-a"}),
            CoreError::NotFound,
        ),
    ] {
        // Recreate the crash window after the SSO commit and before SQLite acknowledgement.
        assert_eq!(
            db.execute(
                "UPDATE products SET creator_grant_pending=1 WHERE product_id='prod-a'",
                []
            )?,
            1
        );
        response(s.as_root(path).json(&input), 200).await?;
        let before = sso.admin.principal(&admin).await?.scopes;
        assert_eq!(response(create(), 201).await?, granted);
        assert_eq!(sso.admin.principal(&admin).await?.scopes, before);
        refusal(s.get(KEYS).bearer_auth(&admin), denied).await?;
        refusal(create(), CoreError::ProductExists).await?;
        let pending: bool = db.query_row(
            "SELECT creator_grant_pending FROM products WHERE product_id='prod-a'",
            [],
            |r| r.get(0),
        )?;
        assert!(!pending);
    }
    drop(db);
    s.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creator_losing_admin_during_body_read_cannot_receive_a_grant() -> Test {
    use axum::body::{Body, Bytes, to_bytes};
    use http_body_util::{BodyExt, Full};
    use tower::ServiceExt;

    let (s, admin, _) = Server::with_admin().await?;
    let sso = SsoState::from_ref(&s.state);
    let actor = sso.admin.principal(&admin).await?.actor_id;
    let (entered, ready) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let mut entered = Some(entered);
    // The handler authenticates and checks products.create before polling the body.
    let body =
        Full::new(Bytes::from_static(br#"{"product_id":"prod-a"}"#)).map_frame(move |frame| {
            if let Some(start) = entered.take() {
                let _ = start.send(());
                let _ = tokio::task::block_in_place(|| resume.recv_timeout(Duration::from_secs(4)));
            }
            frame
        });
    let request = http::Request::post(PRODUCTS)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {admin}"))
        .body(Body::new(body))?;
    let pending = tokio::spawn(router(s.state.clone()).oneshot(request));
    tokio::time::timeout(Duration::from_secs(3), ready).await??;
    sso.sdk
        .store()
        .mutate(|st| {
            let record = st
                .records
                .get_mut(&actor)
                .ok_or_else(|| SdkError::not_found("admin"))?;
            record.role = "user".into();
            Ok(())
        })
        .await?;
    release.send(())?;
    let (parts, body) = pending.await??.into_parts();
    check_refusal(
        parts.status,
        &parts.headers,
        &to_bytes(body, 4096).await?,
        CoreError::Forbidden,
    )?;
    assert!(s.state.store().product_exists_active("prod-a").await?);
    assert!(
        sso.sdk
            .store()
            .try_read(|st| st.records[&actor].scopes.is_empty()
                && !st.system_state.contains_key("traceloom_creator_grants_v1"))
            .await?
    );
    s.shutdown().await
}

#[tokio::test]
async fn lifecycle_capabilities_alone_do_not_make_a_global_admin() -> Test {
    let (s, _, user) = Server::start(2000, 32 << 20).await?;
    response(
        s.as_root("/v1/roles").json(&json!({
            "slug":"onboarding","scope":"global","capabilities":["products.read","products.create"]
        })),
        200,
    )
    .await?;
    response(
        s.as_root("/v1/sso/approve")
            .json(&json!({"name":"id/view","role":"onboarding"})),
        200,
    )
    .await?;
    let sso = SsoState::from_ref(&s.state);
    let principal = sso.admin.principal(&user).await?;
    for cap in ["products.read", "products.create"] {
        assert!(sso.admin.roles().try_has_capability(&principal, cap, "")?);
    }
    refusal(s.get(PRODUCTS).bearer_auth(&user), CoreError::Forbidden).await?;
    refusal(
        s.post(PRODUCTS)
            .bearer_auth(&user)
            .json(&json!({"product_id":"prod-c"})),
        CoreError::Forbidden,
    )
    .await?;
    refusal(s.get(KEYS).bearer_auth(&user), CoreError::NotFound).await?;
    s.shutdown().await
}

#[tokio::test]
async fn paired_sqlite_and_seallink_backup_restore_drill() -> Test {
    use CoreError::{Forbidden, NotFound, ProductExists};
    let (s, admin, _) = Server::with_admin().await?;
    let post = |path: &str| s.post(path).bearer_auth(&admin);
    response(
        post(PRODUCTS).json(&json!({"product_id":"prod-a","display_name":"Alpha Restored"})),
        201,
    )
    .await?;
    let key = response(post(KEYS).json(&json!({"env":"prod"})), 201).await?;
    let secret = string(&key, "plaintext_key")?;
    let evt = |id: &str, ts: u64| {
        json!({
            "schema":"traceloom-envelope/v1","event_id":id,"timestamp_ns":ts,
            "service":"api","level":"error","error_type":"DrillErr","message":"restore check"
        })
    };
    response(s.post(INGEST).bearer_auth(secret).json(&evt("e1", 10)), 202).await?;
    let q = response(
        post("/v1/products/prod-a/query").json(&json!({"dsl":"issues() take 5"})),
        200,
    )
    .await?;
    let issue_id = q["data"][0]["issue_id"]
        .as_str()
        .ok_or("issue_id")?
        .to_owned();
    let version = q["data"][0]["issue_version"].as_u64().ok_or("version")?;
    response(
        post("/v1/products/prod-a/mutate")
            .json(&json!({"dsl": format!("resolve(issue_id=\"{issue_id}\", expected_version={version})")})),
        200,
    )
    .await?;
    response(s.post(INGEST).bearer_auth(secret).json(&evt("e2", 20)), 202).await?;

    // Also seed two pending-creator products before backup so restore exercises BOTH
    // receipt-present (do not re-grant) and receipt-absent (grant on replay) reconciliation!
    let src_sso = SsoState::from_ref(&s.state);
    let actor = src_sso.admin.principal(&admin).await?.actor_id;
    s.state
        .store()
        .begin_admin_product_create("prod-pending", "Pending Restored", 100, &actor)
        .await?;
    s.state
        .store()
        .begin_admin_product_create(
            "prod-revoked-pending",
            "Revoked Pending Restored",
            101,
            &actor,
        )
        .await?;
    src_sso
        .sdk
        .store()
        .mutate(|st| {
            let receipts = st
                .system_state
                .entry("traceloom_creator_grants_v1".into())
                .or_insert_with(|| json!({}));
            if let Some(map) = receipts.as_object_mut() {
                map.insert("prod-revoked-pending".into(), Value::Bool(true));
            }
            Ok(())
        })
        .await?;

    // Preserve paths before cleanly stopping the source instance.
    let root_token = s.root.clone();
    let src_root = s.dir.path().canonicalize()?;
    let src_collector = src_root.join("collector");
    let src_ids = src_root.join("identities.json");
    let _ = s.stop.send(());
    s.task.await??;
    s.state.store().shutdown().await?;

    // Restore BOTH SQLite database and SealLink identity store into an isolated 0700 directory.
    let dst = tempfile::tempdir()?;
    let dst_root = dst.path().canonicalize()?;
    let dst_collector = dst_root.join("collector");
    let dst_auth = dst_collector.join("seallink-auth");
    fs::create_dir(&dst_collector)?;
    fs::set_permissions(&dst_collector, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(&dst_auth)?;
    fs::set_permissions(&dst_auth, fs::Permissions::from_mode(0o700))?;
    fs::copy(&src_ids, dst_root.join("identities.json"))?;
    for file in ["traceloom.db", "traceloom.db-wal", "traceloom.db-shm"] {
        let from = src_collector.join(file);
        if from.exists() {
            let to = dst_collector.join(file);
            fs::copy(&from, &to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode(0o600))?;
        }
    }
    for entry in fs::read_dir(src_collector.join("seallink-auth"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let to = dst_auth.join(entry.file_name());
            fs::copy(entry.path(), &to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode(0o600))?;
        }
    }
    drop(s.dir);

    // Boot a fresh Server against the restored paired state.
    let mut cfg = config(&dst)?;
    cfg.rate_events_per_sec = 2000;
    cfg.rate_bytes_per_sec = 32 << 20;
    let state = AppState::open(&cfg).await?;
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
    let restored = Server {
        state,
        ingest_status: Arc::new(AtomicU16::new(0)),
        base,
        http: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?,
        root: root_token,
        stop,
        task,
        dir: dst,
    };

    // Directly assert restored receipt and exact product_admin preset in seallink-auth store.
    let dst_sso = SsoState::from_ref(&restored.state);
    let (has_receipt_a, has_receipt_revoked, has_product_admin_a) = dst_sso
        .sdk
        .store()
        .try_read(|st| {
            let receipts = st
                .system_state
                .get("traceloom_creator_grants_v1")
                .and_then(Value::as_object);
            let ra = receipts.and_then(|m| m.get("prod-a")) == Some(&Value::Bool(true));
            let rr =
                receipts.and_then(|m| m.get("prod-revoked-pending")) == Some(&Value::Bool(true));
            let pa = st.records.get(&actor).is_some_and(|rec| {
                rec.scopes.iter().any(|sc| {
                    sc.project_id == "prod-a" && sc.preset == "product_admin" && sc.level == "admin"
                })
            });
            (ra, rr, pa)
        })
        .await?;
    assert!(has_receipt_a, "restored creator receipt missing for prod-a");
    assert!(
        has_receipt_revoked,
        "restored creator receipt missing for prod-revoked-pending"
    );
    assert!(
        has_product_admin_a,
        "restored product_admin preset missing for prod-a"
    );

    // Restored admin retains product_admin on prod-a, regressed issue survives, archive still 403, prod-b still 404.
    let overview = response(restored.get("/v1/ui/overview").bearer_auth(&admin), 200).await?;
    assert_eq!(overview["total_authorized"], 1);
    assert_eq!(overview["products"][0]["product_id"], "prod-a");
    assert_eq!(overview["products"][0]["regressed_count"], 1);
    refusal(
        restored
            .post(&format!("{PRODUCTS}/prod-a/archive"))
            .bearer_auth(&admin)
            .json(&json!({})),
        Forbidden,
    )
    .await?;
    refusal(
        restored.get("/v1/products/prod-b/keys").bearer_auth(&admin),
        NotFound,
    )
    .await?;

    // Exercise pending reconciliation against restored state:
    // 1) prod-revoked-pending has creator_grant_pending=1 AND a restored receipt -> clears pending WITHOUT re-granting!
    response(
        restored
            .post(PRODUCTS)
            .bearer_auth(&admin)
            .json(&json!({"product_id":"prod-revoked-pending"})),
        201,
    )
    .await?;
    refusal(
        restored
            .get("/v1/products/prod-revoked-pending/keys")
            .bearer_auth(&admin),
        NotFound,
    )
    .await?;
    refusal(
        restored
            .post(PRODUCTS)
            .bearer_auth(&admin)
            .json(&json!({"product_id":"prod-revoked-pending"})),
        ProductExists,
    )
    .await?;

    // 2) prod-pending has creator_grant_pending=1 and NO receipt -> replay reconciles & grants product_admin!
    response(
        restored
            .post(PRODUCTS)
            .bearer_auth(&admin)
            .json(&json!({"product_id":"prod-pending"})),
        201,
    )
    .await?;
    response(
        restored
            .get("/v1/products/prod-pending/keys")
            .bearer_auth(&admin),
        200,
    )
    .await?;

    restored.shutdown().await
}
