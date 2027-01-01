#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    fs,
    io::{BufRead, BufReader},
    net::SocketAddr,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering::SeqCst},
    },
    time::Duration,
};

use axum::{Router, body::Bytes};
use clap::Parser;
use http::{HeaderMap, Method, StatusCode, Uri, header};
use reqwest::{Client, RequestBuilder};
use rusqlite::{Connection, OpenFlags};
use seallink_sdk::{
    SdkError, SigAlg, SigningKey,
    model::ApproveInput,
    seallink_wire::schema::{AuthChallengePayload, ChallengeResponse},
    sso::sign_auth_challenge,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle, time::timeout};
use traceloom_core::{CoreError, webhook::compute_notification_id_v1};
use traceloom_server::{
    AppState, ServerConfig, StartupError, WebhookWorker, guarded_listener, router,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const WEBHOOK: &str = "/v1/products/demo/webhook";
const WAIT: Duration = Duration::from_secs(15);

struct Fixture {
    _dir: TempDir,
    args: Vec<String>,
    keys: Vec<(&'static str, SigningKey)>,
    db: PathBuf,
}

impl Fixture {
    fn new(allow_loopback: bool, names: &[&'static str]) -> Test<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let data = root.join("collector");
        let file = root.join("identities.json");
        let mut identities = Vec::new();
        let mut keys = Vec::new();
        for &name in names {
            let key = SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?;
            identities.push(json!({
                "name":name, "alg":"ed25519", "public_key_hex":key.public_key_hex()
            }));
            keys.push((name, key));
        }
        fs::write(
            &file,
            serde_json::to_vec(&json!({"identities":identities}))?,
        )?;
        let mut args = vec![
            "traceloom-server".into(),
            "--listen=127.0.0.1:0".into(),
            format!("--data-dir={}", data.display()),
            format!("--seallink-genesis={}", "ab".repeat(32)),
            "--bootstrap-admin=id/root".into(),
            format!("--loopback-static-identities-file={}", file.display()),
            "--min-free-disk-mb=0".into(),
        ];
        if allow_loopback {
            args.push("--allow-loopback-webhook-http".into());
        }
        Ok(Self {
            _dir: dir,
            args,
            keys,
            db: data.join("traceloom.db"),
        })
    }

    async fn start(&self) -> Test<Running> {
        let cfg = ServerConfig::try_parse_from(&self.args)?;
        let state = AppState::open(&cfg).await?;
        let listener = TcpListener::bind(cfg.listen).await?;
        let api = Api::new(listener.local_addr()?)?;
        let worker = state.start_webhook_worker();
        let app = router(state.clone());
        let task = tokio::spawn(async move { axum::serve(guarded_listener(listener), app).await });
        Ok(Running {
            api,
            state,
            worker,
            task,
        })
    }
}

struct Running {
    api: Api,
    state: AppState,
    worker: WebhookWorker,
    task: JoinHandle<std::io::Result<()>>,
}

impl Running {
    async fn shutdown(self) -> Test {
        self.task.abort();
        self.worker.shutdown().await?;
        self.state.store().shutdown().await?;
        Ok(())
    }
}

struct Api {
    base: String,
    client: Client,
}

async fn response(req: RequestBuilder, status: u16) -> Test<Value> {
    let resp = req.send().await?;
    assert_eq!(resp.status().as_u16(), status);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    Ok(resp.json().await?)
}

async fn refusal(req: RequestBuilder, error: CoreError) -> Test {
    let resp = req.send().await?;
    assert_eq!(resp.status().as_u16(), error.http_status());
    let headers = resp.headers().clone();
    assert_eq!(headers[header::CONTENT_TYPE], "application/problem+json");
    let actual: Value = resp.json().await?;
    assert_eq!(
        actual,
        json!({
            "type":"about:blank",
            "title":StatusCode::from_u16(error.http_status())?.canonical_reason(),
            "code":error.error_code(), "status":error.http_status(), "detail":error.safe_message(),
            "trace_id":headers["x-trace-id"].to_str()?,
            "request_id":headers["x-request-id"].to_str()?
        })
    );
    Ok(())
}

fn field<'a>(value: &'a Value, name: &str) -> Test<&'a str> {
    value[name].as_str().ok_or_else(|| "missing field".into())
}

fn policy(url: &str) -> Value {
    json!({"enabled":true,"url":url,"cooldown_secs":0,"max_per_hour":60})
}

impl Api {
    fn new(addr: SocketAddr) -> Test<Self> {
        Ok(Self {
            base: format!("http://{addr}"),
            client: Client::builder().no_proxy().timeout(WAIT).build()?,
        })
    }

    fn request(&self, method: Method, path: &str, token: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token)
    }

    async fn login(&self, (name, key): &(&str, SigningKey)) -> Test<String> {
        let draft: ChallengeResponse = serde_json::from_value(
            response(
                self.client
                    .post(format!("{}/auth/challenge", self.base))
                    .json(&json!({"audience":"traceloom"})),
                200,
            )
            .await?,
        )?;
        let signed = sign_auth_challenge(
            key,
            AuthChallengePayload {
                type_: String::new(),
                network: draft.network,
                genesis: draft.genesis,
                service_id: draft.service_id,
                audience: draft.audience,
                channel_binding: draft.channel_binding,
                name: Some((*name).into()),
                nonce: draft.nonce,
                issued_at: draft.issued_at.try_into()?,
                expires_at: draft.expires_at.try_into()?,
                auth_alg: key.alg().as_str().into(),
                auth_pubkey: key.public_key_hex(),
            },
        )?;
        let login = response(
            self.client
                .post(format!("{}/auth/verify", self.base))
                .header(header::CONTENT_TYPE, "application/json")
                .body(signed),
            200,
        )
        .await?;
        Ok(field(&login, "token")?.to_owned())
    }

    async fn setup(&self, fixture: &Fixture) -> Test<(String, String)> {
        let root = self.login(&fixture.keys[0]).await?;
        for id in ["demo", "other"] {
            response(
                self.request(Method::POST, "/v1/admin/products", &root)
                    .json(&json!({"product_id":id})),
                201,
            )
            .await?;
        }
        let key = response(
            self.request(Method::POST, "/v1/products/demo/keys", &root)
                .json(&json!({"env":"prod"})),
            201,
        )
        .await?;
        Ok((root, field(&key, "plaintext_key")?.to_owned()))
    }

    async fn configure(&self, token: &str, url: &str) -> Test {
        let body = policy(url);
        let actual = response(self.request(Method::PUT, WEBHOOK, token).json(&body), 200).await?;
        assert_eq!(actual, body);
        Ok(())
    }

    async fn ingest(&self, key: &str, id: &str, kind: &str) -> Test<Value> {
        let event = json!({
            "schema":"traceloom-envelope/v1", "event_id":id, "timestamp_ns":10,
            "service":"gateway", "error_type":kind, "level":"error", "release_sha":"abcdef",
            "message":"private-message tlk_fixture",
            "frames":[{"module":"app","function":"private-frame","path":"src/private.rs"}],
            "tags":{"note":"private-tag"}, "debug_meta":{"note":"private-meta"},
            "breadcrumbs":[{
                "timestamp_ns":1,"category":"test","level":"info","message":"private-crumb"
            }]
        });
        response(
            self.request(Method::POST, "/v1/ingest/envelope", key)
                .json(&event),
            202,
        )
        .await
    }
}

#[tokio::test]
async fn webhook_loopback_override_requires_a_loopback_listener() -> Test {
    let fixture = Fixture::new(true, &[])?;
    let mut cfg = ServerConfig::try_parse_from(&fixture.args)?;
    cfg.listen = "0.0.0.0:8080".parse()?;
    cfg.loopback_static_identities_file = None;
    assert!(matches!(
        AppState::open(&cfg).await,
        Err(StartupError::LoopbackOnly)
    ));
    assert!(!fixture.db.exists());
    Ok(())
}

#[tokio::test]
async fn live_roles_closed_body_and_configuration_refusals() -> Test {
    use CoreError::*;
    let fixture = Fixture::new(false, &["id/root", "id/view", "id/triage", "id/manage"])?;
    let running = fixture.start().await?;
    let api = &running.api;
    let (root, key) = api.setup(&fixture).await?;
    let disabled = json!({"enabled":false});
    assert_eq!(
        response(api.request(Method::GET, WEBHOOK, &root), 200).await?,
        disabled
    );
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        refusal(api.request(method, WEBHOOK, &key), Unauthorized).await?;
    }
    let presets = ["viewer", "triager", "product_admin"];
    for (identity, preset) in fixture.keys.iter().skip(1).zip(presets) {
        let token = api.login(identity).await?;
        let grant = ApproveInput {
            name: identity.0.into(),
            project_id: "demo".into(),
            level: preset.into(),
            ..ApproveInput::default()
        };
        let approved = api
            .request(Method::POST, "/v1/sso/approve", &root)
            .json(&grant)
            .send()
            .await?;
        assert_eq!(approved.status(), StatusCode::OK);
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            for id in ["other", "absent"] {
                let path = format!("/v1/products/{id}/webhook");
                refusal(api.request(method.clone(), &path, &token), NotFound).await?;
            }
            if preset != "product_admin" {
                refusal(api.request(method, WEBHOOK, &token), Forbidden).await?;
            }
        }
        if preset == "product_admin" {
            let url = "https://hooks.example.test/a";
            api.configure(&token, url).await?;
            assert_eq!(
                response(api.request(Method::GET, WEBHOOK, &token), 200).await?,
                policy(url)
            );
            assert_eq!(
                response(api.request(Method::DELETE, WEBHOOK, &token), 200).await?,
                disabled
            );
        }
    }
    let put = || api.request(Method::PUT, WEBHOOK, &root);
    let mut bad = policy("https://hooks.example.test");
    bad["extra"] = json!(true);
    refusal(put().json(&bad), UnknownField).await?;
    for url in [
        "http://hooks.example.test",
        "http://127.0.0.1",
        "https://localhost",
        "https://[::1]",
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://[::ffff:169.254.169.254]",
        "https://user@hooks.example.test",
        "https://hooks.example.test/path#fragment",
    ] {
        refusal(put().json(&policy(url)), ValidationFailed).await?;
    }
    api.configure(&root, "https://hooks.example.test").await?;
    assert_eq!(
        response(api.request(Method::DELETE, WEBHOOK, &root), 200).await?,
        disabled
    );
    running.shutdown().await
}

struct Post {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Bytes,
    status: u16,
}

struct Receiver {
    url: String,
    status: Arc<AtomicU16>,
    requests: mpsc::UnboundedReceiver<Post>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Receiver {
    async fn start(status: u16) -> Test<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/notify", listener.local_addr()?);
        let status = Arc::new(AtomicU16::new(status));
        let reply = status.clone();
        let (send, requests) = mpsc::unbounded_channel();
        // Capture every method and path, including a followed redirect.
        let app = Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                let status = reply.load(SeqCst);
                let _ = send.send(Post {
                    method,
                    path: uri.path().to_owned(),
                    headers,
                    body,
                    status,
                });
                async move {
                    (
                        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                        [(header::LOCATION, "/must-never-follow")],
                        vec![b'x'; 8192],
                    )
                }
            },
        );
        let task = tokio::spawn(async move { axum::serve(guarded_listener(listener), app).await });
        Ok(Self {
            url,
            status,
            requests,
            task,
        })
    }

    async fn receive(&mut self, status: u16) -> Test<Value> {
        let post = timeout(WAIT, self.requests.recv())
            .await?
            .ok_or("receiver closed")?;
        assert_eq!(post.method, Method::POST);
        assert_eq!(post.path, "/notify");
        assert_eq!(post.status, status);
        assert_eq!(post.headers[header::USER_AGENT], "traceloom-webhook/0.1");
        assert_eq!(post.headers[header::CONTENT_TYPE], "application/json");
        assert!(!post.headers.contains_key(header::AUTHORIZATION));
        assert!(!post.headers.contains_key("x-traceloom-key"));
        let text = std::str::from_utf8(&post.body)?;
        for forbidden in [
            "private-",
            "message",
            "frames",
            "tags",
            "debug_meta",
            "tlk_",
        ] {
            assert!(!text.contains(forbidden));
        }
        Ok(serde_json::from_slice(&post.body)?)
    }

    async fn quiet(&mut self) {
        assert!(
            timeout(Duration::from_millis(1250), self.requests.recv())
                .await
                .is_err()
        );
    }
}

// Observe the writer's commit before killing the child. Receiving a POST
// alone does not tell us whether SQLite has recorded the status yet.
async fn receipt(db: &Path, id: &str, status: &str, attempts: u32) -> Test {
    let db = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    timeout(WAIT, async {
        loop {
            tick.tick().await;
            let found: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM notification_outbox
                 WHERE product_id='demo' AND notification_id=?1 AND status=?2 AND attempts=?3)",
                rusqlite::params![id, status, attempts],
                |row| row.get(0),
            )?;
            if found {
                return Ok::<_, rusqlite::Error>(());
            }
        }
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn retry_preserves_closed_payload_and_only_regression_sends_again() -> Test {
    let fixture = Fixture::new(true, &["id/root"])?;
    let running = fixture.start().await?;
    let api = &running.api;
    let (root, key) = api.setup(&fixture).await?;
    let mut receiver = Receiver::start(503).await?;
    api.configure(&root, &receiver.url).await?;
    let first = api.ingest(&key, "first", "Timeout").await?;
    let id = field(&first, "issue_id")?;
    let nid = compute_notification_id_v1("demo", id, 1);
    let payload = receiver.receive(503).await?;
    receiver.status.store(200, SeqCst);
    assert_eq!(
        payload,
        json!({
            "notification_id":nid, "product":"demo", "env":"prod", "issue_key":id,
            "state":"open", "error_type":"Timeout", "release_sha":"abcdef",
            "issue_url":format!("/ui?product=demo&issue={id}")
        })
    );
    assert_eq!(receiver.receive(200).await?, payload);
    receipt(&fixture.db, &nid, "delivered", 1).await?;
    let duplicate = api.ingest(&key, "first", "Timeout").await?;
    assert_eq!(duplicate["deduplicated"], true);
    let again = api.ingest(&key, "second", "Timeout").await?;
    assert_eq!(again["issue_version"], 2);
    let resolved = response(
        api.request(Method::POST, "/v1/products/demo/mutate", &root)
            .json(&json!({"dsl":format!("resolve(issue_id={id}, expected_version=2)")})),
        200,
    )
    .await?;
    let gen_after_resolve = resolved["issue"]["transition_gen"]
        .as_u64()
        .ok_or("generation")?;
    let regression = api.ingest(&key, "third", "Timeout").await?;
    assert_eq!(regression["issue_state"], "regressed");
    let mut expected = payload;
    let next_id = compute_notification_id_v1("demo", id, gen_after_resolve + 1);
    expected["state"] = json!("regressed");
    expected["notification_id"] = json!(next_id);
    assert_eq!(receiver.receive(200).await?, expected);
    receipt(&fixture.db, &next_id, "delivered", 0).await?;
    receiver.quiet().await;
    assert_eq!(running.state.store().metrics().outbox_delivered_total, 2);
    running.shutdown().await
}

#[tokio::test]
async fn permanent_failure_and_redirect_are_terminal() -> Test {
    let fixture = Fixture::new(true, &["id/root"])?;
    let running = fixture.start().await?;
    let api = &running.api;
    let (root, key) = api.setup(&fixture).await?;
    let mut receiver = Receiver::start(302).await?;
    api.configure(&root, &receiver.url).await?;
    for (kind, code) in [("Redirect", 302), ("Permanent", 400)] {
        receiver.status.store(code, SeqCst);
        api.ingest(&key, kind, kind).await?;
        let post = receiver.receive(code).await?;
        receipt(&fixture.db, field(&post, "notification_id")?, "dropped", 0).await?;
    }
    receiver.quiet().await;
    assert_eq!(running.state.store().metrics().outbox_dropped_total, 2);
    running.shutdown().await
}

#[tokio::test]
async fn chunked_response_stops_at_four_kib_before_eof() -> Test {
    let fixture = Fixture::new(true, &["id/root"])?;
    let running = fixture.start().await?;
    let api = &running.api;
    let (root, key) = api.setup(&fixture).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/notify", listener.local_addr()?);
    api.configure(&root, &url).await?;
    let event = api.ingest(&key, "chunked", "Timeout").await?;
    let id = compute_notification_id_v1("demo", field(&event, "issue_id")?, 1);
    let (socket, _) = timeout(WAIT, listener.accept()).await??;
    timeout(WAIT, socket.readable()).await??;
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n".to_vec();
    response.extend([b'x'; 4096]);
    response.extend_from_slice(b"\r\n1000\r\n");
    // Declare another chunk, then withhold it past the assertion. An unbounded
    // reader could only finish at the five-second request timeout.
    timeout(Duration::from_secs(3), async {
        let mut bytes = response.as_slice();
        while !bytes.is_empty() {
            socket.writable().await?;
            match socket.try_write(bytes) {
                Ok(0) => return Err("receiver closed".into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            }
        }
        receipt(&fixture.db, &id, "delivered", 0).await
    })
    .await??;
    drop(socket);
    running.shutdown().await
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Process {
    async fn start(fixture: &Fixture) -> Test<(Self, Api)> {
        let mut process = Self(
            Command::new(env!("CARGO_BIN_EXE_traceloom-server"))
                .env_clear()
                .args(&fixture.args[1..])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let stderr = process.0.stderr.take().ok_or("missing child stderr")?;
        let announcement = tokio::task::spawn_blocking(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            let addr = line
                .trim()
                .strip_prefix("TraceLoom listening on ")
                .and_then(|value| value.parse::<SocketAddr>().ok())
                .ok_or_else(|| std::io::Error::other("server did not announce listener"))?;
            Ok::<_, std::io::Error>((addr, reader.into_inner()))
        });
        let (addr, stderr) = timeout(WAIT, announcement).await???;
        process.0.stderr = Some(stderr);
        let api = Api::new(addr)?;
        let health = api
            .client
            .get(format!("{}/healthz", api.base))
            .send()
            .await?;
        assert_eq!(health.status(), StatusCode::OK);
        Ok((process, api))
    }

    fn sigkill(mut self) -> Test {
        self.0.kill()?;
        assert_eq!(self.0.wait()?.signal(), Some(9));
        Ok(())
    }
}

#[tokio::test]
async fn sigkill_resumes_pending_but_never_replays_a_committed_delivery() -> Test {
    let fixture = Fixture::new(true, &["id/root"])?;
    let mut receiver = Receiver::start(503).await?;
    let (first, api) = Process::start(&fixture).await?;
    let (root, key) = api.setup(&fixture).await?;
    api.configure(&root, &receiver.url).await?;
    let accepted = api.ingest(&key, "recover", "Timeout").await?;
    let expected = compute_notification_id_v1("demo", field(&accepted, "issue_id")?, 1);
    let failed = receiver.receive(503).await?;
    assert_eq!(field(&failed, "notification_id")?, expected);
    receipt(&fixture.db, &expected, "pending", 1).await?;
    first.sigkill()?;

    receiver.status.store(200, SeqCst);
    let (second, _) = Process::start(&fixture).await?;
    let delivered = receiver.receive(200).await?;
    assert_eq!(delivered, failed);
    receipt(&fixture.db, &expected, "delivered", 1).await?;
    second.sigkill()?;

    let (third, _) = Process::start(&fixture).await?;
    receiver.quiet().await;
    receipt(&fixture.db, &expected, "delivered", 1).await?;
    third.sigkill()
}
