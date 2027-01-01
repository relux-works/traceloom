#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Output, Stdio},
    time::{Duration, Instant},
};

use seallink_sdk::{Clock, SigAlg, SigningKey, SystemClock, cli_auth::MAX_LOCAL_KEY_FILE_BYTES};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SESSION: &str = concat!("slsso_", "canary-session");
const INVITE: &str = "signed-invite-fixture";
const NAME: &str = "id/agent";

fn vectors(group: &str) -> TestResult<Vec<Value>> {
    let mut suite: Value = serde_json::from_str(include_str!(
        "../../../vectors/conf-008-cli-attach-provider.json"
    ))?;
    assert_eq!(suite["suite_id"], "CONF-008");
    assert_eq!(suite["spec_ref"], "SPEC-008");
    let Some(Value::Array(cases)) = suite.get_mut(group).map(Value::take) else {
        return Err("missing vector group".into());
    };
    assert!(!cases.is_empty());
    Ok(cases)
}

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_traceloom"));
    cmd.env_clear()
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

struct Request {
    route: String,
    host: String,
    authorization: Option<String>,
    content_type: Option<String>,
    connection: Option<String>,
    body: Value,
    received: Instant,
}

async fn capture(socket: &mut TcpStream) -> TestResult<Request> {
    let received = Instant::now();
    let mut reader = BufReader::new(socket);
    let mut route = String::new();
    reader.read_line(&mut route).await?;
    let mut host = String::new();
    let mut authorization = None;
    let mut content_type = None;
    let mut connection = None;
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        if line == "\r\n" {
            break;
        }
        let (key, value) = line.split_once(':').ok_or("malformed HTTP header")?;
        let value = value.trim();
        match key.to_ascii_lowercase().as_str() {
            "host" => host = value.into(),
            "authorization" => authorization = Some(value.into()),
            "content-type" => content_type = Some(value.into()),
            "connection" => connection = Some(value.into()),
            "content-length" => length = value.parse::<usize>()?,
            _ => (),
        }
    }
    assert!(length <= 256 * 1024);
    let body = if length == 0 {
        Value::Null
    } else {
        let mut raw = vec![0; length];
        reader.read_exact(&mut raw).await?;
        serde_json::from_slice(&raw)?
    };
    Ok(Request {
        route: route.trim_end().into(),
        host,
        authorization,
        content_type,
        connection,
        body,
        received,
    })
}

enum Reply {
    Http(u16, String),
    Hang,
}

fn ok(value: Value) -> Reply {
    Reply::Http(200, value.to_string())
}

// Serve requests in order, keeping hung sockets open until the CLI itself terminates.
// An unexpected extra request fails the case (including a forbidden signer fallback).
async fn invoke(
    cmd: &mut Command,
    input: &[u8],
    listener: &TcpListener,
    replies: Vec<Reply>,
) -> TestResult<(Output, Vec<Request>)> {
    timeout(Duration::from_secs(10), async {
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input).await?;
        }
        let output = child.wait_with_output();
        tokio::pin!(output);
        let mut requests = Vec::new();
        let mut replies = replies.into_iter();
        let mut held = Vec::new();
        loop {
            tokio::select! {
                result = &mut output => {
                    assert_eq!(replies.len(), 0, "missing HTTP requests");
                    return Ok((result?, requests));
                }
                accepted = listener.accept() => {
                    let (mut socket, _) = accepted?;
                    requests.push(capture(&mut socket).await?);
                    match replies.next().ok_or("unexpected HTTP request")? {
                        Reply::Hang => held.push(socket),
                        Reply::Http(status, body) => {
                            let reply = format!("HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                            socket.write_all(reply.as_bytes()).await?;
                        }
                    }
                }
            }
        }
    }).await?
}

async fn fixture() -> TestResult<(TcpListener, String)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    Ok((listener, url))
}

fn result_json(output: &Output, exit: i32) -> TestResult<Value> {
    assert_eq!(output.status.code(), Some(exit));
    for stream in [&output.stdout, &output.stderr] {
        let text = std::str::from_utf8(stream)?;
        assert!(!text.contains(SESSION) && !text.contains(INVITE) && !text.contains("canary"));
    }
    let (data, empty) = if exit == 0 {
        (&output.stdout, &output.stderr)
    } else {
        (&output.stderr, &output.stdout)
    };
    assert!(empty.is_empty());
    assert!(data.ends_with(b"\n"));
    Ok(serde_json::from_slice(data)?)
}

#[tokio::test]
async fn admin_sso_wire_and_dual_redaction() -> TestResult {
    for case in vectors("admin_sso_cases")? {
        let (listener, url) = fixture().await?;
        let mut cmd = cli();
        cmd.args(["--url", &url, "--token", SESSION]);
        if let Some(id) = case["global_product"].as_str() {
            cmd.args(["--product", id]);
        }
        cmd.args(["admin", "sso"])
            .args(case["args"].as_str().ok_or("args")?.split_whitespace());
        let route = case["route"].as_str().ok_or("route")?;
        let status = case["http"].as_u64().unwrap_or(200) as u16;
        let exit = case["exit"].as_i64().unwrap_or(0) as i32;
        let input = case["stdin"].as_str().unwrap_or_default();
        let echo = if input.is_empty() {
            SESSION.to_owned()
        } else {
            format!("{SESSION}/{INVITE}")
        };
        let rows = [
            json!({"name":NAME, "scopes":[{"project_id":"demo"}]}),
            json!({"name":"id/other", "scopes":[{"project_id":"demo"}]}),
            json!({"name":NAME, "scopes":[{"project_id":"elsewhere"}]}),
        ];
        let reply = if exit != 0 {
            json!({"error":{"code":echo,"message":echo}})
        } else if case["rows"].is_number() {
            json!({"identities":rows, "extra":echo})
        } else {
            json!({"nested":[{(echo.clone()):echo, "invite_token":"canary", "session_token":"canary"}]})
        };
        let (out, requests) = invoke(
            &mut cmd,
            input.as_bytes(),
            &listener,
            vec![Reply::Http(status, reply.to_string())],
        )
        .await?;
        let sent = requests.first().ok_or("missing request")?;
        assert_eq!(sent.route, format!("{route} HTTP/1.1"));
        assert_eq!(sent.authorization, Some(format!("Bearer {SESSION}")));
        assert_eq!(sent.body, case["body"]);
        assert_eq!(
            sent.content_type.as_deref(),
            (!sent.body.is_null()).then_some("application/json")
        );
        let result = result_json(&out, exit)?;
        if let Some(count) = case["rows"].as_u64() {
            assert_eq!(result, json!({"identities": &rows[..count as usize]}));
        } else if exit != 0 {
            assert_eq!(
                result,
                json!({"status":403,"code":"[REDACTED]/[REDACTED]","message":"[REDACTED]/[REDACTED]"})
            );
        } else {
            let redacted = if input.is_empty() {
                "[REDACTED]"
            } else {
                "[REDACTED]/[REDACTED]"
            };
            assert_eq!(
                result,
                json!({"nested":[{(redacted):redacted, "invite_token":"[REDACTED]", "session_token":"[REDACTED]"}]})
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn admin_refuses_invalid_requests_before_transport() -> TestResult {
    let (listener, url) = fixture().await?;
    for args in [
        "approve",
        "approve --name id/agent --sub sub_agent",
        "approve --name BAD",
        "approve --name id/agent --product demo",
        "approve --name id/agent --level viewer",
        "approve --name id/agent --product demo --level superadmin",
        "invite create --level admin",
        "invite create --level read --product demo --target BAD",
        "invite list --product BAD",
        "invite register",
        "invite list --invite-token-stdin",
        "grants --role viewer&other",
        "grants list --name BAD",
        "grants set --name id/agent --level viewer",
        "grants revoke --sub sub_agent",
        "revoke",
        "revoke --sub sub_",
        "revoke --jti BAD",
        "revoke --jti 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --product demo",
        "revoke --jti 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --name id/agent",
    ] {
        let mut cmd = cli();
        cmd.args(["--url", &url, "admin", "sso"])
            .args(args.split_whitespace())
            .env("TRACELOOM_TOKEN", SESSION);
        let (out, _) = invoke(&mut cmd, INVITE.as_bytes(), &listener, vec![]).await?;
        result_json(&out, 2)?;
    }
    Ok(())
}

#[tokio::test]
async fn register_stdin_limits_and_compact_output() -> TestResult {
    let (listener, url) = fixture().await?;
    for input in [
        " \n".into(),
        "x\u{1b}canary".into(),
        "x\ny".into(),
        "a".repeat(16385),
        "a".repeat(16384),
    ] {
        let mut cmd = cli();
        cmd.args([
            "--url",
            &url,
            "--format",
            "compact",
            "admin",
            "sso",
            "invite",
            "register",
            "--invite-token-stdin",
        ])
        .env("TRACELOOM_TOKEN", SESSION);
        let valid = input.len() == 16384;
        let replies = if valid {
            vec![ok(json!({"echo":[SESSION,input]}))]
        } else {
            vec![]
        };
        let (out, _) = invoke(&mut cmd, input.as_bytes(), &listener, replies).await?;
        let value = result_json(&out, if valid { 0 } else { 2 })?;
        if valid {
            assert_eq!(out.stdout, b"{\"echo\":[\"[REDACTED]\",\"[REDACTED]\"]}\n");
        } else {
            assert_eq!(value["code"], "INVALID_INVITE");
        }
    }
    Ok(())
}

fn chmod(path: &Path, mode: u32) -> TestResult {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn private_dir(path: &Path) -> TestResult {
    fs::create_dir(path)?;
    chmod(path, 0o700)
}

fn replace_with_link(path: &Path) -> TestResult {
    let real = path.with_extension("real");
    fs::rename(path, &real)?;
    symlink(real, path)?;
    Ok(())
}

fn native_fixture(case: &Value, home: &Path, cmd: &mut Command) -> TestResult {
    let source = case["source"].as_str().unwrap_or_default();
    let custom = matches!(source, "flag" | "env");
    let store = home.join(if custom { "custom" } else { ".seallink-sso" });
    let keys = store.join("keys");
    private_dir(&store)?;
    private_dir(&keys)?;
    let file = keys.join(format!("{}.json", hex::encode(NAME)));
    let mut entries = Vec::new();
    let default_keys = [json!("ed25519")];
    let algs = case["keys"]
        .as_array()
        .map_or(default_keys.as_slice(), Vec::as_slice);
    for (i, alg) in algs.iter().enumerate() {
        let alg = SigAlg::parse(alg.as_str().ok_or("alg")?).map_err(|_| "unsupported algorithm")?;
        let key = SigningKey::generate(alg).map_err(|_| "key generation")?;
        entries.push(json!({"label":format!("key-{i}"), "alg":alg.as_str(),
            "private_key_hex":key.secret_hex(), "public_key_hex":key.public_key_hex()}));
    }
    if source == "file" {
        let legacy = home.join("legacy.json");
        fs::write(
            &legacy,
            serde_json::to_vec(&json!({
                "alg":entries[0]["alg"], "private_key_hex":entries[0]["private_key_hex"]
            }))?,
        )?;
        chmod(&legacy, 0o600)?;
        cmd.arg("--key-file").arg(legacy);
    } else if source == "flag" {
        cmd.arg("--seallink-home").arg(&store);
    } else if source == "env" {
        cmd.env("SEALLINK_SSO_HOME", &store);
    }
    let mut document = json!({"name":NAME, "network":"regtest", "auth_keys":entries,
        "owner_privkey":"canary", "owner_pubkey":"unused", "pq_root":null, "seal_preimages":[]});
    let fault = case["fault"].as_str().unwrap_or_default();
    match fault {
        "name" => document["name"] = json!("id/other"),
        "network" => document["network"] = json!("main"),
        "public" => document["auth_keys"][0]["public_key_hex"] = json!("00"),
        _ => (),
    }
    let text = match fault {
        "duplicate" => document
            .to_string()
            .replace("[]", r#"[{"a":1,"\u0061":2}]"#),
        "malformed" => "{".to_owned(),
        "oversize" => " ".repeat(MAX_LOCAL_KEY_FILE_BYTES + 1),
        _ => document.to_string(),
    };
    fs::write(&file, text)?;
    chmod(&file, 0o600)?;
    match fault {
        "symlink" => replace_with_link(&file)?,
        "home-symlink" => replace_with_link(&store)?,
        "keys-symlink" => replace_with_link(&keys)?,
        "hardlink" => fs::hard_link(&file, keys.join("alias"))?,
        "0644" => chmod(&file, 0o644)?,
        "keys-0755" => chmod(&keys, 0o755)?,
        "home-0755" => chmod(&store, 0o755)?,
        "missing" => fs::remove_file(&file)?,
        "no-home" => fs::remove_dir_all(&store)?,
        "no-keys" => fs::remove_dir_all(&keys)?,
        _ => (),
    }
    if let Some(args) = case["args"].as_array() {
        for arg in args {
            cmd.arg(arg.as_str().ok_or("invalid login argument")?);
        }
    }
    Ok(())
}

#[tokio::test]
async fn login_uses_only_selected_bytes_or_verified_absence() -> TestResult {
    use seallink_sdk::seallink_wire::schema::{AuthChallenge, WireObject};
    for case in vectors("native_keystore_cases")? {
        let (listener, url) = fixture().await?;
        let tmp = tempfile::tempdir()?;
        let home = tmp.path().canonicalize()?;
        let cache = home.join("sessions");
        let mut cmd = cli();
        cmd.args([
            "--url",
            &url,
            "auth",
            "login",
            "--name",
            NAME,
            "--session-dir",
        ])
        .arg(&cache)
        .env("HOME", &home);
        native_fixture(&case, &home, &mut cmd)?;
        if case["source"] == "signer" {
            cmd.args(["--signer-url", &url]);
        }
        let now = SystemClock.now_unix();
        let genesis = "ab".repeat(32);
        let mut replies = vec![ok(json!({"provider":"seallink", "network":"regtest",
            "genesis":genesis, "service_id":"trace", "signer_default_url":url}))];
        let signer = case["signer"] == true;
        if signer || case["selected"].is_string() {
            replies.push(ok(
                json!({"network":"regtest","service_id":"trace","genesis":genesis,
                "audience":"trace","nonce":"cd".repeat(32),"issued_at":now,"expires_at":now+90}),
            ));
            if signer {
                // Refuse the signer request to prove exactly where the fallback terminated.
                replies.push(ok(json!({"ok":false})));
            } else {
                replies.push(ok(json!({"token":SESSION,"session_id":"session","expires_at":now+300,
                    "sub":"sub_agent","name":NAME,"role":"viewer",
                    "record":{"sub":"sub_agent","name":NAME,"role":"viewer",
                        "registration":{"txid":"12".repeat(32),"vout":0},"owner_policy_hash":"34".repeat(32)}})));
            }
        }
        let (out, requests) = invoke(&mut cmd, &[], &listener, replies).await?;
        assert_eq!(requests[0].route, "GET /v1/auth/methods HTTP/1.1");
        let sessions = cache.join("sessions.json");
        if let Some(code) = case["code"].as_str() {
            assert_eq!(requests.len(), 1);
            assert_eq!(result_json(&out, 2)?["code"], code, "{}", case["id"]);
            assert!(!sessions.exists());
            continue;
        }
        assert_eq!(requests[1].route, "POST /auth/challenge HTTP/1.1");
        if signer {
            assert_eq!(requests[2].route, "POST /v1/sign-challenge HTTP/1.1");
            assert_eq!(requests[2].body["name"], NAME);
            assert_eq!(result_json(&out, 3)?["code"], "SEALLINK_AUTH");
            assert!(!sessions.exists());
        } else {
            assert_eq!(requests[2].route, "POST /auth/verify HTTP/1.1");
            let raw = requests[2].body["challenge"]
                .as_str()
                .ok_or("missing challenge")?;
            let signed =
                AuthChallenge::from_jcs(raw.as_bytes()).map_err(|_| "invalid challenge")?;
            signed.verify_signature().map_err(|_| "invalid signature")?;
            assert_eq!(case["selected"], signed.payload.auth_alg);
            assert_eq!(result_json(&out, 0)?["identity"], NAME);
            assert_eq!(
                fs::metadata(&sessions)?.permissions().mode() & 0o7777,
                0o600
            );
            let cache = fs::read_to_string(sessions)?;
            assert!(cache.contains(SESSION));
            assert!(!cache.contains("private_key") && !cache.contains("owner_privkey"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn login_selector_conflicts_are_usage_errors() -> TestResult {
    let (listener, url) = fixture().await?;
    for conflict in [
        "--key-file key --signer-url url",
        "--key-file key --seallink-home dir",
        "--key-file key --key-label label",
        "--key-file key --key-alg ed25519",
        "--signer-url url --seallink-home dir",
        "--signer-url url --key-label label",
        "--signer-url url --key-alg ed25519",
        "--key-label label --key-alg ed25519",
    ] {
        let mut cmd = cli();
        cmd.args(["--url", &url, "auth", "login", "--name", NAME])
            .args(conflict.split_whitespace());
        let (out, _) = invoke(&mut cmd, &[], &listener, vec![]).await?;
        assert_eq!(result_json(&out, 2)?["code"], "INVALID_ARGUMENTS");
    }
    Ok(())
}

fn provider() -> Command {
    let mut cmd = cli();
    cmd.arg("attach-provider")
        .env("TRACELOOM_TOKEN", SESSION)
        .env("TRACELOOM_PRODUCT", "canary")
        .env("TRACELOOM_SESSION_DIR", "/tmp/canary")
        .env("TRACELOOM_URL", "http://canary.invalid");
    cmd
}

fn attachment() -> Value {
    json!({"protocol":"attachment-provider/v1","op":"check","slot":"telemetry",
        "seat":"seat","profile":"canary","workspace":"canary","session_dir":"","params":{}})
}

fn response(out: &Output) -> TestResult<Value> {
    let value = result_json(out, 0)?;
    assert!(out.stdout.len() <= 65_536);
    assert_eq!(out.stdout.iter().filter(|b| **b == b'\n').count(), 1);
    assert_eq!(value.as_object().ok_or("provider object")?.len(), 7);
    assert_eq!(value["protocol"], "attachment-provider/v1");
    assert_eq!(value["provider"], "traceloom");
    assert_eq!(value["warnings"], json!([]));
    assert_eq!(value["ingress"], false);
    Ok(value)
}

fn framing_refusal(out: &Output) -> TestResult {
    result_json(out, 2)?;
    assert_eq!(
        out.stderr,
        b"{\"code\":\"INVALID_ATTACHMENT\",\"message\":\"Invalid attachment provider input.\"}\n"
    );
    Ok(())
}

fn health_reply(variant: &str) -> Reply {
    match variant {
        "hang" => Reply::Hang,
        "503" => Reply::Http(503, r#"{"status":"ok"}"#.into()),
        "redirect" => Reply::Http(302, r#"{"status":"ok"}"#.into()),
        "wrong" => ok(json!({"status":"canary"})),
        "extra" => ok(json!({"status":"ok","other":"canary"})),
        "duplicate" => Reply::Http(200, r#"{"status":"canary","status":"ok"}"#.into()),
        "oversize" => Reply::Http(200, format!("{}{}", " ".repeat(4096), r#"{"status":"ok"}"#)),
        _ => ok(json!({"status":"ok"})),
    }
}

async fn warm_cli_binary() -> TestResult {
    // Prime macOS first-exec Mach-O verification so invocation timing measures CLI work, not syspolicyd.
    let mut cmd = cli();
    cmd.arg("--version");
    let out = timeout(Duration::from_secs(5), cmd.output()).await??;
    assert!(out.status.success());
    Ok(())
}

#[tokio::test]
async fn attachment_wire_limits_custody_and_health() -> TestResult {
    warm_cli_binary().await?;
    for case in vectors("attach_request_cases")? {
        let (listener, url) = fixture().await?;
        let tmp = tempfile::tempdir()?;
        let seat = tmp.path().canonicalize()?.join("seat");
        private_dir(&seat)?;
        let leaf = seat.join("traceloom");
        let mut req = attachment();
        req["session_dir"] = json!(seat);
        for key in ["protocol", "op", "slot", "seat", "params"] {
            if let Some(value) = case.get(key) {
                req[key] = value.clone();
            }
        }
        let mut input = serde_json::to_vec(&req)?;
        if let Some(n) = case["stdin_bytes"].as_u64() {
            input.resize(n as usize, b' ');
        }
        let mut cmd = provider();
        cmd.args(["--url", &format!("{url}/"), "--product", "demo"]);
        let health = case["health"].as_str();
        let probes = case["status"] == "ok" || health.is_some();
        let replies = if probes {
            vec![health_reply(health.unwrap_or_default())]
        } else {
            vec![]
        };
        let started = Instant::now();
        let (out, requests) = invoke(&mut cmd, &input, &listener, replies).await?;
        let total_elapsed = started.elapsed();
        if probes {
            let sent = requests.first().ok_or("missing probe")?;
            assert!(
                sent.received.elapsed() < Duration::from_millis(100),
                "{}",
                case["id"]
            );
            assert!(
                total_elapsed < Duration::from_millis(250),
                "{} total elapsed {:?}",
                case["id"],
                total_elapsed
            );
            assert_eq!(sent.route, "GET /healthz HTTP/1.1");
            assert_eq!(sent.host, listener.local_addr()?.to_string());
            assert_eq!(sent.connection.as_deref(), Some("close"));
            assert!(sent.authorization.is_none());
        }
        if case["exit"] == 2 {
            framing_refusal(&out)?;
            continue;
        }
        let value = response(&out)?;
        if let Some(code) = case["code"].as_str() {
            assert_eq!(value["status"], "unavailable");
            assert_eq!(value["env"], json!({}));
            assert_eq!(value["error"]["code"], code, "{}", case["id"]);
            assert!(
                !value["error"]["message"]
                    .as_str()
                    .ok_or("message")?
                    .is_empty()
            );
            if health.is_some() {
                assert_eq!(
                    value["error"],
                    json!({"code":"collector_unreachable",
                    "message":"TraceLoom collector healthcheck failed.",
                    "hint":"Verify traceloom-server is running at the configured URL."})
                );
            }
        } else {
            assert_eq!(value["status"], "ok");
            assert!(value["error"].is_null());
            assert_eq!(
                value["env"],
                json!({"TRACELOOM_URL":url,"TRACELOOM_PRODUCT":"demo","TRACELOOM_SESSION_DIR":leaf})
            );
        }
        if req["op"] == "prepare" {
            let metadata = fs::symlink_metadata(&leaf)?;
            assert!(metadata.is_dir());
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
            assert_eq!(fs::read_dir(&leaf)?.count(), 0);
        } else {
            assert_eq!(fs::read_dir(&seat)?.count(), 0);
        }
    }
    Ok(())
}

#[tokio::test]
async fn provider_rejects_open_or_malformed_frames_and_global_credentials() -> TestResult {
    let (listener, _) = fixture().await?;
    let mut extra = attachment();
    extra["extra"] = json!("canary");
    let mut missing = attachment();
    missing
        .as_object_mut()
        .ok_or("request")?
        .remove("workspace");
    let duplicate = attachment()
        .to_string()
        .replace("{}", r#"{"url":"canary","url":"canary"}"#);
    for raw in [
        "{canary".into(),
        "[]".into(),
        extra.to_string(),
        missing.to_string(),
        duplicate,
    ] {
        let (out, _) = invoke(&mut provider(), raw.as_bytes(), &listener, vec![]).await?;
        framing_refusal(&out)?;
    }
    for args in [
        ["attach-provider", "--token", SESSION],
        ["--token", SESSION, "attach-provider"],
        ["attach-provider", "--session-dir", "canary"],
        ["attach-provider", "--format", "compact"],
    ] {
        let mut cmd = cli();
        cmd.args(args);
        let (out, _) = invoke(&mut cmd, &[], &listener, vec![]).await?;
        framing_refusal(&out)?;
    }
    Ok(())
}

#[tokio::test]
async fn provider_respects_params_and_never_opens_the_cache() -> TestResult {
    let (listener, url) = fixture().await?;
    let tmp = tempfile::tempdir()?;
    let seat = tmp.path().canonicalize()?.join("seat");
    private_dir(&seat)?;
    let leaf = seat.join("private");
    let mut req = attachment();
    req["params"] = json!({"url":url,"product":"demo","session_dir":leaf});
    for op in ["check", "prepare", "check", "prepare"] {
        let existed = leaf.exists();
        req["op"] = json!(op);
        let mut cmd = provider();
        cmd.args(["--url", "http://canary.invalid", "--product", "canary"]);
        let (out, _) = invoke(
            &mut cmd,
            &serde_json::to_vec(&req)?,
            &listener,
            vec![health_reply("ok")],
        )
        .await?;
        let result = response(&out)?;
        assert_eq!(
            result["env"],
            json!({"TRACELOOM_URL":url,"TRACELOOM_PRODUCT":"demo","TRACELOOM_SESSION_DIR":leaf})
        );
        let session = leaf.join("sessions.json");
        if existed {
            assert!(session.is_symlink());
            assert_eq!(fs::read_dir(&leaf)?.count(), 1);
        } else if op == "check" {
            assert!(!leaf.exists());
        } else {
            assert_eq!(fs::metadata(&leaf)?.permissions().mode() & 0o7777, 0o700);
            symlink("absent", session)?;
        }
    }
    req["params"] = json!({});
    let mut cmd = provider();
    cmd.args(["--url", &url]);
    let (out, _) = invoke(
        &mut cmd,
        &serde_json::to_vec(&req)?,
        &listener,
        vec![health_reply("ok")],
    )
    .await?;
    assert_eq!(response(&out)?["env"], json!({"TRACELOOM_URL":url}));
    Ok(())
}

#[tokio::test]
async fn provider_refuses_insecure_seat_or_leaf_without_chmod() -> TestResult {
    let (listener, url) = fixture().await?;
    for fault in [
        "seat-mode",
        "seat-link",
        "leaf-mode",
        "leaf-link",
        "missing-seat",
    ] {
        let tmp = tempfile::tempdir()?;
        let seat = tmp.path().canonicalize()?.join("seat");
        let leaf = seat.join("traceloom");
        if fault != "missing-seat" {
            private_dir(&seat)?;
            private_dir(&leaf)?;
        }
        match fault {
            "seat-mode" => chmod(&seat, 0o755)?,
            "leaf-mode" => chmod(&leaf, 0o755)?,
            "seat-link" => replace_with_link(&seat)?,
            "leaf-link" => replace_with_link(&leaf)?,
            _ => (),
        }
        for op in ["check", "prepare"] {
            let mut req = attachment();
            req["op"] = json!(op);
            req["session_dir"] = json!(seat);
            let mut cmd = provider();
            cmd.args(["--url", &url]);
            let missing_check = fault == "missing-seat" && op == "check";
            let replies = if missing_check {
                vec![health_reply("ok")]
            } else {
                vec![]
            };
            let (out, _) = invoke(&mut cmd, &serde_json::to_vec(&req)?, &listener, replies).await?;
            let value = response(&out)?;
            if missing_check {
                assert_eq!(value["status"], "ok");
            } else {
                assert_eq!(value["error"]["code"], "custody_failed");
                assert_eq!(value["env"], json!({}));
            }
            if fault == "missing-seat" {
                assert!(!seat.exists());
            }
        }
    }
    // Explicit non-existent params.session_dir must still enforce 0700 parent custody on check & prepare.
    let tmp = tempfile::tempdir()?;
    let open_parent = tmp.path().canonicalize()?.join("open-parent");
    fs::create_dir(&open_parent)?;
    chmod(&open_parent, 0o777)?;
    for leaf in [
        open_parent.join("new_leaf"),
        open_parent.join("missing").join("new_leaf"),
    ] {
        for op in ["check", "prepare"] {
            let mut req = attachment();
            req["op"] = json!(op);
            req["session_dir"] = json!("");
            req["params"] = json!({"url": url, "session_dir": leaf});
            let (out, _) = invoke(
                &mut provider(),
                &serde_json::to_vec(&req)?,
                &listener,
                vec![],
            )
            .await?;
            let value = response(&out)?;
            assert_eq!(value["error"]["code"], "custody_failed");
            assert_eq!(value["env"], json!({}));
            assert!(!leaf.exists());
        }
    }
    Ok(())
}

#[tokio::test]
async fn provider_enforces_bounded_deadline_for_https_healthcheck() -> TestResult {
    warm_cli_binary().await?;
    // Cover HTTPS TCP connect, TLS ClientHello initiation, non-TLS rejection, and hung-socket deadline.
    for hang in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let https_url = format!("https://{addr}");
        let (hello_tx, hello_rx) = tokio::sync::oneshot::channel::<(bool, Instant)>();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 64];
            let read_ok = timeout(Duration::from_millis(500), sock.read(&mut buf))
                .await
                .ok()
                .and_then(Result::ok)
                .is_some_and(|n| n >= 3 && buf[0] == 0x16 && buf[1] == 0x03);
            let _ = hello_tx.send((read_ok, Instant::now()));
            if hang {
                tokio::time::sleep(Duration::from_secs(2)).await;
            } else {
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            }
        });
        let mut req = attachment();
        req["params"] = json!({"url": https_url});
        let started = Instant::now();
        let mut child = provider().spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&serde_json::to_vec(&req)?).await?;
        }
        let out = timeout(Duration::from_secs(2), child.wait_with_output()).await??;
        let finished = Instant::now();
        let (saw_client_hello, hello_at) = timeout(Duration::from_secs(1), hello_rx).await??;
        server.abort();
        assert!(saw_client_hello, "expected TLS ClientHello for hang={hang}");
        let total_elapsed = finished.duration_since(started);
        let post_hello = finished.saturating_duration_since(hello_at);
        let value = response(&out)?;
        assert_eq!(value["status"], "unavailable");
        assert_eq!(value["env"], json!({}));
        assert_eq!(value["error"]["code"], "collector_unreachable");
        assert!(
            total_elapsed < Duration::from_millis(250),
            "https hang={hang} total elapsed {total_elapsed:?}"
        );
        if hang {
            // Confirm the hung probe waited near the 85ms budget rather than failing pre-connect.
            assert!(
                post_hello >= Duration::from_millis(40) && post_hello < Duration::from_millis(200),
                "https hang post-hello elapsed {post_hello:?}"
            );
        }
    }
    Ok(())
}
