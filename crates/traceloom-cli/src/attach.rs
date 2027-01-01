//! Curator attachment-provider/v1. This path never loads CLI credentials or session state.
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr},
    path::{Component, Path},
    time::Duration,
};

use clap::Parser;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustix::{
    fs::{Mode, mkdirat},
    io::Errno,
};
use seallink_sdk::cli_auth::validate_base_url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout_at},
};
use traceloom_core::scope::validate_product_id;
use url::{Host, Url};

use crate::{CliError, CliOutput, custody, strict_json};

const PROTOCOL: &str = "attachment-provider/v1";
const MAX_ATTACH_STDIN_BYTES: usize = 65_536;
const MAX_ATTACH_STDOUT_BYTES: usize = 65_536;
const MAX_HEALTH_BYTES: usize = 4096;
const DEFAULT_URL: &str = "http://127.0.0.1:9115";

#[derive(Parser)]
#[command(name = "attach-provider", disable_help_flag = true)]
pub(crate) struct AttachProviderCli {
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    product: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentRequest {
    protocol: String,
    op: String,
    slot: String,
    seat: String,
    #[serde(rename = "profile")]
    _profile: String,
    #[serde(rename = "workspace")]
    _workspace: String,
    session_dir: String,
    params: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct AttachmentResponse {
    protocol: &'static str,
    provider: &'static str,
    status: &'static str,
    env: BTreeMap<String, String>,
    warnings: Vec<Diagnostic>,
    error: Option<Diagnostic>,
    ingress: bool,
}

#[derive(Serialize)]
struct Diagnostic {
    code: &'static str,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
}

const INVALID_REQUEST: Diagnostic =
    Diagnostic::new("invalid_request", "Invalid attachment request.");
const INVALID_URL: Diagnostic =
    Diagnostic::new("invalid_url", "Invalid TraceLoom collector origin.");
const CUSTODY_FAILED: Diagnostic =
    Diagnostic::new("custody_failed", "Session directory custody check failed.");

impl Diagnostic {
    const fn new(code: &'static str, message: &'static str) -> Self {
        Self {
            code,
            message,
            hint: None,
        }
    }
}

fn framing_error() -> CliError {
    CliError::usage("INVALID_ATTACHMENT", "Invalid attachment provider input.")
}

// Identify the command without constructing the environment-aware global parser.
// Keep any leading options so the provider parser can reject forbidden ones.
pub(crate) fn parse(args: &[String]) -> Option<Result<AttachProviderCli, CliError>> {
    let mut index = 1;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "attach-provider" => {
                let options = args[..index].iter().chain(&args[index + 1..]);
                return Some(
                    AttachProviderCli::try_parse_from(options).map_err(|_| framing_error()),
                );
            }
            "--url" | "--product" | "--token" | "--session-dir" | "--format" => index += 2,
            flag if flag.starts_with('-') => index += 1,
            _ => break,
        }
    }
    None
}

pub(crate) async fn run(cli: AttachProviderCli) -> Result<CliOutput, CliError> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_ATTACH_STDIN_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| framing_error())?;
    if raw.len() > MAX_ATTACH_STDIN_BYTES {
        return Err(framing_error());
    }
    let req = strict_json::parse_object(&raw).map_err(|_| framing_error())?;
    let (status, env, error) = match prepare(req, cli).await {
        Ok(env) => ("ok", env, None),
        Err(error) => ("unavailable", BTreeMap::new(), Some(error)),
    };
    let response = AttachmentResponse {
        protocol: PROTOCOL,
        provider: "traceloom",
        status,
        env,
        warnings: Vec::new(),
        error,
        ingress: false,
    };
    let mut text = serde_json::to_string(&response).map_err(|_| framing_error())?;
    text.push('\n');
    if text.len() > MAX_ATTACH_STDOUT_BYTES {
        return Err(framing_error());
    }
    Ok(CliOutput::text(text))
}

fn exportable(value: &str) -> bool {
    if value.len() > 512 || value.chars().any(char::is_control) {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    ![
        "tlk_", "slsso_", "bearer", "basic ", "token", "secret", "password", "passwd", "api_key",
        "apikey", "obs_key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn origin(raw: &str) -> Result<String, Diagnostic> {
    // Reject non-root paths before URL parsing can collapse dot segments or repeated slashes.
    if !exportable(raw)
        || raw.trim() != raw
        || raw
            .split_once("://")
            .and_then(|(_, rest)| rest.split_once('/'))
            .is_some_and(|(_, suffix)| !suffix.is_empty())
    {
        return Err(INVALID_URL);
    }
    let canonical = validate_base_url(raw, false).map_err(|_| INVALID_URL)?;
    if !exportable(&canonical) {
        return Err(INVALID_URL);
    }
    Ok(canonical)
}

async fn prepare(
    req: AttachmentRequest,
    cli: AttachProviderCli,
) -> Result<BTreeMap<String, String>, Diagnostic> {
    if req.protocol != PROTOCOL {
        return Err(INVALID_REQUEST);
    }
    if req.slot != "telemetry" {
        return Err(Diagnostic::new(
            "unsupported_slot",
            "TraceLoom requires the telemetry slot.",
        ));
    }
    if !matches!(req.op.as_str(), "check" | "prepare")
        || req.seat.trim().is_empty()
        || req.seat.chars().count() > 128
        || req.seat.chars().any(char::is_control)
        || req.params.len() > 16
        || req.params.iter().any(|(key, value)| {
            !matches!(key.as_str(), "url" | "product" | "session_dir")
                || value.len() > 512
                || value.bytes().any(|b| b.is_ascii_control())
        })
    {
        return Err(INVALID_REQUEST);
    }

    let url = origin(
        req.params
            .get("url")
            .or(cli.url.as_ref())
            .map_or(DEFAULT_URL, String::as_str),
    )?;
    let mut env = BTreeMap::new();
    if let Some(id) = req.params.get("product").or(cli.product.as_ref()) {
        if !exportable(id) || validate_product_id(id).is_err() {
            return Err(Diagnostic::new(
                "invalid_product",
                "Invalid TraceLoom product.",
            ));
        }
        env.insert("TRACELOOM_PRODUCT".into(), id.clone());
    }
    let explicit = req.params.get("session_dir");
    let session = explicit.map(Path::new).map(Path::to_owned).or_else(|| {
        (!req.session_dir.is_empty()).then(|| Path::new(&req.session_dir).join("traceloom"))
    });
    if let Some(path) = session {
        let value = path.to_str().ok_or(CUSTODY_FAILED)?;
        if !exportable(value)
            || !path.is_absolute()
            || path.components().any(|c| c == Component::ParentDir)
        {
            return Err(CUSTODY_FAILED);
        }
        let seat_parent = explicit.is_none() || path.parent() == Some(Path::new(&req.session_dir));
        check_session_dir(&path, seat_parent, req.op == "prepare").map_err(|_| CUSTODY_FAILED)?;
        env.insert("TRACELOOM_SESSION_DIR".into(), value.to_owned());
    }

    if !healthy(&url).await {
        return Err(Diagnostic {
            code: "collector_unreachable",
            message: "TraceLoom collector healthcheck failed.",
            hint: Some("Verify traceloom-server is running at the configured URL."),
        });
    }
    env.insert("TRACELOOM_URL".into(), url);
    Ok(env)
}

fn check_session_dir(path: &Path, seat_parent: bool, create: bool) -> rustix::io::Result<()> {
    if !seat_parent {
        // An explicit existing leaf may live directly under a system directory.
        match custody::private_dir(path) {
            Ok(_) => return Ok(()),
            Err(Errno::NOENT) if !create => return Ok(()),
            Err(Errno::NOENT) => (),
            Err(error) => return Err(error),
        }
    }
    let parent = path.parent().ok_or(Errno::INVAL)?;
    let name = Path::new(path.file_name().ok_or(Errno::INVAL)?);
    let dir = match custody::private_dir(parent) {
        Err(Errno::NOENT) if !create => return Ok(()),
        result => result?,
    };
    match custody::private_child(&dir, name) {
        Ok(_) => Ok(()),
        Err(Errno::NOENT) if !create => Ok(()),
        Err(Errno::NOENT) => {
            match mkdirat(&dir, name, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => (),
                Err(error) => return Err(error),
            }
            custody::private_child(&dir, name).map(drop)
        }
        Err(error) => Err(error),
    }
}

async fn healthy(origin: &str) -> bool {
    let deadline = Instant::now() + Duration::from_millis(85);
    let probe = async {
        let url = Url::parse(origin).ok()?;
        let bytes = if url.scheme() == "http" {
            loopback_health(&url).await?
        } else {
            https_health(&url, deadline).await?
        };
        let body: Value = strict_json::parse_object(&bytes).ok()?;
        Some(body == json!({"status":"ok"}))
    };
    matches!(timeout_at(deadline, probe).await, Ok(Some(true))) && Instant::now() <= deadline
}

async fn loopback_health(url: &Url) -> Option<Bytes> {
    let ip = match url.host()? {
        Host::Ipv4(ip) => IpAddr::V4(ip),
        Host::Ipv6(ip) => IpAddr::V6(ip),
        Host::Domain("localhost") => IpAddr::V4(Ipv4Addr::LOCALHOST),
        _ => return None,
    };
    let stream = TcpStream::connect((ip, url.port_or_known_default()?))
        .await
        .ok()?;
    // Drive HTTP/1.1 on this socket only. Dropping the probe cancels both futures.
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.ok()?;
    let request = Request::get("/healthz")
        .header("Host", url.authority())
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let exchange = async {
        let response = sender.send_request(request).await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        Some(
            Limited::new(response.into_body(), MAX_HEALTH_BYTES)
                .collect()
                .await
                .ok()?
                .to_bytes(),
        )
    };
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        done = connection => {
            done.ok()?;
            exchange.await
        }
    }
}

async fn https_health(url: &Url, deadline: Instant) -> Option<Bytes> {
    let client = tokio::task::spawn_blocking(|| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
    })
    .await
    .ok()?
    .ok()?;
    let mut response = client
        .get(url.join("/healthz").ok()?)
        .timeout(deadline.checked_duration_since(Instant::now())?)
        .send()
        .await
        .ok()?;
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|n| n > MAX_HEALTH_BYTES as u64)
    {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_HEALTH_BYTES - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(Bytes::from(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_markers_in_all_exportable_values() {
        for marker in [
            "TLK_", "slSSo_", "BEarer", "BASIC ", "Token", "Secret", "PaSSword", "PassWd",
            "Api_Key", "ApiKey", "OBS_key",
        ] {
            for prefix in ["https://", "demo-", "/tmp/"] {
                assert!(!exportable(&format!("{prefix}{marker}canary")));
            }
        }
        assert!(exportable(&"x".repeat(512)));
        assert!(!exportable(&"x".repeat(513)));
    }

    #[test]
    fn canonical_origins_and_default() {
        assert_eq!(DEFAULT_URL, "http://127.0.0.1:9115");
        for (input, canonical) in [
            ("http://localhost:80/", "http://localhost"),
            ("http://[::1]:9115/", "http://[::1]:9115"),
            ("https://Example.invalid:443/", "https://example.invalid"),
        ] {
            assert_eq!(origin(input).ok().as_deref(), Some(canonical));
        }
    }
}
