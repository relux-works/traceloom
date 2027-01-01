use std::{
    env,
    fs::File,
    io::Read as _,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};

use hyper_util::client::proxy::matcher::Matcher;
use rustix::{
    fd::OwnedFd,
    fs::{self, FileType, Mode, OFlags},
    io::Errno,
    process::geteuid,
};
use seallink_sdk::{
    Clock, OpClass, SdkError, SecurityPolicyMode, SigAlg, SigningKey, SystemClock,
    check_alg_policy,
    cli_auth::{
        CacheOptions, CachedSession, CliAuthClient, CliLoginOptions, DEFAULT_LOCAL_SIGNER_URL,
        ExpectedBindings, MAX_LOCAL_KEY_FILE_BYTES, SessionCache, SessionCacheStore, SsoOverrides,
        canonical_session_key,
    },
    model::{Principal, ProjectScope},
    seallink_wire::{
        script::{validate_name_str, validate_network},
        storage::open_private_file_rdonly,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    CliError, CliOutput,
    cli::{Login, Options},
    client::{ApiClient, LOGOUT_PATH, Request, TIMEOUT, validate_token},
    custody, strict_json,
};

pub(crate) fn store(options: &Options) -> Result<SessionCacheStore, CliError> {
    if options
        .session_dir
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        return Err(CliError::usage(
            "INVALID_SESSION_DIR",
            "Expected a nonempty session directory.",
        ));
    }
    SessionCacheStore::new(CacheOptions {
        path: options
            .session_dir
            .as_ref()
            .map(|dir| dir.join("sessions.json")),
        app_name: Some("traceloom".into()),
        ..CacheOptions::default()
    })
    .map_err(|_| cache_error())
}

pub(crate) fn token(
    api: &ApiClient,
    options: &Options,
    allow_expired: bool,
) -> Result<Zeroizing<String>, CliError> {
    let token = if let Some(token) = &options.token {
        token.clone()
    } else {
        let mut cache: SessionCache = store(options)?.load().map_err(|_| cache_error())?;
        let key = canonical_session_key(None, &api.base_url).map_err(|_| cache_error())?;
        let session = cache
            .sessions
            .remove(&key)
            .filter(|session| session.host_url == api.base_url)
            .filter(|session| allow_expired || session.expires_at > SystemClock.now_unix())
            .ok_or_else(|| {
                CliError::auth(
                    "SESSION_REQUIRED",
                    "Run traceloom auth login or supply an identity session token.",
                )
            })?;
        session.token
    };
    validate_token(token.as_str())?;
    Ok(token)
}

pub(crate) async fn logout(api: &ApiClient, options: &Options) -> Result<CliOutput, CliError> {
    let token = token(api, options, true)?;
    let cache = store(options)?;
    let result = api
        .send(&Request::post(LOGOUT_PATH, json!({})), Some(token.as_str()))
        .await;
    if result.is_ok()
        || result
            .as_ref()
            .is_err_and(|error| error.status() == Some(401))
    {
        cache
            .remove_if_token_matches(None, &api.base_url, token.as_str())
            .map_err(|_| cache_error())?;
    }
    result?;
    CliOutput::json(
        json!({ "status": "logged_out" }),
        options.format,
        &[token.as_str()],
    )
}

#[derive(Deserialize, Serialize)]
struct StatusSummary {
    name: String,
    role: String,
    #[serde(default)]
    scopes: Vec<ProjectScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<Principal>,
}

pub(crate) fn status_summary(value: Value) -> Result<Value, CliError> {
    let invalid = || {
        CliError::general(
            "INVALID_SESSION_RESPONSE",
            "Invalid session status response.",
        )
    };
    let summary: StatusSummary = serde_json::from_value(value).map_err(|_| invalid())?;
    serde_json::to_value(summary).map_err(|_| invalid())
}

pub(crate) async fn login(
    api: &ApiClient,
    options: &Options,
    args: Login,
) -> Result<CliOutput, CliError> {
    validate_name_str(&args.name)
        .map_err(|_| CliError::usage("INVALID_IDENTITY", "Invalid SealLink identity name."))?;
    if let Some(network) = &args.network {
        validate_network(network)
            .map_err(|_| CliError::usage("INVALID_NETWORK", "Invalid SealLink network."))?;
    }
    let cache = store(options)?;
    let client = login_client(api, options.allow_insecure_http)?;
    let endpoints = client
        .discover_sso(&SsoOverrides::default())
        .await
        .map_err(sdk_error)?;
    let service_id = args
        .service_id
        .clone()
        .unwrap_or_else(|| endpoints.service_id.clone());
    let network = args
        .network
        .clone()
        .unwrap_or_else(|| endpoints.network.clone());
    let genesis = args
        .genesis
        .as_deref()
        .unwrap_or(&endpoints.genesis)
        .to_ascii_lowercase();
    if service_id.trim().is_empty()
        || network.is_empty()
        || genesis.len() != 64
        || !genesis.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CliError::usage(
            "LOGIN_BINDINGS_REQUIRED",
            "Login requires a service ID, network, and 64-hex-digit genesis.",
        ));
    }
    let key = if let Some(path) = &args.key_file {
        Some(load_key_file(path)?)
    } else if args.signer_url.is_some() {
        None
    } else {
        native_key(&args, &network)?
    };
    let signer = args
        .signer_url
        .as_deref()
        .or(endpoints.signer_default_url.as_deref())
        .unwrap_or(DEFAULT_LOCAL_SIGNER_URL)
        .to_owned();
    let provider_id = endpoints.provider_id.clone();
    let login = CliLoginOptions {
        bindings: ExpectedBindings {
            service_id: service_id.clone(),
            network,
            genesis,
            audience: Some(service_id.clone()),
            ..ExpectedBindings::default()
        },
        endpoints: Some(endpoints),
        invite_token: args.invite,
        ..CliLoginOptions::default()
    };

    let response = if let Some(key) = key {
        client.login_with_key(&args.name, &key, &login).await
    } else {
        client
            .login_with_local_signer(&args.name, &signer, &login)
            .await
    }
    .map_err(sdk_error)?;

    let token = Zeroizing::new(response.token);
    validate_token(token.as_str())?;
    let now = SystemClock.now_unix();
    if response.expires_at <= now {
        return Err(CliError::auth(
            "EXPIRED_SESSION",
            "The server returned an expired session.",
        ));
    }
    let summary = json!({
        "identity": response.name,
        "role": response.role,
        "expires_at": response.expires_at,
    });
    let mut secrets = vec![token.as_str()];
    if let Some(invite) = &login.invite_token {
        secrets.push(invite.as_str());
    }
    if let Some(explicit) = &options.token {
        secrets.push(explicit.as_str());
    }
    let output = CliOutput::json(summary, options.format, &secrets)?;
    cache
        .save(CachedSession {
            host_alias: String::new(),
            host_url: api.base_url.clone(),
            service_id,
            name: response.name,
            role: response.role,
            token,
            expires_at: response.expires_at,
            updated_at: now,
            auth_method: "seallink".into(),
            provider_id,
            session_probe_path: String::new(),
            logout_path: String::new(),
            login_hint: String::new(),
            cache_key: String::new(),
        })
        .map_err(|_| cache_error())?;
    Ok(output)
}

fn login_client(api: &ApiClient, allow_insecure_http: bool) -> Result<CliAuthClient, CliError> {
    let mut url = Url::parse(&api.base_url)
        .map_err(|_| CliError::usage("INVALID_URL", "Invalid login base URL."))?;
    if url.scheme() == "http" && url.host_str() == Some("localhost") {
        url.set_host(Some("127.0.0.1"))
            .map_err(|_| CliError::usage("INVALID_URL", "Invalid loopback login base URL."))?;
    }
    let target = url
        .as_str()
        .parse()
        .map_err(|_| CliError::usage("INVALID_URL", "Invalid login base URL."))?;
    // The SDK builds its own reqwest client and does not expose no_proxy().
    if Matcher::from_system().intercept(&target).is_some() {
        return Err(CliError::general(
            "LOGIN_PROXY",
            "SealLink login requires a direct connection. Configure NO_PROXY for the login host.",
        ));
    }
    CliAuthClient::with_options(url.as_str(), TIMEOUT, allow_insecure_http).map_err(sdk_error)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    alg: String,
    private_key_hex: Zeroizing<String>,
}

fn load_key_file(path: &Path) -> Result<SigningKey, CliError> {
    let invalid = || {
        CliError::usage(
            "INVALID_KEY_FILE",
            "Expected a private 0600 JSON key file with alg and private_key_hex.",
        )
    };
    let file = open_private_file_rdonly(path, MAX_LOCAL_KEY_FILE_BYTES).map_err(|_| invalid())?;
    if file.metadata().map_err(|_| invalid())?.permissions().mode() & 0o7777 != 0o600 {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_LOCAL_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > MAX_LOCAL_KEY_FILE_BYTES {
        return Err(invalid());
    }
    let file: KeyFile = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let alg = SigAlg::parse(&file.alg).map_err(|_| invalid())?;
    let secret =
        Zeroizing::new(hex::decode(file.private_key_hex.as_bytes()).map_err(|_| invalid())?);
    SigningKey::from_secret_bytes(alg, &secret).map_err(|_| invalid())
}

#[derive(Deserialize)]
struct StoredIdentityKeys {
    name: String,
    network: String,
    #[serde(default)]
    auth_keys: Vec<StoredAuthKey>,
}

#[derive(Deserialize)]
struct StoredAuthKey {
    label: String,
    alg: String,
    public_key_hex: String,
    private_key_hex: Zeroizing<String>,
}

fn invalid_native_key() -> CliError {
    CliError::usage(
        "INVALID_KEY_FILE",
        "Invalid or insecure local SealLink key file.",
    )
}

fn open_native(home: &Path, name: &str) -> rustix::io::Result<OwnedFd> {
    let home = custody::private_dir(home)?;
    let keys = custody::private_child(&home, Path::new("keys"))?;
    fs::openat(
        &keys,
        format!("{}.json", hex::encode(name.as_bytes())),
        OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
}

fn native_key(args: &Login, network: &str) -> Result<Option<SigningKey>, CliError> {
    validate_network(network).map_err(|_| invalid_native_key())?;
    let configured = args
        .seallink_home
        .clone()
        .or_else(|| env::var_os("SEALLINK_SSO_HOME").map(PathBuf::from));
    let explicit_native =
        configured.is_some() || args.key_label.is_some() || args.key_alg.is_some();
    let home = configured
        .or_else(|| {
            env::var_os("HOME")
                .filter(|home| !home.is_empty())
                .map(|home| PathBuf::from(home).join(".seallink-sso"))
        })
        .ok_or_else(invalid_native_key)?;
    let fd = match open_native(&home, &args.name) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if !explicit_native => return Ok(None),
        Err(Errno::NOENT) => {
            return Err(CliError::usage(
                "LOCAL_KEY_NOT_FOUND",
                "No local SealLink key file found.",
            ));
        }
        Err(_) => return Err(invalid_native_key()),
    };
    let st = fs::fstat(&fd).map_err(|_| invalid_native_key())?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != geteuid().as_raw()
        || st.st_nlink != 1
        || st.st_mode & 0o7777 != 0o600
        || !(0..=MAX_LOCAL_KEY_FILE_BYTES as i64).contains(&st.st_size)
    {
        return Err(invalid_native_key());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_LOCAL_KEY_FILE_BYTES + 1));
    File::from(fd)
        .take(MAX_LOCAL_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| invalid_native_key())?;
    if raw.len() > MAX_LOCAL_KEY_FILE_BYTES {
        return Err(invalid_native_key());
    }
    let stored: StoredIdentityKeys =
        strict_json::parse_object(&raw).map_err(|_| invalid_native_key())?;
    if stored.name != args.name || stored.network != network {
        return Err(invalid_native_key());
    }
    select_key(&stored.auth_keys, args).map(Some)
}

fn select_key(keys: &[StoredAuthKey], args: &Login) -> Result<SigningKey, CliError> {
    let wanted = args
        .key_alg
        .as_deref()
        .map(SigAlg::parse)
        .transpose()
        .map_err(|_| invalid_native_key())?;
    let mut matches = keys.iter().filter(|key| {
        args.key_label
            .as_ref()
            .is_none_or(|label| key.label == *label)
            && wanted.is_none_or(|alg| SigAlg::parse(&key.alg) == Ok(alg))
    });
    let Some(chosen) = matches.next().filter(|_| matches.next().is_none()) else {
        return Err(CliError::usage(
            "LOCAL_KEY_SELECTOR_REQUIRED",
            "Select exactly one local signing key with --key-label or --key-alg.",
        ));
    };
    let alg = SigAlg::parse(&chosen.alg).map_err(|_| invalid_native_key())?;
    // The SDK's enforce_auth_alg_policy is crate-private. Use its public policy primitive.
    check_alg_policy(
        SecurityPolicyMode::DualMode,
        alg.to_core_suite(),
        OpClass::InteractiveAuth,
    )
    .map_err(|_| invalid_native_key())?;
    let mut secret = Zeroizing::new(vec![0; chosen.private_key_hex.len() / 2]);
    hex::decode_to_slice(chosen.private_key_hex.as_bytes(), &mut secret)
        .map_err(|_| invalid_native_key())?;
    let key = SigningKey::from_secret_bytes(alg, &secret).map_err(|_| invalid_native_key())?;
    if key.public_key_hex() != chosen.public_key_hex {
        return Err(invalid_native_key());
    }
    Ok(key)
}

fn cache_error() -> CliError {
    CliError::general(
        "SESSION_CACHE",
        "Could not access or update the private session cache.",
    )
}

fn sdk_error(error: SdkError) -> CliError {
    CliError::response_error(
        error.http_status(),
        "SEALLINK_AUTH",
        "SealLink authentication failed.",
    )
}
