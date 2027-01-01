use std::{io::Read as _, os::unix::fs::PermissionsExt as _, path::Path};

use hyper_util::client::proxy::matcher::Matcher;
use seallink_sdk::{
    Clock, SdkError, SigAlg, SigningKey, SystemClock,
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
        .send(Request::post(LOGOUT_PATH, json!({})), Some(token.as_str()))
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
        .unwrap_or_else(|| endpoints.service_id.clone());
    let network = args.network.unwrap_or_else(|| endpoints.network.clone());
    let genesis = args
        .genesis
        .unwrap_or_else(|| endpoints.genesis.clone())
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

    let response = if let Some(path) = args.key_file {
        let key = load_key_file(&path)?;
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
