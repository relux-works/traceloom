//! Embedded read-only UI and the HTTP authority checks shared by all routes.

use std::{
    collections::HashSet,
    future::Future,
    net::{IpAddr, Ipv6Addr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Json, Router,
    extract::{Query, Request},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use http::{HeaderValue, Method, header, request::Parts, uri::Authority};
use seallink_sdk::{
    AuthenticatedCaller, KvStore, RoleRegistry, SdkError, SdkResult,
    model::{Principal, ROLE_PRESETS_KV_KEY},
};
use serde_json::{Value, json};
use traceloom_core::{
    AuthorizedProductScope, CoreError,
    CoreError::Forbidden,
    rbac::CAP_ISSUES_READ,
    scope::{validate_env, validate_product_id},
};

use crate::{AppState, rbac::authorization_error, router::single};

pub const CSP_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";

const INDEX: &str = include_str!("../../../webui/index.html");
const JS: &str = include_str!("../../../webui/app.js");
const TOKENS: &str = include_str!("../../../webui/tokens.css");
const CSS: &str = include_str!("../../../webui/styles.css");
const FAVICON: &str = include_str!("../../../webui/favicon.svg");

pub(crate) fn assets() -> Router<AppState> {
    // All other asset paths go to the router's NOT_FOUND problem response.
    let index = get(|| async { Html(INDEX) });
    Router::new()
        .route("/", index.clone())
        .route("/ui", index)
        .route(
            "/assets/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    JS,
                )
            }),
        )
        .route(
            "/assets/tokens.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], TOKENS) }),
        )
        .route(
            "/assets/styles.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], CSS) }),
        )
        .route(
            "/assets/favicon.svg",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
                    FAVICON,
                )
            }),
        )
}

// Outside the request guards so refusals and fallback responses are covered too.
pub(crate) async fn secure_response(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CONTENT_SECURITY_POLICY, CSP_VALUE),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    response
}

pub(crate) async fn products(
    state: &AppState,
    parts: &Parts,
    caller: &AuthenticatedCaller,
) -> Result<Response, CoreError> {
    if parts.uri.query().is_some() {
        return Err(CoreError::InvalidQuery);
    }
    let deadline = Instant::now() + state.overview_timeout;
    let snapshot = build_auth_snapshot(state, caller, deadline).await?;
    let mut products = Vec::new();
    for row in state.store.list_products().await? {
        if !row.archived
            && (snapshot.all_products || snapshot.allowed_ids.contains(&row.product_id))
        {
            let scope = AuthorizedProductScope::from_verified_rbac(&row.product_id)?;
            products
                .push(json!({"product_id": scope.product_id(), "display_name": row.display_name}));
        }
    }
    Ok(Json(json!({ "products": products })).into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Environment {
    env: String,
}

fn overview_env(parts: &Parts) -> Result<Option<String>, CoreError> {
    let Some(raw) = parts.uri.query() else {
        return Ok(None);
    };
    if raw.is_empty() || raw.contains('&') {
        return Err(CoreError::InvalidQuery);
    }
    let Query(Environment { env }) =
        Query::try_from_uri(&parts.uri).map_err(|_| CoreError::InvalidQuery)?;
    validate_env(&env).map_err(|_| CoreError::InvalidQuery)?;
    Ok(Some(env))
}

struct OverviewAuthSnapshot {
    all_products: bool,
    allowed_ids: HashSet<String>,
}

struct SnapshotKv(Mutex<Option<Value>>);

impl KvStore for SnapshotKv {
    fn get_system_state<'life0, 'life1, 'async_trait>(
        &'life0 self,
        key: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = SdkResult<Option<Value>>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let out = if key == ROLE_PRESETS_KV_KEY {
            self.0
                .lock()
                .map_err(|_| SdkError::storage("snapshot lock poisoned"))
                .map(|mut slot| slot.take())
        } else {
            Ok(None)
        };
        Box::pin(std::future::ready(out))
    }

    fn put_system_state<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _key: &'life1 str,
        _value: Value,
    ) -> Pin<Box<dyn Future<Output = SdkResult<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(std::future::ready(Err(SdkError::storage(
            "read-only snapshot",
        ))))
    }
}

async fn build_auth_snapshot(
    state: &AppState,
    caller: &AuthenticatedCaller,
    deadline: Instant,
) -> Result<OverviewAuthSnapshot, CoreError> {
    // Acquire ONE consistent preset revision asynchronously under the shared deadline.
    // On timeout, dropping the future cancels the async lock wait so the caller releases
    // its overview permit immediately without stranding a blocking thread.
    let presets_json = tokio::time::timeout_at(
        deadline.into(),
        state
            .sso_store
            .try_read(|st| serde_json::to_value(&st.role_presets)),
    )
    .await
    .map_err(|_| CoreError::Overloaded)?
    .map_err(authorization_error)?
    .map_err(|_| CoreError::Overloaded)?;

    // Bulk-load the overlay once through SDK read-time normalization (preserving legacy stored
    // presets in O(N) time); SnapshotKv::role_presets_snapshot returns Ok(None) so subsequent
    // authorize_project_access calls read the normalized map directly in O(1).
    let kv: Arc<dyn KvStore> = Arc::new(SnapshotKv(Mutex::new(Some(presets_json))));
    let snapshot_roles = RoleRegistry::new_with_kv(state.roles.catalog().clone(), kv)
        .await
        .map_err(authorization_error)?;
    if Instant::now() >= deadline {
        return Err(CoreError::Overloaded);
    }

    let mut wildcard_scopes = Vec::new();
    let mut specific_ids = HashSet::new();
    for scope in &caller.principal.scopes {
        if scope.project_id == "*" {
            wildcard_scopes.push(scope.clone());
        } else if validate_product_id(&scope.project_id).is_ok() {
            // Skip non-canonical SealLink project IDs so unrelated grants never abort overview.
            specific_ids.insert(scope.project_id.clone());
        }
    }
    let base_principal = Principal {
        scopes: wildcard_scopes,
        ..caller.principal.clone()
    };
    let all_products = match snapshot_roles.authorize_project_access(
        &base_principal,
        "wildcard-probe",
        CAP_ISSUES_READ,
        "",
    ) {
        Ok(()) => true,
        Err(err) => {
            if err.http_status().is_server_error() {
                return Err(CoreError::Overloaded);
            }
            false
        }
    };
    if all_products {
        return Ok(OverviewAuthSnapshot {
            all_products: true,
            allowed_ids: HashSet::new(),
        });
    }
    let mut allowed_ids = HashSet::with_capacity(specific_ids.len());
    for id in specific_ids {
        if Instant::now() >= deadline {
            return Err(CoreError::Overloaded);
        }
        match snapshot_roles.authorize_project_access(&caller.principal, &id, CAP_ISSUES_READ, "") {
            Ok(()) => {
                allowed_ids.insert(id);
            }
            Err(err) if err.http_status().is_server_error() => return Err(CoreError::Overloaded),
            Err(_) => {}
        }
    }
    Ok(OverviewAuthSnapshot {
        all_products: false,
        allowed_ids,
    })
}

pub(crate) async fn overview(
    state: &AppState,
    parts: &Parts,
    caller: AuthenticatedCaller,
) -> Result<Response, CoreError> {
    let env = overview_env(parts)?;
    let permit = state
        .overview_permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::Overloaded)?;
    let deadline = Instant::now() + state.overview_timeout;
    let now_ns = (state.now_ns)();
    let snapshot = build_auth_snapshot(state, &caller, deadline).await?;
    let data = state
        .store
        .read_overview_with_deadline(env, now_ns, permit, deadline, move |id| {
            if snapshot.all_products || snapshot.allowed_ids.contains(id) {
                AuthorizedProductScope::from_verified_rbac(id).map(Some)
            } else {
                Ok(None)
            }
        })
        .await?;
    Ok(Json(data).into_response())
}

// Authority::port_u16 alone cannot distinguish an absent port from an invalid one.
fn parse_authority(raw: &str) -> Result<(String, Option<u16>), CoreError> {
    if raw.contains('@') {
        return Err(Forbidden);
    }
    let authority = raw.parse::<Authority>().map_err(|_| Forbidden)?;
    let host = authority.host();
    let suffix = raw.strip_prefix(host).ok_or(Forbidden)?;
    let port = if suffix.is_empty() {
        None
    } else {
        let digits = suffix.strip_prefix(':').ok_or(Forbidden)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Forbidden);
        }
        Some(digits.parse::<u16>().map_err(|_| Forbidden)?)
    };
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let address = ip.parse::<Ipv6Addr>().map_err(|_| Forbidden)?;
        return Ok((address.to_string(), port));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253
        || name.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Forbidden);
    }
    Ok((host.to_ascii_lowercase(), port))
}

// Bare IPv6 literals are a configuration convenience only. HTTP requires brackets.
fn allowed_authority(entry: &str) -> Result<(String, Option<u16>), CoreError> {
    if let Ok(ip) = entry.parse::<Ipv6Addr>() {
        return Ok((ip.to_string(), None));
    }
    parse_authority(entry)
}

pub(crate) fn valid_allowed_host(entry: &str) -> bool {
    allowed_authority(entry).is_ok()
}

/// Return the validated HTTP authority, including any explicit port, for Origin checks.
pub fn validate_host_header(
    host: Option<&str>,
    loopback: bool,
    allowlist: &[String],
) -> Result<String, CoreError> {
    let raw = host.ok_or(Forbidden)?;
    let (name, port) = parse_authority(raw)?;
    let allowed = if allowlist.is_empty() {
        loopback && (name == "localhost" || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
    } else {
        allowlist.iter().any(|entry| {
            allowed_authority(entry).is_ok_and(|(listed, required_port)| {
                listed == name && (required_port.is_none() || required_port == port)
            })
        })
    };
    if !allowed {
        return Err(Forbidden);
    }
    Ok(raw.to_owned())
}

/// An Authorization header never exempts a request that also carries cookies.
pub fn validate_cookie_origin(
    method: &Method,
    has_cookie: bool,
    _has_bearer: bool,
    host: &str,
    origin: Option<&str>,
    expected_scheme: &str,
) -> Result<(), CoreError> {
    if !has_cookie {
        return Ok(());
    }
    let Some(raw) = origin else {
        return match *method {
            Method::GET | Method::HEAD | Method::OPTIONS => Ok(()),
            _ => Err(Forbidden),
        };
    };
    let (scheme, authority) = raw.split_once("://").ok_or(Forbidden)?;
    let default_port = match expected_scheme {
        "http" => 80,
        "https" => 443,
        _ => return Err(Forbidden),
    };
    if !scheme.eq_ignore_ascii_case(expected_scheme) {
        return Err(Forbidden);
    }
    let (name, port) = parse_authority(host)?;
    let (origin_name, origin_port) = parse_authority(authority)?;
    if name != origin_name || port.unwrap_or(default_port) != origin_port.unwrap_or(default_port) {
        return Err(Forbidden);
    }
    Ok(())
}

pub(crate) fn check_request(state: &AppState, request: &Request) -> Result<(), CoreError> {
    let headers = request.headers();
    let host = validate_host_header(
        single(headers, "host", Forbidden)?,
        state.loopback,
        &state.allowed_hosts,
    )?;
    if let Some(scheme) = request.uri().scheme_str()
        && !scheme.eq_ignore_ascii_case(state.expected_scheme)
    {
        return Err(Forbidden);
    }
    if let Some(authority) = request.uri().authority()
        && parse_authority(authority.as_str())? != parse_authority(&host)?
    {
        return Err(Forbidden);
    }
    // Ingest rejects all cookies itself with INGEST_UNAUTHORIZED.
    if request.uri().path().starts_with("/v1/ingest/") || !headers.contains_key(header::COOKIE) {
        return Ok(());
    }
    validate_cookie_origin(
        request.method(),
        true,
        headers.contains_key(header::AUTHORIZATION),
        &host,
        single(headers, "origin", Forbidden)?,
        state.expected_scheme,
    )
}
