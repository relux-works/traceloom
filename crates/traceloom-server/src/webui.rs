//! Embedded read-only UI and the HTTP authority checks shared by all routes.

use std::net::{IpAddr, Ipv6Addr};

use axum::{
    Json, Router,
    extract::{FromRequestParts, Request},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use http::{HeaderValue, Method, header, request::Parts, uri::Authority};
use seallink_sdk::AuthenticatedCaller;
use serde_json::json;
use traceloom_core::{CoreError, CoreError::Forbidden, rbac::CAP_ISSUES_READ};

use crate::{AppState, ingest::KEY_HEADER, rbac::authorize_visible, router::single};

pub const CSP_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";

const INDEX: &str = include_str!("../../../webui/index.html");
const JS: &str = include_str!("../../../webui/app.js");
const CSS: &str = include_str!("../../../webui/styles.css");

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
            "/assets/styles.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], CSS) }),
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

pub(crate) async fn products(state: &AppState, parts: &mut Parts) -> Result<Response, CoreError> {
    if parts.headers.contains_key(KEY_HEADER) {
        return Err(CoreError::Unauthorized);
    }
    let caller = AuthenticatedCaller::from_request_parts(parts, state)
        .await
        .map_err(|error| {
            if error.http_status().is_server_error() {
                CoreError::Overloaded
            } else {
                CoreError::Unauthorized
            }
        })?;
    let products: Vec<_> = state
        .store
        .list_products()
        .await?
        .into_iter()
        .filter(|row| {
            !row.archived
                && authorize_visible(state, &caller, &row.product_id, CAP_ISSUES_READ).is_ok()
        })
        .map(|row| json!({"product_id": row.product_id, "display_name": row.display_name}))
        .collect();
    Ok(Json(json!({ "products": products })).into_response())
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
