use std::time::Duration;

use reqwest::{
    Client, Method, StatusCode,
    header::{AUTHORIZATION, HeaderValue},
};
use seallink_sdk::cli_auth::validate_base_url;
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{CliError, output::MAX_RESPONSE_BYTES, sso::IdentityFilter};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const STATUS_PATH: &str = "/auth/me";
pub(crate) const LOGOUT_PATH: &str = "/auth/logout";

pub(crate) struct Request {
    pub path: String,
    method: Method,
    body: Body,
    pub grants: Option<IdentityFilter>,
    pub authenticated: bool,
}

enum Body {
    Empty,
    Json(Value),
    Invite(Zeroizing<String>),
}

#[derive(Serialize)]
struct Registration<'a> {
    invite_token: &'a str,
}

impl Request {
    pub(crate) fn get(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            method: Method::GET,
            body: Body::Empty,
            grants: None,
            authenticated: true,
        }
    }

    pub(crate) fn post(path: impl Into<String>, body: Value) -> Self {
        Self {
            method: Method::POST,
            body: Body::Json(body),
            ..Self::get(path)
        }
    }

    pub(crate) fn register(path: &str, invite: Zeroizing<String>) -> Self {
        Self {
            method: Method::POST,
            body: Body::Invite(invite),
            ..Self::get(path)
        }
    }

    pub(crate) fn secrets<'a>(&'a self, token: Option<&'a str>) -> Vec<&'a str> {
        let mut secrets: Vec<_> = token.into_iter().collect();
        if let Body::Invite(invite) = &self.body {
            secrets.push(invite.as_str());
            secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
        secrets
    }

    pub(crate) fn put(path: impl Into<String>, body: Value) -> Self {
        Self {
            method: Method::PUT,
            ..Self::post(path, body)
        }
    }

    pub(crate) fn delete(path: impl Into<String>) -> Self {
        Self {
            method: Method::DELETE,
            ..Self::get(path)
        }
    }

    pub(crate) fn public(mut self) -> Self {
        self.authenticated = false;
        self
    }
}

pub(crate) struct ApiClient {
    pub base_url: String,
    http: Client,
}

impl ApiClient {
    pub(crate) fn new(raw_url: &str) -> Result<Self, CliError> {
        let base_url = validate_base_url(raw_url, false).map_err(|_| {
            CliError::usage(
                "INVALID_URL",
                "Use a valid HTTPS base URL or HTTP at 127.0.0.1, localhost, or [::1].",
            )
        })?;
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .resolve("localhost", ([127, 0, 0, 1], 0).into())
            .build()
            .map_err(|_| CliError::general("HTTP_CLIENT", "HTTP client initialization failed."))?;
        Ok(Self { base_url, http })
    }

    pub(crate) async fn send(
        &self,
        request: &Request,
        token: Option<&str>,
    ) -> Result<Value, CliError> {
        let url = format!("{}{}", self.base_url, request.path);
        let outgoing = self.http.request(request.method.clone(), url);
        let mut outgoing = match &request.body {
            Body::Empty => outgoing,
            Body::Json(body) => outgoing.json(body),
            Body::Invite(token) => outgoing.json(&Registration {
                invite_token: token.as_str(),
            }),
        };
        if let Some(token) = token.filter(|_| request.authenticated) {
            let mut value =
                HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| invalid_token())?;
            value.set_sensitive(true);
            outgoing = outgoing.header(AUTHORIZATION, value);
        }
        let mut response = outgoing
            .send()
            .await
            .map_err(|_| CliError::general("HTTP_REQUEST", "HTTP request failed."))?;
        let status = response.status();
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(response_limit(status));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| {
            CliError::response_error(status, "HTTP_BODY", "HTTP response read failed.")
        })? {
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(response_limit(status));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            return Err(CliError::server(status, &bytes, &request.secrets(token)));
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| CliError::general("INVALID_RESPONSE", "Expected a JSON response."))
    }
}

pub(crate) fn validate_token(token: &str) -> Result<(), CliError> {
    let value = token.trim_end_matches('=');
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        || value.starts_with("tlk_")
    {
        return Err(invalid_token());
    }
    Ok(())
}

fn invalid_token() -> CliError {
    CliError::auth("INVALID_TOKEN", "Expected a valid identity session token.")
}

fn response_limit(status: StatusCode) -> CliError {
    CliError::response_error(status, "RESPONSE_LIMIT", "HTTP response exceeds 4 MiB.")
}
