use std::time::Duration;

use axum::{
    Extension, Json, RequestExt, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use http::{HeaderMap, HeaderValue, Method, header, request::Parts};
use http_body_util::BodyExt;
use obs_kit_rs::{axum::ObsTraceLayer, trace::RequestContext};
use seallink_sdk::axum::{
    MAX_JSON_BODY, MAX_VERIFY_BODY, admin_router, auth_router, normalize_error_response,
};
use serde_json::json;
use tokio::time::timeout;
use traceloom_core::{CoreError, envelope::validate_transport_headers};

use crate::{AppState, api, ingest, webui};

#[derive(Clone, Copy)]
pub(crate) enum Route {
    Envelope,
    Spans,
    Query,
    Mutate,
    Grep,
    CreateKey,
    ListKeys,
    Rotate,
    Revoke,
    GetWebhook,
    PutWebhook,
    DeleteWebhook,
    CreateProduct,
    ListProducts,
    UiProducts,
    UiOverview,
    Archive,
}

pub fn router(state: AppState) -> Router {
    use Route::*;
    let sessions = auth_router()
        .merge(admin_router())
        .layer(middleware::map_response(normalize_error_response))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admit_sdk_body,
        ))
        .with_state(state.sso.clone());
    let send = |op: Route| post(handle).layer(Extension(op));
    let read = |op: Route| get(handle).layer(Extension(op));
    Router::new()
        .merge(webui::assets())
        .route("/v1/ui/products", read(UiProducts))
        .route("/v1/ui/overview", read(UiOverview))
        .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
        .route(
            "/v1/ingest/envelope",
            send(Envelope).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/v1/ingest/spans",
            send(Spans).layer(DefaultBodyLimit::disable()),
        )
        .route("/v1/products/{product_id}/query", send(Query))
        .route("/v1/products/{product_id}/mutate", send(Mutate))
        .route("/v1/products/{product_id}/grep", send(Grep))
        .route(
            "/v1/products/{product_id}/webhook",
            read(GetWebhook)
                .merge(put(handle).layer(Extension(PutWebhook)))
                .merge(delete(handle).layer(Extension(DeleteWebhook))),
        )
        .route(
            "/v1/products/{product_id}/keys",
            read(ListKeys).merge(send(CreateKey)),
        )
        .route(
            "/v1/products/{product_id}/keys/{key_id}/rotate",
            send(Rotate),
        )
        .route(
            "/v1/products/{product_id}/keys/{key_id}/revoke",
            send(Revoke),
        )
        .route(
            "/v1/admin/products",
            read(ListProducts).merge(send(CreateProduct)),
        )
        .route("/v1/admin/products/{product_id}/archive", send(Archive))
        .fallback(|ctx: RequestContext| async move { problem(&ctx, CoreError::NotFound) })
        .layer(DefaultBodyLimit::max(64 * 1024))
        .merge(sessions)
        .layer(middleware::from_fn_with_state(state.clone(), check_host))
        .layer(ObsTraceLayer::edge())
        .layer(middleware::map_response(webui::secure_response))
        .with_state(state)
}

async fn admit_sdk_body(
    State(state): State<AppState>,
    ctx: RequestContext,
    mut request: Request,
    next: Next,
) -> Response {
    let encoding = single(
        request.headers(),
        "content-encoding",
        CoreError::UnsupportedContentEncoding,
    );
    if !encoding.is_ok_and(|value| value.is_none_or(|s| s.eq_ignore_ascii_case("identity"))) {
        let mut response = problem(&ctx, CoreError::UnsupportedContentEncoding);
        close(&mut response);
        Input::new(request).drain().await;
        return response;
    }
    let path = request.uri().path();
    let identity_admin = path.starts_with("/v1/sso/")
        || path.starts_with("/auth/admin/")
        || path.starts_with("/auth/invites/")
        || path == "/v1/roles"
        || path.starts_with("/v1/roles/");
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        let response = next.run(request).await;
        if identity_admin && response.status() == http::StatusCode::FORBIDDEN {
            return problem(&ctx, CoreError::Forbidden);
        }
        return response;
    }
    let cap = if request.uri().path() == "/auth/verify" {
        MAX_VERIFY_BODY
    } else {
        MAX_JSON_BODY
    };
    let limit = body_reservation(request.headers(), cap);
    let _permit = match limit.and_then(|limit| state.admission.reserve(limit)) {
        Ok(permit) => permit,
        Err(error) => {
            let mut response = problem(&ctx, error);
            close(&mut response);
            return response;
        }
    };
    // The SDK only defines GET and DELETE on individual preset paths.
    // Check the break-glass gate before dispatch (including POST on a slug).
    let path = request.uri().path();
    let preset = path == "/v1/roles"
        || path.starts_with("/v1/roles/")
        || path == "/auth/admin/presets"
        || path.starts_with("/auth/admin/presets/");
    if preset
        && matches!(*request.method(), Method::POST | Method::DELETE)
        && let Err(error) = request
            .extract_parts_with_state::<seallink_sdk::SuperadminCaller, _>(&state)
            .await
    {
        let mut response = problem(&ctx, api::auth_error(error));
        if !Input::new(request).drain().await {
            close(&mut response);
        }
        return response;
    }
    let response = next.run(request).await;
    if identity_admin && response.status() == http::StatusCode::FORBIDDEN {
        return problem(&ctx, CoreError::Forbidden);
    }
    response
}

async fn check_host(
    State(state): State<AppState>,
    ctx: RequestContext,
    request: Request,
    next: Next,
) -> Response {
    if let Err(error) = webui::check_request(&state, &request) {
        let mut response = problem(&ctx, error);
        close(&mut response);
        Input::new(request).drain().await;
        return response;
    }
    // The listener delegates transfer coding entirely to Hyper. Never reuse
    // that connection for another request, including on SDK and asset routes.
    let transfer_encoded = request.headers().contains_key(header::TRANSFER_ENCODING);
    let mut response = next.run(request).await;
    if transfer_encoded {
        close(&mut response);
    }
    response
}

fn problem(ctx: &RequestContext, error: CoreError) -> Response {
    let mut response = error.to_problem_details(ctx).into_response();
    if error.requires_retry_after() {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

fn close(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
}

async fn handle(
    State(state): State<AppState>,
    ctx: RequestContext,
    Extension(route): Extension<Route>,
    request: Request,
) -> Response {
    let mut input = Input::new(request);
    let result = match route {
        Route::Envelope | Route::Spans => ingest::receive(&state, route, &mut input).await,
        _ => api::execute(&state, route, &mut input).await,
    };
    let mut response = result.unwrap_or_else(|e| problem(&ctx, e));
    if let Some(session) = input.session_id.take() {
        response
            .headers_mut()
            .insert("x-traceloom-session", session);
    }
    if !input.consumed && (input.failed || !input.drain().await) {
        close(&mut response);
    }
    response
}

pub(crate) struct Input {
    pub parts: Parts,
    pub session_id: Option<HeaderValue>,
    body: Body,
    consumed: bool,
    failed: bool,
}

pub(crate) fn single<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
    error: CoreError,
) -> Result<Option<&'a str>, CoreError> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(error);
    }
    first.map(|v| v.to_str().map_err(|_| error)).transpose()
}

fn body_reservation(headers: &HeaderMap, cap: usize) -> Result<usize, CoreError> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        if headers.contains_key(header::CONTENT_LENGTH) {
            return Err(CoreError::InvalidJson);
        }
        return Ok(cap);
    }
    let Some(length) = single(headers, "content-length", CoreError::InvalidJson)? else {
        return Ok(cap);
    };
    if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidJson);
    }
    length
        .parse::<usize>()
        .ok()
        .filter(|n| *n <= cap)
        .ok_or(CoreError::PayloadTooLarge)
}

impl Input {
    fn new(request: Request) -> Self {
        let (parts, body) = request.into_parts();
        Self {
            parts,
            session_id: None,
            body,
            consumed: false,
            failed: false,
        }
    }

    /// Return the reservation needed before polling the first frame.
    pub fn body_limit(&self, cap: usize) -> Result<usize, CoreError> {
        let headers = &self.parts.headers;
        let encoding = single(
            headers,
            "content-encoding",
            CoreError::UnsupportedContentEncoding,
        )?;
        let media = single(headers, "content-type", CoreError::UnsupportedMediaType);
        validate_transport_headers(encoding, media.unwrap_or(None))?;
        body_reservation(headers, cap)
    }

    pub async fn read(&mut self, limit: usize) -> Result<Vec<u8>, CoreError> {
        self.failed = true;
        let result = timeout(Duration::from_secs(10), async {
            let mut bytes = Vec::with_capacity(limit);
            while let Some(frame) = self.body.frame().await {
                let frame = frame.map_err(|_| CoreError::InvalidJson)?;
                if let Some(data) = frame.data_ref() {
                    if data.len() > limit - bytes.len() {
                        return Err(CoreError::PayloadTooLarge);
                    }
                    bytes.extend_from_slice(data);
                }
            }
            Ok(bytes)
        })
        .await
        .map_err(|_| CoreError::Overloaded)??;
        self.consumed = true;
        Ok(result)
    }

    // Bounded discard only after a verdict, so an HTTP/1.1 peer can receive
    // the refusal before a reset. Never trigger a pending 100 Continue.
    async fn drain(&mut self) -> bool {
        if self.parts.headers.contains_key(header::EXPECT) {
            return false;
        }
        timeout(Duration::from_millis(100), async {
            let mut left = 576 * 1024;
            while let Some(frame) = self.body.frame().await {
                let Ok(frame) = frame else { return false };
                if let Some(data) = frame.data_ref() {
                    if data.len() > left {
                        return false;
                    }
                    left -= data.len();
                }
            }
            true
        })
        .await
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_header_follows_the_refusal_code() -> Result<(), Box<dyn std::error::Error>> {
        let ctx = RequestContext::new_root()?;
        for (error, retry) in [
            (CoreError::RateLimited, Some("1")),
            (CoreError::DedupQuotaExceeded, None),
            (CoreError::Overloaded, Some("1")),
            (CoreError::InsufficientStorage, None),
        ] {
            let response = problem(&ctx, error);
            assert_eq!(response.status().as_u16(), error.http_status());
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .map(HeaderValue::to_str)
                    .transpose()?,
                retry
            );
        }
        Ok(())
    }
}
