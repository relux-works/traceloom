use axum::{
    Json,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, StatusCode, header};
use serde::Serialize;
use traceloom_core::{
    AuthorizedIngestScope, CoreError, SanitizedEnvelope, SanitizedSpanBatch,
    envelope::{MAX_ENVELOPE_BYTES, MAX_SPANS_BYTES},
    keys::{dummy_constant_time_verify, parse_ingest_key, verify_secret_sha256},
};

use crate::{
    AppState,
    router::{Input, Route, single},
};

pub(crate) const KEY_HEADER: &str = "x-traceloom-key";

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthorizedIngestScope, CoreError> {
    use CoreError::IngestUnauthorized;
    if headers.contains_key(header::COOKIE) {
        return Err(IngestUnauthorized);
    }
    let raw = match (
        single(headers, "authorization", IngestUnauthorized)?,
        single(headers, KEY_HEADER, IngestUnauthorized)?,
    ) {
        (Some(value), None) => value.strip_prefix("Bearer ").ok_or(IngestUnauthorized)?,
        (None, Some(value)) => value,
        _ => return Err(IngestUnauthorized),
    };
    let key = parse_ingest_key(raw)?;
    let Some(row) = state.store.lookup_ingest_key(key.key_id()).await? else {
        std::hint::black_box(dummy_constant_time_verify());
        return Err(IngestUnauthorized);
    };
    if !verify_secret_sha256(key.secret_bytes(), &row.secret_sha256) {
        return Err(IngestUnauthorized);
    }
    row.state
        .authorize_ingest(state.sso.sdk.now(), row.drain_until)?;
    AuthorizedIngestScope::from_verified_ingest_key(&row.product_id, &row.env, key.key_id())
}

#[derive(Serialize)]
struct Accepted<T> {
    status: &'static str,
    #[serde(flatten)]
    receipt: T,
}

fn accepted(receipt: impl Serialize) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(Accepted {
            status: "accepted",
            receipt,
        }),
    )
        .into_response()
}

async fn parse<T>(
    state: &AppState,
    scope: &AuthorizedIngestScope,
    input: &mut Input,
    cap: usize,
    sanitize: fn(&[u8]) -> Result<T, CoreError>,
) -> Result<(T, usize), CoreError> {
    let limit = input.body_limit(cap)?;
    let _permit = state.admission.reserve(limit)?;
    let bytes = input.read(limit).await?;
    state.admission.charge(scope.product_id(), bytes.len())?;
    Ok((sanitize(&bytes)?, bytes.len()))
}

pub(crate) async fn receive(
    state: &AppState,
    route: Route,
    input: &mut Input,
) -> Result<Response, CoreError> {
    let scope = authenticate(state, &input.parts.headers).await?;
    if matches!(route, Route::Spans) {
        let (batch, size) = parse(
            state,
            &scope,
            input,
            MAX_SPANS_BYTES,
            SanitizedSpanBatch::parse_and_sanitize,
        )
        .await?;
        let receipt = state
            .store
            .ingest_spans(&scope, batch, size, state.sso.sdk.now())
            .await?;
        Ok(accepted(receipt))
    } else {
        let (event, size) = parse(
            state,
            &scope,
            input,
            MAX_ENVELOPE_BYTES,
            SanitizedEnvelope::parse_and_sanitize,
        )
        .await?;
        let receipt = state
            .store
            .ingest_envelope(&scope, event, size, state.sso.sdk.now())
            .await?;
        Ok(accepted(receipt))
    }
}
