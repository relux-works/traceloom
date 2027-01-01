use axum::{
    Json,
    extract::{FromRequestParts, Path},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use seallink_sdk::{AuthenticatedCaller, SdkError, SuperadminCaller};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use traceloom_core::{
    CoreError,
    query::{FtsLiteralQuery, ReadQuery, parse_mutation_dsl, parse_read_dsl},
    rbac::*,
    sanitize::sanitize_text,
    scope::validate_product_id,
};
use traceloom_store::ProductRecord;

use crate::{
    AppState,
    ingest::KEY_HEADER,
    rbac::{authorize_product, authorize_visible, check_visibility},
    router::{Input, Route},
};

#[derive(Deserialize)]
struct Target {
    product_id: String,
    key_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dsl {
    dsl: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grep {
    query: String,
    env: Option<String>,
    take: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    env: String,
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotation {
    drain_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Product {
    product_id: String,
    display_name: Option<String>,
}

async fn body<T: DeserializeOwned>(state: &AppState, input: &mut Input) -> Result<T, CoreError> {
    let limit = input.body_limit(64 * 1024)?;
    let _permit = state.admission.reserve(limit)?;
    let bytes = input.read(limit).await?;
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(CoreError::InvalidJson);
    }
    serde_json::from_slice(&bytes).map_err(|e| {
        if !e.is_data() {
            CoreError::InvalidJson
        } else if e.to_string().starts_with("unknown field ") {
            CoreError::UnknownField
        } else {
            CoreError::ValidationFailed
        }
    })
}

fn auth_error(e: SdkError) -> CoreError {
    match e.http_status() {
        StatusCode::FORBIDDEN => CoreError::Forbidden,
        StatusCode::UNSUPPORTED_MEDIA_TYPE => CoreError::UnsupportedMediaType,
        code if code.is_server_error() => CoreError::Overloaded,
        _ => CoreError::Unauthorized,
    }
}

async fn target(state: &AppState, input: &mut Input) -> Result<Target, CoreError> {
    Path::<Target>::from_request_parts(&mut input.parts, state)
        .await
        .map(|Path(path)| path)
        .map_err(|_| CoreError::NotFound)
}

fn product(row: ProductRecord) -> Value {
    json!({
        "product_id": row.product_id,
        "display_name": row.display_name,
        "status": if row.archived { "archived" } else { "active" },
        "created_at": row.created_at,
    })
}

async fn admin(
    state: &AppState,
    route: Route,
    input: &mut Input,
    _caller: SuperadminCaller,
) -> Result<Response, CoreError> {
    match route {
        Route::CreateProduct => {
            let req: Product = body(state, input).await?;
            let display = req.display_name.as_deref().unwrap_or(&req.product_id);
            let row = state
                .store
                .create_product(&req.product_id, display, state.sso.sdk.now())
                .await?;
            Ok((StatusCode::CREATED, Json(product(row))).into_response())
        }
        Route::ListProducts => {
            let products: Vec<_> = state
                .store
                .list_products()
                .await?
                .into_iter()
                .map(product)
                .collect();
            Ok(Json(json!({ "products": products })).into_response())
        }
        Route::Archive => {
            let id = target(state, input).await?.product_id;
            validate_product_id(&id).map_err(|_| CoreError::NotFound)?;
            Ok(Json(product(state.store.archive_product(&id).await?)).into_response())
        }
        _ => Err(CoreError::NotFound),
    }
}

#[derive(Serialize)]
struct ReadResult<'a> {
    op: &'static str,
    product_id: &'a str,
    data: traceloom_store::QueryResponseData,
}

async fn query(
    state: &AppState,
    input: &mut Input,
    caller: &AuthenticatedCaller,
    id: &str,
) -> Result<Response, CoreError> {
    check_visibility(state, caller, id).await?;
    let Dsl { dsl } = body(state, input).await?;
    // The capacity profile spells the simple issues limit as a named argument.
    // Forward only decimal limits to the same bounded DSL parser as the CLI.
    let q = if let Some(n) = dsl
        .strip_prefix("issues(take=")
        .and_then(|s| s.strip_suffix(')'))
        .filter(|n| !n.is_empty() && n.len() <= 20 && n.bytes().all(|b| b.is_ascii_digit()))
    {
        parse_read_dsl(&format!("issues() take {n}"))?
    } else {
        parse_read_dsl(&dsl)?
    };
    let cap = match q {
        ReadQuery::Events { .. } => CAP_EVENTS_READ,
        ReadQuery::Trace { .. } => CAP_TRACES_READ,
        ReadQuery::Issues { .. }
        | ReadQuery::Detail { .. }
        | ReadQuery::Regressions { .. }
        | ReadQuery::Stats { .. } => CAP_ISSUES_READ,
    };
    let scope = authorize_visible(state, caller, id, cap)?;
    let data = state.store.execute_read_query(&scope, &q).await?;
    Ok(Json(ReadResult {
        op: q.op(),
        product_id: id,
        data,
    })
    .into_response())
}

pub(crate) async fn execute(
    state: &AppState,
    route: Route,
    input: &mut Input,
) -> Result<Response, CoreError> {
    if input.parts.headers.contains_key(KEY_HEADER) {
        return Err(CoreError::Unauthorized);
    }
    if matches!(
        route,
        Route::CreateProduct | Route::ListProducts | Route::Archive
    ) {
        let caller = SuperadminCaller::from_request_parts(&mut input.parts, state)
            .await
            .map_err(auth_error)?;
        return admin(state, route, input, caller).await;
    }
    let caller = AuthenticatedCaller::from_request_parts(&mut input.parts, state)
        .await
        .map_err(auth_error)?;
    let Target { product_id, key_id } = target(state, input).await?;
    let cap = match route {
        Route::Query => return query(state, input, &caller, &product_id).await,
        Route::Mutate => CAP_ISSUES_TRIAGE,
        Route::Grep => CAP_SEARCH_READ,
        Route::GetWebhook | Route::PutWebhook | Route::DeleteWebhook => CAP_WEBHOOK_MANAGE,
        Route::ListKeys | Route::CreateKey | Route::Rotate | Route::Revoke => CAP_KEYS_MANAGE,
        _ => return Err(CoreError::NotFound),
    };
    let scope = authorize_product(state, &caller, &product_id, cap).await?;
    let store = &state.store;
    let now = || state.sso.sdk.now();
    let data = match route {
        Route::Mutate => {
            let req: Dsl = body(state, input).await?;
            let cmd = parse_mutation_dsl(&req.dsl)?;
            let issue = store.execute_mutation(&scope, &cmd, now()).await?;
            json!({ "op": cmd.op(), "product_id": product_id, "issue": issue })
        }
        Route::Grep => {
            let req: Grep = body(state, input).await?;
            let q = FtsLiteralQuery::parse(&req.query)?;
            let hits = store
                .execute_grep(&scope, &q, req.env.as_deref(), req.take.unwrap_or(50))
                .await?;
            json!({
                "product_id": product_id, "query": sanitize_text(&req.query, 256, true),
                "match_expr": sanitize_text(q.match_expr(), 272, true), "items": hits,
            })
        }
        Route::GetWebhook => {
            let record = store.get_webhook(&scope).await?;
            if record.url.is_empty() {
                json!({ "enabled": false })
            } else {
                json!(record)
            }
        }
        Route::PutWebhook => {
            let update = body(state, input).await?;
            json!(store.put_webhook(&scope, update, now()).await?)
        }
        Route::DeleteWebhook => {
            let record = store.delete_webhook(&scope, now()).await?;
            json!({ "enabled": record.enabled })
        }
        Route::CreateKey => {
            let req: Key = body(state, input).await?;
            let label = req.label.as_deref().unwrap_or(&req.env);
            let row = store
                .create_ingest_key(&scope, &req.env, label, now())
                .await?;
            return Ok((
                StatusCode::CREATED,
                Json(json!({
                    "product_id": product_id, "env": row.metadata.env,
                    "key_id": row.metadata.key_id, "state": row.metadata.state,
                    "plaintext_key": row.plaintext_key.as_str(),
                })),
            )
                .into_response());
        }
        Route::ListKeys => {
            let keys = store.list_ingest_keys(&scope).await?;
            json!({ "product_id": product_id, "keys": keys })
        }
        Route::Rotate => {
            let req: Rotation = body(state, input).await?;
            let id = key_id.ok_or(CoreError::NotFound)?;
            let row = store
                .rotate_ingest_key(&scope, &id, req.drain_secs, now())
                .await?;
            json!({
                "old_key_id": row.old_key.key_id, "old_state": row.old_key.state,
                "drain_until": row.old_key.drain_until,
                "new_key_id": row.new_key.key_id, "new_state": row.new_key.state,
                "plaintext_key": row.plaintext_key.as_str(),
            })
        }
        Route::Revoke => {
            let id = key_id.ok_or(CoreError::NotFound)?;
            let row = store.revoke_ingest_key(&scope, &id, now()).await?;
            json!({ "key_id": row.key_id, "state": row.state, "revoked_at": row.revoked_at })
        }
        _ => return Err(CoreError::NotFound),
    };
    Ok(Json(data).into_response())
}
