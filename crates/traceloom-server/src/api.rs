use axum::{
    Json,
    extract::{FromRequestParts, Path},
    response::{IntoResponse, Response},
};
use http::{HeaderValue, StatusCode};
use seallink_sdk::{
    AdminCaller, AuthenticatedCaller, ProjectScope, SdkError, SuperadminCaller, model::upsert_scope,
};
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
    rbac::{authorization_error, authorize_product, authorize_visible_checked, check_visibility},
    router::{Input, Route},
    webui,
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

pub(crate) fn auth_error(e: SdkError) -> CoreError {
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

const CREATOR_GRANTS: &str = "traceloom_creator_grants_v1";

async fn create_product(
    state: &AppState,
    caller: &AuthenticatedCaller,
    req: Product,
) -> Result<ProductRecord, CoreError> {
    let id = req.product_id.as_str();
    let display = req.display_name.as_deref().unwrap_or(id);
    let actor = &caller.principal.actor_id;
    let now = state.sso.sdk.now();
    if caller.principal.is_superadmin() {
        return state
            .store
            .create_product_with_creator(id, display, now, Some(actor), false)
            .await;
    }

    let row = state
        .store
        .begin_admin_product_create(id, display, now, actor)
        .await?;
    // A retry may arrive after the identity write committed but before SQLite
    // cleared pending. Only the receipt, never the current grant, records success.
    state
        .sso_store
        .mutate(|st| {
            let denied = || SdkError::forbidden("creator is no longer an active admin");
            let record = st.records.get_mut(actor).ok_or_else(denied)?;
            let principal = state.sso.sdk.principal(record);
            if !principal.verified
                || principal.disabled
                || principal.global_role != ROLE_ADMIN
                || principal.actor_id != *actor
                || !st
                    .sessions
                    .get(&caller.session.token_hash)
                    .is_some_and(|session| {
                        !session.revoked
                            && session.sub == *actor
                            && session.session_id == caller.session.session_id
                            && session.expires_at > state.sso.sdk.now()
                    })
            {
                return Err(denied());
            }
            let receipts = st
                .system_state
                .entry(CREATOR_GRANTS.to_owned())
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| SdkError::storage("invalid creator grant journal"))?;
            match receipts.get(id) {
                Some(Value::Bool(true)) => return Ok(()),
                Some(_) => return Err(SdkError::storage("invalid creator grant receipt")),
                None => {}
            }
            record.scopes = upsert_scope(
                &record.scopes,
                ProjectScope {
                    project_id: id.to_owned(),
                    level: "admin".into(),
                    preset: ROLE_PRODUCT_ADMIN.into(),
                    dimensions: None,
                },
                false,
            );
            receipts.insert(id.to_owned(), Value::Bool(true));
            Ok(())
        })
        .await
        .map_err(|err| {
            if err.http_status() == StatusCode::FORBIDDEN {
                CoreError::Forbidden
            } else {
                CoreError::Overloaded
            }
        })?;
    state.store.complete_creator_grant(id).await?;
    Ok(row)
}

async fn admin(
    state: &AppState,
    route: Route,
    input: &mut Input,
    caller: &AuthenticatedCaller,
) -> Result<Response, CoreError> {
    let cap = match route {
        Route::ListProducts => CAP_PRODUCTS_READ,
        Route::CreateProduct => CAP_PRODUCTS_CREATE,
        Route::Archive => CAP_PRODUCTS_ARCHIVE,
        _ => return Err(CoreError::NotFound),
    };
    state
        .roles
        .authorize_operation(&caller.principal, cap, "", "")
        .map_err(authorization_error)?;
    match route {
        Route::CreateProduct => {
            let req: Product = body(state, input).await?;
            let row = create_product(state, caller, req).await?;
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
    let scope = authorize_visible_checked(state, caller, id, cap)?;
    let data = state.store.execute_read_query(&scope, &q).await?;
    Ok(Json(ReadResult {
        op: q.op(),
        product_id: id,
        data,
    })
    .into_response())
}

fn session_header(caller: &AuthenticatedCaller) -> Result<HeaderValue, CoreError> {
    HeaderValue::from_str(&caller.session.session_id).map_err(|_| CoreError::Overloaded)
}

pub(crate) async fn execute(
    state: &AppState,
    route: Route,
    input: &mut Input,
) -> Result<Response, CoreError> {
    if input.parts.headers.contains_key(KEY_HEADER) {
        return Err(CoreError::Unauthorized);
    }
    let authenticated = match route {
        Route::ListProducts | Route::CreateProduct => {
            AdminCaller::from_request_parts(&mut input.parts, state)
                .await
                .map(AdminCaller::into_inner)
        }
        Route::Archive => SuperadminCaller::from_request_parts(&mut input.parts, state)
            .await
            .map(SuperadminCaller::into_inner),
        _ => AuthenticatedCaller::from_request_parts(&mut input.parts, state).await,
    };
    let caller = match authenticated {
        Ok(caller) => caller,
        Err(err) if matches!(route, Route::UiProducts | Route::UiOverview) => {
            return Err(if err.http_status().is_server_error() {
                CoreError::Overloaded
            } else {
                CoreError::Unauthorized
            });
        }
        // The SDK role extractors discard the authenticated session on denial.
        // Recover only the binding for the refusal, never proceed to the operation.
        Err(err)
            if err.http_status() == StatusCode::FORBIDDEN
                && matches!(
                    route,
                    Route::ListProducts | Route::CreateProduct | Route::Archive
                ) =>
        {
            let caller = AuthenticatedCaller::from_request_parts(&mut input.parts, state)
                .await
                .map_err(auth_error)?;
            input.session_id = Some(session_header(&caller)?);
            return Err(CoreError::Forbidden);
        }
        Err(err) => return Err(auth_error(err)),
    };
    input.session_id = Some(session_header(&caller)?);
    match route {
        Route::CreateProduct | Route::ListProducts | Route::Archive => {
            return admin(state, route, input, &caller).await;
        }
        Route::UiProducts => return webui::products(state, &input.parts, &caller).await,
        Route::UiOverview => return webui::overview(state, &input.parts, caller).await,
        _ => {}
    }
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
