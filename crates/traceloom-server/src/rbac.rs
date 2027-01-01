use seallink_sdk::{AuthenticatedCaller, CapabilityLevel, Catalog, RolePreset, SdkError};
use traceloom_core::{AuthorizedProductScope, CoreError, rbac::*, scope::validate_product_id};

use crate::AppState;

#[must_use]
pub fn traceloom_catalog() -> Catalog {
    let names = |caps: &[&str]| caps.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let preset = |slug: &str, scope: &str| RolePreset {
        slug: slug.into(),
        scope: scope.into(),
        description: slug.replace('_', " "),
        capabilities: names(preset_capabilities(slug)),
        builtin: true,
    };
    let levels = [
        ("read", ROLE_VIEWER),
        ("write", ROLE_TRIAGER),
        ("admin", ROLE_PRODUCT_ADMIN),
    ];
    let mut capabilities = names(ATOMIC_CAPABILITIES);
    for admin_cap in [
        CAP_SSO_APPROVE,
        CAP_SSO_INVITE,
        CAP_USERS_MANAGE,
        CAP_ROLES_MANAGE,
    ] {
        capabilities.push(admin_cap.to_owned());
    }
    Catalog {
        capabilities,
        builtins: vec![
            preset(ROLE_VIEWER, "project"),
            preset(ROLE_TRIAGER, "project"),
            preset(ROLE_PRODUCT_ADMIN, "project"),
            preset(ROLE_ADMIN, "global"),
            preset(ROLE_SUPERADMIN, "global"),
            preset(ROLE_USER, "global"),
            preset(ROLE_GUEST, "global"),
        ],
        level_to_preset: levels.map(|(l, p)| (l.into(), p.into())).into(),
        preset_to_level: levels.map(|(l, p)| (p.into(), l.into())).into(),
        capability_level_order: [
            (CAP_KEYS_MANAGE, "admin"),
            (CAP_RETENTION_MANAGE, "admin"),
            (CAP_WEBHOOK_MANAGE, "admin"),
            (CAP_ISSUES_TRIAGE, "write"),
            (CAP_ISSUES_READ, "read"),
            (CAP_EVENTS_READ, "read"),
            (CAP_TRACES_READ, "read"),
            (CAP_SEARCH_READ, "read"),
        ]
        .map(|(cap, level)| CapabilityLevel {
            cap: cap.into(),
            level: level.into(),
        })
        .into(),
        break_glass_capabilities: vec![
            CAP_SUPERADMIN_MANAGE.into(),
            CAP_ROLES_MANAGE.into(),
            CAP_PRODUCTS_ARCHIVE.into(),
        ],
    }
}

pub(crate) fn authorization_error(err: SdkError) -> CoreError {
    if err.http_status().is_server_error() {
        CoreError::Overloaded
    } else {
        CoreError::Forbidden
    }
}

pub(crate) async fn check_visibility(
    state: &AppState,
    caller: &AuthenticatedCaller,
    product_id: &str,
) -> Result<(), CoreError> {
    validate_product_id(product_id).map_err(|_| CoreError::NotFound)?;
    if !state.store.product_exists_active(product_id).await? {
        return Err(CoreError::NotFound);
    }
    // principal_caps alone silently returns zero on registry I/O failure.
    let caps = state
        .roles
        .try_principal_capabilities(&caller.principal, product_id)
        .map_err(authorization_error)?;
    if state.roles.catalog().cap_mask(&caps) & state.product_domain_mask == 0 {
        return Err(CoreError::NotFound);
    }
    Ok(())
}

pub(crate) async fn authorize_product(
    state: &AppState,
    caller: &AuthenticatedCaller,
    product_id: &str,
    required_cap: &str,
) -> Result<AuthorizedProductScope, CoreError> {
    check_visibility(state, caller, product_id).await?;
    authorize_visible_checked(state, caller, product_id, required_cap)
}

pub(crate) fn authorize_visible_checked(
    state: &AppState,
    caller: &AuthenticatedCaller,
    product_id: &str,
    required_cap: &str,
) -> Result<AuthorizedProductScope, CoreError> {
    state
        .roles
        .authorize_project_access(&caller.principal, product_id, required_cap, "")
        .map_err(authorization_error)?;
    AuthorizedProductScope::from_verified_rbac(product_id)
}
