//! Built-in presets. The server resolves live grants through its shared role registry.
use crate::{CoreError, scope::validate_product_id};

pub const CAP_ISSUES_READ: &str = "issues.read";
pub const CAP_EVENTS_READ: &str = "events.read";
pub const CAP_TRACES_READ: &str = "traces.read";
pub const CAP_SEARCH_READ: &str = "search.read";
pub const CAP_ISSUES_TRIAGE: &str = "issues.triage";
pub const CAP_KEYS_MANAGE: &str = "keys.manage";
pub const CAP_RETENTION_MANAGE: &str = "retention.manage";
pub const CAP_WEBHOOK_MANAGE: &str = "webhook.manage";
pub const CAP_PRODUCTS_READ: &str = "products.read";
pub const CAP_PRODUCTS_CREATE: &str = "products.create";
pub const CAP_PRODUCTS_ARCHIVE: &str = "products.archive";
pub const CAP_SUPERADMIN_MANAGE: &str = "superadmin.manage";
pub const CAP_SSO_APPROVE: &str = "sso.approve";
pub const CAP_SSO_INVITE: &str = "sso.invite";
pub const CAP_USERS_MANAGE: &str = "users.manage";
pub const CAP_ROLES_MANAGE: &str = "roles.manage";

pub const ROLE_VIEWER: &str = "viewer";
pub const ROLE_TRIAGER: &str = "triager";
pub const ROLE_PRODUCT_ADMIN: &str = "product_admin";
pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_SUPERADMIN: &str = "superadmin";
pub const ROLE_GUEST: &str = "guest";
pub const ROLE_USER: &str = "user";

pub const PRODUCT_DOMAIN_CAPABILITIES: &[&str] = &[
    CAP_ISSUES_READ,
    CAP_EVENTS_READ,
    CAP_TRACES_READ,
    CAP_SEARCH_READ,
    CAP_ISSUES_TRIAGE,
    CAP_KEYS_MANAGE,
    CAP_RETENTION_MANAGE,
    CAP_WEBHOOK_MANAGE,
];

pub const ATOMIC_CAPABILITIES: &[&str] = &[
    CAP_ISSUES_READ,
    CAP_EVENTS_READ,
    CAP_TRACES_READ,
    CAP_SEARCH_READ,
    CAP_ISSUES_TRIAGE,
    CAP_KEYS_MANAGE,
    CAP_RETENTION_MANAGE,
    CAP_WEBHOOK_MANAGE,
    CAP_PRODUCTS_READ,
    CAP_PRODUCTS_CREATE,
    CAP_PRODUCTS_ARCHIVE,
    CAP_SUPERADMIN_MANAGE,
];

#[must_use]
pub fn preset_capabilities(role: &str) -> &'static [&'static str] {
    match role {
        ROLE_VIEWER => &[
            CAP_ISSUES_READ,
            CAP_EVENTS_READ,
            CAP_TRACES_READ,
            CAP_SEARCH_READ,
        ],
        ROLE_TRIAGER => &[
            CAP_ISSUES_READ,
            CAP_EVENTS_READ,
            CAP_TRACES_READ,
            CAP_SEARCH_READ,
            CAP_ISSUES_TRIAGE,
        ],
        ROLE_PRODUCT_ADMIN => PRODUCT_DOMAIN_CAPABILITIES,
        ROLE_ADMIN => &[
            CAP_PRODUCTS_CREATE,
            CAP_PRODUCTS_READ,
            CAP_SSO_APPROVE,
            CAP_SSO_INVITE,
            CAP_USERS_MANAGE,
        ],
        ROLE_SUPERADMIN => &["*"],
        _ => &[],
    }
}

pub fn authorize_preset(
    role: &str,
    grant_product: Option<&str>,
    target_product: &str,
    capability: &str,
) -> Result<(), CoreError> {
    authorize_scoped_preset(role, grant_product, None, target_product, capability)
}

pub fn authorize_scoped_preset(
    role: &str,
    grant_product: Option<&str>,
    grant_role: Option<&str>,
    target_product: &str,
    capability: &str,
) -> Result<(), CoreError> {
    let global_caps = preset_capabilities(role);
    // Global operations are decided before any product lookup.
    if matches!(
        capability,
        CAP_PRODUCTS_READ
            | CAP_PRODUCTS_CREATE
            | CAP_PRODUCTS_ARCHIVE
            | CAP_SUPERADMIN_MANAGE
            | CAP_SSO_APPROVE
            | CAP_SSO_INVITE
            | CAP_USERS_MANAGE
            | CAP_ROLES_MANAGE
    ) {
        return if role == ROLE_SUPERADMIN
            || (role == ROLE_ADMIN && global_caps.contains(&capability))
        {
            Ok(())
        } else {
            Err(CoreError::Forbidden)
        };
    }
    if validate_product_id(target_product).is_err() {
        return Err(CoreError::NotFound);
    }
    if role == ROLE_SUPERADMIN {
        return if PRODUCT_DOMAIN_CAPABILITIES.contains(&capability) {
            Ok(())
        } else {
            Err(CoreError::Forbidden)
        };
    }
    let effective_role = grant_role.unwrap_or(role);
    let scoped_caps = preset_capabilities(effective_role);
    if grant_product != Some(target_product)
        || scoped_caps.is_empty()
        || !scoped_caps
            .iter()
            .any(|cap| PRODUCT_DOMAIN_CAPABILITIES.contains(cap))
    {
        return Err(CoreError::NotFound);
    }
    if PRODUCT_DOMAIN_CAPABILITIES.contains(&capability)
        && (scoped_caps.contains(&"*") || scoped_caps.contains(&capability))
    {
        Ok(())
    } else {
        Err(CoreError::Forbidden)
    }
}

#[must_use]
pub fn evaluate_product_rbac(
    role: &str,
    grant_product: Option<&str>,
    target_product: &str,
    capability: &str,
) -> u16 {
    authorize_preset(role, grant_product, target_product, capability)
        .map_or_else(|e| e.http_status(), |()| 200)
}

#[must_use]
pub fn evaluate_scoped_product_rbac(
    role: &str,
    grant_product: Option<&str>,
    grant_role: Option<&str>,
    target_product: &str,
    capability: &str,
) -> u16 {
    authorize_scoped_preset(role, grant_product, grant_role, target_product, capability)
        .map_or_else(|e| e.http_status(), |()| 200)
}
