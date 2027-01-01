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
pub const CAP_SUPERADMIN_MANAGE: &str = "superadmin.manage";

pub const ROLE_VIEWER: &str = "viewer";
pub const ROLE_TRIAGER: &str = "triager";
pub const ROLE_PRODUCT_ADMIN: &str = "product_admin";
pub const ROLE_SUPERADMIN: &str = "superadmin";
pub const ROLE_GUEST: &str = "guest";
pub const ROLE_USER: &str = "user";

pub const ATOMIC_CAPABILITIES: &[&str] = &[
    CAP_ISSUES_READ,
    CAP_EVENTS_READ,
    CAP_TRACES_READ,
    CAP_SEARCH_READ,
    CAP_ISSUES_TRIAGE,
    CAP_KEYS_MANAGE,
    CAP_RETENTION_MANAGE,
    CAP_WEBHOOK_MANAGE,
    CAP_SUPERADMIN_MANAGE,
];

#[must_use]
pub fn preset_capabilities(role: &str) -> &'static [&'static str] {
    match role {
        ROLE_VIEWER => &ATOMIC_CAPABILITIES[..4],
        ROLE_TRIAGER => &ATOMIC_CAPABILITIES[..5],
        ROLE_PRODUCT_ADMIN => &ATOMIC_CAPABILITIES[..8],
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
    let caps = preset_capabilities(role);
    if validate_product_id(target_product).is_err()
        || caps.is_empty()
        || (role != ROLE_SUPERADMIN && grant_product != Some(target_product))
    {
        return Err(CoreError::NotFound);
    }
    if ATOMIC_CAPABILITIES.contains(&capability)
        && (caps.contains(&"*") || caps.contains(&capability))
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
