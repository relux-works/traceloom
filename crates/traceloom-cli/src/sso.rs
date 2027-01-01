use std::io::{self, Read};

use seallink_sdk::{
    admin::parse_go_duration,
    model::{is_hex64, validate_role_preset_slug},
    seallink_wire::{schema::validate_sub, script::validate_name_str},
};
use serde_json::{Value, json};
use traceloom_core::scope::validate_product_id;
use zeroize::Zeroizing;

use crate::{
    CliError,
    cli::{GrantFilters, GrantsAction, GrantsCmd, Identity, InviteCmd, SsoCmd},
    client::Request,
};

const APPROVE: &str = "/v1/sso/approve";
const REVOKE: &str = "/v1/sso/revoke";
const INVITES: &str = "/v1/sso/invites";
const IDENTITIES: &str = "/v1/sso/identities";
const MAX_INVITE_BYTES: usize = 16 * 1024;

fn invalid_args() -> CliError {
    CliError::usage("INVALID_ARGUMENTS", "Invalid SSO command arguments.")
}

fn product_required(product: Option<&str>) -> Result<&str, CliError> {
    product.ok_or_else(|| CliError::usage("PRODUCT_REQUIRED", "This command requires --product."))
}

fn validate_name(name: &str) -> Result<(), CliError> {
    validate_name_str(name)
        .map_err(|_| CliError::usage("INVALID_IDENTITY", "Invalid SealLink identity name."))
}

fn validate_role(role: &str) -> Result<(), CliError> {
    validate_role_preset_slug(role)
        .map_err(|_| CliError::usage("INVALID_ROLE", "Invalid SealLink role."))
}

impl Identity {
    fn body(self, product: Option<&str>) -> Result<Value, CliError> {
        let mut body = match (self.name, self.sub) {
            (Some(name), None) => {
                validate_name(&name)?;
                json!({"name": name})
            }
            (None, Some(sub)) => {
                // Accept short operator IDs and canonical SealLink subjects returned by the SDK.
                let short = sub.strip_prefix("sub_").is_some_and(|id| {
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                });
                if !short && validate_sub(&sub).is_err() {
                    return Err(CliError::usage(
                        "INVALID_IDENTITY",
                        "Invalid SealLink subject.",
                    ));
                }
                json!({"sub": sub})
            }
            _ => return Err(invalid_args()),
        };
        if let Some(id) = product {
            body["project_id"] = json!(id);
        }
        Ok(body)
    }
}

impl SsoCmd {
    pub(crate) fn prepare(self, product: Option<&str>) -> Result<Request, CliError> {
        if let Some(id) = product {
            validate_product_id(id)?;
        }
        match self {
            Self::Approve {
                identity,
                role,
                level,
            } => {
                if product.is_some() != level.is_some() {
                    return Err(CliError::usage(
                        "INVALID_ARGUMENTS",
                        "Use --product and --level together.",
                    ));
                }
                let mut body = identity.body(product)?;
                if let Some(level) = level {
                    body["level"] = json!(level);
                }
                if let Some(role) = role {
                    validate_role(&role)?;
                    body["role"] = json!(role);
                }
                Ok(Request::post(APPROVE, body))
            }
            Self::Invite(cmd) => cmd.prepare(product),
            Self::Grants(cmd) => cmd.prepare(product),
            Self::Revoke {
                name,
                sub,
                jti: None,
            } => Ok(Request::post(REVOKE, Identity { name, sub }.body(product)?)),
            Self::Revoke {
                name: None,
                sub: None,
                jti: Some(jti),
            } if product.is_none() => {
                if !is_hex64(&jti) {
                    return Err(CliError::usage(
                        "INVALID_JTI",
                        "Expected 64 lowercase hexadecimal digits.",
                    ));
                }
                Ok(Request::post("/v1/sso/invites/revoke", json!({"jti": jti})))
            }
            Self::Revoke { .. } => Err(invalid_args()),
        }
    }
}

impl InviteCmd {
    fn prepare(self, product: Option<&str>) -> Result<Request, CliError> {
        match self {
            Self::Create {
                level,
                role,
                target,
                ttl,
            } => {
                let mut body = json!({"project_id": product_required(product)?, "level": level});
                if let Some(role) = role {
                    validate_role(&role)?;
                    body["role"] = json!(role);
                }
                if let Some(name) = target {
                    validate_name(&name)?;
                    body["target_name"] = json!(name);
                }
                if let Some(ttl) = ttl {
                    if ttl.trim() != ttl || !matches!(parse_go_duration(&ttl), Some(60..=86_400)) {
                        return Err(CliError::usage(
                            "INVALID_TTL",
                            "Expected an invite duration from 1m to 24h.",
                        ));
                    }
                    body["ttl"] = json!(ttl);
                }
                Ok(Request::post(INVITES, body))
            }
            Self::Register {
                invite_token_stdin: true,
            } => {
                let invalid = || {
                    CliError::usage(
                        "INVALID_INVITE",
                        "Expected one signed invite on stdin (up to 16 KiB).",
                    )
                };
                let mut raw = Zeroizing::new(String::with_capacity(MAX_INVITE_BYTES + 1));
                io::stdin()
                    .lock()
                    .take(MAX_INVITE_BYTES as u64 + 1)
                    .read_to_string(&mut raw)
                    .map_err(|_| invalid())?;
                let token = raw.trim();
                if raw.len() > MAX_INVITE_BYTES
                    || token.is_empty()
                    || token.chars().any(char::is_control)
                {
                    return Err(invalid());
                }
                Ok(Request::register(INVITES, Zeroizing::new(token.to_owned())))
            }
            Self::Register { .. } => Err(invalid_args()),
            Self::List => Ok(Request::get(match product {
                Some(id) => format!("{INVITES}?project_id={id}"),
                None => INVITES.to_owned(),
            })),
        }
    }
}

impl GrantsCmd {
    fn prepare(self, product: Option<&str>) -> Result<Request, CliError> {
        if self.action.is_some() && (self.filters.name.is_some() || self.filters.role.is_some()) {
            return Err(invalid_args());
        }
        match self.action.unwrap_or(GrantsAction::List(self.filters)) {
            GrantsAction::List(GrantFilters { role, name }) => {
                if let Some(name) = &name {
                    validate_name(name)?;
                }
                let path = if let Some(role) = role {
                    validate_role(&role)?;
                    format!("{IDENTITIES}?role={role}")
                } else {
                    IDENTITIES.to_owned()
                };
                let mut request = Request::get(path);
                request.grants = Some(IdentityFilter {
                    name,
                    product: product.map(str::to_owned),
                });
                Ok(request)
            }
            GrantsAction::Set { identity, level } => {
                let mut body = identity.body(Some(product_required(product)?))?;
                body["level"] = json!(level);
                Ok(Request::post(APPROVE, body))
            }
            GrantsAction::Revoke(identity) => Ok(Request::post(
                REVOKE,
                identity.body(Some(product_required(product)?))?,
            )),
        }
    }
}

pub(crate) struct IdentityFilter {
    name: Option<String>,
    product: Option<String>,
}

impl IdentityFilter {
    pub(crate) fn apply(&self, mut response: Value) -> Result<Value, CliError> {
        let Some(Value::Array(mut rows)) = response.get_mut("identities").map(Value::take) else {
            return Err(CliError::general(
                "INVALID_RESPONSE",
                "Expected a list of identities.",
            ));
        };
        rows.retain(|row| {
            self.name.as_ref().is_none_or(|name| row["name"] == *name)
                && self.product.as_ref().is_none_or(|id| {
                    row["scopes"]
                        .as_array()
                        .is_some_and(|scopes| scopes.iter().any(|scope| scope["project_id"] == *id))
                })
        });
        Ok(json!({"identities": rows}))
    }
}
