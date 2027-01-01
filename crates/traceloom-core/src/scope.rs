use crate::{CoreError, keys::valid_key_id};
use alloc::string::String;

fn validate_slug(s: &str, max: usize) -> Result<(), CoreError> {
    if !(1..=max).contains(&s.len())
        || !s.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && matches!(b, b'_' | b'-'))
        })
    {
        return Err(CoreError::ValidationFailed);
    }
    Ok(())
}

pub fn validate_product_id(s: &str) -> Result<(), CoreError> {
    validate_slug(s, 64)
}

pub fn validate_env(s: &str) -> Result<(), CoreError> {
    validate_slug(s, 32)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedProductScope {
    product_id: String,
}

impl AuthorizedProductScope {
    /// Call only after dynamic authorization for this canonical product.
    pub fn from_verified_rbac(product_id: &str) -> Result<Self, CoreError> {
        validate_product_id(product_id)?;
        Ok(Self {
            product_id: product_id.into(),
        })
    }

    #[must_use]
    pub fn from_ingest_scope(scope: &AuthorizedIngestScope) -> Self {
        Self {
            product_id: scope.product_id.clone(),
        }
    }

    #[must_use]
    pub fn product_id(&self) -> &str {
        &self.product_id
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedIngestScope {
    product_id: String,
    env: String,
    key_id: String,
}

impl AuthorizedIngestScope {
    /// Bind the authenticated key row, never a payload's routing fields.
    pub fn from_verified_ingest_key(
        product_id: &str,
        env: &str,
        key_id: &str,
    ) -> Result<Self, CoreError> {
        if validate_product_id(product_id).is_err()
            || validate_env(env).is_err()
            || !valid_key_id(key_id)
        {
            return Err(CoreError::IngestUnauthorized);
        }
        Ok(Self {
            product_id: product_id.into(),
            env: env.into(),
            key_id: key_id.into(),
        })
    }

    #[must_use]
    pub fn product_id(&self) -> &str {
        &self.product_id
    }

    #[must_use]
    pub fn env(&self) -> &str {
        &self.env
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}
