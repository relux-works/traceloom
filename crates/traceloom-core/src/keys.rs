use crate::CoreError::{self, IngestUnauthorized, KeyStateConflict, Overloaded, ValidationFailed};
use alloc::{format, string::String};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_DRAIN_SECS: u64 = 604_800;

// Deliberately exclude Debug, Clone and Serialize on plaintext-bearing types.
pub struct ParsedIngestKey {
    key_id: String,
    secret_bytes: Zeroizing<[u8; 32]>,
}

impl ParsedIngestKey {
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret_bytes
    }

    #[must_use]
    pub fn secret_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.secret_bytes()).into()
    }
}

pub(crate) fn valid_key_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_ingest_key(raw: &str) -> Result<ParsedIngestKey, CoreError> {
    if raw.len() != 64 {
        return Err(IngestUnauthorized);
    }
    let (id, encoded) = raw
        .strip_prefix("tlk_")
        .and_then(|s| s.split_once('.'))
        .filter(|(id, secret)| valid_key_id(id) && secret.len() == 43)
        .ok_or(IngestUnauthorized)?;
    let mut secret_bytes = Zeroizing::new([0; 32]);
    // URL_SAFE_NO_PAD requires zero trailing bits and refuses padding.
    let written = URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut secret_bytes[..])
        .map_err(|_| IngestUnauthorized)?;
    if written != 32 {
        return Err(IngestUnauthorized);
    }
    Ok(ParsedIngestKey {
        key_id: id.into(),
        secret_bytes,
    })
}

/// Hash the decoded secret and compare with the persisted digest.
#[must_use]
pub fn verify_secret_sha256(secret: &[u8; 32], stored: &[u8; 32]) -> bool {
    let digest: [u8; 32] = Sha256::digest(secret).into();
    digest.ct_eq(stored).into()
}

#[must_use]
pub fn dummy_constant_time_verify() -> bool {
    verify_secret_sha256(core::hint::black_box(&[0; 32]), &[0; 32])
}

pub struct GeneratedIngestKey {
    key_id: String,
    secret_sha256: [u8; 32],
    plaintext: Zeroizing<String>,
}

impl GeneratedIngestKey {
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn secret_sha256(&self) -> [u8; 32] {
        self.secret_sha256
    }

    #[must_use]
    pub fn into_plaintext(self) -> Zeroizing<String> {
        self.plaintext
    }
}

pub fn generate_ingest_key() -> Result<GeneratedIngestKey, CoreError> {
    let mut id = [0; 8];
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::fill(&mut id).map_err(|_| Overloaded)?;
    getrandom::fill(&mut secret[..]).map_err(|_| Overloaded)?;
    let key_id = format!("{:016x}", u64::from_be_bytes(id));
    let mut plaintext = Zeroizing::new(String::with_capacity(64));
    plaintext.push_str(&format!("tlk_{key_id}."));
    URL_SAFE_NO_PAD.encode_string(&secret[..], &mut plaintext);
    Ok(GeneratedIngestKey {
        key_id,
        secret_sha256: Sha256::digest(&secret[..]).into(),
        plaintext,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyState {
    Active,
    Draining,
    Revoked,
}

impl KeyState {
    /// Returns the old state, new state and exclusive drain deadline for one commit.
    pub fn rotate(self, now: i64, drain_secs: u64) -> Result<(Self, Self, i64), CoreError> {
        if self != Self::Active {
            return Err(KeyStateConflict);
        }
        if drain_secs > MAX_DRAIN_SECS {
            return Err(ValidationFailed);
        }
        let until = now
            .checked_add_unsigned(drain_secs)
            .ok_or(ValidationFailed)?;
        Ok((Self::Draining, Self::Active, until))
    }

    /// Re-evaluate against the current key row inside the writer transaction.
    pub fn authorize_ingest(self, now: i64, drain_until: Option<i64>) -> Result<(), CoreError> {
        match self {
            Self::Active => Ok(()),
            Self::Draining if drain_until.is_some_and(|until| now < until) => Ok(()),
            _ => Err(IngestUnauthorized),
        }
    }

    #[must_use]
    pub fn revoke(self) -> Self {
        Self::Revoked
    }
}
