use crate::{AuthorizedProductScope, CoreError, SanitizedEnvelope, scope::validate_env};
use alloc::{format, string::String, vec::Vec};
use once_cell::sync::Lazy;
use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

static LOCATION: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"(?::[0-9]+){1,2}$").ok());
static SUFFIX: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?:::h[0-9a-f]{16}|(?:::)?\{\{closure\}\}#[0-9]+)+$").ok());
static ADDRESS: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"0x[0-9a-fA-F]+").ok());
static VOLATILE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(concat!(
        r"(?P<hex>0x[0-9a-fA-F]+)",
        r"|\b(?P<uuid>(?i:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}))\b",
        r"|\b(?P<ts>[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}",
        r"(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?)\b",
        r"|\b(?P<ip>(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})\.){3}",
        r"(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2}))\b",
        r"|\b[0-9]{4,}\b",
    ))
    .ok()
});

/// Operates on paths after home-directory redaction.
#[must_use]
pub fn normalize_frame_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    let path = path.strip_prefix("<HOME>/").unwrap_or(&path);
    let path = match path.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => &path[2..],
        _ => path,
    };
    let absolute = path.starts_with('/');
    let mut path = path.trim_start_matches('/');
    // Keep the entire relative tree when it contains a source directory.
    // Otherwise an absolute machine-specific prefix has no stable meaning.
    if absolute
        && !path.split('/').any(|s| {
            matches!(
                s,
                "src" | "lib" | "crates" | "pkg" | "app" | "packages" | "tests"
            )
        })
    {
        path = path.rsplit('/').next().unwrap_or(path);
    }
    match &*LOCATION {
        Some(re) => re.replace(path, "").into_owned(),
        None => path.into(),
    }
}

#[must_use]
pub fn normalize_function(function: &str) -> String {
    let (Some(suffix), Some(address)) = (&*SUFFIX, &*ADDRESS) else {
        return function.into();
    };
    address
        .replace_all(&suffix.replace(function, ""), "<HEX>")
        .into_owned()
}

#[must_use]
pub fn normalize_message(message: &str) -> String {
    let Some(re) = &*VOLATILE else {
        return message.into();
    };
    re.replace_all(message, |caps: &Captures<'_>| {
        if caps.name("hex").is_some() {
            "<HEX>"
        } else if caps.name("uuid").is_some() {
            "<UUID>"
        } else if caps.name("ts").is_some() {
            "<TS>"
        } else if caps.name("ip").is_some() {
            "<IP>"
        } else {
            "<NUM>"
        }
    })
    .into_owned()
}

// The DTO, slug and collection limits bound every field and tuple below u32::MAX.
fn enc(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn compute_fingerprint_v1(
    scope: &AuthorizedProductScope,
    env: &str,
    envelope: &SanitizedEnvelope,
) -> Result<String, CoreError> {
    validate_env(env)?;
    let mut input = Vec::new();
    for s in [
        "v1",
        scope.product_id(),
        env,
        envelope.service(),
        envelope.error_type(),
    ] {
        enc(&mut input, s.as_bytes());
    }
    let mut tuple = Vec::new();
    if envelope.frames().is_empty() {
        enc(&mut tuple, b"message");
        enc(&mut tuple, normalize_message(envelope.message()).as_bytes());
    } else {
        enc(&mut tuple, b"frames");
        let frames: Vec<_> = envelope.top_frames().collect();
        tuple.extend_from_slice(&(frames.len() as u32).to_be_bytes());
        for frame in frames {
            enc(&mut tuple, frame.module.as_bytes());
            enc(&mut tuple, normalize_function(&frame.function).as_bytes());
            enc(&mut tuple, normalize_frame_path(&frame.path).as_bytes());
        }
    }
    enc(&mut input, &tuple);
    tuple.clear();
    let hints = envelope.fingerprint_hint();
    tuple.extend_from_slice(&(hints.len() as u32).to_be_bytes());
    for hint in hints {
        enc(&mut tuple, hint.as_bytes());
    }
    enc(&mut input, &tuple);
    Ok(format!("{:x}", Sha256::digest(input)))
}
