//! Receiver identity, destination policy and closed wire format for SPEC-007.
use crate::CoreError::{self, ValidationFailed};
use alloc::{format, string::String};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[must_use]
pub fn compute_notification_id_v1(product_id: &str, issue_id: &str, transition_gen: u64) -> String {
    let mut hash = Sha256::new();
    // Both identifiers are bounded by the product and issue schemas.
    for field in ["v1", product_id, issue_id] {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.update(transition_gen.to_be_bytes());
    format!("{:x}", hash.finalize())
}

fn allowed_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    match ip.octets() {
        [127, ..] => allow_loopback,
        [0 | 10 | 224..=255, ..]
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        | [192, 0, 0 | 2, _]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _] => false,
        _ => true,
    }
}

#[must_use]
pub fn is_ip_allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    let v6 = match ip {
        IpAddr::V4(v4) => return allowed_v4(v4, allow_loopback),
        IpAddr::V6(v6) => v6,
    };
    if v6.is_loopback() {
        return allow_loopback;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return allowed_v4(v4, allow_loopback);
    }
    let b = v6.octets();
    let tail = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    match v6.segments() {
        [0, 0, 0, 0, 0, 0, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..] => {
            // Includes ::, which embeds the disallowed 0.0.0.0.
            allowed_v4(tail, allow_loopback)
        }
        [0x64, 0xff9b, 1, ..] => {
            // Local-use NAT64 may use a /96 within the /48 or RFC 6052's
            // /48 layout, which skips the reserved octet at offset 8.
            if b[6..12] == [0; 6] {
                allowed_v4(tail, allow_loopback)
            } else {
                b[8] == 0
                    && b[11..] == [0; 5]
                    && allowed_v4(Ipv4Addr::new(b[6], b[7], b[9], b[10]), allow_loopback)
            }
        }
        // Translated, tunnel and special-use destinations stay blocked even
        // when the operator has opted into direct loopback delivery.
        [0, 0, 0, 0, 0xffff, 0, ..]
        | [0x2002, ..]
        | [0x2001, 0x0000..=0x01ff | 0xdb8, ..]
        | [0xfec0..=0xfeff, ..]
        | [0xfc00..=0xfdff | 0xfe80..=0xfebf | 0xff00..=0xffff, ..]
        | [0x100, 0, 0, 0, ..] => false,
        _ => true,
    }
}

// Accept only unambiguous ASCII DNS names. In particular a URL parser can
// reinterpret a numeric final label as a short, octal or hexadecimal IPv4 host
// and connect directly, bypassing the DNS resolver.
fn valid_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= 253
        && !last.bytes().all(|c| c.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub fn validate_webhook_url(raw: &str, allow_loopback_http: bool) -> Result<String, CoreError> {
    if raw.len() > 2048
        || raw.contains(['#', '\\'])
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ValidationFailed);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(ValidationFailed)?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, suffix) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains('@') || !authority.is_ascii() {
        return Err(ValidationFailed);
    }
    let authority = authority.to_ascii_lowercase();
    let host = if let Some((host, port)) = authority.rsplit_once(':')
        && !port.contains(']')
    {
        if !port.bytes().all(|b| b.is_ascii_digit()) || !port.parse::<u16>().is_ok_and(|p| p > 0) {
            return Err(ValidationFailed);
        }
        host
    } else {
        authority.as_str()
    };
    if scheme != "https"
        && !(scheme == "http"
            && allow_loopback_http
            && matches!(host, "localhost" | "127.0.0.1" | "[::1]"))
    {
        return Err(ValidationFailed);
    }
    let allowed = if let Some(addr) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip = addr.parse::<Ipv6Addr>().map_err(|_| ValidationFailed)?;
        is_ip_allowed(IpAddr::V6(ip), allow_loopback_http)
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        is_ip_allowed(IpAddr::V4(ip), allow_loopback_http)
    } else {
        let name = host.trim_end_matches('.');
        valid_dns_name(host)
            && (allow_loopback_http || !(name == "localhost" || name.ends_with(".localhost")))
    };
    if !allowed {
        return Err(ValidationFailed);
    }
    Ok(format!("{scheme}://{authority}{suffix}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookState {
    Open,
    Regressed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookPayload {
    pub notification_id: String,
    pub product: String,
    pub env: String,
    pub issue_key: String,
    pub state: WebhookState,
    pub error_type: String,
    // Nullable, but the key must be present.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub release_sha: Option<String>,
    pub issue_url: String,
}

#[must_use]
pub fn webhook_backoff_secs(attempt: u32) -> u64 {
    match attempt {
        1 => 1,
        2 => 4,
        _ => 16,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebhookOutcome {
    Delivered,
    Retry,
    Dropped,
}

#[must_use]
pub fn classify_webhook_status(status: u16) -> WebhookOutcome {
    match status {
        200..=299 => WebhookOutcome::Delivered,
        408 | 429 | 500..=599 => WebhookOutcome::Retry,
        _ => WebhookOutcome::Dropped,
    }
}
