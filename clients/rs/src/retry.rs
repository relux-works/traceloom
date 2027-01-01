//! Shared HTTP classification and retry timing rules.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryAction {
    Accept,
    Retry,
    DropPermanent4xx,
}

/// Unexpected statuses use the same bounded retry budget as transport failures.
#[must_use]
pub fn classify_http_status(status: u16) -> RetryAction {
    match status {
        200 | 202 => RetryAction::Accept,
        429 => RetryAction::Retry,
        400..=499 => RetryAction::DropPermanent4xx,
        _ => RetryAction::Retry,
    }
}

#[must_use]
pub fn parse_retry_after_ms(header: Option<&str>, max_backoff_ms: u64) -> Option<u64> {
    let digits = header?.trim_matches([' ', '\t']).as_bytes();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let seconds = digits.iter().fold(0_u64, |value, &digit| {
        value
            .saturating_mul(10)
            .saturating_add(u64::from(digit - b'0'))
    });
    Some(seconds.saturating_mul(1000).min(max_backoff_ms))
}

/// The first retry has attempt index zero.
#[must_use]
pub fn compute_backoff_ms(
    attempt: u32,
    base_ms: u64,
    max_ms: u64,
    retry_after_ms: Option<u64>,
    jitter_byte: u8,
) -> u64 {
    if let Some(delay) = retry_after_ms {
        return delay.min(max_ms);
    }
    let ceiling = base_ms
        .saturating_mul(2_u64.saturating_pow(attempt))
        .min(max_ms);
    let floor = ceiling.div_ceil(2);
    let offset = u128::from(ceiling - floor) * u128::from(jitter_byte) / 255;
    floor + offset as u64
}
