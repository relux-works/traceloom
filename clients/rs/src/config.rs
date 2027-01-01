use obs_kit_rs::{redact::RedactedString, report::ReportConfig};
use url::{Host, Url};

use crate::ClientError;

pub(crate) const QUEUE_CAPACITY: std::ops::RangeInclusive<usize> = 16..=16_384;
/// Default for applications opting in through obs-kit.
pub const FLEET_PILOT_QUEUE_CAPACITY: usize = 64;

// Redaction also covers lookalikes with nonzero base64 padding bits.
pub(crate) fn ingest_key_shape(bytes: &[u8]) -> bool {
    bytes.len() == 64
        && bytes.starts_with(b"tlk_")
        && bytes[4..20]
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && bytes[20] == b'.'
        && bytes[21..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
}

#[derive(Debug)]
pub struct ClientConfig {
    pub endpoint: Url,
    pub ingest_key: RedactedString,
    pub service: String,
    pub release_sha: Option<String>,
    pub queue_capacity: usize,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub request_timeout_ms: u64,
    pub allow_insecure_http_loopback: bool,
}

impl ClientConfig {
    /// Converts an enabled obs-kit configuration without starting an exporter.
    pub fn from_report_config(
        cfg: &ReportConfig,
        default_service: &str,
    ) -> Result<Option<Self>, ClientError> {
        if cfg.driver().eq_ignore_ascii_case("noop") {
            return Ok(None);
        }
        if cfg.driver() != "traceloom" {
            return Err(ClientError::UnsupportedDriver);
        }
        let key = cfg
            .key()
            .ok_or(ClientError::MissingIngestKey)?
            .expose_secret();
        // A 32-byte secret ends in a sextet with two zero low bits.
        if !ingest_key_shape(key.as_bytes()) || !b"AEIMQUYcgkosw048".contains(&key.as_bytes()[63]) {
            return Err(ClientError::InvalidIngestKey);
        }
        let service = cfg.service().unwrap_or(default_service);
        if service.len() > 64 || service.trim().is_empty() || service.chars().any(char::is_control)
        {
            return Err(ClientError::InvalidServiceMetadata);
        }
        let endpoint = Url::parse(cfg.url()).map_err(|_| ClientError::InvalidEndpoint)?;
        let mut config = Self::new(endpoint, RedactedString::new(key.clone()), service);
        config.queue_capacity = cfg.queue_capacity().unwrap_or(FLEET_PILOT_QUEUE_CAPACITY);
        config.allow_insecure_http_loopback = cfg.allow_insecure_loopback_http();
        config.release_sha = cfg.release().map(str::to_owned);
        config.validate()?;
        Ok(Some(config))
    }

    /// Configures the collector URL and defaults for queueing and retry.
    #[must_use]
    pub fn new(endpoint: Url, ingest_key: RedactedString, service: impl Into<String>) -> Self {
        Self {
            endpoint,
            ingest_key,
            service: service.into(),
            release_sha: None,
            queue_capacity: 1024,
            max_retries: 3,
            base_backoff_ms: 100,
            max_backoff_ms: 30_000,
            request_timeout_ms: 5_000,
            allow_insecure_http_loopback: false,
        }
    }

    pub fn validate(&self) -> Result<(), ClientError> {
        let loopback = match self.endpoint.host() {
            Some(Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
            Some(Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
            Some(Host::Domain(host)) => host == "localhost",
            None => false,
        };
        let secure = self.endpoint.scheme() == "https" && self.endpoint.has_host();
        let local_http =
            self.endpoint.scheme() == "http" && self.allow_insecure_http_loopback && loopback;
        if !(secure || local_http)
            || !self.endpoint.username().is_empty()
            || self.endpoint.password().is_some()
        {
            return Err(ClientError::InvalidEndpoint);
        }
        if !QUEUE_CAPACITY.contains(&self.queue_capacity) {
            return Err(ClientError::InvalidQueueCapacity);
        }
        if !(1..=64).contains(&self.service.len())
            || self
                .release_sha
                .as_ref()
                .is_some_and(|sha| !(1..=64).contains(&sha.len()))
        {
            return Err(ClientError::InvalidServiceMetadata);
        }
        Ok(())
    }
}
