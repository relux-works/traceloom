use obs_kit_rs::redact::RedactedString;
use url::{Host, Url};

use crate::ClientError;

pub(crate) const QUEUE_CAPACITY: std::ops::RangeInclusive<usize> = 16..=16_384;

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
