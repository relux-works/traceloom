use std::{fmt, path::PathBuf, sync::Arc};
use traceloom_core::CoreError;

const QUEUE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct StoreConfig {
    pub data_dir: PathBuf,
    pub max_queue_items: usize,
    pub max_queue_bytes: usize,
    pub max_batch_items: usize,
    pub microbatch_wait_us: u64,
    pub dedup_ttl_secs: u64,
    /// Sampled by the writer inside the transaction. None uses the caller's time.
    pub clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    pub max_event_rows_per_product: u64,
    pub max_event_bytes_per_product: u64,
    pub max_span_rows_per_product: u64,
    pub max_span_bytes_per_product: u64,
    pub max_issues_per_product: u64,
    pub max_issue_bytes_per_product: u64,
    pub max_event_dedup_rows_per_product: u64,
    pub max_event_dedup_bytes_per_product: u64,
    pub max_span_dedup_rows_per_product: u64,
    pub max_span_dedup_bytes_per_product: u64,
    pub max_outbox_rows_per_product: u64,
    pub outbox_ttl_secs: u64,
    pub public_base_url: Option<String>,
    pub allow_loopback_webhook_http: bool,
    pub min_free_disk_bytes: u64,
    pub wal_checkpoint_threshold_bytes: u64,
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreConfig")
            .field("max_queue_items", &self.max_queue_items)
            .field("max_queue_bytes", &self.max_queue_bytes)
            .field("has_clock", &self.clock.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("traceloom-data"),
            max_queue_items: 2048,
            max_queue_bytes: QUEUE_BYTES,
            max_batch_items: 32,
            microbatch_wait_us: 750,
            dedup_ttl_secs: 86_400,
            clock: None,
            max_event_rows_per_product: 50_000,
            max_event_bytes_per_product: 128 * 1024 * 1024,
            max_span_rows_per_product: 100_000,
            max_span_bytes_per_product: 128 * 1024 * 1024,
            max_issues_per_product: 20_000,
            max_issue_bytes_per_product: 32 * 1024 * 1024,
            max_event_dedup_rows_per_product: 200_000,
            max_event_dedup_bytes_per_product: 32 * 1024 * 1024,
            max_span_dedup_rows_per_product: 400_000,
            max_span_dedup_bytes_per_product: 64 * 1024 * 1024,
            max_outbox_rows_per_product: 256,
            outbox_ttl_secs: 3600,
            public_base_url: None,
            allow_loopback_webhook_http: false,
            min_free_disk_bytes: 64 * 1024 * 1024,
            wal_checkpoint_threshold_bytes: 8 * 1024 * 1024,
        }
    }
}

impl StoreConfig {
    pub(crate) fn validate(&self) -> Result<(), CoreError> {
        if self.data_dir.as_os_str().is_empty()
            || !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&self.max_queue_items)
            || !(1..=QUEUE_BYTES).contains(&self.max_queue_bytes)
            || !(1..=32).contains(&self.max_batch_items)
            || self.microbatch_wait_us > 1000
            || self.dedup_ttl_secs == 0
            || self.max_outbox_rows_per_product == 0
            || self.outbox_ttl_secs == 0
            || self.public_base_url.as_deref().is_some_and(|base| {
                base.len() > 2048
                    || base.contains(['?', '#', '@', '\\'])
                    || base.contains("tlk_")
                    || base.chars().any(|c| c.is_control() || c.is_whitespace())
                    || base
                        .strip_prefix("https://")
                        .or_else(|| base.strip_prefix("http://"))
                        .is_none_or(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        {
            return Err(CoreError::ValidationFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_precede_queue_construction() {
        let base = StoreConfig::default();
        assert_eq!(base.validate(), Ok(()));
        assert_eq!(
            (base.max_queue_items, base.max_queue_bytes),
            (2048, QUEUE_BYTES)
        );
        assert_eq!((base.max_batch_items, base.microbatch_wait_us), (32, 750));
        for wait in [0, 1000] {
            assert_eq!(
                StoreConfig {
                    microbatch_wait_us: wait,
                    ..base.clone()
                }
                .validate(),
                Ok(())
            );
        }
        for bad in [
            StoreConfig {
                max_queue_items: 0,
                ..base.clone()
            },
            StoreConfig {
                max_queue_items: usize::MAX,
                ..base.clone()
            },
            StoreConfig {
                max_queue_bytes: QUEUE_BYTES + 1,
                ..base.clone()
            },
            StoreConfig {
                max_batch_items: 0,
                ..base.clone()
            },
            StoreConfig {
                max_batch_items: 33,
                ..base.clone()
            },
            StoreConfig {
                microbatch_wait_us: 1001,
                ..base
            },
        ] {
            assert_eq!(bad.validate(), Err(CoreError::ValidationFailed));
        }
    }
}
