use std::path::PathBuf;
use traceloom_core::CoreError;

const QUEUE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub data_dir: PathBuf,
    pub max_queue_items: usize,
    pub max_queue_bytes: usize,
    pub max_batch_items: usize,
    pub microbatch_wait_us: u64,
    pub dedup_ttl_secs: u64,
    pub max_event_rows_per_product: u64,
    pub max_event_bytes_per_product: u64,
    pub max_span_rows_per_product: u64,
    pub max_span_bytes_per_product: u64,
    pub max_issues_per_product: u64,
    pub max_event_dedup_rows_per_product: u64,
    pub max_span_dedup_rows_per_product: u64,
    pub min_free_disk_bytes: u64,
    pub wal_checkpoint_threshold_bytes: u64,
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
            max_event_rows_per_product: 50_000,
            max_event_bytes_per_product: 128 * 1024 * 1024,
            max_span_rows_per_product: 100_000,
            max_span_bytes_per_product: 128 * 1024 * 1024,
            max_issues_per_product: 20_000,
            max_event_dedup_rows_per_product: 200_000,
            max_span_dedup_rows_per_product: 400_000,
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
