use crate::{CoreError, Fault};
use rusqlite::{Connection, ErrorCode};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct StoreMetrics {
    pub wal_high_water_bytes: u64,
    pub db_bytes: u64,
    pub fts_bytes: u64,
    pub busy_errors: u64,
    pub queue_depth_max: u64,
    pub commits_total: u64,
    pub batches_total: u64,
    pub events_evicted: u64,
    pub outbox_delivered_total: u64,
    pub outbox_dropped_total: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub wal_high_water_bytes: AtomicU64,
    db_bytes: AtomicU64,
    fts_bytes: AtomicU64,
    pub busy_errors: AtomicU64,
    pub queue_depth_max: AtomicU64,
    pub commits_total: AtomicU64,
    pub batches_total: AtomicU64,
    pub events_evicted: AtomicU64,
    pub outbox_delivered_total: AtomicU64,
    pub outbox_dropped_total: AtomicU64,
    pub outbox_notify: std::sync::Arc<tokio::sync::Notify>,
}

impl Counters {
    pub fn snapshot(&self) -> StoreMetrics {
        StoreMetrics {
            wal_high_water_bytes: self.wal_high_water_bytes.load(Relaxed),
            db_bytes: self.db_bytes.load(Relaxed),
            fts_bytes: self.fts_bytes.load(Relaxed),
            busy_errors: self.busy_errors.load(Relaxed),
            queue_depth_max: self.queue_depth_max.load(Relaxed),
            commits_total: self.commits_total.load(Relaxed),
            batches_total: self.batches_total.load(Relaxed),
            events_evicted: self.events_evicted.load(Relaxed),
            outbox_delivered_total: self.outbox_delivered_total.load(Relaxed),
            outbox_dropped_total: self.outbox_dropped_total.load(Relaxed),
        }
    }

    pub fn error(&self, fault: Fault) -> CoreError {
        match fault {
            Fault::Domain(e) => e,
            Fault::Sql(e) => match e.sqlite_error_code() {
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                    self.busy_errors.fetch_add(1, Relaxed);
                    CoreError::Overloaded
                }
                Some(ErrorCode::DiskFull) => CoreError::InsufficientStorage,
                _ => CoreError::Overloaded,
            },
        }
    }

    // Sample logical page sizes at open and maintenance, off the ingest path.
    pub fn sizes(&self, db: &Connection) -> rusqlite::Result<()> {
        let size = |sql| db.query_row(sql, [], |r| r.get::<_, u64>(0));
        self.db_bytes.store(
            size("SELECT page_count * page_size FROM pragma_page_count, pragma_page_size")?,
            Relaxed,
        );
        self.fts_bytes.store(
            size("SELECT coalesce(sum(pgsize),0) FROM dbstat WHERE aggregate=1
                  AND name IN ('events_fts_data','events_fts_idx','events_fts_docsize','events_fts_config')")?,
            Relaxed,
        );
        Ok(())
    }
}
