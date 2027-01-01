//! Single-writer SQLite WAL store. Product administration and the two auth
//! lookups belong behind the server's global admin and authentication gates.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod config;
mod metrics;
mod reader;
mod schema;
mod types;
mod writer;

pub use config::StoreConfig;
pub use metrics::StoreMetrics;
pub use types::*;

use metrics::Counters;
use rusqlite::Connection;
use std::sync::{Arc, Mutex, RwLock, atomic::AtomicUsize};
use traceloom_core::CoreError::{self, Overloaded};

enum Fault {
    Sql(rusqlite::Error),
    Domain(CoreError),
}

impl From<rusqlite::Error> for Fault {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}

impl From<CoreError> for Fault {
    fn from(e: CoreError) -> Self {
        Self::Domain(e)
    }
}

type DbResult<T> = Result<T, Fault>;
type Readers = Arc<RwLock<Option<[Mutex<Connection>; 2]>>>;

/// Clones share one writer, its admission budget and both read connections.
#[derive(Clone)]
pub struct Store {
    writer: writer::Writer,
    readers: Readers,
    next: Arc<AtomicUsize>,
    counters: Arc<Counters>,
}

impl Store {
    pub async fn open(config: StoreConfig) -> Result<Self, CoreError> {
        config.validate()?;
        // Resolve only the two system aliases used by macOS temporary directories.
        #[cfg(target_os = "macos")]
        let config = {
            let mut config = config;
            for prefix in ["/var", "/tmp"] {
                if let Ok(tail) = config.data_dir.strip_prefix(prefix) {
                    config.data_dir = std::path::Path::new("/private")
                        .join(&prefix[1..])
                        .join(tail);
                    break;
                }
            }
            config
        };
        tokio::task::spawn_blocking(move || {
            let counters = Arc::new(Counters::default());
            let (db, pool, lock) = schema::open(&config).map_err(|e| counters.error(e))?;
            let readers = Arc::new(RwLock::new(Some(pool.map(Mutex::new))));
            let writer = writer::start(db, config, readers.clone(), counters.clone(), lock)?;
            Ok(Self {
                writer,
                readers,
                next: Arc::default(),
                counters,
            })
        })
        .await
        .map_err(|_| Overloaded)?
    }

    #[must_use]
    pub fn metrics(&self) -> StoreMetrics {
        self.counters.snapshot()
    }

    pub async fn run_maintenance(&self) -> Result<(), CoreError> {
        self.writer.maintenance().await
    }

    /// Stop admission across all clones and join the writer after it releases the directory.
    pub async fn shutdown(&self) -> Result<(), CoreError> {
        self.writer.shutdown().await
    }
}
