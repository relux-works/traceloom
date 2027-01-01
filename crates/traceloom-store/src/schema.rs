use crate::{CoreError::InsufficientStorage, DbResult, StoreConfig};
use rusqlite::{Connection, OpenFlags};
#[cfg(unix)]
use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags},
    io::Errno,
    process::geteuid,
};
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS products(
 product_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, created_at INTEGER NOT NULL,
 archived INTEGER NOT NULL DEFAULT 0, created_by_sub TEXT,
 creator_grant_pending INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS product_webhooks(
 product_id TEXT PRIMARY KEY REFERENCES products, enabled INTEGER NOT NULL, url TEXT NOT NULL,
 cooldown_secs INTEGER NOT NULL, max_per_hour INTEGER NOT NULL, next_eligible_at INTEGER NOT NULL,
 window_start INTEGER NOT NULL, window_count INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS notification_outbox(
 id INTEGER PRIMARY KEY AUTOINCREMENT, product_id TEXT NOT NULL REFERENCES products,
 notification_id TEXT NOT NULL, issue_id TEXT NOT NULL, transition_gen INTEGER NOT NULL,
 payload_json TEXT NOT NULL, url TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','delivered','dropped')),
 attempts INTEGER NOT NULL, next_attempt_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL, claimed_at INTEGER, UNIQUE(product_id,notification_id));
CREATE INDEX IF NOT EXISTS idx_outbox_due ON notification_outbox(status,next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_outbox_product_pending ON notification_outbox(product_id,status,id);
CREATE INDEX IF NOT EXISTS idx_outbox_expiry ON notification_outbox(expires_at);
CREATE TABLE IF NOT EXISTS product_sequences(
 product_id TEXT PRIMARY KEY REFERENCES products, server_seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS product_usage(
 product_id TEXT PRIMARY KEY REFERENCES products, issue_rows INTEGER NOT NULL DEFAULT 0,
 issue_bytes INTEGER NOT NULL DEFAULT 0,
 event_dedup_bytes INTEGER NOT NULL DEFAULT 0, span_dedup_bytes INTEGER NOT NULL DEFAULT 0,
 event_rows INTEGER NOT NULL DEFAULT 0, event_bytes INTEGER NOT NULL DEFAULT 0,
 span_rows INTEGER NOT NULL DEFAULT 0, span_bytes INTEGER NOT NULL DEFAULT 0,
 event_keys INTEGER NOT NULL DEFAULT 0, span_keys INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS ingest_keys(
 product_id TEXT NOT NULL REFERENCES products, key_id TEXT NOT NULL UNIQUE, env TEXT NOT NULL,
 label TEXT NOT NULL, secret_sha256 BLOB NOT NULL CHECK(length(secret_sha256)=32),
 state TEXT NOT NULL CHECK(state IN ('active','draining','revoked')), created_at INTEGER NOT NULL,
 drain_until INTEGER, revoked_at INTEGER, PRIMARY KEY(product_id,key_id));
CREATE TABLE IF NOT EXISTS issues(
 product_id TEXT NOT NULL REFERENCES products, issue_id TEXT NOT NULL, env TEXT NOT NULL,
 fingerprint TEXT NOT NULL, service TEXT NOT NULL, error_type TEXT NOT NULL, message TEXT NOT NULL,
 state TEXT NOT NULL, issue_version INTEGER NOT NULL, transition_gen INTEGER NOT NULL,
 first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL, occurrence_count INTEGER NOT NULL,
 resolved_watermark_seq INTEGER, last_release_sha TEXT, assignee TEXT, priority TEXT, ref_value TEXT,
 PRIMARY KEY(product_id,issue_id), UNIQUE(product_id,env,fingerprint));
CREATE INDEX IF NOT EXISTS recent ON issues(product_id,last_seq);
CREATE TABLE IF NOT EXISTS event_dedup(
 product_id TEXT NOT NULL REFERENCES products, env TEXT NOT NULL, event_id TEXT NOT NULL,
 accepted_seq INTEGER NOT NULL, expires_at INTEGER NOT NULL, issue_id TEXT NOT NULL,
 key_bytes INTEGER AS (length(product_id)+length(env)+length(event_id)+length(issue_id)+16) VIRTUAL,
 PRIMARY KEY(product_id,env,event_id));
CREATE INDEX IF NOT EXISTS event_expiry ON event_dedup(product_id,expires_at);
CREATE TABLE IF NOT EXISTS span_dedup(
 product_id TEXT NOT NULL REFERENCES products, env TEXT NOT NULL, trace_id TEXT NOT NULL,
 span_id TEXT NOT NULL, expires_at INTEGER NOT NULL,
 key_bytes INTEGER AS (length(product_id)+length(env)+length(trace_id)+length(span_id)+8) VIRTUAL,
 PRIMARY KEY(product_id,env,trace_id,span_id));
CREATE INDEX IF NOT EXISTS span_expiry ON span_dedup(product_id,expires_at);
CREATE TABLE IF NOT EXISTS events(
 rowid INTEGER PRIMARY KEY,
 product_id TEXT NOT NULL, env TEXT NOT NULL, event_id TEXT NOT NULL, issue_id TEXT NOT NULL,
 server_seq INTEGER NOT NULL, service TEXT NOT NULL, level TEXT NOT NULL, error_type TEXT NOT NULL,
 message TEXT NOT NULL, top_frames TEXT NOT NULL, release_sha TEXT, trace_id TEXT,
 timestamp_ns TEXT NOT NULL, payload TEXT NOT NULL, payload_bytes INTEGER NOT NULL,
 UNIQUE(product_id,server_seq), FOREIGN KEY(product_id,issue_id) REFERENCES issues);
CREATE INDEX IF NOT EXISTS history ON events(product_id,issue_id,server_seq);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
 error_type, message, top_frames, service, release_sha,
 content='events', content_rowid='rowid', tokenize='unicode61');
CREATE TABLE IF NOT EXISTS spans(
 id INTEGER PRIMARY KEY, product_id TEXT NOT NULL REFERENCES products, env TEXT NOT NULL,
 trace_id TEXT NOT NULL, span_id TEXT NOT NULL, start_ns TEXT NOT NULL, service TEXT NOT NULL,
 payload TEXT NOT NULL, payload_bytes INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS trace ON spans(product_id,trace_id,start_ns,id);
CREATE INDEX IF NOT EXISTS span_ring ON spans(product_id,id);
";

// Upgrade row-only databases in the same transaction as trigger installation.
// Virtual columns keep backfill, expiry scans and trigger deltas on one formula.
fn usage_schema(db: &Connection) -> rusqlite::Result<()> {
    let upgrade: bool = db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM pragma_table_info('product_usage') WHERE name='issue_bytes')",
        [],
        |r| r.get(0),
    )?;
    if upgrade {
        db.execute_batch(
            "ALTER TABLE product_usage ADD COLUMN issue_bytes INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE product_usage ADD COLUMN event_dedup_bytes INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE product_usage ADD COLUMN span_dedup_bytes INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE event_dedup ADD COLUMN key_bytes INTEGER AS
               (length(product_id)+length(env)+length(event_id)+length(issue_id)+16) VIRTUAL;
             ALTER TABLE span_dedup ADD COLUMN key_bytes INTEGER AS
               (length(product_id)+length(env)+length(trace_id)+length(span_id)+8) VIRTUAL;
             DROP TRIGGER IF EXISTS event_added;
             DROP TRIGGER IF EXISTS event_removed;
             DROP TRIGGER IF EXISTS span_added;
             DROP TRIGGER IF EXISTS span_removed;
             UPDATE product_usage SET
               issue_bytes=(SELECT coalesce(sum(48+length(CAST(product_id||issue_id||env||
                 fingerprint||service||error_type||message||state||coalesce(last_release_sha,'')||
                 coalesce(assignee,'')||coalesce(priority,'')||coalesce(ref_value,'') AS BLOB))),0)
                 FROM issues WHERE product_id=product_usage.product_id),
               event_dedup_bytes=(SELECT coalesce(sum(key_bytes),0) FROM event_dedup
                 WHERE product_id=product_usage.product_id),
               span_dedup_bytes=(SELECT coalesce(sum(key_bytes),0) FROM span_dedup
                 WHERE product_id=product_usage.product_id);",
        )?;
    }
    for name in ["event", "span"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS {name}_added AFTER INSERT ON {name}_dedup BEGIN
               UPDATE product_usage SET {name}_keys={name}_keys+1,
                 {name}_dedup_bytes={name}_dedup_bytes+new.key_bytes
                 WHERE product_id=new.product_id; END;
             CREATE TRIGGER IF NOT EXISTS {name}_removed AFTER DELETE ON {name}_dedup BEGIN
               UPDATE product_usage SET {name}_keys={name}_keys-1,
                 {name}_dedup_bytes={name}_dedup_bytes-old.key_bytes
                 WHERE product_id=old.product_id; END;
             CREATE TRIGGER IF NOT EXISTS {name}_updated AFTER UPDATE ON {name}_dedup
             WHEN old.product_id<>new.product_id OR old.key_bytes<>new.key_bytes BEGIN
               UPDATE product_usage SET {name}_keys={name}_keys-1,
                 {name}_dedup_bytes={name}_dedup_bytes-old.key_bytes
                 WHERE product_id=old.product_id;
               UPDATE product_usage SET {name}_keys={name}_keys+1,
                 {name}_dedup_bytes={name}_dedup_bytes+new.key_bytes
                 WHERE product_id=new.product_id; END;"
        ))?;
    }
    Ok(())
}

#[cfg(unix)]
const LOCK_FILE: &str = "traceloom.lock";

/// Keep the locked descriptor open until all SQLite connections have closed.
pub struct DirLock(#[cfg(unix)] rustix::fd::OwnedFd);

#[cfg(unix)]
fn open_dir(path: &Path, init: bool) -> rustix::io::Result<rustix::fd::OwnedFd> {
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut dir = fs::open(
        if path.is_absolute() { "/" } else { "." },
        flags,
        Mode::empty(),
    )?;
    for part in path.components() {
        let part = part.as_os_str();
        dir = match fs::openat(&dir, part, flags, Mode::empty()) {
            Err(Errno::NOENT) if init => {
                match fs::mkdirat(&dir, part, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(e),
                }
                fs::openat(&dir, part, flags, Mode::empty())?
            }
            result => result?,
        };
    }
    let owner = geteuid().as_raw();
    let stat = fs::fstat(&dir)?;
    if stat.st_uid != owner || stat.st_mode & 0o7777 != 0o700 {
        return Err(Errno::ACCESS);
    }
    Ok(dir)
}

#[cfg(unix)]
fn check_file(stat: &fs::Stat) -> rustix::io::Result<()> {
    if stat.st_uid != geteuid().as_raw()
        || stat.st_nlink != 1
        || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
    {
        return Err(Errno::ACCESS);
    }
    Ok(())
}

#[cfg(unix)]
fn lock_dir(path: &Path) -> DbResult<DirLock> {
    let dir = open_dir(path, true).map_err(|_| InsufficientStorage)?;
    let mode = Mode::from_raw_mode(0o600);
    let lock_fd = fs::openat(
        &dir,
        LOCK_FILE,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|_| InsufficientStorage)?;
    let stat = fs::fstat(&lock_fd).map_err(|_| InsufficientStorage)?;
    check_file(&stat).map_err(|_| InsufficientStorage)?;
    fs::flock(&lock_fd, FlockOperation::NonBlockingLockExclusive).map_err(|e| {
        if e == Errno::WOULDBLOCK || e == Errno::AGAIN {
            crate::CoreError::Overloaded
        } else {
            InsufficientStorage
        }
    })?;
    let lock = DirLock(lock_fd);
    fs::fchmod(&lock.0, mode).map_err(|_| InsufficientStorage)?;
    secure(&dir, true).map_err(|_| InsufficientStorage)?;
    Ok(lock)
}

// Exclusive data-directory locking and 0700/0600 custody with O_NOFOLLOW
// require Unix. Refuse before creating the directory or opening SQLite.
#[cfg(not(unix))]
fn lock_dir(_path: &Path) -> DbResult<DirLock> {
    Err(InsufficientStorage.into())
}

#[cfg(not(unix))]
pub fn permissions(_path: &Path) -> DbResult<()> {
    Err(InsufficientStorage.into())
}

#[cfg(unix)]
fn secure(dir: &rustix::fd::OwnedFd, init: bool) -> rustix::io::Result<()> {
    let mode = Mode::from_raw_mode(0o600);
    let nofollow = AtFlags::SYMLINK_NOFOLLOW;
    for name in [
        LOCK_FILE,
        "traceloom.db",
        "traceloom.db-wal",
        "traceloom.db-shm",
        "traceloom.db-journal",
    ] {
        let s = match fs::statat(dir, name, nofollow) {
            Err(Errno::NOENT) if name != "traceloom.db" && name != LOCK_FILE => continue,
            Err(Errno::NOENT) if init && name == "traceloom.db" => {
                let create = OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let file = fs::openat(dir, name, create | OFlags::RDWR, mode)?;
                fs::fchmod(file, mode)?;
                continue;
            }
            result => result?,
        };
        check_file(&s)?;
        // Closing a second descriptor on the live DB could release SQLite's POSIX locks.
        if s.st_mode & 0o7777 != 0o600 {
            fs::chmodat(dir, name, mode, nofollow)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn permissions(path: &Path) -> DbResult<()> {
    open_dir(path, false)
        .and_then(|dir| secure(&dir, false))
        .map_err(|_| InsufficientStorage)?;
    Ok(())
}

pub fn open(config: &StoreConfig) -> DbResult<(Connection, [Connection; 2], DirLock)> {
    let dir = &config.data_dir;
    let lock = lock_dir(dir)?;
    let path = dir.join("traceloom.db");
    let connect = |flags: OpenFlags| -> DbResult<Connection> {
        let db = Connection::open_with_flags(&path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=2000; PRAGMA cache_size=-2048;",
        )?;
        db.set_prepared_statement_cache_capacity(64);
        Ok(db)
    };
    let mut db = connect(OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE)?;
    db.execute_batch(
        "PRAGMA auto_vacuum=INCREMENTAL; PRAGMA synchronous=FULL;
                      PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;",
    )?;
    if db.query_row("PRAGMA auto_vacuum", [], |r| r.get::<_, i64>(0))? != 2 {
        return Err(InsufficientStorage.into());
    }
    let tx = db.transaction()?;
    tx.execute_batch(SCHEMA)?;
    for (column, definition) in [
        ("created_by_sub", "TEXT"),
        ("creator_grant_pending", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        let missing: bool = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM pragma_table_info('products') WHERE name=?1)",
            [column],
            |row| row.get(0),
        )?;
        if missing {
            tx.execute(
                &format!("ALTER TABLE products ADD COLUMN {column} {definition}"),
                [],
            )?;
        }
    }
    usage_schema(&tx)?;
    let needs_claim_column: bool = tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM pragma_table_info('notification_outbox')
                           WHERE name='claimed_at')",
        [],
        |r| r.get(0),
    )?;
    if needs_claim_column {
        tx.execute(
            "ALTER TABLE notification_outbox ADD COLUMN claimed_at INTEGER",
            [],
        )?;
    }
    // Exclusive directory ownership makes any surviving claims abandoned.
    tx.execute(
        "UPDATE notification_outbox SET claimed_at=NULL
         WHERE status='pending' AND claimed_at IS NOT NULL",
        [],
    )?;
    tx.commit()?;
    let reader = || -> DbResult<Connection> {
        let db = connect(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA query_only=ON;")?;
        Ok(db)
    };
    let readers = [reader()?, reader()?];
    for conn in [&db, &readers[0], &readers[1]] {
        if conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))? != "wal" {
            return Err(InsufficientStorage.into());
        }
    }
    permissions(dir)?;
    Ok((db, readers, lock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_only_upgrade_backfills_once_and_upserts_charge_deltas() -> rusqlite::Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE product_usage(product_id TEXT PRIMARY KEY, issue_rows INTEGER,
               event_keys INTEGER, span_keys INTEGER);
             CREATE TABLE event_dedup(product_id TEXT, env TEXT, event_id TEXT, accepted_seq INTEGER,
               expires_at INTEGER, issue_id TEXT, PRIMARY KEY(product_id,env,event_id));
             CREATE TABLE span_dedup(product_id TEXT, env TEXT, trace_id TEXT, span_id TEXT,
               expires_at INTEGER, PRIMARY KEY(product_id,env,trace_id,span_id));
             CREATE TRIGGER event_added AFTER INSERT ON event_dedup BEGIN
               UPDATE product_usage SET event_keys=event_keys+1 WHERE product_id=new.product_id; END;
             INSERT INTO product_usage VALUES('p',1,0,1);
             INSERT INTO event_dedup VALUES('p','e','a',1,1,'i');
             INSERT INTO span_dedup VALUES('p','e','t','s',1);",
        )?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(
            "INSERT INTO products(product_id,display_name,created_at,archived) VALUES('p','Example',0,0);
             INSERT INTO issues VALUES('p','i','e','f','s','t','é','open',1,1,1,1,1,NULL,NULL,NULL,NULL,NULL);",
        )?;
        usage_schema(&db)?;
        usage_schema(&db)?;
        let check = |events: i64, spans: i64| -> rusqlite::Result<bool> {
            db.query_row(
                "SELECT issue_bytes=60 AND event_keys=1 AND span_keys=1
                 AND event_dedup_bytes=?1 AND span_dedup_bytes=?2 FROM product_usage",
                [events, spans],
                |r| r.get(0),
            )
        };
        assert!(check(20, 12)?);
        db.execute_batch(
            "INSERT INTO event_dedup VALUES('p','e','a',2,2,'long')
               ON CONFLICT DO UPDATE SET issue_id=excluded.issue_id;
             INSERT INTO span_dedup VALUES('p','e','t','s',2)
               ON CONFLICT DO UPDATE SET expires_at=excluded.expires_at;",
        )?;
        assert!(check(23, 12)?);
        db.execute_batch(
            "UPDATE span_dedup SET span_id='ss'; UPDATE event_dedup SET issue_id='i';",
        )?;
        assert!(check(20, 13)?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn lock_refusals_precede_database_creation() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{CoreError::Overloaded, Fault::Domain};
        use std::os::unix::fs::{DirBuilderExt, symlink};

        let root = tempfile::tempdir()?;
        let cfg = StoreConfig {
            data_dir: root.path().canonicalize()?.join("data"),
            ..StoreConfig::default()
        };
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cfg.data_dir)?;
        let path = cfg.data_dir.join(LOCK_FILE);
        let file = std::fs::File::create_new(&path)?;
        fs::flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        assert!(matches!(open(&cfg), Err(Domain(Overloaded))));
        drop(file);

        let alias = root.path().join("alias");
        std::fs::hard_link(&path, &alias)?;
        assert!(matches!(open(&cfg), Err(Domain(InsufficientStorage))));
        std::fs::remove_file(&path)?;
        symlink(&alias, &path)?;
        assert!(matches!(open(&cfg), Err(Domain(InsufficientStorage))));
        assert!(!cfg.data_dir.join("traceloom.db").try_exists()?);
        Ok(())
    }

    #[cfg(not(unix))]
    #[test]
    fn refuse_before_directory_creation() -> Result<(), Box<dyn std::error::Error>> {
        use crate::Fault::Domain;

        let root = tempfile::tempdir()?;
        let config = StoreConfig {
            data_dir: root.path().join("data"),
            ..StoreConfig::default()
        };
        assert!(matches!(open(&config), Err(Domain(InsufficientStorage))));
        assert!(matches!(
            permissions(&config.data_dir),
            Err(Domain(InsufficientStorage))
        ));
        assert!(!config.data_dir.try_exists()?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn connection_contract() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let config = StoreConfig {
            data_dir: dir.path().canonicalize()?.join("data"),
            ..StoreConfig::default()
        };
        let (writer, readers, _lock) = open(&config).map_err(|_| "open")?;
        for db in [&writer, &readers[0], &readers[1]] {
            for (sql, expected) in [
                ("PRAGMA auto_vacuum", 2),
                ("PRAGMA foreign_keys", 1),
                ("PRAGMA busy_timeout", 2000),
                ("PRAGMA cache_size", -2048),
            ] {
                assert_eq!(db.query_row(sql, [], |r| r.get::<_, i64>(0))?, expected);
            }
            assert_eq!(
                db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?,
                "wal"
            );
        }
        assert_eq!(
            writer.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))?,
            2
        );
        assert_eq!(
            writer.query_row("PRAGMA wal_autocheckpoint", [], |r| r.get::<_, i64>(0))?,
            0
        );
        for db in readers {
            assert!(db.is_readonly(rusqlite::MAIN_DB)?);
            assert!(db.query_row("PRAGMA query_only", [], |r| r.get::<_, bool>(0))?);
            assert!(db.execute("DELETE FROM products", []).is_err());
        }
        Ok(())
    }
}
