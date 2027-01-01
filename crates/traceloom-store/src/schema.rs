use crate::{CoreError::InsufficientStorage, DbResult, StoreConfig};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS products(
 product_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, created_at INTEGER NOT NULL,
 archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS product_sequences(
 product_id TEXT PRIMARY KEY REFERENCES products, server_seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS product_usage(
 product_id TEXT PRIMARY KEY REFERENCES products, issue_rows INTEGER NOT NULL DEFAULT 0,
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
 PRIMARY KEY(product_id,env,event_id));
CREATE INDEX IF NOT EXISTS event_expiry ON event_dedup(product_id,expires_at);
CREATE TABLE IF NOT EXISTS span_dedup(
 product_id TEXT NOT NULL REFERENCES products, env TEXT NOT NULL, trace_id TEXT NOT NULL,
 span_id TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(product_id,env,trace_id,span_id));
CREATE INDEX IF NOT EXISTS span_expiry ON span_dedup(product_id,expires_at);
CREATE TRIGGER IF NOT EXISTS event_added AFTER INSERT ON event_dedup BEGIN
 UPDATE product_usage SET event_keys=event_keys+1 WHERE product_id=new.product_id; END;
CREATE TRIGGER IF NOT EXISTS event_removed AFTER DELETE ON event_dedup BEGIN
 UPDATE product_usage SET event_keys=event_keys-1 WHERE product_id=old.product_id; END;
CREATE TRIGGER IF NOT EXISTS span_added AFTER INSERT ON span_dedup BEGIN
 UPDATE product_usage SET span_keys=span_keys+1 WHERE product_id=new.product_id; END;
CREATE TRIGGER IF NOT EXISTS span_removed AFTER DELETE ON span_dedup BEGIN
 UPDATE product_usage SET span_keys=span_keys-1 WHERE product_id=old.product_id; END;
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

#[cfg(unix)]
fn secure(path: &Path, init: bool) -> rustix::io::Result<()> {
    use rustix::{
        fs::{self, AtFlags, FileType, Mode, OFlags},
        io::Errno,
        process::geteuid,
    };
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
                fs::mkdirat(&dir, part, Mode::from_raw_mode(0o700))?;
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
    let mode = Mode::from_raw_mode(0o600);
    let nofollow = AtFlags::SYMLINK_NOFOLLOW;
    for name in [
        "traceloom.db",
        "traceloom.db-wal",
        "traceloom.db-shm",
        "traceloom.db-journal",
    ] {
        let s = match fs::statat(&dir, name, nofollow) {
            Err(Errno::NOENT) if name != "traceloom.db" => continue,
            Err(Errno::NOENT) if init => {
                let create = OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let file = fs::openat(&dir, name, create | OFlags::RDWR, mode)?;
                fs::fchmod(file, mode)?;
                continue;
            }
            result => result?,
        };
        if s.st_uid != owner
            || s.st_nlink != 1
            || FileType::from_raw_mode(s.st_mode) != FileType::RegularFile
        {
            return Err(Errno::ACCESS);
        }
        // Closing a second descriptor on the live DB could release SQLite's POSIX locks.
        if s.st_mode & 0o7777 != 0o600 {
            fs::chmodat(&dir, name, mode, nofollow)?;
        }
    }
    Ok(())
}

pub fn permissions(path: &Path, init: bool) -> DbResult<()> {
    #[cfg(unix)]
    secure(path, init).map_err(|_| InsufficientStorage)?;
    #[cfg(not(unix))]
    if init {
        std::fs::create_dir_all(path).map_err(|_| InsufficientStorage)?;
    }
    Ok(())
}

pub fn open(config: &StoreConfig) -> DbResult<(Connection, [Connection; 2])> {
    let dir = &config.data_dir;
    permissions(dir, true)?;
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
    permissions(dir, false)?;
    Ok((db, readers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_contract() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let config = StoreConfig {
            data_dir: dir.path().canonicalize()?.join("data"),
            ..StoreConfig::default()
        };
        let (writer, readers) = open(&config).map_err(|_| "open")?;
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
