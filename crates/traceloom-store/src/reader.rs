use crate::{CoreError::*, DbResult, Readers, Store, metrics::Counters, types::*};
use rusqlite::{Connection, Error, OptionalExtension, Params, Row, params};
use std::{
    cmp::{Ordering, Reverse},
    collections::BinaryHeap,
    sync::{TryLockError, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::sync::OwnedSemaphorePermit;
use traceloom_core::{
    AuthorizedProductScope, CoreError,
    fsm::{IssueRecord, IssueState},
    keys::KeyState,
    query::{FtsLiteralQuery, ReadQuery},
    scope::validate_env,
};

fn rows<T>(
    db: &Connection,
    sql: &str,
    args: impl Params,
    map: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> DbResult<Vec<T>> {
    Ok(db
        .prepare_cached(sql)?
        .query_map(args, map)?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn active(db: &Connection, product: &str) -> DbResult<bool> {
    Ok(db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM products WHERE product_id=?1 AND archived=0)")?
        .query_row([product], |r| r.get(0))?)
}

pub fn require_active(db: &Connection, product: &str) -> DbResult<()> {
    if !active(db, product)? {
        return Err(NotFound.into());
    }
    Ok(())
}

pub fn product(r: &Row<'_>) -> rusqlite::Result<ProductRecord> {
    Ok(ProductRecord {
        product_id: r.get(0)?,
        display_name: r.get(1)?,
        created_at: r.get(2)?,
        archived: r.get(3)?,
    })
}

pub fn webhook(db: &Connection, p: &str) -> DbResult<WebhookConfigRecord> {
    Ok(db
        .prepare_cached(
            "SELECT enabled,url,cooldown_secs,max_per_hour,updated_at
             FROM product_webhooks WHERE product_id=?1",
        )?
        .query_row([p], |r| {
            Ok(WebhookConfigRecord {
                enabled: r.get(0)?,
                url: r.get(1)?,
                cooldown_secs: r.get(2)?,
                max_per_hour: r.get(3)?,
                updated_at: r.get(4)?,
            })
        })
        .optional()?
        .unwrap_or_default())
}

pub fn key_state(r: &Row<'_>, column: usize) -> rusqlite::Result<KeyState> {
    match r.get::<_, String>(column)?.as_str() {
        "active" => Ok(KeyState::Active),
        "draining" => Ok(KeyState::Draining),
        "revoked" => Ok(KeyState::Revoked),
        _ => Err(Error::InvalidQuery),
    }
}

const KEYS: &str = "SELECT key_id,product_id,env,label,state,created_at,drain_until,revoked_at
                    FROM ingest_keys WHERE product_id=?1";

fn metadata(r: &Row<'_>) -> rusqlite::Result<IngestKeyMetadata> {
    Ok(IngestKeyMetadata {
        key_id: r.get(0)?,
        product_id: r.get(1)?,
        env: r.get(2)?,
        label: r.get(3)?,
        state: key_state(r, 4)?,
        created_at: r.get(5)?,
        drain_until: r.get(6)?,
        revoked_at: r.get(7)?,
    })
}

pub fn key(db: &Connection, p: &str, id: &str) -> DbResult<IngestKeyMetadata> {
    Ok(db
        .prepare_cached(&format!("{KEYS} AND key_id=?2"))?
        .query_row([p, id], metadata)
        .optional()?
        .ok_or(NotFound)?)
}

const ISSUES: &str = "SELECT issue_id,env,fingerprint,service,error_type,message,state,
 issue_version,transition_gen,first_seq,last_seq,occurrence_count,resolved_watermark_seq,
 last_release_sha,assignee,priority,ref_value FROM issues WHERE product_id=?1";

fn summary(r: &Row<'_>) -> rusqlite::Result<IssueSummary> {
    Ok(IssueSummary {
        issue_id: r.get(0)?,
        env: r.get(1)?,
        fingerprint: r.get(2)?,
        service: r.get(3)?,
        error_type: r.get(4)?,
        message: r.get(5)?,
        record: IssueRecord {
            state: r
                .get::<_, String>(6)?
                .parse()
                .map_err(|_| Error::InvalidQuery)?,
            issue_version: r.get(7)?,
            transition_gen: r.get(8)?,
            first_seq: r.get(9)?,
            last_seq: r.get(10)?,
            occurrence_count: r.get(11)?,
            resolved_watermark_seq: r.get(12)?,
            last_release_sha: r.get(13)?,
            assignee: r.get(14)?,
            priority: r.get(15)?,
            ref_value: r.get(16)?,
        },
    })
}

pub fn issue(db: &Connection, p: &str, id: &str) -> DbResult<Option<IssueSummary>> {
    Ok(db
        .prepare_cached(&format!("{ISSUES} AND issue_id=?2 LIMIT 1"))?
        .query_row([p, id], summary)
        .optional()?)
}

fn limit(take: u64) -> Result<u64, CoreError> {
    // Also bound callers that constructed ReadQuery directly.
    (1..=1000)
        .contains(&take)
        .then_some(take)
        .ok_or(InvalidQuery)
}

fn query(db: &Connection, p: &str, q: ReadQuery) -> DbResult<QueryResponseData> {
    use QueryResponseData as Data;
    let issues = |state: Option<IssueState>, env: Option<String>, take| {
        rows(
            db,
            &format!(
                "{ISSUES} AND (?2 IS NULL OR state=?2) AND (?3 IS NULL OR env=?3)
                           ORDER BY last_seq DESC LIMIT ?4"
            ),
            params![p, state.map(IssueState::as_str), env, limit(take)?],
            summary,
        )
    };
    Ok(match q {
        ReadQuery::Issues { state, env, take } => Data::Issues(issues(state, env, take)?),
        ReadQuery::Regressions { env, take } => {
            Data::Regressions(issues(Some(IssueState::Regressed), env, take)?)
        }
        ReadQuery::Detail { issue_id } => {
            Data::Detail(Box::new(issue(db, p, &issue_id)?.ok_or(NotFound)?))
        }
        ReadQuery::Events { issue_id, take } => Data::Events(rows(
            db,
            "SELECT server_seq,issue_id,env,payload FROM events WHERE product_id=?1 AND issue_id=?2
             ORDER BY server_seq DESC LIMIT ?3",
            params![p, issue_id, limit(take)?],
            |r| {
                Ok(EventRecord {
                    server_seq: r.get(0)?,
                    issue_id: r.get(1)?,
                    env: r.get(2)?,
                    payload: serde_json::from_str(&r.get::<_, String>(3)?)
                        .map_err(|_| Error::InvalidQuery)?,
                })
            },
        )?),
        ReadQuery::Trace { trace_id, take } => Data::Trace(rows(
            db,
            "SELECT env,service,payload FROM spans WHERE product_id=?1 AND trace_id=?2
             ORDER BY start_ns ASC,id ASC LIMIT ?3",
            params![p, trace_id, limit(take)?],
            |r| {
                Ok(SpanRecord {
                    env: r.get(0)?,
                    service: r.get(1)?,
                    span: serde_json::from_str(&r.get::<_, String>(2)?)
                        .map_err(|_| Error::InvalidQuery)?,
                })
            },
        )?),
        ReadQuery::Stats { env } => Data::Stats(
            db.prepare_cached(
                "SELECT count(*),coalesce(sum(occurrence_count),0),
             (SELECT count(*) FROM events WHERE product_id=?1 AND (?2 IS NULL OR env=?2)),
             (SELECT count(*) FROM spans WHERE product_id=?1 AND (?2 IS NULL OR env=?2))
             FROM issues WHERE product_id=?1 AND (?2 IS NULL OR env=?2) LIMIT 1",
            )?
            .query_row(params![p, env], |r| {
                Ok(StatsSummary {
                    issues: r.get(0)?,
                    occurrences: r.get(1)?,
                    events: r.get(2)?,
                    spans: r.get(3)?,
                })
            })?,
        ),
    })
}

fn read_transaction<T>(
    db: &mut Connection,
    op: impl FnOnce(&Connection) -> DbResult<T>,
) -> DbResult<T> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
    let value = op(&tx)?;
    tx.commit()?;
    Ok(value)
}

struct ProgressGuard<'a>(&'a mut Connection);

impl<'a> ProgressGuard<'a> {
    fn install(db: &'a mut Connection, deadline: Instant) -> rusqlite::Result<Self> {
        db.progress_handler(4096, Some(move || Instant::now() >= deadline))?;
        Ok(Self(db))
    }
}

impl Drop for ProgressGuard<'_> {
    fn drop(&mut self) {
        if self.0.progress_handler(0, None::<fn() -> bool>).is_err() {
            tracing::error!("failed to remove SQLite overview progress handler");
        }
    }
}

fn check_deadline(deadline: Instant) -> DbResult<()> {
    if Instant::now() >= deadline {
        return Err(Overloaded.into());
    }
    Ok(())
}

impl Store {
    async fn read<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Connection) -> DbResult<T> + Send + 'static,
    ) -> Result<T, CoreError> {
        self.with_reader(None, None, move |db| read_transaction(db, op))
            .await
    }

    async fn with_reader<T: Send + 'static>(
        &self,
        permit: Option<OwnedSemaphorePermit>,
        deadline: Option<Instant>,
        op: impl FnOnce(&mut Connection) -> DbResult<T> + Send + 'static,
    ) -> Result<T, CoreError> {
        let pool = self.readers.clone();
        let slot = self.next.fetch_add(1, Relaxed) % 2;
        let counters = self.counters.clone();
        tokio::task::spawn_blocking(move || {
            // Cancellation of the awaiting HTTP task cannot release admission
            // while the worker still owns a pooled connection or snapshot.
            let _permit = permit;
            match deadline {
                None => {
                    let guard = pool.read().map_err(|_| Overloaded)?;
                    let mut db = guard.as_ref().ok_or(Overloaded)?[slot]
                        .lock()
                        .map_err(|_| Overloaded)?;
                    op(&mut db).map_err(|e| counters.error(e))
                }
                Some(deadline) => run_with_reader_deadline(&pool, slot, deadline, &counters, op),
            }
        })
        .await
        .map_err(|_| Overloaded)?
    }

    /// Authorize and aggregate active products in one read-only WAL snapshot.
    pub async fn read_overview(
        &self,
        env: Option<String>,
        now_ns: u64,
        permit: OwnedSemaphorePermit,
        authorize: impl FnMut(&str) -> Result<Option<AuthorizedProductScope>, CoreError>
        + Send
        + 'static,
    ) -> Result<OverviewResponse, CoreError> {
        self.read_overview_with_deadline(
            env,
            now_ns,
            permit,
            Instant::now() + Duration::from_secs(5),
            authorize,
        )
        .await
    }

    /// Authorize and aggregate active products in one WAL snapshot bounded by `deadline`.
    pub async fn read_overview_with_deadline(
        &self,
        env: Option<String>,
        now_ns: u64,
        permit: OwnedSemaphorePermit,
        deadline: Instant,
        authorize: impl FnMut(&str) -> Result<Option<AuthorizedProductScope>, CoreError>
        + Send
        + 'static,
    ) -> Result<OverviewResponse, CoreError> {
        if let Some(env) = env.as_deref() {
            validate_env(env).map_err(|_| InvalidQuery)?;
        }
        let worker = self.with_reader(Some(permit), Some(deadline), move |db| {
            check_deadline(deadline)?;
            let guard = ProgressGuard::install(db, deadline)?;
            let result =
                read_transaction(guard.0, |tx| overview(tx, env, now_ns, deadline, authorize))?;
            check_deadline(deadline)?;
            Ok(result)
        });
        tokio::time::timeout_at(deadline.into(), worker)
            .await
            .map_err(|_| Overloaded)?
    }

    /// Restricted to pre-authentication secret verification.
    pub async fn lookup_ingest_key(
        &self,
        key_id: &str,
    ) -> Result<Option<StoredIngestKey>, CoreError> {
        if key_id.len() != 16 {
            return Ok(None);
        }
        let id = key_id.to_owned();
        self.read(move |db| {
            Ok(db.prepare_cached("SELECT k.product_id,k.env,k.secret_sha256,k.state,k.drain_until
                FROM ingest_keys k JOIN products USING(product_id) WHERE k.key_id=?1 AND archived=0")?
                .query_row([id], |r| Ok(StoredIngestKey {
                    product_id: r.get(0)?,
                    env: r.get(1)?,
                    secret_sha256: r.get(2)?,
                    state: key_state(r, 3)?,
                    drain_until: r.get(4)?,
                })).optional()?)
        }).await
    }

    pub async fn product_exists_active(&self, product_id: &str) -> Result<bool, CoreError> {
        let p = product_id.to_owned();
        self.read(move |db| active(db, &p)).await
    }

    pub async fn list_products(&self) -> Result<Vec<ProductRecord>, CoreError> {
        self.read(|db| rows(db,
            "SELECT product_id,display_name,created_at,archived FROM products ORDER BY product_id",
            [], product)).await
    }

    pub async fn get_webhook(
        &self,
        scope: &AuthorizedProductScope,
    ) -> Result<WebhookConfigRecord, CoreError> {
        let p = scope.product_id().to_owned();
        self.read(move |db| {
            require_active(db, &p)?;
            webhook(db, &p)
        })
        .await
    }

    pub async fn list_ingest_keys(
        &self,
        scope: &AuthorizedProductScope,
    ) -> Result<Vec<IngestKeyMetadata>, CoreError> {
        let p = scope.product_id().to_owned();
        self.read(move |db| {
            require_active(db, &p)?;
            rows(
                db,
                &format!("{KEYS} ORDER BY created_at DESC,key_id"),
                [p],
                metadata,
            )
        })
        .await
    }

    pub async fn execute_read_query(
        &self,
        scope: &AuthorizedProductScope,
        query: &ReadQuery,
    ) -> Result<QueryResponseData, CoreError> {
        let p = scope.product_id().to_owned();
        let q = query.clone();
        self.read(move |db| {
            require_active(db, &p)?;
            self::query(db, &p, q)
        })
        .await
    }

    pub async fn execute_grep(
        &self,
        scope: &AuthorizedProductScope,
        query: &FtsLiteralQuery,
        env: Option<&str>,
        take: u64,
    ) -> Result<Vec<GrepHit>, CoreError> {
        let p = scope.product_id().to_owned();
        if let Some(e) = env {
            validate_env(e).map_err(|_| InvalidQuery)?;
        }
        let env = env.map(str::to_owned);
        let expr = query.match_expr().to_owned();
        self.read(move |db| {
            require_active(db, &p)?;
            rows(db, "SELECT e.server_seq,e.event_id,e.issue_id,e.env,e.service,e.level,e.error_type,
                e.message,e.release_sha,e.trace_id,e.timestamp_ns FROM events_fts
                JOIN events e ON e.rowid=events_fts.rowid WHERE events_fts MATCH ?1
                AND e.product_id=?2 AND (?3 IS NULL OR e.env=?3) ORDER BY e.server_seq DESC LIMIT ?4",
                params![expr, p, env, limit(take)?], |r| Ok(GrepHit {
                    server_seq: r.get(0)?,
                    event_id: r.get(1)?,
                    issue_id: r.get(2)?,
                    env: r.get(3)?,
                    service: r.get(4)?,
                    level: r.get(5)?,
                    error_type: r.get(6)?,
                    message: r.get(7)?,
                    release_sha: r.get(8)?,
                    trace_id: r.get(9)?,
                    timestamp_ns: r.get::<_, String>(10)?.parse().map_err(|_| Error::InvalidQuery)?,
                }))
        }).await
    }
}

const HOUR_NS: u64 = 3_600_000_000_000;

fn timestamp_ns(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

// Shift the Unix epoch to March 1 of year 0. March-based Gregorian eras
// put the leap day at the end of the year. u64 nanoseconds span 1970..2554.
fn utc_seconds(ns: u64) -> String {
    let seconds = ns / 1_000_000_000;
    let days = seconds / 86_400 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

// Lower values sort first. The max heap exposes the least urgent retained
// product at its root. Keep nanosecond precision until after ranking.
struct Ranked {
    product: OverviewProduct,
    last_ns: Option<u64>,
}

impl Ranked {
    fn rank(&self) -> (Reverse<u64>, Reverse<u64>, Reverse<Option<u64>>, &str) {
        (
            Reverse(self.product.regressed_count),
            Reverse(self.product.open_count),
            Reverse(self.last_ns),
            &self.product.product_id,
        )
    }
}

impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank()
    }
}
impl Eq for Ranked {}
impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}
impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn run_with_reader_deadline<T>(
    pool: &Readers,
    start_slot: usize,
    deadline: Instant,
    counters: &Counters,
    op: impl FnOnce(&mut Connection) -> DbResult<T>,
) -> Result<T, CoreError> {
    loop {
        if Instant::now() >= deadline {
            return Err(Overloaded);
        }
        match pool.try_read() {
            Ok(guard) => {
                let readers = guard.as_ref().ok_or(Overloaded)?;
                for offset in 0..readers.len() {
                    let idx = (start_slot + offset) % readers.len();
                    match readers[idx].try_lock() {
                        Ok(mut db) => return op(&mut db).map_err(|e| counters.error(e)),
                        Err(TryLockError::WouldBlock) => continue,
                        Err(TryLockError::Poisoned(_)) => return Err(Overloaded),
                    }
                }
            }
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Poisoned(_)) => return Err(Overloaded),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Overloaded);
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

fn overview(
    db: &Connection,
    env: Option<String>,
    now_ns: u64,
    deadline: Instant,
    mut authorize: impl FnMut(&str) -> Result<Option<AuthorizedProductScope>, CoreError>,
) -> DbResult<OverviewResponse> {
    let mut active = db.prepare_cached(
        "SELECT product_id, display_name FROM products WHERE archived = 0 ORDER BY product_id ASC",
    )?;
    let mut rows = active.query([])?;
    let mut ranked = BinaryHeap::with_capacity(MAX_OVERVIEW_PRODUCTS);
    let mut totals = FleetTotals::default();
    while let Some(row) = rows.next()? {
        check_deadline(deadline)?;
        let id: String = row.get(0)?;
        let Some(scope) = authorize(&id)? else {
            continue;
        };
        if scope.product_id() != id {
            return Err(Forbidden.into());
        }
        check_deadline(deadline)?;
        let item = summarize(db, &scope, row.get(1)?, env.as_deref(), now_ns)?;
        let p = &item.product;
        totals.authorized_products += 1;
        totals.attention_count += u64::from(p.regressed_count > 0 || p.open_count > 0);
        totals.regressed_issues += p.regressed_count;
        totals.open_issues += p.open_count;
        totals.events_24h += p.events_24h;
        if ranked.len() < MAX_OVERVIEW_PRODUCTS {
            ranked.push(item);
        } else if let Some(mut worst) = ranked.peek_mut()
            && item < *worst
        {
            *worst = item;
        }
    }
    Ok(OverviewResponse {
        window_hours: 24,
        generated_at_ns: now_ns,
        env,
        total_authorized: totals.authorized_products,
        truncated: totals.authorized_products > MAX_OVERVIEW_PRODUCTS as u64,
        fleet_totals: totals,
        products: ranked
            .into_sorted_vec()
            .into_iter()
            .map(|item| item.product)
            .collect(),
    })
}

fn summarize(
    db: &Connection,
    scope: &AuthorizedProductScope,
    display_name: String,
    env: Option<&str>,
    now_ns: u64,
) -> DbResult<Ranked> {
    let product_id = scope.product_id();
    let args = params![product_id, env];
    let (open_count, regressed_count, triaged_count, total_issues) = db.prepare_cached(
        "SELECT count(*) FILTER (WHERE state='open'), count(*) FILTER (WHERE state='regressed'),
                count(*) FILTER (WHERE state='triaged'), count(*)
         FROM issues WHERE product_id=?1 AND (?2 IS NULL OR env=?2)",
    )?.query_row(args, |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    let top_issue = db.prepare_cached(
        "SELECT issue_id, state, env, error_type, service, occurrence_count, last_release_sha
         FROM issues WHERE product_id=?1 AND (?2 IS NULL OR env=?2) AND state IN ('regressed','open')
         ORDER BY CASE state WHEN 'regressed' THEN 0 ELSE 1 END ASC, last_seq DESC LIMIT 1",
    )?.query_row(args, |r| Ok(OverviewIssue {
        issue_id: r.get(0)?,
        state: r.get::<_, String>(1)?.parse().map_err(|_| Error::InvalidQuery)?,
        env: r.get(2)?,
        error_type: r.get(3)?,
        service: r.get(4)?,
        occurrence_count: r.get(5)?,
        last_release_sha: r.get(6)?,
    })).optional()?;

    let start = now_ns.saturating_sub(24 * HOUR_NS);
    let mut hourly_24h = [0_u64; 24];
    let mut last_ns = None;
    let mut latest_release_sha = None;
    let mut events = db.prepare_cached(
        "SELECT timestamp_ns, release_sha FROM events
         WHERE product_id=?1 AND (?2 IS NULL OR env=?2) ORDER BY server_seq DESC",
    )?;
    let mut rows = events.query(args)?;
    while let Some(row) = rows.next()? {
        if latest_release_sha.is_none() {
            latest_release_sha = row.get::<_, Option<String>>(1)?.filter(|s| !s.is_empty());
        }
        let Some(ts) = row
            .get_ref(0)?
            .as_str()
            .ok()
            .and_then(timestamp_ns)
            .filter(|&ts| ts <= now_ns)
        else {
            continue;
        };
        last_ns = last_ns.max(Some(ts));
        if ts >= start {
            hourly_24h[((ts - start) / HOUR_NS).min(23) as usize] += 1;
        }
    }
    if latest_release_sha.is_none() {
        latest_release_sha = db.prepare_cached(
            "SELECT last_release_sha FROM issues WHERE product_id=?1 AND (?2 IS NULL OR env=?2)
             AND last_release_sha IS NOT NULL AND last_release_sha <> '' ORDER BY last_seq DESC LIMIT 1",
        )?.query_row(args, |r| r.get(0)).optional()?;
    }
    Ok(Ranked {
        last_ns,
        product: OverviewProduct {
            product_id: product_id.to_owned(),
            display_name,
            open_count,
            regressed_count,
            triaged_count,
            total_issues,
            events_24h: hourly_24h.iter().sum(),
            hourly_24h,
            last_event_at: last_ns.map(utc_seconds),
            latest_release_sha,
            top_issue,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_progress_hook_interrupts_sql_and_is_removed_before_reuse() -> rusqlite::Result<()> {
        const SCAN: &str = "WITH RECURSIVE seq(i) AS (
            VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<10000
        ) SELECT max(i) FROM seq";
        let mut db = Connection::open_in_memory()?;
        let interrupted = {
            let guard = ProgressGuard::install(&mut db, Instant::now())?;
            read_transaction(guard.0, |tx| {
                Ok(tx.query_row(SCAN, [], |row| row.get::<_, i64>(0))?)
            })
        };
        assert!(matches!(&interrupted, Err(crate::Fault::Sql(err))
            if err.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted)));
        if let Err(fault) = interrupted {
            assert_eq!(crate::Counters::default().error(fault), Overloaded);
        }
        assert!(db.is_autocommit());
        assert_eq!(db.query_row(SCAN, [], |row| row.get::<_, i64>(0))?, 10000);
        Ok(())
    }

    #[test]
    fn utc_dates_cross_leap_days_and_centuries() {
        assert_eq!(utc_seconds(951_782_400_000_000_000), "2000-02-29T00:00:00Z");
        assert_eq!(
            utc_seconds(4_107_542_400_000_000_000),
            "2100-03-01T00:00:00Z"
        );
    }

    #[tokio::test]
    async fn overview_worker_exits_and_releases_permit_under_reader_contention()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use tokio::sync::Semaphore;

        let dir = tempfile::tempdir()?;
        let cfg = crate::StoreConfig {
            data_dir: dir.path().join("collector"),
            min_free_disk_bytes: 0,
            ..crate::StoreConfig::default()
        };
        let store = Store::open(cfg).await?;
        store.create_product("alpha", "Alpha", 1).await?;

        // Hold both pooled reader mutexes on a separate thread so checkout contends.
        let pool = store.readers.clone();
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || -> Result<(), &'static str> {
            let guard = pool.read().map_err(|_| "poison")?;
            let readers = guard.as_ref().ok_or("closed")?;
            let _r0 = readers[0].lock().map_err(|_| "poison0")?;
            let _r1 = readers[1].lock().map_err(|_| "poison1")?;
            let _ = locked_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            Ok(())
        });
        tokio::time::timeout(Duration::from_secs(2), locked_rx).await??;

        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned()?;
        let started = Instant::now();
        let result = store
            .read_overview_with_deadline(
                None,
                0,
                permit,
                Instant::now() + Duration::from_millis(80),
                |id| AuthorizedProductScope::from_verified_rbac(id).map(Some),
            )
            .await;
        assert!(matches!(result, Err(Overloaded)));
        assert!(started.elapsed() < Duration::from_millis(500));
        // The blocking worker must already have exited and released the sole permit
        // while both reader connections are STILL contended.
        let reclaimed = tokio::time::timeout(
            Duration::from_millis(200),
            semaphore.clone().acquire_owned(),
        )
        .await??;
        drop(reclaimed);
        let _ = release_tx.send(());
        holder
            .join()
            .map_err(|_| "holder panicked")?
            .map_err(std::io::Error::other)?;

        let permit = semaphore.try_acquire_owned()?;
        let ok = store
            .read_overview(None, 0, permit, |id| {
                AuthorizedProductScope::from_verified_rbac(id).map(Some)
            })
            .await?;
        assert_eq!(ok.total_authorized, 1);
        store.shutdown().await?;
        Ok(())
    }
}
