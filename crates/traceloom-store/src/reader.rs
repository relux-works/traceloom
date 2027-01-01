use crate::{CoreError::*, DbResult, Store, types::*};
use rusqlite::{Connection, Error, OptionalExtension, Params, Row, params};
use std::sync::atomic::Ordering::Relaxed;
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

impl Store {
    async fn read<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Connection) -> DbResult<T> + Send + 'static,
    ) -> Result<T, CoreError> {
        let pool = self.readers.clone();
        let slot = self.next.fetch_add(1, Relaxed) % 2;
        let counters = self.counters.clone();
        tokio::task::spawn_blocking(move || {
            let guard = pool.read().map_err(|_| Overloaded)?;
            let db = guard.as_ref().ok_or(Overloaded)?[slot]
                .lock()
                .map_err(|_| Overloaded)?;
            let tx = db
                .unchecked_transaction()
                .map_err(|e| counters.error(e.into()))?;
            let value = op(&tx).map_err(|e| counters.error(e))?;
            tx.commit().map_err(|e| counters.error(e.into()))?;
            Ok(value)
        })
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

impl Store {
    /// Hold the product gate through POST and settlement. A due snapshot can
    /// become stale while waiting for a delete, an edit or another dispatcher.
    pub async fn begin_outbox_delivery(
        &self,
        entry: &OutboxEntry,
        now: i64,
    ) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, CoreError> {
        let gate = self.webhook_gate(&entry.product_id).await?;
        let (p, id, attempts) = (entry.product_id.clone(), entry.id, entry.attempts);
        let pending: bool = self
            .read(move |db| {
                Ok(db
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM notification_outbox
                         WHERE id=?1 AND product_id=?2 AND status='pending'
                         AND attempts=?3 AND attempts<3 AND next_attempt_at<=?4 AND expires_at>?4)",
                    )?
                    .query_row(params![id, p, attempts, now], |r| r.get(0))?)
            })
            .await?;
        Ok(pending.then_some(gate))
    }
}
