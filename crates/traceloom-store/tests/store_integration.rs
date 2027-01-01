#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use obs_kit_rs::{problem::MASKED_5XX_DETAIL, trace::RequestContext};
use rusqlite::Connection;
use serde_json::json;
use std::{path::Path, process::Command};
use tempfile::tempdir;
use traceloom_core::{
    AuthorizedIngestScope as Ingest, AuthorizedProductScope as Product,
    CoreError::{self, *},
    SanitizedEnvelope, SanitizedSpanBatch,
    fsm::IssueState,
    keys::{KeyState, parse_ingest_key, verify_secret_sha256},
    query::{FtsLiteralQuery, MutationCmd, ReadQuery, parse_mutation_dsl, parse_read_dsl},
};
use traceloom_store::*;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

fn config(root: &Path) -> StoreConfig {
    StoreConfig {
        data_dir: root.join("data"),
        ..StoreConfig::default()
    }
}

async fn key(store: &Store, p: &Product, env: &str) -> Test<Ingest> {
    let created = store.create_ingest_key(p, env, "collector", 1).await?;
    let parsed = parse_ingest_key(&created.plaintext_key)?;
    let row = store
        .lookup_ingest_key(parsed.key_id())
        .await?
        .ok_or("key missing")?;
    assert!(verify_secret_sha256(
        parsed.secret_bytes(),
        &row.secret_sha256
    ));
    assert_eq!(row.product_id, p.product_id());
    assert_eq!(row.env, env);
    assert_eq!(row.state, KeyState::Active);
    assert_eq!(created.metadata.key_id, parsed.key_id());
    Ok(Ingest::from_verified_ingest_key(
        &row.product_id,
        &row.env,
        parsed.key_id(),
    )?)
}

async fn provision(store: &Store, id: &str) -> Test<(Product, Ingest)> {
    let product = store.create_product(id, "Example", 0).await?;
    assert!(!product.archived);
    let p = Product::from_verified_rbac(&product.product_id)?;
    let scope = key(store, &p, "prod").await?;
    Ok((p, scope))
}

fn event(id: &str, message: &str) -> Test<SanitizedEnvelope> {
    let raw = json!({
        "schema": "traceloom-envelope/v1", "event_id": id, "timestamp_ns": u64::MAX,
        "service": "orders", "level": "error", "error_type": "Timeout",
        "message": message, "trace_id": TRACE, "release_sha": "buildabc",
        "frames": [
            {"module": "vendor", "function": "excluded", "path": "a.rs"},
            {"module": "api", "function": "loadrecord", "path": "src/b.rs", "in_app": true}
        ],
        "tags": {"note": "unindexed", "password": "sensitivevalue"}
    });
    Ok(SanitizedEnvelope::parse_and_sanitize(&serde_json::to_vec(
        &raw,
    )?)?)
}

fn spans(ids: &[u64]) -> Test<SanitizedSpanBatch> {
    let data: Vec<_> = ids
        .iter()
        .map(|id| {
            json!({
                "trace_id": TRACE, "span_id": format!("{id:016x}"), "name": "fetch",
                "start_ns": id, "end_ns": id, "attributes": {"password": "sensitivevalue"}
            })
        })
        .collect();
    Ok(SanitizedSpanBatch::parse_and_sanitize(
        &serde_json::to_vec(&json!({
            "schema": "traceloom-spans/v1", "service": "orders", "spans": data
        }))?,
    )?)
}

async fn ingest(
    store: &Store,
    s: &Ingest,
    id: &str,
    message: &str,
    now: i64,
) -> Test<IngestEventReceipt> {
    Ok(store
        .ingest_envelope(s, event(id, message)?, 512, now)
        .await?)
}

async fn grep(store: &Store, p: &Product, term: &str) -> Test<Vec<GrepHit>> {
    Ok(store
        .execute_grep(p, &FtsLiteralQuery::parse(term)?, None, 20)
        .await?)
}

async fn stats(store: &Store, p: &Product) -> Test<StatsSummary> {
    let QueryResponseData::Stats(totals) = store
        .execute_read_query(p, &parse_read_dsl("stats()")?)
        .await?
    else {
        return Err("stats response".into());
    };
    Ok(totals)
}

fn refusal(err: CoreError, status: u16, code: &str) -> Test {
    let ctx = RequestContext::new_root()?;
    let wire = serde_json::to_value(err.to_problem_details(&ctx))?;
    assert_eq!(wire["status"], status);
    assert_eq!(wire["code"], code);
    assert_eq!(
        wire["detail"],
        if status >= 500 {
            MASKED_5XX_DETAIL
        } else {
            err.safe_message()
        }
    );
    assert_eq!(wire["type"], "about:blank");
    assert_eq!(wire["request_id"], ctx.request_id().as_str());
    assert_eq!(wire["trace_id"], ctx.trace_id().to_string());
    assert_eq!(wire.as_object().ok_or("refusal fields")?.len(), 7);
    Ok(())
}

#[tokio::test]
async fn issue_lifecycle_and_scoped_queries() -> Test {
    let dir = tempdir()?;
    let store = Store::open(config(dir.path())).await?;
    let (p, s) = provision(&store, "prod_a").await?;
    let (other, _) = provision(&store, "prod_b").await?;
    let first = ingest(&store, &s, "a", "pool exhausted", 1).await?;
    let id = &first.issue_id;
    assert_eq!(
        (first.server_seq, first.issue_state, first.issue_version),
        (1, IssueState::Open, 1)
    );
    let detail = ReadQuery::Detail {
        issue_id: id.clone(),
    };
    assert!(matches!(
        store.execute_read_query(&other, &detail).await,
        Err(NotFound)
    ));
    let triage = parse_mutation_dsl(&format!(
        r#"triage(issue_id="{id}", expected_version=1, assignee="oncall")"#
    ))?;
    assert!(matches!(
        store.execute_mutation(&other, &triage, 2).await,
        Err(NotFound)
    ));
    let issue = store.execute_mutation(&p, &triage, 2).await?;
    assert_eq!((issue.state, issue.issue_version), (IssueState::Triaged, 2));
    assert_eq!(issue.assignee.as_deref(), Some("oncall"));
    let stale = store
        .execute_mutation(&p, &triage, 3)
        .await
        .err()
        .ok_or("stale write")?;
    refusal(stale, 409, "VERSION_CONFLICT")?;
    let mute = MutationCmd::Mute {
        issue_id: id.clone(),
        expected_version: 2,
    };
    assert_eq!(
        store.execute_mutation(&p, &mute, 3).await?.state,
        IssueState::Muted
    );
    let resolve = MutationCmd::Resolve {
        issue_id: id.clone(),
        expected_version: 3,
    };
    let resolved = store.execute_mutation(&p, &resolve, 4).await?;
    assert_eq!(resolved.resolved_watermark_seq, Some(1));
    assert_eq!((resolved.issue_version, resolved.transition_gen), (4, 2));
    let duplicate = ingest(&store, &s, "a", "different", 5).await?;
    assert!(duplicate.deduplicated);
    assert_eq!(
        (duplicate.issue_state, duplicate.issue_version),
        (IssueState::Resolved, 4)
    );
    let next = ingest(&store, &s, "b", "retry", 6).await?;
    assert_eq!(
        (next.server_seq, next.issue_state),
        (2, IssueState::Regressed)
    );
    ingest(&store, &s, "c", "retry", 7).await?;
    let link = MutationCmd::LinkRef {
        issue_id: id.clone(),
        expected_version: 6,
        ref_value: "BUG-42".into(),
    };
    store.execute_mutation(&p, &link, 8).await?;
    let QueryResponseData::Detail(saved) = store.execute_read_query(&p, &detail).await? else {
        return Err("detail".into());
    };
    assert_eq!(
        (
            saved.occurrence_count,
            saved.transition_gen,
            saved.issue_version
        ),
        (3, 3, 7)
    );
    assert_eq!(saved.ref_value.as_deref(), Some("BUG-42"));
    assert_eq!(saved.state, IssueState::Regressed);
    for dsl in [
        r#"issues(state="regressed", env="prod") take 1"#,
        r#"regressions(env="prod") take 1"#,
    ] {
        let data = store.execute_read_query(&p, &parse_read_dsl(dsl)?).await?;
        assert_eq!(serde_json::to_value(data)?[0]["issue_id"], *id);
    }
    let events = ReadQuery::Events {
        issue_id: id.clone(),
        take: 2,
    };
    let QueryResponseData::Events(rows) = store.execute_read_query(&p, &events).await? else {
        return Err("events".into());
    };
    assert_eq!(
        rows.iter().map(|r| r.server_seq).collect::<Vec<_>>(),
        [3, 2]
    );
    assert!(!serde_json::to_string(&rows)?.contains("sensitivevalue"));
    assert_eq!(stats(&store, &other).await?.events, 0);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn literal_projection_scope_order_limits_and_fts_delete() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    cfg.max_event_rows_per_product = 3;
    let store = Store::open(cfg.clone()).await?;
    let (p, prod) = provision(&store, "alpha").await?;
    let dev = key(&store, &p, "dev").await?;
    let (other, foreign) = provision(&store, "beta").await?;
    let a = ingest(&store, &prod, "a", "oldtoken pool exhausted", 1).await?;
    let b = ingest(&store, &dev, "a", "pool exhausted", 2).await?;
    let c = ingest(&store, &foreign, "a", "oldtoken pool exhausted", 1).await?;
    assert_eq!((a.server_seq, b.server_seq, c.server_seq), (1, 2, 1));
    assert_ne!(a.issue_id, b.issue_id);
    assert_ne!(a.issue_id, c.issue_id);
    ingest(&store, &prod, "b", "pool almost exhausted", 3).await?;
    let hits = grep(&store, &p, "pool exhausted").await?;
    assert_eq!(
        hits.iter().map(|h| h.server_seq).collect::<Vec<_>>(),
        [3, 2, 1]
    );
    assert!(hits.iter().all(|h| h.timestamp_ns == u64::MAX));
    assert_eq!(grep(&store, &p, r#""pool exhausted""#).await?.len(), 2);
    let term = FtsLiteralQuery::parse("pool")?;
    let filtered = store.execute_grep(&p, &term, Some("prod"), 1).await?;
    assert_eq!(filtered.first().ok_or("no hit")?.server_seq, 3);
    for (env, take) in [(Some(""), 1), (None, 0), (None, u64::MAX)] {
        assert!(matches!(
            store.execute_grep(&p, &term, env, take).await,
            Err(InvalidQuery)
        ));
    }
    for field in ["orders", "timeout", "loadrecord", "buildabc"] {
        assert_eq!(grep(&store, &p, field).await?.len(), 3);
    }
    for field in ["unindexed", "excluded", "sensitivevalue", TRACE] {
        assert!(grep(&store, &p, field).await?.is_empty());
    }
    ingest(&store, &prod, "c", "last", 4).await?;
    assert!(grep(&store, &p, "oldtoken").await?.is_empty());
    assert_eq!(grep(&store, &other, "oldtoken").await?.len(), 1);
    assert_eq!(store.metrics().events_evicted, 1);
    let result = store
        .execute_read_query(&p, &parse_read_dsl(r#"stats(env="dev")"#)?)
        .await?;
    assert_eq!(serde_json::to_value(result)?["events"], 1);
    store.shutdown().await?;
    let db = Connection::open(cfg.data_dir.join("traceloom.db"))?;
    db.execute(
        "INSERT INTO events_fts(events_fts,rank) VALUES('integrity-check',1)",
        [],
    )?;
    assert!(db.query_row(
        "SELECT event_rows=3 AND event_bytes=(SELECT sum(payload_bytes)
        FROM events WHERE product_id='alpha') AND issue_rows=2 AND event_keys=4
        FROM product_usage WHERE product_id='alpha'",
        [],
        |r| r.get::<_, bool>(0)
    )?);
    Ok(())
}

#[tokio::test]
async fn trace_order_batch_rollback_and_independent_expiry() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    cfg.max_span_dedup_rows_per_product = 3;
    cfg.max_event_dedup_rows_per_product = 1;
    cfg.dedup_ttl_secs = 10;
    let store = Store::open(cfg).await?;
    let (p, scope) = provision(&store, "alpha").await?;
    let (other, _) = provision(&store, "beta").await?;
    let saved = store
        .ingest_spans(&scope, spans(&[u64::MAX, 9, 9])?, 512, 1)
        .await?;
    assert_eq!((saved.accepted, saved.deduplicated), (2, 1));
    assert_eq!(
        store.ingest_spans(&scope, spans(&[1, 2])?, 512, 2).await,
        Err(DedupQuotaExceeded)
    );
    assert_eq!(stats(&store, &p).await?.spans, 2);
    assert_eq!(
        store
            .ingest_spans(&scope, spans(&[1])?, 256, 2)
            .await?
            .accepted,
        1
    );
    let trace = ReadQuery::Trace {
        trace_id: TRACE.into(),
        take: 3,
    };
    let QueryResponseData::Trace(saved) = store.execute_read_query(&p, &trace).await? else {
        return Err("trace".into());
    };
    assert_eq!(
        saved.iter().map(|r| r.span.start_ns).collect::<Vec<_>>(),
        [1, 9, u64::MAX]
    );
    assert!(!serde_json::to_string(&saved)?.contains("sensitivevalue"));
    assert!(
        matches!(store.execute_read_query(&other, &trace).await?, QueryResponseData::Trace(rows) if rows.is_empty())
    );
    ingest(&store, &scope, "a", "hello", 1).await?;
    let err = store
        .ingest_envelope(&scope, event("b", "more")?, 512, 10)
        .await
        .err()
        .ok_or("quota")?;
    refusal(err, 429, "DEDUP_QUOTA_EXCEEDED")?;
    assert!(ingest(&store, &scope, "a", "hello", 10).await?.deduplicated);
    assert_eq!(
        store
            .ingest_spans(&scope, spans(&[9])?, 256, 10)
            .await?
            .deduplicated,
        1
    );
    let fresh = ingest(&store, &scope, "a", "hello", 11).await?;
    assert!(!fresh.deduplicated);
    assert_eq!(fresh.server_seq, 2);
    assert_eq!(
        store
            .ingest_spans(&scope, spans(&[9, 2])?, 512, 11)
            .await?
            .accepted,
        2
    );
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn issue_bytes_cover_inserts_updates_and_mutations() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    // Six integers, product, env, issue ID, fingerprint, service, type, state, release, message.
    cfg.max_issue_bytes_per_product = 48 + 5 + 4 + 20 + 64 + 6 + 7 + 4 + 8 + 2;
    let store = Store::open(cfg.clone()).await?;
    let (p, scope) = provision(&store, "alpha").await?;
    let dev = key(&store, &p, "dev").await?;
    assert_eq!(
        store
            .ingest_envelope(&scope, event("a", "éx")?, 512, 1)
            .await,
        Err(RateLimited)
    );
    let first = ingest(&store, &scope, "a", "é", 1).await?;
    assert_eq!(first.server_seq, 1);
    for s in [&scope, &dev] {
        assert_eq!(
            store.ingest_envelope(s, event("b", "abc")?, 512, 2).await,
            Err(RateLimited)
        );
    }
    let mute = |expected_version| MutationCmd::Mute {
        issue_id: first.issue_id.clone(),
        expected_version,
    };
    assert!(matches!(
        store.execute_mutation(&p, &mute(1), 2).await,
        Err(RateLimited)
    ));
    let next = ingest(&store, &scope, "b", "x", 3).await?;
    assert_eq!((next.server_seq, next.issue_version), (2, 2));
    store.execute_mutation(&p, &mute(2), 4).await?;
    assert_eq!(
        store
            .ingest_envelope(&scope, event("c", "xx")?, 512, 5)
            .await,
        Err(RateLimited)
    );
    store.shutdown().await?;
    let db = Connection::open(cfg.data_dir.join("traceloom.db"))?;
    assert_eq!(
        db.query_row("SELECT issue_bytes FROM product_usage", [], |r| r
            .get::<_, u64>(0))?,
        cfg.max_issue_bytes_per_product
    );
    Ok(())
}

#[tokio::test]
async fn over_cap_migrated_issues_allow_shrinking_updates_only() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    let path = cfg.data_dir.join("traceloom.db");
    let store = Store::open(cfg.clone()).await?;
    let (p, prod) = provision(&store, "alpha").await?;
    let dev = key(&store, &p, "dev").await?;
    let message = "connection pool deadline";
    let first = ingest(&store, &prod, "a", message, 1).await?;
    store.shutdown().await?;

    let issue_bytes = |db: &Connection| {
        db.query_row(
            "SELECT issue_bytes FROM product_usage WHERE product_id='alpha'",
            [],
            |r| r.get::<_, u64>(0),
        )
    };
    let db = Connection::open(&path)?;
    let original = issue_bytes(&db)?;
    // Restore the row-only schema so Store::open must backfill all three counters.
    db.execute_batch(
        "DROP TRIGGER event_added;
         DROP TRIGGER event_removed;
         DROP TRIGGER event_updated;
         DROP TRIGGER span_added;
         DROP TRIGGER span_removed;
         DROP TRIGGER span_updated;
         ALTER TABLE event_dedup DROP COLUMN key_bytes;
         ALTER TABLE span_dedup DROP COLUMN key_bytes;
         ALTER TABLE product_usage DROP COLUMN issue_bytes;
         ALTER TABLE product_usage DROP COLUMN event_dedup_bytes;
         ALTER TABLE product_usage DROP COLUMN span_dedup_bytes;",
    )?;
    drop(db);

    let fixed = original - message.len() as u64;
    let at_cap = "pool timeout";
    cfg.max_issue_bytes_per_product = fixed + at_cap.len() as u64;
    let store = Store::open(cfg.clone()).await?;
    let db = Connection::open(&path)?;
    let migrated = issue_bytes(&db)?;
    assert_eq!(migrated, original);
    assert!(migrated > cfg.max_issue_bytes_per_product);

    // A different environment creates a new issue. The same frames in prod update the first.
    for (scope, text) in [
        (&dev, "new"),
        (&prod, message),
        (&prod, "connection pool deadline exceeded"),
    ] {
        assert_eq!(
            store
                .ingest_envelope(scope, event("b", text)?, 512, 2)
                .await,
            Err(RateLimited)
        );
        assert_eq!(issue_bytes(&db)?, migrated);
    }
    let smaller = ingest(&store, &prod, "b", "pool unavailable", 3).await?;
    assert_eq!(smaller.issue_id, first.issue_id);
    assert_eq!((smaller.server_seq, smaller.issue_version), (2, 2));
    let reduced = issue_bytes(&db)?;
    assert!(cfg.max_issue_bytes_per_product < reduced && reduced < migrated);

    ingest(&store, &prod, "c", "pool", 4).await?;
    assert_eq!(issue_bytes(&db)?, fixed + 4);
    ingest(&store, &prod, "d", at_cap, 5).await?;
    assert_eq!(issue_bytes(&db)?, cfg.max_issue_bytes_per_product);
    drop(db);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn dedup_byte_caps_preserve_hits_and_expire_on_writer_time() -> Test {
    use std::sync::{
        Arc,
        atomic::{AtomicI64, Ordering::Relaxed},
    };

    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    let clock = Arc::new(AtomicI64::new(1000));
    let writer_clock = Arc::clone(&clock);
    let caller = std::thread::current().id();
    cfg.clock = Some(Arc::new(move || {
        // Sampling on the calling thread would see the stale enqueue time.
        if std::thread::current().id() == caller {
            1
        } else {
            writer_clock.load(Relaxed)
        }
    }));
    cfg.dedup_ttl_secs = 10;
    cfg.max_event_dedup_bytes_per_product = 5 + 4 + 1 + 20 + 16;
    cfg.max_span_dedup_bytes_per_product = 5 + 4 + 32 + 16 + 8;
    let store = Store::open(cfg.clone()).await?;
    let (p, s) = provision(&store, "alpha").await?;
    assert_eq!(
        store
            .ingest_envelope(&s, event("aa", "test")?, 512, 1)
            .await,
        Err(DedupQuotaExceeded)
    );
    ingest(&store, &s, "a", "test", 1).await?;
    assert_eq!(
        store.ingest_spans(&s, spans(&[1, 2])?, 512, 1).await,
        Err(DedupQuotaExceeded)
    );
    assert_eq!(stats(&store, &p).await?.spans, 0);
    let saved = store.ingest_spans(&s, spans(&[1, 1])?, 512, 1).await?;
    assert_eq!((saved.accepted, saved.deduplicated), (1, 1));
    store.shutdown().await?;

    let store = Store::open(cfg.clone()).await?;
    assert!(ingest(&store, &s, "a", "test", 1009).await?.deduplicated);
    assert_eq!(
        store
            .ingest_envelope(&s, event("b", "test")?, 512, 1009)
            .await,
        Err(DedupQuotaExceeded)
    );
    assert_eq!(
        store
            .ingest_spans(&s, spans(&[1])?, 512, 1009)
            .await?
            .deduplicated,
        1
    );
    assert_eq!(
        store.ingest_spans(&s, spans(&[2])?, 512, 1009).await,
        Err(DedupQuotaExceeded)
    );
    clock.store(1010, Relaxed);
    assert_eq!(ingest(&store, &s, "b", "test", 1).await?.server_seq, 2);
    assert_eq!(
        store.ingest_spans(&s, spans(&[2])?, 512, 1).await?.accepted,
        1
    );
    store.shutdown().await?;
    let db = Connection::open(cfg.data_dir.join("traceloom.db"))?;
    assert!(db.query_row(
        "SELECT event_keys=1 AND span_keys=1 AND event_dedup_bytes=46 AND span_dedup_bytes=65
         AND (SELECT expires_at FROM event_dedup)=1020 AND (SELECT expires_at FROM span_dedup)=1020
         FROM product_usage",
        [],
        |r| r.get::<_, bool>(0)
    )?);
    Ok(())
}

#[tokio::test]
async fn expired_keys_beyond_prune_limit_do_not_consume_live_bytes() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    cfg.max_event_dedup_bytes_per_product = 46;
    cfg.max_span_dedup_bytes_per_product = 65;
    let store = Store::open(cfg.clone()).await?;
    let (_, scope) = provision(&store, "alpha").await?;
    store.shutdown().await?;
    let path = cfg.data_dir.join("traceloom.db");
    {
        let db = Connection::open(&path)?;
        // The last expired key is renewed by UPSERT after the first 256 are deleted.
        db.execute(
            "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<257)
             INSERT INTO event_dedup SELECT 'alpha','prod',
               CASE WHEN n=257 THEN 'a' ELSE printf('%d',n) END,n,n,'old' FROM seq",
            [],
        )?;
        db.execute(
            "INSERT INTO span_dedup SELECT product_id,env,?1,printf('%016x',accepted_seq),
               expires_at FROM event_dedup",
            [TRACE],
        )?;
    }
    let store = Store::open(cfg).await?;
    ingest(&store, &scope, "a", "test", 257).await?;
    assert_eq!(
        store
            .ingest_spans(&scope, spans(&[257])?, 1, 257)
            .await?
            .accepted,
        1
    );
    store.shutdown().await?;
    let db = Connection::open(path)?;
    assert!(db.query_row(
        "SELECT event_keys=1 AND event_dedup_bytes=46 AND span_keys=1 AND span_dedup_bytes=65
         FROM product_usage",
        [],
        |r| r.get::<_, bool>(0)
    )?);
    Ok(())
}

#[tokio::test]
async fn byte_rings_and_issue_capacity_leave_no_partial_changes() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    cfg.max_issues_per_product = 1;
    cfg.max_event_bytes_per_product = 1;
    cfg.max_span_bytes_per_product = 1;
    let store = Store::open(cfg).await?;
    let (p, s) = provision(&store, "alpha").await?;
    let dev = key(&store, &p, "dev").await?;
    ingest(&store, &s, "a", "alpha", 1).await?;
    assert_eq!(
        store.ingest_envelope(&dev, event("x", "z")?, 512, 1).await,
        Err(RateLimited)
    );
    assert_eq!(
        store.ingest_envelope(&dev, event("x", "z")?, 512, 1).await,
        Err(RateLimited)
    );
    let next = ingest(&store, &s, "b", "beta", 2).await?;
    assert_eq!((next.server_seq, next.issue_version), (2, 2));
    assert_eq!(
        store.ingest_spans(&s, spans(&[1])?, 256, 1).await?.accepted,
        1
    );
    assert_eq!(
        store
            .ingest_spans(&s, spans(&[1])?, 256, 2)
            .await?
            .deduplicated,
        1
    );
    assert!(ingest(&store, &s, "a", "alpha", 3).await?.deduplicated);
    let totals = stats(&store, &p).await?;
    assert_eq!(
        (
            totals.issues,
            totals.occurrences,
            totals.events,
            totals.spans
        ),
        (1, 2, 0, 0)
    );
    assert_eq!(store.metrics().events_evicted, 2);
    assert!(grep(&store, &p, "orders").await?.is_empty());
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn rotation_expiry_scoped_revocation_and_archival() -> Test {
    let dir = tempdir()?;
    let cfg = config(dir.path());
    let store = Store::open(cfg.clone()).await?;
    let (p, s) = provision(&store, "alpha").await?;
    let (other, foreign) = provision(&store, "beta").await?;
    assert!(store.product_exists_active("alpha").await?);
    assert!(store.lookup_ingest_key("unknown").await?.is_none());
    assert!(matches!(
        store.rotate_ingest_key(&p, foreign.key_id(), 1, 1).await,
        Err(NotFound)
    ));
    assert!(matches!(
        store.revoke_ingest_key(&p, foreign.key_id(), 1).await,
        Err(NotFound)
    ));
    assert!(matches!(
        store.rotate_ingest_key(&p, s.key_id(), 604_801, 1).await,
        Err(ValidationFailed)
    ));
    let rotated = store.rotate_ingest_key(&p, s.key_id(), 3, 2).await?;
    assert_eq!(
        (rotated.old_key.state, rotated.old_key.drain_until),
        (KeyState::Draining, Some(5))
    );
    assert_eq!(rotated.new_key.state, KeyState::Active);
    assert_eq!(rotated.new_key.env, s.env());
    let parsed = parse_ingest_key(&rotated.plaintext_key)?;
    let row = store
        .lookup_ingest_key(parsed.key_id())
        .await?
        .ok_or("rotated")?;
    assert!(verify_secret_sha256(
        parsed.secret_bytes(),
        &row.secret_sha256
    ));
    let new = Ingest::from_verified_ingest_key(&row.product_id, &row.env, parsed.key_id())?;
    assert!(matches!(
        store.rotate_ingest_key(&p, s.key_id(), 1, 3).await,
        Err(KeyStateConflict)
    ));
    ingest(&store, &s, "a", "ready", 4).await?;
    for scope in [
        &s,
        &Ingest::from_verified_ingest_key("alpha", "dev", new.key_id())?,
        &Ingest::from_verified_ingest_key("beta", "prod", new.key_id())?,
    ] {
        assert_eq!(
            store
                .ingest_envelope(scope, event("a", "ready")?, 512, 5)
                .await,
            Err(IngestUnauthorized)
        );
        assert_eq!(
            store.ingest_spans(scope, spans(&[1])?, 256, 5).await,
            Err(IngestUnauthorized)
        );
    }
    let (revoked, queued, unaffected) = tokio::join!(biased;
        store.revoke_ingest_key(&p, new.key_id(), 6),
        store.ingest_envelope(&new, event("b", "rejected")?, 512, 6),
        store.ingest_envelope(&foreign, event("b", "allowed")?, 512, 6)
    );
    assert_eq!(revoked?.revoked_at, Some(6));
    refusal(
        queued.err().ok_or("revocation")?,
        401,
        "INGEST_UNAUTHORIZED",
    )?;
    assert_eq!(unaffected?.server_seq, 1);
    assert!(matches!(
        store.rotate_ingest_key(&p, new.key_id(), 0, 7).await,
        Err(KeyStateConflict)
    ));
    assert_eq!(stats(&store, &other).await?.events, 1);
    let list = store.list_ingest_keys(&p).await?;
    assert_eq!(list.len(), 2);
    let public = serde_json::to_string(&list)?;
    assert!(!public.contains("secret") && !public.contains("plaintext"));
    assert!(store.archive_product("beta").await?.archived);
    assert!(!store.product_exists_active("beta").await?);
    assert!(store.lookup_ingest_key(foreign.key_id()).await?.is_none());
    assert_eq!(
        store.ingest_spans(&foreign, spans(&[1])?, 256, 7).await,
        Err(IngestUnauthorized)
    );
    assert!(matches!(
        store.list_ingest_keys(&other).await,
        Err(NotFound)
    ));
    assert!(matches!(
        store.create_ingest_key(&other, "prod", "test", 7).await,
        Err(NotFound)
    ));
    assert!(matches!(
        store
            .execute_read_query(&other, &ReadQuery::Stats { env: None })
            .await,
        Err(NotFound)
    ));
    assert!(matches!(
        store.archive_product("absent").await,
        Err(NotFound)
    ));
    store.shutdown().await?;
    let reopened = Store::open(cfg.clone()).await?;
    assert_eq!(reopened.list_products().await?.len(), 2);
    assert_eq!(
        reopened
            .lookup_ingest_key(new.key_id())
            .await?
            .ok_or("missing")?
            .state,
        KeyState::Revoked
    );
    assert_eq!(
        reopened
            .ingest_envelope(&new, event("a", "x")?, 512, 8)
            .await,
        Err(IngestUnauthorized)
    );
    reopened.shutdown().await?;
    let bytes = std::fs::read(cfg.data_dir.join("traceloom.db"))?;
    assert!(
        !bytes
            .windows(rotated.plaintext_key.len())
            .any(|w| w == rotated.plaintext_key.as_bytes())
    );
    let db = Connection::open(cfg.data_dir.join("traceloom.db"))?;
    let hash: [u8; 32] = db.query_row(
        "SELECT secret_sha256 FROM ingest_keys WHERE key_id=?1",
        [new.key_id()],
        |r| r.get(0),
    )?;
    assert!(verify_secret_sha256(parsed.secret_bytes(), &hash));
    Ok(())
}

fn restart_config(root: &Path) -> StoreConfig {
    let mut cfg = config(root);
    cfg.max_event_rows_per_product = 1;
    cfg.max_span_rows_per_product = 1;
    cfg
}

#[tokio::test]
async fn abrupt_exit_recovers_wal_and_dedup_after_ring_eviction() -> Test {
    const CHILD: &str = "TRACELOOM_TEST_CRASH_DIR";
    if let Some(root) = std::env::var_os(CHILD) {
        let store = Store::open(restart_config(Path::new(&root))).await?;
        let (p, s) = provision(&store, "alpha").await?;
        let first = ingest(&store, &s, "a", "removed", 1).await?;
        let resolve = MutationCmd::Resolve {
            issue_id: first.issue_id,
            expected_version: 1,
        };
        store.execute_mutation(&p, &resolve, 2).await?;
        ingest(&store, &s, "b", "kept", 3).await?;
        store.ingest_spans(&s, spans(&[1, 2])?, 512, 3).await?;
        // No destructors, SQLite close, or graceful shutdown.
        std::process::exit(23);
    }
    let root = tempdir()?;
    let cfg = restart_config(root.path());
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "abrupt_exit_recovers_wal_and_dedup_after_ring_eviction",
        ])
        .env(CHILD, root.path())
        .stdin(std::process::Stdio::null())
        .status()?;
    assert_eq!(status.code(), Some(23));
    assert!(cfg.data_dir.join("traceloom.db-wal").metadata()?.len() > 0);
    let store = Store::open(cfg).await?;
    let p = Product::from_verified_rbac("alpha")?;
    let k = store.list_ingest_keys(&p).await?.pop().ok_or("key")?;
    let s = Ingest::from_verified_ingest_key(&k.product_id, &k.env, &k.key_id)?;
    // The retried ID now carries a different fingerprint. It must still
    // resolve through the accepted dedup row, independently of the payload.
    let mut changed = serde_json::to_value(event("a", "changed")?)?;
    changed["service"] = json!("different");
    let raw = serde_json::to_vec(&changed)?;
    let retry = store
        .ingest_envelope(
            &s,
            SanitizedEnvelope::parse_and_sanitize(&raw)?,
            raw.len(),
            4,
        )
        .await?;
    assert!(retry.deduplicated);
    assert_eq!(
        (retry.server_seq, retry.issue_state, retry.issue_version),
        (1, IssueState::Regressed, 3)
    );
    let duplicates = store.ingest_spans(&s, spans(&[1, 2])?, 512, 4).await?;
    assert_eq!((duplicates.accepted, duplicates.deduplicated), (0, 2));
    let totals = stats(&store, &p).await?;
    assert_eq!((totals.events, totals.spans, totals.occurrences), (1, 1, 2));
    assert!(grep(&store, &p, "removed").await?.is_empty());
    assert_eq!(grep(&store, &p, "kept").await?.len(), 1);
    assert_eq!(ingest(&store, &s, "c", "new", 5).await?.server_seq, 3);
    store.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn private_files_checkpoint_and_path_refusals() -> Test {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let root = tempdir()?;
    let cfg = config(root.path());
    let data = &cfg.data_dir;
    let store = Store::open(cfg.clone()).await?;
    let (_, scope) = provision(&store, "alpha").await?;
    ingest(&store, &scope, "a", "timeout", 1).await?;
    let mode = |path: &Path| -> std::io::Result<u32> {
        Ok(fs::metadata(path)?.permissions().mode() & 0o7777)
    };
    let files = ["traceloom.db", "traceloom.db-wal", "traceloom.db-shm"];
    assert_eq!(mode(data)?, 0o700);
    for name in files {
        let path = data.join(name);
        assert_eq!(mode(&path)?, 0o600);
        fs::set_permissions(path, fs::Permissions::from_mode(0o640))?;
    }
    store.run_maintenance().await?;
    for name in files {
        assert_eq!(mode(&data.join(name))?, 0o600);
    }
    let m = store.metrics();
    assert!(m.wal_high_water_bytes > 0 && m.db_bytes >= m.fts_bytes && m.fts_bytes > 0);
    assert_eq!(m.busy_errors, 0);
    assert!(m.commits_total >= 3 && m.batches_total >= m.commits_total);
    store.shutdown().await?;
    fs::set_permissions(data, fs::Permissions::from_mode(0o750))?;
    assert!(matches!(
        Store::open(cfg.clone()).await,
        Err(InsufficientStorage)
    ));
    fs::set_permissions(data, fs::Permissions::from_mode(0o700))?;
    let alias = root.path().join("alias");
    symlink(data, &alias)?;
    assert!(matches!(
        Store::open(config(&alias)).await,
        Err(InsufficientStorage)
    ));
    let link = root.path().join("hardlink");
    fs::hard_link(data.join("traceloom.db"), &link)?;
    assert!(matches!(
        Store::open(cfg.clone()).await,
        Err(InsufficientStorage)
    ));
    fs::remove_file(link)?;
    let target = root.path().join("untouched");
    fs::write(&target, b"original")?;
    symlink(&target, data.join("traceloom.db-wal"))?;
    assert!(matches!(Store::open(cfg).await, Err(InsufficientStorage)));
    assert_eq!(fs::read(target)?, b"original");
    Ok(())
}

#[tokio::test]
async fn queue_charges_retained_dtos_even_for_small_wire_lengths() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    let envelope = event("a", "test")?;
    let batch = spans(&[1])?;
    cfg.max_queue_bytes = envelope
        .estimated_heap_bytes()
        .min(batch.estimated_heap_bytes())
        - 1;
    let store = Store::open(cfg).await?;
    let (p, scope) = provision(&store, "alpha").await?;
    assert_eq!(
        store.ingest_envelope(&scope, envelope, 1, 1).await,
        Err(Overloaded)
    );
    assert_eq!(
        store.ingest_spans(&scope, batch, 1, 1).await,
        Err(Overloaded)
    );
    let totals = stats(&store, &p).await?;
    assert_eq!((totals.issues, totals.events, totals.spans), (0, 0, 0));
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn admission_reserve_and_shutdown_across_clones() -> Test {
    let dir = tempdir()?;
    let mut cfg = config(dir.path());
    let limit = event("a", "small")?
        .estimated_heap_bytes()
        .max(spans(&[1])?.estimated_heap_bytes());
    cfg.max_queue_bytes = limit;
    cfg.min_free_disk_bytes = u64::MAX;
    let store = Store::open(cfg).await?;
    let (p, scope) = provision(&store, "quota").await?;
    let big = store
        .ingest_envelope(&scope, event("a", "big")?, usize::MAX, 1)
        .await;
    refusal(big.err().ok_or("queue")?, 503, "OVERLOADED")?;
    let small = store
        .ingest_envelope(&scope, event("a", "small")?, limit, 1)
        .await;
    refusal(small.err().ok_or("disk")?, 507, "INSUFFICIENT_STORAGE")?;
    assert_eq!(
        store.ingest_spans(&scope, spans(&[1])?, 512, 1).await,
        Err(InsufficientStorage)
    );
    assert_eq!(stats(&store, &p).await?.events, 0);
    let clone = store.clone();
    let (one, two) = tokio::join!(store.shutdown(), clone.shutdown());
    one?;
    two?;
    assert_eq!(clone.run_maintenance().await, Err(Overloaded));
    assert!(matches!(store.list_products().await, Err(Overloaded)));
    assert_eq!(
        store.ingest_spans(&scope, spans(&[1])?, 512, 2).await,
        Err(Overloaded)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_readers_and_duplicate_writers() -> Test {
    let root = tempdir()?;
    let store = Store::open(config(root.path())).await?;
    let (p, s) = provision(&store, "prod_a").await?;
    let mut jobs = tokio::task::JoinSet::new();
    for i in 0..96 {
        let (st, scope, product) = (store.clone(), s.clone(), p.clone());
        let env = event(&format!("e{}", i % 24), "pool")?;
        let term = FtsLiteralQuery::parse("pool")?;
        jobs.spawn(async move {
            let receipt = st.ingest_envelope(&scope, env, 512, 1).await?;
            let hits = st.execute_grep(&product, &term, None, 24).await?;
            assert!(hits.windows(2).all(|w| w[0].server_seq > w[1].server_seq));
            st.execute_read_query(&product, &ReadQuery::Stats { env: None })
                .await?;
            Ok::<_, CoreError>(receipt)
        });
    }
    let mut seqs = Vec::new();
    while let Some(job) = jobs.join_next().await {
        let result = job??;
        if !result.deduplicated {
            seqs.push(result.server_seq);
        }
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=24).collect::<Vec<_>>());
    let totals = stats(&store, &p).await?;
    assert_eq!(
        (totals.issues, totals.occurrences, totals.events),
        (1, 24, 24)
    );
    assert_eq!(store.metrics().busy_errors, 0);
    assert!(store.metrics().queue_depth_max > 0);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn stored_fingerprints_match_conformance_vectors() -> Test {
    let root = tempdir()?;
    let store = Store::open(config(root.path())).await?;
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../vectors/conf-002-fingerprint-fsm.json"
    ))?;
    let cases = vectors["fingerprint_cases"].as_array().ok_or("cases")?;
    assert_eq!(cases.len(), 8);
    for case in cases {
        let product_id = case["product_id"].as_str().ok_or("product")?;
        let env = case["env"].as_str().ok_or("env")?;
        if !store.product_exists_active(product_id).await? {
            store.create_product(product_id, "Example", 1).await?;
        }
        let p = Product::from_verified_rbac(product_id)?;
        let scope = key(&store, &p, env).await?;
        let mut frames = case["frames"].clone();
        if let (Some(prefixes), Some(items)) = (
            vectors
                .get("path_prefixes")
                .and_then(serde_json::Value::as_object),
            frames.as_array_mut(),
        ) {
            for item in items {
                if let Some(path) = item.get("path").and_then(serde_json::Value::as_str) {
                    let mut expanded = path.to_owned();
                    for (token, parts) in prefixes {
                        let mut value = String::new();
                        for part in parts.as_array().ok_or("parts")? {
                            value.push_str(part.as_str().ok_or("part")?);
                        }
                        expanded = expanded.replace(token, &value);
                    }
                    item["path"] = json!(expanded);
                }
            }
        }
        let raw = serde_json::to_vec(&json!({
            "schema": "traceloom-envelope/v1", "event_id": case["id"], "timestamp_ns": 1,
            "service": case["service"], "level": "error", "error_type": case["error_type"],
            "message": case["message"], "frames": frames, "fingerprint_hint": case["fingerprint_hint"]
        }))?;
        let envelope = SanitizedEnvelope::parse_and_sanitize(&raw)?;
        let receipt = store
            .ingest_envelope(&scope, envelope, raw.len(), 2)
            .await?;
        let expected = case["expected_fingerprint"].as_str().ok_or("hash")?;
        assert_eq!(receipt.issue_id, format!("iss_{}", &expected[..16]));
        let detail = ReadQuery::Detail {
            issue_id: receipt.issue_id,
        };
        let QueryResponseData::Detail(saved) = store.execute_read_query(&p, &detail).await? else {
            return Err("missing issue".into());
        };
        assert_eq!(saved.fingerprint, expected);
    }
    store.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "sustained throughput measurement on a dedicated release host"]
async fn sustained_durable_ingest() -> Test {
    let root = tempdir()?;
    let store = Store::open(config(root.path())).await?;
    let (p, s) = provision(&store, "load").await?;
    let base = event("base", "timeout")?;
    let mut jobs = tokio::task::JoinSet::new();
    let start = std::time::Instant::now();
    for lane in 0..32 {
        let (st, scope, mut template) = (store.clone(), s.clone(), serde_json::to_value(&base)?);
        jobs.spawn(async move {
            for index in 0..512 {
                template["event_id"] = json!(format!("load-{lane}-{index}"));
                let raw = serde_json::to_vec(&template).map_err(|_| InvalidJson)?;
                let item = SanitizedEnvelope::parse_and_sanitize(&raw)?;
                let receipt = st.ingest_envelope(&scope, item, raw.len(), 1).await?;
                assert!(!receipt.deduplicated);
            }
            Ok::<_, CoreError>(())
        });
    }
    while let Some(job) = jobs.join_next().await {
        job??;
    }
    let elapsed = start.elapsed().as_secs_f64();
    let count = stats(&store, &p).await?.events;
    let metrics = store.metrics();
    store.shutdown().await?;
    assert_eq!(count, 16_384);
    assert_eq!(metrics.busy_errors, 0);
    let rate = count as f64 / elapsed;
    assert!(rate >= 500.0, "{rate:.1} durable events/s");
    Ok(())
}

#[tokio::test]
async fn pre_stage_two_database_preserves_products_and_resumes_only_pending_creators() -> Test {
    let dir = tempdir()?;
    let cfg = config(dir.path());
    let path = cfg.data_dir.join("traceloom.db");
    let store = Store::open(cfg.clone()).await?;
    let (product, scope) = provision(&store, "legacy").await?;
    ingest(&store, &scope, "a", "before migration", 1).await?;
    store.shutdown().await?;
    // Reproduce the earlier schema with real sequence, usage, key and event rows.
    Connection::open(&path)?.execute_batch(
        "ALTER TABLE products DROP COLUMN creator_grant_pending;
         ALTER TABLE products DROP COLUMN created_by_sub;",
    )?;
    let store = Store::open(cfg.clone()).await?;
    let legacy: (Option<String>, i64) = Connection::open(&path)?.query_row(
        "SELECT created_by_sub,creator_grant_pending FROM products WHERE product_id='legacy'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(legacy, (None, 0));
    assert_eq!(stats(&store, &product).await?.events, 1);
    assert_eq!(
        ingest(&store, &scope, "b", "after migration", 2)
            .await?
            .server_seq,
        2
    );
    assert!(matches!(
        store
            .begin_admin_product_create("legacy", "New", 3, "actor")
            .await,
        Err(ProductExists)
    ));
    store
        .begin_admin_product_create("pending", "Initial", 4, "actor")
        .await?;
    store
        .begin_admin_product_create("archived", "Old", 4, "actor")
        .await?;
    store.archive_product("archived").await?;
    store
        .create_product_with_creator("other", "Other", 4, Some("root"), false)
        .await?;
    store.shutdown().await?;

    let reopened = Store::open(cfg).await?;
    assert_eq!(stats(&reopened, &product).await?.events, 2);
    for (id, actor) in [
        ("pending", "other"),
        ("archived", "actor"),
        ("other", "root"),
    ] {
        assert!(matches!(
            reopened
                .begin_admin_product_create(id, "Retry", 5, actor)
                .await,
            Err(ProductExists)
        ));
    }
    let resumed = reopened
        .begin_admin_product_create("pending", "Retry", 6, "actor")
        .await?;
    assert_eq!(
        (resumed.created_at, resumed.display_name.as_str()),
        (4, "Initial")
    );
    reopened.complete_creator_grant("pending").await?;
    assert!(matches!(
        reopened
            .begin_admin_product_create("pending", "Retry", 7, "actor")
            .await,
        Err(ProductExists)
    ));
    let db = Connection::open(&path)?;
    let mut query = db.prepare("SELECT product_id,created_by_sub,creator_grant_pending FROM products WHERE created_by_sub IS NOT NULL ORDER BY product_id")?;
    let rows = query
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(
        rows,
        vec![
            ("archived".to_owned(), "actor".to_owned(), true),
            ("other".to_owned(), "root".to_owned(), false),
            ("pending".to_owned(), "actor".to_owned(), false),
        ]
    );
    drop(query);
    drop(db);
    reopened.shutdown().await?;
    Ok(())
}

fn authorize_all(id: &str) -> Result<Option<Product>, CoreError> {
    Product::from_verified_rbac(id).map(Some)
}

fn overview_permit() -> Test<tokio::sync::OwnedSemaphorePermit> {
    Ok(std::sync::Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?)
}

#[tokio::test]
async fn overview_uses_nanoseconds_for_order_and_all_retained_events_for_recency() -> Test {
    let dir = tempdir()?;
    let cfg = config(dir.path());
    let store = Store::open(cfg.clone()).await?;
    for id in [
        "absent",
        "alpha",
        "beta",
        "early",
        "latest",
        "open",
        "regressed",
        "urgent",
    ] {
        let (_, scope) = provision(&store, id).await?;
        ingest(&store, &scope, "first", "timeout", 1).await?;
    }
    let db = Connection::open(cfg.data_dir.join("traceloom.db"))?;
    db.execute_batch(
        "UPDATE events SET timestamp_ns=CASE product_id
             WHEN 'absent' THEN '1x' WHEN 'early' THEN '0'
             WHEN 'latest' THEN '200000000000002' ELSE '200000000000001' END;
         UPDATE issues SET state='regressed' WHERE product_id IN ('regressed','urgent');
         INSERT INTO issues(product_id,issue_id,env,fingerprint,service,error_type,message,
              state,issue_version,transition_gen,first_seq,last_seq,occurrence_count)
         SELECT product_id,'next','prod','f','api','Deadline','failure',
            CASE product_id WHEN 'urgent' THEN 'regressed' ELSE 'open' END,1,1,2,2,1
            FROM products WHERE product_id IN ('urgent','regressed','open');
         INSERT INTO issues(product_id,issue_id,env,fingerprint,service,error_type,message,
             state,issue_version,transition_gen,first_seq,last_seq,occurrence_count)
         VALUES ('urgent','triaged','prod','g','api','Deadline','failure','triaged',1,1,3,3,1),
                ('urgent','muted','prod','h','api','Deadline','failure','muted',1,1,4,4,1);",
    )?;
    let snapshot = store
        .read_overview(None, 200_000_000_000_003, overview_permit()?, authorize_all)
        .await?;
    let ordered: Vec<_> = snapshot
        .products
        .iter()
        .map(|p| p.product_id.as_str())
        .collect();
    assert_eq!(
        ordered,
        [
            "urgent",
            "regressed",
            "open",
            "latest",
            "alpha",
            "beta",
            "early",
            "absent"
        ]
    );
    let urgent = &snapshot.products[0];
    assert_eq!(
        (
            urgent.regressed_count,
            urgent.triaged_count,
            urgent.total_issues
        ),
        (2, 1, 4)
    );
    assert_eq!(
        urgent.top_issue.as_ref().ok_or("top regression")?.issue_id,
        "next"
    );
    assert_eq!(
        snapshot.products[1]
            .top_issue
            .as_ref()
            .ok_or("older regression")?
            .state,
        IssueState::Regressed
    );
    assert_eq!(
        snapshot.products[2]
            .top_issue
            .as_ref()
            .ok_or("newest open")?
            .issue_id,
        "next"
    );
    assert_eq!(
        snapshot.products[6].last_event_at.as_deref(),
        Some("1970-01-01T00:00:00Z")
    );
    assert_eq!(snapshot.products[6].events_24h, 0);
    assert!(snapshot.products[7].last_event_at.is_none());
    assert_eq!(snapshot.fleet_totals.events_24h, 6);
    // The beginning of Unix time exercises saturating subtraction and rejects a numeric prefix.
    let epoch = store
        .read_overview(None, 1, overview_permit()?, authorize_all)
        .await?;
    assert_eq!(epoch.fleet_totals.events_24h, 1);
    db.execute(
        "UPDATE events SET timestamp_ns='18446744073709551615' WHERE product_id='early'",
        [],
    )?;
    let max = store
        .read_overview(None, u64::MAX, overview_permit()?, authorize_all)
        .await?;
    assert_eq!(max.products[3].product_id, "early");
    assert_eq!(
        max.products[3].last_event_at.as_deref(),
        Some("2554-07-21T23:34:33Z")
    );
    assert_eq!(max.products[3].hourly_24h[23], 1);
    drop(db);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn overview_keeps_one_wal_snapshot_during_ingest_and_releases_on_errors() -> Test {
    use std::{sync::mpsc, time::Duration};
    let dir = tempdir()?;
    let cfg = config(dir.path());
    let store = Store::open(cfg.clone()).await?;
    let (_, scope) = provision(&store, "alpha").await?;
    store.create_product("beta", "Beta", 1).await?;
    ingest(&store, &scope, "first", "error", 1).await?;
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, resume) = mpsc::channel();
    let worker = store.clone();
    let permit = overview_permit()?;
    let read = tokio::spawn(async move {
        let mut started = Some(started);
        worker
            .read_overview(None, u64::MAX, permit, move |id| {
                if let Some(signal) = started.take() {
                    signal.send(()).map_err(|_| Overloaded)?;
                    resume
                        .recv_timeout(Duration::from_secs(4))
                        .map_err(|_| Overloaded)?;
                }
                authorize_all(id)
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), ready).await??;
    ingest(&store, &scope, "second", "error", 2).await?;
    store.archive_product("beta").await?;
    store.create_product("gamma", "New", 3).await?;
    let wal = cfg.data_dir.join("traceloom.db-wal");
    assert!(std::fs::metadata(&wal)?.len() > 0);
    release.send(())?;
    let old = read.await??;
    assert_eq!(old.products[1].product_id, "beta");
    assert_eq!(old.fleet_totals.events_24h, 1);
    assert_eq!(
        old.products[0]
            .top_issue
            .as_ref()
            .ok_or("missing issue")?
            .occurrence_count,
        1
    );
    let new = store
        .read_overview(None, u64::MAX, overview_permit()?, authorize_all)
        .await?;
    assert_eq!(new.products[1].product_id, "gamma");
    assert_eq!(new.fleet_totals.events_24h, 2);
    assert_eq!(
        new.products[0]
            .top_issue
            .as_ref()
            .ok_or("missing issue")?
            .occurrence_count,
        2
    );
    assert!(matches!(
        store
            .read_overview(None, 0, overview_permit()?, |id| {
                if id == "gamma" {
                    Err(Overloaded)
                } else {
                    authorize_all(id)
                }
            })
            .await,
        Err(Overloaded)
    ));
    assert!(matches!(
        store
            .read_overview(None, 0, overview_permit()?, |_| authorize_all("gamma"))
            .await,
        Err(Forbidden)
    ));
    store.run_maintenance().await?;
    assert_eq!(store.metrics().busy_errors, 0);
    assert!(store.metrics().wal_high_water_bytes > 0);
    assert_eq!(std::fs::metadata(&wal)?.len(), 0);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn cancelled_overview_keeps_permit_until_blocking_worker_exits() -> Test {
    use std::{
        sync::{Arc, mpsc},
        time::Duration,
    };
    let dir = tempdir()?;
    let store = Store::open(config(dir.path())).await?;
    store.create_product("alpha", "Alpha", 1).await?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = semaphore.clone().try_acquire_owned()?;
    let worker = store.clone();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, resume) = mpsc::channel();
    let read = tokio::spawn(async move {
        let mut started = Some(started);
        worker
            .read_overview(None, 0, permit, move |id| {
                started
                    .take()
                    .ok_or(Overloaded)?
                    .send(())
                    .map_err(|_| Overloaded)?;
                resume
                    .recv_timeout(Duration::from_secs(4))
                    .map_err(|_| Overloaded)?;
                authorize_all(id)
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), ready).await??;
    read.abort();
    assert!(matches!(read.await, Err(e) if e.is_cancelled()));
    assert_eq!(semaphore.available_permits(), 0);
    release.send(())?;
    let permit = tokio::time::timeout(Duration::from_secs(3), semaphore.acquire_owned()).await??;
    let result = store.read_overview(None, 0, permit, authorize_all).await?;
    assert_eq!(result.total_authorized, 1);
    store.shutdown().await?;
    Ok(())
}
