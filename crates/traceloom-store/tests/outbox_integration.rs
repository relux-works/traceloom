#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;
use tokio::time::timeout;
use traceloom_core::{
    AuthorizedIngestScope as Ingest, AuthorizedProductScope as Product, CoreError,
    SanitizedEnvelope,
    query::MutationCmd,
    webhook::{WebhookOutcome::*, compute_notification_id_v1},
};
use traceloom_store::{IngestEventReceipt, Store, StoreConfig, WebhookUpdate};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn config(dir: &TempDir) -> Test<StoreConfig> {
    Ok(StoreConfig {
        data_dir: dir.path().canonicalize()?.join("data"),
        ..StoreConfig::default()
    })
}

fn hook() -> WebhookUpdate {
    WebhookUpdate {
        enabled: true,
        url: "https://hooks.example.test/notify".into(),
        cooldown_secs: 0,
        max_per_hour: 60,
    }
}

async fn provision(store: &Store, id: &str) -> Test<(Product, Ingest)> {
    store.create_product(id, "Demo", 0).await?;
    let p = Product::from_verified_rbac(id)?;
    let key = store.create_ingest_key(&p, "prod", "test", 0).await?;
    let s = Ingest::from_verified_ingest_key(id, "prod", &key.metadata.key_id)?;
    Ok((p, s))
}

async fn ingest(
    store: &Store,
    scope: &Ingest,
    id: &str,
    kind: &str,
    now: i64,
) -> Test<IngestEventReceipt> {
    let bytes = serde_json::to_vec(&json!({
        "schema":"traceloom-envelope/v1", "timestamp_ns":1, "service":"gateway",
        "level":"error", "message":"private", "error_type":kind, "event_id":id
    }))?;
    let event = SanitizedEnvelope::parse_and_sanitize(&bytes)?;
    Ok(store
        .ingest_envelope(scope, event, bytes.len(), now)
        .await?)
}

#[tokio::test]
async fn only_open_and_regression_enqueue_and_wake_after_commit() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.public_base_url = Some("https://ui.example.test/base/".into());
    let store = Store::open(cfg).await?;
    let (p, s) = provision(&store, "demo").await?;
    assert!(!store.get_webhook(&p).await?.enabled);
    ingest(&store, &s, "disabled", "Other", 1).await?;
    assert!(store.due_outbox(1, 10).await?.is_empty());

    let notify = store.outbox_notify();
    store.put_webhook(&p, hook(), 2).await?;
    let first = ingest(&store, &s, "first", "Timeout", 2).await?;
    timeout(Duration::from_secs(1), notify.notified()).await?;
    assert!(
        ingest(&store, &s, "first", "Timeout", 3)
            .await?
            .deduplicated
    );
    let same = ingest(&store, &s, "again", "Timeout", 4).await?;
    let id = &first.issue_id;
    let resolved = store
        .execute_mutation(
            &p,
            &MutationCmd::Resolve {
                issue_id: id.clone(),
                expected_version: same.issue_version,
            },
            5,
        )
        .await?;
    assert_eq!(store.due_outbox(5, 20).await?.len(), 1);
    ingest(&store, &s, "regression", "Timeout", 6).await?;
    ingest(&store, &s, "more", "Timeout", 7).await?;
    let rows = store.due_outbox(7, 20).await?;
    assert_eq!(rows.len(), 2);
    assert!(rows[0].id < rows[1].id);
    for (row, state, generation) in [
        (&rows[0], "open", 1),
        (&rows[1], "regressed", resolved.transition_gen + 1),
    ] {
        assert_eq!(
            row.notification_id,
            compute_notification_id_v1("demo", id, generation)
        );
        assert_eq!(row.url, hook().url);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&row.payload_json)?,
            json!({
                "notification_id":row.notification_id, "product":"demo", "env":"prod",
                "issue_key":id, "state":state, "error_type":"Timeout", "release_sha":null,
                "issue_url":format!("https://ui.example.test/base/ui?product=demo&issue={id}")
            })
        );
    }
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn failed_outbox_insert_rolls_back_issue_dedup_sequence_and_budget() -> Test {
    let dir = tempfile::tempdir()?;
    let cfg = config(&dir)?;
    let store = Store::open(cfg.clone()).await?;
    let (p, s) = provision(&store, "demo").await?;
    store.put_webhook(&p, hook(), 0).await?;
    let db = Connection::open(cfg.data_dir.join("traceloom.db"))?;
    let notify = store.outbox_notify();
    db.execute_batch(
        "CREATE TRIGGER refuse BEFORE INSERT ON notification_outbox
         BEGIN SELECT raise(ABORT,'test refusal'); END;",
    )?;
    assert!(ingest(&store, &s, "first", "Timeout", 1).await.is_err());
    for table in ["event_dedup", "issues", "events", "notification_outbox"] {
        let n: i64 = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        assert_eq!(n, 0, "{table}");
    }
    assert!(
        timeout(Duration::from_millis(20), notify.notified())
            .await
            .is_err()
    );
    let count: u64 = db.query_row("SELECT window_count FROM product_webhooks", [], |r| {
        r.get(0)
    })?;
    assert_eq!(count, 0);
    db.execute_batch("DROP TRIGGER refuse")?;
    drop(db);
    let first = ingest(&store, &s, "first", "Timeout", 2).await?;
    assert_eq!(first.server_seq, 1);
    assert!(!first.deduplicated);
    assert_eq!(store.due_outbox(2, 1).await?.len(), 1);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn cooldown_hourly_budget_and_config_validation() -> Test {
    let dir = tempfile::tempdir()?;
    let store = Store::open(config(&dir)?).await?;
    let (p, s) = provision(&store, "demo").await?;
    for bad in [
        WebhookUpdate {
            max_per_hour: 0,
            ..hook()
        },
        WebhookUpdate {
            max_per_hour: 10_001,
            ..hook()
        },
        WebhookUpdate {
            cooldown_secs: 86_401,
            ..hook()
        },
        WebhookUpdate {
            url: "https://10.1.0.1".into(),
            ..hook()
        },
    ] {
        assert!(matches!(
            store.put_webhook(&p, bad, 0).await,
            Err(CoreError::ValidationFailed)
        ));
    }
    let policy = WebhookUpdate {
        cooldown_secs: 10,
        max_per_hour: 2,
        ..hook()
    };
    store.put_webhook(&p, policy, 100).await?;
    for (kind, now, expected) in [
        ("One", 100, 1),
        ("Two", 109, 1),
        ("Three", 110, 2),
        ("Four", 120, 2),
        ("Five", 3699, 2),
        ("Six", 3700, 2),
    ] {
        ingest(&store, &s, kind, kind, now).await?;
        assert_eq!(store.due_outbox(now, 20).await?.len(), expected, "{kind}");
    }
    // The first row expired exactly when the window reset.
    let rows = store.due_outbox(3700, 20).await?;
    assert!(rows[1].payload_json.contains("Six"));
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn cap_and_cancellation_are_product_local_and_invalidate_due_snapshots() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.max_outbox_rows_per_product = 2;
    let store = Store::open(cfg).await?;
    let (a, sa) = provision(&store, "alpha").await?;
    let (b, sb) = provision(&store, "beta").await?;
    for p in [&a, &b] {
        store.put_webhook(p, hook(), 0).await?;
    }
    ingest(&store, &sb, "other", "Other", 1).await?;
    for name in ["Oldest", "Middle", "Newest"] {
        ingest(&store, &sa, name, name, 1).await?;
    }
    let rows = store.due_outbox(1, 10).await?;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].product_id, "beta");
    assert!(rows[1].payload_json.contains("Middle"));
    assert!(rows[2].payload_json.contains("Newest"));
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    let gate = store
        .begin_outbox_delivery(&rows[1], 2)
        .await?
        .ok_or("missing dispatch guard")?;
    let delete = store.delete_webhook(&a, 2);
    tokio::pin!(delete);
    assert!(
        timeout(Duration::from_millis(20), &mut delete)
            .await
            .is_err()
    );
    // The active delivery on alpha must not serialize beta's administration.
    timeout(Duration::from_secs(1), store.put_webhook(&b, hook(), 2)).await??;
    drop(gate);
    assert!(!delete.await?.enabled);
    assert!(store.begin_outbox_delivery(&rows[1], 2).await?.is_none());
    store.finish_outbox(rows[1].id, Delivered, 2).await?;
    assert_eq!(store.metrics().outbox_delivered_total, 0);
    assert_eq!(store.metrics().outbox_dropped_total, 3);
    assert_eq!(store.due_outbox(2, 1).await?[0].id, rows[0].id);
    let mut changed = hook();
    changed.url.push_str("/replacement");
    store.put_webhook(&b, changed, 2).await?;
    assert!(store.due_outbox(2, 10).await?.is_empty());
    ingest(&store, &sb, "next", "Next", 3).await?;
    let mut disabled = hook();
    disabled.enabled = false;
    store.put_webhook(&b, disabled, 4).await?;
    store.put_webhook(&b, hook(), 5).await?;
    ingest(&store, &sb, "last", "Last", 5).await?;
    store.archive_product("beta").await?;
    assert!(store.due_outbox(5, 10).await?.is_empty());
    assert_eq!(store.metrics().outbox_dropped_total, 6);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn capacity_two_evicts_only_the_unclaimed_row() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.max_outbox_rows_per_product = 2;
    let store = Store::open(cfg).await?;
    let (p, s) = provision(&store, "demo").await?;
    store.put_webhook(&p, hook(), 0).await?;
    ingest(&store, &s, "a", "First", 1).await?;
    ingest(&store, &s, "b", "Second", 2).await?;
    let rows = store.due_outbox(2, 10).await?;
    assert_eq!(rows.len(), 2);
    let gate = store
        .begin_outbox_delivery(&rows[0], 2)
        .await?
        .ok_or("missing claim")?;
    let third = ingest(&store, &s, "c", "Third", 3).await?;
    let due = store.due_outbox(3, 10).await?;
    assert_eq!(due.len(), 1);
    assert_eq!(
        due[0].notification_id,
        compute_notification_id_v1("demo", &third.issue_id, 1)
    );
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    store.finish_outbox(rows[0].id, Delivered, 3).await?;
    drop(gate);
    assert_eq!(store.metrics().outbox_delivered_total, 1);
    assert!(store.begin_outbox_delivery(&rows[1], 3).await?.is_none());
    store.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn overlapping_open_preserves_live_claim_and_restart_recovers_abandoned_claim() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.max_outbox_rows_per_product = 2;
    let store1 = Store::open(cfg.clone()).await?;
    let (p, s) = provision(&store1, "demo").await?;
    store1.put_webhook(&p, hook(), 0).await?;
    ingest(&store1, &s, "a", "First", 1).await?;
    ingest(&store1, &s, "b", "Second", 2).await?;
    let rows = store1.due_outbox(2, 10).await?;
    assert_eq!(rows.len(), 2);
    let (a, b) = (&rows[0], &rows[1]);
    let gate = store1
        .begin_outbox_delivery(a, 2)
        .await?
        .ok_or("missing claim for A")?;
    assert!(matches!(
        Store::open(cfg.clone()).await,
        Err(CoreError::Overloaded)
    ));

    let third = ingest(&store1, &s, "c", "Third", 3).await?;
    let due = store1.due_outbox(3, 10).await?;
    assert_eq!(due.len(), 1);
    let c = &due[0];
    assert_eq!(
        c.notification_id,
        compute_notification_id_v1("demo", &third.issue_id, 1)
    );
    assert_eq!(store1.metrics().outbox_dropped_total, 1);
    store1.finish_outbox(a.id, Delivered, 3).await?;
    drop(gate);
    assert_eq!(store1.metrics().outbox_delivered_total, 1);
    assert!(store1.begin_outbox_delivery(b, 3).await?.is_none());

    // Leave C claimed without settling it, then reopen while store1 is still in scope.
    let abandoned = store1
        .begin_outbox_delivery(c, 3)
        .await?
        .ok_or("missing claim for C")?;
    drop(abandoned);
    assert!(store1.due_outbox(3, 10).await?.is_empty());
    store1.shutdown().await?;
    let store2 = Store::open(cfg).await?;
    let recovered = store2.due_outbox(4, 10).await?;
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].id, c.id);
    assert_eq!(recovered[0].notification_id, c.notification_id);
    store2.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn full_claimed_capacity_drops_new_row_without_charging_budget() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.max_outbox_rows_per_product = 1;
    cfg.outbox_ttl_secs = 2;
    let store = Store::open(cfg).await?;
    let (p, s) = provision(&store, "demo").await?;
    store
        .put_webhook(
            &p,
            WebhookUpdate {
                max_per_hour: 2,
                ..hook()
            },
            0,
        )
        .await?;
    ingest(&store, &s, "a", "First", 1).await?;
    let first = store.due_outbox(1, 1).await?.pop().ok_or("missing row")?;
    let gate = store
        .begin_outbox_delivery(&first, 1)
        .await?
        .ok_or("missing claim")?;
    ingest(&store, &s, "b", "Second", 2).await?;
    assert!(store.due_outbox(2, 10).await?.is_empty());
    // A sweep at the TTL boundary must leave an in-flight POST alone.
    assert!(store.due_outbox(3, 10).await?.is_empty());
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    store.finish_outbox(first.id, Delivered, 3).await?;
    drop(gate);
    assert_eq!(store.metrics().outbox_delivered_total, 1);
    ingest(&store, &s, "c", "Third", 4).await?;
    let due = store.due_outbox(4, 10).await?;
    assert_eq!(due.len(), 1);
    assert!(due[0].payload_json.contains("Third"));
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn upgrade_and_restart_recover_an_unfinished_claim() -> Test {
    let dir = tempfile::tempdir()?;
    let cfg = config(&dir)?;
    let path = cfg.data_dir.join("traceloom.db");
    let store = Store::open(cfg.clone()).await?;
    let (p, s) = provision(&store, "demo").await?;
    store.put_webhook(&p, hook(), 0).await?;
    ingest(&store, &s, "a", "First", 1).await?;
    store.shutdown().await?;

    // Recreate the pre-claim schema with a queued notification.
    Connection::open(&path)?
        .execute("ALTER TABLE notification_outbox DROP COLUMN claimed_at", [])?;
    let store = Store::open(cfg.clone()).await?;
    let first = store.due_outbox(1, 1).await?.pop().ok_or("missing row")?;
    let gate = store
        .begin_outbox_delivery(&first, 2)
        .await?
        .ok_or("missing claim")?;
    drop(gate);
    assert!(store.due_outbox(2, 1).await?.is_empty());
    assert!(store.begin_outbox_delivery(&first, 2).await?.is_none());
    store.shutdown().await?;

    let claimed_at = || {
        Connection::open(&path)?.query_row(
            "SELECT claimed_at FROM notification_outbox WHERE id=?1 AND status='pending'",
            [first.id],
            |r| r.get::<_, Option<i64>>(0),
        )
    };
    assert_eq!(claimed_at()?, Some(2));
    let store = Store::open(cfg).await?;
    assert_eq!(claimed_at()?, None);
    let resumed = store.due_outbox(3, 1).await?.pop().ok_or("missing retry")?;
    assert_eq!(resumed.id, first.id);
    assert_eq!(resumed.notification_id, first.notification_id);
    assert_eq!(resumed.attempts, first.attempts);
    store.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn retry_schedule_receipts_ttl_and_restart() -> Test {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(&dir)?;
    cfg.outbox_ttl_secs = 10;
    let store = Store::open(cfg.clone()).await?;
    let (p, s) = provision(&store, "demo").await?;
    store.put_webhook(&p, hook(), 0).await?;
    for kind in ["Transient", "Success", "Permanent", "Expired"] {
        ingest(&store, &s, kind, kind, 1).await?;
    }
    let rows = store.due_outbox(1, 4).await?;
    assert_eq!(rows.len(), 4);
    let id = rows[0].id;
    let gate = store
        .begin_outbox_delivery(&rows[0], 1)
        .await?
        .ok_or("missing claim")?;
    store.finish_outbox(id, Retry, 1).await?;
    drop(gate);
    store.finish_outbox(rows[1].id, Delivered, 1).await?;
    store.finish_outbox(rows[1].id, Delivered, 1).await?;
    store.finish_outbox(rows[2].id, Dropped, 1).await?;
    assert_eq!(store.metrics().outbox_delivered_total, 1);
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    assert_eq!(store.due_outbox(1, 10).await?.len(), 1);
    assert!(store.begin_outbox_delivery(&rows[0], 2).await?.is_none());
    assert_eq!(store.due_outbox(2, 1).await?[0].id, id);
    store.shutdown().await?;

    let store = Store::open(cfg).await?;
    let due = store.due_outbox(2, 10).await?;
    assert_eq!(due.len(), 2);
    assert_eq!(due[0].attempts, 1);
    assert_eq!(due[0].notification_id, rows[0].notification_id);
    assert_eq!(due[0].payload_json, rows[0].payload_json);
    store.finish_outbox(id, Retry, 2).await?;
    assert_eq!(store.due_outbox(5, 1).await?[0].id, rows[3].id);
    assert_eq!(store.due_outbox(6, 1).await?[0].attempts, 2);
    store.finish_outbox(id, Retry, 6).await?;
    assert_eq!(store.metrics().outbox_dropped_total, 1);
    assert!(store.due_outbox(11, 10).await?.is_empty());
    assert!(store.due_outbox(12, 10).await?.is_empty());
    assert_eq!(store.metrics().outbox_dropped_total, 2);
    store.shutdown().await?;
    Ok(())
}
