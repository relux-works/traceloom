use crate::{Counters, DbResult, Readers, Store, StoreConfig, reader, schema, types::*};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedMutexGuard, mpsc, oneshot, watch};
use traceloom_core::{
    AuthorizedIngestScope, AuthorizedProductScope,
    CoreError::{self, *},
    SanitizedEnvelope, SanitizedSpanBatch,
    fingerprint::compute_fingerprint_v1,
    fsm::{self, EventIngestOutcome, IssueState},
    keys::generate_ingest_key,
    query::MutationCmd,
    sanitize::sanitize_text,
    scope::{validate_env, validate_product_id},
    webhook::{
        WebhookOutcome, WebhookPayload, WebhookState, compute_notification_id_v1,
        validate_webhook_url, webhook_backoff_secs,
    },
};

struct Reservation(Arc<AtomicUsize>, usize);

impl Drop for Reservation {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Relaxed);
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Kind {
    Ingest,
    Admin,
    Maintenance,
}

type Status = Result<(), CoreError>;
type Reply = Box<dyn FnOnce(Status) + Send>;
type Work = Box<dyn FnOnce(DbResult<&mut Write<'_>>) -> (Outcome, Reply) + Send>;

enum Outcome {
    Applied,
    Refused(CoreError),
    Abort(CoreError),
}

struct Command {
    kind: Kind,
    work: Work,
    _charge: Reservation,
}

type WebhookGates = Arc<Mutex<HashMap<String, Weak<AsyncMutex<()>>>>>;

struct WriterJoin {
    handle: thread::JoinHandle<Status>,
    stop: watch::Sender<Option<Status>>,
}

#[derive(Clone)]
pub(crate) struct Writer {
    webhook_gates: WebhookGates,
    sender: Arc<Mutex<Option<mpsc::Sender<Command>>>>,
    queued_bytes: Arc<AtomicUsize>,
    cap: usize,
    counters: Arc<Counters>,
    thread: thread::Thread,
    join: Arc<Mutex<Option<WriterJoin>>>,
    stopped: watch::Receiver<Option<Status>>,
}

impl Writer {
    async fn submit<T: Send + 'static>(
        &self,
        kind: Kind,
        bytes: usize,
        op: impl FnOnce(&mut Write<'_>) -> DbResult<T> + Send + 'static,
    ) -> Result<T, CoreError> {
        let (send, recv) = oneshot::channel();
        let counters = self.counters.clone();
        let work: Work = Box::new(move |ctx| {
            let (outcome, result) = match ctx.and_then(op) {
                Ok(value) => (Outcome::Applied, Ok(value)),
                Err(crate::Fault::Domain(e)) => (Outcome::Refused(e), Err(e)),
                Err(fault) => {
                    let e = counters.error(fault);
                    (Outcome::Abort(e), Err(e))
                }
            };
            let reply: Reply = Box::new(move |status| {
                let _ = send.send(status.and(result));
            });
            (outcome, reply)
        });
        {
            let lock = self.sender.lock().map_err(|_| Overloaded)?;
            let tx = lock.as_ref().ok_or(Overloaded)?;
            let permit = tx.try_reserve().map_err(|_| Overloaded)?;
            let bytes = bytes.max(1);
            let mut current = self.queued_bytes.load(Relaxed);
            loop {
                let sum = current
                    .checked_add(bytes)
                    .filter(|&sum| sum <= self.cap)
                    .ok_or(Overloaded)?;
                match self
                    .queued_bytes
                    .compare_exchange_weak(current, sum, Relaxed, Relaxed)
                {
                    Ok(_) => break,
                    Err(observed) => current = observed,
                }
            }
            let depth = tx.max_capacity() - tx.capacity();
            self.counters
                .queue_depth_max
                .fetch_max(depth as u64, Relaxed);
            permit.send(Command {
                kind,
                work,
                _charge: Reservation(self.queued_bytes.clone(), bytes),
            });
            self.thread.unpark();
        }
        recv.await.map_err(|_| Overloaded)?
    }

    pub async fn maintenance(&self) -> Status {
        self.submit(Kind::Maintenance, 1, |_| Ok(())).await
    }

    pub async fn shutdown(&self) -> Status {
        drop(self.sender.lock().map_err(|_| Overloaded)?.take());
        self.thread.unpark();
        // Only one caller starts the join. It continues even if that caller is
        // cancelled, and every clone observes the same result after thread exit.
        let join = self.join.lock().map_err(|_| Overloaded)?.take();
        if let Some(WriterJoin { handle, stop }) = join {
            tokio::task::spawn_blocking(move || {
                let result = handle.join().unwrap_or(Err(Overloaded));
                let _ = stop.send(Some(result));
            });
        }
        let mut closed = self.stopped.clone();
        let result = *closed
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Overloaded)?;
        result.ok_or(Overloaded)?
    }
}

pub fn start(
    mut db: Connection,
    config: StoreConfig,
    readers: Readers,
    counters: Arc<Counters>,
    lock: schema::DirLock,
) -> Result<Writer, CoreError> {
    counters.sizes(&db).map_err(|e| counters.error(e.into()))?;
    let (tx, mut rx) = mpsc::channel(config.max_queue_items);
    let (stop, stopped) = watch::channel(None);
    let cap = config.max_queue_bytes;
    let stats = counters.clone();
    let handle = thread::Builder::new()
        .name("traceloom-sqlite-writer".into())
        .spawn(move || {
            run(&mut db, &config, &stats, &mut rx);
            let result = readers
                .write()
                .map_err(|_| Overloaded)
                .and_then(|mut pool| {
                    drop(pool.take());
                    maintain(&db, &config, &stats, true).map_err(|e| stats.error(e))
                });
            drop(db);
            drop(lock);
            result
        })
        .map_err(|_| Overloaded)?;
    Ok(Writer {
        webhook_gates: Arc::default(),
        sender: Arc::new(Mutex::new(Some(tx))),
        queued_bytes: Arc::default(),
        cap,
        counters,
        thread: handle.thread().clone(),
        join: Arc::new(Mutex::new(Some(WriterJoin { handle, stop }))),
        stopped,
    })
}

fn drain(rx: &mut mpsc::Receiver<Command>, first: Command, c: &StoreConfig) -> VecDeque<Command> {
    let deadline = Instant::now() + Duration::from_micros(c.microbatch_wait_us);
    let ingest = first.kind == Kind::Ingest;
    let mut batch = VecDeque::from([first]);
    while batch.len() < c.max_batch_items {
        if let Ok(cmd) = rx.try_recv() {
            batch.push_back(cmd);
        } else if ingest && !rx.is_closed() && Instant::now() < deadline {
            thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
        } else {
            break;
        }
    }
    batch
}

// Snapshot with each savepoint. Publish only after the FULL commit succeeds.
#[derive(Clone, Copy, Default)]
struct CommitEffects {
    evicted: u64,
    dropped: u64,
    delivered: u64,
    enqueued: bool,
}

struct Write<'a> {
    db: &'a Connection,
    cfg: &'a StoreConfig,
    disk: &'a mut Option<(Instant, bool)>,
    effects: CommitEffects,
}

fn commit(
    db: &mut Connection,
    cfg: &StoreConfig,
    disk: &mut Option<(Instant, bool)>,
    batch: &mut VecDeque<Command>,
    replies: &mut Vec<(Kind, Reply)>,
) -> DbResult<CommitEffects> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut ctx = Write {
        db: &tx,
        cfg,
        disk,
        effects: CommitEffects::default(),
    };
    // A lone failure can roll back the transaction itself. In a shared batch
    // the rollback point must precede partial span inserts or sequence advances.
    let shared = batch.len() > 1;
    while !batch.is_empty() {
        if shared {
            tx.prepare_cached("SAVEPOINT item")?.execute([])?;
        }
        let cmd = batch.pop_front().ok_or(Overloaded)?;
        let before = ctx.effects;
        let (outcome, reply) = (cmd.work)(Ok(&mut ctx));
        replies.push((cmd.kind, reply));
        match outcome {
            Outcome::Applied => {}
            Outcome::Refused(_) if shared => {
                tx.prepare_cached("ROLLBACK TO item")?.execute([])?;
                ctx.effects = before;
            }
            Outcome::Refused(e) | Outcome::Abort(e) => return Err(e.into()),
        }
        if shared {
            tx.prepare_cached("RELEASE item")?.execute([])?;
        }
    }
    let effects = ctx.effects;
    tx.commit()?;
    Ok(effects)
}

fn wal_size(c: &StoreConfig, stats: &Counters) -> u64 {
    let size = std::fs::metadata(c.data_dir.join("traceloom.db-wal")).map_or(0, |m| m.len());
    stats.wal_high_water_bytes.fetch_max(size, Relaxed);
    size
}

fn maintain(db: &Connection, c: &StoreConfig, stats: &Counters, full: bool) -> DbResult<()> {
    wal_size(c, stats);
    let freelist: u64 = db.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    if full || freelist >= 256 {
        let mut vacuum = db.prepare("PRAGMA incremental_vacuum(256)")?;
        let mut pages = vacuum.query([])?;
        while pages.next()?.is_some() {}
    }
    wal_size(c, stats);
    let checkpoint = |sql: &str| {
        db.query_row(sql, [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
    };
    let (busy, log_frames, checkpointed) = checkpoint("PRAGMA wal_checkpoint(PASSIVE)")?;
    if busy != 0 {
        stats.busy_errors.fetch_add(1, Relaxed);
    }
    let after = wal_size(c, stats);
    let truncate_limit = c.wal_checkpoint_threshold_bytes.saturating_mul(2);
    if full || (truncate_limit > 0 && after > truncate_limit && log_frames > checkpointed) {
        let (busy, _, _) = checkpoint("PRAGMA wal_checkpoint(TRUNCATE)")?;
        if busy != 0 {
            stats.busy_errors.fetch_add(1, Relaxed);
        }
        wal_size(c, stats);
    }
    schema::permissions(&c.data_dir)?;
    if full {
        stats.sizes(db)?;
    }
    Ok(())
}

fn run(db: &mut Connection, c: &StoreConfig, stats: &Counters, rx: &mut mpsc::Receiver<Command>) {
    let mut disk = None;
    while let Some(first) = rx.blocking_recv() {
        let mut batch = drain(rx, first, c);
        let mut replies = Vec::with_capacity(batch.len());
        stats.batches_total.fetch_add(1, Relaxed);
        let result = commit(db, c, &mut disk, &mut batch, &mut replies);
        let effects = match result {
            Ok(n) => n,
            Err(e) => {
                let error = stats.error(e);
                for cmd in batch {
                    let (_, reply) = (cmd.work)(Err(error.into()));
                    reply(Err(error));
                }
                for (_, reply) in replies {
                    reply(Err(error));
                }
                continue;
            }
        };
        stats.events_evicted.fetch_add(effects.evicted, Relaxed);
        stats
            .outbox_dropped_total
            .fetch_add(effects.dropped, Relaxed);
        stats
            .outbox_delivered_total
            .fetch_add(effects.delivered, Relaxed);
        if effects.enqueued {
            stats.outbox_notify.notify_one();
        }
        let commits = stats.commits_total.fetch_add(1, Relaxed) + 1;
        // Acknowledge committed ingest/admin callers immediately before maintenance.
        let mut maintenance_replies = Vec::new();
        for (kind, reply) in replies {
            if kind == Kind::Maintenance {
                maintenance_replies.push(reply);
            } else {
                reply(Ok(()));
            }
        }
        let size = wal_size(c, stats);
        let due = size > c.wal_checkpoint_threshold_bytes;
        let explicit = !maintenance_replies.is_empty();
        let mut status = Ok(());
        if explicit || due || commits.is_multiple_of(256) {
            let full = explicit || commits.is_multiple_of(512);
            status = maintain(db, c, stats, full).map_err(|e| stats.error(e));
        }
        for reply in maintenance_replies {
            reply(status);
        }
    }
}

fn label(value: &str) -> Result<String, CoreError> {
    if value.len() > 256 || value.chars().any(char::is_control) {
        return Err(ValidationFailed);
    }
    let clean = sanitize_text(value, 256, true);
    if clean.trim().is_empty() {
        return Err(ValidationFailed);
    }
    Ok(clean)
}

fn insert_key(
    db: &Connection,
    p: &str,
    env: &str,
    label: &str,
    now: i64,
) -> DbResult<CreatedKeyRecord> {
    let generated = generate_ingest_key()?;
    db.execute(
        "INSERT INTO ingest_keys(product_id,key_id,env,label,secret_sha256,state,created_at)
                VALUES(?1,?2,?3,?4,?5,'active',?6)",
        params![
            p,
            generated.key_id(),
            env,
            label,
            generated.secret_sha256(),
            now
        ],
    )?;
    Ok(CreatedKeyRecord {
        metadata: reader::key(db, p, generated.key_id())?,
        plaintext_key: generated.into_plaintext(),
    })
}

impl Store {
    pub async fn create_product(
        &self,
        product_id: &str,
        display_name: &str,
        now_unix: i64,
    ) -> Result<ProductRecord, CoreError> {
        self.create_product_with_creator(product_id, display_name, now_unix, None, false)
            .await
    }

    pub async fn begin_admin_product_create(
        &self,
        product_id: &str,
        display_name: &str,
        now_unix: i64,
        actor_id: &str,
    ) -> Result<ProductRecord, CoreError> {
        self.create_product_with_creator(product_id, display_name, now_unix, Some(actor_id), true)
            .await
    }

    pub async fn create_product_with_creator(
        &self,
        product_id: &str,
        display_name: &str,
        now_unix: i64,
        created_by_sub: Option<&str>,
        creator_grant_pending: bool,
    ) -> Result<ProductRecord, CoreError> {
        validate_product_id(product_id)?;
        if created_by_sub == Some("") || (creator_grant_pending && created_by_sub.is_none()) {
            return Err(ValidationFailed);
        }
        let p = product_id.to_owned();
        let name = label(display_name)?;
        let creator = created_by_sub.map(str::to_owned);
        let bytes = name.len() + p.len() + created_by_sub.map_or(0, str::len);
        self.writer.submit(Kind::Admin, bytes, move |w| {
            let inserted = w.db.execute(
                "INSERT INTO products(product_id,display_name,created_at,created_by_sub,creator_grant_pending)
                 VALUES(?1,?2,?3,?4,?5) ON CONFLICT(product_id) DO NOTHING",
                params![p, name, now_unix, creator, creator_grant_pending],
            )?;
            if inserted == 0 {
                if !creator_grant_pending {
                    return Err(ProductExists.into());
                }
                // Resume only the original creator's unfinished grant. Never
                // replace the original name, creation time, sequence or usage.
                return w.db.query_row(
                    "SELECT product_id,display_name,created_at,archived FROM products
                     WHERE product_id=?1 AND archived=0 AND created_by_sub=?2 AND creator_grant_pending=1",
                    params![p, creator], reader::product,
                ).optional()?.ok_or(ProductExists.into());
            }
            w.db.execute("INSERT INTO product_sequences(product_id) VALUES(?1)", [&p])?;
            w.db.execute("INSERT INTO product_usage(product_id) VALUES(?1)", [&p])?;
            Ok(ProductRecord { product_id: p, display_name: name, created_at: now_unix, archived: false })
        }).await
    }

    pub async fn complete_creator_grant(&self, product_id: &str) -> Result<(), CoreError> {
        validate_product_id(product_id)?;
        let p = product_id.to_owned();
        self.writer
            .submit(Kind::Admin, p.len(), move |w| {
                let updated = w.db.execute(
                    "UPDATE products SET creator_grant_pending=0
                     WHERE product_id=?1 AND archived=0",
                    [p],
                )?;
                if updated == 0 {
                    return Err(ProductExists.into());
                }
                Ok(())
            })
            .await
    }

    pub async fn archive_product(&self, product_id: &str) -> Result<ProductRecord, CoreError> {
        validate_product_id(product_id)?;
        let p = product_id.to_owned();
        let _gate = self.webhook_gate(&p).await?;
        self.writer
            .submit(Kind::Admin, p.len(), move |w| {
                w.cancel_outbox(&p)?;
                Ok(w.db
                    .query_row(
                        "UPDATE products SET archived=1 WHERE product_id=?1
                RETURNING product_id,display_name,created_at,archived",
                        [p],
                        reader::product,
                    )
                    .optional()?
                    .ok_or(NotFound)?)
            })
            .await
    }

    async fn admin<T: Send + 'static>(
        &self,
        scope: &AuthorizedProductScope,
        bytes: usize,
        op: impl FnOnce(&mut Write<'_>, &str) -> DbResult<T> + Send + 'static,
    ) -> Result<T, CoreError> {
        let p = scope.product_id().to_owned();
        self.writer
            .submit(Kind::Admin, bytes + p.len(), move |w| {
                reader::require_active(w.db, &p)?;
                op(w, &p)
            })
            .await
    }

    #[must_use]
    pub fn outbox_notify(&self) -> Arc<Notify> {
        self.counters.outbox_notify.clone()
    }

    // Serialize revocation with dispatch for this product without holding the
    // SQLite writer or blocking unrelated products during network I/O.
    async fn webhook_gate(&self, p: &str) -> Result<OwnedMutexGuard<()>, CoreError> {
        let gate = {
            let mut gates = self.writer.webhook_gates.lock().map_err(|_| Overloaded)?;
            gates.retain(|_, g| g.strong_count() > 0);
            let slot = gates.entry(p.to_owned()).or_default();
            slot.upgrade().unwrap_or_else(|| {
                let gate = Arc::new(AsyncMutex::new(()));
                *slot = Arc::downgrade(&gate);
                gate
            })
        };
        Ok(gate.lock_owned().await)
    }

    pub async fn put_webhook(
        &self,
        scope: &AuthorizedProductScope,
        update: WebhookUpdate,
        now: i64,
    ) -> Result<WebhookConfigRecord, CoreError> {
        if update.url.len() > 2048
            || update.cooldown_secs > 86_400
            || !(1..=10_000).contains(&update.max_per_hour)
        {
            return Err(ValidationFailed);
        }
        let _gate = self.webhook_gate(scope.product_id()).await?;
        self.admin(scope, update.url.len(), move |w, p| {
            let url = validate_webhook_url(&update.url, w.cfg.allow_loopback_webhook_http)?;
            if !update.enabled || reader::webhook(w.db, p)?.url != url {
                w.cancel_outbox(p)?;
            }
            // Editing the configuration must not reset a live rate budget.
            w.db.execute(
                "INSERT INTO product_webhooks(product_id,enabled,url,cooldown_secs,max_per_hour,
                    next_eligible_at,window_start,window_count,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?6,0,?6)
                 ON CONFLICT(product_id) DO UPDATE SET enabled=excluded.enabled,url=excluded.url,
                    cooldown_secs=excluded.cooldown_secs,max_per_hour=excluded.max_per_hour,
                    updated_at=excluded.updated_at",
                params![
                    p,
                    update.enabled,
                    url,
                    update.cooldown_secs,
                    update.max_per_hour,
                    now
                ],
            )?;
            reader::webhook(w.db, p)
        })
        .await
    }

    pub async fn delete_webhook(
        &self,
        scope: &AuthorizedProductScope,
        now: i64,
    ) -> Result<WebhookConfigRecord, CoreError> {
        let _gate = self.webhook_gate(scope.product_id()).await?;
        self.admin(scope, 1, move |w, p| {
            w.db.execute(
                "UPDATE product_webhooks SET enabled=0,url='',updated_at=?2 WHERE product_id=?1",
                params![p, now],
            )?;
            w.cancel_outbox(p)?;
            reader::webhook(w.db, p)
        })
        .await
    }

    /// Internal delivery queue across products. Expiry and selection share a snapshot.
    pub async fn due_outbox(&self, now: i64, limit: usize) -> Result<Vec<OutboxEntry>, CoreError> {
        self.writer
            .submit(Kind::Admin, 1, move |w| {
                let now = w.effective_now(now);
                w.db.prepare_cached(
                    "DELETE FROM notification_outbox WHERE expires_at<=?1 AND status!='pending'",
                )?
                .execute([now])?;
                let dropped =
                    w.db.prepare_cached(
                        "UPDATE notification_outbox SET status='dropped'
                         WHERE status='pending' AND claimed_at IS NULL AND expires_at<=?1",
                    )?
                    .execute([now])?;
                w.effects.dropped += dropped as u64;
                let mut select = w.db.prepare_cached(
                    "SELECT id,product_id,notification_id,url,payload_json,attempts,expires_at
                     FROM notification_outbox
                     WHERE status='pending' AND claimed_at IS NULL
                       AND next_attempt_at<=?1 AND attempts<3
                     ORDER BY id LIMIT ?2",
                )?;
                let rows = select.query_map(params![now, limit.min(i64::MAX as usize)], |r| {
                    Ok(OutboxEntry {
                        id: r.get(0)?,
                        product_id: r.get(1)?,
                        notification_id: r.get(2)?,
                        url: r.get(3)?,
                        payload_json: r.get(4)?,
                        attempts: r.get(5)?,
                        expires_at: r.get(6)?,
                    })
                })?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    /// Claim a still-due snapshot before POST. Hold the returned product gate
    /// through settlement so webhook edits cannot race the delivery.
    pub async fn begin_outbox_delivery(
        &self,
        entry: &OutboxEntry,
        now: i64,
    ) -> Result<Option<OwnedMutexGuard<()>>, CoreError> {
        let gate = self.webhook_gate(&entry.product_id).await?;
        let (p, id, attempts) = (entry.product_id.clone(), entry.id, entry.attempts);
        let changes = self
            .writer
            .submit(Kind::Admin, p.len(), move |w| {
                let now = w.effective_now(now);
                let mut claim = w.db.prepare_cached(
                    "UPDATE notification_outbox SET claimed_at=?5
                     WHERE id=?1 AND product_id=?2 AND status='pending' AND claimed_at IS NULL
                       AND attempts=?3 AND attempts<3 AND next_attempt_at<=?4 AND expires_at>?4",
                )?;
                Ok(claim.execute(params![id, p, attempts, now, now])?)
            })
            .await?;
        Ok((changes == 1).then_some(gate))
    }

    pub async fn finish_outbox(
        &self,
        id: i64,
        outcome: WebhookOutcome,
        now: i64,
    ) -> Result<(), CoreError> {
        self.writer
            .submit(Kind::Admin, 1, move |w| {
                let pending =
                    w.db.prepare_cached(
                        "SELECT attempts,expires_at FROM notification_outbox
                         WHERE id=?1 AND status='pending'",
                    )?
                    .query_row([id], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, i64>(1)?)))
                    .optional()?;
                let Some((mut attempts, expires)) = pending else {
                    // Already settled or cancelled.
                    return Ok(());
                };
                let now = w.effective_now(now);
                let mut due = now;
                let status = match outcome {
                    WebhookOutcome::Delivered => "delivered",
                    WebhookOutcome::Dropped => "dropped",
                    WebhookOutcome::Retry => {
                        attempts = attempts.saturating_add(1);
                        if attempts >= 3 || expires <= now {
                            "dropped"
                        } else {
                            due = now.saturating_add_unsigned(webhook_backoff_secs(attempts));
                            "pending"
                        }
                    }
                };
                let mut finish = w.db.prepare_cached(
                    "UPDATE notification_outbox
                     SET status=?2,attempts=?3,next_attempt_at=?4,claimed_at=NULL
                     WHERE id=?1 AND status='pending'",
                )?;
                if finish.execute(params![id, status, attempts, due])? == 1 {
                    w.effects.delivered += u64::from(status == "delivered");
                    w.effects.dropped += u64::from(status == "dropped");
                }
                Ok(())
            })
            .await
    }

    pub async fn create_ingest_key(
        &self,
        scope: &AuthorizedProductScope,
        env: &str,
        label: &str,
        now_unix: i64,
    ) -> Result<CreatedKeyRecord, CoreError> {
        validate_env(env)?;
        let env = env.to_owned();
        let name = self::label(label)?;
        self.admin(scope, env.len() + name.len(), move |w, p| {
            insert_key(w.db, p, &env, &name, now_unix)
        })
        .await
    }

    pub async fn rotate_ingest_key(
        &self,
        scope: &AuthorizedProductScope,
        key_id: &str,
        drain_secs: u64,
        now_unix: i64,
    ) -> Result<RotatedKeyRecord, CoreError> {
        if key_id.len() != 16 {
            return Err(NotFound);
        }
        let id = key_id.to_owned();
        self.admin(scope, id.len(), move |w, p| {
            let db = w.db;
            let mut old = reader::key(db, p, &id)?;
            let (draining, _, until) = old.state.rotate(now_unix, drain_secs)?;
            db.execute("UPDATE ingest_keys SET state='draining',drain_until=?3 WHERE product_id=?1 AND key_id=?2",
                params![p, id, until])?;
            old.state = draining;
            old.drain_until = Some(until);
            let new = insert_key(db, p, &old.env, &old.label, now_unix)?;
            Ok(RotatedKeyRecord { old_key: old, new_key: new.metadata, plaintext_key: new.plaintext_key })
        }).await
    }

    pub async fn revoke_ingest_key(
        &self,
        scope: &AuthorizedProductScope,
        key_id: &str,
        now_unix: i64,
    ) -> Result<IngestKeyMetadata, CoreError> {
        if key_id.len() != 16 {
            return Err(NotFound);
        }
        let id = key_id.to_owned();
        self.admin(scope, id.len(), move |w, p| {
            let db = w.db;
            let mut old = reader::key(db, p, &id)?;
            old.state = old.state.revoke();
            old.revoked_at.get_or_insert(now_unix);
            db.execute("UPDATE ingest_keys SET state='revoked',revoked_at=?3 WHERE product_id=?1 AND key_id=?2",
                params![p, id, old.revoked_at])?;
            Ok(old)
        }).await
    }

    pub async fn execute_mutation(
        &self,
        scope: &AuthorizedProductScope,
        cmd: &MutationCmd,
        now_unix: i64,
    ) -> Result<IssueSummary, CoreError> {
        let _ = now_unix;
        let size = cmd.issue_id().len()
            + match cmd {
                MutationCmd::Triage {
                    assignee, priority, ..
                } => {
                    assignee.as_ref().map_or(0, String::len)
                        + priority.as_ref().map_or(0, String::len)
                }
                MutationCmd::LinkRef { ref_value, .. } => ref_value.len(),
                _ => 0,
            };
        if size > 576 {
            return Err(InvalidTransition);
        }
        let cmd = cmd.clone();
        self.admin(scope, size, move |w, p| {
            let db = w.db;
            let mut issue = reader::issue(db, p, cmd.issue_id())?.ok_or(NotFound)?;
            let next = fsm::apply_mutation_to_issue(&issue, &cmd)?;
            w.reserve_issue(p, Some(&issue), mutable_issue_bytes(&issue.message, &next))?;
            let changes = db
                .prepare_cached(
                    "UPDATE issues SET state=?4,issue_version=?5,transition_gen=?6,
                resolved_watermark_seq=?7,assignee=?8,priority=?9,ref_value=?10
                WHERE product_id=?1 AND issue_id=?2 AND issue_version=?3",
                )?
                .execute(params![
                    p,
                    cmd.issue_id(),
                    cmd.expected_version(),
                    next.state.as_str(),
                    next.issue_version,
                    next.transition_gen,
                    next.resolved_watermark_seq,
                    next.assignee,
                    next.priority,
                    next.ref_value
                ])?;
            if changes != 1 {
                return Err(VersionConflict.into());
            }
            issue.record = next;
            Ok(issue)
        })
        .await
    }

    pub async fn ingest_envelope(
        &self,
        scope: &AuthorizedIngestScope,
        env: SanitizedEnvelope,
        raw_bytes: usize,
        now_unix: i64,
    ) -> Result<IngestEventReceipt, CoreError> {
        let scope = scope.clone();
        let bytes = raw_bytes.max(env.estimated_heap_bytes());
        self.writer
            .submit(Kind::Ingest, bytes, move |w| {
                let now = w.effective_now(now_unix);
                w.authorize(&scope, now)?;
                w.event(&scope, &env, now)
            })
            .await
    }

    pub async fn ingest_spans(
        &self,
        scope: &AuthorizedIngestScope,
        batch: SanitizedSpanBatch,
        raw_bytes: usize,
        now_unix: i64,
    ) -> Result<IngestSpansReceipt, CoreError> {
        let scope = scope.clone();
        let bytes = raw_bytes.max(batch.estimated_heap_bytes());
        self.writer
            .submit(Kind::Ingest, bytes, move |w| {
                let now = w.effective_now(now_unix);
                w.authorize(&scope, now)?;
                w.spans(&scope, &batch, now)
            })
            .await
    }
}

#[derive(Clone, Copy)]
enum Ring {
    Event,
    Span,
}

impl Ring {
    fn name(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Span => "span",
        }
    }

    // Each request has a single key width (one event, or fixed-width span IDs).
    // Return the number of new keys that fit within both quotas.
    fn dedup_capacity(
        self,
        writer: &Write<'_>,
        product: &str,
        now: i64,
        pending: usize,
        key_bytes: usize,
    ) -> DbResult<u64> {
        let db = writer.db;
        let cfg = writer.cfg;
        let key_bytes = std::num::NonZeroU64::new(key_bytes as u64).ok_or(InsufficientStorage)?;
        let (row_cap, byte_cap) = match self {
            Self::Event => (
                cfg.max_event_dedup_rows_per_product,
                cfg.max_event_dedup_bytes_per_product,
            ),
            Self::Span => (
                cfg.max_span_dedup_rows_per_product,
                cfg.max_span_dedup_bytes_per_product,
            ),
        };
        let name = self.name();
        let pruned = db
            .prepare_cached(&format!(
                "DELETE FROM {name}_dedup WHERE rowid IN (
            SELECT rowid FROM {name}_dedup WHERE product_id=?1 AND expires_at<=?2
            ORDER BY expires_at LIMIT 256)"
            ))?
            .execute(params![product, now])?;
        let capacity = |r: &rusqlite::Row<'_>| {
            let rows = row_cap.saturating_sub(r.get(0)?);
            let bytes = byte_cap.saturating_sub(r.get(1)?);
            Ok(rows.min(bytes / key_bytes))
        };
        let available = db
            .prepare_cached(&format!(
                "SELECT {name}_keys,{name}_dedup_bytes FROM product_usage WHERE product_id=?1"
            ))?
            .query_row([product], capacity)?;
        // Only scan the live range if a full prune could leave enough expired
        // keys in the counters to cause a false refusal.
        if pruned < 256 || available >= pending as u64 {
            return Ok(available);
        }
        Ok(db
            .prepare_cached(&format!(
                "SELECT count(*),coalesce(sum(key_bytes),0) FROM {name}_dedup
                 WHERE product_id=?1 AND expires_at>?2"
            ))?
            .query_row(params![product, now], capacity)?)
    }

    fn trim(self, db: &Connection, c: &StoreConfig, p: &str) -> DbResult<u64> {
        let name = self.name();
        let (row_cap, byte_cap, order) = match self {
            Self::Event => (
                c.max_event_rows_per_product,
                c.max_event_bytes_per_product,
                "server_seq",
            ),
            Self::Span => (
                c.max_span_rows_per_product,
                c.max_span_bytes_per_product,
                "id",
            ),
        };
        let (mut count, mut bytes) = db
            .prepare_cached(&format!(
                "SELECT {name}_rows,{name}_bytes FROM product_usage WHERE product_id=?1"
            ))?
            .query_row([p], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?)))?;
        let initial = count;
        while count > row_cap || bytes > byte_cap {
            let victims = db
                .prepare_cached(&format!(
                    "SELECT rowid,payload_bytes FROM {name}s
                WHERE product_id=?1 ORDER BY {order} ASC LIMIT 32"
                ))?
                .query_map([p], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if victims.is_empty() {
                return Err(InsufficientStorage.into());
            }
            let mut delete = db.prepare_cached(&format!(
                "DELETE FROM {name}s WHERE product_id=?1 AND rowid=?2"
            ))?;
            for (id, size) in victims {
                if let Self::Event = self {
                    db.prepare_cached("INSERT INTO events_fts(events_fts,rowid,error_type,message,top_frames,service,release_sha)
                        SELECT 'delete',rowid,error_type,message,top_frames,service,release_sha FROM events
                        WHERE product_id=?1 AND rowid=?2")?.execute(params![p, id])?;
                }
                delete.execute(params![p, id])?;
                count = count.checked_sub(1).ok_or(InsufficientStorage)?;
                bytes = bytes.checked_sub(size).ok_or(InsufficientStorage)?;
                if count <= row_cap && bytes <= byte_cap {
                    break;
                }
            }
        }
        if count < initial {
            db.prepare_cached(&format!(
                "UPDATE product_usage SET {name}_rows=?2,{name}_bytes=?3
                WHERE product_id=?1"
            ))?
            .execute(params![p, count, bytes])?;
        }
        Ok(initial - count)
    }
}

fn mutable_issue_bytes(message: &str, record: &fsm::IssueRecord) -> u64 {
    (message.len()
        + record.state.as_str().len()
        + record.last_release_sha.as_ref().map_or(0, String::len)
        + record.assignee.as_ref().map_or(0, String::len)
        + record.priority.as_ref().map_or(0, String::len)
        + record.ref_value.as_ref().map_or(0, String::len)) as u64
}

impl Write<'_> {
    // New rows charge all columns. Updates replace only the mutable strings.
    fn reserve_issue(&self, p: &str, old: Option<&IssueSummary>, size: u64) -> DbResult<()> {
        let (rows, bytes) = self
            .db
            .prepare_cached("SELECT issue_rows,issue_bytes FROM product_usage WHERE product_id=?1")?
            .query_row([p], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?)))?;
        if old.is_none() && rows >= self.cfg.max_issues_per_product {
            return Err(RateLimited.into());
        }
        let previous = old.map_or(0, |issue| mutable_issue_bytes(&issue.message, issue));
        let total = bytes
            .checked_sub(previous)
            .ok_or(InsufficientStorage)?
            .checked_add(size)
            .filter(|&total| {
                total <= self.cfg.max_issue_bytes_per_product || (old.is_some() && total < bytes)
            })
            .ok_or(RateLimited)?;
        self.db.prepare_cached(
            "UPDATE product_usage SET issue_rows=issue_rows+?2,issue_bytes=?3 WHERE product_id=?1",
        )?.execute(params![p, old.is_none(), total])?;
        Ok(())
    }

    fn effective_now(&self, now: i64) -> i64 {
        self.cfg
            .clock
            .as_ref()
            .map_or(now, |clock| now.max(clock()))
    }

    fn authorize(&mut self, s: &AuthorizedIngestScope, now: i64) -> DbResult<()> {
        let (state, until) = self
            .db
            .prepare_cached(
                "SELECT state,drain_until FROM ingest_keys JOIN products USING(product_id)
             WHERE product_id=?1 AND key_id=?2 AND env=?3 AND archived=0",
            )?
            .query_row(params![s.product_id(), s.key_id(), s.env()], |r| {
                Ok((reader::key_state(r, 0)?, r.get(1)?))
            })
            .optional()?
            .ok_or(IngestUnauthorized)?;
        state.authorize_ingest(now, until)?;
        if self.cfg.min_free_disk_bytes != 0 {
            if self
                .disk
                .is_none_or(|(t, _)| t.elapsed() >= Duration::from_millis(250))
            {
                #[cfg(unix)]
                let available = {
                    let fs =
                        rustix::fs::statvfs(&self.cfg.data_dir).map_err(|_| InsufficientStorage)?;
                    fs.f_bavail.saturating_mul(fs.f_frsize)
                };
                #[cfg(not(unix))]
                let available = 0u64;
                *self.disk = Some((Instant::now(), available >= self.cfg.min_free_disk_bytes));
            }
            if !self.disk.is_some_and(|(_, ok)| ok) {
                return Err(InsufficientStorage.into());
            }
        }
        Ok(())
    }

    fn cancel_outbox(&mut self, p: &str) -> DbResult<()> {
        self.effects.dropped += self.db.execute(
            "UPDATE notification_outbox SET status='dropped',claimed_at=NULL
             WHERE product_id=?1 AND status='pending'",
            [p],
        )? as u64;
        Ok(())
    }

    fn enqueue(
        &mut self,
        scope: &AuthorizedIngestScope,
        event: &SanitizedEnvelope,
        id: &str,
        generation: u64,
        state: WebhookState,
        now: i64,
    ) -> DbResult<()> {
        let (db, p) = (self.db, scope.product_id());
        let policy = db
            .prepare_cached(
                "SELECT url,cooldown_secs,max_per_hour,window_start,window_count
                 FROM product_webhooks WHERE product_id=?1 AND enabled=1 AND next_eligible_at<=?2",
            )?
            .query_row(params![p, now], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, u64>(4)?,
                ))
            })
            .optional()?;
        let Some((url, cooldown, budget, mut start, mut count)) = policy else {
            return Ok(());
        };
        if now.saturating_sub(start) >= 3600 {
            start = now;
            count = 0;
        }
        if count >= budget {
            return Ok(());
        }

        // Replays must not evict a different notification or consume budget.
        let notification_id = compute_notification_id_v1(p, id, generation);
        let exists: bool = db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM notification_outbox
                 WHERE product_id=?1 AND notification_id=?2)",
            )?
            .query_row(params![p, notification_id], |r| r.get(0))?;
        if exists {
            return Ok(());
        }
        let claimed_count: u64 = db
            .prepare_cached(
                "SELECT count(*) FROM notification_outbox
                 WHERE product_id=?1 AND status='pending' AND claimed_at IS NOT NULL",
            )?
            .query_row([p], |r| r.get(0))?;
        let capacity = self.cfg.max_outbox_rows_per_product;
        if claimed_count >= capacity {
            self.effects.dropped += 1;
            return Ok(());
        }

        let base = self
            .cfg
            .public_base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/');
        let payload = WebhookPayload {
            notification_id,
            product: p.into(),
            env: scope.env().into(),
            issue_key: id.into(),
            state,
            error_type: event.error_type().into(),
            release_sha: event.release_sha().map(str::to_owned),
            issue_url: format!("{base}/ui?product={p}&issue={id}"),
        };
        let json = serde_json::to_string(&payload).map_err(|_| ValidationFailed)?;
        let expires = now.saturating_add_unsigned(self.cfg.outbox_ttl_secs);
        // Reserve space for every in-flight delivery and this transition.
        let keep_unclaimed = capacity
            .saturating_sub(1)
            .saturating_sub(claimed_count)
            .min(i64::MAX as u64);
        let evicted = db
            .prepare_cached(
                "DELETE FROM notification_outbox WHERE id IN (
                    SELECT id FROM notification_outbox
                    WHERE product_id=?1 AND status='pending' AND claimed_at IS NULL
                    ORDER BY id DESC LIMIT -1 OFFSET ?2)",
            )?
            .execute(params![p, keep_unclaimed])?;
        self.effects.dropped += evicted as u64;
        db.prepare_cached(
            "INSERT INTO notification_outbox(product_id,notification_id,issue_id,
                transition_gen,payload_json,url,status,attempts,next_attempt_at,
                expires_at,created_at,claimed_at)
             VALUES(?1,?2,?3,?4,?5,?6,'pending',0,?7,?8,?7,NULL)",
        )?
        .execute(params![
            p,
            payload.notification_id,
            id,
            generation,
            json,
            url,
            now,
            expires
        ])?;
        db.prepare_cached(
            "UPDATE product_webhooks SET next_eligible_at=?2,window_start=?3,window_count=?4
             WHERE product_id=?1",
        )?
        .execute(params![
            p,
            now.saturating_add_unsigned(cooldown),
            start,
            count + 1
        ])?;
        self.effects.enqueued = true;
        Ok(())
    }

    fn event(
        &mut self,
        scope: &AuthorizedIngestScope,
        e: &SanitizedEnvelope,
        now: i64,
    ) -> DbResult<IngestEventReceipt> {
        let (db, p, env) = (self.db, scope.product_id(), scope.env());
        let hit = db
            .prepare_cached(
                "SELECT accepted_seq,issue_id FROM event_dedup
            WHERE product_id=?1 AND env=?2 AND event_id=?3 AND expires_at>?4",
            )?
            .query_row(params![p, env, e.event_id(), now], |r| {
                Ok((r.get(0)?, r.get::<_, String>(1)?))
            })
            .optional()?;
        if let Some((server_seq, issue_id)) = hit {
            let issue = reader::issue(db, p, &issue_id)?.ok_or(InsufficientStorage)?;
            return Ok(IngestEventReceipt {
                deduplicated: true,
                server_seq,
                issue_id,
                issue_state: issue.state,
                issue_version: issue.issue_version,
            });
        }
        let fp = compute_fingerprint_v1(&AuthorizedProductScope::from_ingest_scope(scope), env, e)?;
        let id = format!("iss_{}", fp.get(..16).ok_or(InvalidTransition)?);
        let key_bytes = p.len() + env.len() + e.event_id().len() + id.len() + 16;
        let available = Ring::Event.dedup_capacity(self, p, now, 1, key_bytes)?;
        let decision = fsm::decide_dedup(false, 0, available)?;
        let expires = now
            .checked_add_unsigned(self.cfg.dedup_ttl_secs)
            .ok_or(ValidationFailed)?;
        let seq: u64 = db
            .prepare_cached(
                "UPDATE product_sequences SET server_seq=server_seq+1
            WHERE product_id=?1 RETURNING server_seq",
            )?
            .query_row([p], |r| r.get(0))?;
        db.prepare_cached("INSERT INTO event_dedup(product_id,env,event_id,accepted_seq,expires_at,issue_id)
            VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(product_id,env,event_id) DO UPDATE SET
            accepted_seq=excluded.accepted_seq,expires_at=excluded.expires_at,issue_id=excluded.issue_id
            WHERE expires_at<=?7")?.execute(params![p, env, e.event_id(), seq, expires, id, now])?;
        let current = reader::issue(db, p, &id)?;
        if current
            .as_ref()
            .is_some_and(|old| old.fingerprint != fp || old.env != env)
        {
            return Err(InvalidTransition.into());
        }
        let EventIngestOutcome::Accepted(next) =
            fsm::apply_event_to_issue(current.as_deref(), e, decision, seq)?
        else {
            return Err(InvalidTransition.into());
        };
        let mut size = mutable_issue_bytes(e.message(), &next);
        if current.is_none() {
            // Six integer slots, including the nullable resolution watermark.
            size += (48
                + p.len()
                + id.len()
                + env.len()
                + fp.len()
                + e.service().len()
                + e.error_type().len()) as u64;
        }
        self.reserve_issue(p, current.as_ref(), size)?;
        db.prepare_cached("INSERT INTO issues(product_id,issue_id,env,fingerprint,service,error_type,message,
            state,issue_version,transition_gen,first_seq,last_seq,occurrence_count,last_release_sha)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
            ON CONFLICT(product_id,env,fingerprint) DO UPDATE SET message=excluded.message,
            state=excluded.state,issue_version=excluded.issue_version,transition_gen=excluded.transition_gen,
            last_seq=excluded.last_seq,occurrence_count=excluded.occurrence_count,last_release_sha=excluded.last_release_sha")?
            .execute(params![p, id, env, fp, e.service(), e.error_type(), e.message(), next.state.as_str(),
                next.issue_version, next.transition_gen, next.first_seq, next.last_seq, next.occurrence_count, next.last_release_sha])?;
        let payload = serde_json::to_string(e).map_err(|_| ValidationFailed)?;
        db.prepare_cached("INSERT INTO events(product_id,env,event_id,issue_id,server_seq,service,level,error_type,
            message,top_frames,release_sha,trace_id,timestamp_ns,payload,payload_bytes)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)")?
            .execute(params![p, env, e.event_id(), id, seq, e.service(), e.level(), e.error_type(), e.message(),
                e.top_frames_fts_text(), e.release_sha(), e.trace_id(), e.timestamp_ns().to_string(), payload, payload.len()])?;
        let rowid = db.last_insert_rowid();
        db.prepare_cached("INSERT INTO events_fts(rowid,error_type,message,top_frames,service,release_sha)
            SELECT rowid,error_type,message,top_frames,service,release_sha FROM events WHERE product_id=?1 AND rowid=?2")?
            .execute(params![p, rowid])?;
        db.prepare_cached(
            "UPDATE product_usage SET event_rows=event_rows+1,event_bytes=event_bytes+?2
            WHERE product_id=?1",
        )?
        .execute(params![p, payload.len()])?;
        self.effects.evicted += Ring::Event.trim(db, self.cfg, p)?;
        let transition = match (current.as_ref().map(|c| c.state), next.state) {
            (None, IssueState::Open) if next.transition_gen == 1 => Some(WebhookState::Open),
            (Some(IssueState::Resolved), IssueState::Regressed) => Some(WebhookState::Regressed),
            _ => None,
        };
        if let Some(state) = transition {
            self.enqueue(scope, e, &id, next.transition_gen, state, now)?;
        }
        Ok(IngestEventReceipt {
            deduplicated: false,
            server_seq: seq,
            issue_id: id,
            issue_state: next.state,
            issue_version: next.issue_version,
        })
    }

    fn spans(
        &self,
        scope: &AuthorizedIngestScope,
        batch: &SanitizedSpanBatch,
        now: i64,
    ) -> DbResult<IngestSpansReceipt> {
        let (db, p, env) = (self.db, scope.product_id(), scope.env());
        let expires = now
            .checked_add_unsigned(self.cfg.dedup_ttl_secs)
            .ok_or(ValidationFailed)?;
        // Validated trace and span IDs are 32 and 16 ASCII hex digits.
        let key_bytes = p.len() + env.len() + 32 + 16 + 8;
        let available = Ring::Span.dedup_capacity(self, p, now, batch.spans().len(), key_bytes)?;
        let mut receipt = IngestSpansReceipt::default();
        let mut bytes = 0;
        let mut hit = db.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM span_dedup WHERE product_id=?1 AND env=?2
             AND trace_id=?3 AND span_id=?4 AND expires_at>?5)",
        )?;
        let mut dedup = db.prepare_cached(
            "INSERT INTO span_dedup(product_id,env,trace_id,span_id,expires_at)
            VALUES(?1,?2,?3,?4,?5) ON CONFLICT(product_id,env,trace_id,span_id) DO UPDATE SET
            expires_at=excluded.expires_at WHERE expires_at<=?6",
        )?;
        let mut insert = db.prepare_cached("INSERT INTO spans(product_id,env,trace_id,span_id,start_ns,service,payload,payload_bytes)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?;
        for span in batch.spans() {
            if hit.query_row(params![p, env, span.trace_id, span.span_id, now], |r| {
                r.get::<_, bool>(0)
            })? {
                receipt.deduplicated += 1;
                continue;
            }
            fsm::decide_dedup(false, receipt.accepted, available)?;
            dedup.execute(params![p, env, span.trace_id, span.span_id, expires, now])?;
            let payload = serde_json::to_string(span).map_err(|_| ValidationFailed)?;
            // Fixed-width decimal preserves unsigned ordering above i64::MAX.
            insert.execute(params![
                p,
                env,
                span.trace_id,
                span.span_id,
                format!("{:020}", span.start_ns),
                batch.service(),
                payload,
                payload.len()
            ])?;
            bytes += payload.len();
            receipt.accepted += 1;
        }
        if receipt.accepted != 0 {
            db.prepare_cached(
                "UPDATE product_usage SET span_rows=span_rows+?2,span_bytes=span_bytes+?3
                WHERE product_id=?1",
            )?
            .execute(params![p, receipt.accepted, bytes])?;
            Ring::Span.trim(db, self.cfg, p)?;
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Hold the receiver so queue occupancy is deterministic without a timing race.
    fn queue(items: usize, cap: usize) -> (Writer, mpsc::Receiver<Command>) {
        let (tx, rx) = mpsc::channel(items);
        let (_, stopped) = watch::channel(None);
        let writer = Writer {
            webhook_gates: Arc::default(),
            sender: Arc::new(Mutex::new(Some(tx))),
            queued_bytes: Arc::default(),
            cap,
            counters: Arc::default(),
            thread: thread::current(),
            join: Arc::default(),
            stopped,
        };
        (writer, rx)
    }

    #[tokio::test]
    async fn queue_count_bytes_overflow_and_release() {
        for (items, cap) in [(1, 8), (2, 4)] {
            let (w, mut rx) = queue(items, cap);
            let (first, second, ()) = tokio::join!(biased;
                w.submit(Kind::Ingest, 4, |_| Ok(())),
                w.submit(Kind::Ingest, 1, |_| Ok(())),
                async {
                    assert_eq!(w.queued_bytes.load(Relaxed), 4);
                    assert_eq!(rx.len(), 1);
                    rx.close();
                    drop(rx.recv().await);
                }
            );
            assert_eq!(first, Err(Overloaded));
            assert_eq!(second, Err(Overloaded));
            assert_eq!(w.queued_bytes.load(Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn mixed_batch_isolates_partial_failure_and_defers_replies() -> rusqlite::Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY)")?;
        let cfg = StoreConfig::default();
        let (writer, mut rx) = queue(3, 16);
        let send = |id| {
            writer.submit(Kind::Admin, 1, move |w| {
                w.db.execute("INSERT INTO records VALUES(?1)", [id])?;
                if id == 2 {
                    return Err(DedupQuotaExceeded.into());
                }
                Ok(id)
            })
        };
        let (a, b, c, ()) = tokio::join!(biased; send(1), send(2), send(3), async {
            rx.close();
            let mut batch = VecDeque::new();
            while let Some(cmd) = rx.recv().await {
                batch.push_back(cmd);
            }
            assert_eq!(batch.len(), 3);
            let mut replies = Vec::new();
            assert!(commit(&mut db, &cfg, &mut None, &mut batch, &mut replies).is_ok());
            assert!(db.is_autocommit());
            for (_, reply) in replies {
                reply(Ok(()));
            }
        });
        assert_eq!((a, b, c), (Ok(1), Err(DedupQuotaExceeded), Ok(3)));
        assert_eq!(
            db.query_row("SELECT sum(id) FROM records", [], |r| r.get::<_, i64>(0))?,
            4
        );
        Ok(())
    }

    #[test]
    fn blocked_truncate_is_counted_without_failing_maintenance()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cfg = StoreConfig {
            data_dir: root.path().canonicalize()?.join("data"),
            wal_checkpoint_threshold_bytes: 1,
            ..StoreConfig::default()
        };
        let (db, readers, _lock) = schema::open(&cfg).map_err(|_| "open")?;
        let stats = Counters::default();
        db.busy_timeout(Duration::ZERO)?;
        readers[0].execute_batch("BEGIN; SELECT count(*) FROM products;")?;
        db.execute("INSERT INTO products(product_id,display_name,created_at,archived) VALUES('alpha','Example',0,0)", [])?;
        assert!(maintain(&db, &cfg, &stats, false).is_ok());
        assert_eq!(stats.snapshot().busy_errors, 1);
        readers[0].execute_batch("COMMIT")?;
        assert!(maintain(&db, &cfg, &stats, false).is_ok());
        assert!(wal_size(&cfg, &stats) > 0);
        assert!(maintain(&db, &cfg, &stats, true).is_ok());
        assert_eq!(stats.snapshot().busy_errors, 1);
        assert_eq!(wal_size(&cfg, &stats), 0);
        assert!(reader::active(&db, "alpha").map_err(|_| "committed product")?);
        Ok(())
    }

    #[tokio::test]
    async fn failed_commit_cannot_acknowledge_success() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let cfg = StoreConfig {
            data_dir: root.path().canonicalize()?.join("data"),
            ..StoreConfig::default()
        };
        let store = Store::open(cfg).await?;
        let result = store
            .writer
            .submit(Kind::Admin, 1, |w| {
                w.db.execute_batch(
                    "PRAGMA defer_foreign_keys=ON;
                INSERT INTO product_sequences(product_id) VALUES('missing');",
                )?;
                Ok(())
            })
            .await;
        assert_eq!(result, Err(Overloaded));
        assert_eq!(store.metrics().commits_total, 0);
        store.create_product("missing", "Example", 1).await?;
        store.shutdown().await?;
        Ok(())
    }
}
