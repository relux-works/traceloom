//! ADR section 7. JSON goes to stdout, the operator table goes to stderr.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    sync::Arc,
    time::Duration,
};

use clap::Parser;
use http::{StatusCode, header};
use obs_kit_rs::redact::RedactedString;
use reqwest::Client;
use seallink_sdk::{
    SdkError, SigAlg, SigningKey,
    seallink_wire::schema::{AuthChallengePayload, ChallengeResponse},
    sso::sign_auth_challenge,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::oneshot,
    task::{JoinHandle, JoinSet, spawn_blocking},
    time::{Instant, sleep_until},
};
use traceloom_core::envelope::MAX_ENVELOPE_BYTES;
use traceloom_rs::{ClientConfig, TraceLoomClient};
use traceloom_server::{AppState, ServerConfig, guarded_listener, router};
use traceloom_store::{Store, StoreMetrics};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ADMIN: &str = "id/benchmark";
const NORMAL: usize = 2048;
const LARGE: usize = MAX_ENVELOPE_BYTES;
const REPLAY: u64 = 50;
const MIN_CAPACITY_STRESS_COMMITS: u64 = 200;

#[derive(Parser, Serialize)]
#[command(name = "traceloom-bench", version)]
struct Options {
    #[arg(long, default_value_t = 110, value_parser = clap::value_parser!(u64).range(1..))]
    duration_secs: u64,
    /// Total scheduled HTTP ingests per second, including duplicate retries.
    #[arg(long, default_value_t = 550, value_parser = clap::value_parser!(u64).range(1..))]
    target_rps: u64,
    #[arg(long, default_value_t = 50_000, value_parser = clap::value_parser!(u64).range(1..))]
    initial_events: u64,
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..=256))]
    concurrency: u32,
    #[arg(long = "stress-256k-count", default_value_t = MIN_CAPACITY_STRESS_COMMITS)]
    stress_256k_count: u64,
    #[arg(long, default_value_t = 10_000)]
    client_enqueue_count: u64,
    #[arg(long)]
    #[serde(skip)]
    json_out: Option<PathBuf>,
}

struct Server {
    store: Store,
    http: Client,
    base: String,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Server {
    async fn start(cfg: &ServerConfig) -> Result<Self> {
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(256)
            .build()?;
        let listener = TcpListener::bind(cfg.listen).await?;
        let base = format!("http://{}", listener.local_addr()?);
        let state = AppState::open(cfg).await?;
        let store = state.store().clone();
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(guarded_listener(listener), router(state))
                .with_graceful_shutdown(async move {
                    let _ = shutdown.await;
                })
                .await
        });
        Ok(Self {
            http,
            base,
            store,
            stop,
            task,
        })
    }

    async fn shutdown(self) -> Result<()> {
        let sent = self.stop.send(());
        let stopped = self.task.await;
        self.store.shutdown().await?;
        sent.map_err(|_| "server exited early")?;
        stopped??;
        Ok(())
    }

    async fn metrics(&self) -> Result<StoreMetrics> {
        self.store.run_maintenance().await?;
        Ok(self.store.metrics())
    }

    async fn login(&self, cfg: &ServerConfig, key: &SigningKey) -> Result<RedactedString> {
        // Use the same direct, no-proxy transport for the signed login and load.
        let draft: ChallengeResponse = self
            .http
            .post(format!("{}/auth/challenge", self.base))
            .json(&json!({"audience":cfg.seallink_service_id}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if draft.service_id != cfg.seallink_service_id
            || draft.network != cfg.seallink_network
            || draft.genesis != cfg.seallink_genesis
            || draft.channel_binding.is_some()
            || draft.audience.as_deref() != Some(cfg.seallink_service_id.as_str())
        {
            return Err("unexpected challenge bindings".into());
        }
        let signed = sign_auth_challenge(
            key,
            AuthChallengePayload {
                type_: String::new(),
                network: draft.network,
                genesis: draft.genesis,
                service_id: draft.service_id,
                audience: draft.audience,
                channel_binding: None,
                name: Some(ADMIN.into()),
                nonce: draft.nonce,
                issued_at: draft.issued_at.try_into()?,
                expires_at: draft.expires_at.try_into()?,
                auth_alg: key.alg().as_str().into(),
                auth_pubkey: key.public_key_hex(),
            },
        )?;
        #[derive(Deserialize)]
        struct Session {
            token: RedactedString,
        }
        let session: Session = self
            .http
            .post(format!("{}/auth/verify", self.base))
            .header(header::CONTENT_TYPE, "application/json")
            .body(signed)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(session.token)
    }

    async fn product(&self, id: &str, session: &RedactedString) -> Result<Arc<Product>> {
        self.http
            .post(format!("{}/v1/admin/products", self.base))
            .bearer_auth(session.expose_secret().as_str())
            .json(&json!({"product_id":id}))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        #[derive(Deserialize)]
        struct Key {
            plaintext_key: RedactedString,
        }
        let path = format!("{}/v1/products/{id}", self.base);
        let key: Key = self
            .http
            .post(format!("{path}/keys"))
            .bearer_auth(session.expose_secret().as_str())
            .json(&json!({"env":"prod"}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(Arc::new(Product {
            http: self.http.clone(),
            ingest: format!("{}/v1/ingest/envelope", self.base),
            path,
            key: key.plaintext_key,
            session: session.expose_secret().clone().into(),
        }))
    }
}

struct Product {
    http: Client,
    ingest: String,
    path: String,
    key: RedactedString,
    session: RedactedString,
}

#[derive(Deserialize)]
struct Receipt {
    deduplicated: bool,
    server_seq: u64,
    issue_id: String,
    issue_state: String,
    issue_version: u64,
}

impl Product {
    async fn post(&self, op: &str, body: Value) -> Result<Value> {
        Ok(self
            .http
            .post(format!("{}/{op}", self.path))
            .bearer_auth(self.session.expose_secret().as_str())
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn query(&self, dsl: &str) -> Result<Value> {
        let mut response = self.post("query", json!({"dsl":dsl})).await?;
        Ok(response["data"].take())
    }

    async fn grep(&self, text: &str) -> Result<Value> {
        let mut response = self.post("grep", json!({"query":text, "take":20})).await?;
        Ok(response["items"].take())
    }

    async fn send(&self, body: Vec<u8>) -> Result<reqwest::Response> {
        Ok(self
            .http
            .post(&self.ingest)
            .bearer_auth(self.key.expose_secret().as_str())
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?)
    }

    async fn resolve(&self, receipt: &Receipt) -> Result<()> {
        let dsl = format!(
            "resolve(issue_id={}, expected_version={})",
            receipt.issue_id, receipt.issue_version
        );
        let result = self.post("mutate", json!({"dsl":dsl})).await?;
        if result["issue"]["state"] != "resolved"
            || result["issue"]["resolved_watermark_seq"] != receipt.server_seq
        {
            return Err("resolve did not set the expected watermark".into());
        }
        Ok(())
    }

    async fn snapshot(&self) -> Result<Snapshot> {
        let stats = self.query("stats()").await?;
        let latest = self.query("issues() take 1").await?;
        Ok(Snapshot {
            rows: stats["events"].as_u64().ok_or("missing row count")?,
            occurrences: stats["occurrences"]
                .as_u64()
                .ok_or("missing occurrence count")?,
            last_seq: latest[0]["last_seq"]
                .as_u64()
                .ok_or("missing issue high watermark")?,
        })
    }
}

#[derive(Serialize, PartialEq, Eq)]
struct Snapshot {
    rows: u64,
    occurrences: u64,
    last_seq: u64,
}

fn envelope(group: &str, index: u64, size: usize) -> Result<Vec<u8>> {
    let (kind, message) = match index % 8 {
        0 => ("PoolTimeout", "connection pool deadline exceeded"),
        1 => ("CacheError", "cache entry expired during refresh"),
        2 => ("ReadTimeout", "upstream response deadline exceeded"),
        3 => ("RetryExhausted", "task delivery failed after three retries"),
        4 => ("ResponseError", "upstream returned an incomplete response"),
        5 => ("QueueFull", "background queue at capacity"),
        6 => ("ValidationError", "unexpected response format"),
        _ => ("ServiceUnavailable", "no healthy backend available"),
    };
    let mut event = json!({
        "schema":"traceloom-envelope/v1", "event_id":format!("{group}-{index}"),
        "timestamp_ns":1_800_000_000_000_000_000u64.saturating_add(index), "service":group,
        "level":"error", "error_type":kind,
        "message":format!("{message} in {group}"),
        "release_sha":"a1b2c3d4",
        "frames":[
            {"module":"db","function":"checkout","path":"src/db/pool.rs","line":72,"in_app":true},
            {"module":"api","function":"lookup","path":"src/api.rs","line":42,"in_app":true},
            {"module":"gateway","function":"dispatch","path":"src/router.rs","line":165,"in_app":true},
            {"module":"http","function":"serve","path":"src/http/service.rs","line":93,"in_app":false},
            {"module":"runtime","function":"poll","path":"src/task/poll.rs","line":28,"in_app":false}
        ],
        "breadcrumbs":[
            {"timestamp_ns":1,"category":"http","message":"request accepted","level":"info"},
            {"timestamp_ns":2,"category":"router","message":"dispatched lookup request","level":"debug"},
            {"timestamp_ns":3,"category":"cache","message":"miss on primary lookup","level":"info"},
            {"timestamp_ns":4,"category":"storage","message":"waiting for idle connection","level":"warn"},
            {"timestamp_ns":5,"category":"retry","message":"fallback deadline reached","level":"warn"},
            {"timestamp_ns":6,"category":"error","message":message,"level":"error"}
        ],
        "tags":{"region":"west","component":"storage","route":"lookup"},
        "fingerprint_hint":[if group == "cycle" { "cycle".to_owned() } else { format!("pool-{}",index % 64) }]
    });
    // Fill bounded tag values, so stress bytes pass through the full sanitizer,
    // SQLite payload and eviction path. There is no whitespace padding.
    let mut remaining = size
        .checked_sub(serde_json::to_vec(&event)?.len())
        .ok_or("profile too small")?;
    for i in 0..5 {
        if remaining == 0 {
            break;
        }
        let key = format!("context{i}");
        let len = remaining
            .checked_sub(key.len() + 6)
            .ok_or("profile remainder")?
            .min(60_000);
        event["tags"][&key] =
            Value::String("pool wait ".repeat(len.div_ceil(10))[..len].to_owned());
        remaining -= len + key.len() + 6;
    }
    let body = serde_json::to_vec(&event)?;
    if body.len() != size {
        return Err("incorrect payload size".into());
    }
    Ok(body)
}

#[derive(Default)]
struct Samples(Vec<u64>);

#[derive(Serialize)]
struct Percentiles {
    count: usize,
    p50: f64,
    p95: f64,
    p99: f64,
}

impl Samples {
    fn record(&mut self, start: Instant) {
        self.0.push(start.elapsed().as_nanos() as u64);
    }

    fn finish(mut self, divisor: f64) -> Percentiles {
        self.0.sort_unstable();
        let count = self.0.len();
        let percentile = |p: usize| {
            let rank = (count * p).div_ceil(100).saturating_sub(1);
            self.0.get(rank).copied().unwrap_or_default() as f64 / divisor
        };
        Percentiles {
            count,
            p50: percentile(50),
            p95: percentile(95),
            p99: percentile(99),
        }
    }
}

async fn rss_mib() -> Result<f64> {
    spawn_blocking(|| -> Result<f64> {
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err("RSS sampling failed".into());
        }
        let kib: u64 = std::str::from_utf8(&output.stdout)?.trim().parse()?;
        Ok(kib as f64 / 1024.0)
    })
    .await?
}

#[derive(Serialize)]
struct Memory {
    samples: usize,
    steady_mib: f64,
    peak_mib: f64,
}

async fn sample_memory(mut done: oneshot::Receiver<()>, interval: Duration) -> Result<Memory> {
    let mut values = vec![rss_mib().await?];
    let mut timer = tokio::time::interval_at(Instant::now() + interval, interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = &mut done => break,
            _ = timer.tick() => values.push(rss_mib().await?),
        }
    }
    values.push(rss_mib().await?);
    let samples = values.len();
    let steady = &values[samples / 2..];
    Ok(Memory {
        samples,
        steady_mib: steady.iter().sum::<f64>() / steady.len() as f64,
        peak_mib: values.into_iter().fold(0.0, f64::max),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Seed,
    Other,
    Sustained,
    Stress,
}

#[derive(Clone, Copy)]
struct Plan {
    phase: Phase,
    count: u64,
    workers: u64,
    rps: u64,
    start: Instant,
    end: Option<Instant>,
    initial: u64,
}

#[derive(Default)]
struct Measurements {
    latencies: Samples,
    sequences: Vec<u64>,
    duplicates: u64,
    rejected: BTreeMap<u16, u64>,
    regressions: u64,
    replay: Vec<(u64, u64)>,
}

#[derive(Serialize)]
struct Load {
    elapsed_secs: f64,
    attempted: u64,
    committed_unique: u64,
    unique_per_sec: f64,
    duplicates: u64,
    rejected_http: u64,
    by_status: BTreeMap<u16, u64>,
    regressions_triggered: u64,
    ingest_ms: Percentiles,
}

async fn worker(product: Arc<Product>, plan: Plan, lane: u64) -> Result<Measurements> {
    let mut result = Measurements::default();
    let mut resolved = false;
    for index in (lane..plan.count).step_by(plan.workers as usize) {
        if plan.rps > 0 {
            sleep_until(plan.start + Duration::from_secs_f64(index as f64 / plan.rps as f64)).await;
        }
        if plan.end.is_some_and(|end| Instant::now() >= end) {
            break;
        }
        // Only one lane writes the cycle fingerprint, so each successful CAS
        // has exactly one successor that can trigger a regression.
        let (group, id, size) = match plan.phase {
            Phase::Seed => ("seedmarker", index, NORMAL),
            Phase::Other => ("secondarymarker", index, NORMAL),
            Phase::Stress => ("stress", index, LARGE),
            Phase::Sustained if index % 20 == 19 => (
                "seedmarker",
                plan.initial - 1 - (index % plan.initial.min(1000)),
                NORMAL,
            ),
            Phase::Sustained if lane == 0 && (index / plan.workers).is_multiple_of(32) => {
                ("cycle", index, NORMAL)
            }
            Phase::Sustained => ("sustained", index, NORMAL),
        };
        let payload = envelope(group, id, size)?;
        if plan.phase == Phase::Stress {
            assert_eq!(payload.len(), MAX_ENVELOPE_BYTES);
        }
        let start = Instant::now();
        let response = product.send(payload).await?;
        let status = response.status();
        let bytes = response.bytes().await?;
        if status != StatusCode::ACCEPTED {
            *result.rejected.entry(status.as_u16()).or_default() += 1;
            continue;
        }
        result.latencies.record(start);
        let receipt: Receipt = serde_json::from_slice(&bytes)?;
        if receipt.deduplicated {
            result.duplicates += 1;
            continue;
        }
        result.sequences.push(receipt.server_seq);
        if plan.phase == Phase::Seed && receipt.server_seq <= REPLAY {
            result.replay.push((id, receipt.server_seq));
        }
        if group == "cycle" {
            if resolved {
                if receipt.issue_state != "regressed" {
                    return Err("missing post-watermark regression".into());
                }
                result.regressions += 1;
            }
            product.resolve(&receipt).await?;
            resolved = true;
        }
    }
    Ok(result)
}

async fn load(
    product: &Arc<Product>,
    opts: &Options,
    phase: Phase,
    previous_seq: u64,
) -> Result<(Load, Vec<(u64, u64)>)> {
    let (count, rps) = match phase {
        Phase::Seed => (opts.initial_events, 1600),
        Phase::Other => (100, 0),
        Phase::Sustained => (
            opts.duration_secs
                .checked_mul(opts.target_rps)
                .ok_or("run too large")?,
            opts.target_rps,
        ),
        Phase::Stress => (opts.stress_256k_count, 0),
    };
    let start = Instant::now();
    let end = if phase == Phase::Sustained {
        Some(
            start
                .checked_add(Duration::from_secs(opts.duration_secs))
                .ok_or("duration overflow")?,
        )
    } else {
        None
    };
    let workers = if phase == Phase::Stress {
        u64::from(opts.concurrency.min(8))
    } else {
        u64::from(opts.concurrency)
    };
    let plan = Plan {
        phase,
        count,
        workers,
        rps,
        start,
        end,
        initial: opts.initial_events,
    };
    let mut workers = JoinSet::new();
    for lane in 0..plan.workers {
        workers.spawn(worker(Arc::clone(product), plan, lane));
    }
    let mut m = Measurements::default();
    while let Some(outcome) = workers.join_next().await {
        let part = outcome??;
        m.latencies.0.extend(part.latencies.0);
        m.sequences.extend(part.sequences);
        m.duplicates += part.duplicates;
        m.regressions += part.regressions;
        m.replay.extend(part.replay);
        for (status, n) in part.rejected {
            *m.rejected.entry(status).or_default() += n;
        }
    }
    if let Some(deadline) = end {
        sleep_until(deadline).await;
    }
    let elapsed_secs = start.elapsed().as_secs_f64();
    m.sequences.sort_unstable();
    if m.sequences
        .iter()
        .enumerate()
        .any(|(i, seq)| *seq != previous_seq + i as u64 + 1)
    {
        return Err("non-contiguous committed sequence receipts".into());
    }
    let committed_unique = m.sequences.len() as u64;
    let rejected_http = m.rejected.values().sum::<u64>();
    let attempted = committed_unique + m.duplicates + rejected_http;
    if matches!(phase, Phase::Seed | Phase::Other) && committed_unique != count {
        return Err("seed failed to fill the requested ring".into());
    }
    Ok((
        Load {
            elapsed_secs,
            attempted,
            committed_unique,
            unique_per_sec: committed_unique as f64 / elapsed_secs,
            duplicates: m.duplicates,
            rejected_http,
            by_status: m.rejected,
            regressions_triggered: m.regressions,
            ingest_ms: m.latencies.finish(1e6),
        },
        m.replay,
    ))
}

async fn read_load(
    product: Arc<Product>,
    mut stop: oneshot::Receiver<()>,
) -> Result<(Percentiles, Percentiles)> {
    let mut query = Samples::default();
    let mut grep = Samples::default();
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            result = async {
                let start = Instant::now();
                let issues = product.query("issues(take=20)").await?;
                query.record(start);
                if issues.as_array().is_none_or(|items| items.is_empty() || items.len() > 20) {
                    return Err("unexpected issues response".into());
                }
                let start = Instant::now();
                let hits = product.grep("connection pool").await?;
                grep.record(start);
                if hits.as_array().is_none_or(|items| items.iter().any(|item| item["service"] == "secondarymarker")) {
                    return Err("invalid or cross-product grep response".into());
                }
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            } => result?,
        }
    }
    Ok((query.finish(1e6), grep.finish(1e6)))
}

async fn oversized(product: &Product) -> Result<u64> {
    for index in 0..5 {
        let response = product
            .send(envelope("oversized", index, MAX_ENVELOPE_BYTES + 1)?)
            .await?;
        if response.status() != StatusCode::PAYLOAD_TOO_LARGE
            || response.json::<Value>().await?["code"] != "PAYLOAD_TOO_LARGE"
        {
            return Err("oversized request did not produce the expected 413".into());
        }
    }
    Ok(5)
}

async fn recover(product: &Product, before: &Snapshot, replay: &[(u64, u64)]) -> Result<Value> {
    if product.snapshot().await? != *before {
        return Err("reopened state differs from last commit".into());
    }
    let evicted = before
        .last_seq
        .checked_sub(before.rows)
        .ok_or("invalid row count")?;
    let mut verified = 0;
    for &(index, seq) in replay {
        if seq > evicted {
            continue;
        }
        let response = product.send(envelope("seedmarker", index, NORMAL)?).await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err("replay rejected".into());
        }
        let receipt: Receipt = response.json().await?;
        if !receipt.deduplicated || receipt.server_seq != seq {
            return Err("replay did not return the original durable receipt".into());
        }
        verified += 1;
    }
    let after = product.snapshot().await?;
    if after != *before || verified != evicted.min(replay.len() as u64) {
        return Err("deduplication recovery mismatch".into());
    }
    // A fresh allocation checks the actual product_sequences counter as well
    // as the latest issue watermark exposed by the read API.
    let next: Receipt = product
        .send(envelope("probe", 0, NORMAL)?)
        .await?
        .error_for_status()?
        .json()
        .await?;
    if next.deduplicated || next.server_seq != before.last_seq + 1 {
        return Err("sequence inflation after replay".into());
    }
    Ok(
        json!({"evicted_replays":verified, "before":before, "after":after, "next_seq":next.server_seq}),
    )
}

async fn enqueue(base: &str, key: &RedactedString, count: u64) -> Result<Value> {
    let mut config = ClientConfig::new(base.parse()?, key.expose_secret().clone().into(), "caller");
    config.queue_capacity = 16_384;
    config.allow_insecure_http_loopback = true;
    spawn_blocking(move || -> Result<Value> {
        let client = TraceLoomClient::new(config)?;
        let mut samples = Samples::default();
        for _ in 0..count {
            let start = Instant::now();
            let id = client.capture_error("PoolTimeout", "connection pool deadline exceeded");
            samples.record(start);
            std::hint::black_box(id);
        }
        if !client.shutdown(Duration::from_secs(120)) {
            return Err("exporter did not settle".into());
        }
        let stats = client.stats();
        Ok(json!({
            "latency_us":samples.finish(1e3), "enqueued":stats.enqueued,
            "dropped_queue_full":stats.dropped_queue_full, "sent":stats.sent,
            "dropped_transport_failed":stats.dropped_transport_failed,
            "dropped_permanent_4xx":stats.dropped_permanent_4xx,
        }))
    })
    .await?
}

struct Run {
    report: Value,
    a: Arc<Product>,
    b: Arc<Product>,
    before: Snapshot,
    replay: Vec<(u64, u64)>,
}

fn stress_workload_met(stress_256k: &Value, stress_count: u64) -> bool {
    stress_count >= MIN_CAPACITY_STRESS_COMMITS
        && stress_256k["payload_bytes"] == MAX_ENVELOPE_BYTES
        && stress_256k["ingest"]["committed_unique"] == stress_count
        && stress_256k["ingest"]["rejected_http"] == 0
        && stress_256k["oversized_413"] == 5
}

async fn exercise(server: &Server, opts: &Options, session: &RedactedString) -> Result<Run> {
    let a = server.product("prod-a", session).await?;
    let b = server.product("prod-b", session).await?;
    let (seed, replay) = load(&a, opts, Phase::Seed, 0).await?;
    let (other, _) = load(&b, opts, Phase::Other, 0).await?;
    let initial = server.metrics().await?;
    let initial_rss = rss_mib().await?;
    let start = a.snapshot().await?;
    let isolated = b.snapshot().await?;
    if replay.len() as u64 != REPLAY.min(opts.initial_events)
        || start.rows != opts.initial_events
        || start.occurrences != opts.initial_events
        || isolated.occurrences != 100
        || a.grep("secondarymarker").await? != json!([])
        || a.grep("connection pool")
            .await?
            .as_array()
            .is_none_or(Vec::is_empty)
        || b.grep("seedmarker").await? != json!([])
        || b.grep("secondarymarker")
            .await?
            .as_array()
            .is_none_or(Vec::is_empty)
    {
        return Err("initial ring or product isolation check failed".into());
    }

    let (stop_reads, reads_done) = oneshot::channel();
    let (stop_rss, rss_done) = oneshot::channel();
    let reader = tokio::spawn(read_load(Arc::clone(&a), reads_done));
    let sampler = tokio::spawn(sample_memory(rss_done, Duration::from_secs(2)));
    let outcome = load(&a, opts, Phase::Sustained, start.last_seq).await;
    drop(stop_reads);
    drop(stop_rss);
    let (query_ms, grep_ms) = reader.await??;
    let rss = sampler.await??;
    let (mixed, _) = outcome?;
    let metrics = server.metrics().await?;
    let sustained = a.snapshot().await?;
    let turnover = mixed.committed_unique >= opts.initial_events;
    if sustained.occurrences != opts.initial_events + mixed.committed_unique
        || sustained.last_seq != sustained.occurrences
        || sustained.rows != opts.initial_events
        || metrics.events_evicted != initial.events_evicted + mixed.committed_unique
        || b.snapshot().await? != isolated
        || (turnover && a.grep("seedmarker").await? != json!([]))
    {
        return Err("sustained receipt, isolation or eviction mismatch".into());
    }

    let payload_bytes = envelope("stress", 0, LARGE)?.len();
    let (stop_rss, rss_done) = oneshot::channel();
    let sampler = tokio::spawn(sample_memory(rss_done, Duration::from_millis(100)));
    let outcome = load(&a, opts, Phase::Stress, sustained.last_seq).await;
    drop(stop_rss);
    let stress_rss = sampler.await??;
    let (stress, _) = outcome?;
    let refused = oversized(&a).await?;
    let final_metrics = server.metrics().await?;
    let before = a.snapshot().await?;
    if before.last_seq != sustained.last_seq + stress.committed_unique
        || before.occurrences != before.last_seq
        || before.rows > before.last_seq
        || final_metrics
            .events_evicted
            .checked_sub(initial.events_evicted)
            != Some(before.last_seq - before.rows)
    {
        return Err("stress receipt or eviction mismatch".into());
    }
    let stress_256k = json!({
        "payload_bytes":payload_bytes, "ingest":stress, "rss":stress_rss,
        "oversized_413":refused, "store":final_metrics, "prod_a":before,
    });
    let capacity = opts.duration_secs >= 110
        && opts.initial_events >= 50_000
        && mixed.committed_unique >= 55_000
        && mixed.unique_per_sec >= 500.0
        && turnover
        && mixed.duplicates > 0
        && mixed.regressions_triggered > 0
        && query_ms.count > 0
        && grep_ms.count > 0
        && stress_workload_met(&stress_256k, opts.stress_256k_count);
    let report = json!({
        "options": opts, "capacity_workload_met":capacity,
        "initial":{"store":initial, "rss_mib":initial_rss, "prod_a":start, "prod_b":isolated,
                   "seed":seed,"other":other, "isolation_verified":true},
        "sustained":{"payload_bytes":NORMAL, "ingest":mixed, "query_ms":query_ms,
                     "grep_ms":grep_ms, "rss":rss, "store":metrics, "prod_a":sustained,
                     "full_turnover":turnover, "evictions":metrics.events_evicted-initial.events_evicted},
        "stress_256k":stress_256k,
    });
    Ok(Run {
        report,
        a,
        b,
        before,
        replay,
    })
}

async fn benchmark(opts: &Options) -> Result<Value> {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let root = dir.path().canonicalize()?;
    let key = SigningKey::generate(SigAlg::Ed25519).map_err(SdkError::from)?;
    let file = root.join("identities.json");
    fs::write(
        &file,
        serde_json::to_vec(&json!({"identities":[
            {"name":ADMIN,"alg":"ed25519","public_key_hex":key.public_key_hex()}
        ]}))?,
    )?;
    let cfg = ServerConfig {
        listen: "127.0.0.1:0".parse()?,
        allowed_hosts: Vec::new(),
        data_dir: root,
        seallink_service_id: "traceloom".into(),
        seallink_network: "regtest".into(),
        seallink_genesis: "ab".repeat(32),
        seallink_registry_url: None,
        bootstrap_admin: vec![ADMIN.into()],
        loopback_static_identities_file: Some(file),
        allow_insecure_cookies: false,
        allow_loopback_webhook_http: false,
        public_base_url: None,
        rate_events_per_sec: 2000,
        rate_bytes_per_sec: 32 * 1024 * 1024,
        max_event_rows: opts.initial_events,
        min_free_disk_mb: 64,
    };
    let server = Server::start(&cfg).await?;
    let outcome = async {
        let session = server.login(&cfg, &key).await?;
        exercise(&server, opts, &session).await
    }
    .await;
    server.shutdown().await?;
    let Run {
        mut report,
        mut a,
        b,
        before,
        replay,
    } = outcome?;
    let reopened = Server::start(&cfg).await?;
    let result = async {
        let product = Arc::get_mut(&mut a).ok_or("worker still holds product")?;
        product.ingest = format!("{}/v1/ingest/envelope", reopened.base);
        product.path = format!("{}/v1/products/prod-a", reopened.base);
        product.http = reopened.http.clone();
        report["restart"] = recover(product, &before, &replay).await?;
        report["client_enqueue"] =
            enqueue(&reopened.base, &b.key, opts.client_enqueue_count).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(report)
    }
    .await;
    reopened.shutdown().await?;
    dir.close()?;
    result
}

fn summary(report: &Value) {
    let mixed = &report["sustained"];
    let stress = &report["stress_256k"];
    eprintln!("profile              samples       p50       p95       p99");
    for (name, p) in [
        ("ingest ms", &mixed["ingest"]["ingest_ms"]),
        ("issues ms", &mixed["query_ms"]),
        ("grep ms", &mixed["grep_ms"]),
        ("stress ms", &stress["ingest"]["ingest_ms"]),
        ("enqueue µs", &report["client_enqueue"]["latency_us"]),
    ] {
        eprintln!(
            "{name:<19} {:>8} {:>9.3} {:>9.3} {:>9.3}",
            p["count"].as_u64().unwrap_or_default(),
            p["p50"].as_f64().unwrap_or_default(),
            p["p95"].as_f64().unwrap_or_default(),
            p["p99"].as_f64().unwrap_or_default()
        );
    }
    let load = &mixed["ingest"];
    eprintln!(
        "{} unique ({:.1}/s), {} duplicates, {} rejected, {} regressions",
        load["committed_unique"],
        load["unique_per_sec"].as_f64().unwrap_or_default(),
        load["duplicates"],
        load["rejected_http"],
        load["regressions_triggered"]
    );
    eprintln!(
        "RSS {:.1} MiB steady, {:.1} MiB peak. {} evicted replays verified.",
        mixed["rss"]["steady_mib"].as_f64().unwrap_or_default(),
        mixed["rss"]["peak_mib"].as_f64().unwrap_or_default(),
        report["restart"]["evicted_replays"]
    );
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let opts = Options::parse();
    let report = benchmark(&opts).await?;
    let encoded = serde_json::to_string_pretty(&report)?;
    if let Some(path) = &opts.json_out {
        fs::write(path, &encoded)?;
    }
    println!("{encoded}");
    summary(&report);
    let capacity_run = opts.duration_secs >= 110 && opts.initial_events >= 50_000;
    Ok(if capacity_run && report["capacity_workload_met"] != true {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use traceloom_core::{CoreError, SanitizedEnvelope};

    #[test]
    fn stress_payload_reaches_the_exact_ingest_boundary() -> Result<()> {
        for id in [0, 7, u64::MAX] {
            let payload = envelope("stress", id, LARGE)?;
            assert_eq!(payload.len(), MAX_ENVELOPE_BYTES);
            let dto = SanitizedEnvelope::parse_and_sanitize(&payload)?;
            assert!(dto.tags().values().map(String::len).sum::<usize>() > 250_000);
        }
        let over = envelope("oversized", 0, MAX_ENVELOPE_BYTES + 1)?;
        assert_eq!(
            SanitizedEnvelope::parse_and_sanitize(&over).err(),
            Some(CoreError::PayloadTooLarge)
        );
        Ok(())
    }

    #[test]
    fn stress_gate_requires_full_size_commits_and_all_refusals() {
        let mut profile = json!({
            "payload_bytes":MAX_ENVELOPE_BYTES,
            "ingest":{"committed_unique":200,"rejected_http":0},
            "oversized_413":5
        });
        assert!(stress_workload_met(&profile, 200));
        assert!(!stress_workload_met(&profile, 201));
        for count in [3, 199] {
            profile["ingest"]["committed_unique"] = json!(count);
            assert!(!stress_workload_met(&profile, count));
        }
        profile["ingest"]["committed_unique"] = json!(200);
        profile["ingest"]["rejected_http"] = json!(1);
        assert!(!stress_workload_met(&profile, 200));
        profile["ingest"]["rejected_http"] = json!(0);
        profile["oversized_413"] = json!(4);
        assert!(!stress_workload_met(&profile, 200));
        profile["oversized_413"] = json!(5);
        profile["payload_bytes"] = json!(MAX_ENVELOPE_BYTES - 1);
        assert!(!stress_workload_met(&profile, 200));
    }
}
