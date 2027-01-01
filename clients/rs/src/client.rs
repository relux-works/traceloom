use std::{
    cell::Cell,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use obs_kit_rs::report::ReportConfig;
use reqwest::{Client, Response, header};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::mpsc::Receiver;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    ClientConfig, ClientStats, Envelope, SpanBatch,
    retry::{RetryAction, classify_http_status, compute_backoff_ms, parse_retry_after_ms},
    ring::BoundedRing,
    wire::generate_event_id,
};

thread_local! {
    static IN_EXPORT: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn is_in_export() -> bool {
    IN_EXPORT.try_with(Cell::get).unwrap_or_default()
}

struct ExportGuard(bool);

impl ExportGuard {
    fn enter() -> Self {
        Self(IN_EXPORT.with(|flag| flag.replace(true)))
    }
}

impl Drop for ExportGuard {
    fn drop(&mut self) {
        IN_EXPORT.with(|flag| flag.set(self.0));
    }
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("collector endpoint requires HTTPS or explicitly enabled loopback HTTP")]
    InvalidEndpoint,
    #[error("queue capacity must be in 16..=16384")]
    InvalidQueueCapacity,
    #[error("service and optional release must be 1 to 64 bytes")]
    InvalidServiceMetadata,
    #[error("unsupported reporting driver")]
    UnsupportedDriver,
    #[error("TraceLoom reporting requires an ingest key")]
    MissingIngestKey,
    #[error("invalid TraceLoom ingest key")]
    InvalidIngestKey,
    #[error("could not start the TraceLoom exporter")]
    ExporterStartup,
}

// The ring and retry loop only ever hold scrubbed JSON.
struct Item {
    kind: ReceiptKind,
    body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum ReceiptKind {
    Envelope,
    Spans,
}

#[derive(Default)]
struct Completion {
    settled: u64,
    stopped: bool,
}

struct Shared {
    ring: BoundedRing<Option<Item>>,
    closing: AtomicBool,
    completion: Mutex<Completion>,
    changed: Condvar,
    sent: AtomicU64,
    deduplicated: AtomicU64,
    dropped_permanent_4xx: AtomicU64,
    dropped_transport_failed: AtomicU64,
    dropped_reentrant: AtomicU64,
}

pub struct TraceLoomClient {
    shared: Arc<Shared>,
    service: String,
    release_sha: Option<String>,
    id_prefix: u64,
    next_id: AtomicU64,
}

impl TraceLoomClient {
    /// Disabled reporting creates neither a queue nor an exporter thread.
    pub fn from_report_config(
        cfg: Option<&ReportConfig>,
        default_service: &str,
    ) -> Result<Option<Arc<Self>>, ClientError> {
        let Some(cfg) = cfg else {
            return Ok(None);
        };
        ClientConfig::from_report_config(cfg, default_service)?
            .map(Self::new)
            .transpose()
    }

    fn with_queue(config: &ClientConfig) -> (Arc<Self>, Receiver<Option<Item>>) {
        let (ring, receiver) = BoundedRing::new(config.queue_capacity);
        let shared = Arc::new(Shared {
            ring,
            closing: AtomicBool::new(false),
            completion: Mutex::default(),
            changed: Condvar::new(),
            sent: AtomicU64::new(0),
            deduplicated: AtomicU64::new(0),
            dropped_permanent_4xx: AtomicU64::new(0),
            dropped_transport_failed: AtomicU64::new(0),
            dropped_reentrant: AtomicU64::new(0),
        });
        let seed = u128::from_str_radix(&generate_event_id(), 16).unwrap_or_default();
        let client = Arc::new(Self {
            shared,
            service: config.service.clone(),
            release_sha: config.release_sha.clone(),
            id_prefix: (seed >> 64) as u64 ^ seed as u64,
            // Capture needs only an atomic counter after the client is initialized.
            next_id: AtomicU64::new(0),
        });
        (client, receiver)
    }

    pub fn new(config: ClientConfig) -> Result<Arc<Self>, ClientError> {
        config.validate()?;
        let (client, receiver) = Self::with_queue(&config);
        let shared = Arc::clone(&client.shared);
        let (ready, started) = mpsc::sync_channel(1);
        let _worker = thread::Builder::new()
            .name("traceloom-export".to_owned())
            .spawn(move || {
                let _guard = ExportGuard::enter();
                let startup = (|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| ClientError::ExporterStartup)?;
                    let exporter = Exporter::new(config)?;
                    Ok((runtime, exporter))
                })();
                match startup {
                    Ok((runtime, exporter)) => {
                        if ready.send(Ok(())).is_ok() {
                            runtime.block_on(exporter.run(&shared, receiver));
                        }
                    }
                    Err(error) => drop(ready.send(Err(error))),
                }
            })
            .map_err(|_| ClientError::ExporterStartup)?;
        started.recv().map_err(|_| ClientError::ExporterStartup)??;
        Ok(client)
    }

    /// Returns the assigned ID even when the queue refuses the envelope.
    pub fn capture_error(&self, error_type: impl AsRef<str>, message: impl AsRef<str>) -> String {
        let envelope = self.error_envelope(error_type.as_ref(), message.as_ref());
        let id = envelope.event_id.clone();
        self.capture_envelope(envelope);
        id
    }

    pub fn capture_envelope(&self, mut env: Envelope) -> bool {
        if self.shared.closing.load(Ordering::Acquire) || !env.fits_queue() {
            return false;
        }
        if env.event_id.is_empty() {
            env.event_id = self.event_id();
        }
        self.enqueue(ReceiptKind::Envelope, env.into_json())
    }

    pub fn capture_spans(&self, batch: SpanBatch) -> bool {
        if self.shared.closing.load(Ordering::Acquire) || !batch.fits_queue() {
            return false;
        }
        self.enqueue(ReceiptKind::Spans, batch.into_json())
    }

    fn enqueue(&self, kind: ReceiptKind, encoded: serde_json::Result<Vec<u8>>) -> bool {
        encoded.is_ok_and(|body| self.shared.ring.try_push(Some(Item { kind, body })))
    }

    pub(crate) fn service(&self) -> &str {
        &self.service
    }

    #[must_use]
    pub fn stats(&self) -> ClientStats {
        ClientStats {
            enqueued: self.shared.ring.enqueued.load(Ordering::Acquire),
            sent: self.shared.sent.load(Ordering::Relaxed),
            deduplicated: self.shared.deduplicated.load(Ordering::Relaxed),
            dropped_queue_full: self.shared.ring.dropped_queue_full.load(Ordering::Relaxed),
            dropped_permanent_4xx: self.shared.dropped_permanent_4xx.load(Ordering::Relaxed),
            dropped_transport_failed: self.shared.dropped_transport_failed.load(Ordering::Relaxed),
            dropped_reentrant: self.shared.dropped_reentrant.load(Ordering::Relaxed),
        }
    }

    /// Waits until all outstanding work has settled, including in-flight attempts.
    #[must_use]
    pub fn flush(&self, timeout: Duration) -> bool {
        self.wait(timeout, |completion| {
            completion.settled == self.shared.ring.enqueued.load(Ordering::Acquire)
        })
    }

    /// Stops accepting work and waits for the exporter to finish draining.
    #[must_use]
    pub fn shutdown(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        self.close();
        self.wait(timeout.saturating_sub(start.elapsed()), |completion| {
            completion.stopped
        })
    }

    pub(crate) fn error_envelope(&self, error_type: &str, message: &str) -> Envelope {
        let error_type = if error_type.is_empty() {
            "Error"
        } else {
            bounded_text(error_type)
        };
        let mut envelope = Envelope::new(&self.service, error_type, bounded_text(message));
        envelope.event_id = self.event_id();
        envelope.release_sha.clone_from(&self.release_sha);
        envelope
    }

    pub(crate) fn drop_reentrant(&self) {
        self.shared
            .dropped_reentrant
            .fetch_add(1, Ordering::Relaxed);
    }

    fn event_id(&self) -> String {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("{:016x}{seq:016x}", self.id_prefix)
    }

    fn close(&self) {
        if !self.shared.closing.swap(true, Ordering::AcqRel) {
            self.shared.ring.wake(None);
        }
    }

    fn wait(&self, timeout: Duration, done: impl Fn(&Completion) -> bool) -> bool {
        let start = Instant::now();
        let Ok(completion) = self.shared.completion.lock() else {
            return false;
        };
        self.shared
            .changed
            .wait_timeout_while(
                completion,
                timeout.saturating_sub(start.elapsed()),
                |completion| !done(completion),
            )
            .is_ok_and(|(completion, result)| !result.timed_out() || done(&completion))
    }
}

impl Drop for TraceLoomClient {
    fn drop(&mut self) {
        self.close();
    }
}

// Refuse oversized text as a whole so truncation cannot split a credential.
pub(crate) fn bounded_text(text: &str) -> &str {
    if text.len() <= 65_536 {
        text
    } else {
        "[REDACTED_OVERSIZED]"
    }
}

struct Exporter {
    http: Client,
    envelope_url: Url,
    spans_url: Url,
    auth: header::HeaderValue,
    max_retries: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
}

impl Exporter {
    fn new(config: ClientConfig) -> Result<Self, ClientError> {
        let secret = config.ingest_key.expose_secret();
        if secret.is_empty() {
            return Err(ClientError::InvalidIngestKey);
        }
        let bearer = Zeroizing::new(format!("Bearer {}", secret.as_str()));
        let mut auth = header::HeaderValue::from_bytes(bearer.as_bytes())
            .map_err(|_| ClientError::InvalidIngestKey)?;
        auth.set_sensitive(true);
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_millis(config.request_timeout_ms));
        if config.endpoint.scheme() == "http" && config.endpoint.host_str() == Some("localhost") {
            builder = builder.resolve_to_addrs(
                "localhost",
                &[
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
                ],
            );
        }
        Ok(Self {
            http: builder.build().map_err(|_| ClientError::ExporterStartup)?,
            envelope_url: config
                .endpoint
                .join("/v1/ingest/envelope")
                .map_err(|_| ClientError::InvalidEndpoint)?,
            spans_url: config
                .endpoint
                .join("/v1/ingest/spans")
                .map_err(|_| ClientError::InvalidEndpoint)?,
            auth,
            max_retries: config.max_retries,
            base_backoff_ms: config.base_backoff_ms,
            max_backoff_ms: config.max_backoff_ms,
        })
    }

    async fn run(self, shared: &Shared, mut receiver: Receiver<Option<Item>>) {
        loop {
            if shared.closing.load(Ordering::Acquire) {
                receiver.close();
            }
            let Some(entry) = receiver.recv().await else {
                break;
            };
            if let Some(item) = entry {
                self.send(shared, item).await;
                if let Ok(mut completion) = shared.completion.lock() {
                    completion.settled = completion.settled.wrapping_add(1);
                    shared.changed.notify_all();
                }
            }
        }
        if let Ok(mut completion) = shared.completion.lock() {
            completion.stopped = true;
            shared.changed.notify_all();
        }
    }

    async fn send(&self, shared: &Shared, item: Item) {
        let Item { kind, body } = item;
        let url = match kind {
            ReceiptKind::Envelope => &self.envelope_url,
            ReceiptKind::Spans => &self.spans_url,
        };
        for attempt in 0..=self.max_retries {
            let mut retry_after = None;
            if let Ok(response) = self
                .http
                .post(url.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, self.auth.clone())
                .body(body.clone())
                .send()
                .await
            {
                let status = response.status().as_u16();
                match classify_http_status(status) {
                    RetryAction::Accept => {
                        if status == 202 {
                            let count = deduplicated(response, kind).await;
                            shared.deduplicated.fetch_add(count, Ordering::Relaxed);
                        }
                        shared.sent.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    RetryAction::DropPermanent4xx => {
                        shared.dropped_permanent_4xx.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    RetryAction::Retry => {
                        let header = response
                            .headers()
                            .get(header::RETRY_AFTER)
                            .and_then(|value| value.to_str().ok());
                        retry_after = parse_retry_after_ms(header, self.max_backoff_ms);
                    }
                }
            }
            if attempt == self.max_retries {
                break;
            }
            let mut jitter = [128];
            if getrandom::fill(&mut jitter).is_err() {
                jitter = [128];
            }
            let delay = compute_backoff_ms(
                attempt,
                self.base_backoff_ms,
                self.max_backoff_ms,
                retry_after,
                jitter[0],
            );
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        shared
            .dropped_transport_failed
            .fetch_add(1, Ordering::Relaxed);
    }
}

async fn deduplicated(mut response: Response, kind: ReceiptKind) -> u64 {
    #[derive(Deserialize)]
    struct EventReceipt {
        deduplicated: bool,
    }
    #[derive(Deserialize)]
    struct SpanReceipt {
        #[serde(rename = "accepted")]
        _accepted: u64,
        deduplicated: u64,
    }

    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= 4096 - body.len() => body.extend_from_slice(&chunk),
            Ok(None) => break,
            _ => return 0,
        }
    }
    match kind {
        ReceiptKind::Envelope => serde_json::from_slice::<EventReceipt>(&body)
            .map_or(0, |receipt| u64::from(receipt.deduplicated)),
        ReceiptKind::Spans => {
            serde_json::from_slice::<SpanReceipt>(&body).map_or(0, |receipt| receipt.deduplicated)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SpanLayerConfig, SpanRecord, TraceLoomLayer, TraceLoomSpanLayer};
    use obs_kit_rs::report::{Reporter, SafeError, SafeSpan};
    use tracing_subscriber::prelude::*;

    #[test]
    fn ring_contains_only_redacted_bytes_without_an_exporter()
    -> Result<(), Box<dyn std::error::Error>> {
        let config = ClientConfig::new(
            Url::parse("https://collector.example.test")?,
            Zeroizing::new("unused".to_owned()).into(),
            "test",
        );
        let (client, mut queue) = TraceLoomClient::with_queue(&config);
        let key = format!("tlk_{:016x}.{}", 17, "A".repeat(43));
        let mut env = Envelope::new("test", "Example", format!("{key} user@example.test"));
        env.tags
            .insert("OBS_KEY_FILE".into(), "private-path".into());
        assert!(client.capture_envelope(env));
        let span = SpanRecord {
            trace_id: format!("{:032x}", 1),
            span_id: format!("{:016x}", 2),
            parent_span_id: None,
            name: key.clone(),
            start_ns: 1,
            end_ns: 2,
            status: "ok".into(),
            attributes: [("ingestKey".into(), "private-value".into())].into(),
        };
        assert!(client.capture_spans(SpanBatch::new("test", vec![span])));
        for _ in 0..2 {
            let item = queue.try_recv()?.ok_or("unexpected wake")?;
            let raw = std::str::from_utf8(&item.body)?;
            assert!(!raw.contains(&key) && !raw.contains("user@example.test"));
            assert!(!raw.contains("private-"));
            let body: serde_json::Value = serde_json::from_slice(&item.body)?;
            match item.kind {
                ReceiptKind::Envelope => assert_eq!(body["tags"]["OBS_KEY_FILE"], "[REDACTED]"),
                ReceiptKind::Spans => {
                    assert_eq!(body["spans"][0]["attributes"]["ingestKey"], "[REDACTED]")
                }
            }
        }
        Ok(())
    }

    #[test]
    fn tracing_layer_skips_exporter_errors() -> Result<(), Box<dyn std::error::Error>> {
        let config = ClientConfig::new(
            Url::parse("https://collector.example.test")?,
            Zeroizing::new("test-key".to_owned()).into(),
            "test",
        );
        let client = TraceLoomClient::new(config)?;
        let subscriber = tracing_subscriber::registry()
            .with(TraceLoomLayer::new(Arc::clone(&client)))
            .with(TraceLoomSpanLayer::from_client(
                Arc::clone(&client),
                SpanLayerConfig::default().with_ok_sample_rate(1.0),
            ));
        let span =
            SafeSpan::try_from_ids(&format!("{:032x}", 1), &format!("{:016x}", 2), "send", 1, 2)?;
        tracing::subscriber::with_default(subscriber, || {
            let _guard = ExportGuard::enter();
            assert!(is_in_export());
            assert!(!client.try_error(SafeError::new("Error", "export")));
            assert!(!client.try_spans(&[span]));
            let _span = tracing::info_span!("export").entered();
            tracing::error!("simulated error while exporting");
        });
        assert!(!is_in_export());
        assert_eq!(client.stats().enqueued, 0);
        assert_eq!(client.stats().dropped_reentrant, 2);
        assert!(client.shutdown(Duration::from_secs(1)));
        Ok(())
    }
}
