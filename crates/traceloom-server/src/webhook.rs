//! Single dispatcher for the persistent SQLite outbox.
use std::{error::Error, io, net::SocketAddr, sync::Arc, time::Duration};

use reqwest::{
    Client,
    dns::{Addrs, Name, Resolve, Resolving},
    header::CONTENT_TYPE,
};
use tokio::{
    sync::oneshot,
    task::{JoinError, JoinHandle},
    time::sleep,
};
use traceloom_core::webhook::{
    WebhookOutcome, classify_webhook_status, is_ip_allowed, validate_webhook_url,
};
use traceloom_store::{OutboxEntry, Store};

const TICK: Duration = Duration::from_millis(200);
const TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_LIMIT: usize = 4096;

#[derive(Debug, thiserror::Error)]
#[error("webhook destination refused")]
struct Refused;

struct SafeResolver {
    allow_loopback: bool,
}

fn checked_addresses(
    addresses: Vec<SocketAddr>,
    allow_loopback: bool,
    localhost: bool,
) -> io::Result<Addrs> {
    if addresses.is_empty()
        || addresses.iter().any(|addr| {
            !is_ip_allowed(addr.ip(), allow_loopback) || (localhost && !addr.ip().is_loopback())
        })
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, Refused));
    }
    // The connector consumes these exact addresses, with no second lookup.
    Ok(Box::new(addresses.into_iter()))
}

impl Resolve for SafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let host = name.as_str();
            let addresses = tokio::net::lookup_host((host, 0)).await?.collect();
            let localhost = host.eq_ignore_ascii_case("localhost");
            Ok(checked_addresses(addresses, allow_loopback, localhost)?)
        })
    }
}

fn refused(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if error.is::<Refused>()
            || error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .is_some_and(|e| e.is::<Refused>())
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

fn client(allow_loopback: bool) -> reqwest::Result<Client> {
    Client::builder()
        .dns_resolver(Arc::new(SafeResolver { allow_loopback }))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .connect_timeout(TIMEOUT)
        .timeout(TIMEOUT)
        .user_agent("traceloom-webhook/0.1")
        .build()
}

async fn deliver(client: &Client, entry: OutboxEntry, allow_loopback: bool) -> WebhookOutcome {
    let Ok(url) = validate_webhook_url(&entry.url, allow_loopback) else {
        return WebhookOutcome::Dropped;
    };
    let result = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .body(entry.payload_json)
        .send()
        .await;
    let mut response = match result {
        Ok(response) => response,
        Err(e) if refused(&e) || e.is_builder() => return WebhookOutcome::Dropped,
        Err(_) => return WebhookOutcome::Retry,
    };
    // The status settles the POST. Never buffer a response or replay a 2xx
    // because the receiver closed the body early.
    let outcome = classify_webhook_status(response.status().as_u16());
    if response
        .content_length()
        .is_some_and(|n| n > RESPONSE_LIMIT as u64)
    {
        return outcome;
    }
    let mut remaining = RESPONSE_LIMIT;
    while remaining > 0 {
        let Ok(Some(chunk)) = response.chunk().await else {
            break;
        };
        if chunk.len() >= remaining {
            break;
        }
        remaining -= chunk.len();
    }
    outcome
}

pub struct WebhookWorker {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl WebhookWorker {
    pub(crate) fn start(
        store: Store,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
        allow_loopback: bool,
    ) -> Self {
        let (stop, rx) = oneshot::channel();
        let task = spawn_worker(store, clock, allow_loopback, rx);
        Self { stop, task }
    }

    pub async fn shutdown(self) -> Result<(), JoinError> {
        let _ = self.stop.send(());
        self.task.await
    }
}

fn spawn_worker(
    store: Store,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    allow_loopback: bool,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let notify = store.outbox_notify();
        let mut http = None;
        // Drain immediately at startup and after each commit. Take just one
        // row at a time so no backlog sits in memory across network calls.
        while matches!(
            shutdown_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ) {
            if let Ok(mut due) = store.due_outbox(clock(), 1).await
                && let Some(entry) = due.pop()
            {
                // Leave the row unclaimed if the transport cannot start.
                if http.is_none() {
                    match client(allow_loopback) {
                        Ok(client) => http = Some(client),
                        Err(_) => tracing::error!("cannot initialize webhook transport"),
                    }
                }
                if let Some(client) = &http
                    && let Ok(Some(_gate)) = store.begin_outbox_delivery(&entry, clock()).await
                {
                    let id = entry.id;
                    let outcome = if entry.expires_at <= clock() {
                        WebhookOutcome::Dropped
                    } else {
                        deliver(client, entry, allow_loopback).await
                    };
                    // Admission pressure must retry the SQLite acknowledgement,
                    // never the network request that just completed.
                    while store.finish_outbox(id, outcome, clock()).await.is_err() {
                        tokio::select! {
                            _ = &mut shutdown_rx => return,
                            _ = sleep(TICK) => {}
                        }
                    }
                    continue;
                }
            }
            tokio::select! {
                _ = &mut shutdown_rx => break,
                _ = notify.notified() => {}
                _ = sleep(TICK) => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_rejects_the_entire_answer_set() -> Result<(), Box<dyn Error>> {
        let public: SocketAddr = "93.184.216.34:0".parse()?;
        let denied = "169.254.169.254:0".parse()?;
        for addresses in [vec![], vec![public, denied], vec![denied, public]] {
            let err = checked_addresses(addresses, false, false)
                .err()
                .ok_or("accepted")?;
            assert!(refused(&err));
        }
        assert!(checked_addresses(vec![public], true, true).is_err());
        assert!(!refused(&io::Error::from(io::ErrorKind::TimedOut)));
        let suite: serde_json::Value = serde_json::from_str(include_str!(
            "../../../vectors/conf-007-webhook-outbox.json"
        ))?;
        let cases = suite["ssrf_ip_cases"].as_array().ok_or("cases")?;
        assert_eq!(cases.len(), 14);
        for case in cases {
            let ip = case["ip"].as_str().ok_or("address")?.parse()?;
            let allow = case["allow_loopback"].as_bool().ok_or("flag")?;
            let result = checked_addresses(vec![SocketAddr::new(ip, 0)], allow, false);
            assert_eq!(result.is_ok(), case["expect_allow"]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn dns_refusal_survives_the_transport_error_chain() -> Result<(), Box<dyn Error>> {
        let result = client(false)?.post("https://localhost/").send().await;
        assert!(refused(&result.err().ok_or("unexpected connection")?));
        Ok(())
    }
}
