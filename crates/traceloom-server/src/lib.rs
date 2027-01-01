//! TraceLoom collector with independent SealLink and write-only ingest perimeters.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod admission;
mod api;
pub mod config;
pub mod http_guard;
mod ingest;
pub mod rbac;
mod router;
mod webhook;
pub mod webui;

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::extract::FromRef;
use seallink_sdk::{AuthSdk, RbacAdmin, RoleRegistry, SsoState, SystemClock};
use tokio::sync::Semaphore;
use traceloom_core::rbac::PRODUCT_DOMAIN_CAPABILITIES;
use traceloom_store::Store;

use admission::Admission;
pub use config::{ServerConfig, StartupError};
pub use http_guard::guarded_listener;
pub use router::router;
pub use webhook::WebhookWorker;

#[derive(Clone)]
pub struct AppState {
    store: Store,
    sso: SsoState,
    roles: Arc<RoleRegistry>,
    product_domain_mask: u64,
    sso_store: Arc<seallink_sdk::Store>,
    overview_permits: Arc<Semaphore>,
    overview_timeout: Duration,
    now_ns: Arc<dyn Fn() -> u64 + Send + Sync>,
    admission: Arc<Admission>,
    loopback: bool,
    allowed_hosts: Arc<[String]>,
    expected_scheme: &'static str,
    allow_loopback_webhook_http: bool,
}

impl FromRef<AppState> for SsoState {
    fn from_ref(state: &AppState) -> Self {
        state.sso.clone()
    }
}

impl AppState {
    pub async fn open(config: &ServerConfig) -> Result<Self, StartupError> {
        let (cfg, resolver) = config.identity_provider()?;
        let mut store_config = config.store_config()?;
        let admission = Arc::new(Admission::new(
            config.rate_events_per_sec,
            config.rate_bytes_per_sec,
        )?);
        let sso_store = Arc::new(config.auth_store(&store_config.data_dir).await?);
        let roles = Arc::new(
            RoleRegistry::new_with_store(rbac::traceloom_catalog(), Arc::clone(&sso_store)).await?,
        );
        let sdk = Arc::new(
            AuthSdk::new(cfg, resolver, Arc::clone(&sso_store), Arc::new(SystemClock))?
                .with_role_registry(Arc::clone(&roles)),
        );
        let admin = Arc::new(RbacAdmin::new(Arc::clone(&sdk), Arc::clone(&roles)));
        let sdk_for_clock = Arc::clone(&sdk);
        store_config.clock = Some(Arc::new(move || sdk_for_clock.now()));
        Ok(Self {
            store: Store::open(store_config).await?,
            sso: SsoState::new(sdk, admin),
            product_domain_mask: roles.catalog().cap_mask(PRODUCT_DOMAIN_CAPABILITIES),
            roles,
            sso_store,
            overview_permits: Arc::new(Semaphore::new(1)),
            overview_timeout: Duration::from_secs(5),
            now_ns: Arc::new(|| {
                let ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                ns.min(u128::from(u64::MAX)) as u64
            }),
            admission,
            loopback: config.listen.ip().is_loopback(),
            allowed_hosts: config.allowed_hosts.clone().into(),
            expected_scheme: if config.allow_insecure_cookies {
                "http"
            } else {
                "https"
            },
            allow_loopback_webhook_http: config.allow_loopback_webhook_http,
        })
    }

    #[must_use]
    pub fn with_clock_ns(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.now_ns = Arc::new(clock);
        self
    }

    #[must_use]
    pub fn with_overview_timeout(mut self, timeout: Duration) -> Self {
        self.overview_timeout = timeout;
        self
    }

    #[must_use]
    pub fn overview_permits_available(&self) -> usize {
        self.overview_permits.available_permits()
    }

    #[must_use]
    pub fn start_webhook_worker(&self) -> WebhookWorker {
        let sdk = self.sso.sdk.clone();
        WebhookWorker::start(
            self.store.clone(),
            Arc::new(move || sdk.now()),
            self.allow_loopback_webhook_http,
        )
    }

    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }
}
