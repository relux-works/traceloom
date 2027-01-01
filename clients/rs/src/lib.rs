//! Thin non-blocking Rust client adapter for TraceLoom.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod client;
mod config;
mod layer;
mod panic_hook;
mod report;
pub mod retry;
mod ring;
mod span_layer;
pub mod wire;

pub use client::{ClientError, TraceLoomClient};
pub use config::{ClientConfig, FLEET_PILOT_QUEUE_CAPACITY};
pub use layer::TraceLoomLayer;
pub use panic_hook::install_panic_hook;
pub use retry::{RetryAction, classify_http_status, compute_backoff_ms, parse_retry_after_ms};
pub use ring::{ClientStats, simulate_ring_enqueue};
pub use span_layer::{SpanLayerConfig, TraceLoomSpanLayer};
pub use wire::{Breadcrumb, Envelope, Frame, Level, SpanBatch, SpanRecord, generate_event_id};
