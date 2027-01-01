//! Validated ingest, product-scoped grouping, issue transitions and query parsing.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

extern crate alloc;

pub mod envelope;
pub mod error;
pub mod fingerprint;
pub mod fsm;
pub mod keys;
pub mod query;
pub mod rbac;
pub mod sanitize;
pub mod scope;
pub mod webhook;

pub use envelope::{SanitizedEnvelope, SanitizedSpanBatch};
pub use error::CoreError;
pub use scope::{AuthorizedIngestScope, AuthorizedProductScope};
