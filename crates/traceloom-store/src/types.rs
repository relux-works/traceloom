use serde::Serialize;
use traceloom_core::{
    envelope::Span,
    fsm::{IssueRecord, IssueState},
    keys::KeyState,
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize)]
pub struct ProductRecord {
    pub product_id: String,
    pub display_name: String,
    pub created_at: i64,
    pub archived: bool,
}

pub const MAX_OVERVIEW_PRODUCTS: usize = 256;

#[derive(Debug, Serialize)]
pub struct OverviewResponse {
    pub window_hours: u8,
    pub generated_at_ns: u64,
    pub env: Option<String>,
    pub total_authorized: u64,
    pub truncated: bool,
    pub fleet_totals: FleetTotals,
    pub products: Vec<OverviewProduct>,
}

#[derive(Debug, Default, Serialize)]
pub struct FleetTotals {
    pub authorized_products: u64,
    pub attention_count: u64,
    pub regressed_issues: u64,
    pub open_issues: u64,
    pub events_24h: u64,
}

#[derive(Debug, Serialize)]
pub struct OverviewProduct {
    pub product_id: String,
    pub display_name: String,
    pub open_count: u64,
    pub regressed_count: u64,
    pub triaged_count: u64,
    pub total_issues: u64,
    pub events_24h: u64,
    pub hourly_24h: [u64; 24],
    pub last_event_at: Option<String>,
    pub latest_release_sha: Option<String>,
    pub top_issue: Option<OverviewIssue>,
}

#[derive(Debug, Serialize)]
pub struct OverviewIssue {
    pub issue_id: String,
    pub state: IssueState,
    pub env: String,
    pub error_type: String,
    pub service: String,
    pub occurrence_count: u64,
    pub last_release_sha: Option<String>,
}

/// Only for the ingest verifier. Deliberately neither Debug nor Serialize.
pub struct StoredIngestKey {
    pub product_id: String,
    pub env: String,
    pub secret_sha256: [u8; 32],
    pub state: KeyState,
    pub drain_until: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct IngestKeyMetadata {
    pub key_id: String,
    pub product_id: String,
    pub env: String,
    pub label: String,
    pub state: KeyState,
    pub created_at: i64,
    pub drain_until: Option<i64>,
    pub revoked_at: Option<i64>,
}

pub struct CreatedKeyRecord {
    pub metadata: IngestKeyMetadata,
    pub plaintext_key: Zeroizing<String>,
}

pub struct RotatedKeyRecord {
    pub old_key: IngestKeyMetadata,
    pub new_key: IngestKeyMetadata,
    pub plaintext_key: Zeroizing<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IngestEventReceipt {
    pub deduplicated: bool,
    pub server_seq: u64,
    pub issue_id: String,
    pub issue_state: IssueState,
    pub issue_version: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct IngestSpansReceipt {
    pub accepted: u64,
    pub deduplicated: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct IssueSummary {
    pub issue_id: String,
    pub env: String,
    pub fingerprint: String,
    pub service: String,
    pub error_type: String,
    pub message: String,
    #[serde(flatten)]
    pub record: IssueRecord,
}

impl std::ops::Deref for IssueSummary {
    type Target = IssueRecord;
    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct EventRecord {
    pub server_seq: u64,
    pub issue_id: String,
    pub env: String,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct SpanRecord {
    pub env: String,
    pub service: String,
    #[serde(flatten)]
    pub span: Span,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatsSummary {
    pub issues: u64,
    pub events: u64,
    pub spans: u64,
    pub occurrences: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum QueryResponseData {
    Issues(Vec<IssueSummary>),
    Detail(Box<IssueSummary>),
    Events(Vec<EventRecord>),
    Trace(Vec<SpanRecord>),
    Regressions(Vec<IssueSummary>),
    Stats(StatsSummary),
}

#[derive(Clone, Debug, Serialize)]
pub struct GrepHit {
    pub server_seq: u64,
    pub event_id: String,
    pub issue_id: String,
    pub env: String,
    pub service: String,
    pub level: String,
    pub error_type: String,
    pub message: String,
    pub release_sha: Option<String>,
    pub trace_id: Option<String>,
    pub timestamp_ns: u64,
}

// URLs may contain sensitive path components. Keep them out of Debug output.
#[derive(Clone, Default, Serialize)]
pub struct WebhookConfigRecord {
    pub enabled: bool,
    pub url: String,
    pub cooldown_secs: u64,
    pub max_per_hour: u64,
    #[serde(skip)]
    pub updated_at: i64,
}

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookUpdate {
    pub enabled: bool,
    pub url: String,
    pub cooldown_secs: u64,
    pub max_per_hour: u64,
}

pub struct OutboxEntry {
    pub id: i64,
    pub product_id: String,
    pub notification_id: String,
    pub url: String,
    pub payload_json: String,
    pub attempts: u32,
    pub expires_at: i64,
}
