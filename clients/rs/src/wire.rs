//! Native JSON ingest payloads.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    io,
    sync::LazyLock,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use obs_kit_rs::{
    problem::{ProblemBuilder, ProblemDetails},
    redact::{REDACTED_MARKER, is_sensitive_key},
    report::{SafeFrame, sanitize_report_text},
    trace::{RequestId, SpanId, TraceId},
};
use serde::{Serialize, ser::Error as _};

use crate::config::ingest_key_shape;

pub const ENVELOPE_SCHEMA: &str = "traceloom-envelope/v1";
pub const SPANS_SCHEMA: &str = "traceloom-spans/v1";
pub(crate) const MESSAGE_LIMIT: usize = 2048;
const ENVELOPE_LIMIT: usize = 256 * 1024;
const DEBUG_META_LIMIT: usize = 4096;
const SPANS_LIMIT: usize = 512 * 1024;
pub(crate) const MAX_SPANS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

#[derive(Clone, Debug, Serialize)]
pub struct Frame {
    pub module: String,
    pub function: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<u32>,
    pub in_app: bool,
}

impl From<&SafeFrame> for Frame {
    fn from(frame: &SafeFrame) -> Self {
        Self {
            module: frame.module().to_owned(),
            function: frame.function().to_owned(),
            path: frame.path().to_owned(),
            line: frame.line(),
            col: frame.col(),
            in_app: frame.in_app(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Breadcrumb {
    pub timestamp_ns: u64,
    pub category: String,
    pub message: String,
    pub level: Level,
}

pub type DebugMeta = BTreeMap<String, String>;

#[derive(Clone, Debug, Serialize)]
pub struct Envelope {
    pub schema: String,
    pub event_id: String,
    pub timestamp_ns: u64,
    pub service: String,
    pub error_type: String,
    pub message: String,
    pub level: Level,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<ProblemDetails>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<Frame>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub breadcrumbs: Vec<Breadcrumb>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fingerprint_hint: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_meta: Option<DebugMeta>,
}

impl Envelope {
    /// An empty event ID is assigned once when this envelope is captured.
    #[must_use]
    pub fn new(
        service: impl Into<String>,
        error_type: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            schema: ENVELOPE_SCHEMA.to_owned(),
            event_id: String::new(),
            timestamp_ns: timestamp_ns(),
            service: service.into(),
            error_type: error_type.into(),
            message: message.into(),
            level: Level::Error,
            release_sha: None,
            trace_id: None,
            span_id: None,
            problem: None,
            frames: Vec::new(),
            breadcrumbs: Vec::new(),
            tags: BTreeMap::new(),
            fingerprint_hint: Vec::new(),
            debug_meta: None,
        }
    }

    pub(crate) fn fits_queue(&self) -> bool {
        let meta = if let Some(map) = &self.debug_meta {
            if map.len() > 16
                || map.iter().any(|(k, v)| {
                    k.len() > DEBUG_META_LIMIT || v.len() > DEBUG_META_LIMIT || k.trim().is_empty()
                })
            {
                return false;
            }
            map_bytes(map)
        } else {
            0
        };
        self.schema == ENVELOPE_SCHEMA
            && safe_event_id(&self.event_id)
            && self
                .trace_id
                .as_deref()
                .is_none_or(|id| TraceId::parse(id).is_ok())
            && self
                .span_id
                .as_deref()
                .is_none_or(|id| SpanId::parse(id).is_ok())
            && self.frames.len() <= 64
            && self.breadcrumbs.len() <= 32
            && self.tags.len() <= 32
            && self.fingerprint_hint.len() <= 4
            && [
                self.schema.capacity(),
                self.event_id.capacity(),
                self.service.capacity(),
                self.error_type.capacity(),
                self.message.capacity(),
                self.release_sha.as_ref().map_or(0, String::capacity),
                self.trace_id.as_ref().map_or(0, String::capacity),
                self.span_id.as_ref().map_or(0, String::capacity),
                self.frames.capacity().saturating_mul(size_of::<Frame>()),
                self.breadcrumbs
                    .capacity()
                    .saturating_mul(size_of::<Breadcrumb>()),
                strings_bytes(&self.fingerprint_hint),
                map_bytes(&self.tags),
                meta,
            ]
            .into_iter()
            .chain(self.frames.iter().flat_map(|frame| {
                [&frame.module, &frame.function, &frame.path].map(String::capacity)
            }))
            .chain(
                self.breadcrumbs
                    .iter()
                    .flat_map(|crumb| [&crumb.category, &crumb.message].map(String::capacity)),
            )
            .fold(0, usize::saturating_add)
                <= ENVELOPE_LIMIT
    }

    pub(crate) fn into_json(mut self) -> serde_json::Result<Vec<u8>> {
        if let Some(map) = &self.debug_meta {
            encode(map, DEBUG_META_LIMIT)?;
        }
        scrub(&mut self.service, 64, true);
        scrub(&mut self.error_type, 128, true);
        scrub(&mut self.message, MESSAGE_LIMIT, false);
        if let Some(release) = &mut self.release_sha {
            scrub(release, 64, true);
        }
        self.problem = self.problem.as_ref().map(collector_problem).transpose()?;
        for frame in &mut self.frames {
            // SafeFrame also reduces Unix and Windows home prefixes before truncation.
            *frame = Frame::from(&SafeFrame::new(
                scrub_ingest_keys(&frame.module),
                scrub_ingest_keys(&frame.function),
                scrub_ingest_keys(&frame.path),
                frame.line,
                frame.col,
                frame.in_app,
            ));
        }
        for crumb in &mut self.breadcrumbs {
            scrub(&mut crumb.category, 256, true);
            scrub(&mut crumb.message, MESSAGE_LIMIT, false);
        }
        scrub_map(&mut self.tags, MESSAGE_LIMIT);
        for hint in &mut self.fingerprint_hint {
            scrub(hint, 64, true);
        }
        if let Some(map) = &mut self.debug_meta {
            let count = map.len();
            scrub_map(map, DEBUG_META_LIMIT);
            if map.len() != count || map.contains_key("") {
                return Err(serde::ser::Error::custom("invalid debug metadata key"));
            }
            // Redaction can expand values. Check the actual wire representation too.
            encode(map, DEBUG_META_LIMIT)?;
        }
        let body = encode(&self, ENVELOPE_LIMIT)?;
        // Refuse any remaining credential embedded in an identifier.
        if self.problem.is_some() && body.windows(64).any(ingest_key_shape) {
            return Err(serde::ser::Error::custom("invalid problem metadata"));
        }
        Ok(body)
    }
}

// The collector uses the default type registry and requires exactly seven fields.
fn collector_problem(p: &ProblemDetails) -> serde_json::Result<ProblemDetails> {
    let id = p.request_id().as_str();
    let safe_req_id =
        if sanitize_report_text(id, 128, true) == id && !ingest_key_shape(id.as_bytes()) {
            p.request_id().clone()
        } else {
            RequestId::parse("REDACTED").map_err(serde_json::Error::custom)?
        };
    let builder = ProblemBuilder::new(p.status(), p.code().clone(), p.trace_id(), safe_req_id);
    if p.status().is_server_error() {
        return Ok(builder.build());
    }
    let title = sanitize_report_text(&scrub_ingest_keys(p.title()), 256, true);
    let detail = sanitize_report_text(&scrub_ingest_keys(p.detail()), 1024, true);
    Ok(builder.title(&title).detail(&detail).build())
}

#[derive(Clone, Debug, Serialize)]
pub struct SpanRecord {
    pub trace_id: String,
    pub span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub status: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SpanBatch {
    pub schema: String,
    pub service: String,
    pub spans: Vec<SpanRecord>,
}

impl SpanBatch {
    #[must_use]
    pub fn new(service: impl Into<String>, spans: Vec<SpanRecord>) -> Self {
        Self {
            schema: SPANS_SCHEMA.to_owned(),
            service: service.into(),
            spans,
        }
    }

    pub(crate) fn fits_queue(&self) -> bool {
        self.schema == SPANS_SCHEMA
            && (1..=MAX_SPANS).contains(&self.spans.len())
            && self.spans.iter().all(|span| {
                span.attributes.len() <= 32
                    && span.start_ns <= span.end_ns
                    && TraceId::parse(&span.trace_id).is_ok()
                    && SpanId::parse(&span.span_id).is_ok()
                    && span
                        .parent_span_id
                        .as_deref()
                        .is_none_or(|id| SpanId::parse(id).is_ok())
            })
            && [
                self.schema.capacity(),
                self.service.capacity(),
                self.spans
                    .capacity()
                    .saturating_mul(size_of::<SpanRecord>()),
            ]
            .into_iter()
            .chain(self.spans.iter().flat_map(|span| {
                [
                    span.trace_id.capacity(),
                    span.span_id.capacity(),
                    span.parent_span_id.as_ref().map_or(0, String::capacity),
                    span.name.capacity(),
                    span.status.capacity(),
                    map_bytes(&span.attributes),
                ]
            }))
            .fold(0, usize::saturating_add)
                <= SPANS_LIMIT
    }

    pub(crate) fn into_json(mut self) -> serde_json::Result<Vec<u8>> {
        scrub(&mut self.service, 64, true);
        for span in &mut self.spans {
            scrub(&mut span.name, 256, true);
            scrub(&mut span.status, 64, true);
            scrub_map(&mut span.attributes, MESSAGE_LIMIT);
        }
        encode(&self, SPANS_LIMIT)
    }
}

fn strings_bytes(values: &Vec<String>) -> usize {
    values.iter().map(String::capacity).fold(
        values.capacity().saturating_mul(size_of::<String>()),
        usize::saturating_add,
    )
}

fn map_bytes(map: &BTreeMap<String, String>) -> usize {
    map.iter()
        .flat_map(|(key, value)| [key.capacity(), value.capacity()])
        .fold(0, usize::saturating_add)
}

fn safe_event_id(id: &str) -> bool {
    id.len() <= 64
        && !ingest_key_shape(id.as_bytes())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn timestamp_ns() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    nanos.min(u128::from(u64::MAX)) as u64
}

#[must_use]
pub fn generate_event_id() -> String {
    static FALLBACK: AtomicU64 = AtomicU64::new(0);
    let mut bytes = [0; 16];
    if getrandom::fill(&mut bytes).is_ok() {
        return format!("{:032x}", u128::from_be_bytes(bytes));
    }
    let sequence = FALLBACK.fetch_add(1, Ordering::Relaxed);
    format!(
        "{:016x}{sequence:016x}",
        timestamp_ns() ^ u64::from(std::process::id())
    )
}

fn scrub_ingest_keys(value: &str) -> Cow<'_, str> {
    if value.len() > 65_536 {
        // Leave oversized input to obs-kit's constant-time refusal.
        return Cow::Borrowed(value);
    }
    let mut clean = String::new();
    let mut rest = value;
    for (idx, _) in value.match_indices("tlk_") {
        let prefix = value.len() - rest.len();
        if idx < prefix {
            continue;
        }
        let tail = &value[idx..];
        let Some(token) = tail.as_bytes().get(..64) else {
            break;
        };
        if ingest_key_shape(token) {
            clean.push_str(&value[prefix..idx]);
            clean.push_str(REDACTED_MARKER);
            rest = &tail[64..];
        }
    }
    if clean.is_empty() {
        return Cow::Borrowed(value);
    }
    clean.push_str(rest);
    Cow::Owned(clean)
}

fn scrub(value: &mut String, limit: usize, single_line: bool) {
    *value = sanitize_report_text(&scrub_ingest_keys(value), limit, single_line);
}

fn scrub_map(map: &mut BTreeMap<String, String>, limit: usize) {
    static EXTRA_KEYS: LazyLock<[String; 3]> =
        LazyLock::new(|| ["OBS_KEY", "OBS_KEY_FILE", "ingestKey"].map(str::to_owned));
    for (mut key, mut value) in std::mem::take(map) {
        let sensitive = key.len() > 65_536 || is_sensitive_key(&key, EXTRA_KEYS.as_slice());
        scrub(&mut key, 256, true);
        if sensitive || is_sensitive_key(&key, EXTRA_KEYS.as_slice()) {
            value = REDACTED_MARKER.to_owned();
        } else {
            scrub(&mut value, limit, true);
        }
        map.insert(key, value);
    }
}

fn encode(payload: &impl Serialize, limit: usize) -> serde_json::Result<Vec<u8>> {
    struct Body {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl io::Write for Body {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit - self.bytes.len() {
                return Err(io::Error::other("TraceLoom payload exceeds its byte limit"));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut body = Body {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut body, payload)?;
    Ok(body.bytes)
}
