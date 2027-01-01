use crate::{
    CoreError::{self, ValidationFailed},
    sanitize::sanitize_text,
};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use obs_kit_rs::{
    problem::{ProblemBuilder, ProblemDetails},
    redact::{REDACTED_MARKER, is_sensitive_key},
    trace::{SpanId, TraceId},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, DeserializeSeed, Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, value::RawValue};

pub const MAX_ENVELOPE_BYTES: usize = 262_144;
pub const MAX_SPANS_BYTES: usize = 524_288;

pub fn validate_transport_headers(
    content_encoding: Option<&str>,
    content_type: Option<&str>,
) -> Result<(), CoreError> {
    let encoding = content_encoding.unwrap_or_default().trim();
    if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
        return Err(CoreError::UnsupportedContentEncoding);
    }
    let mut parts = content_type.unwrap_or_default().split(';').map(str::trim);
    let json = parts
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("application/json"));
    let charset = parts.next().is_none_or(|s| {
        s.split_once('=').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("charset")
                && (value.trim().eq_ignore_ascii_case("utf-8")
                    || value.trim().eq_ignore_ascii_case("\"utf-8\""))
        })
    });
    if !json || !charset || parts.next().is_some() {
        return Err(CoreError::UnsupportedMediaType);
    }
    Ok(())
}

fn parse<T: DeserializeOwned>(raw: &[u8], cap: usize) -> Result<T, CoreError> {
    if raw.len() > cap {
        return Err(CoreError::PayloadTooLarge);
    }
    let text = core::str::from_utf8(raw).map_err(|_| CoreError::InvalidJson)?;
    let input = serde_json::from_str(text).map_err(|e| {
        if !e.is_data() || serde_json::from_str::<&RawValue>(text).is_err() {
            CoreError::InvalidJson
        } else if e.to_string().starts_with("unknown field ") {
            CoreError::UnknownField
        } else {
            ValidationFailed
        }
    })?;
    if !text.trim_start().starts_with('{') {
        return Err(ValidationFailed);
    }
    Ok(input)
}

// Read at most LIMIT entries. A derived struct also accepts positional JSON
// arrays, which aren't part of either wire schema.
fn bounded_list<'de, D, T, const LIMIT: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    struct List<T, const N: usize>(core::marker::PhantomData<T>);

    impl<'de, T: DeserializeOwned, const N: usize> Visitor<'de> for List<T, N> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a bounded list")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut items = Vec::new();
            while let Some(raw) = seq.next_element::<&RawValue>()? {
                if items.len() == N || raw.get().starts_with('[') {
                    return Err(A::Error::custom("invalid list entry"));
                }
                items.push(serde_json::from_str(raw.get()).map_err(A::Error::custom)?);
            }
            Ok(items)
        }
    }
    d.deserialize_seq(List::<T, LIMIT>(core::marker::PhantomData))
}

// A present null must go through the same strict profile check as any other value.
fn present_raw<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(d).map(Some)
}

fn label(text: &str, max: usize) -> Result<String, CoreError> {
    if text.is_empty() || text.len() > max {
        return Err(ValidationFailed);
    }
    let clean = sanitize_text(text, max, true);
    if clean.is_empty() {
        return Err(ValidationFailed);
    }
    Ok(clean)
}

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && sanitize_text(id, 64, true) == id
}

type Labels = BTreeMap<String, String>;

// Maps expose length but not allocation capacity. Budget a root and a node
// per five entries, including spare key/value slots, edges and node headers.
fn map_storage<V>(entries: usize) -> usize {
    let node = 12 * size_of::<(String, V)>() + 16 * size_of::<usize>();
    entries.div_ceil(5) * node
}

fn label_bytes(map: &Labels) -> usize {
    map_storage::<String>(map.len())
        + map
            .iter()
            .map(|(k, v)| k.capacity() + v.capacity())
            .sum::<usize>()
}

fn value_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.capacity(),
        Value::Array(items) => {
            items.capacity() * size_of::<Value>() + items.iter().map(value_bytes).sum::<usize>()
        }
        Value::Object(map) => {
            map_storage::<Value>(map.len())
                + map
                    .iter()
                    .map(|(k, v)| k.capacity() + value_bytes(v))
                    .sum::<usize>()
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

fn problem_bytes(problem: &ProblemDetails) -> usize {
    // The seven-field profile excludes field_errors. The SDK exposes &str,
    // so include spare space for the two bounded, scrubbed display strings.
    problem.problem_type().len()
        + problem.code().as_str().len()
        + problem.request_id().as_str().len()
        + problem.title().len()
        + problem.detail().len()
        + 256
        + 1024
}

fn labels<'de, D: Deserializer<'de>>(d: D) -> Result<Labels, D::Error> {
    struct LabelMap;
    impl<'de> Visitor<'de> for LabelMap {
        type Value = Labels;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a string map")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Labels, M::Error> {
            let mut result = Labels::new();
            while let Some(raw) = map.next_key::<String>()? {
                if result.len() == 32 {
                    return Err(M::Error::custom("too many labels"));
                }
                let key = sanitize_text(&raw, 256, true);
                let value = map.next_value::<String>()?;
                let clean = if is_sensitive_key(&key, &[]) || is_sensitive_key(&raw, &[]) {
                    REDACTED_MARKER.into()
                } else {
                    sanitize_text(&value, 65_536, true)
                };
                if key.is_empty() || result.insert(key, clean).is_some() {
                    return Err(M::Error::custom("invalid label"));
                }
            }
            Ok(result)
        }
    }
    d.deserialize_map(LabelMap)
}

// Share the key budget across nested objects and reject collisions before a
// JSON map can discard duplicate keys.
struct Metadata<'a>(&'a mut usize);

impl<'de> DeserializeSeed<'de> for Metadata<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Metadata<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("bounded JSON metadata")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let mut result = serde_json::Map::new();
        while let Some(raw) = map.next_key::<String>()? {
            *self.0 = self
                .0
                .checked_sub(1)
                .ok_or_else(|| M::Error::custom("metadata limit"))?;
            let key = sanitize_text(&raw, 256, true);
            let mut item = map.next_value_seed(Metadata(self.0))?;
            if is_sensitive_key(&key, &[]) || is_sensitive_key(&raw, &[]) {
                item = Value::String(REDACTED_MARKER.into());
            }
            if key.is_empty() || result.insert(key, item).is_some() {
                return Err(M::Error::custom("invalid metadata key"));
            }
        }
        Ok(Value::Object(result))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut result = Vec::new();
        while let Some(item) = seq.next_element_seed(Metadata(self.0))? {
            result.push(item);
        }
        Ok(Value::Array(result))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(sanitize_text(value, 4096, true)))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
}

fn debug_meta(raw: &RawValue) -> Result<Value, CoreError> {
    if raw.get().len() > 4096 {
        return Err(ValidationFailed);
    }
    let mut parser = serde_json::Deserializer::from_str(raw.get());
    let meta = parser
        .deserialize_map(Metadata(&mut 16))
        .map_err(|_| ValidationFailed)?;
    if serde_json::to_vec(&meta)
        .map_err(|_| ValidationFailed)?
        .len()
        > 4096
    {
        return Err(ValidationFailed);
    }
    Ok(meta)
}

fn problem(raw: &RawValue) -> Result<ProblemDetails, CoreError> {
    let p = ProblemDetails::from_json_bytes(raw.get().as_bytes()).map_err(|_| ValidationFailed)?;
    // Check the original shape even when masking a server error removed extensions.
    let fields: BTreeMap<String, &RawValue> =
        serde_json::from_str(raw.get()).map_err(|_| ValidationFailed)?;
    let request_id = p.request_id().as_str();
    if fields.len() != 7 || sanitize_text(request_id, 128, true) != request_id {
        return Err(ValidationFailed);
    }
    if p.status().is_server_error() {
        return Ok(p);
    }
    // Apply collector rules to original text before the SDK can truncate an expanded redaction.
    let field = |key: &str, max| -> Result<String, CoreError> {
        let s: String = serde_json::from_str(fields.get(key).ok_or(ValidationFailed)?.get())
            .map_err(|_| ValidationFailed)?;
        Ok(sanitize_text(&s, max, true))
    };
    Ok(ProblemBuilder::new(
        p.status(),
        p.code().clone(),
        p.trace_id(),
        p.request_id().clone(),
    )
    .title(&field("title", 256)?)
    .detail(&field("detail", 1024)?)
    .build())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl Level {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub module: String,
    pub function: String,
    pub path: String,
    pub line: Option<u32>,
    pub col: Option<u32>,
    #[serde(default)]
    pub in_app: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Breadcrumb {
    pub timestamp_ns: u64,
    pub category: String,
    pub message: String,
    pub level: Level,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEnvelope {
    schema: String,
    event_id: String,
    timestamp_ns: u64,
    service: String,
    level: Level,
    error_type: String,
    message: String,
    release_sha: Option<String>,
    trace_id: Option<String>,
    span_id: Option<String>,
    #[serde(default, deserialize_with = "bounded_list::<_, _, 64>")]
    frames: Vec<Frame>,
    #[serde(default, deserialize_with = "bounded_list::<_, _, 32>")]
    breadcrumbs: Vec<Breadcrumb>,
    #[serde(default, deserialize_with = "labels")]
    tags: Labels,
    #[serde(default, deserialize_with = "bounded_list::<_, _, 4>")]
    fingerprint_hint: Vec<String>,
    #[serde(default, deserialize_with = "present_raw")]
    problem: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "present_raw")]
    debug_meta: Option<Box<RawValue>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SanitizedEnvelope {
    schema: String,
    event_id: String,
    timestamp_ns: u64,
    service: String,
    level: Level,
    error_type: String,
    message: String,
    release_sha: Option<String>,
    trace_id: Option<String>,
    span_id: Option<String>,
    frames: Vec<Frame>,
    breadcrumbs: Vec<Breadcrumb>,
    tags: Labels,
    fingerprint_hint: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<ProblemDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    debug_meta: Option<Value>,
}

impl SanitizedEnvelope {
    #[must_use]
    pub fn estimated_heap_bytes(&self) -> usize {
        let mut bytes = size_of::<Self>()
            + self.schema.capacity()
            + self.event_id.capacity()
            + self.service.capacity()
            + self.error_type.capacity()
            + self.message.capacity()
            + self.release_sha.as_ref().map_or(0, String::capacity)
            + self.trace_id.as_ref().map_or(0, String::capacity)
            + self.span_id.as_ref().map_or(0, String::capacity)
            + self.frames.capacity() * size_of::<Frame>()
            + self.breadcrumbs.capacity() * size_of::<Breadcrumb>()
            + self.fingerprint_hint.capacity() * size_of::<String>()
            + self
                .fingerprint_hint
                .iter()
                .map(String::capacity)
                .sum::<usize>()
            + label_bytes(&self.tags)
            + self.problem.as_ref().map_or(0, problem_bytes)
            + self.debug_meta.as_ref().map_or(0, value_bytes);
        for frame in &self.frames {
            bytes += frame.module.capacity() + frame.function.capacity() + frame.path.capacity();
        }
        for crumb in &self.breadcrumbs {
            bytes += crumb.category.capacity() + crumb.message.capacity();
        }
        bytes
    }

    pub fn parse_and_sanitize(raw: &[u8]) -> Result<Self, CoreError> {
        let mut e: WireEnvelope = parse(raw, MAX_ENVELOPE_BYTES)?;
        if e.schema != "traceloom-envelope/v1" || !valid_id(&e.event_id) || e.message.len() > 2048 {
            return Err(ValidationFailed);
        }
        if let Some(id) = &e.trace_id {
            TraceId::parse(id).map_err(|_| ValidationFailed)?;
        }
        if let Some(id) = &e.span_id {
            SpanId::parse(id).map_err(|_| ValidationFailed)?;
        }
        for frame in &mut e.frames {
            frame.module = sanitize_text(&frame.module, 65_536, true);
            frame.function = sanitize_text(&frame.function, 65_536, true);
            frame.path = sanitize_text(&frame.path, 65_536, true);
        }
        for crumb in &mut e.breadcrumbs {
            crumb.category = sanitize_text(&crumb.category, 65_536, true);
            crumb.message = sanitize_text(&crumb.message, 2048, false);
        }
        for hint in &mut e.fingerprint_hint {
            *hint = label(hint, 64)?;
        }
        Ok(Self {
            schema: e.schema,
            event_id: e.event_id,
            timestamp_ns: e.timestamp_ns,
            service: label(&e.service, 64)?,
            level: e.level,
            error_type: label(&e.error_type, 128)?,
            message: sanitize_text(&e.message, 2048, false),
            release_sha: e.release_sha.as_deref().map(|s| label(s, 64)).transpose()?,
            trace_id: e.trace_id,
            span_id: e.span_id,
            frames: e.frames,
            breadcrumbs: e.breadcrumbs,
            tags: e.tags,
            fingerprint_hint: e.fingerprint_hint,
            problem: e.problem.as_deref().map(problem).transpose()?,
            debug_meta: e.debug_meta.as_deref().map(debug_meta).transpose()?,
        })
    }

    pub(crate) fn top_frames(&self) -> impl Iterator<Item = &Frame> {
        let any_app = self.frames.iter().any(|f| f.in_app);
        self.frames
            .iter()
            .filter(move |f| !any_app || f.in_app)
            .take(3)
    }

    #[must_use]
    pub fn top_frames_fts_text(&self) -> String {
        self.top_frames()
            .flat_map(|f| [f.module.as_str(), f.function.as_str(), f.path.as_str()])
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    #[must_use]
    pub fn timestamp_ns(&self) -> u64 {
        self.timestamp_ns
    }

    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    #[must_use]
    pub fn level(&self) -> &str {
        self.level.as_str()
    }

    #[must_use]
    pub fn error_type(&self) -> &str {
        &self.error_type
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub fn release_sha(&self) -> Option<&str> {
        self.release_sha.as_deref()
    }

    #[must_use]
    pub fn trace_id(&self) -> Option<&str> {
        self.trace_id.as_deref()
    }

    #[must_use]
    pub fn span_id(&self) -> Option<&str> {
        self.span_id.as_deref()
    }

    #[must_use]
    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    #[must_use]
    pub fn breadcrumbs(&self) -> &[Breadcrumb] {
        &self.breadcrumbs
    }

    #[must_use]
    pub fn tags(&self) -> &BTreeMap<String, String> {
        &self.tags
    }

    #[must_use]
    pub fn fingerprint_hint(&self) -> &[String] {
        &self.fingerprint_hint
    }

    #[must_use]
    pub fn problem(&self) -> Option<&ProblemDetails> {
        self.problem.as_ref()
    }

    #[must_use]
    pub fn debug_meta(&self) -> Option<&Value> {
        self.debug_meta.as_ref()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub status: Option<String>,
    #[serde(default, deserialize_with = "labels")]
    pub attributes: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireBatch {
    schema: String,
    service: String,
    #[serde(deserialize_with = "bounded_list::<_, _, 128>")]
    spans: Vec<Span>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SanitizedSpanBatch {
    schema: String,
    service: String,
    spans: Vec<Span>,
}

impl SanitizedSpanBatch {
    #[must_use]
    pub fn estimated_heap_bytes(&self) -> usize {
        let mut bytes = size_of::<Self>()
            + self.schema.capacity()
            + self.service.capacity()
            + self.spans.capacity() * size_of::<Span>();
        for span in &self.spans {
            bytes += span.trace_id.capacity()
                + span.span_id.capacity()
                + span.parent_span_id.as_ref().map_or(0, String::capacity)
                + span.name.capacity()
                + span.status.as_ref().map_or(0, String::capacity)
                + label_bytes(&span.attributes);
        }
        bytes
    }

    pub fn parse_and_sanitize(raw: &[u8]) -> Result<Self, CoreError> {
        let mut b: WireBatch = parse(raw, MAX_SPANS_BYTES)?;
        if b.schema != "traceloom-spans/v1" || b.spans.is_empty() {
            return Err(ValidationFailed);
        }
        for span in &mut b.spans {
            TraceId::parse(&span.trace_id).map_err(|_| ValidationFailed)?;
            SpanId::parse(&span.span_id).map_err(|_| ValidationFailed)?;
            if let Some(id) = &span.parent_span_id {
                SpanId::parse(id).map_err(|_| ValidationFailed)?;
            }
            if span.start_ns > span.end_ns {
                return Err(ValidationFailed);
            }
            span.name = label(&span.name, 256)?;
            span.status = span.status.take().map(|s| sanitize_text(&s, 65_536, true));
        }
        Ok(Self {
            schema: b.schema,
            service: label(&b.service, 64)?,
            spans: b.spans,
        })
    }

    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    #[must_use]
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }
}
