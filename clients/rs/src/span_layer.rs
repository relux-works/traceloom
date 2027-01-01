//! Optional tracing span collection. The application owns the subscriber.

use std::{
    cell::Cell,
    collections::BTreeMap,
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    time::Instant,
};

use obs_kit_rs::{
    report::{Reporter, SafeSpan, SpanStatus},
    trace::{SpanId, TraceId},
};
use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use tracing_subscriber::{Layer, layer::Context, registry::LookupSpan};

use crate::{TraceLoomClient, client::is_in_export, wire::timestamp_ns};

type SpanFilter = dyn Fn(&Metadata<'_>) -> bool + Send + Sync;
const FIELD_LIMIT: usize = 4096;

#[derive(Clone)]
#[must_use]
pub struct SpanLayerConfig {
    pub ok_sample_rate: f64,
    pub error_sample_rate: f64,
    pub service: Option<String>,
    pub release: Option<String>,
    pub attribute_allowlist: Option<Vec<String>>,
    pub span_filter: Option<Arc<SpanFilter>>,
}

impl Default for SpanLayerConfig {
    fn default() -> Self {
        Self {
            ok_sample_rate: 0.01,
            error_sample_rate: 1.0,
            service: None,
            release: None,
            attribute_allowlist: None,
            span_filter: None,
        }
    }
}

fn sample_rate(rate: f64) -> f64 {
    if rate.is_nan() {
        0.0
    } else {
        rate.clamp(0.0, 1.0)
    }
}

impl SpanLayerConfig {
    pub fn with_ok_sample_rate(mut self, rate: f64) -> Self {
        self.ok_sample_rate = sample_rate(rate);
        self
    }

    pub fn with_error_sample_rate(mut self, rate: f64) -> Self {
        self.error_sample_rate = sample_rate(rate);
        self
    }

    pub fn with_service(mut self, service: impl Into<String>) -> Self {
        self.service = Some(service.into());
        self
    }

    pub fn with_release(mut self, release: impl Into<String>) -> Self {
        self.release = Some(release.into());
        self
    }

    pub fn with_attribute_allowlist<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.attribute_allowlist = Some(keys.into_iter().map(Into::into).collect());
        self
    }

    pub fn with_span_filter(
        mut self,
        f: impl Fn(&Metadata<'_>) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.span_filter = Some(Arc::new(f));
        self
    }

    fn accepts(&self, metadata: &Metadata<'_>) -> bool {
        let target = metadata.target();
        ![
            "traceloom_rs",
            "reqwest",
            "hyper",
            "hyper_util",
            "hyper_rustls",
            "h2",
            "rustls",
        ]
        .iter()
        .any(|prefix| {
            target == *prefix
                || target
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with("::"))
        }) && self
            .span_filter
            .as_ref()
            .is_none_or(|filter| filter(metadata))
    }

    fn allows_attribute(&self, name: &str) -> bool {
        self.attribute_allowlist
            .as_ref()
            .is_none_or(|keys| keys.iter().any(|key| key == name))
    }
}

thread_local! {
    static IN_SPAN_LAYER: Cell<bool> = const { Cell::new(false) };
}

struct Guard;

impl Guard {
    fn enter() -> Option<Self> {
        if is_in_export() || !matches!(IN_SPAN_LAYER.try_with(|flag| flag.replace(true)), Ok(false))
        {
            return None;
        }
        Some(Self)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = IN_SPAN_LAYER.try_with(|flag| flag.set(false));
    }
}

pub struct TraceLoomSpanLayer {
    reporter: Arc<dyn Reporter>,
    config: SpanLayerConfig,
}

impl TraceLoomSpanLayer {
    #[must_use]
    pub fn new(reporter: Arc<dyn Reporter>, mut config: SpanLayerConfig) -> Self {
        config.ok_sample_rate = sample_rate(config.ok_sample_rate);
        config.error_sample_rate = sample_rate(config.error_sample_rate);
        Self { reporter, config }
    }

    #[must_use]
    pub fn from_client(client: Arc<TraceLoomClient>, config: SpanLayerConfig) -> Self {
        Self::new(client, config)
    }
}

// FNV-1a over the W3C bytes. Use the top 53 bits so rounding never produces 1.0.
fn sample_fraction(trace_id: TraceId) -> f64 {
    let hash = trace_id
        .to_bytes()
        .into_iter()
        .fold(0xcbf29ce484222325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        });
    (hash >> 11) as f64 / (1_u64 << 53) as f64
}

struct SpanState {
    start_ns: u64,
    started: Instant,
    trace_id: TraceId,
    span_id: SpanId,
    parent_span_id: Option<SpanId>,
    error_event: bool,
    fields: Fields,
}

impl<S> Layer<S> for TraceLoomSpanLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(_guard) = Guard::enter() else { return };
        if !catch_unwind(AssertUnwindSafe(|| self.config.accepts(attrs.metadata())))
            .unwrap_or(false)
        {
            return;
        }
        let Some(span) = ctx.span(id) else { return };
        let start_ns = timestamp_ns();
        let started = Instant::now();
        let Some(visitor) = Visitor::collect(&self.config, |visitor| attrs.record(visitor)) else {
            return;
        };
        let parent = span.parent().and_then(|parent| {
            parent
                .extensions()
                .get::<SpanState>()
                .map(|s| (s.trace_id, s.span_id))
        });
        let Some(trace_id) = visitor
            .trace_id
            .or_else(|| parent.map(|p| p.0))
            .or_else(|| TraceId::generate().ok())
        else {
            return;
        };
        let Some(span_id) = visitor.span_id.or_else(|| SpanId::generate().ok()) else {
            return;
        };
        span.extensions_mut().replace(SpanState {
            start_ns,
            started,
            trace_id,
            span_id,
            parent_span_id: visitor.parent_span_id.or_else(|| parent.map(|p| p.1)),
            error_event: false,
            fields: visitor.fields,
        });
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(_guard) = Guard::enter() else { return };
        let Some(span) = ctx.span(id) else { return };
        if span.extensions().get::<SpanState>().is_none() {
            return;
        }

        let Some(visitor) = Visitor::collect(&self.config, |visitor| values.record(visitor)) else {
            return;
        };
        let mut extensions = span.extensions_mut();
        if let Some(state) = extensions.get_mut::<SpanState>() {
            state.trace_id = visitor.trace_id.unwrap_or(state.trace_id);
            state.span_id = visitor.span_id.unwrap_or(state.span_id);
            state.parent_span_id = visitor.parent_span_id.or(state.parent_span_id);
            state.fields.update(visitor.fields);
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if *event.metadata().level() != Level::ERROR {
            return;
        }
        let Some(_guard) = Guard::enter() else { return };
        if let Some(span) = ctx.event_span(event)
            && let Some(state) = span.extensions_mut().get_mut::<SpanState>()
        {
            state.error_event = true;
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(_guard) = Guard::enter() else { return };
        let Some(span) = ctx.span(&id) else { return };
        let state = span.extensions_mut().remove::<SpanState>();
        let Some(state) = state else {
            return;
        };
        let elapsed = u64::try_from(state.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let (status, rate) = if state.error_event || state.fields.is_error() {
            (SpanStatus::Error, self.config.error_sample_rate)
        } else {
            (SpanStatus::Ok, self.config.ok_sample_rate)
        };
        if sample_fraction(state.trace_id) >= rate {
            return;
        }
        let Ok(safe) = SafeSpan::try_new(
            state.trace_id,
            state.span_id,
            span.name(),
            state.start_ns,
            state.start_ns.saturating_add(elapsed),
        ) else {
            return;
        };
        let mut safe = safe
            .with_parent_span_id(state.parent_span_id)
            .with_status(status)
            .with_attributes(state.fields.attributes);
        if let Some(service) = &self.config.service {
            safe = safe.with_service(service);
        }
        if let Some(release) = &self.config.release {
            safe = safe.with_release(release);
        }
        let _ = catch_unwind(AssertUnwindSafe(|| self.reporter.try_spans(&[safe])));
    }
}

#[derive(Default)]
struct Fields {
    // None means the field was absent from this update. A later false clears
    // just that signal, never an observed ERROR event or another signal.
    error: Option<bool>,
    status: Option<bool>,
    otel_status: Option<bool>,
    http_status: Option<bool>,
    attributes: BTreeMap<&'static str, String>,
}

impl Fields {
    fn is_error(&self) -> bool {
        [self.error, self.status, self.otel_status, self.http_status].contains(&Some(true))
    }

    fn update(&mut self, changed: Self) {
        self.error = changed.error.or(self.error);
        self.status = changed.status.or(self.status);
        self.otel_status = changed.otel_status.or(self.otel_status);
        self.http_status = changed.http_status.or(self.http_status);
        for (name, value) in changed.attributes {
            if self.attributes.len() < 32 || self.attributes.contains_key(name) {
                self.attributes.insert(name, value);
            }
        }
    }
}

struct Visitor<'a> {
    config: &'a SpanLayerConfig,
    trace_id: Option<TraceId>,
    span_id: Option<SpanId>,
    parent_span_id: Option<SpanId>,
    fields: Fields,
}

fn is_http_status(name: &str) -> bool {
    matches!(name, "http.status_code" | "http.response.status_code")
}

impl<'a> Visitor<'a> {
    // Formatters may trace or unwind. Collect outside extension locks and
    // discard the entire update if a formatter fails.
    fn collect(config: &'a SpanLayerConfig, record: impl FnOnce(&mut Self)) -> Option<Self> {
        let mut visitor = Self {
            config,
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            fields: Fields::default(),
        };
        catch_unwind(AssertUnwindSafe(|| record(&mut visitor))).ok()?;
        Some(visitor)
    }

    fn attribute(&mut self, name: &'static str, value: impl ToString) {
        if self.config.allows_attribute(name) && self.fields.attributes.len() < 32 {
            self.fields.attributes.insert(name, value.to_string());
        }
    }

    fn record_integer(&mut self, field: &Field, value: i128) {
        if is_http_status(field.name()) {
            self.fields.http_status = Some(value >= 500);
            self.attribute(field.name(), value);
        } else {
            self.record_debug(field, &value);
        }
    }
}

impl Visit for Visitor<'_> {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_integer(field, i128::from(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_integer(field, i128::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if field.name() == "error" {
            self.fields.error = Some(value);
        } else {
            self.record_str(field, if value { "true" } else { "false" });
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        let value = if value.len() > FIELD_LIMIT {
            "[REDACTED_OVERSIZED]"
        } else {
            value
        };
        match name {
            "trace_id" => self.trace_id = TraceId::parse(value).ok(),
            "span_id" => self.span_id = SpanId::parse(value).ok(),
            "parent_span_id" => self.parent_span_id = SpanId::parse(value).ok(),
            "error" => self.fields.error = Some(value.eq_ignore_ascii_case("true")),
            "status" => self.fields.status = Some(value.eq_ignore_ascii_case("error")),
            "otel.status_code" => {
                self.fields.otel_status = Some(value.eq_ignore_ascii_case("error"))
            }
            _ => {
                if is_http_status(name) {
                    self.fields.http_status =
                        Some(value.parse::<u64>().is_ok_and(|code| code >= 500));
                }
                self.attribute(name, value);
            }
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if !matches!(
            field.name(),
            "trace_id" | "span_id" | "parent_span_id" | "error" | "status" | "otel.status_code"
        ) && !is_http_status(field.name())
            && !self.config.allows_attribute(field.name())
        {
            return;
        }
        let mut buf = FieldBuffer::default();
        if fmt::write(&mut buf, format_args!("{value:?}")).is_ok() && !buf.overflow {
            self.record_str(field, &buf.text);
        } else {
            self.record_str(field, "[REDACTED_OVERSIZED]");
        }
    }
}

#[derive(Default)]
struct FieldBuffer {
    text: String,
    overflow: bool,
}

impl fmt::Write for FieldBuffer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.overflow || text.len() > FIELD_LIMIT - self.text.len() {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.text.push_str(text);
        Ok(())
    }
}
