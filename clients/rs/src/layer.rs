use std::{cell::Cell, collections::BTreeMap, fmt, sync::Arc};

use obs_kit_rs::trace::{SpanId, TraceId};
use tracing::{
    Event, Level, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use tracing_subscriber::{Layer, layer::Context, registry::LookupSpan};

use crate::{TraceLoomClient, client::is_in_export};

thread_local! {
    static IN_LAYER: Cell<bool> = const { Cell::new(false) };
}

struct LayerGuard;

impl LayerGuard {
    fn enter(event_client: Option<&TraceLoomClient>) -> Option<Self> {
        if is_in_export() {
            return None;
        }
        match IN_LAYER.try_with(|flag| flag.replace(true)) {
            Ok(false) => Some(Self),
            Ok(true) => {
                if let Some(client) = event_client {
                    client.drop_reentrant();
                }
                None
            }
            Err(_) => None,
        }
    }
}

impl Drop for LayerGuard {
    fn drop(&mut self) {
        let _ = IN_LAYER.try_with(|flag| flag.set(false));
    }
}

pub struct TraceLoomLayer {
    client: Arc<TraceLoomClient>,
}

impl TraceLoomLayer {
    #[must_use]
    pub fn new(client: Arc<TraceLoomClient>) -> Self {
        Self { client }
    }
}

impl<S> Layer<S> for TraceLoomLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(_guard) = LayerGuard::enter(None) else {
            return;
        };
        if let Some(span) = ctx.span(id) {
            let mut fields = Fields::default();
            attrs.record(&mut fields);
            span.extensions_mut().replace(fields);
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(_guard) = LayerGuard::enter(None) else {
            return;
        };
        if let Some(span) = ctx.span(id) {
            let mut changed = Fields::default();
            values.record(&mut changed);
            let mut extensions = span.extensions_mut();
            if let Some(fields) = extensions.get_mut::<Fields>() {
                for (key, value) in changed.0 {
                    fields.insert(&key, &value);
                }
            } else {
                extensions.insert(changed);
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if *event.metadata().level() != Level::ERROR {
            return;
        }
        let Some(_guard) = LayerGuard::enter(Some(&self.client)) else {
            return;
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope {
                if let Some(parent) = span.extensions().get::<Fields>() {
                    for (key, value) in &parent.0 {
                        if !fields.0.contains_key(key) {
                            fields.insert(key, value);
                        }
                    }
                }
            }
        }

        let error_type = fields.0.remove("error_type");
        let message = fields.0.remove("message");
        let mut envelope = self.client.error_envelope(
            error_type.as_deref().unwrap_or("TracingError"),
            message
                .as_deref()
                .or_else(|| fields.0.get("error").map(String::as_str))
                .unwrap_or_else(|| event.metadata().name()),
        );
        envelope.trace_id = fields
            .0
            .remove("trace_id")
            .filter(|id| TraceId::parse(id).is_ok());
        envelope.span_id = fields
            .0
            .remove("span_id")
            .filter(|id| SpanId::parse(id).is_ok());
        if let Some(request_id) = fields.0.remove("request_id") {
            envelope.tags.insert("request_id".to_owned(), request_id);
        }
        envelope
            .tags
            .extend(fields.0.into_iter().take(32 - envelope.tags.len()));
        self.client.capture_envelope(envelope);
    }
}

#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Fields {
    fn insert(&mut self, key: &str, value: &str) {
        let metadata = matches!(
            key,
            "message" | "trace_id" | "span_id" | "request_id" | "error_type"
        );
        if metadata || self.0.len() < 32 || self.0.contains_key(key) {
            let value = if value.len() <= 4096 {
                value
            } else {
                "[REDACTED_OVERSIZED]"
            };
            self.0.insert(key.to_owned(), value.to_owned());
        }
    }

    fn record_fmt(&mut self, field: &Field, args: fmt::Arguments<'_>) {
        #[derive(Default)]
        struct Buffer {
            text: String,
            overflow: bool,
        }
        impl fmt::Write for Buffer {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                if self.overflow || text.len() > 4096 - self.text.len() {
                    self.overflow = true;
                    return Err(fmt::Error);
                }
                self.text.push_str(text);
                Ok(())
            }
        }
        let mut buf = Buffer::default();
        if fmt::write(&mut buf, args).is_err() || buf.overflow {
            self.record_str(field, "[REDACTED_OVERSIZED]");
        } else {
            self.record_str(field, &buf.text);
        }
    }
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field.name(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_fmt(field, format_args!("{value:?}"));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_fmt(field, format_args!("{value}"));
    }
}
