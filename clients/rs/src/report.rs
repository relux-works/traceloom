//! Adapter from the obs-kit reporting port to native ingest payloads.

use obs_kit_rs::report::{Reporter, SafeError, SafeSpan, Severity};

use crate::{
    Frame, Level, SpanBatch, SpanRecord, TraceLoomClient, client::is_in_export, wire::MAX_SPANS,
};

impl From<Severity> for Level {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Debug => Self::Debug,
            Severity::Info => Self::Info,
            Severity::Warn => Self::Warn,
            Severity::Error => Self::Error,
            Severity::Fatal => Self::Fatal,
        }
    }
}

impl From<&SafeSpan> for SpanRecord {
    fn from(span: &SafeSpan) -> Self {
        Self {
            trace_id: span.trace_id().to_string(),
            span_id: span.span_id().to_string(),
            parent_span_id: span.parent_span_id().map(|id| id.to_string()),
            name: span.operation().to_owned(),
            start_ns: span.start_ns(),
            end_ns: span.end_ns(),
            status: span.status().as_str().to_owned(),
            attributes: span.attributes().clone(),
        }
    }
}

impl Reporter for TraceLoomClient {
    fn try_error(&self, event: SafeError) -> bool {
        if is_in_export() {
            self.drop_reentrant();
            return false;
        }

        let mut env = self.error_envelope(event.code(), event.message());
        if let Some(service) = event.service() {
            env.service = service.to_owned();
        }
        if let Some(release) = event.release() {
            env.release_sha = Some(release.to_owned());
        }
        env.level = event.severity().into();
        env.timestamp_ns = event.timestamp_ns();
        env.trace_id = event.trace_id().map(|id| id.to_string());
        env.span_id = event.span_id().map(|id| id.to_string());
        // Envelope::into_json applies the collector's problem schema on both capture paths.
        env.problem = event.problem().cloned();
        env.frames = event.frames().iter().map(Frame::from).collect();
        env.tags = event.tags().clone();
        if let Some(request_id) = event.request_id()
            && env.tags.len() < 32
            && !env.tags.contains_key("request_id")
        {
            env.tags
                .insert("request_id".to_owned(), request_id.as_str().to_owned());
        }
        env.fingerprint_hint = event.fingerprint_hint().to_vec();
        self.capture_envelope(env)
    }

    fn try_spans(&self, mut spans: &[SafeSpan]) -> bool {
        if is_in_export() {
            self.drop_reentrant();
            return false;
        }

        let mut admitted = !spans.is_empty();
        while let Some(first) = spans.first() {
            // The wire carries a single service per batch. Preserve input order
            // even when one reporter is shared by several services.
            let service = first.service().unwrap_or_else(|| self.service());
            let count = spans
                .iter()
                .take(MAX_SPANS)
                .take_while(|s| s.service().unwrap_or_else(|| self.service()) == service)
                .count();
            let (batch, rest) = spans.split_at(count);
            let records = batch.iter().map(SpanRecord::from).collect();
            admitted &= self.capture_spans(SpanBatch::new(service, records));
            spans = rest;
        }
        admitted
    }
}
