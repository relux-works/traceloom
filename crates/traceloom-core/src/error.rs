use obs_kit_rs::{
    problem::{ErrorCode, ProblemDetails, ProblemStatus},
    trace::RequestContext,
};

/// Refusals carry no payload data or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{}", self.safe_message())]
pub enum CoreError {
    UnsupportedContentEncoding,
    UnsupportedMediaType,
    PayloadTooLarge,
    InvalidJson,
    UnknownField,
    ValidationFailed,
    InvalidQuery,
    IngestUnauthorized,
    Unauthorized,
    Forbidden,
    NotFound,
    ProductExists,
    VersionConflict,
    KeyStateConflict,
    DedupQuotaExceeded,
    InvalidTransition,
    RateLimited,
    Overloaded,
    InsufficientStorage,
}

impl CoreError {
    fn refusal(&self) -> (u16, &'static str, &'static str) {
        match self {
            Self::UnsupportedContentEncoding => (
                415,
                "UNSUPPORTED_CONTENT_ENCODING",
                "Only identity encoding is supported.",
            ),
            Self::UnsupportedMediaType => (415, "UNSUPPORTED_MEDIA_TYPE", "Expected JSON."),
            Self::PayloadTooLarge => (413, "PAYLOAD_TOO_LARGE", "Payload exceeds the size limit."),
            Self::InvalidJson => (400, "INVALID_JSON", "Malformed JSON."),
            Self::UnknownField => (400, "UNKNOWN_FIELD", "Unexpected field."),
            Self::ValidationFailed => (422, "VALIDATION_FAILED", "Invalid request data."),
            Self::InvalidQuery => (400, "INVALID_QUERY", "Invalid query."),
            Self::IngestUnauthorized => (401, "INGEST_UNAUTHORIZED", "Ingest key required."),
            Self::Unauthorized => (401, "UNAUTHORIZED", "Authentication required."),
            Self::Forbidden => (403, "FORBIDDEN", "Operation denied."),
            Self::NotFound => (404, "NOT_FOUND", "Resource unavailable."),
            Self::ProductExists => (409, "PRODUCT_EXISTS", "Product already exists."),
            Self::VersionConflict => (409, "VERSION_CONFLICT", "Issue version changed."),
            Self::KeyStateConflict => (409, "KEY_STATE_CONFLICT", "Key state changed."),
            Self::DedupQuotaExceeded => (429, "DEDUP_QUOTA_EXCEEDED", "Deduplication quota full."),
            Self::InvalidTransition => (422, "INVALID_TRANSITION", "Invalid issue transition."),
            Self::RateLimited => (429, "RATE_LIMITED", "Rate limit exceeded."),
            Self::Overloaded => (503, "OVERLOADED", "Service busy."),
            Self::InsufficientStorage => (507, "INSUFFICIENT_STORAGE", "Storage unavailable."),
        }
    }

    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.refusal().0
    }

    #[must_use]
    pub fn error_code(&self) -> &'static str {
        self.refusal().1
    }

    #[must_use]
    pub fn requires_retry_after(&self) -> bool {
        matches!(self, Self::RateLimited | Self::Overloaded)
    }

    #[must_use]
    pub fn safe_message(&self) -> &'static str {
        self.refusal().2
    }

    #[must_use]
    pub fn to_problem_details(&self, ctx: &RequestContext) -> ProblemDetails {
        let (Ok(status), Ok(code)) = (
            ProblemStatus::try_new(self.http_status()),
            ErrorCode::try_new(self.error_code()),
        ) else {
            return ProblemDetails::internal(ctx);
        };
        ProblemDetails::builder(status, code, ctx)
            .detail(self.safe_message())
            .build()
    }
}
