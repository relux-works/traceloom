use std::{fmt, io};

use agentic_query::BoundedWriter;
use obs_kit_rs::problem::ProblemDetails;
use reqwest::StatusCode;
use seallink_sdk::cli_auth::strip_control_chars;
use serde::Serialize;
use serde_json::Value;
use traceloom_core::CoreError;

use crate::cli::Format;

pub(crate) const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct CliOutput {
    text: String,
}

impl CliOutput {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn text(text: String) -> Self {
        Self { text }
    }

    pub(crate) fn json(value: Value, format: Format, secrets: &[&str]) -> Result<Self, CliError> {
        let value = clean_json(value, secrets, matches!(format, Format::Compact));
        let mut writer = JsonWriter(BoundedWriter::new(MAX_RESPONSE_BYTES));
        let result = match format {
            Format::Json => serde_json::to_writer_pretty(&mut writer, &value),
            Format::Compact => serde_json::to_writer(&mut writer, &value),
        };
        result.map_err(|_| CliError::general("OUTPUT_LIMIT", "Formatted output exceeds 4 MiB."))?;
        let text = String::from_utf8(writer.0.into_bytes()).map_err(|_| {
            CliError::general("INVALID_OUTPUT", "Formatted output is invalid UTF-8.")
        })?;
        Ok(Self::text(text))
    }
}

struct JsonWriter(BoundedWriter);

impl io::Write for JsonWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .push_bytes(bytes)
            .map_err(|_| io::Error::other("output limit exceeded"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn clean_json(value: Value, secrets: &[&str], compact: bool) -> Value {
    let clean = |s: String| {
        if compact {
            scrub(&s, secrets)
        } else {
            redact(s, secrets)
        }
    };
    match value {
        Value::String(s) => Value::String(clean(s)),
        Value::Array(values) => Value::Array(
            values
                .into_iter()
                .map(|value| clean_json(value, secrets, compact))
                .collect(),
        ),
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| (clean(key), clean_json(value, secrets, compact)))
                .collect(),
        ),
        other => other,
    }
}

fn redact(mut text: String, secrets: &[&str]) -> String {
    for secret in secrets.iter().copied().filter(|s| !s.is_empty()) {
        if text.contains(secret) {
            text = text.replace(secret, "[REDACTED]");
        }
    }
    text
}

fn scrub(text: &str, secrets: &[&str]) -> String {
    let redacted = redact(text.to_owned(), secrets);
    redact(strip_control_chars(&redacted), secrets)
}

// The admin API returns audit metadata only. Never surface credentials from
// unexpected fields, even if a value differs from the credentials sent.
pub(crate) fn scrub_sso_fields(value: &mut Value) {
    match value {
        Value::Array(rows) => rows.iter_mut().for_each(scrub_sso_fields),
        Value::Object(fields) => {
            for (name, field) in fields {
                if ["token", "invite_token", "session_token", "authorization"]
                    .iter()
                    .any(|key| name.eq_ignore_ascii_case(key))
                {
                    *field = Value::String("[REDACTED]".into());
                } else {
                    scrub_sso_fields(field);
                }
            }
        }
        _ => (),
    }
}

#[derive(Debug, Serialize)]
pub struct CliError {
    #[serde(skip)]
    exit_code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    code: String,
    message: String,
}

impl CliError {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.exit_code
    }

    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    fn local(exit_code: u8, code: &str, message: &str) -> Self {
        Self {
            exit_code,
            status: None,
            code: code.into(),
            message: message.into(),
        }
    }

    pub(crate) fn usage(code: &str, message: &str) -> Self {
        Self::local(2, code, message)
    }

    pub(crate) fn general(code: &str, message: &str) -> Self {
        Self::local(1, code, message)
    }

    pub(crate) fn auth(code: &str, message: &str) -> Self {
        Self::local(3, code, message)
    }

    pub(crate) fn response_error(status: StatusCode, code: &str, message: &str) -> Self {
        let exit_code = match status.as_u16() {
            400 | 413 | 415 | 422 => 2,
            401 | 403 => 3,
            404 => 4,
            409 => 5,
            _ => 1,
        };
        Self {
            status: Some(status.as_u16()),
            ..Self::local(exit_code, code, message)
        }
    }

    pub(crate) fn server(status: StatusCode, body: &[u8], secrets: &[&str]) -> Self {
        let mut error = Self::response_error(status, "HTTP_ERROR", "Server refused the request.");
        let clean = |text: &str| scrub(text, secrets).chars().take(512).collect::<String>();
        if let Ok(problem) = ProblemDetails::from_json_bytes(body) {
            error.code = clean(problem.code().as_str());
            error.message = clean(if problem.detail().is_empty() {
                problem.title()
            } else {
                problem.detail()
            });
        } else if let Ok(value) = serde_json::from_slice::<Value>(body) {
            let nested = value.get("error").filter(|error| error.is_object());
            if let Some(code) = value["code"]
                .as_str()
                .or_else(|| nested?.get("code")?.as_str())
            {
                error.code = clean(code);
            }
            let message = ["detail", "message", "title", "error"]
                .into_iter()
                .find_map(|key| value[key].as_str().or_else(|| nested?.get(key)?.as_str()));
            if let Some(message) = message {
                error.message = clean(message);
            }
        }
        error
    }
}

impl From<CoreError> for CliError {
    fn from(error: CoreError) -> Self {
        Self::usage(error.error_code(), error.safe_message())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match serde_json::to_string(self) {
            Ok(json) => f.write_str(&json),
            Err(_) => Err(fmt::Error),
        }
    }
}

impl std::error::Error for CliError {}
