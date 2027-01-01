#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use obs_kit_rs::{problem::MASKED_5XX_DETAIL, trace::RequestContext};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};
use traceloom_core::{
    AuthorizedIngestScope, AuthorizedProductScope, CoreError, SanitizedEnvelope,
    SanitizedSpanBatch,
    envelope::{MAX_SPANS_BYTES, validate_transport_headers},
    fingerprint::{
        compute_fingerprint_v1, normalize_frame_path, normalize_function, normalize_message,
    },
    fsm::{
        DedupDecision, EventIngestOutcome, IssueRecord, apply_event_to_issue,
        apply_mutation_to_issue, decide_dedup,
    },
    keys::{
        KeyState, MAX_DRAIN_SECS, dummy_constant_time_verify, generate_ingest_key,
        parse_ingest_key, verify_secret_sha256,
    },
    query::{FtsLiteralQuery, ReadQuery, parse_mutation_dsl, parse_read_dsl},
    rbac::{
        authorize_scoped_preset, evaluate_product_rbac, evaluate_scoped_product_rbac,
        preset_capabilities,
    },
    sanitize::sanitize_text,
    scope::{validate_env, validate_product_id},
};

const INGEST: &str = include_str!("../../../vectors/conf-001-envelope-sanitization.json");
const GROUPING: &str = include_str!("../../../vectors/conf-002-fingerprint-fsm.json");
const AUTH: &str = include_str!("../../../vectors/conf-003-auth-rbac-keys.json");
const QUERY: &str = include_str!("../../../vectors/conf-004-query-fts-storage.json");

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn cases<'a>(suite: &'a Value, group: &str, count: usize) -> TestResult<&'a [Value]> {
    let rows = suite[group].as_array().ok_or("missing group")?;
    assert_eq!(rows.len(), count, "{group}");
    Ok(rows)
}

fn field<'a>(case: &'a Value, key: &str) -> TestResult<&'a str> {
    case[key]
        .as_str()
        .ok_or_else(|| format!("missing {key} in {}", case["id"]).into())
}

fn contains(value: &Value, needle: &str) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains(needle) || contains(v, needle)),
        Value::Array(items) => items.iter().any(|v| contains(v, needle)),
        Value::String(text) => text.contains(needle),
        _ => false,
    }
}

fn check_forbidden(case: &Value, stored: &Value) -> TestResult {
    if let Some(forbidden) = case.get("forbidden_substrings") {
        for s in forbidden.as_array().ok_or("missing forbidden list")? {
            let needle = s.as_str().ok_or("invalid forbidden string")?;
            assert!(!contains(stored, needle), "leak in {}", case["id"]);
        }
    }
    Ok(())
}

fn refusal(case: &Value, err: CoreError) -> TestResult {
    let ctx = RequestContext::new_root()?;
    let wire = serde_json::to_value(err.to_problem_details(&ctx))?;
    let status = case["expected_status"].as_u64().unwrap_or(400);
    assert_eq!(u64::from(err.http_status()), status, "{}", case["id"]);
    assert_eq!(err.error_code(), field(case, "expected_code")?);
    assert_eq!(wire["status"], status);
    assert_eq!(wire["code"], case["expected_code"]);
    assert_eq!(wire["trace_id"], ctx.trace_id().to_string());
    assert_eq!(wire["request_id"], ctx.request_id().as_str());
    assert_eq!(wire["type"], "about:blank");
    assert_eq!(
        wire["detail"],
        if status >= 500 {
            MASKED_5XX_DETAIL
        } else {
            err.safe_message()
        }
    );
    assert_eq!(wire.as_object().ok_or("problem shape")?.len(), 7);
    check_forbidden(case, &wire)
}

fn projection(case: &Value, stored: &Value) -> TestResult {
    check_forbidden(case, stored)?;
    for (key, expected) in case["expected"].as_object().ok_or("missing projection")? {
        let actual = match key.as_str() {
            "message_contains" => {
                let message = field(stored, "message")?;
                for fragment in expected.as_array().ok_or("missing message fragments")? {
                    assert!(
                        message.contains(fragment.as_str().ok_or("missing fragment")?),
                        "{}",
                        case["id"]
                    );
                }
                continue;
            }
            "span_count" => json!(stored["spans"].as_array().ok_or("spans")?.len()),
            "breadcrumbs_len" => {
                json!(stored["breadcrumbs"].as_array().ok_or("breadcrumbs")?.len())
            }
            _ if key.starts_with("first_frame_") => stored["frames"][0][&key[12..]].clone(),
            _ if key.starts_with("tag_") => stored["tags"][&key[4..]].clone(),
            _ if key.starts_with("attr_") => stored["spans"][0]["attributes"][&key[5..]].clone(),
            _ if key.starts_with("problem_") => stored["problem"][&key[8..]].clone(),
            _ => stored[key.as_str()].clone(),
        };
        assert!(&actual == expected, "{} field {key}", case["id"]);
    }
    Ok(())
}

fn expand_prefixes(suite: &Value, input: &str) -> TestResult<String> {
    let mut expanded = input.to_owned();
    if let Some(map) = suite.get("path_prefixes").and_then(Value::as_object) {
        for (token, parts) in map {
            let mut value = String::new();
            for part in parts
                .as_array()
                .ok_or("path_prefixes parts must be array")?
            {
                value.push_str(part.as_str().ok_or("path_prefixes part must be string")?);
            }
            expanded = expanded.replace(token, &value);
        }
    }
    Ok(expanded)
}

fn expand_frames(suite: &Value, frames: &Value) -> TestResult<Value> {
    let mut cloned = frames.clone();
    if let Some(items) = cloned.as_array_mut() {
        for item in items {
            if let Some(path) = item.get("path").and_then(Value::as_str) {
                item["path"] = json!(expand_prefixes(suite, path)?);
            }
        }
    }
    Ok(cloned)
}

#[test]
fn conf_001_ingest() -> TestResult {
    let suite: Value = serde_json::from_str(INGEST)?;
    for (group, count) in [("envelope_cases", 18), ("span_cases", 6)] {
        for case in cases(&suite, group, count)? {
            let expanded = expand_prefixes(&suite, field(case, "raw_json")?)?;
            let raw = expanded.as_bytes();
            let parsed = if group == "envelope_cases" {
                SanitizedEnvelope::parse_and_sanitize(raw).map(serde_json::to_value)
            } else {
                SanitizedSpanBatch::parse_and_sanitize(raw).map(serde_json::to_value)
            };
            assert_eq!(case["expect_ok"], parsed.is_ok(), "{}", case["id"]);
            match parsed {
                Ok(stored) => projection(case, &stored?)?,
                Err(err) => refusal(case, err)?,
            }
        }
    }
    for case in cases(&suite, "transport_cases", 3)? {
        match validate_transport_headers(
            case["content_encoding"].as_str(),
            case["content_type"].as_str(),
        ) {
            Ok(()) => {
                assert_eq!(case["expected_status"], 202);
                assert_eq!(case["expected_code"], "ACCEPTED");
            }
            Err(err) => refusal(case, err)?,
        }
    }
    Ok(())
}

#[test]
fn conf_002_fingerprints() -> TestResult {
    let suite: Value = serde_json::from_str(GROUPING)?;
    for case in cases(&suite, "fingerprint_cases", 8)? {
        let frames = expand_frames(&suite, &case["frames"])?;
        let raw = serde_json::to_vec(&json!({
            "schema": "traceloom-envelope/v1",
            "event_id": case["id"],
            "timestamp_ns": 1,
            "service": case["service"],
            "level": "error",
            "error_type": case["error_type"],
            "message": case["message"],
            "frames": frames,
            "fingerprint_hint": case["fingerprint_hint"],
        }))?;
        let event = SanitizedEnvelope::parse_and_sanitize(&raw)?;
        let scope = AuthorizedProductScope::from_verified_rbac(field(case, "product_id")?)?;
        let actual = compute_fingerprint_v1(&scope, field(case, "env")?, &event)?;
        assert_eq!(
            actual,
            field(case, "expected_fingerprint")?,
            "{}",
            case["id"]
        );
    }
    Ok(())
}

// Model a single product/environment writer. Payload retention and the unexpired
// index have independent lifetimes. Only accepted outcomes can advance the row.
#[derive(Default)]
struct Writer {
    payloads: BTreeMap<String, SanitizedEnvelope>,
    unexpired: BTreeSet<String>,
    seq: u64,
    issue: Option<IssueRecord>,
}

impl Writer {
    fn ingest(&mut self, id: &str) -> TestResult<bool> {
        let raw = serde_json::to_vec(&json!({
            "schema": "traceloom-envelope/v1", "event_id": id, "timestamp_ns": 1,
            "service": "api", "level": "error", "error_type": "Failure", "message": "failure"
        }))?;
        let event = SanitizedEnvelope::parse_and_sanitize(&raw)?;
        let decision = decide_dedup(
            self.unexpired.contains(event.event_id()),
            self.unexpired.len() as u64,
            3,
        )?;
        let outcome = apply_event_to_issue(self.issue.as_ref(), &event, decision, self.seq + 1)?;
        match outcome {
            EventIngestOutcome::Deduplicated => Ok(true),
            EventIngestOutcome::Accepted(next) => {
                self.seq += 1;
                assert_eq!(next.last_seq, self.seq);
                assert_eq!(next.first_seq, 1);
                assert_eq!(next.occurrence_count, self.seq);
                assert!(self.unexpired.insert(event.event_id().into()));
                self.payloads.insert(event.event_id().into(), event);
                self.issue = Some(next);
                Ok(false)
            }
        }
    }
}

fn span_retry(case: &Value) -> TestResult {
    let suite: Value = serde_json::from_str(INGEST)?;
    let raw = field(&suite["span_cases"][0], "raw_json")?;
    let batch = SanitizedSpanBatch::parse_and_sanitize(raw.as_bytes())?;
    let mut unexpired = BTreeSet::new();
    let (mut accepted, mut duplicate) = (0, 0);
    for span in batch.spans().iter().cycle().take(2) {
        let key = ("product", "prod", &span.trace_id, &span.span_id);
        match decide_dedup(unexpired.contains(&key), unexpired.len() as u64, 1)? {
            DedupDecision::Insert => {
                assert!(unexpired.insert(key));
                accepted += 1;
            }
            DedupDecision::Duplicate => duplicate += 1,
        }
    }
    assert_eq!(case["expected_accepted"], accepted);
    assert_eq!(case["expected_deduplicated"], duplicate);
    assert_eq!(case["expect_ok"], true);
    Ok(())
}

#[test]
fn conf_002_fsm() -> TestResult {
    let suite: Value = serde_json::from_str(GROUPING)?;
    let mut writer = Writer::default();
    for case in cases(&suite, "fsm_cases", 12)? {
        let op = field(case, "op")?;
        let before = writer.issue.clone();
        if let Some(from) = case.get("from_state") {
            assert_eq!(from, before.as_ref().ok_or("missing issue")?.state.as_str());
        }
        match op {
            "span_dup" => {
                span_retry(case)?;
                continue;
            }
            "ingest_new"
            | "ingest_dup"
            | "ingest_after_resolve"
            | "ingest_on_regressed"
            | "evict_payload_then_retry_dup" => {
                let id = match op {
                    "ingest_after_resolve" => "second",
                    "ingest_on_regressed" => "third",
                    "evict_payload_then_retry_dup" => {
                        assert!(writer.payloads.remove("first").is_some());
                        "first"
                    }
                    _ => "first",
                };
                let seq = writer.seq;
                let duplicate = writer.ingest(id)?;
                assert_eq!(
                    duplicate,
                    case["expected_deduplicated"].as_bool().unwrap_or(false)
                );
                if duplicate {
                    assert_eq!(writer.issue, before);
                    assert_eq!(writer.seq, seq);
                    if op == "evict_payload_then_retry_dup" {
                        assert!(!writer.payloads.contains_key(id));
                    }
                }
            }
            "triage" | "resolve" | "mute" | "resolve_stale" | "link_ref" => {
                let row = before.as_ref().ok_or("missing issue")?;
                let (name, version) = match op {
                    "resolve_stale" => ("resolve", row.issue_version - 1),
                    "link_ref" => ("link_ref", row.issue_version),
                    _ => (op, case["expected_version"].as_u64().ok_or("missing CAS")?),
                };
                let extra = case
                    .get("ref_value")
                    .map(|v| format!(", ref_value={v}"))
                    .unwrap_or_default();
                let cmd = parse_mutation_dsl(&format!(
                    "{name}(issue_id=\"iss_001\", expected_version={version}{extra})"
                ))?;
                let outcome = apply_mutation_to_issue(row, &cmd);
                assert_eq!(case["expect_ok"], outcome.is_ok());
                match outcome {
                    Ok(next) => {
                        assert_eq!(next.issue_version, row.issue_version + 1);
                        assert_eq!(next.occurrence_count, row.occurrence_count);
                        assert_eq!(next.last_seq, row.last_seq);
                        if op == "resolve" {
                            assert_eq!(next.transition_gen, row.transition_gen + 1);
                        } else {
                            assert_eq!(next.transition_gen, row.transition_gen);
                        }
                        writer.issue = Some(next);
                    }
                    Err(err) => {
                        refusal(case, err)?;
                        assert_eq!(writer.issue, before);
                        continue;
                    }
                }
            }
            _ => return Err("unknown FSM operation".into()),
        }
        let row = writer.issue.as_ref().ok_or("missing result")?;
        if let Some(ok) = case.get("expect_ok") {
            assert_eq!(ok, true);
        }
        if let Some(state) = case.get("expected_state") {
            assert_eq!(state, row.state.as_str());
            assert_eq!(case["expected_version"], row.issue_version);
            assert_eq!(case["expected_count"], row.occurrence_count);
        }
        if let Some(generation) = case.get("expected_transition_gen") {
            assert_eq!(generation, row.transition_gen);
        }
        if let Some(state) = case.get("next_state") {
            assert_eq!(state, row.state.as_str());
        }
        if let Some(version) = case.get("next_version") {
            assert_eq!(version, row.issue_version);
        }
        if let Some(set) = case.get("sets_watermark") {
            assert_eq!(set, row.resolved_watermark_seq == Some(row.last_seq));
        }
        if let Some(increment) = case.get("increments_transition_gen") {
            let prior = before.as_ref().ok_or("no prior generation")?;
            assert_eq!(
                row.transition_gen,
                prior.transition_gen + u64::from(increment.as_bool().ok_or("increment")?)
            );
            assert_eq!(row.issue_version, prior.issue_version + 1);
        }
        if let Some(preserve) = case.get("preserves_state") {
            assert_eq!(
                preserve,
                row.state == before.as_ref().ok_or("no prior state")?.state
            );
            assert_eq!(row.ref_value.as_deref(), case["ref_value"].as_str());
        }
    }
    Ok(())
}

#[test]
fn conf_003_keys() -> TestResult {
    let suite: Value = serde_json::from_str(AUTH)?;
    for case in cases(&suite, "key_format_cases", 8)? {
        let parsed = parse_ingest_key(field(case, "raw")?);
        assert_eq!(case["expect_ok"], parsed.is_ok(), "{}", case["id"]);
        match parsed {
            Ok(key) => {
                assert_eq!(key.key_id(), field(case, "expected_key_id")?);
                let hash = key.secret_sha256();
                let mut hex = String::new();
                for b in hash {
                    write!(hex, "{b:02x}")?;
                }
                assert_eq!(hex, field(case, "expected_sha256_hex")?);
                assert!(verify_secret_sha256(key.secret_bytes(), &hash));
                assert!(!verify_secret_sha256(key.secret_bytes(), &[0; 32]));
            }
            Err(err) => assert_eq!(err, CoreError::IngestUnauthorized),
        }
    }
    assert!(!dummy_constant_time_verify());
    Ok(())
}

#[test]
fn conf_003_rbac() -> TestResult {
    let suite: Value = serde_json::from_str(AUTH)?;
    assert_eq!(preset_capabilities("superadmin"), &["*"]);
    for (cap, status) in [
        ("sso.approve", 200),
        ("sso.invite", 200),
        ("users.manage", 200),
        ("roles.manage", 403),
    ] {
        assert_eq!(evaluate_product_rbac("admin", None, "", cap), status);
    }
    for case in cases(&suite, "rbac_cases", 24)? {
        let role = field(case, "role")?;
        let grant = case["grant_product"].as_str();
        let grant_role = case.get("grant_role").and_then(Value::as_str);
        let target = field(case, "target_product")?;
        let cap = field(case, "capability")?;
        assert_eq!(
            case["expected_status"],
            evaluate_scoped_product_rbac(role, grant, grant_role, target, cap),
            "{}",
            case["id"]
        );
        match authorize_scoped_preset(role, grant, grant_role, target, cap) {
            Err(err) => refusal(case, err)?,
            Ok(()) => assert_eq!(case["expected_status"], 200),
        }
    }
    Ok(())
}

#[test]
fn conf_003_lifecycle() -> TestResult {
    let suite: Value = serde_json::from_str(AUTH)?;
    let now = 100;
    let mut old = KeyState::Active;
    let mut new = KeyState::Active;
    let mut until = None;
    for case in cases(&suite, "lifecycle_cases", 4)? {
        let result = match field(case, "op")? {
            "rotate" => {
                let seconds = case["drain_secs"].as_u64().ok_or("missing drain period")?;
                let (draining, active, deadline) = old.rotate(now, seconds)?;
                assert_eq!(deadline, now + i64::try_from(seconds)?);
                assert_eq!(serde_json::to_value(draining)?, case["old_state"]);
                assert_eq!(serde_json::to_value(active)?, case["new_state"]);
                old = draining;
                new = active;
                until = Some(deadline);
                old.authorize_ingest(deadline - 1, until)
            }
            "rotate_draining" => old.rotate(now, 1).map(|_| ()),
            "ingest_after_drain_expiry" => old.authorize_ingest(until.ok_or("deadline")?, until),
            "revoke_commit_time" => {
                new.authorize_ingest(now, None)?;
                new = new.revoke();
                let queued = new.authorize_ingest(now, None);
                let fresh = new.authorize_ingest(now + 1, None);
                assert_eq!(queued, fresh);
                queued
            }
            _ => return Err("unknown key operation".into()),
        };
        assert_eq!(case["expect_ok"], result.is_ok());
        if let Err(err) = result {
            refusal(case, err)?;
        }
    }
    Ok(())
}

#[test]
fn conf_004_registries_and_fts() -> TestResult {
    let suite: Value = serde_json::from_str(QUERY)?;
    for case in cases(&suite, "dsl_cases", 12)? {
        let dsl = field(case, "dsl")?;
        let result = match field(case, "registry")? {
            "read" => parse_read_dsl(dsl).map(|q| q.op()),
            "mutation" => parse_mutation_dsl(dsl).map(|m| m.op()),
            _ => return Err("unknown registry".into()),
        };
        assert_eq!(case["expect_ok"], result.is_ok(), "{}", case["id"]);
        match result {
            Ok(op) => assert_eq!(case["expected_op"], op),
            Err(err) => refusal(case, err)?,
        }
    }
    for case in cases(&suite, "fts_cases", 8)? {
        let parsed = FtsLiteralQuery::parse(field(case, "raw_query")?);
        assert_eq!(case["expect_ok"], parsed.is_ok(), "{}", case["id"]);
        match parsed {
            Ok(query) => assert_eq!(case["expected_match_expr"], query.match_expr()),
            Err(err) => refusal(case, err)?,
        }
    }
    Ok(())
}

#[test]
fn conf_004_quota_admission() -> TestResult {
    let suite: Value = serde_json::from_str(QUERY)?;
    let mut seen = BTreeSet::new();
    for case in cases(&suite, "quota_admission_cases", 6)? {
        let trigger = field(case, "trigger")?;
        assert!(seen.insert(trigger), "duplicate trigger {trigger}");
        let err = match trigger {
            "event_rate_exhausted" | "byte_rate_exhausted" => CoreError::RateLimited,
            "event_dedup_quota_saturated" => CoreError::DedupQuotaExceeded,
            "global_body_semaphore_full" | "writer_queue_bytes_full" => CoreError::Overloaded,
            "disk_free_below_reserve" => CoreError::InsufficientStorage,
            _ => return Err("unknown admission trigger".into()),
        };
        refusal(case, err)?;
        assert_eq!(
            case["requires_retry_after"],
            err.requires_retry_after(),
            "{trigger}"
        );
    }
    Ok(())
}

#[test]
fn scope_and_key_boundaries() -> TestResult {
    for invalid in ["", "_x", "-x", "X", "x.y", "x/", "x\n", "é"] {
        assert!(validate_product_id(invalid).is_err());
        assert!(validate_env(invalid).is_err());
    }
    validate_product_id(&"a".repeat(64))?;
    validate_env(&"0".repeat(32))?;
    assert!(validate_product_id(&"a".repeat(65)).is_err());
    assert!(validate_env(&"a".repeat(33)).is_err());
    let generated = generate_ingest_key()?;
    let id = generated.key_id().to_owned();
    let digest = generated.secret_sha256();
    let parsed = parse_ingest_key(&generated.into_plaintext())?;
    assert_eq!(parsed.key_id(), id);
    assert!(verify_secret_sha256(parsed.secret_bytes(), &digest));
    let ingest = AuthorizedIngestScope::from_verified_ingest_key("a-b", "prod_2", &id)?;
    assert_eq!(
        AuthorizedProductScope::from_ingest_scope(&ingest).product_id(),
        "a-b"
    );
    assert_eq!(ingest.key_id(), id);
    assert_eq!(ingest.env(), "prod_2");
    let (old, _, deadline) = KeyState::Active.rotate(1, 0)?;
    assert_eq!(
        old.authorize_ingest(1, Some(deadline)),
        Err(CoreError::IngestUnauthorized)
    );
    assert!(KeyState::Active.rotate(1, MAX_DRAIN_SECS + 1).is_err());
    assert_eq!(
        KeyState::Revoked.rotate(1, 0),
        Err(CoreError::KeyStateConflict)
    );
    assert_eq!(
        decide_dedup(false, 1, 1),
        Err(CoreError::DedupQuotaExceeded)
    );
    Ok(())
}

#[test]
fn strict_wire_and_nested_redaction() -> TestResult {
    assert_eq!(
        validate_transport_headers(None, None),
        Err(CoreError::UnsupportedMediaType)
    );
    validate_transport_headers(Some(""), Some("Application/JSON; charset=UTF-8"))?;
    assert_eq!(
        SanitizedSpanBatch::parse_and_sanitize(&vec![b' '; MAX_SPANS_BYTES + 1]).err(),
        Some(CoreError::PayloadTooLarge)
    );
    assert_eq!(
        SanitizedEnvelope::parse_and_sanitize(&[0xff]).err(),
        Some(CoreError::InvalidJson)
    );
    assert_eq!(
        sanitize_text("a\x1b]0;hidden\x07b\x1b]0;hidden\x1b\\c", 32, true),
        "abc"
    );
    assert_eq!(
        sanitize_text("x\u{061c}\u{200f}\u{0080}\u{007f}\nü", 32, false),
        "x\nü"
    );
    assert!(sanitize_text(&"€".repeat(12), 17, false).len() <= 17);
    let suite: Value = serde_json::from_str(INGEST)?;
    let auth: Value = serde_json::from_str(AUTH)?;
    let token = field(&auth["key_format_cases"][0], "raw")?;
    let mut event: Value = serde_json::from_str(field(&suite["envelope_cases"][3], "raw_json")?)?;
    event["problem"]["detail"] = json!(format!(
        "{token} {} \u{202e}",
        concat!("/ho", "me/hidden/src")
    ));
    event["debug_meta"] = json!({"nested": [{"password": "hidden", "other": token}]});
    let encoded = serde_json::to_string(&event)?;
    let dto = SanitizedEnvelope::parse_and_sanitize(encoded.as_bytes())?;
    assert_eq!(
        dto.problem().ok_or("problem")?.detail(),
        "[REDACTED] <HOME>/src"
    );
    let mut plain = event.clone();
    plain
        .as_object_mut()
        .ok_or("envelope")?
        .remove("debug_meta");
    let with_problem = SanitizedEnvelope::parse_and_sanitize(&serde_json::to_vec(&plain)?)?;
    let nested_bytes = dto.estimated_heap_bytes() - with_problem.estimated_heap_bytes();
    assert!(nested_bytes >= size_of::<Value>() + "[REDACTED]".len());
    plain.as_object_mut().ok_or("envelope")?.remove("problem");
    let base = SanitizedEnvelope::parse_and_sanitize(&serde_json::to_vec(&plain)?)?;
    assert!(with_problem.estimated_heap_bytes() > base.estimated_heap_bytes());
    let stored = serde_json::to_value(dto)?;
    assert!(!contains(&stored, token));
    assert!(!contains(&stored, "hidden"));
    let duplicate = encoded.replace("\"status\":422", "\"status\":400,\"status\":422");
    assert_eq!(
        SanitizedEnvelope::parse_and_sanitize(duplicate.as_bytes()).err(),
        Some(CoreError::ValidationFailed)
    );
    event["debug_meta"] = json!({"large": "x".repeat(4096)});
    assert_eq!(
        SanitizedEnvelope::parse_and_sanitize(&serde_json::to_vec(&event)?).err(),
        Some(CoreError::ValidationFailed)
    );
    Ok(())
}

#[test]
fn strict_shape_and_limits() -> TestResult {
    let suite: Value = serde_json::from_str(INGEST)?;
    let raw = field(&suite["envelope_cases"][0], "raw_json")?;
    let base = raw.strip_suffix('}').ok_or("envelope object")?;
    for extra in [
        r#""problem":null"#,
        r#""debug_meta":[]"#,
        r#""debug_meta":{"a":{"b":1,"b":2}}"#,
        r#""debug_meta":{"a":1,"a\u200e":2}"#,
        r#""tags":{"x":"a","x":"b"}"#,
        r#""frames":[["m","f","p",1,2,true]]"#,
        r#""fingerprint_hint":[""]"#,
        r#""release_sha":"""#,
        r#""span_id":"0000000000000000""#,
    ] {
        let wire = format!("{base},{extra}}}");
        assert_eq!(
            SanitizedEnvelope::parse_and_sanitize(wire.as_bytes()).err(),
            Some(CoreError::ValidationFailed)
        );
    }
    let mut input: Value = serde_json::from_str(raw)?;
    let mut meta = serde_json::Map::new();
    for i in 0..16 {
        meta.insert(format!("k{i}"), json!([true, 1, -1, 0.5, null]));
    }
    input["debug_meta"] = Value::Object(meta);
    let frame = json!({"module": "m", "function": "f", "path": "p"});
    input["frames"] = json!(vec![frame; 64]);
    input["message"] = json!("é".repeat(1024));
    let dto = SanitizedEnvelope::parse_and_sanitize(&serde_json::to_vec(&input)?)?;
    assert_eq!(dto.frames().len(), 64);
    assert_eq!(dto.top_frames_fts_text(), "m f p m f p m f p");
    assert_eq!(dto.debug_meta(), input.get("debug_meta"));
    input["debug_meta"]["overflow"] = json!(0);
    assert_eq!(
        SanitizedEnvelope::parse_and_sanitize(&serde_json::to_vec(&input)?).err(),
        Some(CoreError::ValidationFailed)
    );
    Ok(())
}

#[test]
fn normalization_boundaries() {
    assert_eq!(normalize_frame_path(r"D:\build\source.rs:4:2"), "source.rs");
    assert_eq!(
        normalize_frame_path("<HOME>/repo/src/main.rs:123"),
        "repo/src/main.rs"
    );
    assert_eq!(
        normalize_function("module::run::{{closure}}#12::h0123456789abcdef"),
        "module::run"
    );
    assert_eq!(
        normalize_message("x1234 1234 123 0xff 192.0.2.1"),
        "x1234 <NUM> 123 <HEX> <IP>"
    );
    assert_eq!(
        sanitize_text(concat!(r"c:\uSE", r"RS\hidden\dir\file"), 64, true),
        "<HOME>/dir/file"
    );
}

#[test]
fn other_refusals() -> TestResult {
    for (error, status, code) in [
        (CoreError::Unauthorized, 401, "UNAUTHORIZED"),
        (CoreError::ProductExists, 409, "PRODUCT_EXISTS"),
        (CoreError::InvalidTransition, 422, "INVALID_TRANSITION"),
        (CoreError::DedupQuotaExceeded, 429, "DEDUP_QUOTA_EXCEEDED"),
        (CoreError::RateLimited, 429, "RATE_LIMITED"),
        (CoreError::Overloaded, 503, "OVERLOADED"),
        (CoreError::InsufficientStorage, 507, "INSUFFICIENT_STORAGE"),
    ] {
        refusal(
            &json!({"expected_status": status, "expected_code": code}),
            error,
        )?;
    }
    Ok(())
}

#[test]
fn closed_queries_and_output_bounds() -> TestResult {
    for bad in [
        "issues() take 0",
        "issues() take 1001",
        "issues(product_id=other)",
        "issues(env=prod, env=dev)",
        "stats(); stats()",
        "detail(issue_id=\"\")",
        "trace(trace_id=short)",
        "issues() skip 1",
    ] {
        assert_eq!(parse_read_dsl(bad), Err(CoreError::InvalidQuery));
    }
    for bad in [
        "resolve(issue_id=x, expected_version=0)",
        "mute(issue_id=x, expected_version=2, dry_run=true)",
        "triage(issue_id=x, expected_version=1, expected_version=2)",
        "link_ref(issue_id=x, expected_version=1)",
    ] {
        assert_eq!(parse_mutation_dsl(bad), Err(CoreError::InvalidQuery));
    }
    assert!(matches!(
        parse_read_dsl("events(issue_id=x) take 7")?,
        ReadQuery::Events { take: 7, .. }
    ));
    for bad in [
        "AND",
        "not",
        "a ^b",
        "a \"b",
        "x\"y",
        "a:b",
        "a\0b",
        "\u{202e}",
        "\u{202e}alpha",
        "\u{2066}beta",
        "x\u{200f}y",
        "\"x\u{061c}\"",
    ] {
        assert_eq!(FtsLiteralQuery::parse(bad), Err(CoreError::InvalidQuery));
    }
    assert_eq!(FtsLiteralQuery::parse("مرحبا")?.match_expr(), "\"مرحبا\"");
    assert!(FtsLiteralQuery::parse(&"a".repeat(257)).is_err());
    assert_eq!(
        FtsLiteralQuery::parse("\"pool timeout\" retry")?.match_expr(),
        "\"pool timeout\" \"retry\""
    );
    Ok(())
}

#[test]
fn conf_007_webhook() -> TestResult {
    use traceloom_core::webhook::*;

    let suite: Value = serde_json::from_str(include_str!(
        "../../../vectors/conf-007-webhook-outbox.json"
    ))?;
    for row in cases(&suite, "notification_id_cases", 4)? {
        let actual = compute_notification_id_v1(
            field(row, "product_id")?,
            field(row, "issue_id")?,
            row["transition_gen"].as_u64().ok_or("generation")?,
        );
        assert_eq!(
            actual,
            field(row, "expected_notification_id")?,
            "{}",
            row["id"]
        );
    }
    for row in cases(&suite, "ssrf_url_cases", 8)? {
        let raw = field(row, "url")?;
        let result = validate_webhook_url(raw, row["allow_loopback_http"].as_bool().ok_or("flag")?);
        if row["expect_ok"].as_bool().ok_or("URL verdict")? {
            assert_eq!(result?, raw);
        } else {
            let mut case = row.clone();
            case["expected_status"] = json!(422);
            refusal(&case, result.err().ok_or("accepted blocked URL")?)?;
        }
    }
    for row in cases(&suite, "ssrf_ip_cases", 14)? {
        let ip = field(row, "ip")?.parse()?;
        let allow = row["allow_loopback"].as_bool().ok_or("flag")?;
        assert_eq!(
            is_ip_allowed(ip, allow),
            row["expect_allow"],
            "{}",
            row["id"]
        );
    }
    for row in cases(&suite, "retry_and_payload_cases", 6)? {
        match field(row, "kind")? {
            "backoff" => {
                let attempt = serde_json::from_value(row["attempt"].clone())?;
                assert_eq!(webhook_backoff_secs(attempt), row["expected_delay_secs"]);
            }
            "status" => {
                let status = serde_json::from_value(row["http_status"].clone())?;
                let actual = match classify_webhook_status(status) {
                    WebhookOutcome::Delivered => "delivered",
                    WebhookOutcome::Retry => "retry",
                    WebhookOutcome::Dropped => "dropped",
                };
                assert_eq!(actual, field(row, "expected_outcome")?);
            }
            _ => return Err("unknown webhook case".into()),
        }
    }
    let payload = WebhookPayload {
        notification_id: compute_notification_id_v1("demo", "iss_a", 1),
        product: "demo".into(),
        env: "prod".into(),
        issue_key: "iss_a".into(),
        state: WebhookState::Open,
        error_type: "Timeout".into(),
        release_sha: None,
        issue_url: "/ui?product=demo&issue=iss_a".into(),
    };
    let mut wire = serde_json::to_value(&payload)?;
    let keys = cases(&suite, "allowed_payload_keys", 8)?;
    assert_eq!(wire.as_object().ok_or("payload")?.len(), keys.len());
    for key in keys {
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .ok_or("object")?
            .remove(key.as_str().ok_or("key")?);
        assert!(serde_json::from_value::<WebhookPayload>(missing).is_err());
    }
    assert_eq!(
        serde_json::from_value::<WebhookPayload>(wire.clone())?,
        payload
    );
    let mut invalid = wire.clone();
    invalid["state"] = json!("resolved");
    assert!(serde_json::from_value::<WebhookPayload>(invalid).is_err());
    wire["message"] = json!("forbidden");
    assert!(serde_json::from_value::<WebhookPayload>(wire).is_err());
    Ok(())
}

#[test]
fn webhook_destination_boundaries() -> TestResult {
    use traceloom_core::webhook::*;

    for ip in [
        "::ffff:0:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2001::1",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "2001:1ff::1",
        "fec0::1",
        "feff::1",
    ] {
        assert!(!is_ip_allowed(ip.parse()?, true), "{ip}");
        assert_eq!(
            validate_webhook_url(&format!("https://[{ip}]/x"), true),
            Err(CoreError::ValidationFailed),
            "{ip}"
        );
    }
    assert!(is_ip_allowed("2001:200::1".parse()?, false));
    for ip in [
        "0.1.2.3",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.1.1",
        "198.19.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "ff02::1",
        "2001:db8::1",
        "100::2",
        "::10.0.0.1",
        "::ffff:192.168.1.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::10.1.2.3",
        "64:ff9b:1:a9fe:a9:fe00::",
    ] {
        assert!(!is_ip_allowed(ip.parse()?, true), "{ip}");
    }
    for ip in [
        "::8.8.8.8",
        "::ffff:8.8.8.8",
        "64:ff9b::8.8.8.8",
        "64:ff9b:1::8.8.8.8",
    ] {
        assert!(is_ip_allowed(ip.parse()?, false), "{ip}");
    }
    for raw in [
        "",
        "https://",
        "https:///example.org",
        "https://localhost.",
        "https://a.localhost",
        "https://[::1]",
        "https://[::ffff:169.254.169.254]",
        "https://127.1/",
        "https://2130706433",
        "https://0x7f000001",
        "https://%31%32%37.0.0.1",
        "https://example.org:0",
        "https://example.org:65536",
        "https://example.org:",
        "https://example.org/a b",
        "https://example.org/\n",
        "https://example.org\\path",
    ] {
        assert_eq!(
            validate_webhook_url(raw, false),
            Err(CoreError::ValidationFailed),
            "{raw}"
        );
    }
    assert!(validate_webhook_url("http://127.0.0.2", true).is_err());
    assert!(validate_webhook_url("http://[::1]:80/hook", true).is_ok());
    assert_eq!(
        validate_webhook_url("http://LOCALHOST/X?a=B", true)?,
        "http://localhost/X?a=B"
    );
    let full = format!("https://example.org/{}", "x".repeat(2028));
    assert_eq!(full.len(), 2048);
    assert!(validate_webhook_url(&full, false).is_ok());
    assert!(validate_webhook_url(&(full + "x"), false).is_err());
    for status in [408, 429, 500, 599] {
        assert_eq!(classify_webhook_status(status), WebhookOutcome::Retry);
    }
    assert_eq!(classify_webhook_status(302), WebhookOutcome::Dropped);
    Ok(())
}
