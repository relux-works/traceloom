<!-- spec-sync: key=CONF-007 type=conformance state=accepted rev_no=1 rev_id=rev_6cdittchych2icqq6ftqumpvce -->

> **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_6cdittchych2icqq6ftqumpvce`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)

# CONF-007: Webhook Outbox Idempotency, SSRF Refusal & Minimal Payload Conformance Suite

## 1. Scope & Non-Goals
Executable language-neutral conformance vector suite (`vectors/conf-007-webhook-outbox.json`) verifying `SPEC-007` webhook `notification_id` hashing, SSRF URL and IP/IPv6-mapped-IPv4 blocking, minimal 8-field metadata-only payloads, and retry/drop classification.

## 2. Terminology & Rules
Normative terms ("MUST", "MUST NOT", "REQUIRED") follow RFC 2119 and RFC 8174. Every case in `vectors/conf-007-webhook-outbox.json` MUST be executed by `traceloom-core` and `traceloom-server` conformance tests.

## 3. State Machine & Data Model
Four vector groups: `notification_id_cases` (4 cases), `ssrf_url_cases` (8 cases), `ssrf_ip_cases` (14 cases), `retry_and_payload_cases` (6 cases) totaling 32 cases.

## 4. Closed Contract & Refusal Codes
All disallowed URLs/IPs MUST fail closed (`VALIDATION_FAILED` at config time, SSRF drop at connect time). Outbound webhook payloads MUST contain ONLY the closed 8 metadata fields and MUST exclude raw event messages, stacktraces, tags, and secrets.

## 5. Honest Threat Model
Covers SSRF against RFC 1918, loopback, link-local cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6 ULA/link-local/loopback, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:10.0.0.1`), plus permanent 4xx non-retry and metadata-only payload redaction.

## 6. Conformance Matrix
| Group | Count | Target |
|---|---:|---|
| `notification_id_cases` | 4 | `traceloom-core::webhook` |
| `ssrf_url_cases` | 8 | `traceloom-core::webhook` |
| `ssrf_ip_cases` | 14 | `traceloom-core::webhook` & `traceloom-server::webhook` |
| `retry_and_payload_cases` | 6 | `traceloom-core::webhook` & `traceloom-store` |
