# TraceLoom — Unified Compiled Specification

- **Board Sequence (`board_seq`):** `6`
- **Published Nodes:** `2` (`1` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: TraceLoom Foundational Architecture & Security Invariants](./specs/AXIOM-001.md) (`accepted`)
- **5. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Native JSON Ingest Protocols & Mandatory Server-Side Sanitized DTO Boundary](./specs/SPEC-001.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: TraceLoom Foundational Architecture & Security Invariants

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r1` (`rev_7pjji7uyeoxtrdprxsr44ewkw4`)
- **Supports:** `SPEC-001`

# AXIOM-001: TraceLoom Foundational Architecture & Security Invariants

## 1. Scope & Non-Goals
This axiom establishes the non-negotiable architectural, security, durability, and parity invariants governing all TraceLoom specifications (`SPEC-001` through `SPEC-005`), conformance suites (`CONF-001` through `CONF-005`), server binaries, CLI tools, and platform client SDKs.

**Non-Goals (Stage 1):** Sentry wire/DSN compatibility, OTLP/HTTP JSON ingest, public browser ingest credentials, durable offline SDK disk spools, DWARF/source-map symbolication daemons, session replay, continuous profiling, external broker/OLAP dependencies, and formal proof toolchains.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-AX-001` (Single-Binary Agents-First Architecture):** The collector server and CLI MUST operate as low-footprint single binaries backed by local SQLite WAL and external-content FTS5, prioritizing deterministic machine-readable queries, mutations, and literal search.
2. **`TL-AX-002` (Zero Browser Ingest Keys):** Write-only `tlk_` ingest keys MUST remain strictly server-side credentials and MUST NEVER be embedded in browser bundles or client-side browser storage.
3. **`TL-AX-003` (Mandatory Server-Side Sanitized DTO Boundary):** Untrusted telemetry payloads MUST pass through a fail-closed validation and redaction boundary producing typed `SanitizedEnvelope` / `SanitizedSpanBatch` DTOs before reaching SQLite, FTS5, fingerprinting, server logs, CLI output, or future UI/webhook surfaces.
4. **`TL-AX-004` (Non-Bypassable Multi-Product Isolation):** Every storage read, write, search, aggregation, pagination, mutation, and key-administration operation MUST require a typed `AuthorizedProductScope` verified via product-qualified keys and indistinguishable `404` responses for absent or inaccessible objects.
5. **`TL-AX-005` (Full Commit Durability):** Ingest acknowledgment (`202 Accepted`) MUST occur strictly after a durable `PRAGMA synchronous = FULL` SQLite commit; durability MUST NOT be silently downgraded to meet latency targets.
6. **`TL-AX-006` (Cross-Language Conformance Parity & Public Neutrality):** Wire formats, fingerprinting, RBAC/key checks, query/FTS semantics, and client retry rules MUST be pinned in shared language-neutral JSON conformance fixtures (`vectors/`) and all repository content MUST remain free of organization-internal names, hosts, or secrets.

## 3. Data Model & Subsystem Boundaries
TraceLoom decomposes into abstract, strictly layered boundaries:
- **Core Domain (`traceloom-core`):** Pure validation, sanitization, canonical fingerprinting, key-format parsing, and DSL translation contracts.
- **Storage Engine (`traceloom-store`):** Single serialized SQLite WAL/FTS5 writer with adaptive microbatching and bounded read pool.
- **HTTP/Auth Perimeter (`traceloom-server`):** Dual-perimeter HTTP server separating write-only `tlk_` ingest from identity-federated product RBAC.
- **Agent CLI (`traceloom-cli`) & Thin Clients (`traceloom-rs`):** Zero-bloat command-line triage and non-blocking bounded-ring telemetry capture.

## 4. Closed Contract & Refusal Codes
Violations of foundational invariants MUST fail closed using closed RFC 9457 `ProblemDetails` envelopes with canonical HTTP status codes (`400`, `401`, `403`, `404`, `409`, `413`, `415`, `422`, `429`, `500`, `503`, `507`) and zero echoed untrusted secrets.

## 5. Honest Threat Model
- **TCB:** Host OS kernel, `0700` data directory and `0600` storage/journal files, identity-verification SDK, redaction primitives, and the TraceLoom server binary.
- **Adversaries:** Compromised server holding a single `(product_id, env)` write-only key; untrusted browser clients; authenticated session holders attempting cross-product lateral access or privilege escalation; unauthenticated network flooders.

## 6. Conformance Matrix
| Rule ID | Governing Spec | Verification |
|---|---|---|
| `TL-AX-001` | `SPEC-004` | Offloaded capacity benchmark (`>= 500 events/s`, `>= 110s`, `synchronous = FULL`) |
| `TL-AX-002` | `SPEC-003`, `SPEC-005` | Auth perimeter tests + zero browser-key policy |
| `TL-AX-003` | `SPEC-001` | `CONF-001` vector suite + zero-leak canaries |
| `TL-AX-004` | `SPEC-003`, `SPEC-004` | `CONF-003`, `CONF-004` + live 2-product Real-Seam smoke |
| `TL-AX-005` | `SPEC-002`, `SPEC-004` | Crash/restart durable dedup & post-commit ACK tests |
| `TL-AX-006` | `SPEC-001..005` | `vectors/manifest.sha256` + public hygiene scan |

---

## 5. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-001: Native JSON Ingest Protocols & Mandatory Server-Side Sanitized DTO Boundary

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r1` (`rev_lqzghy25ccgmsr5ncrwzngoxrm`)
- **Grounded On:** `AXIOM-001`

# SPEC-001: Native JSON Ingest Protocols & Mandatory Server-Side Sanitized DTO Boundary

## 1. Scope & Non-Goals
This specification defines the normative Stage-1 ingest wire schemas (`traceloom-envelope/v1` and `traceloom-spans/v1`), HTTP transport framing rules, and the mandatory server-side validation and sanitization boundary producing immutable `SanitizedEnvelope` and `SanitizedSpanBatch` DTOs.

**Non-Goals:** OTLP/HTTP JSON or protobuf ingest, Sentry envelope compatibility, compressed request body decoding (`gzip`/`deflate`/`zstd`/`br`), and DWARF/source-map symbolication.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-ING-001` (Native JSON Only & Compression Refusal):** Ingest endpoints (`POST /v1/ingest/envelope`, `POST /v1/ingest/spans`) MUST require `Content-Type` essence `application/json` (refusing others with `415 UNSUPPORTED_MEDIA_TYPE`) and MUST reject any non-identity `Content-Encoding` header with `415 UNSUPPORTED_CONTENT_ENCODING` before reading the request body.
2. **`TL-ING-002` (Hard Payload Size & Structural Caps):** Envelope requests MUST NOT exceed `262,144` bytes (`256 KiB`); span batch requests MUST NOT exceed `524,288` bytes (`512 KiB`). Oversized payloads MUST fail closed with `413 PAYLOAD_TOO_LARGE` without buffering past the cap. Both schemas MUST use closed field allowlists (`deny_unknown_fields`), rejecting unknown fields with `400 UNKNOWN_FIELD`.
3. **`TL-ING-003` (Bounded Collection & Scalar Limits):** Envelopes MUST enforce: `schema == "traceloom-envelope/v1"`, valid UUID/safe token `event_id` (`1..=64` ASCII `[A-Za-z0-9._-]`), `service` (`1..=64`), `error_type` (`1..=128`), `message` (`<= 2048` UTF-8 bytes), optional `release_sha` (`1..=64`), `level` in `{debug, info, warn, error, fatal}`, `frames.len() <= 64`, `breadcrumbs.len() <= 32`, `tags.len() <= 32`, `fingerprint_hint.len() <= 4` (each token `1..=64` bytes), optional valid W3C `trace_id` (32 lowercase hex, non-zero) and `span_id` (16 lowercase hex, non-zero). Span batches MUST enforce `schema == "traceloom-spans/v1"`, `1 <= spans.len() <= 128`, per-span `attributes.len() <= 32`, and valid W3C `trace_id`, `span_id`, optional `parent_span_id`, `start_ns <= end_ns`.
4. **`TL-ING-004` (Closed RFC 9457 Embedded Problem Preservation):** When `problem` is present on an envelope, the server MUST preserve its original raw JSON slice (`Box<RawValue>`) and validate it strictly via `obs_kit_rs::problem::ProblemDetails::from_json_bytes` (closed 7-field profile, 5xx unconditional masking, 4xx scrubbing). Grouping MUST use validated diagnostic fields rather than masked 5xx boilerplate.
5. **`TL-ING-005` (Payload Trace Context Independence):** Inbound telemetry `trace_id` and `span_id` MUST be preserved independently of the collector HTTP handler's own W3C `ObsTraceLayer` request context.
6. **`TL-ING-006` (Mandatory Server-Side Sanitized DTO Boundary):** Only validated `SanitizedEnvelope` and `SanitizedSpanBatch` values produced by the core sanitizer MAY enter storage, FTS5 indexing, fingerprinting, server logs, or query responses. Sanitization MUST apply:
   - `obs-kit-rs` 7-pass linear-time credential/PII scrubbing,
   - collector-specific `tlk_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}` token replacement with `[REDACTED]`,
   - host home-path reduction (`/Users/<name>/...`, `/home/<name>/...`, `C:\Users\<name>\...` -> `<HOME>/...`),
   - stripping of Unicode BiDi overrides/isolates (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`), Unicode C0/C1/DEL control chars, and ANSI CSI/OSC escape sequences (`ESC [...]`),
   - `single_line = true` normalization on single-line identifiers, labels, error types, frame fields, and tags.
7. **`TL-ING-007` (Zero Untrusted Echo on Refusal):** Malformed, unknown-field, or schema-invalid payloads MUST return structured RFC 9457 refusals (`400`, `413`, `415`, `422`) without echoing raw untrusted input bytes or field values.

## 3. State Machine & Data Model
`RawBytes` --(framing & size cap)--> `ParsedRawEnvelope` --(closed schema + ProblemDetails raw check + multi-pass sanitization)--> `SanitizedEnvelope` (immutable, private constructor inside `traceloom-core`).
`RawBytes` --(framing & size cap)--> `ParsedRawSpanBatch` --(closed schema + W3C IDs + multi-pass sanitization)--> `SanitizedSpanBatch` (immutable, private constructor inside `traceloom-core`).
Optional schema seam: `debug_meta` (bounded optional map/list) and `release_sha` are accepted and stored sanitized for future Stage-2 symbolication without performing symbolication in Stage 1.

## 4. Closed Contract & Refusal Codes
| HTTP Status | `code` | Trigger |
|---|---|---|
| `415` | `UNSUPPORTED_CONTENT_ENCODING` | Non-identity `Content-Encoding` header |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | `Content-Type` essence != `application/json` |
| `413` | `PAYLOAD_TOO_LARGE` | Raw body exceeds `256 KiB` (envelope) or `512 KiB` (spans) |
| `400` | `INVALID_JSON` | Invalid UTF-8 or malformed JSON syntax |
| `400` | `UNKNOWN_FIELD` | Undeclared field at root or nested object |
| `422` | `VALIDATION_FAILED` | Schema version mismatch, missing required field, invalid W3C ID/problem, or limit exceeded |

## 5. Honest Threat Model
- **Threats Mitigated:** Decompression bombs (blocked via 415 before decode), terminal/UI spoofing via ANSI ESC and BiDi overrides, credential/PII leakage (`tlk_` keys, Bearer/Basic/JWT/URL userinfo/emails, host usernames in paths), reflection of attacker payloads in error responses, and 5xx detail leakage through nested `ProblemDetails`.
- **Residual Risks:** Novel unstructured secrets not matching deterministic scrubbers remain consumer custody via client-side `Redacted<T>`.

## 6. Conformance Matrix
| Vector Group (`CONF-001`) | Requirement | Expected Result |
|---|---|---|
| `env_valid_*` | `TL-ING-003..006` | Produces canonical `SanitizedEnvelope`, strips BiDi/ANSI/home/`tlk_`, masks 5xx `problem` |
| `env_refusal_*` | `TL-ING-001,002,004,007` | Exact refusal code (`415`/`413`/`400`/`422`), zero untrusted echo |
| `span_valid_*` / `span_refusal_*` | `TL-ING-003,005,006` | Validates W3C IDs, `start_ns <= end_ns`, attribute caps & scrubbing |

---

