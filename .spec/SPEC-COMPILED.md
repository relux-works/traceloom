# TraceLoom — Unified Compiled Specification

- **Board Sequence (`board_seq`):** `245`
- **Published Nodes:** `17` (`16` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: TraceLoom Foundational Architecture & Security Invariants](./specs/AXIOM-001.md) (`accepted`)
- **5. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Native JSON Ingest Protocols & Mandatory Server-Side Sanitized DTO Boundary](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-002` — SPEC-002: Fingerprinting, Transactional Event/Span Deduplication, Issue FSM & Versioned Resolution](./specs/SPEC-002.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: Dual Auth Perimeter, Federated Product-Scoped RBAC, Global Admin Least Privilege & Write-Only Key Custody](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Single-Writer Microbatched SQLite Storage, Admission Control, Scoped SQL & Literal-Only FTS5](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — SPEC-005: Thin Non-Blocking Platform Client Contract & traceloom-rs Reference Adapter](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — SPEC-006: Embedded Strictly Read-Only WebUI, Fleet Projects Overview Board API & Strict CSP/Origin/Host Enforcement](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — SPEC-007: Optional Per-Product SSRF-Hardened Webhook Outbox & Minimal Metadata Delivery Contract](./specs/SPEC-007.md) (`accepted`)
  - [`SPEC-008` — SPEC-008: CLI Ergonomics (admin sso), Native SealLink Keystore Login & Curator attach-provider (slot=telemetry)](./specs/SPEC-008.md) (`accepted`)
- **9. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: Native JSON Ingest & Server-Side Sanitized DTO Conformance Suite](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: Fingerprinting, Transactional Dedup & Issue FSM Conformance Suite](./specs/CONF-002.md) (`accepted`)
  - [`CONF-003` — CONF-003: Dual Auth Perimeter, Product & Global Admin RBAC & Key Custody Conformance Suite](./specs/CONF-003.md) (`accepted`)
  - [`CONF-004` — CONF-004: Scoped SQL Translation, Literal-Only FTS5 & Quota Admission Conformance Suite](./specs/CONF-004.md) (`accepted`)
  - [`CONF-005` — CONF-005: Thin Client Retry Classification, Backoff & Ring Drop Conformance Suite](./specs/CONF-005.md) (`accepted`)
  - [`CONF-006` — CONF-006: WebUI Read-Only CSP, Overview Board, Origin/Host & DOM Hygiene Conformance Suite](./specs/CONF-006.md) (`accepted`)
  - [`CONF-007` — CONF-007: Webhook Outbox Idempotency, SSRF Refusal & Minimal Payload Conformance Suite](./specs/CONF-007.md) (`accepted`)
  - [`CONF-008` — CONF-008: CLI Identity Administration, Native Keystore Login & Curator Attachment Provider Conformance Suite](./specs/CONF-008.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: TraceLoom Foundational Architecture & Security Invariants

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r1` (`rev_7pjji7uyeoxtrdprxsr44ewkw4`)
- **Supports:** `SPEC-001`, `SPEC-002`, `SPEC-003`, `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-008`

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
- **Supports:** `CONF-001`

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

### SPEC-002: Fingerprinting, Transactional Event/Span Deduplication, Issue FSM & Versioned Resolution

- **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r1` (`rev_rmjhwchleq22yrnfcjanqhzove`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-002`

# SPEC-002: Fingerprinting, Transactional Event/Span Deduplication, Issue FSM & Versioned Resolution

## 1. Scope & Non-Goals
This specification defines the authoritative server-side v1 fingerprinting algorithm, transactional deduplication tables (`event_dedup`, `span_dedup`), per-product monotonic `server_seq` allocation, Issue FSM transitions (`open`, `triaged`, `muted`, `resolved`, `regressed`), and optimistic-concurrency (CAS) resolution semantics.

**Non-Goals:** Cross-product or cross-environment grouping, release-SHA chronological ordering, heuristic ML clustering, and external distributed sequence coordinators.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-GRP-001` (Canonical `u32` Big-Endian Length-Prefixed v1 Fingerprint):** Every event fingerprint MUST be computed exclusively on the server from `SanitizedEnvelope` plus `AuthorizedProductScope` as lowercase 64-char hex `SHA-256` over:
   `enc("v1") || enc(product_id) || enc(env) || enc(service) || enc(error_type) || enc(frames_or_msg_tuple) || enc(hint_tuple)`
   where `enc(b) = (b.len() as u32).to_be_bytes() || b`.
   - `frames_or_msg_tuple`: when `frames` is non-empty, select up to the top `3` frames with `in_app == true` (falling back to the top `3` frames if none have `in_app == true`), encoded as `enc("frames") || (count as u32).to_be_bytes() || for each frame: enc(module) || enc(norm_function) || enc(norm_path)`.
   - `norm_path`: strip `<HOME>/`, Windows drive prefixes, leading `/`, and strip `:line`/`:line:col` suffixes; retain repo-relative path (or basename if path contains no recognized relative segment).
   - `norm_function`: strip Rust/closure hash suffixes (`::h[0-9a-f]{16}`, `{{closure}}#N`) and hex addresses (`0x[0-9a-fA-F]+`).
   - When `frames` is empty, encode `enc("message") || enc(norm_message)` where `norm_message` collapses hex `0x[0-9a-fA-F]+` -> `<HEX>`, UUIDs -> `<UUID>`, ISO-8601 timestamps -> `<TS>`, IPv4 addresses -> `<IP>`, and standalone 4+ digit integers -> `<NUM>`.
   - `hint_tuple`: `(hints.len() as u32).to_be_bytes() || for each hint: enc(hint)` (bounded to `<= 4` sanitized tokens `<= 64 B`). Because `(product_id, env, service)` are always prefixed, client hints CANNOT escape tenant, environment, or service isolation.
2. **`TL-GRP-002` (Independent Transactional Event Deduplication):** Inside the single serialized SQLite writer transaction, the server MUST check `event_dedup` under `UNIQUE(product_id, env, event_id)`:
   - If an unexpired matching row exists, the writer MUST NOT allocate a new `server_seq`, MUST NOT increment `occurrence_count`, MUST NOT alter Issue FSM state, and MUST NOT update FTS5; it MUST return `202 Accepted` with `{"status":"accepted","deduplicated":true}`.
   - If no row exists and the product's unexpired `event_dedup` row count has reached `max_event_dedup_rows`, the writer MUST fail closed (`429 DEDUP_QUOTA_EXCEEDED` or `503`) and MUST NOT evict unexpired dedup keys.
   - Otherwise, insert `(product_id, env, event_id, accepted_seq, expires_at)` with `expires_at = now_unix + dedup_ttl_secs` (default `86400s` = `24h`). Unexpired `event_dedup` rows MUST survive raw payload ring-buffer eviction.
3. **`TL-GRP-003` (Monotonic Per-Product `server_seq`):** Each unique accepted event MUST allocate a strictly monotonic per-product `server_seq` (`INTEGER >= 1`) persisted in `product_sequences` inside the same writer commit transaction.
4. **`TL-GRP-004` (Issue Upsert & Watermark-Driven Regression):** Upsert `issues` keyed by `UNIQUE(product_id, env, fingerprint)`:
   - New issue: `state = 'open'`, `issue_version = 1`, `transition_gen = 1`, `first_seq = last_seq = server_seq`, `occurrence_count = 1`, `resolved_watermark_seq = NULL`.
   - Existing issue: `occurrence_count += 1`, `last_seq = server_seq`, `last_release_sha = release_sha`, `issue_version += 1`.
   - Regression rule: if `state == 'resolved'` AND `server_seq > resolved_watermark_seq`, transition atomically to `state = 'regressed'` and increment `transition_gen += 1`. `release_sha` MUST NEVER be treated as a chronological clock.
5. **`TL-GRP-005` (CAS Versioned Mutations & Resolution):** Issue mutations (`triage`, `resolve`, `mute`, `link_ref`) MUST require `expected_version` (exact match against `issues.issue_version`, returning `409 VERSION_CONFLICT` on mismatch).
   - `resolve` sets `state = 'resolved'`, `resolved_watermark_seq = last_seq`, `issue_version += 1`, `transition_gen += 1`.
   - `triage` transitions `open|regressed|muted|triaged -> triaged` (optionally setting `assignee`/`priority`).
   - `mute` transitions `open|triaged|regressed -> muted`.
   - `link_ref` attaches a sanitized external tracking reference without changing `state`.
6. **`TL-GRP-006` (Transactional Span Deduplication):** `traceloom-spans/v1` ingestion MUST deduplicate spans using `UNIQUE(product_id, env, trace_id, span_id)` in a dedicated `span_dedup` table with independent `dedup_ttl_secs` (`INSERT OR IGNORE`, returning idempotent `202 Accepted` with accepted/deduplicated counts, failing closed on unexpired `span_dedup` quota saturation).

## 3. State Machine & Data Model
| Current State | Trigger | Guard | Next State | Side Effects |
|---|---|---|---|---|
| `(none)` | Unique event ingest | `event_dedup` miss | `open` | `server_seq++`, `version=1`, `transition_gen=1` |
| `open` / `triaged` / `muted` / `regressed` | `triage` mutation | `expected_version == issue_version` | `triaged` | `version += 1` |
| `open` / `triaged` / `regressed` | `mute` mutation | `expected_version == issue_version` | `muted` | `version += 1` |
| `open` / `triaged` / `muted` / `regressed` | `resolve` mutation | `expected_version == issue_version` | `resolved` | `resolved_watermark_seq = last_seq`, `version += 1`, `transition_gen += 1` |
| `resolved` | Unique event ingest | `server_seq > resolved_watermark_seq` | `regressed` | `occurrence_count += 1`, `last_seq = server_seq`, `version += 1`, `transition_gen += 1` |
| `any` | Duplicate `event_id` | `event_dedup` hit (unexpired) | unchanged | Zero sequence, count, FSM, or FTS mutation |

## 4. Closed Contract & Refusal Codes
| HTTP Status | `code` | Trigger |
|---|---|---|
| `202` | `ACCEPTED` | Durable commit succeeded (`deduplicated: true|false`) |
| `409` | `VERSION_CONFLICT` | `expected_version` does not match current `issue_version` |
| `429` | `DEDUP_QUOTA_EXCEEDED` | Product unexpired `event_dedup` or `span_dedup` cap reached |
| `422` | `INVALID_TRANSITION` | Disallowed FSM mutation or invalid arguments |

## 5. Honest Threat Model
- **Threats Mitigated:** Duplicate retry inflation across ring turnover (independent `event_dedup` TTL), silent loss of concurrent failures during resolution (`409` CAS), cross-env/cross-product grouping collisions (`u32` big-endian framing prevents tuple concatenation ambiguity), and dedup-table eviction attacks (fail-closed quota).
- **Residual Risks:** Out-of-order delayed offline events arriving after resolution trigger a regression in server-arrival order by design (explicitly documented).

## 6. Conformance Matrix
| Vector Group (`CONF-002`) | Requirement | Expected Result |
|---|---|---|
| `fp_*` | `TL-GRP-001` | Exact canonical SHA-256 hex parity for frames, in-app precedence, message normalization, hints, and env isolation |
| `dedup_*` | `TL-GRP-002,003,006` | Duplicate retries yield `deduplicated=true` and zero count/seq drift even after payload eviction |
| `fsm_*` | `TL-GRP-004,005` | `resolved -> regressed` on post-watermark event, `409 VERSION_CONFLICT` on stale resolve |

---

### SPEC-003: Dual Auth Perimeter, Federated Product-Scoped RBAC, Global Admin Least Privilege & Write-Only Key Custody

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r5` (`rev_b3ecyi4buqi2yo3o44jzuur5d4`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-003`

# SPEC-003: Dual Auth Perimeter, Federated Product-Scoped RBAC, Global Admin Least Privilege & Write-Only Key Custody

## 1. Scope & Non-Goals
This specification defines TraceLoom's dual authentication perimeter separating write-only `tlk_` ingest keys from federated identity SSO sessions, the closed 16-capability RBAC catalog wired into the shared identity-provider `RoleRegistry` (including the built-in global `admin` role for least-privilege product onboarding and identity administration), crash- and revocation-safe creator provisioning, non-bypassable `AuthorizedProductScope` storage isolation, and `tlk_` key format, rotation, and commit-time revocation semantics.

**Non-Goals:** Public browser ingest credentials, OAuth2/OIDC third-party identity brokers, permissive cross-origin CORS, ambient fleet-wide operational permissions on global `admin`, and unauthenticated read/search endpoints.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-AUTH-001` (Strict Route Perimeter Separation):**
   - `GET /healthz`: unauthenticated minimal JSON `{"status":"ok"}` (no version, stats, or topology fields).
   - Federated identity SSO bootstrap: mounts the identity provider's authentication router (`/auth/*`, `/v1/auth/*`) and RBAC admin router (`/v1/sso/*`, `/v1/roles/*`, `/auth/admin/*`).
   - Write-only ingest (`POST /v1/ingest/envelope`, `POST /v1/ingest/spans`): MUST authenticate EXCLUSIVELY via `Authorization: Bearer tlk_...` (or `X-TraceLoom-Key: tlk_...`) and MUST reject federated identity session tokens/cookies with `401 INGEST_UNAUTHORIZED`.
   - Query, mutation, grep, UI, product admin, and key admin routes (`/v1/products/{product_id}/...`, `/v1/ui/...`, `/v1/admin/...`): MUST authenticate EXCLUSIVELY via the identity provider's `AuthenticatedCaller` (or `AdminCaller`/`SuperadminCaller` where required below) and MUST reject `tlk_` ingest keys with `401 UNAUTHORIZED`.
2. **`TL-AUTH-002` (Shared `Arc<RoleRegistry>` & Closed 16-Capability RBAC Catalog):** TraceLoom MUST construct a single `Arc<RoleRegistry>` wired into both `AuthSdk::with_role_registry` and `RbacAdmin::new` with the exact closed atomic capability catalog (16 atomic capabilities, 7 built-in presets, 3 break-glass capabilities):
   - Product-domain capabilities (8): `issues.read`, `events.read`, `traces.read`, `search.read`, `issues.triage`, `keys.manage`, `retention.manage`, `webhook.manage`.
   - Product-lifecycle capabilities (3): `products.read`, `products.create`, `products.archive`.
   - Identity & RBAC capabilities (5): `sso.approve`, `sso.invite`, `users.manage`, `roles.manage`, `superadmin.manage`.
   - Break-glass capabilities (3, strictly `superadmin`-only and stripped from every non-superadmin effective grant): `superadmin.manage`, `roles.manage`, `products.archive`.
   - Built-in presets (7):
     * `viewer` (`project`, level `read`): `issues.read`, `events.read`, `traces.read`, `search.read`.
     * `triager` (`project`, level `write`): `viewer` + `issues.triage`.
     * `product_admin` (`project`, level `admin`): `triager` + `keys.manage`, `retention.manage`, `webhook.manage`.
     * `admin` (`global`, builtin): `products.create`, `products.read`, `sso.approve`, `sso.invite`, `users.manage` ONLY. Global `admin` MUST NOT hold ambient product-domain capabilities (`issues.*`, `events.read`, `traces.read`, `search.read`, `keys.manage`, `retention.manage`, `webhook.manage`) or any break-glass capability (`products.archive`, `roles.manage`, `superadmin.manage`).
     * `superadmin` (`global`, builtin): literally `["*"]` (satisfying `Catalog::validate`).
     * `guest` and `user` (`global`, builtin): empty `[]` capabilities.
   - Product-onboarding endpoints (`GET /v1/admin/products`, `POST /v1/admin/products`) MUST require BOTH effective global-admin membership (`AdminCaller`) AND `products.read` / `products.create` via `RoleRegistry::authorize_operation`.
   - Product archival (`POST /v1/admin/products/{product_id}/archive`) MUST require BOTH `SuperadminCaller` AND `products.archive` BEFORE product existence lookup, returning exact `403 FORBIDDEN` for global `admin` and every non-superadmin regardless of whether `product_id` exists or was created by the caller.
   - Global `admin` MUST receive exact `403 FORBIDDEN` when attempting to assign `superadmin`, touch/modify/revoke a bootstrap `superadmin`, or mutate role presets (`POST`/`DELETE` on `/v1/roles`, `/v1/roles/{slug}`, `/auth/admin/presets`, `/auth/admin/presets/{slug}`). Read-only preset discovery (`GET /v1/roles`, `GET /v1/roles/{slug}`, `GET /auth/admin/presets*`) follows the identity provider's administrator discovery rules.
   - Handlers MUST dynamically invoke `roles.authorize_project_access(&caller.principal, canonical_product_id, required_cap, "")` per request and MUST NEVER trust client-supplied or informational `Principal.capabilities`.
3. **`TL-AUTH-002A` (Crash- and Revocation-Safe Creator Provisioning):**
   - `products` persists nullable `created_by_sub TEXT` and `creator_grant_pending INTEGER NOT NULL DEFAULT 0`.
   - When a non-superadmin `admin` creates `product_id` via `POST /v1/admin/products`, the server inserts the product with `created_by_sub = caller.sub` and `creator_grant_pending = 1`, then executes one atomic identity-store `Store::mutate` transaction that: (a) revalidates the caller is still a verified, non-disabled effective global `admin`; (b) checks durable completion receipt `system_state["traceloom_creator_grants_v1"][product_id]`; (c) if absent, upserts `product_admin` scope on `product_id` onto the caller's record and writes the durable receipt in the same mutation; and finally clears `creator_grant_pending = 0` in SQLite.
   - If the identity-store mutation fails, `POST /v1/admin/products` returns `503 OVERLOADED`. Retrying `POST /v1/admin/products` by the same creator is permitted ONLY while `archived = 0`, `created_by_sub == caller.sub`, and `creator_grant_pending = 1`; if the durable receipt already exists, the retry MUST NOT re-grant `product_admin` (preserving any subsequent deliberate revocation or downgrade). All other duplicate creation attempts return `409 PRODUCT_EXISTS`.
4. **`TL-AUTH-003` (Storage Isolation, Product-Domain Visibility & Indistinguishable Error Oracles):**
   - Pre-auth `lookup_ingest_key(key_id)` is restricted strictly to the ingest authentication layer to verify the secret and construct `AuthorizedProductScope { product_id, env }`.
   - Every `traceloom-store` query, write, search, count, pagination, overview aggregation, mutation, and key-admin method MUST take typed `AuthorizedProductScope`(s) constructed only from verified authorization checks.
   - Product visibility MUST be determined strictly from effective **product-domain** capabilities (`issues.read`..`webhook.manage`), EXCLUDING global onboarding and identity capabilities (`products.read`, `products.create`, `sso.approve`, `sso.invite`, `users.manage`). Consequently, a global `admin` lacking a project grant on `product_id` receives indistinguishable `404 NOT_FOUND` on `/v1/products/{product_id}/*` and does not see `product_id` in `/v1/ui/products` or `/v1/ui/overview`.
   - Callers holding product-domain visibility on `product_id` who lack the requested operation's capability receive `403 FORBIDDEN`. Registry/store backend errors MUST propagate as `503 OVERLOADED` and MUST NEVER be collapsed into `403`/`404` or silent omission.
5. **`TL-AUTH-004` (`tlk_` Key Format, Constant-Time Verification & Custody):**
   - Wire format: `tlk_<16-lowercase-hex-key-id>.<43-char-canonical-base64url-nopad-256bit-secret>`.
   - Plaintext secret generated from 32 CSPRNG bytes, displayed once on creation/rotation, never logged, persisted ONLY as `SHA-256(secret_bytes)` (32 raw bytes).
   - Verification decodes canonical 43-char base64url before hashing and compares digests via `subtle::ConstantTimeEq` with dummy 32-byte compare on unknown `key_id`.
6. **`TL-AUTH-005` (Atomic Key Rotation & Commit-Time Revocation):**
   - `rotate(key_id, drain_secs)` (`0 <= drain_secs <= 604800`) atomically creates an `active` replacement key and transitions the old key to `draining`; rotating a `draining`/`revoked` key returns `409 KEY_STATE_CONFLICT`.
   - `revoke(key_id)` immediately marks `revoked` and is rechecked inside the serialized writer SQLite commit transaction (`401 INGEST_UNAUTHORIZED`).
7. **`TL-AUTH-006` (Safe Loopback Test Boundary):** Non-loopback bind addresses MUST refuse startup unless real federated identity authentication is configured.

## 3. State Machine & Data Model
`products`: `(product_id PK, display_name, created_at, archived, created_by_sub, creator_grant_pending)`.
`ingest_keys`: `(product_id, key_id)` PK + `UNIQUE(key_id)`, `env`, `secret_sha256 BLOB(32)`, `state IN ('active','draining','revoked')`, `created_at`, `drain_until`, `revoked_at`.
Creator provisioning receipt: identity store `system_state["traceloom_creator_grants_v1"][product_id] = true`, written atomically with initial creator `product_admin` scope; once recorded, initial provisioning cannot re-grant after deliberate revocation.

## 4. Closed Contract & Refusal Codes
| HTTP Status | `code` | Trigger |
|---|---|---|
| `401` | `INGEST_UNAUTHORIZED` | Missing/malformed/unknown/expired/revoked `tlk_` key or identity session token on ingest route |
| `401` | `UNAUTHORIZED` | Missing/invalid identity session or `tlk_` key on read/triage/UI/admin route |
| `403` | `FORBIDDEN` | Global `admin` attempting archive/superadmin/preset mutation, non-admin calling `/v1/admin/products*`, or visible caller lacking operation capability |
| `404` | `NOT_FOUND` | Absent object OR inaccessible/ungranted/archived `product_id` (indistinguishable, including global `admin` without project grant) |
| `409` | `PRODUCT_EXISTS` | Duplicate product creation when not a resumable pending creator grant |
| `409` | `KEY_STATE_CONFLICT` | Attempt to rotate an already `draining` or `revoked` key |
| `503` | `OVERLOADED` | Identity store or RBAC registry storage outage during authorization or creator grant mutation |

## 5. Honest Threat Model
- **Threats Mitigated:** Ambient fleet-wide privilege creep on day-to-day global `admin` (least-privilege onboarding + per-product grants), destructive deletion/archival or role-preset tampering by compromised global `admin` (break-glass `superadmin`-only `products.archive`/`roles.manage`/`superadmin.manage`), revocation-bypass via create retry (atomic `system_state` completion receipt), cross-product IDOR and existence probing (product-domain visibility mask + `AuthorizedProductScope`), timing side channels (`ConstantTimeEq`), and TOCTOU key revocation races (commit-time recheck).
- **Residual Risks:** Global `admin` holds global `sso.approve`, `sso.invite`, and `users.manage`, so a compromised `admin` can list products/identities and revoke non-superadmin sessions/invites/grants globally, though it cannot archive products, access ungranted product telemetry/keys, escalate to `superadmin`, or alter role presets.

## 6. Conformance Matrix
| Vector Group (`CONF-003`) | Requirement | Expected Result |
|---|---|---|
| `key_format_*` | `TL-AUTH-004` | Valid canonical `tlk_` accepted; malformed hex/length/padding/non-canonical b64url refused |
| `rbac_matrix_*` | `TL-AUTH-002,003` | Exact allow/`403`/`404` outcomes across `viewer`, `triager`, `product_admin`, global `admin` (granted vs ungranted product, archive `403`, superadmin `403`), `superadmin`, `guest` |
| `key_lifecycle_*` | `TL-AUTH-005` | Atomic rotate + drain expiry + duplicate-rotate `409` + commit-time revoke refusal |

---

### SPEC-004: Single-Writer Microbatched SQLite Storage, Admission Control, Scoped SQL & Literal-Only FTS5

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r1` (`rev_ayvl2m6wwxgd73mall44pz6ol4`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-004`

# SPEC-004: Single-Writer Microbatched SQLite Storage, Admission Control, Scoped SQL & Literal-Only FTS5

## 1. Scope & Non-Goals
This specification defines the SQLite WAL + external-content FTS5 storage architecture, single serialized writer with adaptive microbatching, process-wide memory and disk admission control, bounded query-DSL translation into parameterized product-scoped SQL, and literal-only external-content FTS5 search.

**Non-Goals:** Loading 64 MiB full-database snapshots into memory, exposing raw FTS5 query operators or cross-tenant BM25 scores, multi-node clustering, and weakening `PRAGMA synchronous = FULL`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-STR-001` (SQLite Pragmas, File Modes & Aggregate Cache Budget):**
   - Data directory MUST be created/verified `0700`; database, `-wal`, `-shm`, and auth journal files MUST enforce `0600` mode on Unix.
   - `PRAGMA auto_vacuum = INCREMENTAL` MUST be set BEFORE creating the initial schema.
   - Every connection MUST set `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 2000`, and `PRAGMA cache_size = -2048` (`2 MiB`).
   - Total SQLite connection count MUST be capped at `3` (`1` dedicated writer + `2` readers) so aggregate SQLite page cache NEVER exceeds `6 MiB`.
   - The writer connection MUST enforce `PRAGMA synchronous = FULL` unconditionally.
2. **`TL-STR-002` (Dedicated Single Writer & Adaptive Microbatching):** All SQLite writes (ingest events, span batches, issue mutations, key lifecycle, maintenance eviction) MUST serialize through one dedicated writer thread fed by a bounded channel capped by both item count AND queued bytes (`<= 4 MiB`). The writer MUST drain immediately available queued items up to `max_batch = 32` or `max_wait = 0.5..=1.0 ms`, execute them inside a single `IMMEDIATE` transaction with `synchronous = FULL`, and send individual caller acknowledgments strictly AFTER commit succeeds.
3. **`TL-STR-003` (Process-Wide Memory, Rate & Disk Admission Control):**
   - Ingest key authentication MUST execute before reading large JSON bodies.
   - A global in-flight body byte semaphore MUST bound concurrent buffered request bodies to `<= 4 MiB` (yielding `<= 8 MiB` total ingest memory ceiling alongside the `<= 4 MiB` writer queue).
   - Per-product event-rate AND byte-rate token buckets MUST enforce burst/sustained caps, returning `429 RATE_LIMITED` with integer `Retry-After` header.
   - Per-product physical storage quotas MUST enforce BOTH row caps and byte caps across `events`, `spans`, `issues`, `event_dedup`, and `span_dedup`. Raw event/span ring eviction MUST preserve unexpired `event_dedup`/`span_dedup` rows.
   - A disk-reserve guard MUST fail closed (`507 INSUFFICIENT_STORAGE`) when free filesystem space falls below configured reserve.
   - Controlled passive WAL checkpointing (`PRAGMA wal_checkpoint(PASSIVE)`) and bounded incremental vacuum (`PRAGMA incremental_vacuum(256)`) MUST run outside active burst commits while tracking WAL high-water bytes.
4. **`TL-STR-004` (Scoped Query DSL Translation & Registry Separation):**
   - TraceLoom MUST use the bounded query-DSL parser and output framing interface (`parse_dsl_call`, `parse_query_model`, `BoundedWriter`, `MutationMetadata`, `validate_mutation_args`) strictly for parsing, validation, and bounded output framing — NEVER loading a full in-memory database snapshot.
   - Read registry (`traceloom q` / `POST /v1/products/{product_id}/query`) MUST expose ONLY allowlisted read operations (`issues`, `detail`, `events`, `trace`, `regressions`, `stats`) translated directly to parameterized `WHERE product_id = ?` SQL with `LIMIT` pushed into SQL and deterministic ordering (`server_seq DESC` / `last_seq DESC`).
   - Mutation registry (`traceloom m` / `POST /v1/products/{product_id}/mutate`) MUST expose ONLY audited mutations (`triage`, `resolve`, `mute`, `link_ref`) requiring `expected_version` CAS and `issues.triage` capability.
5. **`TL-STR-005` (Literal-Only Product-Scoped External-Content FTS5 `grep`):**
   - External-content FTS5 (`events_fts`, `content='events'`) MUST index ONLY the sanitized projection `(error_type, message, top_frames, service, release_sha)` updated transactionally with `events` inserts and evictions.
   - `grep` query parsing MUST accept ONLY bounded literal terms (`1..=8` terms, total `<= 256` bytes), rejecting raw FTS5 operators (`NEAR`, `AND`, `OR`, `NOT`, `*`, `^`, `:`, unmatched quotes) and escaping every term as a double-quoted FTS5 phrase internally.
   - Every `grep` SQL query MUST join `events` with `WHERE e.product_id = ?` and `ORDER BY e.server_seq DESC LIMIT ?` — NEVER ranking or returning cross-tenant `bm25()` scores.

## 3. State Machine & Data Model
Tables (all product-qualified): `products`, `product_sequences`, `ingest_keys`, `event_dedup`, `span_dedup`, `issues`, `events`, `events_fts` (external content), `spans`, `product_usage`.
Admission pipeline: `Auth (tlk_) -> Content-Encoding/Type -> Body Semaphore (<=4MiB) -> Per-Product Rate Bucket -> SanitizedEnvelope DTO -> Writer Queue (<=4MiB) -> Commit Tx (recheck key + dedup + seq + upsert + FTS + ring eviction) -> synchronous=FULL commit -> 202 Accepted`.

## 4. Closed Contract & Refusal Codes
| HTTP Status | `code` | Trigger |
|---|---|---|
| `429` | `RATE_LIMITED` | Per-product event or byte token bucket exhausted (`Retry-After` included) |
| `503` | `OVERLOADED` | Global body semaphore or writer queue saturated (`Retry-After` included) |
| `507` | `INSUFFICIENT_STORAGE` | Host disk free space below configured safety reserve |
| `400` | `INVALID_QUERY` | Disallowed operation, syntax error, or raw FTS5 operator in `grep` |

## 5. Honest Threat Model
- **Threats Mitigated:** Memory exhaustion under concurrent 256 KiB bursts (4 MiB body + 4 MiB queue caps), SQLite `SQLITE_BUSY` storms (single writer + microbatching), SQL injection & FTS5 query injection (bound parameters + literal-only quoted phrases), cross-tenant BM25 IDF side-channel leakage (`server_seq DESC` ordering, zero BM25 output), and unbounded WAL/DB growth (incremental vacuum + ring caps + disk guard).
- **Residual Risks:** Sustained extreme bursts above host disk fsync throughput correctly apply backpressure (`429`/`503`) rather than dropping durability.

## 6. Conformance Matrix
| Vector Group (`CONF-004`) | Requirement | Expected Result |
|---|---|---|
| `dsl_read_*` / `dsl_mutate_*` | `TL-STR-004` | Valid ops translate cleanly; cross-registry/unknown ops refused with `INVALID_QUERY` |
| `fts_literal_*` | `TL-STR-005` | Literal phrases quoted safely; raw FTS5 operators/column prefixes rejected; results ordered by `server_seq DESC` |
| `quota_admission_*` | `TL-STR-001..003` | Exact `429`/`503`/`507` refusals, ring eviction preserves unexpired `event_dedup`, `0700`/`0600` file modes |

---

### SPEC-005: Thin Non-Blocking Platform Client Contract & traceloom-rs Reference Adapter

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r1` (`rev_unvpkptcw6tuyb5td22hldlwui`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-005`

# SPEC-005: Thin Non-Blocking Platform Client Contract & `traceloom-rs` Reference Adapter

## 1. Scope & Non-Goals
This specification defines the language-neutral client transport contract for all TraceLoom platform clients (`traceloom-rs` in Slice 1; `traceloom-ts` and `traceloom-go` in Slice 2) and the Rust-specific `traceloom-rs` crate invariants (`clients/rs`).

**Non-Goals:** Durable offline disk spools in Stage 1, embedded SQLite/server/SSO dependencies in client crates, automatic installation of a global `tracing` subscriber, and browser-embedded `tlk_` keys.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-CLI-001` (Fail-Open Non-Blocking Caller Path & Bounded Ring):** Client `capture_error` and `capture_spans` MUST NEVER block caller threads, allocate unbounded memory, or panic. Events MUST enqueue into a bounded in-memory ring buffer (default capacity `1024`, configurable `16..=16384`). When full, enqueue MUST drop the newest event immediately and atomically increment `dropped_queue_full`.
2. **`TL-CLI-002` (Stable `event_id` & Retry Classification):**
   - Each captured envelope MUST be assigned a stable `event_id` at capture time and MUST reuse that EXACT `event_id` across all transport retry attempts (enabling server-side `event_dedup` idempotency).
   - Retryable responses (`429`, `500`, `502`, `503`, `504`, or transient network/timeout errors) MUST retry up to `max_retries` (default `3`) with bounded exponential backoff + jitter (`base * 2^attempt` capped at `max_backoff`), honoring valid integer HTTP `Retry-After` seconds (clamped to `max_backoff`).
   - Permanent client refusals (`400`, `401`, `403`, `404`, `413`, `415`, `422`) MUST NOT be retried; they MUST drop immediately and increment `dropped_permanent_4xx`.
   - Exhausted retries MUST increment `dropped_transport_failed`.
3. **`TL-CLI-003` (Zero Transport Recursion):** The background exporter's own HTTP requests MUST NOT be instrumented by the client's `tracing` layer or panic capture loop; internal export errors MUST increment atomic drop counters rather than re-emitting captured events.
4. **`TL-CLI-004` (`traceloom-rs` Thin Dependency Hygiene):** `clients/rs` (`traceloom-rs`) MUST compile with `#![forbid(unsafe_code)]`, `clippy::unwrap_used/expect_used/panic = "deny"`, ZERO dependencies on `traceloom-store`, `traceloom-server`, `rusqlite`, or the identity-provider SDK, and MUST depend on the observability redaction/problem crate with `default-features = false` (never forcing `axum`/`tonic`/`otel` on minimal consumers).
5. **`TL-CLI-005` (Opt-In Panic Hook Safety):** `install_panic_hook` MUST be explicitly opt-in, MUST chain the previously installed panic hook, MUST guard against re-entrancy via a thread-local boolean guard, and MUST perform ONLY non-blocking `try_send` enqueue (ZERO blocking mutexes, ZERO `tracing` macros, ZERO network I/O, ZERO Tokio runtime creation inside the panic hook).
6. **`TL-CLI-006` (Composable `tracing_subscriber::Layer` & Bounded Flush):**
   - `TraceLoomLayer` MUST implement `tracing_subscriber::Layer<S>` so applications compose it with their existing subscriber registry without installing a competing global subscriber.
   - `TraceLoomLayer` MUST implement `on_record` as well as `on_new_span` and `on_event` so dynamically recorded span/event fields (such as `trace_id`, `request_id`, or error metadata) are captured accurately.
   - `Client::flush(timeout)` and `shutdown(timeout)` MUST wait at most `timeout` for queued items to drain without panicking or hanging indefinitely.

## 3. State Machine & Data Model
`CapturedEvent(stable event_id)` -> `BoundedRing (try_send)` -> `[full -> drop_queue_full++]` | `[queued -> BackgroundExporter]` -> `HTTP POST /v1/ingest/envelope` -> `[202 -> sent++]` | `[400/401/403/404/413/415/422 -> dropped_permanent_4xx++]` | `[429/5xx/net -> sleep(Retry-After or exp_backoff+jitter) -> retry until max_retries -> dropped_transport_failed++]`.

## 4. Closed Contract & Refusal Codes
Client APIs expose `ClientStats { enqueued, sent, deduplicated, dropped_queue_full, dropped_permanent_4xx, dropped_transport_failed, dropped_reentrant }` and never propagate panics or HTTP failure errors onto host application control paths.

## 5. Honest Threat Model
- **Threats Mitigated:** Host app OOM or deadlock during collector outage (bounded ring + non-blocking enqueue + bounded flush), retry storms on auth/schema bugs (permanent 4xx classification), infinite panic/log feedback loops (thread-local re-entrancy guard + transport recursion guard), and secret leaks from client payloads (pre-send redaction + HTTPS TLS verification).
- **Residual Risks:** Hard process abort (`SIGKILL`/`panic=abort`) may lose un-flushed in-memory ring events (explicit Stage-1 non-goal).

## 6. Conformance Matrix
| Vector Group (`CONF-005`) | Requirement | Expected Result |
|---|---|---|
| `retry_classify_*` | `TL-CLI-002` | Exact retry vs permanent-drop classification + `Retry-After` clamping + backoff bounds |
| `ring_drop_*` | `TL-CLI-001` | Overflow drops newest, increments `dropped_queue_full`, never blocks caller |
| `panic_and_layer_*` | `TL-CLI-003,005,006` | Re-entrant panic skipped, previous hook chained, `on_record` fields captured, zero export recursion |

---

### SPEC-006: Embedded Strictly Read-Only WebUI, Fleet Projects Overview Board API & Strict CSP/Origin/Host Enforcement

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r5` (`rev_sveuamwquo3ji25mk4krseg3dm`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-006`

# SPEC-006: Embedded Strictly Read-Only WebUI, Fleet Projects Overview Board API & Strict CSP/Origin/Host Enforcement

## 1. Scope & Non-Goals
This specification defines the security perimeter, browser cookie and CSRF/Origin/Host defenses, Content Security Policy (CSP), DOM rendering and principal-isolation invariants, and authenticated read-only HTTP API surface (`GET /v1/ui/products`, `GET /v1/ui/overview`) for the embedded TraceLoom WebUI (`webui/`, compiled into `traceloom-server`).

### In Scope
- Serving self-hosted, zero-CDN static HTML, CSS (including compiled W3C DTCG OKLCH `tokens.css`), SVG favicon, and ECMAScript module assets embedded directly in `traceloom-server` under `/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`, and `/assets/favicon.svg`.
- Strictly read-only Fleet Projects Overview Board (default authenticated landing at `/` and `/ui` when `?product=` is absent) and Tier-3 Product Issue Explorer (`/ui?product=<id>[&issue=<id>]`), with persistent `Dark | Light | HC` theme switching, `Cards | Compact Table` density toggle, severity pills, urgency/volume/name sort, environment filter, literal search, pure-SVG 24h sparklines and correlated trace waterfalls (explicitly labeling partial duration when trace span queries truncate at 50 spans), and canonical version-checked `traceloom m --product <id> '...(issue_id="...", expected_version=N)'` CLI hints.
- Single-snapshot, 1-permit, 5-second deadline-bounded multi-tenant `GET /v1/ui/overview[?env=<env>]` and single-revision-authorized `GET /v1/ui/products` endpoints returning ONLY active canonical products where the caller holds `issues.read`.
- Strict HTTP response hardening (including early framing refusals), explicit `Host` allowlist, request-target scheme/authority checks, same-origin cookie `Origin` checks, and response session-ID binding (`X-TraceLoom-Session`) to prevent cross-principal stale UI state.

### Non-Goals
- The embedded WebUI MUST NOT expose `<form>` elements, interactive mutation endpoints, triage write buttons, key creation/rotation/revocation controls, or webhook editors.
- The embedded WebUI MUST NOT load third-party scripts, fonts, stylesheets, images, or CDN assets, MUST NOT embed `tlk_` keys, and MUST NOT persist session tokens or secrets in `localStorage` or `sessionStorage`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

- **TL-UI-001 (Strict Read-Only Surface & Zero `<form>`):** Embedded WebUI assets MUST NOT contain `<form` elements and MUST NOT reference or call `/mutate`, `/keys`, `/webhook`, or `/v1/admin`. Triage workflows MUST be presented solely as copyable canonical version-checked CLI commands (`traceloom m --product <id> '<op>(issue_id="...", expected_version=N)'`).
- **TL-UI-002 (Strict Zero-CDN CSP & Zero Inline Style):** All WebUI HTML, static asset, early framing refusal, and API responses MUST emit `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store`. Embedded assets MUST NOT contain inline `<script>`, inline `<style>`, `style=` attributes, `element.style.*` mutations, inline `on*=` handlers, `eval`, `new Function`, or external CDN URLs. Pure SVG sparklines and trace waterfalls MUST use `document.createElementNS("http://www.w3.org/2000/svg", ...)` with finite numeric geometry attributes and CSS classes only.
- **TL-UI-003 (Text-Only Telemetry Rendering):** Every untrusted telemetry field MUST render strictly via DOM text nodes (`textContent` / `document.createTextNode`). Embedded scripts MUST NOT call `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`. When correlated trace queries return >50 spans (`take 51` sentinel), the Explorer MUST cap displayed spans at 50 and label both span count (`50+ spans (truncated)`) and duration (`Partial duration <X> (first 50 spans)`) explicitly.
- **TL-UI-004 (Cookie Custody & Narrow Theme-Only Storage):** Session cookies MUST set `HttpOnly`, `SameSite=Lax|Strict`, and `Secure` (unless loopback `--allow-insecure-cookies` is explicitly configured). `sessionStorage` MUST NOT be used. `localStorage` MUST be restricted exclusively to persisting the non-sensitive UI theme enum under key `traceloom_ui_theme_v1` validated strictly against `{"dark", "light", "high-contrast"}` (tolerating unavailable storage fail-safe); session tokens, identities, telemetry, or `tlk_` keys MUST NEVER enter browser storage.
- **TL-UI-005 (Origin Enforcement on Cookie-Authenticated Requests):** Cookie-authenticated non-safe methods MUST require matching same-origin `Origin` (`403 FORBIDDEN` on missing/mismatched `Origin`). Cookie-authenticated `GET`/`HEAD` reads carrying `Origin` MUST validate same-origin (`403 FORBIDDEN` on mismatch; omitted `Origin` permitted). Zero permissive CORS headers.
- **TL-UI-006 (Explicit Host Allowlist & Request-Target Validation):** Every inbound request MUST validate `Host` against the configured allowlist (loopback default on loopback bind; explicit `--allowed-hosts` required on non-loopback). Missing, duplicate, malformed, userinfo-bearing (`@`), or unlisted `Host`, as well as absolute-form request-targets whose scheme differs from the expected listener scheme or whose authority differs from `Host`, MUST fail with `403 FORBIDDEN` and `Connection: close`.
- **TL-UI-007 (Overview Multi-Tenant Isolation, Single Snapshot & Bounded Work):**
  1. `GET /v1/ui/overview` MUST reject `X-TraceLoom-Key` (`401`), require `AuthenticatedCaller` (`401`/`503`), and reject unknown, duplicate, empty, or invalid query parameters (`400 INVALID_QUERY`; only optional validated `env` is accepted).
  2. Overview execution MUST be gated by a dedicated 1-permit overview semaphore (held until background worker exit; `503 OVERLOADED` when busy), acquire ONE consistent role-preset revision asynchronously under the shared 5-second deadline BEFORE entering SQLite (cancelling cleanly on timeout so the sole permit is immediately reclaimed and evaluating non-canonical project IDs out without error), perform deadline-aware non-blocking reader checkout across both pooled readers, and run ONE `BEGIN DEFERRED` SQLite reader transaction with an installed `rusqlite` `progress_handler` enforcing the 5-second deadline (`503 OVERLOADED` on interruption or timeout).
  3. Inside the single transaction, active non-archived products authorized for `issues.read` (`AuthorizedProductScope`) are aggregated via O(1)-memory streaming passes with strict ASCII-decimal `u64` timestamp parsing (`window_start_ns <= ts_ns <= now_ns` into 24 hourly buckets `0..=23`, `events_24h == sum(hourly_24h)`, `last_event_at` = max valid `ts_ns <= now_ns` as RFC 3339 UTC, `top_issue` = highest `last_seq` among `regressed` else `open` else `null`), accumulated into exact `fleet_totals`, and ranked by `(regressed_count DESC, open_count DESC, last_event_at_ns DESC NULLS LAST, product_id ASC)` inside a bounded top-256 heap BEFORE returning `total_authorized` and `truncated`.
  4. Zero authorized products MUST return `200 OK` with `products: []`, `total_authorized: 0`, `truncated: false` (zero existence oracle).
- **TL-UI-008 (Session-Change & Principal-Switch Isolation):** Authenticated UI/read endpoints MUST emit non-secret `X-TraceLoom-Session: <session_id>`. The browser SPA MUST track a monotonic `authGeneration` and `activeSessionId`; on logout, `401` for the active generation, or any response whose `X-TraceLoom-Session` differs from `activeSessionId`, the SPA MUST increment `authGeneration`, abort all in-flight controllers, wipe all cached state and DOM, ignore stale completions/errors from prior generations, and re-authenticate via `/auth/me`.

## 3. State Machine & Data Model
Normative `GET /v1/ui/overview[?env=<env>]` response fixture (this canonical Stage-2 payload supersedes the illustrative draft snippet in the earlier UI design proposal where hourly buckets did not sum to `events_24h` and `fleet_totals` was omitted):

```json
{
  "window_hours": 24,
  "generated_at_ns": 1798828800000000000,
  "env": null,
  "total_authorized": 1,
  "truncated": false,
  "fleet_totals": {
    "authorized_products": 1,
    "attention_count": 1,
    "regressed_issues": 1,
    "open_issues": 2,
    "events_24h": 48
  },
  "products": [
    {
      "product_id": "orders-core",
      "display_name": "Orders Core",
      "open_count": 2,
      "regressed_count": 1,
      "triaged_count": 0,
      "total_issues": 5,
      "events_24h": 48,
      "hourly_24h": [2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],
      "last_event_at": "2027-01-01T18:40:00Z",
      "latest_release_sha": "434fb2683eda8f96dccd3169da13be55215977d1",
      "top_issue": {
        "issue_id": "iss_0123456789abcdef",
        "state": "regressed",
        "error_type": "CheckoutPanicError",
        "service": "orders-api",
        "env": "prod",
        "occurrence_count": 12,
        "last_release_sha": "434fb2683eda8f96dccd3169da13be55215977d1"
      }
    }
  ]
}
```

Client SPA states: `Unauthenticated (#login)` -> `Authenticated Overview (#overview, / or /ui)` <-> `Authenticated Product Explorer (#explorer, /ui?product=<id>[&issue=<id>])` -> `Logout / Session Change -> Unauthenticated`.

## 4. Closed Contract & Refusal Codes
- `GET /`, `GET /ui` -> `200 OK` `text/html; charset=utf-8`.
- `GET /assets/tokens.css`, `GET /assets/styles.css` -> `200 OK` `text/css; charset=utf-8`.
- `GET /assets/app.js` -> `200 OK` `text/javascript; charset=utf-8`.
- `GET /assets/favicon.svg` -> `200 OK` `image/svg+xml; charset=utf-8`.
- Any other `/assets/*` -> `404 NOT_FOUND` (RFC 9457 `application/problem+json`).
- `GET /v1/ui/overview`, `GET /v1/ui/products` -> `200 OK` JSON with `X-TraceLoom-Session`; `401 UNAUTHORIZED` on missing/invalid session or `X-TraceLoom-Key`; `400 INVALID_QUERY` on invalid/duplicate/unknown query params; `403 FORBIDDEN` on Host/Origin/scheme refusal; `503 OVERLOADED` on semaphore saturation, deadline expiry, or auth/store outage.

## 5. Honest Threat Model
- **Stored XSS via hostile telemetry:** Mitigated by server-side sanitization (`SPEC-001`), zero-inline CSP (`TL-UI-002`), and `textContent`-only DOM + pure SVG `createElementNS` (`TL-UI-003`).
- **Cross-tenant data leakage & existence probing in Fleet Overview:** Mitigated by resolving `issues.read` capabilities strictly for active products before aggregation, zero-oracle empty `200`, and propagating registry outages as `503`.
- **Cross-tab / Principal-switch stale UI pollution:** Mitigated by `X-TraceLoom-Session` verification on every response plus monotonic `authGeneration` cancellation and cache wipe (`TL-UI-008`).
- **Overview DoS starving ingestion/queries:** Mitigated by single-permit overview concurrency bound, deadline-aware reader checkout, O(256) heap memory cap, and 5-second `progress_handler` deadline (`TL-UI-007`).

## 6. Conformance Matrix
| Vector Group (`CONF-006`) | Requirements | Expected Verification |
|---|---|---|
| `csp_header_cases` (6) | `TL-UI-002` | Exact CSP & hardening headers on `/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`, `/assets/favicon.svg` |
| `origin_cookie_cases` (8) | `TL-UI-005` | Cookie POST/GET Origin enforcement vs Bearer pass-through |
| `host_allowlist_cases` (7) | `TL-UI-006` | Loopback & explicit Host allowlist enforcement (plus request-target scheme/authority checks in `webui_integration.rs`) |
| `static_asset_hygiene_cases` (5) | `TL-UI-001..004` | Zero `innerHTML`/`eval`/CDN/`<form`/inline styles/`sessionStorage`/mutation paths; narrow theme-only `localStorage` check |

---

### SPEC-007: Optional Per-Product SSRF-Hardened Webhook Outbox & Minimal Metadata Delivery Contract

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_6wkmtt73pypyrnaasvatynn2q4`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-007`

# SPEC-007: Optional Per-Product SSRF-Hardened Webhook Outbox & Minimal Metadata Delivery Contract

## 1. Scope & Non-Goals
This specification defines the optional per-product HTTPS webhook configuration, transactional SQLite outbox (`notification_outbox`), idempotent retry and crash-recovery semantics, connect-time SSRF defenses, and minimal metadata-only delivery payload contract.

### In Scope
- At most one optional HTTPS webhook configuration per product (`product_webhooks`), **disabled by default**, managed strictly by `product_admin` (`webhook.manage`) or `superadmin`.
- Transactional enqueue inside the serialized SQLite issue commit transaction on `new` (`open`, `transition_gen = 1`) or `regressed` (`transition_gen += 1`) transitions when `enabled = 1`, `now >= next_eligible_at`, and per-product notification rate budget permits.
- Deterministic receiver idempotency key `notification_id = sha256(u32be("v1") || u32be(product_id) || u32be(issue_id) || u64be(transition_gen))` (64 lowercase hex characters).
- Bounded per-product outbox queue cap (evicting oldest unclaimed pending rows on overflow with explicit dropped counter while protecting active claimed deliveries), exponential backoff schedule (`1s`, `4s`, `16s`) with `max_attempts = 3` total attempts (waiting `1s` after failure 1 and `4s` after failure 2 before dropping on failure 3, plus `expires_at`), immediate drop on permanent `4xx`, and durable resume of undelivered non-expired rows across process restarts/SIGKILL.
- Strict SSRF hardening at configuration time AND connect time (DNS resolution + peer IP validation), HTTPS-only default (explicit loopback-HTTP opt-in strictly for tests), disabled redirects, disabled implicit env proxies, `5s` connect/read timeouts, `4 KiB` response body cap, and strict minimal metadata-only JSON body.

### Non-Goals
- Multi-driver notifier frameworks, chat/messenger adapters, generic webhook template scripting, or delivery of raw stacktraces, telemetry messages, breadcrumbs, tags, or `debug_meta` in webhook payloads are explicitly excluded from Stage 1.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

- **TL-WH-001 (Disabled by Default & Product Admin RBAC):** Webhooks MUST be disabled by default for every product. Reading, configuring, or deleting `/v1/products/{product_id}/webhook` MUST require `AuthenticatedCaller` + dynamic `authorize_project_access(product_id, "webhook.manage")` (indistinguishable `404` for absent/inaccessible products, `403` for `viewer`/`triager`, `401` for `tlk_` keys).
- **TL-WH-002 (Transactional Enqueue & Cooldown):** Enqueue MUST occur inside the same `PRAGMA synchronous = FULL` SQLite transaction as the issue commit when and only when: (a) the issue transitions to `new` (`open`, `transition_gen = 1`) or `regressed` (`state = regressed`, `transition_gen += 1`), (b) the product has an enabled webhook, (c) `now >= next_eligible_at`, and (d) the per-product hourly/window notification budget is not exhausted. On enqueue, `next_eligible_at` MUST advance to `now + cooldown_secs`. Duplicate event ingests MUST NEVER enqueue a notification.
- **TL-WH-003 (Deterministic `notification_id`):** Each enqueued row MUST compute `notification_id` as lowercase hex `SHA-256(u32be(2) || "v1" || u32be(len(product_id)) || product_id || u32be(len(issue_id)) || issue_id || u64be(transition_gen))` and enforce `UNIQUE(product_id, notification_id)` so retries and crash restarts deliver the exact same `notification_id` and never duplicate an already-delivered transition.
- **TL-WH-004 (Bounded Outbox, Retry Backoff & Crash Recovery):**
  1. Per-product pending outbox rows MUST be bounded (`max_outbox_rows_per_product`, default `256`). Active deliveries MUST be atomically claimed (`claimed_at IS NOT NULL`) so overflow evicts ONLY the oldest unclaimed pending row (or drops the incoming row if all slots are actively claimed) and increments `outbox_dropped_total`; stale claims MUST reset to unclaimed on server startup.
  2. Delivery attempts MUST use exponential backoff schedule `1s`, `4s`, `16s` with `max_attempts = 3` total attempts (waiting `1s` after failure 1 and `4s` after failure 2 before dropping on failure 3 without a `16s` wait) and MUST drop expired unclaimed rows (`now >= expires_at`) with counter accounting.
  3. HTTP `2xx` marks the row `delivered` (retaining `(product_id, notification_id)` deduplication receipt until expiry or deleting after marking delivered so restarts NEVER re-send a `2xx`-confirmed notification!).
  4. Permanent `4xx` responses (all `400..499`, except `429 Too Many Requests` and `408 Request Timeout` which MAY retry within `max_attempts`) MUST immediately drop the row without further retries.
  5. On server startup, the background delivery worker MUST resume all `pending` rows with `attempts < max_attempts` and `expires_at > now`, ensuring at-least-once delivery across SIGKILL/crash restarts.
- **TL-WH-005 (SSRF & Transport Hardening):**
  1. Webhook URLs MUST use `https://` scheme, MUST NOT contain userinfo (`user:pass@`), query credentials, or fragments, and MUST have a valid host (`<= 2048` bytes). Plain `http://` MUST be rejected (`422 VALIDATION_FAILED`) unless the explicit server flag `--allow-loopback-webhook-http` is enabled AND the URL host is strictly loopback (`127.0.0.1`, `[::1]`, or `localhost`).
  2. Both at configuration time (for IP literals) and at **connect time** (after DNS resolution, validating the actual resolved `SocketAddr` IP before establishing the TCP connection via a custom pinned connector / resolver), the server MUST refuse any IP in: IPv4 loopback (`127.0.0.0/8`), private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, including `169.254.169.254`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`), broadcast/multicast/reserved (`224.0.0.0/4`, `240.0.0.0/4`), IPv6 loopback (`::1`), unspecified (`::`), unique-local (`fc00::/7`), link-local (`fe80::/10`), multicast (`ff00::/8`), and **IPv4-mapped IPv6 (`::ffff:0:0/96`)** unwrapped and checked against all blocked IPv4 ranges! (Loopback IPs `127.0.0.0/8` and `::1` are allowed ONLY when explicit test flag `--allow-loopback-webhook-http` is enabled.)
  3. The HTTP delivery client MUST preserve strict TLS certificate & hostname verification, MUST disable HTTP redirects (`Policy::none()`), MUST disable implicit environment proxies (`no_proxy()`), MUST enforce `<= 5s` connect timeout and `<= 5s` total request/read timeout, and MUST cap response body reads at `4 KiB` (`4096` bytes).
- **TL-WH-006 (Minimal Metadata-Only Payload):** Outbound webhook POST bodies MUST be `application/json` containing STRICTLY the closed 8-field object:
  `{"notification_id":"...","product":"...","env":"...","issue_key":"...","state":"open|regressed","error_type":"...","release_sha":"..."|null,"issue_url":"..."}`
  Webhook payloads MUST NEVER include raw event messages, stacktraces, frames, breadcrumbs, tags, `debug_meta`, `ProblemDetails.detail`, or `tlk_` secrets.

## 3. State Machine & Data Model
Tables inside `traceloom.db`:
- `product_webhooks(product_id PRIMARY KEY, enabled INTEGER NOT NULL, url TEXT NOT NULL, cooldown_secs INTEGER NOT NULL, max_per_hour INTEGER NOT NULL, next_eligible_at INTEGER NOT NULL, window_start INTEGER NOT NULL, window_count INTEGER NOT NULL, updated_at INTEGER NOT NULL)`
- `notification_outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, product_id TEXT NOT NULL, notification_id TEXT NOT NULL, issue_id TEXT NOT NULL, transition_gen INTEGER NOT NULL, payload_json TEXT NOT NULL, url TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','delivered','dropped')), attempts INTEGER NOT NULL, next_attempt_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, claimed_at INTEGER, UNIQUE(product_id, notification_id))`

Outbox row FSM:
- `pending` -> (connect-time IP check + HTTPS POST `2xx`) -> `delivered` (terminal; never re-sent on restart).
- `pending` -> (permanent `4xx` except `408`/`429`, SSRF refusal, `attempts + 1 >= 3`, or `now >= expires_at`) -> `dropped` (terminal; `outbox_dropped_total += 1`).
- `pending` -> (transient `5xx`/`429`/`408`/timeout with `attempts + 1 < 3` and `now < expires_at`) -> `pending` (`attempts += 1`, `claimed_at = NULL`, `next_attempt_at = now + backoff(attempts)` where `backoff(1)=1s`, `backoff(2)=4s`, `backoff(3)=16s`; with `max_attempts = 3`, failures 1 and 2 wait `1s` and `4s` respectively and failure 3 drops).

## 4. Closed Contract & Refusal Codes
- `GET /v1/products/{product_id}/webhook` -> `200 OK` (current config or `{"enabled":false}`)
- `PUT /v1/products/{product_id}/webhook` -> `200 OK` (`{"enabled":bool,"url":"...","cooldown_secs":u64,"max_per_hour":u64}`); refuses invalid/SSRF URL with `422 VALIDATION_FAILED`, unknown JSON fields with `400 UNKNOWN_FIELD`.
- `DELETE /v1/products/{product_id}/webhook` -> `200 OK` (`{"enabled":false}`, disables webhook and cancels pending unsent outbox rows for that product).
- Access control refusals: `401 UNAUTHORIZED` (missing/invalid session or `tlk_` key), `404 NOT_FOUND` (absent/inaccessible product), `403 FORBIDDEN` (caller lacks `webhook.manage`).

## 5. Honest Threat Model
- **SSRF & DNS Rebinding:** Mitigated by banning non-HTTPS schemes, userinfo, redirects, and env proxies, and performing connect-time IP validation on the exact resolved `SocketAddr` (including unwrapped IPv4-mapped IPv6 addresses) directly in the custom connector before connecting (`TL-WH-005`).
- **Telemetry / PII Exfiltration via Webhook:** Mitigated by closed 8-field minimal metadata-only payload (`TL-WH-006`) assembled strictly from sanitized fields, omitting messages/stacktraces/breadcrumbs/tags/`debug_meta`.
- **Webhook Flood / Disk Exhaustion:** Mitigated by per-product cooldown (`next_eligible_at`), per-product hourly rate budget (`max_per_hour`), bounded pending outbox cap (`max_outbox_rows_per_product`), and `4 KiB` response read cap (`TL-WH-002`, `TL-WH-004`).
- **Crash / SIGKILL Loss or Duplicate Storm:** Mitigated by transactional SQLite outbox enqueue inside the `synchronous=FULL` issue commit tx, stable `notification_id` deduplication, and `delivered` receipt persistence (`TL-WH-003`, `TL-WH-004`).

## 6. Conformance Matrix
| Vector Group | Requirements | Expected Verification |
|---|---|---|
| `notification_id_cases` | `TL-WH-003` | Canonical SHA-256 `notification_id` determinism across `(product_id, issue_id, transition_gen)` |
| `ssrf_url_ip_cases` | `TL-WH-005` | HTTPS-only, userinfo/fragment/http refusal, private/loopback/metadata/CGNAT/IPv6-mapped-IPv4 IP refusals, explicit loopback opt-in rules |
| `payload_schema_cases` | `TL-WH-006` | Exact closed 8-field JSON payload and zero message/stacktrace/tag/secret leakage |
| `retry_backoff_cases` | `TL-WH-004` | `1s/4s/16s` schedule, `max_attempts=3`, permanent `4xx` immediate drop, `408/429/5xx` retry |

---

### SPEC-008: CLI Ergonomics (admin sso), Native SealLink Keystore Login & Curator attach-provider (slot=telemetry)

- **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r2` (`rev_uljp7kupkf2blerxghwmgzik34`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-008`

# SPEC-008: CLI Identity Administration, Native Local Keystore Login & Curator Telemetry Attachment Provider

## 1. Scope & Non-Goals
This specification defines Stage-2 operator and agent CLI contracts for `traceloom`: (1) `traceloom admin sso` identity and invite management subcommands, (2) native `~/.seallink-sso/keys/<hex>.json` custody-verified agent login in `traceloom auth login`, and (3) `traceloom attach-provider` implementing the `attachment-provider/v1` wire protocol for `slot = "telemetry"`.

**Non-Goals:** Creating or mutating role presets via CLI, modifying or signing offline invite tokens inside `traceloom` (signing stays in the identity CLI), storing private keys in `traceloom`'s session cache, or exposing secret environment variables through `attach-provider`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-CLI-001` (`traceloom admin sso` Subcommands & Secret Separation):**
   - Global `--token` (`TRACELOOM_TOKEN`) MUST remain reserved strictly for the caller's session bearer token.
   - `traceloom admin sso approve`: sends `POST /v1/sso/approve` (`--name`/`--sub`, optional `--role`, optional paired `--product` + `--level`).
   - `traceloom admin sso invite`: exposes mutually exclusive subcommands `create` (`POST /v1/sso/invites` unsigned draft with `--product`, `--level`, optional `--role`, `--target`, `--ttl`), `register --invite-token-stdin` (`POST /v1/sso/invites` reading trimmed signed invite token from stdin capped at `16 KiB` into `Zeroizing<String>`), and `list` (`GET /v1/sso/invites[?project_id=...]`).
   - `traceloom admin sso grants`: exposes `list` (default when subcommand omitted; `GET /v1/sso/identities[?role=...]`, optional client filter `--name`/`--product`), `set` (`POST /v1/sso/approve` with `--name`/`--sub`, `--product`, `--level`), and `revoke` (`POST /v1/sso/revoke` with `--name`/`--sub` and required `--product`).
   - `traceloom admin sso revoke`: sends `POST /v1/sso/revoke` (`--name`/`--sub`, optional `--product`) OR `POST /v1/sso/invites/revoke` (`--jti <jti>`, mutually exclusive with `--name`/`--sub`/`--product`).
   - Every `admin sso` command MUST scrub both session bearer tokens and any invite tokens from all output and error paths and support `--format json|compact`.
2. **`TL-CLI-002` (Native Local Keystore Discovery, Single-Descriptor Custody & Fail-Closed Fallback):**
   - `traceloom auth login` resolution order: explicit `--key-file` > explicit `--signer-url` > native keystore (`--seallink-home` / `SEALLINK_SSO_HOME` / implicit `$HOME/.seallink-sso`) > default local Touch ID signer ONLY after verified `ENOENT` in the implicit default location.
   - `--key-file` conflicts with `--signer-url`, `--seallink-home`, `--key-label`, `--key-alg`; `--signer-url` conflicts with `--seallink-home`, `--key-label`, `--key-alg`; `--key-label` conflicts with `--key-alg`.
   - Native keystore loading MUST verify `home` and `home/keys` via `O_NOFOLLOW | O_DIRECTORY` owned by effective UID with exact mode `0o700`, and MUST read `<hex(name)>.json` ONCE from a single `openat` descriptor (`O_NOFOLLOW`, regular file, `nlink == 1`, owned by effective UID, exact mode `0o600`, `<= 256 KiB` into `Zeroizing<Vec<u8>>`) with duplicate-JSON-key rejection and `name`/`network` verification.
   - Selection operates on those exact descriptor-pinned bytes (zero TOCTOU reopen): explicit `--key-label` or `--key-alg` requires exactly 1 matching `auth_keys` entry; omitted selector requires `auth_keys.len() == 1` across all supported classical and PQ algorithms, else fails closed with `LOCAL_KEY_SELECTOR_REQUIRED`.
   - Every secret byte buffer MUST be zeroized on drop, algorithm policy enforced, and derived public key checked against stored `public_key_hex`.
   - Any explicit native flag (`--seallink-home`, `SEALLINK_SSO_HOME`, `--key-label`, `--key-alg`), symlink, wrong mode/owner, corrupt JSON, policy refusal, or multi-key ambiguity MUST fail terminally and MUST NEVER fall back to the local signer.
3. **`TL-CLI-003` (Curator `attachment-provider/v1` `slot=telemetry` Contract):**
   - `traceloom attach-provider` MUST dispatch independently BEFORE normal CLI `ApiClient::new` or global `TRACELOOM_TOKEN` parsing (credential-independent CLI parsing).
   - Stdin request (`AttachmentRequest`, `#[serde(deny_unknown_fields)]`, `<= 65_536` B): exact 8 fields (`protocol`, `op`, `slot`, `seat`, `profile`, `workspace`, `session_dir`, `params`). Malformed or `> 65_536` B stdin exits non-zero (`2`) with fixed static error JSON on stderr.
   - Valid JSON request MUST exit `0` with a closed 7-field `AttachmentResponse` (`protocol: "attachment-provider/v1"`, `provider: "traceloom"`, `status: "ok"|"degraded"|"unavailable"`, `env`, `warnings`, `error`, `ingress: false`), serialized with trailing `
` strictly `<= 65_536` B. Every `"unavailable"` response MUST set non-empty fixed static `error.code` and `error.message` without reflecting untrusted stdin, URLs, paths, or HTTP response bodies.
   - Validation: `protocol == "attachment-provider/v1"`, `slot == "telemetry"`, `op in ["check", "prepare"]`, non-empty control-free `seat`, `params` restricted to `{"url", "product", "session_dir"}` (`<= 16` entries, values `<= 512` B, zero ASCII control chars).
   - Exported environment (`status == "ok"` only; `env: {}` on `"unavailable"`):
     * `TRACELOOM_URL`: resolved from `params.url` > explicit CLI `--url` > default `http://127.0.0.1:9115`; validated via HTTPS or loopback HTTP, origin-only (empty or `/` path, no userinfo/query/fragment), canonical `scheme://host[:port]`, zero credential markers.
     * `TRACELOOM_PRODUCT`: optional (`params.product` > explicit CLI `--product`), validated via `validate_product_id` and rejected if containing credential markers.
     * `TRACELOOM_SESSION_DIR`: optional (`params.session_dir` > `req.session_dir + "/traceloom"`), absolute path, no `..`, no control/NUL, `<= 512` B, zero credential markers. Existing private seat/leaf directory MUST be non-symlink, directory, owned by effective UID, mode `0o700` (OS system ancestors such as `/Users`, `/home`, `/var`, `/tmp` are NOT required to be user-owned `0700`). `op == "check"` MUST perform zero filesystem mutations and NEVER read or lock `sessions.json`. `op == "prepare"` verifies private custody and creates the `0700` `traceloom` leaf only under a verified owned `0700` seat directory.
   - Bounded healthcheck: single `85 ms` total deadline covering setup, `GET <url>/healthz` (`no_proxy`, redirects disabled, `<= 4 KiB` body cap), and exact JSON `{"status":"ok"}` verification. Collector failure/timeout returns exit `0` with `status: "unavailable"`, `env: {}`, `error.code: "collector_unreachable"`.
   - Host allowlist documentation MUST specify `allowed_env_keys = ["TRACELOOM_URL", "TRACELOOM_PRODUCT", "TRACELOOM_SESSION_DIR"]`.

## 3. State Machine & Data Model
`traceloom auth login`: `CLI Args -> Explicit Key File | Explicit Signer | Native Keystore (Single-Descriptor O_NOFOLLOW Read -> Unique AuthKey -> Sign Challenge -> Verify -> 0600 Session Cache) | (Verified ENOENT in Implicit Default Only -> Default Local Signer)`.
`traceloom attach-provider`: `Stdin (<=65536B) -> Closed Request Parse -> Field/Custody Validation -> 85ms /healthz Probe -> Closed 7-Field Response (<=65536B incl. `\n`, exit 0)`.

## 4. Closed Contract & Refusal Codes
- `traceloom auth login`: `INVALID_KEY_FILE` (exit 2), `LOCAL_KEY_NOT_FOUND` (exit 2), `LOCAL_KEY_SELECTOR_REQUIRED` (exit 2), `INVALID_IDENTITY` (exit 2), `SEALLINK_AUTH` (exit 3/1).
- `traceloom attach-provider`: exit `2` on invalid/oversized stdin; exit `0` with `status: "ok"` or `status: "unavailable"` (`invalid_request`, `unsupported_slot`, `invalid_url`, `invalid_product`, `custody_failed`, `collector_unreachable`).

## 5. Honest Threat Model
- **TOCTOU / symlink / permission attacks on `~/.seallink-sso/keys/`:** Mitigated by `O_NOFOLLOW` descriptor chain (`0700`/`0700`/`0600`, `nlink == 1`, `euid`), single-read parse + verify, and fail-closed refusal without signer fallback.
- **Secret exfiltration through Curator attachment env or diagnostics:** Mitigated by credential-independent CLI parsing (never loading `TRACELOOM_TOKEN`), closed 3-key env allowlist, universal credential-marker rejection, fixed static diagnostics, and never touching `sessions.json`.
- **Seat startup stall from hung collector:** Mitigated by single `85 ms` wall-clock deadline (`< 100 ms`), direct loopback TCP health probe, `no_proxy`, disabled redirects, and `4 KiB` body cap.

## 6. Conformance Matrix
| Vector Group (`CONF-008`) | Requirement | Expected Verification |
|---|---|---|
| `attach_request_cases` | `TL-CLI-003` | Valid `check`/`prepare`, wrong protocol/slot/op, unknown params, credential-bearing URL/product/path, 65535/65536/65537-byte boundary framing |
| `native_keystore_cases` | `TL-CLI-002` | Unique key across classical/PQ algs, explicit `--key-label`/`--key-alg`, multi-key `LOCAL_KEY_SELECTOR_REQUIRED`, symlink/0644/wrong-network fail-closed, verified-absence fallback |
| `admin_sso_cases` | `TL-CLI-001` | `approve`, `invite create/register/list`, `grants list/set/revoke`, `revoke` identity/scope/jti, session+invite token scrubbing |

---

## 9. Executable Conformance Suites

### CONF-001: Native JSON Ingest & Server-Side Sanitized DTO Conformance Suite

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_tiup4wycaytixdn4jl7macn7va`)
- **Grounded On:** `SPEC-001`

# CONF-001: Native JSON Ingest & Server-Side Sanitized DTO Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-001-envelope-sanitization.json`) verifying `SPEC-001`: valid envelopes & span batches, `tlk_` scrubbing, home-path reduction, BiDi/ANSI stripping, `single_line`, embedded closed RFC 9457 `ProblemDetails` 5xx masking, payload trace-ID independence, unsupported `Content-Encoding`/`Content-Type` 415, oversized 413, unknown-field 400, and schema refusal 422 without untrusted echo.

---

### CONF-002: Fingerprinting, Transactional Dedup & Issue FSM Conformance Suite

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_z3a5by35hipf43mifyxnyidiwi`)
- **Grounded On:** `SPEC-002`

# CONF-002: Fingerprinting, Transactional Dedup & Issue FSM Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-002-fingerprint-fsm.json`) verifying `SPEC-002`: canonical `u32` big-endian length-prefixed v1 SHA-256 fingerprints (top-3 `in_app` frames, path/closure normalization, message normalization, bounded client hints, env/product isolation), transactional `event_dedup`/`span_dedup` across ring eviction, Issue FSM transitions, `resolved -> regressed` watermark logic, and `409` CAS conflicts.

---

### CONF-003: Dual Auth Perimeter, Product & Global Admin RBAC & Key Custody Conformance Suite

- **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_5gezwx3gvv5navdjnupbglwwmi`)
- **Grounded On:** `SPEC-003`

# CONF-003: Dual Auth Perimeter, Product & Global Admin RBAC & Key Custody Conformance Suite

Executable conformance suite at `vectors/conf-003-auth-rbac-keys.json` (`36` vector entries) covering `SPEC-003` r5: `tlk_` key format/canonical base64url/SHA-256 verification (`kf001..kf008`, 8 cases), closed 16-capability RBAC matrix across `viewer`, `triager`, `product_admin`, built-in global `admin` (both ungranted product `404` and granted `product_admin` `200`, `sso.approve`/`sso.invite`/`users.manage` `200`, `products.archive` `403`, `superadmin.manage` `403`, `roles.manage` `403`), `superadmin`, and `guest` (`rb001..rb024`, 24 cases), and key rotate/drain/revoke lifecycle (`kl001..kl004`, 4 cases). Stateful server invariants — crash-/revocation-safe creator provisioning (`traceloom_creator_grants_v1`), invite-delegation ceilings, uniform RFC 9457 `403` normalization across SDK admin routes, and paired SQLite + SealLink backup/restore recovery — are verified in `crates/traceloom-server/tests/server_integration.rs`.

---

### CONF-004: Scoped SQL Translation, Literal-Only FTS5 & Quota Admission Conformance Suite

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r2` (`rev_3wvisv7l6mc6csop77ipvrmrwe`)
- **Grounded On:** `SPEC-004`

# CONF-004: Scoped SQL Translation, Literal-Only FTS5 & Quota Admission Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-004-query-fts-storage.json`, 26 cases) verifying `SPEC-004`: bounded query-DSL read vs mutation registry separation (12), literal-only FTS5 phrase quoting & raw-operator rejection (8), `server_seq DESC` ordering without BM25 exposure, and admission/quota refusal codes `429`/`503`/`507` (6).

---

### CONF-005: Thin Client Retry Classification, Backoff & Ring Drop Conformance Suite

- **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_6dh4e4xcbtrzctzmjpyxghwsau`)
- **Grounded On:** `SPEC-005`

# CONF-005: Thin Client Retry Classification, Backoff & Ring Drop Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-005-client-contract.json`) verifying `SPEC-005`: HTTP status retry vs permanent-4xx drop classification, `Retry-After` parsing/clamping, bounded exponential backoff, stable `event_id` across retries, bounded ring overflow accounting, panic re-entrancy guard, and `tracing` `on_record` capture.

---

### CONF-006: WebUI Read-Only CSP, Overview Board, Origin/Host & DOM Hygiene Conformance Suite

- **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_nz45upj5k2iyfnz7xqf5xlgjmi`)
- **Grounded On:** `SPEC-006`

# CONF-006: WebUI Read-Only CSP, Overview Board, Origin/Host & DOM Hygiene Conformance Suite

Executable conformance suite at `vectors/conf-006-webui-security.json` (`26` vector entries) covering `SPEC-006` r5: exact strict CSP and security headers across all 6 embedded assets (`/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`, `/assets/favicon.svg`; `ui001..ui006`), cookie-Origin enforcement (8 cases), Host allowlist enforcement (7 cases), and static asset hygiene checks (5 groups: zero `innerHTML`/`eval`/CDN/`<form`/inline styles/`sessionStorage`/mutation paths; narrow `traceloom_ui_theme_v1`-only `localStorage`). Request-target scheme/authority checks, early framing header parity, `GET /v1/ui/overview` multi-tenant snapshot/deadline/ranking tests, and live real-binary Playwright + `@axe-core/playwright` E2E (`webui/e2e/stage2_webui.spec.mjs`) verify runtime behavior.

---

### CONF-007: Webhook Outbox Idempotency, SSRF Refusal & Minimal Payload Conformance Suite

- **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r2` (`rev_4u6kope3uisrjc6625ft6nwss4`)
- **Grounded On:** `SPEC-007`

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

---

### CONF-008: CLI Identity Administration, Native Keystore Login & Curator Attachment Provider Conformance Suite

- **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_ex7dpsc4eyu6ywthbdzcg42xde`)
- **Grounded On:** `SPEC-008`

# CONF-008: CLI Identity Administration, Native Keystore Login & Curator Attachment Provider Conformance Suite

Executable conformance suite at `vectors/conf-008-cli-attach-provider.json` covering `SPEC-008` r2: `attachment-provider/v1` (`slot=telemetry`) closed request/response validation, secret-marker refusal, 65535/65536/65537-byte framing, `<100ms` bounded `/healthz` probe, `traceloom admin sso` command & scrubbing matrix, and single-descriptor `~/.seallink-sso/keys/<hex>.json` custody/selection tests.

---

