<!-- spec-sync: key=SPEC-002 type=spec state=accepted rev_no=1 rev_id=rev_rmjhwchleq22yrnfcjanqhzove -->

> **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_rmjhwchleq22yrnfcjanqhzove`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-002](./CONF-002.md)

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
