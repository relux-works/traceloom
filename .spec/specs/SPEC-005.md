<!-- spec-sync: key=SPEC-005 type=spec state=accepted rev_no=1 rev_id=rev_unvpkptcw6tuyb5td22hldlwui -->

> **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_unvpkptcw6tuyb5td22hldlwui`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-005](./CONF-005.md)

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
