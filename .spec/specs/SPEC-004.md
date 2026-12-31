<!-- spec-sync: key=SPEC-004 type=spec state=accepted rev_no=1 rev_id=rev_ayvl2m6wwxgd73mall44pz6ol4 -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_ayvl2m6wwxgd73mall44pz6ol4`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-004](./CONF-004.md)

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
