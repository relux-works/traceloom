# TraceLoom

Agents-first, SealLink-secured crash, error, and trace collector (`traceloom-server` + `traceloom` CLI + read-only embedded WebUI) with thin, zero-bloat native platform clients (`traceloom-rs`, `traceloom-ts`, `traceloom-go`).

## Architecture
- **Core (`crates/traceloom-{core,store,server,cli}`):** Single Rust binary (`#![forbid(unsafe_code)]`), SQLite WAL + external-content FTS5, single serialized writer with adaptive microbatching (`synchronous=FULL`), native JSON `traceloom-envelope/v1` + `traceloom-spans/v1`, product-scoped RBAC via `seallink-sdk`, and agent-facing query/triage CLI via `agentic-query`.
- **Clients (`clients/{rs,ts,go}`):** Thin non-blocking adapters verified against shared language-neutral JSON conformance vectors (`vectors/`).
  - `traceloom-rs` (on `obs-kit-rs`)
  - `traceloom-ts` (on `obs-kit-ts`; Node/server direct ingest + browser same-origin relay helper)
  - `traceloom-go` (Go 1.25.5 stdlib-only)
- **Specs & Vectors (`.spec/`, `vectors/`):** RFC-2119 specifications and cross-language conformance fixtures.

## License
Apache-2.0
