# TraceLoom — Specification Snapshot (`.spec/`)

> Generated specification snapshot from published knowledge nodes (accepted, superseded, deprecated, retired). Do not hand-edit; regenerate from the source knowledge board.

- **Project:** `TraceLoom`
- **Board Sequence (`board_seq`):** `226`
- **Published Nodes:** `17` (`16` epistemic edges)
- **Artifacts:** [SPEC-COMPILED.md](./SPEC-COMPILED.md) · [spec-graph.json](./spec-graph.json) · `./specs/<KEY>.md`

## Table of Contents & Status

| Key | Type | State | Support | Rev | Title |
|---|---|---|---|---|---|
| [AXIOM-001](./specs/AXIOM-001.md) | `axiom` | `accepted` | `supported` | r1 (`rev_7pjji7uyeoxtrdprxsr44ewkw4`) | AXIOM-001: TraceLoom Foundational Architecture & Security Invariants |
| [SPEC-001](./specs/SPEC-001.md) | `spec` | `accepted` | `supported` | r1 (`rev_lqzghy25ccgmsr5ncrwzngoxrm`) | SPEC-001: Native JSON Ingest Protocols & Mandatory Server-Side Sanitized DTO Boundary |
| [SPEC-002](./specs/SPEC-002.md) | `spec` | `accepted` | `supported` | r1 (`rev_rmjhwchleq22yrnfcjanqhzove`) | SPEC-002: Fingerprinting, Transactional Event/Span Deduplication, Issue FSM & Versioned Resolution |
| [SPEC-003](./specs/SPEC-003.md) | `spec` | `accepted` | `supported` | r5 (`rev_b3ecyi4buqi2yo3o44jzuur5d4`) | SPEC-003: Dual Auth Perimeter, Federated Product-Scoped RBAC, Global Admin Least Privilege & Write-Only Key Custody |
| [SPEC-004](./specs/SPEC-004.md) | `spec` | `accepted` | `supported` | r1 (`rev_ayvl2m6wwxgd73mall44pz6ol4`) | SPEC-004: Single-Writer Microbatched SQLite Storage, Admission Control, Scoped SQL & Literal-Only FTS5 |
| [SPEC-005](./specs/SPEC-005.md) | `spec` | `accepted` | `supported` | r1 (`rev_unvpkptcw6tuyb5td22hldlwui`) | SPEC-005: Thin Non-Blocking Platform Client Contract & traceloom-rs Reference Adapter |
| [SPEC-006](./specs/SPEC-006.md) | `spec` | `accepted` | `supported` | r4 (`rev_dzkjtsvijt2k6yt3bz6wcu5efe`) | SPEC-006: Embedded Strictly Read-Only WebUI, Fleet Projects Overview Board API & Strict CSP/Origin/Host Enforcement |
| [SPEC-007](./specs/SPEC-007.md) | `spec` | `accepted` | `supported` | r2 (`rev_6wkmtt73pypyrnaasvatynn2q4`) | SPEC-007: Optional Per-Product SSRF-Hardened Webhook Outbox & Minimal Metadata Delivery Contract |
| [SPEC-008](./specs/SPEC-008.md) | `spec` | `accepted` | `supported` | r2 (`rev_uljp7kupkf2blerxghwmgzik34`) | SPEC-008: CLI Ergonomics (admin sso), Native SealLink Keystore Login & Curator attach-provider (slot=telemetry) |
| [CONF-001](./specs/CONF-001.md) | `conformance` | `accepted` | `supported` | r1 (`rev_tiup4wycaytixdn4jl7macn7va`) | CONF-001: Native JSON Ingest & Server-Side Sanitized DTO Conformance Suite |
| [CONF-002](./specs/CONF-002.md) | `conformance` | `accepted` | `supported` | r1 (`rev_z3a5by35hipf43mifyxnyidiwi`) | CONF-002: Fingerprinting, Transactional Dedup & Issue FSM Conformance Suite |
| [CONF-003](./specs/CONF-003.md) | `conformance` | `accepted` | `supported` | r4 (`rev_5gezwx3gvv5navdjnupbglwwmi`) | CONF-003: Dual Auth Perimeter, Product & Global Admin RBAC & Key Custody Conformance Suite |
| [CONF-004](./specs/CONF-004.md) | `conformance` | `accepted` | `supported` | r2 (`rev_3wvisv7l6mc6csop77ipvrmrwe`) | CONF-004: Scoped SQL Translation, Literal-Only FTS5 & Quota Admission Conformance Suite |
| [CONF-005](./specs/CONF-005.md) | `conformance` | `accepted` | `supported` | r1 (`rev_6dh4e4xcbtrzctzmjpyxghwsau`) | CONF-005: Thin Client Retry Classification, Backoff & Ring Drop Conformance Suite |
| [CONF-006](./specs/CONF-006.md) | `conformance` | `accepted` | `supported` | r3 (`rev_z6ufq54mbsmluyctxzdn4kjo2i`) | CONF-006: WebUI Read-Only CSP, Overview Board, Origin/Host & DOM Hygiene Conformance Suite |
| [CONF-007](./specs/CONF-007.md) | `conformance` | `accepted` | `supported` | r2 (`rev_4u6kope3uisrjc6625ft6nwss4`) | CONF-007: Webhook Outbox Idempotency, SSRF Refusal & Minimal Payload Conformance Suite |
| [CONF-008](./specs/CONF-008.md) | `conformance` | `accepted` | `unsupported` | r1 (`rev_siqcwzrkrtfogw6afuybib5a5a`) | CONF-008: CLI Identity Administration, Native Keystore Login & Curator Attachment Provider Conformance Suite |
