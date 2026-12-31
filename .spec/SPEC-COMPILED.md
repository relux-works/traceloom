# TraceLoom — Unified Compiled Specification

- **Board Sequence (`board_seq`):** `4`
- **Published Nodes:** `1` (`0` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: TraceLoom Foundational Architecture & Security Invariants](./specs/AXIOM-001.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: TraceLoom Foundational Architecture & Security Invariants

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r1` (`rev_7pjji7uyeoxtrdprxsr44ewkw4`)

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

