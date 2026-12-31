# TraceLoom Workspace (`/Users/alexis/src/relux-works/traceloom`)

## Role & Board
- **Product:** `TraceLoom` — Agents-first, SealLink-secured crash, error, and trace collector (`traceloom-server` + `traceloom` CLI + read-only embedded WebUI) paired with thin platform client adapters (`traceloom-rs`, `traceloom-ts`, `traceloom-go`).
- **Lead:** `obs-kit-lead` (`roles/tech-lead-observability`, delegation-first orchestrator spawning bounded Rust/TS/Go/AppSec/QA shadow workers).
- **Axiloom Board (`standard-product` preset — NO Lean 4 in Stage 1):** `TraceLoom` (`traceloom`, `proj_mcaqz6dh2etz37fggkfmtkpui4`, bound in local gitignored `.axiloom.json`).
- **Authoritative Gate-1 Baseline ADR:** `/Users/alexis/src/cto/docs/adr-traceloom-2027-01-01.md` (Rev 2.1, `0 P0`).

## Engineering & Offload Invariants
- **Offload Heavy Builds/Tests:** NEVER run heavy Rust/Go/benchmark builds locally on `m1max`. Offload strictly to `work-mac` under `curator-lease lease request --tag work-mac.rust-test --duration 25m --wait --wait-timeout 30m` using tracked-files-only rsync (`mktemp` `FLIST` + `git ls-files -z`) into a verified fresh `0700` remote stage.
- **Rust Hygiene:** Rust Edition 2024, independently verified MSRV `1.91` compatibility target, `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`. Keep `clients/rs` (`traceloom-rs`) dependency graph free of store, SSO, and server dependencies.
- **Security & Auth Invariants:**
  - `tlk_` write-only ingest keys are strictly server-side secrets (browser clients submit ONLY via same-origin application relay).
  - Read/triage/admin routes require `seallink-sdk` `AuthenticatedCaller` + dynamic `authorize_project_access` against canonical `product_id` (shared `Arc<RoleRegistry>`; `superadmin` preset capabilities literally `["*"]`; `superadmin.manage` declared separately in atomic catalog).
  - Every `traceloom-store` operation requires `AuthorizedProductScope`; indistinguishable `404` for absent/inaccessible objects; `403` for operation-level denial.
  - Mandatory server-side `SanitizedEnvelope` / `SanitizedSpanBatch` DTO boundary before SQLite, FTS5, fingerprinting, logs, or output.
- **Public Hygiene & Git Signing:** Public repository — NEVER commit employer, client, personal, internal host, or secret strings. Always `git commit -S` (zero AI attribution) and verify `git verify-commit HEAD`.
- **Cross-Vendor & Pentest Routing:** Read-only defensive Gate-2 reviews run on `codex exec --sandbox read-only -c 'approval_policy="never"' -m gpt-6.3-astra -c model_reasoning_effort=max`. Active AppSec pentesting runs strictly on Antigravity Gemini Neon (`worker-appsec-pentester`) — NEVER Codex or Claude.
