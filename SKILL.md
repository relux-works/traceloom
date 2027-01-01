---
name: traceloom
description: Agents-first, SealLink-secured crash, error, and trace collector (`traceloom-server`, `traceloom` CLI, read-only embedded WebUI, optional SSRF-hardened webhook outbox) paired with thin native clients (`traceloom-rs`, `traceloom-ts`, `traceloom-go`).
---

# TraceLoom — Operator & Agent Playbook

TraceLoom is a single-binary Rust + SQLite WAL/FTS5 crash, error, and trace collector secured natively by SealLink SSO with per-product-line RBAC, paired with three thin native clients (`traceloom-rs`, `traceloom-ts`, `traceloom-go`) verified against one shared language-neutral conformance vector corpus (`vectors/`).

## 1. CLI Quick Start (`traceloom`)

Authenticate via SealLink SSO (never use a `tlk_` write-only ingest key for CLI reads or triage):

```bash
traceloom auth methods --url http://127.0.0.1:8080
traceloom auth login --url http://127.0.0.1:8080 --name id/operator.triager
traceloom auth status --url http://127.0.0.1:8080
```

Query issues, events, traces, and stats (`q` — read-only, product-scoped):

```bash
traceloom q --product prod-a 'issues(state="open") take 20'
traceloom q --product prod-a 'detail(issue_id="iss_0123456789abcdef")'
traceloom q --product prod-a 'events(issue_id="iss_0123456789abcdef") take 10'
traceloom q --product prod-a 'trace(trace_id="4bf92f3577b34da6a3ce929d0e0e4736")'
traceloom q --product prod-a 'regressions() take 10'
traceloom q --product prod-a 'stats()'
```

Literal-only product-scoped full-text search (`grep` — ordered by `server_seq DESC`, zero BM25 cross-tenant leakage):

```bash
traceloom grep --product prod-a "connection pool" --take 20
```

Versioned CAS triage mutations (`m` — requires `triager`/`product_admin`, returns `409 VERSION_CONFLICT` on stale `expected_version`):

```bash
traceloom m --product prod-a 'triage(issue_id="iss_0123456789abcdef", expected_version=1, assignee="alice", priority="high")'
traceloom m --product prod-a 'resolve(issue_id="iss_0123456789abcdef", expected_version=2)'
traceloom m --product prod-a 'mute(issue_id="iss_0123456789abcdef", expected_version=2)'
traceloom m --product prod-a 'link_ref(issue_id="iss_0123456789abcdef", expected_version=2, ref_value="ISSUE-42")'
```

Product, key, and optional webhook administration (`product_admin` / `superadmin`):

```bash
traceloom admin products create prod-a --display-name "Product A"
traceloom admin keys create --product prod-a --env prod --label backend-api
traceloom admin keys rotate 0123456789abcdef --product prod-a --drain-secs 3600
traceloom admin keys revoke 0123456789abcdef --product prod-a
traceloom admin webhook get --product prod-a
traceloom admin webhook set --product prod-a --url https://hooks.example.test/traceloom --cooldown-secs 300 --max-per-hour 20
traceloom admin webhook delete --product prod-a
```

## 2. Embedded Read-Only WebUI

`traceloom-server` serves a self-hosted, zero-CDN, **strictly read-only** WebUI at `/` and `/ui`:

- Strict CSP: `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`.
- All telemetry fields render via `textContent` only (zero `innerHTML`, zero `eval`).
- Displays authenticated product switcher (`GET /v1/ui/products`), issue list and filters, issue detail (stacktrace, breadcrumbs, RFC 9457 `ProblemDetails`, `debug_meta`), correlated trace summary, and copyable `traceloom m ...` CLI triage commands.
- Cookie-authenticated mutations require a matching same-origin `Origin` header (`403 FORBIDDEN` on missing/mismatched `Origin`), cookie-authenticated `GET`/`HEAD` reads validate `Origin` when present, and all routes enforce the explicit `Host` allowlist.

## 3. Optional Webhook Outbox

- Disabled by default; at most one HTTPS webhook per product.
- Enqueues transactionally inside the `PRAGMA synchronous = FULL` issue commit on `new` (`open`, `transition_gen = 1`) or `regressed` (`transition_gen += 1`) when `now >= next_eligible_at` and per-product hourly budget permits.
- Deliveries resume after crashes with a stable `notification_id` (`sha256` over `(v1, product_id, issue_id, transition_gen)`). The exponential backoff schedule is `1s`, `4s`, `16s`. With `max_attempts = 3` total attempts, the dispatcher waits 1s after failure 1 and 4s after failure 2, then drops on failure 3 without a 16s wait. Permanent `4xx` responses cause an immediate drop.
- Connect-time IP validation blocks private, loopback, link-local/metadata (`169.254.169.254`), CGNAT, and IPv4-mapped IPv6 addresses, disables redirects and env proxies, enforces 5s timeouts and a 4 KiB response cap, and emits ONLY minimal 8-field metadata JSON (zero stacktraces, messages, tags, or secrets).

## 4. Thin Native Clients & Vendor-Neutral `obs-kit` `Reporter` Adapters

All three clients keep `event_id` stable across retries, honor `Retry-After`, apply bounded exponential backoff + jitter, drop permanent `4xx` without retry storms, scrub secrets before queue admission, track dropped-event counters, and never recursively instrument their own HTTP export. Each client also implements the vendor-neutral `obs-kit` `Reporter` port (`OBS_DRIVER=traceloom`, `OBS_URL`, `OBS_KEY_FILE` `0600` or `OBS_KEY`, `OBS_SERVICE`, `OBS_RELEASE`, defaulting to `64`-slot fleet pilot queue capacity while keeping direct constructors at `1024`):

- **Rust (`clients/rs`, `traceloom-rs`):** Zero store/server/SSO dependencies, `obs-kit-rs` (`default-features = false`), pre-queue redacted bounded nonblocking ring, `obs_kit_rs::report::Reporter` + `TraceLoomClient::from_report_config(...)`, opt-in `install_panic_hook` (chains predecessor, drops client on replacement), composable `TraceLoomLayer` (`on_record`), and composable `TraceLoomSpanLayer` exporting completed spans (`1%` deterministic trace-ID OK sampling, `100%` error span sampling) into an existing `tracing_subscriber::Registry`.
- **TypeScript (`clients/ts`, `traceloom-ts`)** ships pure ESM + `.d.ts` with zero runtime dependencies. Node uses `createTraceLoomClient` / `createReporterFromConfig` (`traceloom-ts/report`, `64`-slot pilot default) and `process.on('uncaughtExceptionMonitor')` without suppressing fatal crashes. The browser relay `createBrowserRelayClient` / `createBrowserRelayReporter` (default `/api/v1/diagnostics`, `64`-slot default, zero static `node:*` imports) rejects cross-origin URLs, `OBS_KEY`/`OBS_KEY_FILE`, and `tlk_` keys, and supports React `ObsErrorBoundary`. Without host `AsyncLocalStorage`, the explicit `fetch` option is required.
- **Go (`clients/go`, `traceloom-go`):** Go 1.25.5 stdlib + `github.com/relux-works/obs-kit/obs-kit-go` only (zero other third-party dependencies), implements `obskit.Reporter` (`TryError`/`TrySpans`) + `NewFromReportConfig` (`64`-slot pilot default), `CaptureError`/`CaptureSpans`, explicit deferred `RecoverAndRepanic` (always re-panics after non-blocking capture), `slog.Handler`, bounded channel, explicit `Shutdown(ctx)`.

## 5. Security & Hygiene Guardrails

- Never embed `tlk_` write-only ingest keys in browser code, mobile apps, logs, or version control; browser clients MUST submit via an authenticated same-origin backend relay.
- Always run `traceloom-server` with `PRAGMA synchronous = FULL` and `0700`/`0600` private data directory custody.
- Never bypass `git.landing-guard`, `Host` allowlists, or webhook SSRF IP checks outside explicit loopback test opt-in flags.
