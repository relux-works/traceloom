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

### Native agent login

By default, login opens `~/.seallink-sso/keys/<hex>.json`, where `<hex>` is the lowercase hex encoding of the identity name's UTF-8 bytes. Set `SEALLINK_SSO_HOME` or pass `--seallink-home` to choose a different home. Both directories must be owned by the current user with mode `0700`. The single-link key file must be `0600`. Symlinks, duplicate JSON keys and identity or network mismatches stop login.

With multiple keys, select exactly one by label or algorithm. These commands show alternative selections.

```bash
traceloom auth login --name id/operator.triager --key-label daily
traceloom auth login --name id/operator.triager --seallink-home "$HOME/.seallink-sso" --key-alg ed25519+ml-dsa-65
```

Explicit `--key-file` and `--signer-url` each select a separate login method. Automatic fallback to the local signer requires verified absence in the implicit default location with no selector. Only the resulting session goes into the private session cache. Set `TRACELOOM_SESSION_DIR` to isolate that cache.

### Product operations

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

Global `admin` and `superadmin` can create and list products. An `admin` receives a project-scoped `product_admin` grant on creation. Key and webhook operations require the appropriate product capabilities. Only `superadmin` can archive products.

```bash
traceloom admin products create prod-a --display-name "Product A"
traceloom admin keys create --product prod-a --env prod --label backend-api
traceloom admin keys rotate 0123456789abcdef --product prod-a --drain-secs 3600
traceloom admin keys revoke 0123456789abcdef --product prod-a
traceloom admin webhook get --product prod-a
traceloom admin webhook set --product prod-a --url https://hooks.example.test/traceloom --cooldown-secs 300 --max-per-hour 20
traceloom admin webhook delete --product prod-a
```

### Identity administration with `traceloom admin sso`

The global `admin` role grants `products.create`, `products.read`, `sso.approve`, `sso.invite` and `users.manage`. Access to telemetry still requires a product grant. Use either `--name` or `--sub` for an identity. Supply `--product` and `--level` together on approval. The global `--product` and `TRACELOOM_PRODUCT` also apply here.

```bash
traceloom admin sso approve --name id/operator.triager --product prod-a --level triager
traceloom admin sso grants --product prod-a --format compact
traceloom admin sso grants list --name id/operator.triager --format json
traceloom admin sso grants set --name id/operator.triager --product prod-a --level viewer
traceloom admin sso grants revoke --name id/operator.triager --product prod-a
```

`invite create` returns an unsigned draft. Sign it in the identity CLI, then pipe the signed invite to the register command on standard input (16 KiB maximum). Reserve `--token` and `TRACELOOM_TOKEN` exclusively for the caller's session bearer. Keep signed invites out of arguments, environment variables and logs.

```bash
traceloom admin sso invite create --product prod-a --level viewer --target id/operator.triager --ttl 1h
traceloom admin sso invite register --invite-token-stdin
traceloom admin sso invite list --product prod-a
```

To revoke an invite, clear any global product selection and run `traceloom admin sso revoke --jti` with the invite's 64-character lowercase hexadecimal ID. For an identity, `revoke --name` with a product removes that grant. **Omitting the product disables the identity.**

### Curator telemetry attachment

Configure Curator to invoke the provider with an `attachment-provider/v1` JSON request on stdin. For example, the host can run the following command.

```bash
traceloom attach-provider --url http://127.0.0.1:9115 --product prod-a
```

Use the following slot and exact host allowlist.

```toml
slot = "telemetry"
allowed_env_keys = ["TRACELOOM_URL", "TRACELOOM_PRODUCT", "TRACELOOM_SESSION_DIR"]
```

Request parameters `url` and `product` override those arguments. The provider defaults to `http://127.0.0.1:9115` and accepts an HTTPS or loopback HTTP origin. The host may supply a private seat directory or specify an absolute leaf in `params.session_dir`. The `check` operation is read-only. The `prepare` operation can create the private `traceloom` leaf under an existing `0700` seat. Neither operation opens the session cache. A failed 85 ms health probe returns `unavailable` with an empty environment and exit code 0. Inspect the JSON status before using the environment.

## 2. Embedded Read-Only WebUI

The **Fleet Projects Overview Board** at `/` or `/ui` uses `GET /v1/ui/overview` to show authorized active products, ranked by regressions, open issues and recency. Filter by environment, compare hourly activity over the last 24 hours and open a product to investigate. The board reports truncation above 256 products.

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
