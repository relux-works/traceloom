---
name: traceloom
description: Agents-first, SealLink-secured crash, error, and trace collector (`traceloom-server`, `traceloom` CLI, read-only Fleet Overview WebUI, optional SSRF-hardened webhook outbox) paired with thin native clients (`traceloom-rs`, `traceloom-ts`, `traceloom-go`).
---

# TraceLoom — Operator & Agent Playbook

Single-binary Rust + SQLite WAL/FTS5 crash, error, and trace collector secured by SealLink SSO with per-product RBAC and thin native clients (`traceloom-rs`, `traceloom-ts`, `traceloom-go`) verified against shared vectors (`vectors/`).

## 1. CLI Quick Start (`traceloom`)

Authenticate via SealLink SSO (never pass a `tlk_` write-only ingest key for CLI reads/triage):

```bash
traceloom auth methods --url http://127.0.0.1:8080
traceloom auth login --url http://127.0.0.1:8080 --name id/operator.triager
traceloom auth status --url http://127.0.0.1:8080
```

**Native agent login:** `auth login` checks `~/.seallink-sso/keys/<hex(name)>.json` (override via `SEALLINK_SSO_HOME` or `--seallink-home`; requires `0700` dirs, `0600` single-link key file, zero symlinks/duplicate JSON keys). With multiple keys, pass `--key-label` or `--key-alg`. Fallback to the Touch ID local signer occurs only on verified absence in the implicit default location. Explicit `--key-file` and `--signer-url` stay supported; isolate cache via `TRACELOOM_SESSION_DIR`.

```bash
traceloom auth login --name id/operator.triager --key-label daily
traceloom auth login --name id/operator.triager --seallink-home "$HOME/.seallink-sso" --key-alg ed25519+ml-dsa-65
```

**Read-only queries (`q`) and literal FTS5 search (`grep`, `server_seq DESC`):**

```bash
traceloom q --product prod-a 'issues(state="open") take 20'
traceloom q --product prod-a 'detail(issue_id="iss_0123456789abcdef")'
traceloom q --product prod-a 'events(issue_id="iss_0123456789abcdef") take 10'
traceloom q --product prod-a 'trace(trace_id="4bf92f3577b34da6a3ce929d0e0e4736")'
traceloom q --product prod-a 'regressions() take 10'
traceloom q --product prod-a 'stats()'
traceloom grep --product prod-a "connection pool" --take 20
```

**Versioned CAS triage mutations (`m` — `409 VERSION_CONFLICT` on stale `expected_version`):**

```bash
traceloom m --product prod-a 'triage(issue_id="iss_0123456789abcdef", expected_version=1, assignee="alice", priority="high")'
traceloom m --product prod-a 'resolve(issue_id="iss_0123456789abcdef", expected_version=2)'
traceloom m --product prod-a 'mute(issue_id="iss_0123456789abcdef", expected_version=2)'
traceloom m --product prod-a 'link_ref(issue_id="iss_0123456789abcdef", expected_version=2, ref_value="ISSUE-42")'
```

**Products, keys, webhooks & global `admin` role:** Built-in global `admin` grants `products.create`, `products.read`, `sso.approve`, `sso.invite`, and `users.manage`, receiving `product_admin` on products it creates. Product archive (`/v1/admin/products/{id}/archive`), `roles.manage`, and `superadmin.manage` remain `superadmin`-only (`403` for `admin`).

```bash
traceloom admin products create prod-a --display-name "Product A"
traceloom admin keys create --product prod-a --env prod --label backend-api
traceloom admin keys rotate 0123456789abcdef --product prod-a --drain-secs 3600
traceloom admin keys revoke 0123456789abcdef --product prod-a
traceloom admin webhook get --product prod-a
traceloom admin webhook set --product prod-a --url https://hooks.example.test/traceloom --cooldown-secs 300 --max-per-hour 20
traceloom admin webhook delete --product prod-a
```

**Identity administration (`traceloom admin sso`):** Use `--name` or `--sub`; reserve `--token`/`TRACELOOM_TOKEN` strictly for caller session bearer; pipe signed invites via `--invite-token-stdin` (`<= 16 KiB`). `revoke --name` without `--product` disables the identity; `revoke --jti <64hex>` revokes an invite.

```bash
traceloom admin sso approve --name id/operator.triager --product prod-a --level triager
traceloom admin sso grants --product prod-a --format compact
traceloom admin sso grants list --name id/operator.triager --format json
traceloom admin sso grants set --name id/operator.triager --product prod-a --level viewer
traceloom admin sso grants revoke --name id/operator.triager --product prod-a
traceloom admin sso invite create --product prod-a --level viewer --target id/operator.triager --ttl 1h
traceloom admin sso invite register --invite-token-stdin
traceloom admin sso invite list --product prod-a
```

**Curator telemetry attachment (`slot = "telemetry"`):** Invoked with `attachment-provider/v1` JSON on stdin (`<= 64 KiB`), runs an 85 ms `/healthz` probe, and emits ONLY `TRACELOOM_URL`, `TRACELOOM_PRODUCT`, and `TRACELOOM_SESSION_DIR` (`op=check` read-only; exit 0 on `unavailable`). Configure Curator host allowlist: `allowed_env_keys = ["TRACELOOM_URL", "TRACELOOM_PRODUCT", "TRACELOOM_SESSION_DIR"]`.

```bash
traceloom attach-provider --url http://127.0.0.1:9115 --product prod-a
```

## 2. Embedded Read-Only Fleet Overview WebUI

Served at `/` and `/ui` (`GET /v1/ui/overview[?env=...]`, `GET /v1/ui/products`) with strict zero-CDN CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`), `textContent`-only DOM, `0` `<form>`, `0` inline styles, `Dark | Light | HC` theme toggle (`traceloom_ui_theme_v1` enum only), `Cards | Compact Table`, pure-SVG 24h sparklines and trace waterfalls, `X-TraceLoom-Session` principal-switch isolation, same-origin cookie `Origin` + `Host` allowlist enforcement, and canonical version-checked `traceloom m` CLI hints.

## 3. Optional Webhook Outbox & Thin Native Clients

- **Webhook outbox (disabled by default):** 1 HTTPS webhook/product enqueued in the `synchronous=FULL` commit on `new`/`regressed`, stable `notification_id`, backoff `1s`/`4s` (`max_attempts=3`), permanent `4xx` drop, connect-time SSRF IP blocking, minimal 8-field metadata JSON only.
- **Clients (`obs-kit` `Reporter` adapters, `64`-slot pilot default, `1024` direct):** `traceloom-rs` (zero server/store/SSO deps, `TraceLoomSpanLayer` 1% OK / 100% error spans), `traceloom-ts` (zero-dep Node ESM + same-origin `/api/v1/diagnostics` browser relay refusing `tlk_`/`OBS_KEY`), `traceloom-go` (Go 1.25.5 stdlib + `obs-kit-go` only, `RecoverAndRepanic`, `slog.Handler`).

## 4. Security Guardrails

- Never embed `tlk_` ingest keys in browser/mobile code or logs; browser telemetry submits only via an authenticated same-origin relay.
- Keep `PRAGMA synchronous = FULL`, `0700`/`0600` data dir custody, `Host` allowlists, and SSRF checks enabled.
