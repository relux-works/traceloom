<!-- spec-sync: key=SPEC-007 type=spec state=accepted rev_no=2 rev_id=rev_6wkmtt73pypyrnaasvatynn2q4 -->

> **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_6wkmtt73pypyrnaasvatynn2q4`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-007](./CONF-007.md)

# SPEC-007: Optional Per-Product SSRF-Hardened Webhook Outbox & Minimal Metadata Delivery Contract

## 1. Scope & Non-Goals
This specification defines the optional per-product HTTPS webhook configuration, transactional SQLite outbox (`notification_outbox`), idempotent retry and crash-recovery semantics, connect-time SSRF defenses, and minimal metadata-only delivery payload contract.

### In Scope
- At most one optional HTTPS webhook configuration per product (`product_webhooks`), **disabled by default**, managed strictly by `product_admin` (`webhook.manage`) or `superadmin`.
- Transactional enqueue inside the serialized SQLite issue commit transaction on `new` (`open`, `transition_gen = 1`) or `regressed` (`transition_gen += 1`) transitions when `enabled = 1`, `now >= next_eligible_at`, and per-product notification rate budget permits.
- Deterministic receiver idempotency key `notification_id = sha256(u32be("v1") || u32be(product_id) || u32be(issue_id) || u64be(transition_gen))` (64 lowercase hex characters).
- Bounded per-product outbox queue cap (evicting oldest unclaimed pending rows on overflow with explicit dropped counter while protecting active claimed deliveries), exponential backoff schedule (`1s`, `4s`, `16s`) with `max_attempts = 3` total attempts (waiting `1s` after failure 1 and `4s` after failure 2 before dropping on failure 3, plus `expires_at`), immediate drop on permanent `4xx`, and durable resume of undelivered non-expired rows across process restarts/SIGKILL.
- Strict SSRF hardening at configuration time AND connect time (DNS resolution + peer IP validation), HTTPS-only default (explicit loopback-HTTP opt-in strictly for tests), disabled redirects, disabled implicit env proxies, `5s` connect/read timeouts, `4 KiB` response body cap, and strict minimal metadata-only JSON body.

### Non-Goals
- Multi-driver notifier frameworks, chat/messenger adapters, generic webhook template scripting, or delivery of raw stacktraces, telemetry messages, breadcrumbs, tags, or `debug_meta` in webhook payloads are explicitly excluded from Stage 1.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

- **TL-WH-001 (Disabled by Default & Product Admin RBAC):** Webhooks MUST be disabled by default for every product. Reading, configuring, or deleting `/v1/products/{product_id}/webhook` MUST require `AuthenticatedCaller` + dynamic `authorize_project_access(product_id, "webhook.manage")` (indistinguishable `404` for absent/inaccessible products, `403` for `viewer`/`triager`, `401` for `tlk_` keys).
- **TL-WH-002 (Transactional Enqueue & Cooldown):** Enqueue MUST occur inside the same `PRAGMA synchronous = FULL` SQLite transaction as the issue commit when and only when: (a) the issue transitions to `new` (`open`, `transition_gen = 1`) or `regressed` (`state = regressed`, `transition_gen += 1`), (b) the product has an enabled webhook, (c) `now >= next_eligible_at`, and (d) the per-product hourly/window notification budget is not exhausted. On enqueue, `next_eligible_at` MUST advance to `now + cooldown_secs`. Duplicate event ingests MUST NEVER enqueue a notification.
- **TL-WH-003 (Deterministic `notification_id`):** Each enqueued row MUST compute `notification_id` as lowercase hex `SHA-256(u32be(2) || "v1" || u32be(len(product_id)) || product_id || u32be(len(issue_id)) || issue_id || u64be(transition_gen))` and enforce `UNIQUE(product_id, notification_id)` so retries and crash restarts deliver the exact same `notification_id` and never duplicate an already-delivered transition.
- **TL-WH-004 (Bounded Outbox, Retry Backoff & Crash Recovery):**
  1. Per-product pending outbox rows MUST be bounded (`max_outbox_rows_per_product`, default `256`). Active deliveries MUST be atomically claimed (`claimed_at IS NOT NULL`) so overflow evicts ONLY the oldest unclaimed pending row (or drops the incoming row if all slots are actively claimed) and increments `outbox_dropped_total`; stale claims MUST reset to unclaimed on server startup.
  2. Delivery attempts MUST use exponential backoff schedule `1s`, `4s`, `16s` with `max_attempts = 3` total attempts (waiting `1s` after failure 1 and `4s` after failure 2 before dropping on failure 3 without a `16s` wait) and MUST drop expired unclaimed rows (`now >= expires_at`) with counter accounting.
  3. HTTP `2xx` marks the row `delivered` (retaining `(product_id, notification_id)` deduplication receipt until expiry or deleting after marking delivered so restarts NEVER re-send a `2xx`-confirmed notification!).
  4. Permanent `4xx` responses (all `400..499`, except `429 Too Many Requests` and `408 Request Timeout` which MAY retry within `max_attempts`) MUST immediately drop the row without further retries.
  5. On server startup, the background delivery worker MUST resume all `pending` rows with `attempts < max_attempts` and `expires_at > now`, ensuring at-least-once delivery across SIGKILL/crash restarts.
- **TL-WH-005 (SSRF & Transport Hardening):**
  1. Webhook URLs MUST use `https://` scheme, MUST NOT contain userinfo (`user:pass@`), query credentials, or fragments, and MUST have a valid host (`<= 2048` bytes). Plain `http://` MUST be rejected (`422 VALIDATION_FAILED`) unless the explicit server flag `--allow-loopback-webhook-http` is enabled AND the URL host is strictly loopback (`127.0.0.1`, `[::1]`, or `localhost`).
  2. Both at configuration time (for IP literals) and at **connect time** (after DNS resolution, validating the actual resolved `SocketAddr` IP before establishing the TCP connection via a custom pinned connector / resolver), the server MUST refuse any IP in: IPv4 loopback (`127.0.0.0/8`), private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, including `169.254.169.254`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`), broadcast/multicast/reserved (`224.0.0.0/4`, `240.0.0.0/4`), IPv6 loopback (`::1`), unspecified (`::`), unique-local (`fc00::/7`), link-local (`fe80::/10`), multicast (`ff00::/8`), and **IPv4-mapped IPv6 (`::ffff:0:0/96`)** unwrapped and checked against all blocked IPv4 ranges! (Loopback IPs `127.0.0.0/8` and `::1` are allowed ONLY when explicit test flag `--allow-loopback-webhook-http` is enabled.)
  3. The HTTP delivery client MUST preserve strict TLS certificate & hostname verification, MUST disable HTTP redirects (`Policy::none()`), MUST disable implicit environment proxies (`no_proxy()`), MUST enforce `<= 5s` connect timeout and `<= 5s` total request/read timeout, and MUST cap response body reads at `4 KiB` (`4096` bytes).
- **TL-WH-006 (Minimal Metadata-Only Payload):** Outbound webhook POST bodies MUST be `application/json` containing STRICTLY the closed 8-field object:
  `{"notification_id":"...","product":"...","env":"...","issue_key":"...","state":"open|regressed","error_type":"...","release_sha":"..."|null,"issue_url":"..."}`
  Webhook payloads MUST NEVER include raw event messages, stacktraces, frames, breadcrumbs, tags, `debug_meta`, `ProblemDetails.detail`, or `tlk_` secrets.

## 3. State Machine & Data Model
Tables inside `traceloom.db`:
- `product_webhooks(product_id PRIMARY KEY, enabled INTEGER NOT NULL, url TEXT NOT NULL, cooldown_secs INTEGER NOT NULL, max_per_hour INTEGER NOT NULL, next_eligible_at INTEGER NOT NULL, window_start INTEGER NOT NULL, window_count INTEGER NOT NULL, updated_at INTEGER NOT NULL)`
- `notification_outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, product_id TEXT NOT NULL, notification_id TEXT NOT NULL, issue_id TEXT NOT NULL, transition_gen INTEGER NOT NULL, payload_json TEXT NOT NULL, url TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','delivered','dropped')), attempts INTEGER NOT NULL, next_attempt_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, claimed_at INTEGER, UNIQUE(product_id, notification_id))`

Outbox row FSM:
- `pending` -> (connect-time IP check + HTTPS POST `2xx`) -> `delivered` (terminal; never re-sent on restart).
- `pending` -> (permanent `4xx` except `408`/`429`, SSRF refusal, `attempts + 1 >= 3`, or `now >= expires_at`) -> `dropped` (terminal; `outbox_dropped_total += 1`).
- `pending` -> (transient `5xx`/`429`/`408`/timeout with `attempts + 1 < 3` and `now < expires_at`) -> `pending` (`attempts += 1`, `claimed_at = NULL`, `next_attempt_at = now + backoff(attempts)` where `backoff(1)=1s`, `backoff(2)=4s`, `backoff(3)=16s`; with `max_attempts = 3`, failures 1 and 2 wait `1s` and `4s` respectively and failure 3 drops).

## 4. Closed Contract & Refusal Codes
- `GET /v1/products/{product_id}/webhook` -> `200 OK` (current config or `{"enabled":false}`)
- `PUT /v1/products/{product_id}/webhook` -> `200 OK` (`{"enabled":bool,"url":"...","cooldown_secs":u64,"max_per_hour":u64}`); refuses invalid/SSRF URL with `422 VALIDATION_FAILED`, unknown JSON fields with `400 UNKNOWN_FIELD`.
- `DELETE /v1/products/{product_id}/webhook` -> `200 OK` (`{"enabled":false}`, disables webhook and cancels pending unsent outbox rows for that product).
- Access control refusals: `401 UNAUTHORIZED` (missing/invalid session or `tlk_` key), `404 NOT_FOUND` (absent/inaccessible product), `403 FORBIDDEN` (caller lacks `webhook.manage`).

## 5. Honest Threat Model
- **SSRF & DNS Rebinding:** Mitigated by banning non-HTTPS schemes, userinfo, redirects, and env proxies, and performing connect-time IP validation on the exact resolved `SocketAddr` (including unwrapped IPv4-mapped IPv6 addresses) directly in the custom connector before connecting (`TL-WH-005`).
- **Telemetry / PII Exfiltration via Webhook:** Mitigated by closed 8-field minimal metadata-only payload (`TL-WH-006`) assembled strictly from sanitized fields, omitting messages/stacktraces/breadcrumbs/tags/`debug_meta`.
- **Webhook Flood / Disk Exhaustion:** Mitigated by per-product cooldown (`next_eligible_at`), per-product hourly rate budget (`max_per_hour`), bounded pending outbox cap (`max_outbox_rows_per_product`), and `4 KiB` response read cap (`TL-WH-002`, `TL-WH-004`).
- **Crash / SIGKILL Loss or Duplicate Storm:** Mitigated by transactional SQLite outbox enqueue inside the `synchronous=FULL` issue commit tx, stable `notification_id` deduplication, and `delivered` receipt persistence (`TL-WH-003`, `TL-WH-004`).

## 6. Conformance Matrix
| Vector Group | Requirements | Expected Verification |
|---|---|---|
| `notification_id_cases` | `TL-WH-003` | Canonical SHA-256 `notification_id` determinism across `(product_id, issue_id, transition_gen)` |
| `ssrf_url_ip_cases` | `TL-WH-005` | HTTPS-only, userinfo/fragment/http refusal, private/loopback/metadata/CGNAT/IPv6-mapped-IPv4 IP refusals, explicit loopback opt-in rules |
| `payload_schema_cases` | `TL-WH-006` | Exact closed 8-field JSON payload and zero message/stacktrace/tag/secret leakage |
| `retry_backoff_cases` | `TL-WH-004` | `1s/4s/16s` schedule, `max_attempts=3`, permanent `4xx` immediate drop, `408/429/5xx` retry |
