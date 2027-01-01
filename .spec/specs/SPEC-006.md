<!-- spec-sync: key=SPEC-006 type=spec state=accepted rev_no=5 rev_id=rev_sveuamwquo3ji25mk4krseg3dm -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_sveuamwquo3ji25mk4krseg3dm`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-006](./CONF-006.md)

# SPEC-006: Embedded Strictly Read-Only WebUI, Fleet Projects Overview Board API & Strict CSP/Origin/Host Enforcement

## 1. Scope & Non-Goals
This specification defines the security perimeter, browser cookie and CSRF/Origin/Host defenses, Content Security Policy (CSP), DOM rendering and principal-isolation invariants, and authenticated read-only HTTP API surface (`GET /v1/ui/products`, `GET /v1/ui/overview`) for the embedded TraceLoom WebUI (`webui/`, compiled into `traceloom-server`).

### In Scope
- Serving self-hosted, zero-CDN static HTML, CSS (including compiled W3C DTCG OKLCH `tokens.css`), SVG favicon, and ECMAScript module assets embedded directly in `traceloom-server` under `/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`, and `/assets/favicon.svg`.
- Strictly read-only Fleet Projects Overview Board (default authenticated landing at `/` and `/ui` when `?product=` is absent) and Tier-3 Product Issue Explorer (`/ui?product=<id>[&issue=<id>]`), with persistent `Dark | Light | HC` theme switching, `Cards | Compact Table` density toggle, severity pills, urgency/volume/name sort, environment filter, literal search, pure-SVG 24h sparklines and correlated trace waterfalls (explicitly labeling partial duration when trace span queries truncate at 50 spans), and canonical version-checked `traceloom m --product <id> '...(issue_id="...", expected_version=N)'` CLI hints.
- Single-snapshot, 1-permit, 5-second deadline-bounded multi-tenant `GET /v1/ui/overview[?env=<env>]` and single-revision-authorized `GET /v1/ui/products` endpoints returning ONLY active canonical products where the caller holds `issues.read`.
- Strict HTTP response hardening (including early framing refusals), explicit `Host` allowlist, request-target scheme/authority checks, same-origin cookie `Origin` checks, and response session-ID binding (`X-TraceLoom-Session`) to prevent cross-principal stale UI state.

### Non-Goals
- The embedded WebUI MUST NOT expose `<form>` elements, interactive mutation endpoints, triage write buttons, key creation/rotation/revocation controls, or webhook editors.
- The embedded WebUI MUST NOT load third-party scripts, fonts, stylesheets, images, or CDN assets, MUST NOT embed `tlk_` keys, and MUST NOT persist session tokens or secrets in `localStorage` or `sessionStorage`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

- **TL-UI-001 (Strict Read-Only Surface & Zero `<form>`):** Embedded WebUI assets MUST NOT contain `<form` elements and MUST NOT reference or call `/mutate`, `/keys`, `/webhook`, or `/v1/admin`. Triage workflows MUST be presented solely as copyable canonical version-checked CLI commands (`traceloom m --product <id> '<op>(issue_id="...", expected_version=N)'`).
- **TL-UI-002 (Strict Zero-CDN CSP & Zero Inline Style):** All WebUI HTML, static asset, early framing refusal, and API responses MUST emit `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store`. Embedded assets MUST NOT contain inline `<script>`, inline `<style>`, `style=` attributes, `element.style.*` mutations, inline `on*=` handlers, `eval`, `new Function`, or external CDN URLs. Pure SVG sparklines and trace waterfalls MUST use `document.createElementNS("http://www.w3.org/2000/svg", ...)` with finite numeric geometry attributes and CSS classes only.
- **TL-UI-003 (Text-Only Telemetry Rendering):** Every untrusted telemetry field MUST render strictly via DOM text nodes (`textContent` / `document.createTextNode`). Embedded scripts MUST NOT call `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`. When correlated trace queries return >50 spans (`take 51` sentinel), the Explorer MUST cap displayed spans at 50 and label both span count (`50+ spans (truncated)`) and duration (`Partial duration <X> (first 50 spans)`) explicitly.
- **TL-UI-004 (Cookie Custody & Narrow Theme-Only Storage):** Session cookies MUST set `HttpOnly`, `SameSite=Lax|Strict`, and `Secure` (unless loopback `--allow-insecure-cookies` is explicitly configured). `sessionStorage` MUST NOT be used. `localStorage` MUST be restricted exclusively to persisting the non-sensitive UI theme enum under key `traceloom_ui_theme_v1` validated strictly against `{"dark", "light", "high-contrast"}` (tolerating unavailable storage fail-safe); session tokens, identities, telemetry, or `tlk_` keys MUST NEVER enter browser storage.
- **TL-UI-005 (Origin Enforcement on Cookie-Authenticated Requests):** Cookie-authenticated non-safe methods MUST require matching same-origin `Origin` (`403 FORBIDDEN` on missing/mismatched `Origin`). Cookie-authenticated `GET`/`HEAD` reads carrying `Origin` MUST validate same-origin (`403 FORBIDDEN` on mismatch; omitted `Origin` permitted). Zero permissive CORS headers.
- **TL-UI-006 (Explicit Host Allowlist & Request-Target Validation):** Every inbound request MUST validate `Host` against the configured allowlist (loopback default on loopback bind; explicit `--allowed-hosts` required on non-loopback). Missing, duplicate, malformed, userinfo-bearing (`@`), or unlisted `Host`, as well as absolute-form request-targets whose scheme differs from the expected listener scheme or whose authority differs from `Host`, MUST fail with `403 FORBIDDEN` and `Connection: close`.
- **TL-UI-007 (Overview Multi-Tenant Isolation, Single Snapshot & Bounded Work):**
  1. `GET /v1/ui/overview` MUST reject `X-TraceLoom-Key` (`401`), require `AuthenticatedCaller` (`401`/`503`), and reject unknown, duplicate, empty, or invalid query parameters (`400 INVALID_QUERY`; only optional validated `env` is accepted).
  2. Overview execution MUST be gated by a dedicated 1-permit overview semaphore (held until background worker exit; `503 OVERLOADED` when busy), acquire ONE consistent role-preset revision asynchronously under the shared 5-second deadline BEFORE entering SQLite (cancelling cleanly on timeout so the sole permit is immediately reclaimed and evaluating non-canonical project IDs out without error), perform deadline-aware non-blocking reader checkout across both pooled readers, and run ONE `BEGIN DEFERRED` SQLite reader transaction with an installed `rusqlite` `progress_handler` enforcing the 5-second deadline (`503 OVERLOADED` on interruption or timeout).
  3. Inside the single transaction, active non-archived products authorized for `issues.read` (`AuthorizedProductScope`) are aggregated via O(1)-memory streaming passes with strict ASCII-decimal `u64` timestamp parsing (`window_start_ns <= ts_ns <= now_ns` into 24 hourly buckets `0..=23`, `events_24h == sum(hourly_24h)`, `last_event_at` = max valid `ts_ns <= now_ns` as RFC 3339 UTC, `top_issue` = highest `last_seq` among `regressed` else `open` else `null`), accumulated into exact `fleet_totals`, and ranked by `(regressed_count DESC, open_count DESC, last_event_at_ns DESC NULLS LAST, product_id ASC)` inside a bounded top-256 heap BEFORE returning `total_authorized` and `truncated`.
  4. Zero authorized products MUST return `200 OK` with `products: []`, `total_authorized: 0`, `truncated: false` (zero existence oracle).
- **TL-UI-008 (Session-Change & Principal-Switch Isolation):** Authenticated UI/read endpoints MUST emit non-secret `X-TraceLoom-Session: <session_id>`. The browser SPA MUST track a monotonic `authGeneration` and `activeSessionId`; on logout, `401` for the active generation, or any response whose `X-TraceLoom-Session` differs from `activeSessionId`, the SPA MUST increment `authGeneration`, abort all in-flight controllers, wipe all cached state and DOM, ignore stale completions/errors from prior generations, and re-authenticate via `/auth/me`.

## 3. State Machine & Data Model
Normative `GET /v1/ui/overview[?env=<env>]` response fixture (this canonical Stage-2 payload supersedes the illustrative draft snippet in the earlier UI design proposal where hourly buckets did not sum to `events_24h` and `fleet_totals` was omitted):

```json
{
  "window_hours": 24,
  "generated_at_ns": 1798828800000000000,
  "env": null,
  "total_authorized": 1,
  "truncated": false,
  "fleet_totals": {
    "authorized_products": 1,
    "attention_count": 1,
    "regressed_issues": 1,
    "open_issues": 2,
    "events_24h": 48
  },
  "products": [
    {
      "product_id": "orders-core",
      "display_name": "Orders Core",
      "open_count": 2,
      "regressed_count": 1,
      "triaged_count": 0,
      "total_issues": 5,
      "events_24h": 48,
      "hourly_24h": [2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],
      "last_event_at": "2027-01-01T18:40:00Z",
      "latest_release_sha": "434fb2683eda8f96dccd3169da13be55215977d1",
      "top_issue": {
        "issue_id": "iss_0123456789abcdef",
        "state": "regressed",
        "error_type": "CheckoutPanicError",
        "service": "orders-api",
        "env": "prod",
        "occurrence_count": 12,
        "last_release_sha": "434fb2683eda8f96dccd3169da13be55215977d1"
      }
    }
  ]
}
```

Client SPA states: `Unauthenticated (#login)` -> `Authenticated Overview (#overview, / or /ui)` <-> `Authenticated Product Explorer (#explorer, /ui?product=<id>[&issue=<id>])` -> `Logout / Session Change -> Unauthenticated`.

## 4. Closed Contract & Refusal Codes
- `GET /`, `GET /ui` -> `200 OK` `text/html; charset=utf-8`.
- `GET /assets/tokens.css`, `GET /assets/styles.css` -> `200 OK` `text/css; charset=utf-8`.
- `GET /assets/app.js` -> `200 OK` `text/javascript; charset=utf-8`.
- `GET /assets/favicon.svg` -> `200 OK` `image/svg+xml; charset=utf-8`.
- Any other `/assets/*` -> `404 NOT_FOUND` (RFC 9457 `application/problem+json`).
- `GET /v1/ui/overview`, `GET /v1/ui/products` -> `200 OK` JSON with `X-TraceLoom-Session`; `401 UNAUTHORIZED` on missing/invalid session or `X-TraceLoom-Key`; `400 INVALID_QUERY` on invalid/duplicate/unknown query params; `403 FORBIDDEN` on Host/Origin/scheme refusal; `503 OVERLOADED` on semaphore saturation, deadline expiry, or auth/store outage.

## 5. Honest Threat Model
- **Stored XSS via hostile telemetry:** Mitigated by server-side sanitization (`SPEC-001`), zero-inline CSP (`TL-UI-002`), and `textContent`-only DOM + pure SVG `createElementNS` (`TL-UI-003`).
- **Cross-tenant data leakage & existence probing in Fleet Overview:** Mitigated by resolving `issues.read` capabilities strictly for active products before aggregation, zero-oracle empty `200`, and propagating registry outages as `503`.
- **Cross-tab / Principal-switch stale UI pollution:** Mitigated by `X-TraceLoom-Session` verification on every response plus monotonic `authGeneration` cancellation and cache wipe (`TL-UI-008`).
- **Overview DoS starving ingestion/queries:** Mitigated by single-permit overview concurrency bound, deadline-aware reader checkout, O(256) heap memory cap, and 5-second `progress_handler` deadline (`TL-UI-007`).

## 6. Conformance Matrix
| Vector Group (`CONF-006`) | Requirements | Expected Verification |
|---|---|---|
| `csp_header_cases` (6) | `TL-UI-002` | Exact CSP & hardening headers on `/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`, `/assets/favicon.svg` |
| `origin_cookie_cases` (8) | `TL-UI-005` | Cookie POST/GET Origin enforcement vs Bearer pass-through |
| `host_allowlist_cases` (7) | `TL-UI-006` | Loopback & explicit Host allowlist enforcement (plus request-target scheme/authority checks in `webui_integration.rs`) |
| `static_asset_hygiene_cases` (5) | `TL-UI-001..004` | Zero `innerHTML`/`eval`/CDN/`<form`/inline styles/`sessionStorage`/mutation paths; narrow theme-only `localStorage` check |
