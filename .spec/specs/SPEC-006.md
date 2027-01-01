<!-- spec-sync: key=SPEC-006 type=spec state=accepted rev_no=1 rev_id=rev_4576hxg7kkyalobh6qznagtkca -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_4576hxg7kkyalobh6qznagtkca`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-006](./CONF-006.md)

# SPEC-006: Embedded Strictly Read-Only WebUI Security, CSP, Origin/Host Enforcement & Authenticated Read Surface

## 1. Scope & Non-Goals
This specification defines the security perimeter, browser cookie and CSRF/Origin/Host defenses, Content Security Policy (CSP), DOM rendering invariants, and read-only HTTP API surface for the Stage-1 embedded TraceLoom WebUI (`webui/`, embedded inside `traceloom-server`).

### In Scope
- Serving self-hosted, zero-CDN static HTML, CSS, and ECMAScript module assets embedded directly in the server binary under `/`, `/ui`, and `/assets/*`.
- Strictly read-only authenticated views: Federated Identity SSO login/logout, authorized product switcher, issue list with environment/state filters, issue detail (stacktrace frames, breadcrumbs, embedded RFC 9457 `ProblemDetails`, bounded `debug_meta`), correlated trace span summary, and copyable `traceloom m ...` CLI triage command hints.
- Authenticated read-only product discovery endpoint `GET /v1/ui/products` returning ONLY active products for which the caller holds `issues.read` via dynamic `authorize_project_access`.
- Strict HTTP response hardening (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store`).
- Explicit `Host` header allowlist enforcement across all routes and strict `Origin` header validation for cookie-authenticated requests.

### Non-Goals
- Stage-1 WebUI MUST NOT expose interactive mutation forms, triage write actions, key creation/rotation/revocation buttons, or webhook edit forms (all state-changing triage and admin operations remain CLI/API-first).
- Stage-1 WebUI MUST NOT load third-party scripts, fonts, stylesheets, images, or CDN assets, and MUST NOT embed write-only `tlk_` ingest keys.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

- **TL-UI-001 (Strict Read-Only Surface):** The embedded WebUI MUST NOT issue requests to `/v1/products/{product_id}/mutate`, `/v1/products/{product_id}/keys*`, `/v1/products/{product_id}/webhook*`, or `/v1/admin/*`. Triage workflows MUST be presented solely as copyable CLI command strings (`traceloom m ...`) rendered as plain text.
- **TL-UI-002 (Strict Zero-CDN CSP):** All WebUI HTML and static asset responses MUST emit `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`. Inline `<script>`, inline `<style>`, inline event handlers (`onclick=`, etc.), `eval`, `new Function`, and external URLs MUST NOT be present in embedded assets.
- **TL-UI-003 (Text-Only Telemetry Rendering):** Every telemetry field (`error_type`, `message`, `frames`, `breadcrumbs`, `tags`, `problem`, `debug_meta`, `service`, `release_sha`, `product_id`, `issue_id`, span attributes) MUST be rendered strictly via DOM text nodes (`textContent` / `document.createTextNode`). Embedded UI scripts MUST NOT call `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `document.write`.
- **TL-UI-004 (Cookie & Session Custody):** Session cookies issued by the Federated Identity Provider MUST set `HttpOnly` and `SameSite=Lax` (or `Strict`), and MUST set `Secure` whenever the server is not configured with explicit loopback-only `--allow-insecure-cookies`. Browser UI code MUST NOT persist session bearers or `tlk_` keys in `localStorage` or `sessionStorage`.
- **TL-UI-005 (Origin Enforcement on Cookie-Authenticated Requests):**
  1. Every cookie-authenticated non-safe method (`POST`, `PUT`, `PATCH`, `DELETE`, including `/auth/logout`, `/auth/invites/*`, `/v1/products/{product_id}/query`, `/v1/products/{product_id}/grep`, and `/v1/products/{product_id}/mutate`) MUST require an `Origin` header whose scheme, host, and effective port match the server's expected same-origin authority (`Host` / configured public origin). Missing or mismatched `Origin` MUST be refused with `403 Forbidden` (`FORBIDDEN`).
  2. Every cookie-authenticated `GET` or `HEAD` read carrying an `Origin` header MUST validate that `Origin` matches the same-origin authority and MUST refuse mismatches with `403 Forbidden` (`FORBIDDEN`); omitted `Origin` on same-origin `GET`/`HEAD` reads is permitted.
  3. Non-cookie `Authorization: Bearer ...` API/CLI requests and `tlk_` ingest requests are unaffected by browser cookie `Origin` checks, and the server MUST NOT emit permissive CORS (`Access-Control-Allow-Origin: *` or reflected untrusted origins).
- **TL-UI-006 (Explicit Host Allowlist):** Every inbound request MUST validate the `Host` header against the configured explicit host allowlist (defaulting to loopback `localhost`/`127.0.0.1`/`[::1]` on loopback listeners, and requiring explicit `--allowed-hosts` on non-loopback listeners). Missing, duplicate, malformed, userinfo-bearing (`@`), or unlisted `Host` headers MUST be refused with `403 Forbidden` (`FORBIDDEN`) and `Connection: close`.
- **TL-UI-007 (Product Switcher Isolation):** `GET /v1/ui/products` MUST require an authenticated session (`AuthenticatedCaller`), iterate active products, and include ONLY products for which dynamic `authorize_project_access(product_id, "issues.read")` succeeds. Unauthorized or archived products MUST NEVER appear in the list.

## 3. State Machine & Data Model
WebUI view state machine (client-side read-only states):
- `Unauthenticated` -> fetches `GET /v1/auth/methods` and `GET /auth/me` -> on `200`, transitions to `Authenticated(caller)`; on `401`, renders Federated Identity SSO login instructions / signed-challenge verification form.
- `Authenticated(caller)` -> fetches `GET /v1/ui/products` -> selects active `product_id` -> issues read-only `POST /v1/products/{product_id}/query` (`issues`, `detail`, `events`, `trace`, `stats`) and `POST /v1/products/{product_id}/grep` with `Content-Type: application/json` and same-origin credentials.
- `Logout` -> issues `POST /auth/logout` (same-origin cookie + `Origin`) -> returns to `Unauthenticated` and clears in-memory view state.

Response headers invariant on all WebUI routes (`/`, `/ui`, `/assets/*`):
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Resource-Policy: same-origin`
- `Cache-Control: no-store`

## 4. Closed Contract & Refusal Codes
- `GET /` and `GET /ui` -> `200 OK`, `text/html; charset=utf-8` (embedded `webui/index.html`).
- `GET /assets/app.js` -> `200 OK`, `text/javascript; charset=utf-8`.
- `GET /assets/styles.css` -> `200 OK`, `text/css; charset=utf-8`.
- Any unknown asset path `/assets/*` -> `404 Not Found` (`NOT_FOUND`, RFC 9457 `application/problem+json`, zero path traversal).
- `GET /v1/ui/products` -> `200 OK` `{"products":[{"product_id":...,"display_name":...}]}` for authenticated callers; `401 Unauthorized` (`UNAUTHORIZED`) for unauthenticated callers or `tlk_` keys.
- Cookie-authenticated request with missing `Origin` on non-safe method or mismatched `Origin` on any method -> `403 Forbidden` (`FORBIDDEN`, RFC 9457 `application/problem+json`).
- Unlisted/malformed/missing `Host` header -> `403 Forbidden` (`FORBIDDEN`, `Connection: close`).

## 5. Honest Threat Model
- **Stored XSS via hostile telemetry:** Mitigated by server-side DTO sanitization (`SPEC-001`), strict zero-inline CSP (`TL-UI-002`), and DOM text-only rendering (`TL-UI-003`).
- **Cross-Site Request Forgery (CSRF) & Cross-Origin Data Exfiltration:** Mitigated by `SameSite` cookies, zero permissive CORS, mandatory same-origin `Origin` checks on cookie-authenticated non-safe methods and `Origin`-bearing reads (`TL-UI-005`), and strictly read-only UI design (`TL-UI-001`).
- **DNS Rebinding & Host Header Injection:** Mitigated by explicit `Host` allowlist enforcement (`TL-UI-006`) across all HTTP routes.
- **Cross-Product Enumeration via Product Switcher:** Mitigated by filtering `GET /v1/ui/products` strictly through dynamic per-product `authorize_project_access` (`TL-UI-007`).

## 6. Conformance Matrix
| Vector Group | Requirements | Expected Verification |
|---|---|---|
| `csp_header_cases` | `TL-UI-002` | Exact CSP, `X-Frame-Options`, `Referrer-Policy`, `CORP`, `nosniff`, `no-store` headers on `/`, `/ui`, `/assets/*` |
| `origin_cookie_cases` | `TL-UI-005` | Cookie POST without/wrong `Origin` -> `403`; cookie GET with wrong `Origin` -> `403`; cookie GET same/omitted `Origin` -> allowed; bearer API unaffected |
| `host_allowlist_cases` | `TL-UI-006` | Allowed hosts pass; unlisted, userinfo (`@`), duplicate, missing, or malformed `Host` -> `403` |
| `static_asset_hygiene_cases` | `TL-UI-001..003` | Zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`eval`/CDN URLs/mutation paths in embedded `webui/` assets |
