<!-- spec-sync: key=CONF-006 type=conformance state=accepted rev_no=1 rev_id=rev_3r3gowyrf36pne4e22obfjy7ca -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_3r3gowyrf36pne4e22obfjy7ca`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-006: WebUI Read-Only CSP, Origin/Host & DOM Text-Only Conformance Suite

## 1. Scope & Non-Goals
Executable language-neutral conformance vector suite (`vectors/conf-006-webui-security.json`) verifying `SPEC-006` WebUI read-only perimeter, strict CSP headers, cookie `Origin` validation, `Host` allowlist enforcement, and zero-`innerHTML`/zero-CDN static asset invariants.

## 2. Terminology & Rules
Normative terms ("MUST", "MUST NOT", "REQUIRED") follow RFC 2119 and RFC 8174. Every case in `vectors/conf-006-webui-security.json` MUST be executed against `traceloom-server` and embedded `webui/` assets with exact status, code, and header assertions.

## 3. State Machine & Data Model
Four vector groups: `csp_header_cases` (4 cases), `origin_cookie_cases` (8 cases), `host_allowlist_cases` (7 cases), and `static_asset_hygiene_cases` (5 cases) totaling 24 cases.

## 4. Closed Contract & Refusal Codes
All negative `Origin` and `Host` vectors MUST produce exact `403 Forbidden` (`FORBIDDEN`) RFC 9457 `application/problem+json` refusals. All WebUI asset routes MUST emit the exact `Content-Security-Policy` string from `SPEC-006`.

## 5. Honest Threat Model
Covers stored XSS sink regression, inline script/style drift, CSRF via missing or cross-origin `Origin` on cookie requests, DNS rebinding via unallowlisted/userinfo `Host` headers, and accidental mutation route links in Stage-1 read-only WebUI.

## 6. Conformance Matrix
| Group | Count | Target |
|---|---:|---|
| `csp_header_cases` | 4 | `traceloom-server` WebUI router |
| `origin_cookie_cases` | 8 | `traceloom-server` cookie `Origin` middleware |
| `host_allowlist_cases` | 7 | `traceloom-server` `Host` allowlist middleware |
| `static_asset_hygiene_cases` | 5 | Embedded `webui/{index.html,app.js,styles.css}` |
