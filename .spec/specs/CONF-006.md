<!-- spec-sync: key=CONF-006 type=conformance state=accepted rev_no=3 rev_id=rev_z6ufq54mbsmluyctxzdn4kjo2i -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r3` (`rev_z6ufq54mbsmluyctxzdn4kjo2i`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-006: WebUI Read-Only CSP, Overview Board, Origin/Host & DOM Hygiene Conformance Suite

Executable conformance suite at `vectors/conf-006-webui-security.json` (`26` vector entries) covering `SPEC-006` r4: exact strict CSP and security headers across all 6 embedded assets (`/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`, `/assets/favicon.svg`; `ui001..ui006`), cookie-Origin enforcement (8 cases), Host allowlist enforcement (7 cases), and static asset hygiene checks (5 groups: zero `innerHTML`/`eval`/CDN/`<form`/inline styles/`sessionStorage`/mutation paths; narrow `traceloom_ui_theme_v1`-only `localStorage`). Request-target scheme/authority checks, early framing header parity, `GET /v1/ui/overview` multi-tenant snapshot/deadline/ranking tests, and live real-binary Playwright + `@axe-core/playwright` E2E (`webui/e2e/stage2_webui.spec.mjs`) verify runtime behavior.
