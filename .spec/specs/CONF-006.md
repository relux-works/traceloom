<!-- spec-sync: key=CONF-006 type=conformance state=accepted rev_no=2 rev_id=rev_xbtxtuyrc3i4wnkdn2p7xuo3vq -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r2` (`rev_xbtxtuyrc3i4wnkdn2p7xuo3vq`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-006: WebUI Read-Only CSP, Overview Board, Origin/Host & DOM Hygiene Conformance Suite

Executable conformance suite at `vectors/conf-006-webui-security.json` covering `SPEC-006` r2: exact strict CSP and security headers across all 5 embedded assets (`/`, `/ui`, `/assets/tokens.css`, `/assets/styles.css`, `/assets/app.js`), cookie-Origin enforcement (8 cases), Host allowlist enforcement (7 cases), zero-`<form>` / zero-inline-style / text-only DOM / narrow `traceloom_ui_theme_v1`-only storage hygiene checks (5 groups), `GET /v1/ui/overview` multi-tenant snapshot & ranking tests, and live real-binary Playwright + `@axe-core/playwright` E2E across Overview + Explorer × Dark/Light/HC × desktop/tablet/mobile/320px reflow.
