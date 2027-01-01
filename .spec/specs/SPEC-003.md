<!-- spec-sync: key=SPEC-003 type=spec state=accepted rev_no=5 rev_id=rev_b3ecyi4buqi2yo3o44jzuur5d4 -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_b3ecyi4buqi2yo3o44jzuur5d4`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-003](./CONF-003.md), [SPEC-008](./SPEC-008.md)

# SPEC-003: Dual Auth Perimeter, Federated Product-Scoped RBAC, Global Admin Least Privilege & Write-Only Key Custody

## 1. Scope & Non-Goals
This specification defines TraceLoom's dual authentication perimeter separating write-only `tlk_` ingest keys from federated identity SSO sessions, the closed 16-capability RBAC catalog wired into the shared identity-provider `RoleRegistry` (including the built-in global `admin` role for least-privilege product onboarding and identity administration), crash- and revocation-safe creator provisioning, non-bypassable `AuthorizedProductScope` storage isolation, and `tlk_` key format, rotation, and commit-time revocation semantics.

**Non-Goals:** Public browser ingest credentials, OAuth2/OIDC third-party identity brokers, permissive cross-origin CORS, ambient fleet-wide operational permissions on global `admin`, and unauthenticated read/search endpoints.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-AUTH-001` (Strict Route Perimeter Separation):**
   - `GET /healthz`: unauthenticated minimal JSON `{"status":"ok"}` (no version, stats, or topology fields).
   - Federated identity SSO bootstrap: mounts the identity provider's authentication router (`/auth/*`, `/v1/auth/*`) and RBAC admin router (`/v1/sso/*`, `/v1/roles/*`, `/auth/admin/*`).
   - Write-only ingest (`POST /v1/ingest/envelope`, `POST /v1/ingest/spans`): MUST authenticate EXCLUSIVELY via `Authorization: Bearer tlk_...` (or `X-TraceLoom-Key: tlk_...`) and MUST reject federated identity session tokens/cookies with `401 INGEST_UNAUTHORIZED`.
   - Query, mutation, grep, UI, product admin, and key admin routes (`/v1/products/{product_id}/...`, `/v1/ui/...`, `/v1/admin/...`): MUST authenticate EXCLUSIVELY via the identity provider's `AuthenticatedCaller` (or `AdminCaller`/`SuperadminCaller` where required below) and MUST reject `tlk_` ingest keys with `401 UNAUTHORIZED`.
2. **`TL-AUTH-002` (Shared `Arc<RoleRegistry>` & Closed 16-Capability RBAC Catalog):** TraceLoom MUST construct a single `Arc<RoleRegistry>` wired into both `AuthSdk::with_role_registry` and `RbacAdmin::new` with the exact closed atomic capability catalog (16 atomic capabilities, 7 built-in presets, 3 break-glass capabilities):
   - Product-domain capabilities (8): `issues.read`, `events.read`, `traces.read`, `search.read`, `issues.triage`, `keys.manage`, `retention.manage`, `webhook.manage`.
   - Product-lifecycle capabilities (3): `products.read`, `products.create`, `products.archive`.
   - Identity & RBAC capabilities (5): `sso.approve`, `sso.invite`, `users.manage`, `roles.manage`, `superadmin.manage`.
   - Break-glass capabilities (3, strictly `superadmin`-only and stripped from every non-superadmin effective grant): `superadmin.manage`, `roles.manage`, `products.archive`.
   - Built-in presets (7):
     * `viewer` (`project`, level `read`): `issues.read`, `events.read`, `traces.read`, `search.read`.
     * `triager` (`project`, level `write`): `viewer` + `issues.triage`.
     * `product_admin` (`project`, level `admin`): `triager` + `keys.manage`, `retention.manage`, `webhook.manage`.
     * `admin` (`global`, builtin): `products.create`, `products.read`, `sso.approve`, `sso.invite`, `users.manage` ONLY. Global `admin` MUST NOT hold ambient product-domain capabilities (`issues.*`, `events.read`, `traces.read`, `search.read`, `keys.manage`, `retention.manage`, `webhook.manage`) or any break-glass capability (`products.archive`, `roles.manage`, `superadmin.manage`).
     * `superadmin` (`global`, builtin): literally `["*"]` (satisfying `Catalog::validate`).
     * `guest` and `user` (`global`, builtin): empty `[]` capabilities.
   - Product-onboarding endpoints (`GET /v1/admin/products`, `POST /v1/admin/products`) MUST require BOTH effective global-admin membership (`AdminCaller`) AND `products.read` / `products.create` via `RoleRegistry::authorize_operation`.
   - Product archival (`POST /v1/admin/products/{product_id}/archive`) MUST require BOTH `SuperadminCaller` AND `products.archive` BEFORE product existence lookup, returning exact `403 FORBIDDEN` for global `admin` and every non-superadmin regardless of whether `product_id` exists or was created by the caller.
   - Global `admin` MUST receive exact `403 FORBIDDEN` when attempting to assign `superadmin`, touch/modify/revoke a bootstrap `superadmin`, or mutate role presets (`POST`/`DELETE` on `/v1/roles`, `/v1/roles/{slug}`, `/auth/admin/presets`, `/auth/admin/presets/{slug}`). Read-only preset discovery (`GET /v1/roles`, `GET /v1/roles/{slug}`, `GET /auth/admin/presets*`) follows the identity provider's administrator discovery rules.
   - Handlers MUST dynamically invoke `roles.authorize_project_access(&caller.principal, canonical_product_id, required_cap, "")` per request and MUST NEVER trust client-supplied or informational `Principal.capabilities`.
3. **`TL-AUTH-002A` (Crash- and Revocation-Safe Creator Provisioning):**
   - `products` persists nullable `created_by_sub TEXT` and `creator_grant_pending INTEGER NOT NULL DEFAULT 0`.
   - When a non-superadmin `admin` creates `product_id` via `POST /v1/admin/products`, the server inserts the product with `created_by_sub = caller.sub` and `creator_grant_pending = 1`, then executes one atomic identity-store `Store::mutate` transaction that: (a) revalidates the caller is still a verified, non-disabled effective global `admin`; (b) checks durable completion receipt `system_state["traceloom_creator_grants_v1"][product_id]`; (c) if absent, upserts `product_admin` scope on `product_id` onto the caller's record and writes the durable receipt in the same mutation; and finally clears `creator_grant_pending = 0` in SQLite.
   - If the identity-store mutation fails, `POST /v1/admin/products` returns `503 OVERLOADED`. Retrying `POST /v1/admin/products` by the same creator is permitted ONLY while `archived = 0`, `created_by_sub == caller.sub`, and `creator_grant_pending = 1`; if the durable receipt already exists, the retry MUST NOT re-grant `product_admin` (preserving any subsequent deliberate revocation or downgrade). All other duplicate creation attempts return `409 PRODUCT_EXISTS`.
4. **`TL-AUTH-003` (Storage Isolation, Product-Domain Visibility & Indistinguishable Error Oracles):**
   - Pre-auth `lookup_ingest_key(key_id)` is restricted strictly to the ingest authentication layer to verify the secret and construct `AuthorizedProductScope { product_id, env }`.
   - Every `traceloom-store` query, write, search, count, pagination, overview aggregation, mutation, and key-admin method MUST take typed `AuthorizedProductScope`(s) constructed only from verified authorization checks.
   - Product visibility MUST be determined strictly from effective **product-domain** capabilities (`issues.read`..`webhook.manage`), EXCLUDING global onboarding and identity capabilities (`products.read`, `products.create`, `sso.approve`, `sso.invite`, `users.manage`). Consequently, a global `admin` lacking a project grant on `product_id` receives indistinguishable `404 NOT_FOUND` on `/v1/products/{product_id}/*` and does not see `product_id` in `/v1/ui/products` or `/v1/ui/overview`.
   - Callers holding product-domain visibility on `product_id` who lack the requested operation's capability receive `403 FORBIDDEN`. Registry/store backend errors MUST propagate as `503 OVERLOADED` and MUST NEVER be collapsed into `403`/`404` or silent omission.
5. **`TL-AUTH-004` (`tlk_` Key Format, Constant-Time Verification & Custody):**
   - Wire format: `tlk_<16-lowercase-hex-key-id>.<43-char-canonical-base64url-nopad-256bit-secret>`.
   - Plaintext secret generated from 32 CSPRNG bytes, displayed once on creation/rotation, never logged, persisted ONLY as `SHA-256(secret_bytes)` (32 raw bytes).
   - Verification decodes canonical 43-char base64url before hashing and compares digests via `subtle::ConstantTimeEq` with dummy 32-byte compare on unknown `key_id`.
6. **`TL-AUTH-005` (Atomic Key Rotation & Commit-Time Revocation):**
   - `rotate(key_id, drain_secs)` (`0 <= drain_secs <= 604800`) atomically creates an `active` replacement key and transitions the old key to `draining`; rotating a `draining`/`revoked` key returns `409 KEY_STATE_CONFLICT`.
   - `revoke(key_id)` immediately marks `revoked` and is rechecked inside the serialized writer SQLite commit transaction (`401 INGEST_UNAUTHORIZED`).
7. **`TL-AUTH-006` (Safe Loopback Test Boundary):** Non-loopback bind addresses MUST refuse startup unless real federated identity authentication is configured.

## 3. State Machine & Data Model
`products`: `(product_id PK, display_name, created_at, archived, created_by_sub, creator_grant_pending)`.
`ingest_keys`: `(product_id, key_id)` PK + `UNIQUE(key_id)`, `env`, `secret_sha256 BLOB(32)`, `state IN ('active','draining','revoked')`, `created_at`, `drain_until`, `revoked_at`.
Creator provisioning receipt: identity store `system_state["traceloom_creator_grants_v1"][product_id] = true`, written atomically with initial creator `product_admin` scope; once recorded, initial provisioning cannot re-grant after deliberate revocation.

## 4. Closed Contract & Refusal Codes
| HTTP Status | `code` | Trigger |
|---|---|---|
| `401` | `INGEST_UNAUTHORIZED` | Missing/malformed/unknown/expired/revoked `tlk_` key or identity session token on ingest route |
| `401` | `UNAUTHORIZED` | Missing/invalid identity session or `tlk_` key on read/triage/UI/admin route |
| `403` | `FORBIDDEN` | Global `admin` attempting archive/superadmin/preset mutation, non-admin calling `/v1/admin/products*`, or visible caller lacking operation capability |
| `404` | `NOT_FOUND` | Absent object OR inaccessible/ungranted/archived `product_id` (indistinguishable, including global `admin` without project grant) |
| `409` | `PRODUCT_EXISTS` | Duplicate product creation when not a resumable pending creator grant |
| `409` | `KEY_STATE_CONFLICT` | Attempt to rotate an already `draining` or `revoked` key |
| `503` | `OVERLOADED` | Identity store or RBAC registry storage outage during authorization or creator grant mutation |

## 5. Honest Threat Model
- **Threats Mitigated:** Ambient fleet-wide privilege creep on day-to-day global `admin` (least-privilege onboarding + per-product grants), destructive deletion/archival or role-preset tampering by compromised global `admin` (break-glass `superadmin`-only `products.archive`/`roles.manage`/`superadmin.manage`), revocation-bypass via create retry (atomic `system_state` completion receipt), cross-product IDOR and existence probing (product-domain visibility mask + `AuthorizedProductScope`), timing side channels (`ConstantTimeEq`), and TOCTOU key revocation races (commit-time recheck).
- **Residual Risks:** Global `admin` holds global `sso.approve`, `sso.invite`, and `users.manage`, so a compromised `admin` can list products/identities and revoke non-superadmin sessions/invites/grants globally, though it cannot archive products, access ungranted product telemetry/keys, escalate to `superadmin`, or alter role presets.

## 6. Conformance Matrix
| Vector Group (`CONF-003`) | Requirement | Expected Result |
|---|---|---|
| `key_format_*` | `TL-AUTH-004` | Valid canonical `tlk_` accepted; malformed hex/length/padding/non-canonical b64url refused |
| `rbac_matrix_*` | `TL-AUTH-002,003` | Exact allow/`403`/`404` outcomes across `viewer`, `triager`, `product_admin`, global `admin` (granted vs ungranted product, archive `403`, superadmin `403`), `superadmin`, `guest` |
| `key_lifecycle_*` | `TL-AUTH-005` | Atomic rotate + drain expiry + duplicate-rotate `409` + commit-time revoke refusal |
