<!-- spec-sync: key=SPEC-003 type=spec state=accepted rev_no=4 rev_id=rev_wbdhotf6cftlnpeaq45gaisz3y -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_wbdhotf6cftlnpeaq45gaisz3y`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-003](./CONF-003.md)

# SPEC-003: Dual Auth Perimeter, Federated Product-Scoped RBAC, Storage Isolation & Write-Only Key Custody

## 1. Scope & Non-Goals
This specification defines TraceLoom's dual authentication perimeter separating write-only `tlk_` ingest keys from federated identity SSO sessions, the product-scoped RBAC catalog wired into the shared identity-provider `RoleRegistry`, non-bypassable `AuthorizedProductScope` storage isolation, and `tlk_` key format, rotation, and commit-time revocation semantics.

**Non-Goals:** Public browser ingest credentials, OAuth2/OIDC third-party identity brokers, permissive cross-origin CORS, and unauthenticated read/search endpoints.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

1. **`TL-AUTH-001` (Strict Route Perimeter Separation):**
   - `GET /healthz`: unauthenticated minimal JSON `{"status":"ok"}` (no version, stats, or topology fields).
   - Federated identity SSO bootstrap: mounts the identity provider's authentication router (`/auth/*`, `/v1/auth/*`) and RBAC admin router (`/v1/sso/*`, `/v1/roles/*`, `/auth/admin/*`).
   - Write-only ingest (`POST /v1/ingest/envelope`, `POST /v1/ingest/spans`): MUST authenticate EXCLUSIVELY via `Authorization: Bearer tlk_...` (or `X-TraceLoom-Key: tlk_...`) and MUST reject federated identity session tokens/cookies with `401 INGEST_UNAUTHORIZED`.
   - Query, mutation, grep, product admin, and key admin routes (`/v1/products/{product_id}/...`, `/v1/admin/...`): MUST authenticate EXCLUSIVELY via the identity provider's `AuthenticatedCaller` (or `SuperadminCaller` for global product creation/archival) and MUST reject `tlk_` ingest keys with `401 UNAUTHORIZED`.
2. **`TL-AUTH-002` (Shared `Arc<RoleRegistry>` & Closed RBAC Catalog):** TraceLoom MUST construct a single `Arc<RoleRegistry>` wired into both `AuthSdk::with_role_registry` and `RbacAdmin::new` with the exact closed atomic capability catalog:
   - Capabilities: product/domain capabilities `issues.read`, `events.read`, `traces.read`, `search.read`, `issues.triage`, `keys.manage`, `retention.manage`, `webhook.manage`, plus global break-glass identity-admin capabilities `superadmin.manage`, `sso.approve`, `sso.invite`, `users.manage`, `roles.manage` (13 total; break-glass capabilities are stripped from all non-superadmin effective grants).
   - Built-in presets:
     * `viewer` (`project`, level `read`): `issues.read`, `events.read`, `traces.read`, `search.read`.
     * `triager` (`project`, level `write`): `viewer` + `issues.triage`.
     * `product_admin` (`project`, level `admin`): `triager` + `keys.manage`, `retention.manage`, `webhook.manage`.
     * `superadmin` (`global`): literally `["*"]` (satisfying `Catalog::validate`).
     * `guest` and `user` (`global`): empty `[]` capabilities.
   - Handlers MUST dynamically invoke `roles.authorize_project_access(&caller.principal, canonical_product_id, required_cap, "")` per request and MUST NEVER trust client-supplied or informational `Principal.capabilities`.
3. **`TL-AUTH-003` (Storage Isolation & Indistinguishable Error Oracles):**
   - Pre-auth `lookup_ingest_key(key_id)` is restricted strictly to the ingest authentication layer to verify the secret and construct `AuthorizedProductScope { product_id, env }`.
   - Every `traceloom-store` query, write, search, count, pagination, mutation, and key-admin method MUST take a typed `AuthorizedProductScope` whose constructor is restricted to authenticated boundary checks.
   - For callers lacking ANY grant on `product_id` (or when `product_id` or the target object does not exist), object-scoped routes MUST return indistinguishable `404 NOT_FOUND`.
   - For callers holding access to `product_id` (e.g. `viewer`) who lack the requested operation's capability (e.g. `issues.triage` or `keys.manage`), routes MUST return `403 FORBIDDEN`.
4. **`TL-AUTH-004` (`tlk_` Key Format, Constant-Time Verification & Custody):**
   - Key wire format: `tlk_<16-lowercase-hex-key-id>.<43-char-canonical-base64url-nopad-256bit-secret>`.
   - Plaintext secret MUST be generated from 32 CSPRNG bytes, displayed once on creation/rotation, never logged, and persisted ONLY as `SHA-256(secret_bytes)` (32 raw bytes).
   - Verification MUST decode the 43-char canonical base64url secret (rejecting non-canonical padding/bits/length before hashing) and compare digests using `subtle::ConstantTimeEq`. On unknown `key_id`, the verifier MUST perform a dummy 32-byte constant-time comparison before returning uniform `401 INGEST_UNAUTHORIZED`.
5. **`TL-AUTH-005` (Atomic Key Rotation & Commit-Time Revocation):**
   - `rotate(key_id, drain_secs)` (`0 <= drain_secs <= 604800`, 7 days) MUST atomically insert a new `active` key for the same `(product_id, env)` and transition the old key from `active` to `draining` with `drain_until = now + drain_secs`. Concurrent/duplicate rotation of an already `draining` or `revoked` key MUST fail with `409 KEY_STATE_CONFLICT`.
   - `revoke(key_id)` MUST immediately mark the key `revoked` with `revoked_at = now`. The serialized writer MUST re-verify inside its SQLite commit transaction that `key_id` is still `active` (or `draining` with `now < drain_until`) and matches `(product_id, env)` before committing any queued ingest item, failing revoked queued items with `401 INGEST_UNAUTHORIZED`.
6. **`TL-AUTH-006` (Safe Loopback Test Boundary):** Non-loopback bind addresses MUST refuse startup unless real federated identity authentication is configured (`AuthPort` test doubles are strictly loopback/test-only).

## 3. State Machine & Data Model
`ingest_keys`: `(product_id, key_id)` PK + `UNIQUE(key_id)`, `env`, `secret_sha256 BLOB(32)`, `state IN ('active','draining','revoked')`, `created_at`, `drain_until`, `revoked_at`.
Key FSM: `active --(rotate)--> draining --(now >= drain_until)--> expired (401)`; `active|draining --(revoke)--> revoked (401 immediately, incl. queued writes)`.

## 4. Closed Contract & Refusal Codes
| HTTP Status | `code` | Trigger |
|---|---|---|
| `401` | `INGEST_UNAUTHORIZED` | Missing/malformed/unknown/expired/revoked `tlk_` key or identity session token on ingest route |
| `401` | `UNAUTHORIZED` | Missing/invalid identity session or `tlk_` key on read/triage/admin route |
| `403` | `FORBIDDEN` | Authenticated caller has product access but lacks operation capability |
| `404` | `NOT_FOUND` | Absent object OR inaccessible/non-existent `product_id` (indistinguishable) |
| `409` | `KEY_STATE_CONFLICT` | Attempt to rotate an already `draining` or `revoked` key |

## 5. Honest Threat Model
- **Threats Mitigated:** Cross-product IDOR and existence probing (indistinguishable `404` + typed `AuthorizedProductScope`), privilege escalation (`RoleRegistry` capability check per request), timing side channels on key verification (constant-time + dummy comparison), and TOCTOU race between key revocation and microbatched commit (commit-time recheck).
- **Residual Risks:** Compromise of a host holding an active `tlk_` key allows bounded spam within that `(product_id, env)` quota until revoked; read access remains completely unaffected.

## 6. Conformance Matrix
| Vector Group (`CONF-003`) | Requirement | Expected Result |
|---|---|---|
| `key_format_*` | `TL-AUTH-004` | Valid canonical `tlk_` accepted; malformed hex/length/padding/non-canonical b64url refused |
| `rbac_matrix_*` | `TL-AUTH-002,003` | Exact allow/`403`/`404` outcomes across `viewer`, `triager`, `product_admin`, `superadmin`, `guest`, cross-product |
| `key_lifecycle_*` | `TL-AUTH-005` | Atomic rotate + drain expiry + duplicate-rotate `409` + commit-time revoke refusal |
