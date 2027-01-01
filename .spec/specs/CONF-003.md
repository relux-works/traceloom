<!-- spec-sync: key=CONF-003 type=conformance state=accepted rev_no=4 rev_id=rev_5gezwx3gvv5navdjnupbglwwmi -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_5gezwx3gvv5navdjnupbglwwmi`)
> **Grounded On:** [SPEC-003](./SPEC-003.md)

# CONF-003: Dual Auth Perimeter, Product & Global Admin RBAC & Key Custody Conformance Suite

Executable conformance suite at `vectors/conf-003-auth-rbac-keys.json` (`36` vector entries) covering `SPEC-003` r5: `tlk_` key format/canonical base64url/SHA-256 verification (`kf001..kf008`, 8 cases), closed 16-capability RBAC matrix across `viewer`, `triager`, `product_admin`, built-in global `admin` (both ungranted product `404` and granted `product_admin` `200`, `sso.approve`/`sso.invite`/`users.manage` `200`, `products.archive` `403`, `superadmin.manage` `403`, `roles.manage` `403`), `superadmin`, and `guest` (`rb001..rb024`, 24 cases), and key rotate/drain/revoke lifecycle (`kl001..kl004`, 4 cases). Stateful server invariants — crash-/revocation-safe creator provisioning (`traceloom_creator_grants_v1`), invite-delegation ceilings, uniform RFC 9457 `403` normalization across SDK admin routes, and paired SQLite + SealLink backup/restore recovery — are verified in `crates/traceloom-server/tests/server_integration.rs`.
