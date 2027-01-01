<!-- spec-sync: key=CONF-003 type=conformance state=accepted rev_no=1 rev_id=rev_j2rsf5waet3r4qihfjmevtscxi -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_j2rsf5waet3r4qihfjmevtscxi`)
> **Grounded On:** [SPEC-003](./SPEC-003.md)

# CONF-003: Dual Auth Perimeter, Product RBAC & Key Custody Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-003-auth-rbac-keys.json`) verifying `SPEC-003`: canonical `tlk_<16hex>.<43b64url>` parsing & refusal matrix, role/capability authorization matrix (`viewer`/`triager`/`product_admin`/`superadmin`/`guest`), indistinguishable `404` vs `403`, atomic `rotate` + `drain_until`, duplicate-rotate `409`, and commit-time `revoke`.
