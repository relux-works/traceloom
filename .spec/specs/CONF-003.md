<!-- spec-sync: key=CONF-003 type=conformance state=accepted rev_no=3 rev_id=rev_3cz6avzojja6aux2rrl26ctqke -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_3cz6avzojja6aux2rrl26ctqke`)
> **Grounded On:** [SPEC-003](./SPEC-003.md)

# CONF-003: Dual Auth Perimeter, Product & Global Admin RBAC & Key Custody Conformance Suite

Executable conformance suite at `vectors/conf-003-auth-rbac-keys.json` covering `SPEC-003` r5: `tlk_` key format/canonical base64url/SHA-256 verification (`kf001..kf008`), closed 16-capability RBAC matrix across `viewer`, `triager`, `product_admin`, built-in global `admin` (granted vs ungranted product `404`, archive `403`, `superadmin.manage` `403`, `roles.manage` `403`), `superadmin`, and `guest` (`rb001..rb016`), crash-/revocation-safe creator provisioning, and key rotate/drain/revoke lifecycle (`kl001..kl004`).
