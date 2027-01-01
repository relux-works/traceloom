<!-- spec-sync: key=CONF-004 type=conformance state=accepted rev_no=2 rev_id=rev_3wvisv7l6mc6csop77ipvrmrwe -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r2` (`rev_3wvisv7l6mc6csop77ipvrmrwe`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

# CONF-004: Scoped SQL Translation, Literal-Only FTS5 & Quota Admission Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-004-query-fts-storage.json`, 26 cases) verifying `SPEC-004`: bounded query-DSL read vs mutation registry separation (12), literal-only FTS5 phrase quoting & raw-operator rejection (8), `server_seq DESC` ordering without BM25 exposure, and admission/quota refusal codes `429`/`503`/`507` (6).
