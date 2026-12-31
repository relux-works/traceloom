<!-- spec-sync: key=CONF-004 type=conformance state=accepted rev_no=1 rev_id=rev_eh7qa5hk524n5akiuvqnwb3t3a -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_eh7qa5hk524n5akiuvqnwb3t3a`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

# CONF-004: Scoped SQL Translation, Literal-Only FTS5 & Quota Admission Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-004-query-fts-storage.json`) verifying `SPEC-004`: bounded query-DSL read vs mutation registry separation, literal-only FTS5 phrase quoting & raw-operator rejection, `server_seq DESC` ordering without BM25 exposure, and admission/quota refusal codes (`429`/`503`/`507`).
