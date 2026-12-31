<!-- spec-sync: key=CONF-005 type=conformance state=accepted rev_no=1 rev_id=rev_6dh4e4xcbtrzctzmjpyxghwsau -->

> **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_6dh4e4xcbtrzctzmjpyxghwsau`)
> **Grounded On:** [SPEC-005](./SPEC-005.md)

# CONF-005: Thin Client Retry Classification, Backoff & Ring Drop Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-005-client-contract.json`) verifying `SPEC-005`: HTTP status retry vs permanent-4xx drop classification, `Retry-After` parsing/clamping, bounded exponential backoff, stable `event_id` across retries, bounded ring overflow accounting, panic re-entrancy guard, and `tracing` `on_record` capture.
