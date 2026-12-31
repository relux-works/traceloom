<!-- spec-sync: key=CONF-002 type=conformance state=accepted rev_no=1 rev_id=rev_z3a5by35hipf43mifyxnyidiwi -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_z3a5by35hipf43mifyxnyidiwi`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

# CONF-002: Fingerprinting, Transactional Dedup & Issue FSM Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-002-fingerprint-fsm.json`) verifying `SPEC-002`: canonical `u32` big-endian length-prefixed v1 SHA-256 fingerprints (top-3 `in_app` frames, path/closure normalization, message normalization, bounded client hints, env/product isolation), transactional `event_dedup`/`span_dedup` across ring eviction, Issue FSM transitions, `resolved -> regressed` watermark logic, and `409` CAS conflicts.
