<!-- spec-sync: key=CONF-001 type=conformance state=accepted rev_no=1 rev_id=rev_tiup4wycaytixdn4jl7macn7va -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_tiup4wycaytixdn4jl7macn7va`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)

# CONF-001: Native JSON Ingest & Server-Side Sanitized DTO Conformance Suite

Shared language-neutral JSON conformance vectors (`vectors/conf-001-envelope-sanitization.json`) verifying `SPEC-001`: valid envelopes & span batches, `tlk_` scrubbing, home-path reduction, BiDi/ANSI stripping, `single_line`, embedded closed RFC 9457 `ProblemDetails` 5xx masking, payload trace-ID independence, unsupported `Content-Encoding`/`Content-Type` 415, oversized 413, unknown-field 400, and schema refusal 422 without untrusted echo.
