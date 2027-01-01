# traceloom-ts

Use `traceloom-ts` for direct Node ingestion. In the browser, use
`traceloom-ts/browser` with a same-origin application relay. Keep the ingest
key on the server.

Without host async storage, the relay detects awaited fetch hooks through
the named `traceloomExportTransport` frame. This fallback requires async
stack traces and a bundler that preserves the function name.

## Compatibility with obs-kit-ts@7b25d49

The SDK has zero runtime dependencies. It accepts compatible objects by
shape, so applications can use their own installation of obs-kit-ts and React.

- `ProblemDetails` projects the seven required fields and omits `field_errors`.
  For 5xx responses it replaces the type, title and detail with public values.
- `parseTraceparent` preserves the version and raw flags. `formatTraceparent`
  emits version 00 with only the sampled bit. The parser caps headers at 256 bytes.
- Pass `createObsErrorBoundaryHandler(client)` from `traceloom-ts/react` to
  `ObsErrorBoundary.onError`. It maps the diagnostic, trace and request IDs,
  optional problem and up to 16 component names into an envelope. Service and
  release default to the client's configuration.
- Local PII redaction masks sensitive fields, email addresses and credentials
  before queueing. TraceLoom also scrubs ingest keys and applies its wire limits.

`tests/conformance.test.ts` checks these wire examples against expectations
pinned to the revision above.
