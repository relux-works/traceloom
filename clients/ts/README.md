# traceloom-ts

Use `traceloom-ts` for direct Node ingestion. In the browser, use
`traceloom-ts/browser` with a same-origin application relay. Keep the ingest
key on the server.

## Browser fetch instrumentation

In browsers and other runtimes without host `AsyncLocalStorage`,
`createBrowserRelayClient` requires an explicit `fetch` function. Omitting it
throws a `TypeError` at creation, even if `window.fetch` is available.
Choose one of these ways to keep relay POSTs out of your fetch reports.

- Capture the unwrapped `rawFetch` before patching `window.fetch` and pass
  `fetch: rawFetch` to the client.
- Pass a wrapper that checks `isTraceLoomRequest(input, init)` before cloning
  the arguments or scheduling any reports. Forward marked calls directly to
  the unwrapped function.

```ts
import { createBrowserRelayClient, isTraceLoomRequest } from "traceloom-ts/browser";

const rawFetch = window.fetch.bind(window);
window.fetch = async (input, init) => {
  if (isTraceLoomRequest(input, init)) return rawFetch(input, init);
  const response = await rawFetch(input, init);
  // Report the application request here.
  return response;
};

const client = createBrowserRelayClient({ relayUrl: "/telemetry", fetch: window.fetch });
```

The helper checks for the non-enumerable `TRACELOOM_INTERNAL_REQUEST` symbol
on either argument. An ordinary request to the same URL stays eligible for
instrumentation. The resolved URL is available as `client.relayUrl`.

The client drops synchronous re-entry. Only hosts with `AsyncLocalStorage`
can omit `fetch` and use the global function captured at creation. Without
that context, passing a wrapper that reports relay POSTs after `await`, in
`.then()` or from a timer can cause a feedback loop. Unrelated captures
remain eligible while a POST is pending.

## Node fatal exceptions

`installUncaughtExceptionMonitor(client)` enables a best-effort detached
POST for the first admitted main-thread crash, even when global fetch is
wrapped. The sender uses the queued event ID and its own transport. Pass
`{ detachedHandoff: false }` as the second argument for queue-only capture
when simulating a crash in a process that stays alive.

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
