import type { BrowserRelayClient } from "./browser.js";
import { MASKED_5XX_DETAIL, sanitizeEnvelope } from "./wire.js";
import type { ProblemDetails } from "./wire.js";

interface Diagnostic {
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly traceId: string;
  readonly requestId: string;
}

export interface ObsErrorInfo extends Diagnostic {
  readonly diagnostic?: Diagnostic;
  readonly problem: ProblemDetails | null;
  readonly componentStack?: readonly string[];
}

/** Pass the returned callback to ObsErrorBoundary.onError. */
export function createObsErrorBoundaryHandler<Info extends ObsErrorInfo = ObsErrorInfo>(
  client: Pick<BrowserRelayClient, "captureEnvelope">,
  options: { service?: string; releaseSha?: string; onError?: (info: Info) => void } = {},
): (info: Info) => void {
  return info => {
    try {
      const frames = info.componentStack?.slice(0, 16).map(name => ({
        module: "React", function: name, path: "", in_app: true,
      }));
      client.captureEnvelope(sanitizeEnvelope({
        error_type: info.code,
        message: info.problem && info.problem.status >= 500 ? MASKED_5XX_DETAIL : info.detail || info.title,
        trace_id: info.traceId,
        problem: info.problem ?? undefined,
        tags: { request_id: info.requestId },
        frames,
      }, options.service ?? "browser", options.releaseSha));
    } catch {
      // Capture failure must not suppress the application's callback.
    }
    try {
      void Promise.resolve(options.onError?.(info)).catch(() => {});
    } catch {
      // Never throw back into the boundary.
    }
  };
}
