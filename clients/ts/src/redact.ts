export const REDACTED_MARKER = "[REDACTED]";
const encoder = new TextEncoder();
const structuredToken = /(?<![A-Za-z0-9_])[A-Za-z]{2,8}_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,128}(?![A-Za-z0-9_-])/g;

// Match query values and other assignments in one pass so a second match
// cannot consume the URL fragment after an already redacted parameter.
const queryValue = /([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|key|secret|password|passwd|auth|sig|signature|session)=)(?:"[^"]*"|'[^']*'|[^&#\s]*)/;
const assignedValue = /(\b(?:password|passwd|secret|(?:access[_-]?|refresh[_-]?|id[_-]?)?token|(?:api|private|ingest)[_-]?key|obs[_-]?key(?:[_-]?file)?|cookie)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)/;
const sensitiveValue = new RegExp(queryValue.source + "|" + assignedValue.source, "gi");

export function isSensitiveKey(key: string): boolean {
  const compact = key.toLowerCase().replace(/[^a-z0-9]/g, "");
  return /password|passwd|passphrase|secret|token|apikey|authorization|cookie|privatekey|signingkey|encryptionkey|masterkey|credential|ingestkey|traceloomkey|sessionid|creditcard|cardnumber|email|phone/.test(compact)
    || /^(?:obskey(?:file)?|pwd|auth|bearer|session|ssn|cvv|cvc|pin|iban)$/.test(compact);
}

/** Drop terminal/format controls before matching, then truncate only scrubbed UTF-8. */
export function scrubString(raw: string, maxBytes = 4096, singleLine = false): string {
  if (raw.length > 65536 || encoder.encode(raw).length > 65536) return "[REDACTED_OVERSIZED]";
  const clean = raw
    .replace(/(?:\x1b\]|\x9d)[\s\S]*?(?:\x07|\x1b\\|\x9c|$)/g, "")
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[ -/]*[0-~]?|\p{Cf}/gu, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "")
    .replace(/[\ud800-\udfff]/gu, "\ufffd")
    .replace(/-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY-----|$)/g, REDACTED_MARKER)
    .replace(structuredToken, REDACTED_MARKER)
    .replace(/tlk_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}/g, REDACTED_MARKER)
    .replace(/(\/\/)[^/?#\s@]+@/g, "$1[REDACTED]@")
    .replace(/\b(Bearer|Basic)\s+[^\s,;"']+/gi, "$1 [REDACTED]")
    .replace(/\beyJ[\w-]+\.[\w-]*\.[\w-]+/g, REDACTED_MARKER)
    .replace(sensitiveValue, "$1$2[REDACTED]")
    .replace(/[\w.%+-]{1,64}@[\w.-]+\.[A-Za-z]{2,}/g, REDACTED_MARKER)
    .replace(/(?:\/(?:home|Users)\/|[a-z]:\\Users\\)[^/\\\s]+/gi, "<HOME>");
  const text = singleLine ? clean.replace(/\s+/g, " ").trim() : clean;
  const bytes = encoder.encode(text);
  if (bytes.length <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
  return new TextDecoder().decode(bytes.subarray(0, end));
}
