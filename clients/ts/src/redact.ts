export const REDACTED_MARKER = "[REDACTED]";
const encoder = new TextEncoder();

export function isSensitiveKey(key: string): boolean {
  const compact = key.toLowerCase().replace(/[^a-z0-9]/g, "");
  return /password|passwd|passphrase|secret|token|apikey|authorization|cookie|privatekey|signingkey|encryptionkey|masterkey|credential|ingestkey|traceloomkey|sessionid|creditcard|cardnumber|email|phone/.test(compact)
    || /^(?:obskey(?:file)?|pwd|auth|bearer|session|ssn|cvv|cvc|pin|iban)$/.test(compact);
}

/** Drop terminal/format controls before matching, then truncate only scrubbed UTF-8. */
export function scrubString(raw: string, maxBytes = 4096, singleLine = false): string {
  if (raw.length > 65536 || encoder.encode(raw).length > 65536) return "[REDACTED_OVERSIZED]";
  const clean = raw
    .replace(/(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)/g, "")
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/[\ud800-\udfff]/gu, "\ufffd")
    .replace(/-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY-----|$)/g, REDACTED_MARKER)
    .replace(/tlk_[0-9a-f]{16}\.[A-Za-z0-9_-]{43}/g, REDACTED_MARKER)
    .replace(/(\/\/)[^/?#\s@]+@/g, "$1[REDACTED]@")
    .replace(/\b(Bearer|Basic)\s+[^\s,;"']+/gi, "$1 [REDACTED]")
    .replace(/\beyJ[\w-]+\.[\w-]*\.[\w-]+/g, REDACTED_MARKER)
    .replace(/([?&](?:key|auth|sig|signature|session)=)[^&#\s]*/gi, "$1[REDACTED]")
    .replace(/(\b(?:password|passwd|secret|(?:access[_-]?|refresh[_-]?|id[_-]?)?token|(?:api|private|ingest)[_-]?key|obs[_-]?key(?:[_-]?file)?|cookie)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)/gi, "$1[REDACTED]")
    .replace(/[\w.%+-]{1,64}@[\w.-]+\.[A-Za-z]{2,}/g, REDACTED_MARKER)
    .replace(/(?:\/(?:home|Users)\/|[a-z]:\\Users\\)[^/\\\s]+/gi, "<HOME>");
  const text = singleLine ? clean.replace(/\s+/g, " ").trim() : clean;
  const bytes = encoder.encode(text);
  if (bytes.length <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
  return new TextDecoder().decode(bytes.subarray(0, end));
}
