export const REDACTED_MARKER = "[REDACTED]";
export const REDACTED_OVERSIZED = "[REDACTED_OVERSIZED]";
const encoder = new TextEncoder();
const structuredToken = /(?<![A-Za-z0-9_])[A-Za-z]{2,8}_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,128}(?![A-Za-z0-9_-])/g;

// Match query values and other assignments in one pass so a second match
// cannot consume the URL fragment after an already redacted parameter.
const queryValue = /([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|key|secret|password|passwd|auth|sig|signature|session)=)(?:"[^"]*"|'[^']*'|[^&#\s]*)/;
const assignedValue = /(\b(?:password|passwd|secret|(?:access[_-]?|refresh[_-]?|id[_-]?)?token|(?:api|private|ingest)[_-]?key|obs[_-]?key(?:[_-]?file)?|cookie)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)/;
const sensitiveValue = new RegExp(queryValue.source + "|" + assignedValue.source, "gi");

export function exceedsKeyLimit(raw: string): boolean {
  return raw.length > 65536 || encoder.encode(raw).length > 65536;
}

// CONF-003 with TraceLoom's additional exact keys and compounds on the last lines.
const EXACT_SENSITIVE_KEYS = new Set(("authorization proxyauthorization cookie setcookie password passwd passphrase pwd " +
  "secret clientsecret apikey xapikey token accesstoken refreshtoken idtoken sessiontoken csrftoken xsrftoken privatekey " +
  "signingkey encryptionkey masterkey secretkey bearer credentials credential ssn socialsecuritynumber taxid tin creditcard " +
  "cardnumber pan cvv cvc pin iban bankaccount email emailaddress phone phonenumber mobile ipaddress clientip xforwardedfor " +
  "dob dateofbirth passport nationalid " +
  "obskey obskeyfile ingestkey traceloomkey auth key sig signature session sessionid accesskey authkey").split(" "));
const SENSITIVE_WORDS = new Set(("password passwd passphrase secret token cookie authorization credential credentials " +
  "cvv cvc ssn email phone iban passport pin").split(" "));
const SENSITIVE_COMPOUNDS = ("apikey privatekey secretkey signingkey encryptionkey masterkey creditcard cardnumber taxid " +
  "nationalid bankaccount dateofbirth socialsecurity xforwardedfor clientip ipaddress " +
  "ingestkey traceloomkey obskey accesskey sessionid authkey signature").split(" ");

const upper = (c: string) => c >= "A" && c <= "Z";
const lower = (c: string) => c >= "a" && c <= "z";
const digit = (c: string) => c >= "0" && c <= "9";
const asciiLower = (s: string) => s.replace(/[A-Z]/g, c => c.toLowerCase());

export function tokenizeKey(key: string) {
  const tokens: string[] = [];
  let start = 0;
  for (let i = 0; i <= key.length; i++) {
    const c = key[i], prev = key[i - 1];
    const delimiter = i === key.length || "_-. :".includes(c);
    if (delimiter || (upper(c) && (lower(prev) || digit(prev) || (upper(prev) && lower(key[i + 1]))))) {
      if (start < i) tokens.push(asciiLower(key.slice(start, i)));
      start = delimiter ? i + 1 : i;
    }
  }
  return tokens;
}

export function isSensitiveKey(key: string): boolean {
  if (exceedsKeyLimit(key)) return true;
  // Legacy TraceLoom matching also covers embedded words and arbitrary punctuation.
  const folded = key.toLowerCase().replace(/[^a-z0-9]/g, "");
  const legacySensitive =
    /password|passwd|passphrase|secret|token|apikey|authorization|cookie|privatekey|signingkey|encryptionkey|masterkey|credential|ingestkey|traceloomkey|sessionid|creditcard|cardnumber|email|phone/.test(folded)
    || /^(?:obskey(?:file)?|pwd|auth|bearer|session|ssn|cvv|cvc|pin|iban)$/.test(folded);
  const tokens = tokenizeKey(key), compact = tokens.join("");
  return legacySensitive || EXACT_SENSITIVE_KEYS.has(compact) || tokens.some(t => SENSITIVE_WORDS.has(t))
    || SENSITIVE_COMPOUNDS.some(part => compact.includes(part));
}

export function isSensitiveKeyWithExtras(key: string, extraSensitiveKeys: readonly string[]): boolean {
  if (isSensitiveKey(key)) return true;
  if (!Array.isArray(extraSensitiveKeys) || !extraSensitiveKeys.length) return false;
  const compact = tokenizeKey(key).join("");
  return extraSensitiveKeys.some(k => typeof k === "string" && !exceedsKeyLimit(k) && tokenizeKey(k).join("") === compact);
}

/** Drop terminal/format controls before matching, then truncate only scrubbed UTF-8. */
export function scrubString(raw: string, maxBytes = 4096, singleLine = false): string {
  if (exceedsKeyLimit(raw)) return REDACTED_OVERSIZED;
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
