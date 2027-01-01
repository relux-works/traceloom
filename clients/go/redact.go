package traceloom

import (
	"strings"
	"unicode/utf8"
)

const redacted = "[REDACTED]"

func lowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func base64URLByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_' || c == '-'
}

func validIngestKey(s string) bool {
	if len(s) != 64 || !strings.HasPrefix(s, "tlk_") || s[20] != '.' || !lowerHex(s[4:20]) {
		return false
	}
	for i := 21; i < len(s); i++ {
		if !base64URLByte(s[i]) {
			return false
		}
	}
	return true
}

func sensitiveKey(key string) bool {
	// Fold casing, punctuation and group separators (e.g. HTTP.X-Api-Key).
	key = strings.Map(func(r rune) rune {
		switch {
		case 'A' <= r && r <= 'Z':
			return r + ('a' - 'A')
		case 'a' <= r && r <= 'z', '0' <= r && r <= '9':
			return r
		}
		return -1
	}, key)
	for _, word := range []string{
		"password", "passwd", "passphrase", "secret", "token", "apikey",
		"authorization", "cookie", "privatekey", "accesskey", "ingestkey", "obskey",
		"credential", "sessionid", "bearer", "signature", "authkey",
	} {
		if strings.Contains(key, word) {
			return true
		}
	}
	return key == "pwd" || key == "auth" || key == "key"
}

// Remove terminal controls before looking for credentials. An escape sequence
// or direction override embedded inside a key must not defeat matching.
func cleanText(s string) string {
	var out strings.Builder
	var escape rune
	for _, r := range s {
		switch escape {
		case '[':
			if r >= 0x40 && r <= 0x7e {
				escape = 0
			}
			continue
		case ']':
			if r == '\a' || r == 0x9c {
				escape = 0
			} else if r == '\x1b' {
				escape = '\\'
			}
			continue
		case '\\':
			escape = ']'
			if r == '\\' {
				escape = 0
			}
			continue
		case '\x1b':
			escape = 0
			if r == '[' || r == ']' {
				escape = r
				continue
			}
		}
		switch {
		case r == '\x1b':
			escape = r
		case r == 0x9b:
			escape = '['
		case r == 0x9d:
			escape = ']'
		case r == '\r' || r == '\n' || r == '\t' || r == 0x2028 || r == 0x2029:
			out.WriteByte(' ')
		case r < 0x20 || r >= 0x7f && r <= 0x9f,
			r == 0x061c || r == 0x200e || r == 0x200f,
			r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069:
			continue
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

func redactKeys(s string) string {
	var out strings.Builder
	for len(s) >= 64 {
		i := strings.Index(s, "tlk_")
		if i < 0 || len(s)-i < 64 {
			break
		}
		if validIngestKey(s[i : i+64]) {
			out.WriteString(s[:i])
			out.WriteString(redacted)
			s = s[i+64:]
		} else {
			out.WriteString(s[:i+4])
			s = s[i+4:]
		}
	}
	if out.Len() == 0 {
		return s
	}
	out.WriteString(s)
	return out.String()
}

func scrubWord(word string) string {
	if strings.Contains(word, "@") {
		// Preserve the destination, including the port and path, if only
		// the authority contains credentials. Mask other address-like text.
		if i := strings.Index(word, "://"); i >= 0 {
			host := word[i+3:]
			end := strings.IndexAny(host, "/?#")
			if end < 0 {
				end = len(host)
			}
			if at := strings.LastIndexByte(host[:end], '@'); at >= 0 &&
				!strings.Contains(word[:i], "@") && !strings.Contains(host[end:], "@") {
				return word[:i+3] + redacted + host[at:]
			}
		}
		return redacted + word[len(strings.TrimRight(word, ".,;:!?)")):]
	}
	for _, home := range []string{"/Users/", "/home/", "C:\\Users\\"} {
		if i := strings.Index(word, home); i >= 0 {
			rest := word[i+len(home):]
			if end := strings.IndexAny(rest, "/\\"); end >= 0 {
				return word[:i] + "<HOME>" + strings.ReplaceAll(rest[end:], "\\", "/")
			}
			return word[:i] + "<HOME>"
		}
	}
	return word
}

func scrub(s string, limit int) string {
	if len(s) > 65536 {
		return "[REDACTED_OVERSIZED]"
	}
	s = redactKeys(cleanText(s))
	var out strings.Builder
	credential := false
	for len(s) > 0 {
		i := strings.IndexByte(s, ' ')
		if i < 0 {
			i = len(s)
		}
		word := s[:i]
		if word != "" {
			if credential {
				out.WriteString(redacted)
			} else {
				out.WriteString(scrubWord(word))
			}
			credential = len(word) >= 6 && strings.EqualFold(word[len(word)-6:], "Bearer") ||
				len(word) >= 5 && strings.EqualFold(word[len(word)-5:], "Basic")
		}
		s = s[i:]
		if s != "" {
			out.WriteByte(' ')
			s = s[1:]
		}
	}
	result := out.String()
	if len(result) > limit {
		for !utf8.RuneStart(result[limit]) {
			limit--
		}
		result = result[:limit]
	}
	return result
}
