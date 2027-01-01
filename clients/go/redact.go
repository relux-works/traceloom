package traceloom

import (
	"regexp"
	"strings"

	obskit "github.com/relux-works/obs-kit/obs-kit-go"
)

const (
	redacted      = obskit.RedactedMarker
	maxScrubBytes = 65536
)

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

// Mask the full wire shape even when the final base64url digit is noncanonical.
func looksLikeIngestKey(s string) bool {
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

func validIngestKey(s string) bool {
	// A 32-byte secret leaves two zero pad bits in the last digit.
	return looksLikeIngestKey(s) && strings.IndexByte("AEIMQUYcgkosw048", s[63]) >= 0
}

func sensitiveKey(key string) bool {
	if obskit.IsSensitiveKey(key, "OBS_KEY", "OBS_KEY_FILE", "ingestKey") {
		return true
	}
	// TraceLoom also recognizes embedded names across arbitrary separators.
	folded := strings.Map(func(r rune) rune {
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
		if strings.Contains(folded, word) {
			return true
		}
	}
	return folded == "pwd" || folded == "auth" || folded == "key"
}

func scrubIngestKeys(s string) string {
	// Let obs-kit replace oversized inputs without first scanning them here.
	if len(s) > maxScrubBytes {
		return s
	}
	var out strings.Builder
	for len(s) >= 64 {
		i := strings.Index(s, "tlk_")
		if i < 0 || len(s)-i < 64 {
			break
		}
		if looksLikeIngestKey(s[i : i+64]) {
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

func scrub(s string, limit int) string {
	return scrubText(s, limit, true)
}

// Match a home directory inside prose, retaining any Windows path suffix
// separately so only its separators are normalized.
var homePath = regexp.MustCompile(`(?i)(?:(?:[a-z]:)?[/\\]users[/\\]|/home/)[^/\\\s\p{Z}"'<>(),;:!?&#]+(\\[^\s\p{Z}"'<>(),;:!?&#]*)?`)

func scrubHomePaths(s string) string {
	var out strings.Builder
	start := 0
	for _, m := range homePath.FindAllStringSubmatchIndex(s, -1) {
		// The second slash in a URL can precede a host named "home" or "users".
		if strings.HasSuffix(s[:m[0]], ":/") {
			continue
		}
		out.WriteString(s[start:m[0]])
		out.WriteString("<HOME>")
		start = m[1]
		if m[2] >= 0 {
			out.WriteString(strings.ReplaceAll(s[m[2]:m[3]], `\`, "/"))
		} else {
			start = len(strings.TrimRight(s[:start], ".]}"))
		}
	}
	if start == 0 {
		return s
	}
	out.WriteString(s[start:])
	return out.String()
}

func scrubText(s string, limit int, singleLine bool) string {
	s = scrubIngestKeys(s)
	if len(s) <= maxScrubBytes && strings.ContainsAny(s, `/\`) {
		// Strip embedded formatting before matching a path, without truncating
		// its username or suffix at the field limit.
		if strings.IndexFunc(s, func(r rune) bool { return r == '\x1b' || r >= 0x80 }) >= 0 {
			s = obskit.SanitizeReportText(s, maxScrubBytes, singleLine)
		}
		s = scrubHomePaths(s)
	}
	return obskit.SanitizeReportText(s, limit, singleLine)
}
