package traceloom

import (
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

func sensitiveKey(k string) bool {
	return obskit.IsSensitiveKey(k, "OBS_KEY", "OBS_KEY_FILE", "ingestKey")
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

func scrubText(s string, limit int, singleLine bool) string {
	return obskit.SanitizeReportText(scrubIngestKeys(s), limit, singleLine)
}
