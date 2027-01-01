package traceloom

import (
	"net/http"
	"strings"
	"time"
)

// RetryAction describes how the exporter settles one HTTP attempt.
type RetryAction int

const (
	RetryActionAccept RetryAction = iota
	RetryActionRetry
	RetryActionDropPermanent4xx
)

func ClassifyHTTPStatus(status int) RetryAction {
	switch {
	case status == http.StatusOK || status == http.StatusAccepted:
		return RetryActionAccept
	case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
		return RetryActionDropPermanent4xx
	default:
		return RetryActionRetry
	}
}

// ParseRetryAfter accepts HTTP delta-seconds and absolute HTTP dates.
func ParseRetryAfter(header string, maxBackoff time.Duration, now time.Time) (time.Duration, bool) {
	header = strings.Trim(header, " \t")
	if header == "" {
		return 0, false
	}
	maxBackoff = max(0, maxBackoff)
	if header[0] < '0' || header[0] > '9' {
		when, err := http.ParseTime(header)
		if err != nil {
			when, err = time.Parse(time.RFC1123, header)
		}
		if err != nil {
			return 0, false
		}
		return min(max(0, when.Sub(now)), maxBackoff), true
	}

	// Continue checking digits after saturation, even for very large headers.
	var seconds time.Duration
	for i := range len(header) {
		if header[i] < '0' || header[i] > '9' {
			return 0, false
		}
		if seconds <= maxBackoff/time.Second {
			seconds = seconds*10 + time.Duration(header[i]-'0')
		}
	}
	if seconds > maxBackoff/time.Second {
		return maxBackoff, true
	}
	return seconds * time.Second, true
}

// ComputeBackoff honors Retry-After directly, otherwise using equal jitter.
// Attempt zero is the first retry.
func ComputeBackoff(attempt uint32, base, maxBackoff time.Duration, retryAfter *time.Duration, jitterByte byte) time.Duration {
	if maxBackoff <= 0 {
		return 0
	}
	if retryAfter != nil {
		return min(max(0, *retryAfter), maxBackoff)
	}
	base = max(0, base)
	ceiling := maxBackoff
	if base <= maxBackoff>>attempt {
		ceiling = base << attempt
	}

	// Match the reference adapter's integer milliseconds for whole-ms
	// settings while retaining Go's precision for sub-millisecond settings.
	unit := time.Nanosecond
	if base%time.Millisecond == 0 && maxBackoff%time.Millisecond == 0 {
		unit = time.Millisecond
	}
	ceiling /= unit
	width := ceiling / 2
	jitter := time.Duration(jitterByte)
	// Divide before multiplying so the intermediate fits even at MaxInt64.
	offset := width/255*jitter + width%255*jitter/255
	return (ceiling - width + offset) * unit
}
