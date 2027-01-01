package traceloom

import (
	"encoding/json"
	"math"
	"os"
	"testing"
	"time"
)

type retryCase struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
	Header string `json:"retry_after"`
	CapMS  int64  `json:"max_backoff_ms"`
	Action string `json:"expected_action"`
	MinMS  int64  `json:"expected_min_delay_ms"`
	MaxMS  int64  `json:"expected_max_delay_ms"`
}

type ringCase struct {
	ID             string `json:"id"`
	Capacity       int    `json:"capacity"`
	EnqueueCount   int    `json:"enqueue_count"`
	Queued         int    `json:"expected_queued"`
	Dropped        uint64 `json:"expected_dropped_queue_full"`
	Attempts       int    `json:"attempts"`
	Identical      bool   `json:"expect_identical_event_id"`
	Reentrant      bool   `json:"reentrant"`
	ReentrantDrops uint64 `json:"expected_dropped_reentrant"`
}

func TestCONF005(t *testing.T) {
	data, err := os.ReadFile("../../vectors/conf-005-client-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		ID                   string      `json:"suite_id"`
		DefaultQueueCapacity int         `json:"default_queue_capacity"`
		Retry                []retryCase `json:"retry_cases"`
		Ring                 []ringCase  `json:"ring_cases"`
	}
	if err := json.Unmarshal(data, &suite); err != nil {
		t.Fatal(err)
	}
	if suite.ID != "CONF-005" || len(suite.Retry) != 15 || len(suite.Ring) != 3 {
		t.Fatal("unexpected CONF-005 suite or case count")
	}
	c, _ := startClient(t, nil, nil)
	if suite.DefaultQueueCapacity != 1024 || cap(c.queue) != suite.DefaultQueueCapacity {
		t.Fatalf("default queue capacity %d, CONF-005 specifies %d", cap(c.queue), suite.DefaultQueueCapacity)
	}
	seen := make(map[string]bool)
	for _, tc := range suite.Retry {
		t.Run(tc.ID, func(t *testing.T) {
			if tc.ID == "" || seen[tc.ID] {
				t.Fatal("missing or duplicate retry case ID")
			}
			seen[tc.ID] = true
			checkRetryCase(t, tc)
		})
	}
	for _, tc := range suite.Ring {
		t.Run(tc.ID, func(t *testing.T) {
			if seen[tc.ID] {
				t.Fatal("duplicate ring case ID")
			}
			seen[tc.ID] = true
			switch tc.ID {
			case "rg001-bounded-ring-drops-newest-on-overflow":
				checkOverflow(t, tc)
			case "rg002-stable-event-id-across-retries":
				checkStableRetry(t, tc.Attempts, tc.Identical)
			case "rg003-reentrant-panic-guard-skips-nested-capture":
				checkPanic(t, tc.Reentrant, tc.ReentrantDrops)
			default:
				t.Fatal("unimplemented ring case")
			}
		})
	}
}

func checkRetryCase(t *testing.T, tc retryCase) {
	t.Helper()
	names := map[RetryAction]string{
		RetryActionAccept:           "success",
		RetryActionRetry:            "retry",
		RetryActionDropPermanent4xx: "permanent_drop",
	}
	action := ClassifyHTTPStatus(tc.Status)
	if names[action] != tc.Action {
		t.Fatalf("status %d classified as %q, want %q", tc.Status, names[action], tc.Action)
	}
	if action != RetryActionRetry {
		return
	}
	capDelay := time.Duration(tc.CapMS) * time.Millisecond
	var header *time.Duration
	if delay, ok := ParseRetryAfter(tc.Header, capDelay, time.Time{}); ok {
		header = &delay
	}
	if (header != nil) != (tc.Header != "") {
		t.Fatal("incorrect Retry-After presence")
	}
	for _, attempt := range []uint32{0, 1, 2, 4, 6, 10} {
		ceiling := min(int64(100)<<attempt, tc.CapMS)
		lo, hi := (ceiling+1)/2, ceiling
		if tc.Header != "" {
			lo, hi = tc.MinMS, tc.MaxMS
		}
		for _, jitter := range []byte{0, 128, 255} {
			got := ComputeBackoff(attempt, 100*time.Millisecond, capDelay, header, jitter)
			if got < time.Duration(lo)*time.Millisecond || got > time.Duration(hi)*time.Millisecond {
				t.Fatalf("attempt %d jitter %d: %v outside [%d,%d] ms", attempt, jitter, got, lo, hi)
			}
		}
	}
}

func TestRetryTimingEdges(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for input, want := range map[string]time.Duration{
		" 0\t":                          0,
		"123456789012345678901":         5 * time.Second,
		"Wed, 31 Dec 2025 23:59:59 GMT": 0,
		"Thu, 01 Jan 2026 00:00:02 UTC": 2 * time.Second,
		"Thu, 01 Jan 2026 00:00:10 GMT": 5 * time.Second,
	} {
		if got, ok := ParseRetryAfter(input, 5*time.Second, now); !ok || got != want {
			t.Errorf("ParseRetryAfter(%q) = %v, %t, want %v", input, got, ok, want)
		}
	}
	for _, input := range []string{"", "-1", "+1", "1.0", "1 2", "9999999999999999999999x"} {
		if _, ok := ParseRetryAfter(input, time.Second, now); ok {
			t.Errorf("accepted malformed Retry-After %q", input)
		}
	}
	for _, attempt := range []uint32{63, math.MaxUint32} {
		if got := ComputeBackoff(attempt, 1, math.MaxInt64, nil, 255); got != math.MaxInt64 {
			t.Errorf("saturated backoff = %v", got)
		}
	}
	for jitter, want := range map[byte]int{0: 51, 128: 76, 255: 101} {
		if got := ComputeBackoff(0, 101*time.Millisecond, time.Second, nil, jitter); got != time.Duration(want)*time.Millisecond {
			t.Errorf("jitter %d: got %v, want %d ms", jitter, got, want)
		}
	}
	for after, want := range map[time.Duration]time.Duration{
		-time.Second:    0,
		0:               0,
		3 * time.Second: 3 * time.Second,
		time.Minute:     10 * time.Second,
	} {
		if got := ComputeBackoff(6, 100*time.Millisecond, 10*time.Second, &after, 255); got != want {
			t.Errorf("attempt 6 with Retry-After %v: got %v, want %v", after, got, want)
		}
	}
}
