package traceloom

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	testTraceID   = "4bf92f3577b34da6a3ce929d0e0e4736"
	testSpanID    = "00f067aa0ba902b7"
	testWait      = 5 * time.Second
	testHyphenKey = "Ab_01ab01ab01ab01ab.Z-Z-Z-Z-Z-Z-Z-Z-Z-Z-"
)

func testKey() string {
	return "tlk_" + strings.Repeat("ab", 8) + "." + strings.Repeat("Z", 40) + "_-A"
}

func testConfig(endpoint string) Config {
	return Config{
		Endpoint:                  endpoint,
		AllowInsecureHTTPLoopback: true,
		IngestKey:                 testKey(),
		Service:                   "test",
		BaseBackoff:               time.Millisecond,
		MaxBackoff:                2 * time.Second,
	}
}

type request struct {
	path string
	body string
	at   time.Time
}

type collector struct {
	mu       sync.Mutex
	requests []request
}

func (s *collector) received(t *testing.T, count int) []request {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) != count {
		t.Fatalf("got %d requests, want %d", len(s.requests), count)
	}
	return append([]request(nil), s.requests...)
}

type respondFunc func(http.ResponseWriter, *http.Request, int)

func startClient(t *testing.T, respond respondFunc, configure func(*Config)) (*Client, *collector) {
	t.Helper()
	s := new(collector)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "Bearer "+testKey() || r.Header.Get("Content-Encoding") != "" {
			t.Error("invalid ingest method or headers")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || !json.Valid(body) || strings.Contains(string(body), testKey()) {
			t.Error("invalid or unredacted ingest body")
		}
		s.mu.Lock()
		s.requests = append(s.requests, request{r.URL.RequestURI(), string(body), time.Now()})
		n := len(s.requests)
		s.mu.Unlock()
		if respond != nil {
			respond(w, r, n)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(server.Close)
	cfg := testConfig(server.URL)
	if configure != nil {
		configure(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { drain(t, c) })
	return c, s
}

func drain(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	if err := c.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func decodeEnvelope(t *testing.T, req request) Envelope {
	t.Helper()
	var env Envelope
	if req.path != "/v1/ingest/envelope" || json.Unmarshal([]byte(req.body), &env) != nil ||
		env.Schema != "traceloom-envelope/v1" || env.Service != "test" || env.EventID == "" || env.TimestampNS == 0 {
		t.Fatal("invalid envelope framing or missing required field")
	}
	return env
}

// Use with a client that has no exporter so the snapshot is inspected before delivery.
func queuedEnvelope(t *testing.T, c *Client) (Envelope, string) {
	t.Helper()
	select {
	case item := <-c.queue:
		return decodeEnvelope(t, request{path: item.path, body: item.body}), item.body
	default:
		t.Fatal("missing queued envelope")
		return Envelope{}, ""
	}
}

func TestStableRetry(t *testing.T) {
	checkStableRetry(t, 2, true)
}

func checkStableRetry(t *testing.T, attempts int, identical bool) {
	t.Helper()
	c, s := startClient(t, func(w http.ResponseWriter, _ *http.Request, n int) {
		if n < attempts {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(202)
		io.WriteString(w, `{"deduplicated":true}`)
	}, nil)
	id := c.CaptureError("Unavailable", "key="+testKey())
	drain(t, c)
	requests := s.received(t, attempts)
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatal("missing random event ID")
	}
	for _, req := range requests {
		env := decodeEnvelope(t, req)
		if (env.EventID == id && req.body == requests[0].body) != identical ||
			env.Message != "key=[REDACTED]" || env.Level != "error" {
			t.Fatal("retry did not preserve the scrubbed envelope and capture ID")
		}
	}
	if stats := c.Stats(); stats != (Stats{Enqueued: 1, Sent: 1, Deduplicated: 1}) {
		t.Fatalf("unexpected retry stats %+v", stats)
	}
}

func TestRetryAfterDelay(t *testing.T) {
	c, s := startClient(t, func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(202)
	}, nil)
	c.CaptureError("Throttled", "retry later")
	drain(t, c)
	got := s.received(t, 2)
	if got[1].at.Sub(got[0].at) < time.Second || got[0].body != got[1].body || c.Stats().Sent != 1 {
		t.Fatal("Retry-After delay or payload stability violated")
	}
}

func TestTransportOutcomes(t *testing.T) {
	for _, tc := range []struct {
		status   int
		requests int
		want     Stats
	}{
		{400, 1, Stats{Enqueued: 1, DroppedPermanent4xx: 1}},
		{503, 4, Stats{Enqueued: 1, DroppedTransportFailed: 1}},
		{307, 4, Stats{Enqueued: 1, DroppedTransportFailed: 1}},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			c, s := startClient(t, func(w http.ResponseWriter, r *http.Request, _ int) {
				if r.URL.Path != "/v1/ingest/envelope" {
					t.Error("followed redirect")
					w.WriteHeader(400)
					return
				}
				if tc.status == 307 {
					w.Header().Set("Location", "/redirect")
				}
				w.WriteHeader(tc.status)
			}, nil)
			c.CaptureError("Delivery", "test")
			drain(t, c)
			s.received(t, tc.requests)
			if stats := c.Stats(); stats != tc.want {
				t.Fatalf("got %+v, want %+v", stats, tc.want)
			}
		})
	}
}

func checkOverflow(t *testing.T, tc ringCase) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	c, s := startClient(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(202)
	}, func(cfg *Config) { cfg.QueueCapacity = tc.Capacity })
	c.CaptureError("Gate", "in flight")
	select {
	case <-entered:
	case <-time.After(testWait):
		t.Fatal("exporter did not start")
	}
	done := make(chan bool, 1)
	go func() {
		correct := true
		for i := range tc.EnqueueCount {
			ok := c.CaptureEnvelope(Envelope{EventID: "queue-" + strconv.Itoa(i)})
			if ok != (i < tc.Queued) {
				correct = false
			}
		}
		done <- correct
	}()
	select {
	case ok := <-done:
		if !ok || c.Stats().DroppedQueueFull != tc.Dropped {
			t.Fatalf("incorrect queue admission %+v", c.Stats())
		}
	case <-time.After(time.Second):
		t.Fatal("capture blocked on full queue")
	}
	unblock()
	drain(t, c)
	requests := s.received(t, 1+tc.Queued)
	for i, req := range requests[1:] {
		if decodeEnvelope(t, req).EventID != "queue-"+strconv.Itoa(i) {
			t.Fatal("overflow did not preserve FIFO order")
		}
	}
	if c.Stats().Sent != uint64(1+tc.Queued) {
		t.Fatal("queued items were lost during drain")
	}
}

func observeRepanic(c *Client, trigger func()) (got any) {
	defer func() { got = recover() }()
	defer RecoverAndRepanic(c)
	trigger()
	return nil
}

type blockingPanic struct {
	called atomic.Bool
	block  chan struct{}
}

func (p *blockingPanic) String() string {
	p.called.Store(true)
	<-p.block
	return "unexpected formatter call"
}

func (p *blockingPanic) Error() string { return p.String() }

func TestRecoverySkipsBlockingMethods(t *testing.T) {
	for _, joined := range []bool{false, true} {
		t.Run("joined="+strconv.FormatBool(joined), func(t *testing.T) {
			c, s := startClient(t, nil, nil)
			p := &blockingPanic{block: make(chan struct{})}
			defer close(p.block)
			var value error = p
			want := "panic(*traceloom.blockingPanic)"
			if joined {
				value = errors.Join(p, errors.New("other"))
				want = "panic(*errors.joinError)"
			}
			result := make(chan any, 1)
			go func() { result <- observeRepanic(c, func() { panic(value) }) }()
			select {
			case got := <-result:
				if got != value || p.called.Load() {
					t.Fatal("recovery replaced the panic or called application code")
				}
			case <-time.After(time.Second):
				t.Fatalf("recovery blocked, formatter called=%t", p.called.Load())
			}
			drain(t, c)
			if env := decodeEnvelope(t, s.received(t, 1)[0]); env.Message != want || env.Level != "fatal" {
				t.Fatal("missing panic type or fatal level")
			}
		})
	}
}

func TestPanicMessagePrimitives(t *testing.T) {
	type namedInt int
	for _, tc := range []struct {
		value any
		want  string
	}{
		{[]byte(strings.Repeat("a", 2049)), strings.Repeat("a", 2048)},
		{true, "true"}, {int(-1), "-1"}, {int8(-8), "-8"}, {int16(-16), "-16"},
		{int32(-32), "-32"}, {int64(-64), "-64"}, {uint(1), "1"}, {uint8(8), "8"},
		{uint16(16), "16"}, {uint32(32), "32"}, {uint64(64), "64"}, {uintptr(42), "42"},
		{float32(1.2), "1.2"}, {float64(-1.25), "-1.25"}, {namedInt(0), "panic(traceloom.namedInt)"},
	} {
		if got := panicMessage(tc.value); got != tc.want {
			t.Errorf("panic message for %T did not match", tc.value)
		}
	}
}

func TestRecoverAndRepanic(t *testing.T) {
	if got := observeRepanic(nil, func() { panic("nil client") }); got != "nil client" {
		t.Fatal("nil client swallowed or replaced the panic")
	}
	c, s := startClient(t, nil, nil)
	err := errors.New("simple error")
	if got := observeRepanic(c, func() { panic(err) }); got != err {
		t.Fatal("original error did not propagate")
	}
	drain(t, c)
	if env := decodeEnvelope(t, s.received(t, 1)[0]); env.Message != "simple error" {
		t.Fatal("lost standard error message")
	}
	checkPanic(t, false, 0)
}

func TestRuntimePanicRecovery(t *testing.T) {
	for name, trigger := range map[string]func(){
		"bounds":      func() { var values []int; _ = values[1] },
		"nil pointer": func() { var ptr *int; _ = *ptr },
		"nil panic":   func() { panic(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			c, s := startClient(t, nil, nil)
			got, ok := observeRepanic(c, trigger).(runtime.Error)
			if !ok {
				t.Fatal("runtime panic did not propagate")
			}
			drain(t, c)
			env := decodeEnvelope(t, s.received(t, 1)[0])
			if env.Message == "" || env.Message != got.Error() || env.Level != "fatal" {
				t.Fatal("lost runtime error details")
			}
		})
	}
}

func TestConcurrentRecovery(t *testing.T) {
	c, s := startClient(t, nil, nil)
	const count = 16
	start := make(chan struct{})
	results := make(chan bool, count)
	want := make(map[string]bool)
	for i := range count {
		value := "panic-" + strconv.Itoa(i)
		want[value] = true
		go func() {
			<-start
			results <- observeRepanic(c, func() { panic(value) }) == value
		}()
	}
	close(start)
	deadline := time.After(testWait)
	for range count {
		select {
		case ok := <-results:
			if !ok {
				t.Fatal("original panic did not propagate")
			}
		case <-deadline:
			t.Fatal("concurrent recovery blocked")
		}
	}
	drain(t, c)
	for _, req := range s.received(t, count) {
		env := decodeEnvelope(t, req)
		if env.ErrorType != "Panic" || !want[env.Message] {
			t.Fatal("lost or duplicated concurrent panic")
		}
		delete(want, env.Message)
	}
	if stats := c.Stats(); stats != (Stats{Enqueued: count, Sent: count}) {
		t.Fatalf("unexpected concurrent panic stats %+v", stats)
	}
}

func checkPanic(t *testing.T, reentrant bool, drops uint64) {
	t.Helper()
	tr := new(hookTransport)
	c, s := startClient(t, nil, func(cfg *Config) {
		cfg.HTTPClient = &http.Client{Transport: tr}
	})
	tr.hook = func(*http.Request) {
		if reentrant {
			CaptureRecovered(c, "nested transport panic")
		}
	}
	value := "panic " + testKey()
	if got := observeRepanic(c, func() { panic(value) }); got != value {
		t.Fatal("original panic did not propagate")
	}
	drain(t, c)
	env := decodeEnvelope(t, s.received(t, 1)[0])
	if env.ErrorType != "Panic" || env.Level != "fatal" || env.Message != "panic [REDACTED]" ||
		len(env.Frames) == 0 || env.Frames[0].Function == "" || env.Frames[0].Line == 0 {
		t.Fatal("missing panic details or stack")
	}
	if stats := c.Stats(); stats != (Stats{Enqueued: 1, Sent: 1, DroppedReentrant: drops}) {
		t.Fatalf("unexpected panic stats %+v", stats)
	}
}

func TestConfig(t *testing.T) {
	cfg := Config{Endpoint: "https://collector.test", Service: "test", IngestKey: testKey()}
	defaults := cfg
	if err := defaults.validate(); err != nil || defaults.QueueCapacity != 1024 || defaults.MaxRetries != 3 ||
		defaults.BaseBackoff != 100*time.Millisecond || defaults.MaxBackoff != 30*time.Second ||
		defaults.RequestTimeout != 5*time.Second {
		t.Fatal("incorrect defaults")
	}
	client := defaults.httpClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.DialContext == nil || client.Timeout != defaults.RequestTimeout ||
		client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unsafe HTTP defaults")
	}

	reject := func(bad Config) {
		t.Helper()
		c, err := New(bad)
		if err == nil {
			drain(t, c)
			t.Fatal("accepted invalid configuration")
		}
		if strings.Contains(err.Error(), testKey()) {
			t.Fatal("config error disclosed key")
		}
	}
	for _, endpoint := range []string{
		"http://example.test", "http://127.0.0.2", "http://[::ffff:127.0.0.1]",
		"http://[localhost]", "http://[127.0.0.1]", "http://localhost:", "http://localhost:65536",
		"http://localhost.example.test", "http://localhost.", "http://localho\u017ft", "ftp://localhost",
		"https://user:pass@collector.test", "https://@collector.test", "https://collector.test?",
		"https://collector.test?q=1", "https://collector.test#", "https://collector.test/#x", "https:///path",
	} {
		reject(testConfig(endpoint))
	}
	for _, endpoint := range []string{"http://127.0.0.1", "http://[::1]", "http://localhost", "http://LOCALHOST:9115"} {
		local := testConfig(endpoint)
		local.AllowInsecureHTTPLoopback = false
		reject(local)
		local.AllowInsecureHTTPLoopback = true
		c, err := New(local)
		if err != nil {
			t.Fatal(err)
		}
		drain(t, c)
	}
	for _, key := range []string{"", "bad", testKey()[1:], testKey() + "=", strings.ToUpper(testKey()),
		testKey()[:20] + "-" + testKey()[21:], testKey()[:63] + "+", testKey()[:63] + "B"} {
		bad := cfg
		bad.IngestKey = key
		reject(bad)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Service = " " },
		func(c *Config) { c.QueueCapacity = -1 },
		func(c *Config) { c.QueueCapacity = 16385 },
		func(c *Config) { c.MaxRetries = -1 },
		func(c *Config) { c.BaseBackoff = -1 },
		func(c *Config) { c.MaxBackoff = -1 },
		func(c *Config) { c.RequestTimeout = -1 },
	} {
		bad := cfg
		change(&bad)
		reject(bad)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	drain(t, c)
	for _, value := range []any{cfg, &cfg, c} {
		out := fmt.Sprintf("%v %+v %#v", value, value, value)
		if strings.Contains(out, cfg.IngestKey) || strings.Count(out, "[REDACTED]") != 3 {
			t.Fatal("formatting failed to mask ingest key")
		}
	}
}

func TestNativePayloads(t *testing.T) {
	c, s := startClient(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		w.WriteHeader(202)
		io.WriteString(w, `{"accepted":1,"deduplicated":2}`)
	}, nil)
	const private = "do-not-emit"
	syntheticHomePath := "/ho" + "me/owner/app.go"
	env := Envelope{
		EventID:     "evt.001",
		ErrorType:   "A\nB",
		Message:     "\x1b[31mfail\x1b[0m\u202e Bearer shorttok mail@example.test https://user:pass@db.test/a",
		TraceID:     testTraceID,
		SpanID:      testSpanID,
		ReleaseSHA:  "abcdef",
		Problem:     &ProblemDetails{"about:blank", private, 500, private, "TEST_ERROR", testTraceID, "req-1"},
		Frames:      []Frame{{Path: syntheticHomePath, Function: "read", Line: 8, Col: 12, InApp: true}},
		Breadcrumbs: []Breadcrumb{{TimestampNS: 1, Category: "db", Message: testKey(), Level: "info"}},
		Tags: map[string]string{
			"X-API-Key": private, "http.authorization": private, "Private_Key": private,
			"cookie": private, "password": private, "token": private, "site": "test",
		},
		FingerprintHint: []string{testKey()},
		DebugMeta:       map[string]string{"secret": private, "build_id": "abc"},
	}
	span := SpanRecord{
		TraceID:      testTraceID,
		SpanID:       testSpanID,
		ParentSpanID: "1122334455667788",
		Name:         "fetch",
		Status:       "ok",
		StartNS:      1,
		EndNS:        2,
		Attributes:   map[string]string{"token": private, "note": testKey()},
	}
	batch := SpanBatch{Spans: []SpanRecord{span, span, span}}
	if !c.CaptureEnvelope(env) || !c.CaptureSpans(batch) {
		t.Fatal("valid payload refused")
	}
	if env.Problem.Title != private || env.Tags["password"] != private || env.FingerprintHint[0] != testKey() ||
		env.Frames[0].Path != syntheticHomePath || batch.Spans[0].Attributes["token"] != private {
		t.Fatal("capture mutated caller data")
	}
	env.Tags["site"] = private
	batch.Spans[0].Name = private
	drain(t, c)
	got := s.received(t, 2)
	for _, req := range got {
		if strings.Contains(req.body, private) {
			t.Fatal("private data reached collector")
		}
	}
	e := decodeEnvelope(t, got[0])
	if e.EventID != "evt.001" || e.ErrorType != "A B" || e.ReleaseSHA != "abcdef" ||
		e.Message != "fail Bearer [REDACTED] [REDACTED] https://[REDACTED]@db.test/a" ||
		e.TraceID != testTraceID || e.SpanID != testSpanID || e.Problem == nil ||
		e.Problem.Title != "Internal Server Error" || e.Problem.RequestID != "req-1" ||
		e.Tags["site"] != "test" || e.Tags["password"] != redacted || e.DebugMeta["secret"] != redacted ||
		len(e.Frames) != 1 || e.Frames[0].Path != "<HOME>/app.go" || e.Frames[0].Col != 12 ||
		len(e.Breadcrumbs) != 1 || e.Breadcrumbs[0].Message != redacted ||
		len(e.FingerprintHint) != 1 || e.FingerprintHint[0] != redacted {
		t.Fatal("envelope fields or redaction mismatch")
	}
	var spans SpanBatch
	if got[1].path != "/v1/ingest/spans" || json.Unmarshal([]byte(got[1].body), &spans) != nil ||
		spans.Schema != "traceloom-spans/v1" || spans.Service != "test" || len(spans.Spans) != 3 ||
		spans.Spans[0].Name != "fetch" || spans.Spans[0].Attributes["note"] != redacted ||
		spans.Spans[0].ParentSpanID != span.ParentSpanID || c.Stats().Deduplicated != 2 {
		t.Fatal("span fields, receipt or redaction mismatch")
	}
}

func TestNativeSanitizationBeforeDelivery(t *testing.T) {
	// CONF-003 s011 and CONF-004 err001, via the native API without a SafeError.
	const url = "https://alice:CANARY_PASS@db.example.test:5432/app?token=CANARY_TOK&ok=1&api_key=CANARY_KEY#frag"
	c := &Client{service: "test", queue: make(chan queuedItem, 1)}
	if !c.CaptureEnvelope(Envelope{
		EventID: "native-redaction",
		Message: "connect " + url + "\nauth Bea" + "rer secret_tok_1234567890 user ops@example.test " +
			"url https://admin:pw@db.example.test/q?token=xyz " +
			"key abc_0123456789abcdef.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcde " +
			"hyph " + testHyphenKey + " \x1b[31mred\x1b[0m\u202e",
		Tags: map[string]string{
			"OBS_KEY": "hidden_obs", "password": "hidden_password", "authorization": "hidden_auth",
			"x-api-key": "hidden_api", "region": "eu-west-1",
		},
		Frames: []Frame{
			{Path: "/ho" + "me/owner/app.go", Line: 3, InApp: true},
			{Path: "C:\\Us" + "ers\\owner\\src\\main.go", Function: testHyphenKey},
		},
		Breadcrumbs:     []Breadcrumb{{Level: "info", Message: "first\n" + url}},
		FingerprintHint: []string{"  ", testHyphenKey},
	}) {
		t.Fatal("native capture refused")
	}
	env, body := queuedEnvelope(t, c)
	for _, forbidden := range []string{
		"alice:", "CANARY_PASS", "CANARY_TOK", "CANARY_KEY", "secret_tok_1234567890",
		"ops@example.test", "admin:pw", "xyz", "0123456789abcdef", "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"01ab01ab01ab01ab", "Z-Z-Z-Z-Z-Z-Z-Z-Z-Z-", "hidden_", "owner",
		"\x1b", "\u202e", "\\u001b", "\\u202e",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatal("sensitive text or formatting reached the queue")
		}
	}
	const safeURL = "https://[REDACTED]@db.example.test:5432/app?token=[REDACTED]&ok=1&api_key=[REDACTED]#frag"
	if env.Message != "connect "+safeURL+"\nauth Bearer [REDACTED] user [REDACTED] "+
		"url https://[REDACTED]@db.example.test/q?token=[REDACTED] key [REDACTED] hyph [REDACTED] red" ||
		env.Tags["OBS_KEY"] != redacted || env.Tags["region"] != "eu-west-1" ||
		len(env.FingerprintHint) != 1 || env.FingerprintHint[0] != redacted ||
		len(env.Frames) != 2 || env.Frames[0].Path != "<HOME>/app.go" || env.Frames[0].Line != 3 ||
		!env.Frames[0].InApp || env.Frames[1].Path != "<HOME>/src/main.go" || env.Frames[1].Function != redacted ||
		len(env.Breadcrumbs) != 1 || env.Breadcrumbs[0].Message != "first\n"+safeURL {
		t.Fatal("queued message, tags, frames or breadcrumbs did not match the reporting profile")
	}
}

func TestNativeHomePathsBeforeDelivery(t *testing.T) {
	// CONF-004 err003, including paths embedded in native text.
	const mac = "/" + "Users/devuser/src/app/main.rs"
	const linux = "/ho" + "me/alice/x"
	const windows = `c:\uSe` + `Rs\bob\src\main.go`
	const message = "open  (" + mac + ":42), " + linux + "!\nretry " + windows + ". home=/Us\x1b[0mers/devuser."
	const want = "open  (<HOME>/src/app/main.rs:42), <HOME>/x!\nretry <HOME>/src/main.go. home=<HOME>."
	c := &Client{service: "test", queue: make(chan queuedItem, 1)}
	if !c.CaptureEnvelope(Envelope{
		Message:     message,
		Breadcrumbs: []Breadcrumb{{Level: "info", Message: message}},
		Tags:        map[string]string{"source": "at " + windows},
		Frames:      []Frame{{Module: "in " + linux, Function: "read " + mac, Path: windows}},
	}) {
		t.Fatal("native capture refused")
	}
	env, body := queuedEnvelope(t, c)
	for _, user := range []string{"devuser", "alice", "bob"} {
		if strings.Contains(body, user) {
			t.Fatal("home directory username reached the queue")
		}
	}
	if env.Message != want || len(env.Breadcrumbs) != 1 || env.Breadcrumbs[0].Message != want ||
		env.Tags["source"] != "at <HOME>/src/main.go" || len(env.Frames) != 1 ||
		env.Frames[0].Module != "in <HOME>/x" || env.Frames[0].Function != "read <HOME>/src/app/main.rs" ||
		env.Frames[0].Path != "<HOME>/src/main.go" {
		t.Fatal("queued home paths or surrounding text changed unexpectedly")
	}
}

func TestCaptureBounds(t *testing.T) {
	c, s := startClient(t, nil, nil)
	keys := make(map[string]string)
	for i := range 17 {
		keys[strconv.Itoa(i)] = "x"
	}
	exact := strings.Repeat("\"", 2044)
	for _, env := range []Envelope{
		{Message: strings.Repeat("x", 256<<10+1)},
		{EventID: testKey()}, {EventID: "bad ID"}, {Schema: "v2"}, {Level: "unknown"},
		{TraceID: strings.Repeat("0", 32)}, {SpanID: "abc"},
		{Frames: make([]Frame, 65)}, {Breadcrumbs: make([]Breadcrumb, 33)},
		{DebugMeta: keys}, {DebugMeta: map[string]string{"k": exact + "x"}},
		{DebugMeta: map[string]string{"password": "a", "k": strings.Repeat("z", 4070)}},
		{DebugMeta: map[string]string{"a": "x", "a\u202e": "y"}},
	} {
		if c.CaptureEnvelope(env) {
			t.Fatal("invalid envelope accepted")
		}
	}
	span := SpanRecord{TraceID: testTraceID, SpanID: testSpanID, Name: "test"}
	for _, mutate := range []func(*SpanRecord){
		func(s *SpanRecord) { s.Name = strings.Repeat("x", 512<<10+1) },
		func(s *SpanRecord) { s.ParentSpanID = "bad" },
		func(s *SpanRecord) { s.StartNS = 1 },
	} {
		invalid := span
		mutate(&invalid)
		if c.CaptureSpans(SpanBatch{Spans: []SpanRecord{invalid}}) {
			t.Fatal("invalid span accepted")
		}
	}
	if c.CaptureSpans(SpanBatch{}) || c.CaptureSpans(SpanBatch{Spans: make([]SpanRecord, 129)}) {
		t.Fatal("invalid batch size accepted")
	}
	if !c.CaptureEnvelope(Envelope{DebugMeta: map[string]string{"k": exact}, Message: strings.Repeat("€", 1000)}) {
		t.Fatal("exact 4096-byte metadata refused")
	}
	drain(t, c)
	env := decodeEnvelope(t, s.received(t, 1)[0])
	const suffix = "...[TRUNCATED]"
	want := strings.Repeat("€", (messageLimit-len(suffix))/len("€")) + suffix
	if !utf8.ValidString(env.Message) || env.Message != want || env.DebugMeta["k"] != exact {
		t.Fatal("UTF-8 truncation or metadata limit mismatch")
	}
}

func TestSlogHandler(t *testing.T) {
	c, s := startClient(t, nil, nil)
	var out strings.Builder
	next := slog.NewTextHandler(&out, nil)
	logger := slog.New(NewSlogHandler(c, next, nil)).With("site", "test", "trace_id", testTraceID).WithGroup("db")
	logger.Info("connected")
	logger.Warn("slow")
	logger.Error("failed Bearer shorttok", "span_id", testSpanID, "error_type", "QueryError",
		"password", "hidden", slog.Group("query", "count", 2))
	for _, text := range []string{"connected", "slow", "failed Bearer shorttok", "site=test", "db.query.count=2"} {
		if !strings.Contains(out.String(), text) {
			t.Fatalf("downstream log missing %q", text)
		}
	}
	warnings := slog.New(NewSlogHandler(c, nil, &SlogHandlerOptions{MinLevel: slog.LevelWarn}))
	warnings.Info("ignored")
	warnings.Warn("captured")
	drain(t, c)
	requests := s.received(t, 2)
	env := decodeEnvelope(t, requests[0])
	if env.Level != "error" || env.Message != "failed Bearer [REDACTED]" ||
		env.ErrorType != "QueryError" || env.TraceID != testTraceID || env.SpanID != testSpanID ||
		env.Tags["site"] != "test" || env.Tags["db.query.count"] != "2" || env.Tags["db.password"] != redacted ||
		len(env.Frames) != 1 || !strings.HasSuffix(env.Frames[0].Path, "client_test.go") ||
		env.Frames[0].Function == "" || env.Frames[0].Line == 0 {
		t.Fatal("incorrect log metadata, tags or source")
	}
	if env := decodeEnvelope(t, requests[1]); env.Level != "warn" || env.Message != "captured" {
		t.Fatal("custom capture threshold ignored")
	}
}

func TestSlogIndependentThresholds(t *testing.T) {
	c, s := startClient(t, nil, nil)
	var out strings.Builder
	logger := func(capture, downstream slog.Level) *slog.Logger {
		next := slog.NewTextHandler(&out, &slog.HandlerOptions{Level: downstream})
		return slog.New(NewSlogHandler(c, next, &SlogHandlerOptions{MinLevel: capture}))
	}
	logger(slog.LevelWarn, slog.LevelError).Warn("capture only")
	logger(slog.LevelError, slog.LevelInfo).Info("forward only")
	drain(t, c)
	env := decodeEnvelope(t, s.received(t, 1)[0])
	if env.Message != "capture only" || env.Level != "warn" ||
		strings.Contains(out.String(), "capture only") || !strings.Contains(out.String(), "forward only") {
		t.Fatal("capture and downstream thresholds interfered")
	}
}

func TestSlogChainedClients(t *testing.T) {
	a, first := startClient(t, nil, nil)
	b, second := startClient(t, nil, nil)
	var out strings.Builder
	text := slog.NewTextHandler(&out, nil)
	logger := slog.New(NewSlogHandler(a, NewSlogHandler(b, text, nil), nil))

	logger.Info("below")
	if a.Stats() != (Stats{}) || b.Stats() != (Stats{}) || strings.Count(out.String(), "msg=below") != 1 {
		t.Fatalf("unexpected INFO result: A=%+v B=%+v log=%q", a.Stats(), b.Stats(), out.String())
	}
	logger.Error("chained")
	drain(t, a)
	drain(t, b)
	want := Stats{Enqueued: 1, Sent: 1}
	if a.Stats() != want || b.Stats() != want || strings.Count(out.String(), "msg=chained") != 1 {
		t.Fatalf("unexpected ERROR result: A=%+v B=%+v log=%q", a.Stats(), b.Stats(), out.String())
	}
	for _, sink := range []*collector{first, second} {
		env := decodeEnvelope(t, sink.received(t, 1)[0])
		if env.Message != "chained" || env.Level != "error" {
			t.Fatal("chained client captured the wrong record")
		}
	}
}

type recursiveHandler struct {
	slog.Handler
	outer slog.Handler
	calls int
}

func (h *recursiveHandler) Handle(ctx context.Context, r slog.Record) error {
	h.calls++
	if h.calls == 1 {
		return h.outer.Handle(ctx, r)
	}
	return errors.New("downstream cycle")
}

func TestSlogReentrant(t *testing.T) {
	c, s := startClient(t, nil, nil)
	next := &recursiveHandler{Handler: slog.NewTextHandler(io.Discard, nil)}
	next.outer = NewSlogHandler(c, next, nil)
	slog.New(next.outer).Error("outer")
	drain(t, c)
	s.received(t, 1)
	if next.calls != 1 || c.Stats().DroppedReentrant != 1 {
		t.Fatal("recursive logging did not stop at the capture guard")
	}
}

func TestSlogExporterForwards(t *testing.T) {
	c, s := startClient(t, nil, nil)
	var out strings.Builder
	logger := slog.New(NewSlogHandler(c, slog.NewTextHandler(&out, nil), nil))
	ctx := context.WithValue(context.Background(), captureKey{c}, true)
	logger.InfoContext(ctx, "below threshold")
	if !strings.Contains(out.String(), "below threshold") || c.Stats().DroppedReentrant != 0 {
		t.Fatal("exporter suppressed a downstream info log or counted a drop")
	}
	logger.ErrorContext(ctx, "export error")
	drain(t, c)
	s.received(t, 0)
	if !strings.Contains(out.String(), "export error") || c.Stats().DroppedReentrant != 1 {
		t.Fatal("exporter error must reach only the downstream handler")
	}
}

type loggingValue struct{}

func (v loggingValue) LogValue() slog.Value {
	slog.Error("nested", "value", v)
	return slog.StringValue("resolved")
}

func TestSlogRecursiveLogValuer(t *testing.T) {
	c, s := startClient(t, nil, nil)
	previous := slog.Default()
	defer slog.SetDefault(previous)
	slog.SetDefault(slog.New(NewSlogHandler(c, nil, nil)))
	slog.Error("outer", "value", loggingValue{})
	drain(t, c)
	env := decodeEnvelope(t, s.received(t, 1)[0])
	if env.Message != "outer" || env.Tags["value"] != "resolved" || c.Stats().DroppedReentrant != 1 {
		t.Fatal("recursive LogValuer did not stop at the capture guard")
	}
}

func TestSlogDownstreamResolvesLogValuer(t *testing.T) {
	c, s := startClient(t, nil, nil)
	var out strings.Builder
	previous := slog.Default()
	defer slog.SetDefault(previous)
	slog.SetDefault(slog.New(NewSlogHandler(c, slog.NewTextHandler(&out, nil), nil)))
	slog.Error("outer", "value", loggingValue{})
	drain(t, c)
	s.received(t, 1)
	if strings.Count(out.String(), "msg=outer") != 1 || strings.Count(out.String(), "msg=nested") != 1 {
		t.Fatal("downstream resolution lost a log or forwarded recursively")
	}
}

type downstreamValue func()

func (log downstreamValue) LogValue() slog.Value {
	log()
	return slog.StringValue("resolved")
}

func TestSlogChainedClientsFreshContext(t *testing.T) {
	a, first := startClient(t, nil, nil)
	b, second := startClient(t, nil, nil)
	var out strings.Builder
	text := slog.NewTextHandler(&out, nil)
	previous := slog.Default()
	defer slog.SetDefault(previous)
	slog.SetDefault(slog.New(NewSlogHandler(a, NewSlogHandler(b, text, nil), nil)))

	// Only the text handler resolves this value. Bound recursion even on failure.
	calls := 0
	var value downstreamValue
	value = func() {
		calls++
		if calls == 1 {
			slog.ErrorContext(context.Background(), "nested background", "value", value)
			slog.ErrorContext(context.TODO(), "nested todo", "value", value)
		}
	}
	slog.Info("outer", "value", value)
	drain(t, a)
	drain(t, b)
	first.received(t, 0)
	second.received(t, 0)
	if calls != 1 || !strings.Contains(out.String(), "value=resolved") || strings.Contains(out.String(), "nested") ||
		a.Stats() != (Stats{DroppedReentrant: 2}) || b.Stats() != (Stats{}) {
		t.Fatalf("unexpected callback result: calls=%d A=%+v B=%+v log=%q", calls, a.Stats(), b.Stats(), out.String())
	}
}

func TestSlogDownstreamFreshContext(t *testing.T) {
	type key struct{}
	for name, ctx := range map[string]context.Context{
		"background": context.Background(),
		"todo":       context.TODO(),
		"derived":    context.WithValue(context.Background(), key{}, true),
	} {
		t.Run(name, func(t *testing.T) {
			c, s := startClient(t, nil, nil)
			var out strings.Builder
			logger := slog.New(NewSlogHandler(c, slog.NewTextHandler(&out, nil), nil))
			// Only the downstream handler resolves attributes at INFO.
			logger.Info("outer", "value", downstreamValue(func() {
				logger.InfoContext(ctx, "nested info")
				logger.ErrorContext(ctx, "nested")
			}))
			drain(t, c)
			s.received(t, 0)
			if !strings.Contains(out.String(), "value=resolved") || strings.Contains(out.String(), "nested") ||
				c.Stats().DroppedReentrant != 1 {
				t.Fatal("fresh context bypassed downstream guard")
			}
		})
	}
}

type hookTransport struct {
	hook func(*http.Request)
	once sync.Once
}

func (tr *hookTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.once.Do(func() { tr.hook(r) })
	return http.DefaultTransport.RoundTrip(r)
}

func TestSlogTransportWithoutRequestContext(t *testing.T) {
	tr := new(hookTransport)
	c, s := startClient(t, nil, func(cfg *Config) {
		cfg.HTTPClient = &http.Client{Transport: tr}
	})
	logger := slog.New(NewSlogHandler(c, nil, nil))
	tr.hook = func(*http.Request) { logger.Error("transport error") }
	logger.Error("outer")
	drain(t, c)
	s.received(t, 1)
	if c.Stats().DroppedReentrant != 1 {
		t.Fatal("transport log using a fresh context bypassed the capture guard")
	}
}

func TestSlogChainedExporter(t *testing.T) {
	for _, source := range []string{"fresh", "request"} {
		t.Run(source, func(t *testing.T) {
			a, first := startClient(t, nil, nil)
			tr := new(hookTransport)
			b, second := startClient(t, nil, func(cfg *Config) {
				cfg.HTTPClient = &http.Client{Transport: tr}
			})
			var out strings.Builder
			text := slog.NewTextHandler(&out, nil)
			next := NewSlogHandler(b, text, &SlogHandlerOptions{MinLevel: slog.LevelWarn})
			logger := slog.New(NewSlogHandler(a, next, &SlogHandlerOptions{MinLevel: slog.LevelError}))

			// Run the hook only once and keep both queues open until logging
			// finishes so shutdown cannot mask a recapture.
			logged := make(chan struct{})
			want := []string{"transport fresh", "transport warn"}
			if source == "request" {
				want = []string{"transport req"}
				tr.hook = func(r *http.Request) {
					// No exporter frame is visible in this goroutine.
					go func() {
						logger.ErrorContext(r.Context(), "transport req")
						close(logged)
					}()
				}
			} else {
				tr.hook = func(*http.Request) {
					logger.Error("transport fresh")
					logger.Warn("transport warn")
					close(logged)
				}
			}
			logger.Warn("original")
			select {
			case <-logged:
			case <-time.After(testWait):
				t.Fatal("transport logging did not finish")
			}
			drain(t, b)
			drain(t, a)
			first.received(t, 0)
			if env := decodeEnvelope(t, second.received(t, 1)[0]); env.Message != "original" {
				t.Fatal("exported the wrong record")
			}
			if a.Stats() != (Stats{DroppedReentrant: 1}) ||
				b.Stats() != (Stats{Enqueued: 1, Sent: 1, DroppedReentrant: uint64(len(want))}) {
				t.Fatalf("unexpected exporter stats A=%+v B=%+v", a.Stats(), b.Stats())
			}
			for _, msg := range want {
				if strings.Count(out.String(), msg) != 1 {
					t.Fatalf("expected one downstream %q in %q", msg, out.String())
				}
			}
		})
	}
}

func TestShutdownDeadline(t *testing.T) {
	entered, canceled := make(chan struct{}), make(chan struct{})
	c, s := startClient(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n != 1 {
			t.Error("continued sending after cancellation")
			return
		}
		close(entered)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-time.After(testWait):
			t.Error("request was not canceled")
		}
	}, nil)
	c.CaptureError("First", "in flight")
	c.CaptureError("Second", "pending")
	select {
	case <-entered:
	case <-time.After(testWait):
		t.Fatal("request did not reach server")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected shutdown result %v", err)
	}
	drain(t, c)
	select {
	case <-canceled:
	case <-time.After(testWait):
		t.Fatal("exporter failed to abort in-flight request")
	}
	s.received(t, 1)
	if stats := c.Stats(); stats != (Stats{Enqueued: 2, DroppedTransportFailed: 2}) {
		t.Fatalf("outstanding drops not accounted for %+v", stats)
	}
}

func TestConcurrentCaptureAndShutdown(t *testing.T) {
	c, s := startClient(t, nil, nil)
	c.CaptureError("First", "before shutdown")
	start := make(chan struct{})
	var wg sync.WaitGroup
	var accepted atomic.Uint64
	const writers, count = 8, 32
	for range writers {
		wg.Go(func() {
			<-start
			for range count {
				if c.CaptureEnvelope(Envelope{ErrorType: "Concurrent", Message: "test"}) {
					accepted.Add(1)
				}
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	for range 4 {
		wg.Go(func() {
			<-start
			if err := c.Shutdown(ctx); err != nil {
				t.Errorf("concurrent shutdown: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	before := c.Stats()
	if c.CaptureEnvelope(Envelope{Message: "closed"}) || c.CaptureSpans(SpanBatch{Spans: []SpanRecord{
		{TraceID: testTraceID, SpanID: testSpanID, Name: "closed"},
	}}) {
		t.Fatal("admission still open")
	}
	drain(t, c)
	stats := c.Stats()
	if stats != before || stats.Enqueued != 1+accepted.Load() ||
		stats.Sent != stats.Enqueued || stats.DroppedQueueFull != 0 {
		t.Fatalf("lost admission or drain outcome %+v", stats)
	}
	s.received(t, int(stats.Sent))
}
