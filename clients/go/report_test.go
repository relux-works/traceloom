package traceloom

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	obskit "github.com/relux-works/obs-kit/obs-kit-go"
)

func TestReportConfigDisabled(t *testing.T) {
	for _, cfg := range []*obskit.ReportConfig{nil, {Driver: "noop"}, {Driver: "NOOP", URL: "invalid"}} {
		if out, err := ConfigFromReportConfig(cfg, ""); err != nil || out != nil {
			t.Fatal("disabled reporter produced a configuration or error")
		}
		if client, err := NewFromReportConfig(cfg, ""); err != nil || client != nil {
			t.Fatal("disabled reporter started a client or returned an error")
		}
	}
}

func TestReportConfigRefusals(t *testing.T) {
	key := obskit.NewRedactedString(testKey())
	bad := obskit.NewRedactedString(testKey() + "!")
	for name, change := range map[string]func(*obskit.ReportConfig){
		"driver":     func(c *obskit.ReportConfig) { c.Driver = "other" },
		"missingKey": func(c *obskit.ReportConfig) { c.Key = nil },
		"invalidKey": func(c *obskit.ReportConfig) { c.Key = &bad },
		"noService":  func(c *obskit.ReportConfig) { c.Service = "" },
		"zeroQueue":  func(c *obskit.ReportConfig) { c.QueueCapacity = new(int) },
		"noOptIn":    func(c *obskit.ReportConfig) { c.URL = "http://127.0.0.1" },
		"nonlocal": func(c *obskit.ReportConfig) {
			c.URL, c.AllowInsecureLoopbackHTTP = "http://collector.test", true
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &obskit.ReportConfig{Driver: "traceloom", URL: "https://collector.test", Key: &key, Service: "test"}
			change(cfg)
			if out, err := ConfigFromReportConfig(cfg, ""); err == nil || out != nil || strings.Contains(err.Error(), testKey()) {
				t.Fatal("configuration accepted or key disclosed")
			}
			client, err := NewFromReportConfig(cfg, "")
			if client != nil {
				drain(t, client)
				t.Fatal("invalid configuration started a client")
			}
			if err == nil || strings.Contains(err.Error(), testKey()) {
				t.Fatal("expected a safe configuration error")
			}
		})
	}
}

func TestLoopbackEndpointNormalization(t *testing.T) {
	const want = "http://localhost:9115"
	cfg, err := obskit.ParseReportConfig(map[string]string{
		"OBS_DRIVER": "traceloom", "OBS_URL": "http://LOCALHOST:9115/",
		"OBS_KEY": testKey(), "OBS_ALLOW_INSECURE_LOOPBACK_HTTP": "true",
	})
	if err != nil || cfg == nil || cfg.URL != want {
		t.Fatal("obs-kit failed to normalize the loopback URL")
	}
	out, err := ConfigFromReportConfig(cfg, "test")
	if err != nil || out == nil || out.Endpoint != want {
		t.Fatal("report configuration failed to preserve the loopback origin")
	}
	direct := testConfig("http://LOCALHOST:9115")
	if err := direct.validate(); err != nil || direct.Endpoint != want {
		t.Fatal("native configuration failed to normalize the loopback origin")
	}
	secure := testConfig("HTTPS://Collector.TEST:9443/")
	if err := secure.validate(); err != nil || secure.Endpoint != "https://collector.test:9443" {
		t.Fatal("native configuration failed to normalize the HTTPS origin")
	}
}

func TestNoncanonicalIngestKey(t *testing.T) {
	raw := testKey()[:63] + "B"
	key := obskit.NewRedactedString(raw)
	cfg := &obskit.ReportConfig{Driver: "traceloom", URL: "https://collector.test", Key: &key}
	if out, err := ConfigFromReportConfig(cfg, "test"); err == nil || out != nil || strings.Contains(err.Error(), raw) {
		t.Fatal("report config accepted or disclosed a key with nonzero pad bits")
	}
	c := &Client{service: "test", queue: make(chan queuedItem, 1)}
	if c.CaptureEnvelope(Envelope{EventID: raw}) {
		t.Fatal("key-shaped event ID accepted")
	}
	// Surround the key with token characters so obs-kit's generic token matcher
	// alone cannot account for the redaction.
	if !c.CaptureEnvelope(Envelope{Message: "prefix" + raw + "suffix"}) {
		t.Fatal("message refused")
	}
	if env, _ := queuedEnvelope(t, c); env.Message != "prefix"+redacted+"suffix" {
		t.Fatal("noncanonical key reached the queue")
	}
}

func TestReportConfigQueue(t *testing.T) {
	env := map[string]string{
		"OBS_DRIVER": "traceloom", "OBS_URL": "https://collector.test",
		"OBS_KEY": testKey(), "OBS_RELEASE": "r1",
	}
	for _, capacity := range []int{64, 96} {
		if capacity != 64 {
			env["OBS_QUEUE_CAPACITY"] = strconv.Itoa(capacity)
		}
		cfg, err := obskit.ParseReportConfig(env)
		if err != nil {
			t.Fatal(err)
		}
		out, err := ConfigFromReportConfig(cfg, "fallback")
		if err != nil || out == nil || out.QueueCapacity != capacity || out.Service != "fallback" ||
			out.ReleaseSHA != "r1" || out.Endpoint != env["OBS_URL"] || out.IngestKey != testKey() {
			t.Fatal("incorrect report config translation")
		}
		client, err := NewFromReportConfig(cfg, "fallback")
		if err != nil || client == nil {
			t.Fatal("failed to start reporter")
		}
		drain(t, client)
		if cap(client.queue) != capacity {
			t.Fatalf("queue capacity = %d, want %d", cap(client.queue), capacity)
		}
	}
}

func TestReportConfigKeyFile(t *testing.T) {
	switch runtime.GOOS {
	case "windows", "plan9", "js", "wasip1":
		t.Skip("obs-kit key files require Unix")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env Envelope
		if r.Method != http.MethodPost || r.URL.Path != envelopePath || r.Header.Get("Authorization") != "Bearer "+testKey() ||
			json.NewDecoder(r.Body).Decode(&env) != nil || env.Service != "configured" || env.ReleaseSHA != "r2" {
			t.Error("wrong credentials or service and release defaults on ingest")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(testKey()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := obskit.ParseReportConfig(map[string]string{
		"OBS_DRIVER": "traceloom", "OBS_URL": server.URL, "OBS_KEY_FILE": path,
		"OBS_ALLOW_INSECURE_LOOPBACK_HTTP": "true", "OBS_SERVICE": "configured", "OBS_RELEASE": "r2",
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewFromReportConfig(cfg, "fallback")
	if err != nil || client == nil {
		t.Fatal("failed to start reporter with key file and loopback opt-in")
	}
	accepted := client.TryError(obskit.NewSafeError(obskit.SafeErrorInput{Message: "probe"}))
	drain(t, client)
	if !accepted || client.Stats().Sent != 1 {
		t.Fatal("probe did not reach the collector")
	}
}

func TestReporterErrorWire(t *testing.T) {
	client, sink := startClient(t, nil, nil)
	var r obskit.Reporter = client
	line, col := uint32(7), uint32(3)
	const private = "withhold-this-value"
	token := strings.Repeat("aB", 12)
	event := obskit.NewSafeError(obskit.SafeErrorInput{
		Code: "CHECK_FAILED", Severity: obskit.SeverityWarn, TimestampNS: 123,
		Message: "failed user@example.test " + "Bearer " + token + " " + testKey(),
		TraceID: testTraceID, SpanID: testSpanID, RequestID: "req-1",
		Problem: &obskit.ProblemDetails{
			Type: "/problems/input", Title: "Invalid input", Status: 422, Detail: "Missing item",
			Code: "MISSING_ITEM", TraceID: "11223344556677889900aabbccddeeff", RequestID: "req-2",
			FieldErrors: []obskit.FieldError{{Field: "item", Code: "REQUIRED", Message: private}},
		},
		Frames: []obskit.SafeFrame{
			obskit.NewSafeFrame("app", "read", "/ho"+"me/owner/main.go", &line, &col, true),
			obskit.NewSafeFrame("lib", "load", "lib.go", nil, nil, false),
		},
		Tags: map[string]string{"region": "east", "email": private}, FingerprintHint: []string{"check", "item"},
	})
	// Exercise the adapter's own redaction even when callers populate exported fields.
	for _, key := range []string{"OBS_KEY", "OBS_KEY_FILE", "ingestKey"} {
		event.Tags[key] = private
	}
	if !r.TryError(event) {
		t.Fatal("error refused")
	}
	if _, exists := event.Tags["request_id"]; exists || event.Tags["OBS_KEY"] != private {
		t.Fatal("reporting changed caller tags")
	}
	event.Tags["region"] = private
	event.FingerprintHint[0] = private
	drain(t, client)
	req := sink.received(t, 1)[0]
	for _, value := range []string{private, token, "user@example.test", "owner", "field_errors"} {
		if strings.Contains(req.body, value) {
			t.Fatal("private or unsupported field reached the collector")
		}
	}
	env := decodeEnvelope(t, req)
	if env.ErrorType != "CHECK_FAILED" || env.Level != "warn" || env.TimestampNS != 123 ||
		env.Message != "failed [REDACTED] Bearer [REDACTED] [REDACTED]" ||
		env.TraceID != testTraceID || env.SpanID != testSpanID || !slices.Equal(env.FingerprintHint, []string{"check", "item"}) {
		t.Fatal("error mapping or text redaction mismatch")
	}
	wantProblem := ProblemDetails{
		Type: obskit.AboutBlank, Title: "Invalid input", Status: 422, Detail: "Missing item",
		Code: "MISSING_ITEM", TraceID: "11223344556677889900aabbccddeeff", RequestID: "req-2",
	}
	if env.Problem == nil || *env.Problem != wantProblem {
		t.Fatal("problem details did not preserve the seven wire fields")
	}
	if !slices.Equal(env.Frames, []Frame{
		{Module: "app", Function: "read", Path: "<HOME>/main.go", Line: 7, Col: 3, InApp: true},
		{Module: "lib", Function: "load", Path: "lib.go"},
	}) {
		t.Fatal("frame mapping mismatch")
	}
	if !maps.Equal(env.Tags, map[string]string{
		"region": "east", "email": redacted, "request_id": "req-1",
		"OBS_KEY": redacted, "OBS_KEY_FILE": redacted, "ingestKey": redacted,
	}) {
		t.Fatal("tag promotion or redaction mismatch")
	}
}

func TestSensitiveKeysBeforeQueueAdmission(t *testing.T) {
	const private = "withhold-this-value"
	keys := []string{
		"access_key", "session_id", "signature", "auth_key", "auth", "key",
		"OBS_KEY", "OBS_KEY_FILE", "ingestKey", "pwd", "email", "db.AcCeSs#KeY.v2",
	}
	tags := map[string]string{"monkey": "visible"}
	attrs := []slog.Attr{slog.String("monkey", "visible")}
	for _, key := range keys {
		tags[key] = private
		attrs = append(attrs, slog.String(key, private))
	}
	// One match exists only before formatting is removed, the other only after.
	for _, key := range []string{"raw\x1b]signature\a", "se\x1b[31mssion-id"} {
		tags[key] = private
		attrs = append(attrs, slog.String(key, private))
	}
	c := &Client{service: "test", queue: make(chan queuedItem, 1)}
	check := func(prefix string) {
		t.Helper()
		env, body := queuedEnvelope(t, c)
		if strings.Contains(body, private) || env.Tags[prefix+"monkey"] != "visible" {
			t.Fatal("queued tags leaked a value or masked an unrelated key")
		}
		for _, key := range append(keys, "raw", "session-id") {
			if env.Tags[prefix+key] != redacted {
				t.Errorf("missing redaction for %q", prefix+key)
			}
		}
	}
	if !c.CaptureEnvelope(Envelope{Tags: tags}) {
		t.Fatal("native capture refused")
	}
	check("")
	logger := slog.New(NewSlogHandler(c, nil, nil)).WithGroup("request")
	logger.LogAttrs(context.Background(), slog.LevelError, "failed", attrs...)
	check("request.")
}

func TestCollectorProblemProjection(t *testing.T) {
	const custom = "https://errors.example.test/problems/rate-limited"
	for _, tc := range []struct {
		status                           int
		requestID, wantID, title, detail string
	}{
		{429, "req-429", "req-429", "Too Many Requests", "Retry [REDACTED]"},
		{400, "req\n400", "REDACTED", "Too Many Requests", "Retry [REDACTED]"},
		{422, testHyphenKey, "REDACTED", "Too Many Requests", "Retry [REDACTED]"},
		{503, "req-503", "req-503", "Service Unavailable", obskit.Masked5xxDetail},
		{599, testHyphenKey, "REDACTED", "Server Error", obskit.Masked5xxDetail},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			c := &Client{service: "test", queue: make(chan queuedItem, 2)}
			p := ProblemDetails{
				Type: custom, Title: "\x1b[31mToo\nMany\u202e Requests", Status: tc.status,
				Detail: "Retry\tuser@example.test", Code: "UPSTREAM_ERROR",
				TraceID: testTraceID, RequestID: tc.requestID,
			}
			if !c.CaptureEnvelope(Envelope{Problem: &p}) || !c.TryError(obskit.SafeError{
				Problem: &obskit.ProblemDetails{
					Type: custom, Title: p.Title, Status: p.Status, Detail: p.Detail, Code: p.Code,
					TraceID: testTraceID, RequestID: obskit.RequestID(tc.requestID),
					FieldErrors: []obskit.FieldError{{Field: "item", Code: "REQUIRED", Message: "private"}},
				},
			}) {
				t.Fatal("problem refused")
			}
			want := ProblemDetails{
				Type: obskit.AboutBlank, Title: tc.title, Status: tc.status, Detail: tc.detail,
				Code: p.Code, TraceID: testTraceID, RequestID: tc.wantID,
			}
			for _, path := range []string{"native", "reporter"} {
				env, body := queuedEnvelope(t, c)
				if env.Problem == nil || *env.Problem != want {
					t.Fatalf("%s problem projection mismatch", path)
				}
				var raw struct{ Problem json.RawMessage }
				var fields map[string]json.RawMessage
				if json.Unmarshal([]byte(body), &raw) != nil || json.Unmarshal(raw.Problem, &fields) != nil || len(fields) != 7 {
					t.Fatalf("%s problem does not have exactly seven fields", path)
				}
				if _, err := obskit.ParseProblemDetailsJSON(raw.Problem, nil); err != nil {
					t.Fatalf("%s problem refused by default registry: %v", path, err)
				}
			}
		})
	}
}

func TestReporterFingerprintHints(t *testing.T) {
	c := &Client{service: "test", queue: make(chan queuedItem, 1)}
	boundary := make([]string, 65)
	boundary[63], boundary[64] = "\u00a0last\u00a0", "outside"
	for _, tc := range []struct{ hints, want []string }{
		{[]string{"", " ", "\x1b[31m\u202e"}, nil},
		{[]string{" ", " first ", "\t", "user@example.test", "three", "four", "extra"},
			[]string{"first", redacted, "three", "four"}},
		{boundary, []string{"last"}},
	} {
		if !c.TryError(obskit.SafeError{FingerprintHint: tc.hints}) {
			t.Fatal("manually constructed error with blank hints refused")
		}
		if env, _ := queuedEnvelope(t, c); !slices.Equal(env.FingerprintHint, tc.want) {
			t.Fatal("incorrect hint filtering, scan limit or output limit")
		}
	}
}

func TestReporterRequestID(t *testing.T) {
	client, sink := startClient(t, nil, func(cfg *Config) { cfg.ReleaseSHA = "default" })
	full := make(map[string]string)
	for i := range 32 {
		full[strconv.Itoa(i)] = "value"
	}
	almost := maps.Clone(full)
	delete(almost, "0")
	cases := []struct {
		tags    map[string]string
		wantID  string
		wantLen int
	}{
		{nil, "promoted", 1},
		{map[string]string{"request_id": "existing"}, "existing", 1},
		{almost, "promoted", 32},
		{full, "", 32},
	}
	for _, tc := range cases {
		if !client.TryError(obskit.SafeError{
			Code: "ERROR", RequestID: "promoted", Tags: tc.tags, Service: "override", Release: "r3",
		}) {
			t.Fatal("valid error declined")
		}
	}
	drain(t, client)
	for i, req := range sink.received(t, len(cases)) {
		var env Envelope
		if json.Unmarshal([]byte(req.body), &env) != nil || env.Service != "override" || env.ReleaseSHA != "r3" {
			t.Fatal("event service or release did not override client defaults")
		}
		id, present := env.Tags["request_id"]
		tc := cases[i]
		if id != tc.wantID || present != (tc.wantID != "") || len(env.Tags) != tc.wantLen {
			t.Fatalf("request ID promotion failed for event %d", i)
		}
	}
}

func TestReporterSpanServiceRuns(t *testing.T) {
	client, sink := startClient(t, nil, func(cfg *Config) { cfg.Service = "api" })
	spans := make([]obskit.SafeSpan, 3)
	for i, service := range []string{"", "billing", "orders"} {
		spans[i] = obskit.SafeSpan{
			Service: service, TraceID: testTraceID, SpanID: obskit.SpanID(fmt.Sprintf("%016x", i+1)),
			Operation: "read",
		}
	}
	if !client.TrySpans(spans) {
		t.Fatal("mixed service spans refused")
	}
	drain(t, client)
	for i, req := range sink.received(t, 3) {
		var batch SpanBatch
		if req.path != spansPath || json.Unmarshal([]byte(req.body), &batch) != nil || batch.Schema != SpansSchema ||
			batch.Service != []string{"api", "billing", "orders"}[i] ||
			len(batch.Spans) != 1 || batch.Spans[0].SpanID != spans[i].SpanID.String() {
			t.Fatalf("incorrect service or span order at batch %d", i)
		}
	}
}

func TestReporterSpansWire(t *testing.T) {
	client, sink := startClient(t, nil, nil)
	var r obskit.Reporter = client
	span, err := obskit.NewSafeSpan(obskit.SafeSpanInput{
		TraceID: testTraceID, SpanID: testSpanID, ParentSpanID: "1122334455667788",
		Operation: "read", StartNS: 10, EndNS: 25, Status: obskit.SpanStatusError,
		Attributes: map[string]string{"site": "west", "note": "user@example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	const private = "private-path"
	span.Attributes["OBS_KEY_FILE"] = private
	span.Attributes["detail"] = testKey()
	spans := make([]obskit.SafeSpan, 129)
	for i := range spans {
		spans[i] = span
		spans[i].SpanID = obskit.SpanID(fmt.Sprintf("%016x", i+1))
	}
	spans[1].Service = "test" // Explicit and inherited names belong to the same run.
	if !r.TrySpans(spans) {
		t.Fatal("valid span batches declined")
	}
	span.Attributes["site"] = private
	drain(t, client)
	wantAttrs := map[string]string{"site": "west", "note": redacted, "OBS_KEY_FILE": redacted, "detail": redacted}
	for i, req := range sink.received(t, 2) {
		var batch SpanBatch
		if req.path != spansPath || json.Unmarshal([]byte(req.body), &batch) != nil || batch.Schema != SpansSchema ||
			batch.Service != "test" || len(batch.Spans) != []int{128, 1}[i] {
			t.Fatalf("invalid framing, service or size for batch %d", i)
		}
		if strings.Contains(req.body, private) || strings.Contains(req.body, "user@example.test") {
			t.Fatal("private span attributes reached the collector")
		}
		for j, got := range batch.Spans {
			if got.TraceID != testTraceID || got.SpanID != spans[i*128+j].SpanID.String() ||
				got.ParentSpanID != "1122334455667788" || got.Name != "read" || got.Status != "error" ||
				got.StartNS != 10 || got.EndNS != 25 || !maps.Equal(got.Attributes, wantAttrs) {
				t.Fatalf("span mapping mismatch at batch %d, index %d", i, j)
			}
		}
	}
}

func TestReporterAdmission(t *testing.T) {
	event := obskit.NewSafeError(obskit.SafeErrorInput{Message: "probe"})
	span := obskit.SafeSpan{
		TraceID: testTraceID, SpanID: testSpanID, Operation: "read",
		Attributes: map[string]string{"OBS_KEY": "private-value"},
	}
	spans := slices.Repeat([]obskit.SafeSpan{span}, 129)
	var disabled *Client
	if disabled.TryError(event) || disabled.TrySpans(spans) {
		t.Fatal("nil client accepted a report")
	}

	// A single slot with no reader makes partial admission deterministic.
	c := &Client{service: "test", queue: make(chan queuedItem, 1)}
	if c.TrySpans(nil) || c.TryError(obskit.SafeError{Frames: make([]obskit.SafeFrame, 65)}) {
		t.Fatal("invalid report admitted")
	}
	if c.TrySpans(spans) || c.TryError(event) || c.Stats() != (Stats{Enqueued: 1, DroppedQueueFull: 2}) {
		t.Fatal("partial admission or queue overflow reported incorrectly")
	}
	item := <-c.queue
	if item.path != spansPath || strings.Contains(item.body, "private-value") || !strings.Contains(item.body, redacted) {
		t.Fatal("first span batch was not scrubbed before queue admission")
	}
	spans[0].TraceID = ""
	if c.TrySpans(spans) || c.Stats().Enqueued != 2 {
		t.Fatal("a rejected first chunk must not suppress the valid tail")
	}
}

func TestReporterExporterReentrancy(t *testing.T) {
	tr := new(hookTransport)
	client, sink := startClient(t, nil, func(cfg *Config) {
		cfg.HTTPClient = &http.Client{Transport: tr}
	})
	event := obskit.NewSafeError(obskit.SafeErrorInput{Message: "probe"})
	tr.hook = func(*http.Request) {
		if client.TryError(event) {
			t.Error("exporter error recaptured")
		}
		if client.TrySpans([]obskit.SafeSpan{{TraceID: testTraceID, SpanID: testSpanID, Operation: "export"}}) {
			t.Error("exporter span recaptured")
		}
	}
	if !client.TryError(event) {
		t.Fatal("initial error refused")
	}
	drain(t, client)
	sink.received(t, 1)
	if client.Stats() != (Stats{Enqueued: 1, Sent: 1, DroppedReentrant: 2}) {
		t.Fatal("expected both exporter calls to count as reentrant drops")
	}
}

func TestReporterConcurrentShutdown(t *testing.T) {
	client, sink := startClient(t, nil, nil)
	var r obskit.Reporter = client
	event := obskit.NewSafeError(obskit.SafeErrorInput{
		Code: "PROBE", RequestID: "req-1", Tags: map[string]string{"site": "west"},
	})
	spans := []obskit.SafeSpan{{
		TraceID: testTraceID, SpanID: testSpanID, Operation: "read",
		Attributes: map[string]string{"site": "west"},
	}}
	logger := slog.New(NewSlogHandler(client, nil, nil))
	calls := []func(){
		func() { r.TryError(event) },
		func() { r.TrySpans(spans) },
		func() { logger.Error("probe") },
		func() {
			if observeRepanic(client, func() { panic("probe") }) != "probe" {
				t.Error("panic value changed during reporting")
			}
		},
	}
	// Exercise every path before racing shared inputs and shutdown.
	var ready, workers sync.WaitGroup
	start := make(chan struct{})
	for _, call := range calls {
		for range 2 {
			ready.Add(1)
			workers.Go(func() {
				call()
				ready.Done()
				<-start
				for range 16 {
					call()
				}
			})
		}
	}
	ready.Wait()
	if client.Stats().Enqueued != uint64(2*len(calls)) {
		t.Error("missing pre-shutdown captures")
	}
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	for range 2 {
		workers.Go(func() {
			<-start
			if err := client.Shutdown(ctx); err != nil {
				t.Errorf("shutdown failed: %v", err)
			}
		})
	}
	close(start)
	workers.Wait()
	stats := client.Stats()
	if r.TryError(event) || r.TrySpans(spans) || client.Stats() != stats {
		t.Fatal("report admitted after shutdown")
	}
	if stats != (Stats{Enqueued: stats.Enqueued, Sent: stats.Enqueued}) {
		t.Fatalf("unexpected export outcomes %+v", stats)
	}
	sink.received(t, int(stats.Sent))
}
