package traceloom

import (
	"cmp"
	"errors"
	"maps"
	"strings"

	obskit "github.com/relux-works/obs-kit/obs-kit-go"
)

// FleetPilotQueueCapacity is the default queue size for obs-kit clients.
const FleetPilotQueueCapacity = 64

var _ obskit.Reporter = (*Client)(nil)

// ConfigFromReportConfig translates and validates an obs-kit configuration.
// A nil configuration or the noop driver disables reporting and returns (nil, nil).
func ConfigFromReportConfig(cfg *obskit.ReportConfig, defaultService string) (*Config, error) {
	if cfg == nil || strings.EqualFold(cfg.Driver, "noop") {
		return nil, nil
	}
	if cfg.Driver != "traceloom" {
		return nil, errors.New("traceloom: unsupported report driver")
	}
	if cfg.Key == nil {
		return nil, errors.New("traceloom: missing ingest key")
	}
	out := &Config{
		Endpoint:                  cfg.URL,
		IngestKey:                 cfg.Key.ExposeSecret(),
		Service:                   cfg.Service,
		ReleaseSHA:                cfg.Release,
		AllowInsecureHTTPLoopback: cfg.AllowInsecureLoopbackHTTP,
		QueueCapacity:             FleetPilotQueueCapacity,
	}
	if out.Service == "" {
		out.Service = defaultService
	}
	if cfg.QueueCapacity != nil {
		out.QueueCapacity = *cfg.QueueCapacity
		// Only nil means omitted here. Native Config treats zero as omitted.
		if out.QueueCapacity == 0 {
			return nil, errors.New("traceloom: invalid report queue capacity")
		}
	}
	if err := out.validate(); err != nil {
		return nil, err
	}
	return out, nil
}

// NewFromReportConfig starts a client unless reporting is disabled, in which
// case it returns (nil, nil) without allocating a queue or starting an exporter.
func NewFromReportConfig(cfg *obskit.ReportConfig, defaultService string) (*Client, error) {
	out, err := ConfigFromReportConfig(cfg, defaultService)
	if err != nil || out == nil {
		return nil, err
	}
	return New(*out)
}

// TryError reports an obs-kit error without waiting for queue space or delivery.
func (c *Client) TryError(event obskit.SafeError) bool {
	if c == nil {
		return false
	}
	if callingFrame("(*Client).export") != "" {
		c.droppedReentrant.Add(1)
		return false
	}
	// SafeError can also be built directly. Bound adapter allocations before copying.
	if len(event.Frames) > 64 || len(event.Tags) > 32 {
		return false
	}
	env := Envelope{
		ErrorType: event.Code, Level: string(event.Severity), Message: event.Message,
		TimestampNS: event.TimestampNS, Service: event.Service, ReleaseSHA: event.Release,
		TraceID: event.TraceID.String(), SpanID: event.SpanID.String(),
		Tags:   maps.Clone(event.Tags),
		Frames: make([]Frame, len(event.Frames)),
	}
	for _, hint := range event.FingerprintHint[:min(len(event.FingerprintHint), 64)] {
		clean := strings.TrimSpace(scrub(hint, 64))
		if clean == "" {
			continue
		}
		env.FingerprintHint = append(env.FingerprintHint, clean)
		if len(env.FingerprintHint) == maxHints {
			break
		}
	}
	if _, exists := env.Tags["request_id"]; !exists && event.RequestID != "" && len(env.Tags) < 32 {
		if env.Tags == nil {
			env.Tags = make(map[string]string)
		}
		env.Tags["request_id"] = event.RequestID.String()
	}
	if p := event.Problem; p != nil {
		env.Problem = collectorProblem(*p)
	}
	for i, f := range event.Frames {
		env.Frames[i] = Frame{Module: f.Module, Function: f.Function, Path: f.Path, InApp: f.InApp}
		if f.Line != nil {
			env.Frames[i].Line = *f.Line
		}
		if f.Col != nil {
			env.Frames[i].Col = *f.Col
		}
	}
	return c.CaptureEnvelope(env)
}

// TrySpans attempts each batch independently and returns true only when all
// batches were admitted. An empty input is declined.
func (c *Client) TrySpans(spans []obskit.SafeSpan) bool {
	if c == nil || len(spans) == 0 {
		return false
	}
	if callingFrame("(*Client).export") != "" {
		c.droppedReentrant.Add(1)
		return false
	}
	admitted := true
	for len(spans) > 0 {
		// The wire carries one service per batch. Keep adjacent runs in input order.
		service := cmp.Or(spans[0].Service, c.service)
		n := 1
		for n < min(len(spans), maxSpans) && cmp.Or(spans[n].Service, c.service) == service {
			n++
		}
		batch := SpanBatch{Service: service, Spans: make([]SpanRecord, n)}
		for i, span := range spans[:n] {
			batch.Spans[i] = SpanRecord{
				TraceID: span.TraceID.String(), SpanID: span.SpanID.String(),
				ParentSpanID: span.ParentSpanID.String(), Name: span.Operation,
				StartNS: span.StartNS, EndNS: span.EndNS, Status: string(span.Status),
				Attributes: span.Attributes,
			}
		}
		if !c.CaptureSpans(batch) {
			admitted = false
		}
		spans = spans[n:]
	}
	return admitted
}
