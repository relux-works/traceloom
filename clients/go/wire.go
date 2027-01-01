package traceloom

import (
	"encoding/json"
	"strings"

	obskit "github.com/relux-works/obs-kit/obs-kit-go"
)

const (
	EnvelopeSchema = "traceloom-envelope/v1"
	SpansSchema    = "traceloom-spans/v1"

	envelopeLimit = 256 << 10
	spansLimit    = 512 << 10
	metaLimit     = 4096
	messageLimit  = 2048
	maxSpans      = 128
	maxHints      = 4
)

type Envelope struct {
	Schema          string            `json:"schema"`
	EventID         string            `json:"event_id"`
	TimestampNS     uint64            `json:"timestamp_ns"`
	Service         string            `json:"service"`
	ErrorType       string            `json:"error_type"`
	Message         string            `json:"message"`
	Level           string            `json:"level"`
	ReleaseSHA      string            `json:"release_sha,omitempty"`
	TraceID         string            `json:"trace_id,omitempty"`
	SpanID          string            `json:"span_id,omitempty"`
	Problem         *ProblemDetails   `json:"problem,omitempty"`
	Frames          []Frame           `json:"frames,omitempty"`
	Breadcrumbs     []Breadcrumb      `json:"breadcrumbs,omitempty"`
	Tags            map[string]string `json:"tags,omitempty"`
	FingerprintHint []string          `json:"fingerprint_hint,omitempty"`
	DebugMeta       map[string]string `json:"debug_meta,omitempty"`
}

type Frame struct {
	Module   string `json:"module"`
	Function string `json:"function"`
	Path     string `json:"path"`
	Line     uint32 `json:"line,omitempty"`
	Col      uint32 `json:"col,omitempty"`
	InApp    bool   `json:"in_app"`
}

type Breadcrumb struct {
	TimestampNS uint64 `json:"timestamp_ns"`
	Category    string `json:"category"`
	Message     string `json:"message"`
	Level       string `json:"level"`
}

type ProblemDetails struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail"`
	Code      string `json:"code"`
	TraceID   string `json:"trace_id"`
	RequestID string `json:"request_id"`
}

type SpanBatch struct {
	Schema  string       `json:"schema"`
	Service string       `json:"service"`
	Spans   []SpanRecord `json:"spans"`
}

type SpanRecord struct {
	TraceID      string            `json:"trace_id"`
	SpanID       string            `json:"span_id"`
	ParentSpanID string            `json:"parent_span_id,omitempty"`
	Name         string            `json:"name"`
	StartNS      uint64            `json:"start_ns"`
	EndNS        uint64            `json:"end_ns"`
	Status       string            `json:"status"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

func validLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error", "fatal":
		return true
	}
	return false
}

func validEventID(id string) bool {
	if len(id) == 0 || len(id) > 64 || looksLikeIngestKey(id) {
		return false
	}
	for i := range len(id) {
		if !base64URLByte(id[i]) && id[i] != '.' {
			return false
		}
	}
	return true
}

func validTracePart(id string, length int) bool {
	return len(id) == length && lowerHex(id) && strings.Trim(id, "0") != ""
}

func validMeta(meta map[string]string) bool {
	if len(meta) == 0 {
		return true
	}
	if len(meta) > 16 {
		return false
	}
	left := metaLimit
	for k, v := range meta {
		if len(k) > left || len(v) > left-len(k) || strings.TrimSpace(k) == "" {
			return false
		}
		left -= len(k) + len(v)
	}
	data, err := json.Marshal(meta)
	return err == nil && len(data) <= metaLimit
}

// Bound input work before scanning strings, then check actual JSON bytes
// separately because escaping and redaction can expand the payload.
type budget int

func (b *budget) take(s string) bool {
	if len(s) > int(*b) {
		*b = -1
		return false
	}
	*b -= budget(len(s))
	return true
}

func (b *budget) text(s string, limit int) string {
	if !b.take(s) {
		return ""
	}
	return scrub(s, limit)
}

func (b *budget) message(s string) string {
	if !b.take(s) {
		return ""
	}
	return scrubText(s, messageLimit, false)
}

// The collector uses the default registry and accepts only these seven fields.
func collectorProblem(p obskit.ProblemDetails) *ProblemDetails {
	return &ProblemDetails{
		Type: obskit.AboutBlank, Title: p.Title, Status: p.Status, Detail: p.Detail,
		Code: p.Code, TraceID: p.TraceID.String(), RequestID: p.RequestID.String(),
	}
}

func (b *budget) problem(p ProblemDetails) (*ProblemDetails, bool) {
	if !b.take(p.Type) || !b.take(p.Title) || !b.take(p.Detail) ||
		!b.take(p.Code) || !b.take(p.TraceID) || !b.take(p.RequestID) {
		return nil, false
	}
	// Check the original ID. Removing controls could turn it into a different valid ID.
	id, err := obskit.ParseRequestID(p.RequestID)
	if err != nil || scrub(p.RequestID, 128) != p.RequestID {
		id = "REDACTED"
	}
	input := obskit.ProblemBuildInput{
		Type: obskit.AboutBlank, Status: p.Status, Code: p.Code,
		TraceID: obskit.TraceID(p.TraceID), RequestID: id,
	}
	if p.Status < 500 {
		input.Title = scrub(p.Title, 256)
		input.Detail = scrub(p.Detail, 1024)
	}
	// The profile supplies the status-specific title and masked detail for 5xx.
	built, err := obskit.BuildProblemDetails(input, nil)
	if err != nil {
		return nil, false
	}
	return collectorProblem(built), true
}

// slog flattens groups into dotted labels. Check the attribute itself as
// well as the full name so a group cannot hide an exact match such as "auth".
func sensitiveLabel(key string) bool {
	if sensitiveKey(key) {
		return true
	}
	i := strings.LastIndexByte(key, '.')
	return i >= 0 && sensitiveKey(key[i+1:])
}

func (b *budget) labels(src map[string]string, limit int) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		key := b.text(k, 256)
		if _, duplicate := dst[key]; duplicate || strings.TrimSpace(key) == "" || !b.take(v) {
			*b = -1
			return nil
		}
		if len(k) > maxScrubBytes || sensitiveLabel(k) || key != k && sensitiveLabel(key) {
			dst[key] = redacted
		} else {
			dst[key] = scrub(v, limit)
		}
	}
	return dst
}

func encodeBounded(value any, limit int) (string, bool) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > limit {
		return "", false
	}
	return string(data), true
}

// Copy all nested mutable values before scrubbing. Only the encoded snapshot
// crosses the queue, so callers can reuse their data as soon as capture returns.
func (e Envelope) encode() (string, bool) {
	if e.Schema != EnvelopeSchema || !validEventID(e.EventID) || !validLevel(e.Level) ||
		(e.TraceID != "" && !validTracePart(e.TraceID, 32)) ||
		(e.SpanID != "" && !validTracePart(e.SpanID, 16)) ||
		len(e.Frames) > 64 || len(e.Breadcrumbs) > 32 || len(e.Tags) > 32 ||
		len(e.FingerprintHint) > maxHints || !validMeta(e.DebugMeta) {
		return "", false
	}

	left := budget(envelopeLimit)
	e.Service = left.text(e.Service, 64)
	e.ErrorType = left.text(e.ErrorType, 128)
	e.Message = left.message(e.Message)
	e.ReleaseSHA = left.text(e.ReleaseSHA, 64)
	if strings.TrimSpace(e.Service) == "" || strings.TrimSpace(e.ErrorType) == "" {
		return "", false
	}
	if e.Problem != nil {
		var ok bool
		e.Problem, ok = left.problem(*e.Problem)
		if !ok {
			return "", false
		}
	}
	e.Frames = append([]Frame(nil), e.Frames...)
	for i := range e.Frames {
		f := &e.Frames[i]
		if !left.take(f.Module) || !left.take(f.Function) || !left.take(f.Path) {
			return "", false
		}
		safe := obskit.NewSafeFrame(scrubIngestKeys(f.Module), scrubIngestKeys(f.Function),
			scrubIngestKeys(f.Path), nil, nil, f.InApp)
		f.Module = scrubHomePaths(safe.Module)
		f.Function = scrubHomePaths(safe.Function)
		f.Path = scrubHomePaths(safe.Path)
	}
	e.Breadcrumbs = append([]Breadcrumb(nil), e.Breadcrumbs...)
	for i := range e.Breadcrumbs {
		c := &e.Breadcrumbs[i]
		if !validLevel(c.Level) {
			return "", false
		}
		c.Category = left.text(c.Category, 256)
		c.Message = left.message(c.Message)
	}
	hints := e.FingerprintHint
	e.FingerprintHint = nil
	for _, hint := range hints {
		if clean := strings.TrimSpace(left.text(hint, 64)); clean != "" {
			e.FingerprintHint = append(e.FingerprintHint, clean)
		}
	}
	e.Tags = left.labels(e.Tags, messageLimit)
	e.DebugMeta = left.labels(e.DebugMeta, metaLimit)
	if left < 0 || !validMeta(e.DebugMeta) {
		return "", false
	}
	return encodeBounded(e, envelopeLimit)
}

func (batch SpanBatch) encode() (string, bool) {
	if batch.Schema != SpansSchema || len(batch.Spans) == 0 || len(batch.Spans) > maxSpans {
		return "", false
	}
	left := budget(spansLimit)
	batch.Service = left.text(batch.Service, 64)
	if strings.TrimSpace(batch.Service) == "" {
		return "", false
	}
	batch.Spans = append([]SpanRecord(nil), batch.Spans...)
	for i := range batch.Spans {
		s := &batch.Spans[i]
		if !validTracePart(s.TraceID, 32) || !validTracePart(s.SpanID, 16) ||
			(s.ParentSpanID != "" && !validTracePart(s.ParentSpanID, 16)) ||
			s.StartNS > s.EndNS || len(s.Attributes) > 32 {
			return "", false
		}
		s.Name = left.text(s.Name, 256)
		s.Status = left.text(s.Status, 64)
		s.Attributes = left.labels(s.Attributes, messageLimit)
		if left < 0 || strings.TrimSpace(s.Name) == "" {
			return "", false
		}
	}
	return encodeBounded(batch, spansLimit)
}
