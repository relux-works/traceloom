package traceloom

import (
	"encoding/json"
	"strings"
)

const (
	EnvelopeSchema = "traceloom-envelope/v1"
	SpansSchema    = "traceloom-spans/v1"

	envelopeLimit = 256 << 10
	spansLimit    = 512 << 10
	metaLimit     = 4096
	messageLimit  = 2048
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
	if len(id) == 0 || len(id) > 64 || validIngestKey(id) {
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
		if sensitiveKey(k) || sensitiveKey(key) {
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
		len(e.FingerprintHint) > 4 || !validMeta(e.DebugMeta) {
		return "", false
	}

	left := budget(envelopeLimit)
	e.Service = left.text(e.Service, 64)
	e.ErrorType = left.text(e.ErrorType, 128)
	e.Message = left.text(e.Message, messageLimit)
	e.ReleaseSHA = left.text(e.ReleaseSHA, 64)
	if strings.TrimSpace(e.Service) == "" || strings.TrimSpace(e.ErrorType) == "" {
		return "", false
	}
	if e.Problem != nil {
		p := *e.Problem
		p.Type = left.text(p.Type, 256)
		p.Title = left.text(p.Title, 256)
		p.Detail = left.text(p.Detail, 1024)
		p.Code = left.text(p.Code, 128)
		p.TraceID = left.text(p.TraceID, 32)
		p.RequestID = left.text(p.RequestID, 128)
		if p.Status >= 500 && p.Status < 600 {
			p.Type = "about:blank"
			p.Title = "Internal Server Error"
			p.Detail = "An internal error occurred. Reference trace_id when contacting support."
		}
		e.Problem = &p
	}
	e.Frames = append([]Frame(nil), e.Frames...)
	for i := range e.Frames {
		f := &e.Frames[i]
		f.Module = left.text(f.Module, 256)
		f.Function = left.text(f.Function, 256)
		f.Path = left.text(f.Path, 2048)
	}
	e.Breadcrumbs = append([]Breadcrumb(nil), e.Breadcrumbs...)
	for i := range e.Breadcrumbs {
		c := &e.Breadcrumbs[i]
		if !validLevel(c.Level) {
			return "", false
		}
		c.Category = left.text(c.Category, 256)
		c.Message = left.text(c.Message, messageLimit)
	}
	e.FingerprintHint = append([]string(nil), e.FingerprintHint...)
	for i, hint := range e.FingerprintHint {
		e.FingerprintHint[i] = left.text(hint, 64)
		if strings.TrimSpace(e.FingerprintHint[i]) == "" {
			return "", false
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
	if batch.Schema != SpansSchema || len(batch.Spans) == 0 || len(batch.Spans) > 128 {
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
