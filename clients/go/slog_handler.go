package traceloom

import (
	"context"
	"log/slog"
	"runtime"
)

// SlogHandlerOptions controls capture independently of downstream logging.
type SlogHandlerOptions struct {
	MinLevel slog.Leveler // Defaults to slog.LevelError.
}

type captureKey struct{ client *Client }
type suppressCaptureKey struct{}
type forwardKey struct{ client *Client }
type inForwardKey struct{}

type slogHandler struct {
	client *Client
	next   slog.Handler
	level  slog.Leveler
	group  string
	fields logFields
}

// NewSlogHandler wraps an optional downstream handler. Attributes and groups
// are captured as dotted tags, with trace, span and error metadata promoted.
func NewSlogHandler(client *Client, next slog.Handler, opts *SlogHandlerOptions) slog.Handler {
	h := &slogHandler{client: client, next: next, level: slog.LevelError}
	if opts != nil && opts.MinLevel != nil {
		h.level = opts.MinLevel
	}
	return h
}

func (h *slogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	forward := h.next != nil && h.next.Enabled(ctx, level)
	return forward || h.client != nil && level >= h.level.Level()
}

func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx == nil {
		ctx = context.Background()
	}
	key := captureKey{h.client}
	forward := forwardKey{h.client}
	active := ctx.Value(forward) != nil
	// A distinct client can receive the forwarded context. A downstream
	// callback that logs with a fresh context has lost all forwarding markers.
	const downstream = "(*slogHandler).forward"
	origin := callingFrame("resolveAttr", "(*Client).export", downstream)
	// The next handler sees forward as its nearest frame, even when this
	// handler is below its capture threshold. Preserve the original exclusion.
	suppressed := ctx.Value(suppressCaptureKey{}) != nil || origin == "resolveAttr" || origin == "(*Client).export"
	if origin == downstream && ctx.Value(inForwardKey{}) == nil {
		active = true
	}
	if h.client != nil && r.Level >= h.level.Level() {
		if active || suppressed || ctx.Value(key) != nil {
			h.client.droppedReentrant.Add(1)
		} else {
			h.capture(r)
		}
	}
	if h.next == nil || active || !h.next.Enabled(ctx, r.Level) {
		return nil
	}
	ctx = context.WithValue(ctx, key, true)
	ctx = context.WithValue(ctx, forward, true)
	ctx = context.WithValue(ctx, inForwardKey{}, true)
	if suppressed {
		ctx = context.WithValue(ctx, suppressCaptureKey{}, true)
	}
	return h.forward(ctx, r)
}

func (h *slogHandler) forward(ctx context.Context, r slog.Record) error {
	return h.next.Handle(ctx, r)
}

func (h *slogHandler) capture(r slog.Record) {
	fields := h.fields.clone()
	r.Attrs(func(attr slog.Attr) bool {
		fields.add(h.group, attr, 0)
		return true
	})
	env := Envelope{
		Level:     logLevel(r.Level),
		Message:   r.Message,
		ErrorType: fields.errorType,
		TraceID:   fields.traceID,
		SpanID:    fields.spanID,
		Tags:      fields.tags,
	}
	if env.ErrorType == "" {
		env.ErrorType = "SlogError"
	}
	if !r.Time.IsZero() {
		env.TimestampNS = uint64(max(0, r.Time.UnixNano()))
	}
	if r.PC != 0 {
		f, _ := runtime.CallersFrames([]uintptr{r.PC}).Next()
		env.Frames = []Frame{sourceFrame(f)}
	}
	h.client.CaptureEnvelope(env)
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	child := *h
	child.fields = h.fields.clone()
	for _, attr := range attrs {
		child.fields.add(h.group, attr, 0)
	}
	if h.next != nil {
		child.next = h.next.WithAttrs(attrs)
	}
	return &child
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	child := *h
	child.group = groupPrefix(h.group, name)
	if h.next != nil {
		child.next = h.next.WithGroup(name)
	}
	return &child
}

func logLevel(level slog.Level) string {
	switch {
	case level >= slog.LevelError:
		return "error"
	case level >= slog.LevelWarn:
		return "warn"
	case level >= slog.LevelInfo:
		return "info"
	default:
		return "debug"
	}
}

type logFields struct {
	tags      map[string]string
	traceID   string
	spanID    string
	errorType string
}

func (f logFields) clone() logFields {
	tags := make(map[string]string, len(f.tags))
	for k, v := range f.tags {
		tags[k] = v
	}
	f.tags = tags
	return f
}

func groupPrefix(prefix, key string) string {
	if key == "" {
		return prefix
	}
	if len(key) >= 256-len(prefix) {
		return "redacted.secret."
	}
	return prefix + key + "."
}

func resolveAttr(attr slog.Attr, sensitive bool) (value slog.Value) {
	if attr.Value.Kind() != slog.KindLogValuer && attr.Value.Kind() != slog.KindAny {
		return attr.Value
	}
	value = slog.StringValue(redacted)
	if callingFrame("resolveAttr") != "" {
		return value
	}
	defer func() { _ = recover() }()
	v := attr.Value.Resolve()
	// KindAny.String may invoke an application Stringer as well.
	if v.Kind() == slog.KindAny && !sensitive {
		return slog.StringValue(v.String())
	}
	return v
}

func (f *logFields) add(prefix string, attr slog.Attr, depth int) {
	if depth >= 16 || len(attr.Key) > 256 {
		return
	}
	key := prefix + attr.Key
	sensitive := sensitiveKey(key)
	v := resolveAttr(attr, sensitive)
	if v.Kind() == slog.KindGroup {
		group := groupPrefix(prefix, attr.Key)
		for _, nested := range v.Group() {
			f.add(group, nested, depth+1)
		}
		return
	}
	if attr.Key == "" || len(prefix)+len(attr.Key) > 256 {
		return
	}
	value := redacted
	if !sensitive {
		value = v.String()
		if len(value) > 4096 {
			value = "[REDACTED_OVERSIZED]"
		}
	}
	switch attr.Key {
	case "trace_id":
		if validTracePart(value, 32) {
			f.traceID = value
		}
	case "span_id":
		if validTracePart(value, 16) {
			f.spanID = value
		}
	case "error_type":
		f.errorType = value
	default:
		if _, exists := f.tags[key]; exists || len(f.tags) < 32 {
			f.tags[key] = value
		}
	}
}
