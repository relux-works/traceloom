package traceloom

import (
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// callingFrame finds the nearest matching ancestor of the calling function.
// CallersFrames accounts for inlining. Restrict matches to this package.
func callingFrame(names ...string) string {
	prefix := reflect.TypeFor[Client]().PkgPath() + "."
	var pcs [64]uintptr
	// Skip runtime.Callers, callingFrame and the caller itself.
	for skip := 3; ; skip += len(pcs) {
		n := runtime.Callers(skip, pcs[:])
		frames := runtime.CallersFrames(pcs[:n])
		for {
			frame, more := frames.Next()
			if local, ok := strings.CutPrefix(frame.Function, prefix); ok && slices.Contains(names, local) {
				return local
			}
			if !more {
				break
			}
		}
		if n < len(pcs) {
			return ""
		}
	}
}

// RecoverAndRepanic is intended for defer traceloom.RecoverAndRepanic(client).
// It preserves the original panic even if capture itself fails.
func RecoverAndRepanic(client *Client) {
	if r := recover(); r != nil {
		defer func() { panic(r) }()
		CaptureRecovered(client, r)
	}
}

// CaptureRecovered queues a panic observed by the caller's own recovery hook.
// The caller remains responsible for propagating the panic.
func CaptureRecovered(client *Client, recovered any) {
	if client == nil || recovered == nil {
		return
	}
	// A transport's recovery hook must not feed another panic into the exporter.
	if callingFrame("CaptureRecovered", "(*Client).export") != "" {
		client.droppedReentrant.Add(1)
		return
	}

	env := Envelope{Level: "fatal", ErrorType: "Panic", Message: panicMessage(recovered)}
	var pcs [32]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if f.Function != "runtime.gopanic" && !strings.HasSuffix(f.Function, ".RecoverAndRepanic") {
			env.Frames = append(env.Frames, sourceFrame(f))
		}
		if !more {
			break
		}
	}
	client.CaptureEnvelope(env)
}

func panicMessage(recovered any) (message string) {
	// Match built-in types exactly. Named application types may have methods
	// that block, panic, or enter the logger again.
	switch v := recovered.(type) {
	case nil:
		return "panic(<nil>)"
	case string:
		return v
	case []byte:
		return string(v[:min(len(v), messageLimit)])
	case bool:
		return strconv.FormatBool(v)
	case int, int8, int16, int32, int64:
		return strconv.FormatInt(reflect.ValueOf(v).Int(), 10)
	case uint, uint8, uint16, uint32, uint64, uintptr:
		return strconv.FormatUint(reflect.ValueOf(v).Uint(), 10)
	case float32:
		return strconv.FormatFloat(float64(v), 'g', -1, 32)
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}

	t := reflect.TypeOf(recovered)
	message = "panic(" + t.String() + ")"
	if err, ok := recovered.(error); ok {
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		// errors.Join also lives in errors, but formats arbitrary child errors.
		if t.PkgPath() == "runtime" || (t.PkgPath() == "errors" && t.Name() == "errorString") {
			// A typed nil or zero-value runtime error can itself panic.
			defer func() { _ = recover() }()
			return err.Error()
		}
	}
	return message
}

func sourceFrame(f runtime.Frame) Frame {
	start := strings.LastIndexByte(f.Function, '/') + 1
	pkg, _, _ := strings.Cut(f.Function[start:], ".")
	return Frame{
		Module:   f.Function[:start+len(pkg)],
		Function: f.Function,
		Path:     f.File,
		Line:     uint32(max(f.Line, 0)),
		InApp:    !strings.HasPrefix(f.Function, "runtime."),
	}
}
