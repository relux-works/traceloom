package traceloom

import (
	"fmt"
	"runtime"
	"strings"
)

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
	// Formatting a panic value can itself enter application recovery code.
	if !client.recovering.CompareAndSwap(false, true) {
		client.droppedReentrant.Add(1)
		return
	}
	defer client.recovering.Store(false)

	env := Envelope{Level: "fatal", ErrorType: "Panic", Message: fmt.Sprint(recovered)}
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
