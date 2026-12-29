package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// deafInstance stops taking frames once deaf is set: a heartbeat then blocks
// until the instance is closed, so the frame queue fills behind it.
type deafInstance struct {
	net.Conn
	deaf     atomic.Bool
	released chan struct{}
	once     sync.Once
}

func (d *deafInstance) Write(p []byte) (int, error) {
	if d.deaf.Load() {
		<-d.released
		return 0, net.ErrClosed
	}
	if bytes.Contains(p, []byte(`"kind":"heartbeat"`)) {
		return len(p), nil
	}
	return d.Conn.Write(p)
}

func (d *deafInstance) Close() error {
	d.once.Do(func() { close(d.released) })
	return d.Conn.Close()
}
func (*deafInstance) Name() string                                 { return "fixture" }
func (*deafInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

// An attempt that starts draining because a heartbeat could not be queued
// ends its program in that same transition, as every other way into teardown
// does: the program's grant closes, its host tool is cancelled as teardown, and
// what the box still sends about the program is recorded, not refused as a
// frame error. See PROTOCOL.md, "Complete E5 audit and `OutputSink`
// preservation across crossing and racing teardown paths" and "Nested
// dispatch, cancellation, and teardown".
func TestDrainingAfterARejectedHeartbeatEndsTheProgram(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(map[bool]string{false: "program_running", true: "host_tool_running"}[nested], func(t *testing.T) {
			var mu sync.Mutex
			var audits []LocalToolAudit
			var chunks []OutputChunk
			cm := &CodeMode{
				LocalTools: []string{LocalToolExecPython},
				Grant:      &ProgramGrant{Tools: map[string]json.RawMessage{"lookup": nil}, MaxCalls: 2, Timeout: 3 * time.Second},
				Output:     OutputConfig{MaxModelBytes: 256, MaxAuditBytes: 1024, OutputSink: func(c OutputChunk) { mu.Lock(); chunks = append(chunks, c); mu.Unlock() }},
				OnAudit:    func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			}
			toolCancelled := make(chan error, 1)
			running := make(chan struct{})
			a, b := net.Pipe()
			t.Cleanup(func() { _ = b.Close() })
			inst := &deafInstance{Conn: a, released: make(chan struct{})}
			h := teardownHost(inst, func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}, Config{Heartbeat: 2 * time.Millisecond, Lease: 5 * time.Second, Grace: 2 * time.Second})
			h.Profile.LocalTools = []string{LocalToolExecPython}
			h.CodeMode = cm
			h.Tool = func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				close(running)
				<-ctx.Done()
				toolCancelled <- context.Cause(ctx)
				return ToolResult{}, CallbackError{Interrupted: true}
			}
			in := sample()
			in.Tools = []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
				{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			t.Cleanup(cancel)
			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, in); done <- completion{r, e} }()

			dec := json.NewDecoder(b)
			var start Start
			require.NoError(t, dec.Decode(&start))
			send(t, b, inferFrame)
			var r1, r2 Response
			require.NoError(t, dec.Decode(&r1))
			send(t, b, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
			require.NoError(t, dec.Decode(&r2))
			var spec LocalExecSpec
			require.NoError(t, StrictDecode(r2.Body, &spec))
			next := 3
			if nested {
				call, err := json.Marshal(Event{Kind: "tool", ID: next, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
				require.NoError(t, err)
				send(t, b, string(call))
				<-running
				next++
			}
			inst.deaf.Store(true)
			if nested {
				select {
				case cause := <-toolCancelled:
					require.ErrorIs(t, cause, ErrTeardown)
				case <-time.After(time.Second):
					t.Error("the program's host tool still runs while the attempt drains")
				}
			} else {
				time.Sleep(500 * time.Millisecond) // the 64-frame queue is full long before
			}

			if !nested {
				// A host tool call the program had already made.
				call, err := json.Marshal(Event{Kind: "tool", ID: next, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
				require.NoError(t, err)
				send(t, b, string(call))
				next++
			}
			send(t, b, `{"kind":"local_output","id":2,"seq":1,"stream":"stdout","data":"last words"}`)
			send(t, b, `{"kind":"local_exit","id":2}`)
			body, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 10, ObservedBytes: 10, DurationMS: 9})
			audit, _ := json.Marshal(Event{Kind: "local_audit", ID: next, Name: LocalToolExecPython, Body: body})
			send(t, b, string(audit))
			_ = b.Close()

			res := <-done
			require.ErrorIs(t, res.err, ErrTransport)
			require.NotErrorIs(t, res.err, ErrFrame)
			require.NotErrorIs(t, res.err, ErrGrant)
			mu.Lock()
			defer mu.Unlock()
			require.Len(t, chunks, 1)
			if !nested {
				select {
				case <-running:
					t.Error("a host tool was dispatched while the attempt drained")
				default:
				}
			}
			var program []LocalToolAudit
			for _, a := range audits {
				if a.Tool == LocalToolExecPython {
					program = append(program, a)
				}
			}
			require.Len(t, program, 1)
			require.Equal(t, "last words", program[0].Stdout)
			require.EqualValues(t, 9, program[0].DurationMS)
			require.Equal(t, "error", program[0].Status)
		})
	}
}

// PROTOCOL.md, "Frames that cross a drain": a frame the box sent before it
// could know that the host had stopped is not a frame error. It is not
// dispatched, and a failure the box reports is the attempt's own.
func TestFramesThatCrossADrainAreNotFrameErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		frame string
		want  error
	}{
		"first_request":   {inferFrame, ErrTransport},
		"failed_start":    {`{"kind":"failure","reason":"sandbox"}`, ErrSandbox},
		"start_mismatch":  {`{"kind":"failure","reason":"start"}`, ErrStart},
		"invalid_request": {`{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`, ErrFrame},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			t.Cleanup(func() { _ = b.Close() })
			inst := &deafInstance{Conn: a, released: make(chan struct{})}
			var modelCalled atomic.Bool
			h := teardownHost(inst, func(context.Context, Conversation) (Answer, CallbackError) {
				modelCalled.Store(true)
				return Answer{Text: "ok"}, CallbackError{}
			}, Config{Heartbeat: 2 * time.Millisecond, Lease: 5 * time.Second, Grace: 2 * time.Second})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			t.Cleanup(cancel)
			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
			var start Start
			require.NoError(t, json.NewDecoder(b).Decode(&start))
			inst.deaf.Store(true)
			time.Sleep(500 * time.Millisecond)
			send(t, b, tc.frame)
			_ = b.Close()
			res := <-done
			require.ErrorIs(t, res.err, tc.want)
			if tc.want != ErrFrame {
				require.NotErrorIs(t, res.err, ErrFrame)
			}
			require.False(t, modelCalled.Load())
		})
	}
	for reason, want := range map[string]error{"start": ErrStart, "sandbox": ErrSandbox} {
		t.Run("session/"+reason, func(t *testing.T) {
			o := newPhaseOwner(t, sessionStarting)
			_, _ = o.handleOp(writeFailedOp{err: errWorkerWrite})
			require.Equal(t, sessionDraining, o.state)
			done, err := o.onFrame(sessionFrame{event: Event{Kind: "failure", Reason: reason}, size: 40})
			require.True(t, done)
			require.ErrorIs(t, err, want)
			o = newPhaseOwner(t, sessionOpen)
			_, _ = o.handleOp(writeFailedOp{err: errWorkerWrite})
			_, err = o.onFrame(sessionFrame{event: Event{Kind: "failure", Reason: reason}, size: 40})
			require.ErrorIs(t, err, ErrFrame)
		})
	}
}
