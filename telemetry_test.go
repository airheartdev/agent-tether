package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type spyTelemetry struct {
	mu             sync.Mutex
	attempts       []AttemptStart
	startups       int
	startupEnded   int
	startupErr     string
	startupEndedAt time.Time
	models         []ModelCallInfo
	tools          []ToolCallInfo
	refusals       []string
	limits         []string
	ended          int
	lastErr        string
	lastRes        AttemptOutcome
}

func (s *spyTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	s.mu.Lock()
	s.attempts = append(s.attempts, info)
	s.mu.Unlock()
	return ctx, s
}
func (s *spyTelemetry) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	s.mu.Lock()
	s.startups++
	s.mu.Unlock()
	return ctx, func(out StartupOutcome) {
		s.mu.Lock()
		s.startupEnded++
		s.startupErr = out.ErrorCategory
		s.startupEndedAt = out.EndedAt
		s.mu.Unlock()
	}
}
func (s *spyTelemetry) startupStatus() (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startupEnded, s.startupErr
}
func (s *spyTelemetry) startupEndTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startupEndedAt
}
func (s *spyTelemetry) StartModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	s.mu.Lock()
	s.models = append(s.models, info)
	s.mu.Unlock()
	return ctx, func(ModelCallOutcome) {}
}
func (s *spyTelemetry) StartToolCall(ctx context.Context, info ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	s.mu.Lock()
	s.tools = append(s.tools, info)
	s.mu.Unlock()
	return ctx, func(ToolCallOutcome) {}
}
func (s *spyTelemetry) RecordRefusal(_ context.Context, kind, category string) {
	s.mu.Lock()
	s.refusals = append(s.refusals, kind+":"+category)
	s.mu.Unlock()
}
func (s *spyTelemetry) RecordLimitHit(_ context.Context, limit string) {
	s.mu.Lock()
	s.limits = append(s.limits, limit)
	s.mu.Unlock()
}
func (s *spyTelemetry) End(_ context.Context, res AttemptOutcome, errCat string) {
	s.mu.Lock()
	s.ended++
	s.lastRes = res
	s.lastErr = errCat
	s.mu.Unlock()
}

func TestTelemetryHookMetadataNeverEntersBox(t *testing.T) {
	spy := &spyTelemetry{}
	s := syntheticStarter{peer: make(chan net.Conn, 1)}
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter: s,
			Codec:   syntheticCodec{},
		},
		Authority: &grant{},
		Telemetry: spy,
		Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"secret-arg"}`)}}, CallbackError{}
			}
			return Answer{Text: "final-answer"}, CallbackError{}
		},
		Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "tool-output"}, CallbackError{}
		},
	}

	ctx, cancel := context.WithTimeout(WithTelemetryMetadata(t.Context(), map[string]string{
		"tenant":     "acme",
		"session":    "sess-42",
		"request_id": "req-99",
	}), 5*time.Second)
	defer cancel()

	done := make(chan completion, 1)
	go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

	conn := <-s.peer
	defer conn.Close()
	rawLine := make([]byte, 0, 4096)
	buf := make([]byte, 1)
	for {
		n, err := conn.Read(buf)
		require.NoError(t, err)
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			rawLine = append(rawLine, buf[0])
		}
	}
	// C2/F3 invariant: metadata is NEVER serialized into the box start frame.
	require.NotContains(t, string(rawLine), "acme")
	require.NotContains(t, string(rawLine), "sess-42")
	require.NotContains(t, string(rawLine), "req-99")

	dec := json.NewDecoder(conn)
	send(t, conn, inferFrame)
	var r1, r2, r3 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"secret-arg"}}`)
	require.NoError(t, dec.Decode(&r2))
	send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, dec.Decode(&r3))
	require.True(t, r3.Final)
	send(t, conn, exitFrame)

	got := <-done
	require.NoError(t, got.err)
	require.Len(t, spy.attempts, 1)
	require.Equal(t, map[string]string{"tenant": "acme", "session": "sess-42", "request_id": "req-99"}, spy.attempts[0].Metadata)
	require.Equal(t, 1, spy.startups)
	require.Len(t, spy.models, 2)
	require.Len(t, spy.tools, 1)
	require.Equal(t, "lookup", spy.tools[0].Name)
	require.Empty(t, spy.refusals)
	require.Equal(t, 1, spy.ended)
}

func TestTelemetryHookRecordsRefusalAndLimitHit(t *testing.T) {
	spy := &spyTelemetry{}
	s := syntheticStarter{peer: make(chan net.Conn, 1)}
	digest := "sha256:" + strings.Repeat("a", 64)
	in := sample()
	in.MaxTurns = 1
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter: s,
			Codec:   syntheticCodec{},
		},
		Authority: &grant{},
		Telemetry: spy,
		Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
		},
		Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok"}, CallbackError{}
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() { r, e := h.Run(ctx, in); done <- completion{r, e} }()

	conn := <-s.peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	send(t, conn, inferFrame)
	var r1, r2, r3 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
	require.NoError(t, dec.Decode(&r2))
	// Second inference exceeds MaxTurns=1 -> refusal(limit) + limit hit(turns).
	send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "refuse", r3.Kind)
	require.Equal(t, "limit", r3.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	got := <-done
	require.True(t, errors.Is(got.err, ErrLimit))
	require.Equal(t, 1, got.result.ModelCalls)
	require.Equal(t, 1, got.result.ToolCalls)
	require.Len(t, spy.models, 1)
	require.Len(t, spy.tools, 1)
	require.Contains(t, spy.refusals, "infer:limit")
	require.Contains(t, spy.limits, "turns")
}

func TestTraceparentNeverEntersBox(t *testing.T) {
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	spy := &spyTelemetry{}
	s := syntheticStarter{peer: make(chan net.Conn, 1)}
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter: s,
			Codec:   syntheticCodec{},
		},
		Authority: &grant{},
		Telemetry: spy,
		Model:     finalModel,
		Tool:      noTool,
	}

	ctx, cancel := context.WithTimeout(WithTraceparent(t.Context(), tp), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

	conn := <-s.peer
	defer conn.Close()
	rawLine := make([]byte, 0, 4096)
	buf := make([]byte, 1)
	for {
		n, err := conn.Read(buf)
		require.NoError(t, err)
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			rawLine = append(rawLine, buf[0])
		}
	}
	require.NotContains(t, string(rawLine), "4bf92f3577b34da6a3ce929d0e0e4736")
	require.NotContains(t, string(rawLine), "00f067aa0ba902b7")

	dec := json.NewDecoder(conn)
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, exitFrame)
	require.NoError(t, (<-done).err)
	require.Len(t, spy.attempts, 1)
	require.Equal(t, tp, spy.attempts[0].Traceparent)
}

func TestRefusedRequestsDoNotInflateCallCounts(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("first_infer_refused", func(t *testing.T) {
		var obs Observation
		spy := &spyTelemetry{}
		var modelExecs, toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Observer:  func(o Observation) { obs = o },
			Telemetry: spy,
			Model: func(ctx context.Context, c Conversation) (Answer, CallbackError) {
				modelExecs++
				return finalModel(ctx, c)
			},
			Tool: func(ctx context.Context, c Call) (ToolResult, CallbackError) {
				toolExecs++
				return noTool(ctx, c)
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, `{"kind":"infer","id":1,"route":"wrong","query":"none","body":{"valid":true}}`)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		require.Equal(t, "refuse", r1.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrAuxiliary)
		require.Equal(t, 1, got.result.Calls)
		require.Equal(t, 0, modelExecs)
		require.Equal(t, 0, toolExecs)
		require.Equal(t, 0, got.result.ModelCalls)
		require.Equal(t, 0, got.result.ToolCalls)
		require.Equal(t, 0, obs.ModelCalls)
		require.Equal(t, 0, obs.ToolCalls)
		require.Empty(t, spy.models)
		require.Empty(t, spy.tools)
		require.Equal(t, []string{"infer:auxiliary"}, spy.refusals)
	})

	t.Run("max_turns_refused_infer", func(t *testing.T) {
		var obs Observation
		spy := &spyTelemetry{}
		var modelExecs, toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		in := sample()
		in.MaxTurns = 1
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Observer:  func(o Observation) { obs = o },
			Telemetry: spy,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				modelExecs++
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				toolExecs++
				return ToolResult{Text: "ok"}, CallbackError{}
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, in); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1, r2, r3 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, dec.Decode(&r2))
		send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrLimit)
		require.Equal(t, 3, got.result.Calls)
		require.Equal(t, 1, modelExecs)
		require.Equal(t, 1, toolExecs)
		require.Equal(t, 1, got.result.ModelCalls)
		require.Equal(t, 1, got.result.ToolCalls)
		require.Equal(t, 1, obs.ModelCalls)
		require.Equal(t, 1, obs.ToolCalls)
		require.Len(t, spy.models, 1)
		require.Len(t, spy.tools, 1)
		require.Equal(t, []string{"infer:limit"}, spy.refusals)
		require.Equal(t, []string{"turns"}, spy.limits)
	})

	t.Run("unapproved_tool_refused", func(t *testing.T) {
		var obs Observation
		spy := &spyTelemetry{}
		var modelExecs, toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Observer:  func(o Observation) { obs = o },
			Telemetry: spy,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				modelExecs++
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				toolExecs++
				return ToolResult{Text: "ok"}, CallbackError{}
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1, r2 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"wrong_tool","body":{}}`)
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "refuse", r2.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrTool)
		require.Equal(t, 2, got.result.Calls)
		require.Equal(t, 1, modelExecs)
		require.Equal(t, 0, toolExecs)
		require.Equal(t, 1, got.result.ModelCalls)
		require.Equal(t, 0, got.result.ToolCalls)
		require.Equal(t, 1, obs.ModelCalls)
		require.Equal(t, 0, obs.ToolCalls)
		require.Len(t, spy.models, 1)
		require.Empty(t, spy.tools)
		require.Equal(t, []string{"tool:tool"}, spy.refusals)
	})

	t.Run("mismatched_tool_args_refused", func(t *testing.T) {
		var obs Observation
		spy := &spyTelemetry{}
		var modelExecs, toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Observer:  func(o Observation) { obs = o },
			Telemetry: spy,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				modelExecs++
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"expected"}`)}}, CallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				toolExecs++
				return ToolResult{Text: "ok"}, CallbackError{}
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1, r2 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"tampered"}}`)
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "refuse", r2.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrTool)
		require.Equal(t, 2, got.result.Calls)
		require.Equal(t, 1, modelExecs)
		require.Equal(t, 0, toolExecs)
		require.Equal(t, 1, got.result.ModelCalls)
		require.Equal(t, 0, got.result.ToolCalls)
		require.Equal(t, 1, obs.ModelCalls)
		require.Equal(t, 0, obs.ToolCalls)
		require.Len(t, spy.models, 1)
		require.Empty(t, spy.tools)
		require.Equal(t, []string{"tool:tool"}, spy.refusals)
	})
}

func TestCentralizedRefusalAndLimitMetricsCountOnce(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	makeHost := func(s syntheticStarter, spy *spyTelemetry, model Model, tool Tool) Host {
		return Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: spy,
			Model:     model,
			Tool:      tool,
		}
	}

	t.Run("listener_auxiliary", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel, noTool)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, `{"kind":"failure","reason":"listener","category":"auxiliary"}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrListener)
		require.ErrorIs(t, got.err, ErrAuxiliary)
		require.Equal(t, []string{"listener:auxiliary"}, spy.refusals)
		require.Empty(t, spy.limits)
	})

	t.Run("listener_size", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel, noTool)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, `{"kind":"failure","reason":"listener","category":"size"}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrListener)
		require.Equal(t, []string{"listener:size"}, spy.refusals)
		require.Equal(t, []string{"frame_size"}, spy.limits)
	})

	t.Run("concurrency_failure", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel, noTool)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, `{"kind":"failure","reason":"concurrency"}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrConcurrent)
		require.Equal(t, []string{"concurrency:concurrency"}, spy.refusals)
		require.Equal(t, []string{"concurrency"}, spy.limits)
	})

	t.Run("terminal_inbound_frame_size", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel, noTool)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		// Oversized write may observe closed pipe once readWorker hits ErrTooLong.
		_, _ = conn.Write([]byte(`{"kind":"infer","id":1,"route":"inference","query":"none","body":{"pad":"` + strings.Repeat("a", MaxFrame) + `"}}` + "\n"))
		got := <-done
		require.ErrorIs(t, got.err, ErrSize)
		require.Empty(t, spy.refusals)
		require.Equal(t, []string{"frame_size"}, spy.limits)
	})

	t.Run("dispatch_size_counted_once", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
		}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: strings.Repeat("x", MaxFrame+16)}, CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1, r2 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "refuse", r2.Kind)
		require.Equal(t, "size", r2.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrSize)
		require.Equal(t, []string{"tool:size"}, spy.refusals)
		require.Equal(t, []string{"frame_size"}, spy.limits)
	})

	t.Run("post_final_oom_recorded_once", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel, noTool)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"exited","reason":"oom","evidence":{"signal":9,"sent":false,"before":0,"after":1},"late":0}`)
		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, "oom", got.result.Reason)
		require.Equal(t, []string{"oom"}, spy.limits)
	})
}

func TestStartupTelemetryWaitsForReadinessOrStartupFailure(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	makeHost := func(s syntheticStarter, spy *spyTelemetry, model Model) Host {
		return Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: spy,
			Model:     model,
			Tool:      noTool,
		}
	}

	t.Run("runner_start_failure", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		ended, _ := spy.startupStatus()
		require.Equal(t, 0, ended, "startup must not end before runner readiness or failure")

		send(t, conn, `{"kind":"failure","reason":"start"}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrStart)
		ended, serr := spy.startupStatus()
		require.Equal(t, 1, ended)
		require.Equal(t, "start", serr)
	})

	t.Run("runner_sandbox_failure", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := makeHost(s, spy, finalModel)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		ended, _ := spy.startupStatus()
		require.Equal(t, 0, ended, "startup must not end before runner confinement/launch")

		send(t, conn, `{"kind":"failure","reason":"sandbox"}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrSandbox)
		ended, serr := spy.startupStatus()
		require.Equal(t, 1, ended)
		require.Equal(t, "sandbox", serr)
	})

	t.Run("ends_on_readiness_and_stays_ok_if_later_call_fails", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		var modelStartedAt time.Time
		h := makeHost(s, spy, func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			modelStartedAt = time.Now()
			return Answer{}, CallbackError{Independent: errors.New("provider down")}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		ended, _ := spy.startupStatus()
		require.Equal(t, 0, ended)

		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		require.Equal(t, "refuse", r1.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrProvider)
		ended, serr := spy.startupStatus()
		require.Equal(t, 1, ended)
		require.Empty(t, serr)
		startupEndedAt := spy.startupEndTime()
		require.False(t, startupEndedAt.IsZero())
		require.False(t, startupEndedAt.After(modelStartedAt), "startup readiness timestamp must precede model callback execution")
	})
}

type blockingTelemetry struct {
	spyTelemetry
	onAttempt     func(context.Context) context.Context
	onStartup     func(context.Context) context.Context
	onModel       func(context.Context) context.Context
	onTool        func(context.Context) context.Context
	modelEnd      int
	toolEnd       int
	modelOutcomes []ModelCallOutcome
	toolOutcomes  []ToolCallOutcome
}

func (b *blockingTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	ctx, _ = b.spyTelemetry.StartAttempt(ctx, info)
	if b.onAttempt != nil {
		ctx = b.onAttempt(ctx)
	}
	return ctx, b
}

func (b *blockingTelemetry) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	ctx, end := b.spyTelemetry.StartStartup(ctx)
	if b.onStartup != nil {
		ctx = b.onStartup(ctx)
	}
	return ctx, end
}

func (b *blockingTelemetry) StartModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	ctx, _ = b.spyTelemetry.StartModelCall(ctx, info)
	if b.onModel != nil {
		ctx = b.onModel(ctx)
	}
	return ctx, func(out ModelCallOutcome) {
		b.mu.Lock()
		b.modelEnd++
		b.modelOutcomes = append(b.modelOutcomes, out)
		b.mu.Unlock()
	}
}

func (b *blockingTelemetry) StartToolCall(ctx context.Context, info ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	ctx, _ = b.spyTelemetry.StartToolCall(ctx, info)
	if b.onTool != nil {
		ctx = b.onTool(ctx)
	}
	return ctx, func(out ToolCallOutcome) {
		b.mu.Lock()
		b.toolEnd++
		b.toolOutcomes = append(b.toolOutcomes, out)
		b.mu.Unlock()
	}
}

func TestCancellationDuringBlockingTelemetryHookPreventsCallbacks(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("inferWithHook_rechecks_after_onDispatch", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		var called bool
		loop, err := newLoop(sample(), func(context.Context, Conversation) (Answer, CallbackError) {
			called = true
			return finalModel(t.Context(), Conversation{})
		}, noTool, syntheticCodec{})
		require.NoError(t, err)

		_, err = loop.inferWithHook(ctx, "inference", "none", json.RawMessage(`{"valid":true}`), func(c context.Context) (context.Context, error) {
			cancel(ErrLease)
			// Return a detached context to ensure original ctx cancellation is still enforced.
			return context.Background(), nil
		})
		require.ErrorIs(t, err, ErrLease)
		require.False(t, called, "model callback must not start after revocation during onDispatch")
		require.Equal(t, 0, loop.turns)
	})

	t.Run("invokeWithHook_rechecks_after_onDispatch", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		var toolCalled bool
		loop, err := newLoop(sample(), func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
		}, func(context.Context, Call) (ToolResult, CallbackError) {
			toolCalled = true
			return ToolResult{Text: "ok"}, CallbackError{}
		}, syntheticCodec{})
		require.NoError(t, err)
		_, err = loop.inferWithHook(ctx, "inference", "none", json.RawMessage(`{"valid":true}`), nil)
		require.NoError(t, err)

		_, err = loop.invokeWithHook(ctx, "lookup", json.RawMessage(`{}`), func(c context.Context) (context.Context, error) {
			cancel(ErrLease)
			return context.Background(), nil
		})
		require.ErrorIs(t, err, ErrLease)
		require.False(t, toolCalled, "tool callback must not start after revocation during onDispatch")
		require.Equal(t, 0, loop.toolCalls)
	})

	t.Run("host_model_callback_not_started_after_revocation_in_StartModelCall", func(t *testing.T) {
		hookEntered := make(chan struct{})
		releaseHook := make(chan struct{})
		tel := &blockingTelemetry{
			onModel: func(c context.Context) context.Context {
				close(hookEntered)
				<-releaseHook
				return c
			},
		}
		var modelExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				modelExecs++
				return Answer{Text: "must-not-run"}, CallbackError{}
			},
			Tool: noTool,
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, timeoutCancel := context.WithTimeout(ctx, 5*time.Second)
		defer timeoutCancel()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, inferFrame)

		<-hookEntered
		cancel(ErrLease)
		// Wait briefly for supervisor teardown to observe cancellation, then unblock hook.
		<-ctx.Done()
		close(releaseHook)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Equal(t, 0, modelExecs, "model callback must not execute after revocation during StartModelCall")
		require.Equal(t, 0, got.result.ModelCalls)
		require.Equal(t, 1, tel.modelEnd, "started model span must still be ended")
		require.Len(t, tel.modelOutcomes, 1)
		require.True(t, tel.modelOutcomes[0].Aborted, "cancelled StartModelCall must report Aborted=true")
		require.Equal(t, "lease", tel.modelOutcomes[0].ErrorCategory)
	})

	t.Run("host_tool_callback_not_started_after_revocation_in_StartToolCall", func(t *testing.T) {
		hookEntered := make(chan struct{})
		releaseHook := make(chan struct{})
		tel := &blockingTelemetry{
			onTool: func(c context.Context) context.Context {
				close(hookEntered)
				<-releaseHook
				return c
			},
		}
		var toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				toolExecs++
				return ToolResult{Text: "must-not-run"}, CallbackError{}
			},
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, timeoutCancel := context.WithTimeout(ctx, 5*time.Second)
		defer timeoutCancel()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)

		<-hookEntered
		cancel(ErrLease)
		<-ctx.Done()
		close(releaseHook)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Equal(t, 0, toolExecs, "tool callback must not execute after revocation during StartToolCall")
		require.Equal(t, 0, got.result.ToolCalls)
		require.Equal(t, 1, tel.toolEnd, "started tool span must still be ended")
		require.Len(t, tel.toolOutcomes, 1)
		require.True(t, tel.toolOutcomes[0].Aborted, "cancelled StartToolCall must report Aborted=true")
		require.Equal(t, "lease", tel.toolOutcomes[0].ErrorCategory)
	})

	t.Run("host_starter_not_called_after_revocation_in_StartAttempt_or_StartStartup", func(t *testing.T) {
		for _, hook := range []string{"StartAttempt", "StartStartup"} {
			t.Run(hook, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				ctx, timeoutCancel := context.WithTimeout(ctx, 5*time.Second)
				defer timeoutCancel()

				tel := &blockingTelemetry{}
				if hook == "StartAttempt" {
					tel.onAttempt = func(c context.Context) context.Context {
						cancel(ErrLease)
						return context.Background()
					}
				} else {
					tel.onStartup = func(c context.Context) context.Context {
						cancel(ErrLease)
						return context.Background()
					}
				}
				starter := &forbiddenStarter{}
				h := Host{
					Profile: Profile{
						ID:      "fixture",
						Policy:  digest,
						Runtime: runscForTest,
						Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
						Starter: starter,
						Codec:   syntheticCodec{},
					},
					Authority: &grant{},
					Telemetry: tel,
					Model:     finalModel,
					Tool:      noTool,
				}
				_, err := h.Run(ctx, sample())
				require.ErrorIs(t, err, ErrLease)
				require.False(t, starter.called, "Starter.Start must not run after revocation during %s", hook)
				require.Equal(t, 1, tel.ended, "attempt telemetry End must still run")
				if hook == "StartStartup" {
					ended, serr := tel.startupStatus()
					require.Equal(t, 1, ended)
					require.Equal(t, "lease", serr)
				}
			})
		}
	})
}

// G5: telemetry hooks can delay execution past Authority revocation
// without cancelling the parent context; Host must recheck Authority before
// launching the sandbox (StartAttempt/StartStartup) and before invoking
// Model/Tool callbacks (StartModelCall/StartToolCall).
func TestAuthorityRevocationDuringTelemetryHooksWithoutContextCancel(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	for _, hook := range []string{"StartAttempt", "StartStartup"} {
		t.Run(hook, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()

			g := &grant{}
			var startupCalled bool
			tel := &blockingTelemetry{}
			if hook == "StartAttempt" {
				tel.onAttempt = func(c context.Context) context.Context {
					g.lost.Store(true)
					return c
				}
				tel.onStartup = func(c context.Context) context.Context {
					startupCalled = true
					return c
				}
			} else {
				tel.onStartup = func(c context.Context) context.Context {
					startupCalled = true
					g.lost.Store(true)
					return c
				}
			}
			starter := &forbiddenStarter{}
			h := Host{
				Profile: Profile{
					ID:      "fixture",
					Policy:  digest,
					Runtime: runscForTest,
					Config:  cfg,
					Starter: starter,
					Codec:   syntheticCodec{},
				},
				Authority: g,
				Telemetry: tel,
				Model:     finalModel,
				Tool:      noTool,
			}
			_, err := h.Run(ctx, sample())
			require.ErrorIs(t, err, ErrLease)
			require.False(t, starter.called, "Starter.Start must not run after authority revocation during %s", hook)
			require.Equal(t, 1, tel.ended, "attempt telemetry End must still run")
			if hook == "StartAttempt" {
				require.False(t, startupCalled, "StartStartup must not run after authority revocation during StartAttempt")
			} else {
				ended, serr := tel.startupStatus()
				require.Equal(t, 1, ended)
				require.Equal(t, "lease", serr)
			}
		})
	}

	t.Run("StartModelCall", func(t *testing.T) {
		g := &grant{}
		tel := &blockingTelemetry{
			onModel: func(c context.Context) context.Context {
				g.lost.Store(true)
				return c
			},
		}
		var modelExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: g,
			Telemetry: tel,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				modelExecs++
				return Answer{Text: "must-not-run"}, CallbackError{}
			},
			Tool: noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, inferFrame)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Equal(t, 0, modelExecs, "Model callback must not run after authority revocation during StartModelCall")
		require.Equal(t, 0, got.result.ModelCalls)
		require.Equal(t, 1, tel.modelEnd)
		require.Len(t, tel.modelOutcomes, 1)
		require.True(t, tel.modelOutcomes[0].Aborted)
		require.Equal(t, "lease", tel.modelOutcomes[0].ErrorCategory)
	})

	t.Run("StartToolCall", func(t *testing.T) {
		g := &grant{}
		tel := &blockingTelemetry{
			onTool: func(c context.Context) context.Context {
				g.lost.Store(true)
				return c
			},
		}
		var toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: g,
			Telemetry: tel,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				toolExecs++
				return ToolResult{Text: "must-not-run"}, CallbackError{}
			},
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Equal(t, 0, toolExecs, "Tool callback must not run after authority revocation during StartToolCall")
		require.Equal(t, 0, got.result.ToolCalls)
		require.Equal(t, 1, tel.toolEnd)
		require.Len(t, tel.toolOutcomes, 1)
		require.True(t, tel.toolOutcomes[0].Aborted)
		require.Equal(t, "lease", tel.toolOutcomes[0].ErrorCategory)
	})
}

type oomCountingInstance struct {
	net.Conn
	oomCalls *int
}

func (oomCountingInstance) Name() string { return "oom-counting-fixture" }
func (i oomCountingInstance) OOMKilled(context.Context) (bool, int, error) {
	*i.oomCalls++
	return false, 0, nil
}

type oomCountingStarter struct {
	peer     chan net.Conn
	oomCalls *int
}

func (s oomCountingStarter) Start(context.Context, Isolation) (Instance, error) {
	a, b := net.Pipe()
	s.peer <- b
	return oomCountingInstance{Conn: a, oomCalls: s.oomCalls}, nil
}

func TestWrappedCallbackErrorsDoNotMisreportHostLimitsOrRefusals(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	sentinels := []struct {
		name string
		err  error
	}{
		{"limit", ErrLimit},
		{"size", ErrSize},
		{"concurrent", ErrConcurrent},
		{"oom", ErrOOM},
		{"lease", ErrLease},
		{"deadline", context.DeadlineExceeded},
		{"compaction", ErrCompaction},
		{"auxiliary", ErrAuxiliary},
		{"transport", ErrTransport},
		{"teardown", ErrTeardown},
	}

	for _, kind := range []string{"model", "tool"} {
		for _, tc := range sentinels {
			t.Run(kind+"_"+tc.name, func(t *testing.T) {
				spy := &spyTelemetry{}
				var oomCalls int
				s := oomCountingStarter{peer: make(chan net.Conn, 1), oomCalls: &oomCalls}
				wrapped := fmt.Errorf("upstream %s failure: %w", kind, tc.err)
				h := Host{
					Profile: Profile{
						ID:      "fixture",
						Policy:  digest,
						Runtime: runscForTest,
						Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
						Starter: s,
						Codec:   syntheticCodec{},
					},
					Authority: &grant{},
					Telemetry: spy,
					Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
						if kind == "model" {
							return Answer{}, CallbackError{Independent: wrapped}
						}
						return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
					},
					Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
						return ToolResult{}, CallbackError{Independent: wrapped}
					},
				}

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				done := make(chan completion, 1)
				go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

				conn := <-s.peer
				defer conn.Close()
				dec := json.NewDecoder(conn)
				var start Start
				require.NoError(t, dec.Decode(&start))
				send(t, conn, inferFrame)
				var r1 Response
				require.NoError(t, dec.Decode(&r1))
				if kind == "tool" {
					require.Equal(t, "reply", r1.Kind)
					send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
					var r2 Response
					require.NoError(t, dec.Decode(&r2))
					require.Equal(t, "refuse", r2.Kind)
					require.Equal(t, "tool", r2.Category)
				} else {
					require.Equal(t, "refuse", r1.Kind)
					require.Equal(t, "provider", r1.Category)
				}
				send(t, conn, `{"kind":"failure","reason":"refused"}`)

				got := <-done
				// HOST-3: callers still observe both the host cause and independent callback error.
				if kind == "model" {
					require.ErrorIs(t, got.err, ErrProvider)
					require.Equal(t, []string{"infer:provider"}, spy.refusals)
				} else {
					require.ErrorIs(t, got.err, ErrTool)
					require.Equal(t, []string{"tool:tool"}, spy.refusals)
				}
				require.ErrorIs(t, got.err, tc.err)
				require.Empty(t, spy.limits, "independent callback error %s must not trigger host limit hits", tc.name)
				require.Equal(t, 0, oomCalls, "independent callback ErrTransport must not trigger container OOM inspection")
			})
		}
	}

	t.Run("real_host_limit_recorded_while_callback_limit_ignored", func(t *testing.T) {
		spy := &spyTelemetry{}
		entered := make(chan struct{})
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter: s,
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: spy,
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				close(entered)
				<-ctx.Done()
				// Independent callback error wraps ErrOOM while the real host failure is ErrConcurrent.
				return Answer{}, CallbackError{Independent: fmt.Errorf("callback saw: %w", ErrOOM), NotSent: true}
			},
			Tool: noTool,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, inferFrame)
		<-entered
		send(t, conn, `{"kind":"failure","reason":"concurrency"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrConcurrent)
		require.ErrorIs(t, got.err, ErrOOM) // HOST-3: still retained for callers
		require.Equal(t, []string{"concurrency"}, spy.limits, "only the initiating host limit (concurrency) must be recorded")
	})

	t.Run("initiatingCause_handles_wrappers_joins_and_uncomparable_errors", func(t *testing.T) {
		joined := errors.Join(ErrLease, &AttemptError{Cause: ErrProvider, Callback: ErrOOM})
		c := initiatingCause(joined)
		require.ErrorIs(t, c, ErrLease)
		require.ErrorIs(t, c, ErrProvider)
		require.NotErrorIs(t, c, ErrOOM)

		wrapped := fmt.Errorf("outer-secret-msg: %w", &AttemptError{Cause: ErrTool, Callback: ErrLimit})
		wc := initiatingCause(wrapped)
		require.ErrorIs(t, wc, ErrTool)
		require.NotErrorIs(t, wc, ErrLimit)
		require.Empty(t, wc.Error(), "causeWrapper.Error must never expose wrapper message text")

		uncomp := uncomparableWrapErr{tags: []string{"a"}, inner: &AttemptError{Cause: ErrProvider, Callback: ErrSize}}
		uc := initiatingCause(uncomp)
		require.ErrorIs(t, uc, ErrProvider)
		require.NotErrorIs(t, uc, ErrSize)

		nilCause := &AttemptError{Callback: ErrSize}
		require.NoError(t, initiatingCause(nilCause))
	})
}

type uncomparableWrapErr struct {
	tags  []string
	inner error
}

func (e uncomparableWrapErr) Error() string { return "uncomparable" }
func (e uncomparableWrapErr) Unwrap() error { return e.inner }

type detachedKey string

type blockingStarter struct {
	entered  chan context.Context
	gotValue chan any
}

func (s *blockingStarter) Start(ctx context.Context, _ Isolation) (Instance, error) {
	if s.gotValue != nil {
		s.gotValue <- ctx.Value(detachedKey("startup"))
	}
	s.entered <- ctx
	<-ctx.Done()
	return nil, context.Cause(ctx)
}

// G5: telemetry hooks returning detached or longer-deadline contexts must
// never strip host cancellation, revocation causes or deadlines across any of
// the four hooks (StartAttempt, StartStartup, StartModelCall, StartToolCall).
func TestDetachedTelemetryContextsPreserveHostCancellationAndDeadline(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("StartAttempt_detached_preserves_revocation_and_values", func(t *testing.T) {
		var sawVal any
		modelEntered := make(chan context.Context, 1)
		tel := &blockingTelemetry{
			onAttempt: func(context.Context) context.Context {
				return context.WithValue(context.Background(), detachedKey("attempt"), "a-val")
			},
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				sawVal = ctx.Value(detachedKey("attempt"))
				modelEntered <- ctx
				<-ctx.Done()
				return Answer{}, CallbackError{Interrupted: true}
			},
			Tool: noTool,
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		wantDeadline, ok := ctx.Deadline()
		require.True(t, ok)

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		send(t, conn, inferFrame)

		mCtx := <-modelEntered
		gotDeadline, hasDeadline := mCtx.Deadline()
		require.True(t, hasDeadline, "model ctx must retain host deadline even when StartAttempt returns detached context")
		require.Equal(t, wantDeadline, gotDeadline)

		cancel(ErrLease)
		select {
		case got := <-done:
			require.ErrorIs(t, got.err, ErrLease)
			require.Equal(t, "a-val", sawVal)
		case <-time.After(2 * time.Second):
			t.Fatal("Host.Run ignored parent revocation after detached StartAttempt context")
		}
	})

	t.Run("StartAttempt_longer_deadline_does_not_extend_host_deadline", func(t *testing.T) {
		tel := &blockingTelemetry{
			onAttempt: func(context.Context) context.Context {
				c, stop := context.WithTimeout(context.Background(), time.Hour)
				t.Cleanup(stop)
				return c
			},
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer stop()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))

		select {
		case got := <-done:
			require.ErrorIs(t, got.err, context.DeadlineExceeded)
		case <-time.After(2 * time.Second):
			t.Fatal("Host.Run outlived parent deadline after StartAttempt returned longer timeout")
		}
	})

	t.Run("StartStartup_detached_preserves_revocation_deadline_and_values", func(t *testing.T) {
		for _, mode := range []string{"revoke", "deadline"} {
			t.Run(mode, func(t *testing.T) {
				tel := &blockingTelemetry{
					onStartup: func(context.Context) context.Context {
						c, stop := context.WithTimeout(context.WithValue(context.Background(), detachedKey("startup"), "s-val"), time.Hour)
						t.Cleanup(stop)
						return c
					},
				}
				starter := &blockingStarter{
					entered:  make(chan context.Context, 1),
					gotValue: make(chan any, 1),
				}
				h := Host{
					Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
					Authority: &grant{},
					Telemetry: tel,
					Model:     finalModel,
					Tool:      noTool,
				}
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				timeout := 5 * time.Second
				if mode == "deadline" {
					timeout = 80 * time.Millisecond
				}
				ctx, stop := context.WithTimeout(parent, timeout)
				defer stop()
				wantDeadline, ok := ctx.Deadline()
				require.True(t, ok)

				done := make(chan completion, 1)
				go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

				require.Equal(t, "s-val", <-starter.gotValue)
				sCtx := <-starter.entered
				gotDeadline, hasDeadline := sCtx.Deadline()
				require.True(t, hasDeadline)
				// The starter runs under the earlier of the parent deadline and
				// the initial lease deadline, never the detached hook's hour.
				if mode == "deadline" {
					require.Equal(t, wantDeadline, gotDeadline)
				} else {
					require.True(t, gotDeadline.Before(wantDeadline))
					require.False(t, gotDeadline.After(time.Now().Add(cfg.Lease)))
				}

				if mode == "revoke" {
					cancel(ErrLease)
				}
				select {
				case got := <-done:
					if mode == "revoke" {
						require.ErrorIs(t, got.err, ErrLease)
					} else {
						require.ErrorIs(t, got.err, context.DeadlineExceeded)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("Starter.Start ignored host %s after detached StartStartup context", mode)
				}
			})
		}
	})

	t.Run("StartModelCall_detached_preserves_revocation_deadline_and_values", func(t *testing.T) {
		for _, mode := range []string{"revoke", "deadline"} {
			t.Run(mode, func(t *testing.T) {
				var sawVal any
				modelEntered := make(chan context.Context, 1)
				tel := &blockingTelemetry{
					onModel: func(context.Context) context.Context {
						c, stop := context.WithTimeout(context.WithValue(context.Background(), detachedKey("model"), "m-val"), time.Hour)
						t.Cleanup(stop)
						return c
					},
				}
				s := syntheticStarter{peer: make(chan net.Conn, 1)}
				h := Host{
					Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
					Authority: &grant{},
					Telemetry: tel,
					Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
						sawVal = ctx.Value(detachedKey("model"))
						modelEntered <- ctx
						<-ctx.Done()
						return Answer{}, CallbackError{Interrupted: true}
					},
					Tool: noTool,
				}
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				timeout := 5 * time.Second
				if mode == "deadline" {
					timeout = 120 * time.Millisecond
				}
				ctx, stop := context.WithTimeout(parent, timeout)
				defer stop()
				wantDeadline, ok := ctx.Deadline()
				require.True(t, ok)

				done := make(chan completion, 1)
				go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

				conn := <-s.peer
				defer conn.Close()
				var start Start
				require.NoError(t, json.NewDecoder(conn).Decode(&start))
				send(t, conn, inferFrame)

				mCtx := <-modelEntered
				gotDeadline, hasDeadline := mCtx.Deadline()
				require.True(t, hasDeadline)
				require.Equal(t, wantDeadline, gotDeadline)

				if mode == "revoke" {
					cancel(ErrLease)
				}
				select {
				case got := <-done:
					if mode == "revoke" {
						require.ErrorIs(t, got.err, ErrLease)
					} else {
						require.ErrorIs(t, got.err, context.DeadlineExceeded)
					}
					require.Equal(t, "m-val", sawVal)
				case <-time.After(2 * time.Second):
					t.Fatalf("Model callback ignored host %s after detached StartModelCall context", mode)
				}
			})
		}
	})

	t.Run("StartToolCall_detached_preserves_revocation_deadline_and_values", func(t *testing.T) {
		for _, mode := range []string{"revoke", "deadline"} {
			t.Run(mode, func(t *testing.T) {
				var sawVal any
				toolEntered := make(chan context.Context, 1)
				tel := &blockingTelemetry{
					onTool: func(context.Context) context.Context {
						c, stop := context.WithTimeout(context.WithValue(context.Background(), detachedKey("tool"), "t-val"), time.Hour)
						t.Cleanup(stop)
						return c
					},
				}
				s := syntheticStarter{peer: make(chan net.Conn, 1)}
				h := Host{
					Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
					Authority: &grant{},
					Telemetry: tel,
					Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
						return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
					},
					Tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
						sawVal = ctx.Value(detachedKey("tool"))
						toolEntered <- ctx
						<-ctx.Done()
						return ToolResult{}, CallbackError{Interrupted: true}
					},
				}
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				timeout := 5 * time.Second
				if mode == "deadline" {
					timeout = 150 * time.Millisecond
				}
				ctx, stop := context.WithTimeout(parent, timeout)
				defer stop()
				wantDeadline, ok := ctx.Deadline()
				require.True(t, ok)

				done := make(chan completion, 1)
				go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

				conn := <-s.peer
				defer conn.Close()
				dec := json.NewDecoder(conn)
				var start Start
				require.NoError(t, dec.Decode(&start))
				send(t, conn, inferFrame)
				var r1 Response
				require.NoError(t, dec.Decode(&r1))
				send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)

				tCtx := <-toolEntered
				gotDeadline, hasDeadline := tCtx.Deadline()
				require.True(t, hasDeadline)
				require.Equal(t, wantDeadline, gotDeadline)

				if mode == "revoke" {
					cancel(ErrLease)
				}
				select {
				case got := <-done:
					if mode == "revoke" {
						require.ErrorIs(t, got.err, ErrLease)
					} else {
						require.ErrorIs(t, got.err, context.DeadlineExceeded)
					}
					require.Equal(t, "t-val", sawVal)
				case <-time.After(2 * time.Second):
					t.Fatalf("Tool callback ignored host %s after detached StartToolCall context", mode)
				}
			})
		}
	})
}

// Model and tool dispatch paths bind telemetry contexts once in a single
// layer rather than nesting bindHostContext wrappers across host and loop.
func TestDispatchBindsTelemetryContextOnce(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	for _, kind := range []string{"sync_merged", "host_bound"} {
		t.Run(kind, func(t *testing.T) {
			var rawModelCtx, rawToolCtx context.Context
			var gotModelCtx, gotToolCtx context.Context
			tel := &blockingTelemetry{
				onModel: func(context.Context) context.Context {
					if kind == "sync_merged" {
						c, stop := context.WithTimeout(context.WithValue(context.Background(), detachedKey("m"), "mv"), time.Hour)
						t.Cleanup(stop)
						if rawModelCtx == nil {
							rawModelCtx = c
						}
						return c
					}
					c := context.WithValue(context.Background(), detachedKey("m"), "mv")
					if rawModelCtx == nil {
						rawModelCtx = c
					}
					return c
				},
				onTool: func(context.Context) context.Context {
					if kind == "sync_merged" {
						c, stop := context.WithTimeout(context.WithValue(context.Background(), detachedKey("t"), "tv"), time.Hour)
						t.Cleanup(stop)
						rawToolCtx = c
						return c
					}
					rawToolCtx = context.WithValue(context.Background(), detachedKey("t"), "tv")
					return rawToolCtx
				},
			}
			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			turns := 0
			h := Host{
				Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: tel,
				Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
					turns++
					if turns == 1 {
						gotModelCtx = ctx
						return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
					}
					return Answer{Text: "done"}, CallbackError{}
				},
				Tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
					gotToolCtx = ctx
					return ToolResult{Text: "ok"}, CallbackError{}
				},
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()

			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			conn := <-s.peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))
			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			var r2 Response
			require.NoError(t, dec.Decode(&r2))
			send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			var r3 Response
			require.NoError(t, dec.Decode(&r3))
			send(t, conn, exitFrame)

			got := <-done
			require.NoError(t, got.err)

			if kind == "sync_merged" {
				mc, ok := gotModelCtx.(*syncMergedContext)
				require.True(t, ok, "expected single *syncMergedContext for model dispatch")
				_, nested := mc.tel.(*syncMergedContext)
				require.False(t, nested, "model dispatch must not nest *syncMergedContext")
				require.Equal(t, rawModelCtx, mc.tel)

				tc, ok := gotToolCtx.(*syncMergedContext)
				require.True(t, ok, "expected single *syncMergedContext for tool dispatch")
				_, nested = tc.tel.(*syncMergedContext)
				require.False(t, nested, "tool dispatch must not nest *syncMergedContext")
				require.Equal(t, rawToolCtx, tc.tel)
			} else {
				mc, ok := gotModelCtx.(*hostBoundContext)
				require.True(t, ok, "expected single *hostBoundContext for model dispatch")
				_, nested := mc.values.(*hostBoundContext)
				require.False(t, nested, "model dispatch must not nest *hostBoundContext")
				require.Equal(t, rawModelCtx, mc.values)

				tc, ok := gotToolCtx.(*hostBoundContext)
				require.True(t, ok, "expected single *hostBoundContext for tool dispatch")
				_, nested = tc.values.(*hostBoundContext)
				require.False(t, nested, "tool dispatch must not nest *hostBoundContext")
				require.Equal(t, rawToolCtx, tc.values)
			}
		})
	}
}

func TestBindHostContextReleaseCancelsRetainedContext(t *testing.T) {
	t.Run("direct_release_cancels_merged_context", func(t *testing.T) {
		hostCtx, stopHost := context.WithCancelCause(t.Context())
		defer stopHost(nil)
		telCtx, stopTel := context.WithTimeout(context.Background(), time.Hour)
		defer stopTel()

		bound, release := bindHostContext(hostCtx, telCtx)
		doneCh := bound.Done()
		workerExited := make(chan error, 1)
		go func() {
			<-doneCh
			workerExited <- bound.Err()
		}()

		release()

		select {
		case err := <-workerExited:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("retained merged context was not cancelled on release")
		}
	})

	t.Run("host_run_teardown_cancels_retained_callback_contexts", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

		tel := &blockingTelemetry{
			onAttempt: func(context.Context) context.Context {
				c, stop := context.WithTimeout(context.Background(), time.Hour)
				t.Cleanup(stop)
				return c
			},
			onStartup: func(context.Context) context.Context {
				c, stop := context.WithTimeout(context.Background(), time.Hour)
				t.Cleanup(stop)
				return c
			},
			onModel: func(context.Context) context.Context {
				c, stop := context.WithTimeout(context.Background(), time.Hour)
				t.Cleanup(stop)
				return c
			},
			onTool: func(context.Context) context.Context {
				c, stop := context.WithTimeout(context.Background(), time.Hour)
				t.Cleanup(stop)
				return c
			},
		}

		modelWorkerDone := make(chan struct{}, 1)
		toolWorkerDone := make(chan struct{}, 1)
		var retainedModelCtx, retainedToolCtx context.Context
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		turns := 0
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				turns++
				if turns == 1 {
					retainedModelCtx = ctx
					ch := ctx.Done()
					go func() {
						<-ch
						modelWorkerDone <- struct{}{}
					}()
					return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
				}
				return Answer{Text: "done"}, CallbackError{}
			},
			Tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				retainedToolCtx = ctx
				ch := ctx.Done()
				go func() {
					<-ch
					toolWorkerDone <- struct{}{}
				}()
				return ToolResult{Text: "ok"}, CallbackError{}
			},
		}

		// Keep parent alive long past Host.Run return so cancellation must come
		// from callback/attempt teardown rather than parent expiry.
		parent, stopParent := context.WithTimeout(t.Context(), time.Minute)
		defer stopParent()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(parent, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, exitFrame)

		got := <-done
		require.NoError(t, got.err)
		require.NotNil(t, retainedModelCtx)
		require.NotNil(t, retainedToolCtx)

		select {
		case <-modelWorkerDone:
		case <-time.After(time.Second):
			t.Fatal("goroutine retaining model callback context did not exit after teardown")
		}
		select {
		case <-toolWorkerDone:
		case <-time.After(time.Second):
			t.Fatal("goroutine retaining tool callback context did not exit after teardown")
		}
		require.Error(t, retainedModelCtx.Err())
		require.Error(t, retainedToolCtx.Err())
	})
}

type ifacePayloadContext struct {
	context.Context
	payload any
	Export  any
}

type ifacePayloadError struct {
	payload any
	Export  any
	inner   error
}

func (e ifacePayloadError) Error() string { return "iface payload error" }
func (e ifacePayloadError) Unwrap() error { return e.inner }

func TestReflectValueComparableGuardsInterfaceFieldPanics(t *testing.T) {
	t.Run("safeEqual_and_bindHostContext", func(t *testing.T) {
		base := t.Context()
		c1 := ifacePayloadContext{Context: base, payload: []string{"a"}, Export: map[string]int{"k": 1}}
		c2 := ifacePayloadContext{Context: base, payload: []string{"a"}, Export: map[string]int{"k": 1}}

		require.True(t, safeEqual(nil, nil))
		require.False(t, safeEqual(nil, base))
		require.False(t, safeEqual(base, nil))
		require.False(t, safeEqual(base, "not-a-context"))

		require.NotPanics(t, func() {
			require.False(t, safeEqual(c1, c2))
		})
		require.NotPanics(t, func() {
			bound, release := bindHostContext(c1, c2)
			defer release()
			require.NotNil(t, bound)
		})

		// Comparable values with the same type still compare equal.
		eq1 := ifacePayloadContext{Context: base, payload: "same", Export: 42}
		eq2 := ifacePayloadContext{Context: base, payload: "same", Export: 42}
		require.True(t, safeEqual(eq1, eq2))
	})

	t.Run("causeWrapper_Is_and_initiatingCause", func(t *testing.T) {
		incomp := ifacePayloadError{
			payload: []string{"a"},
			Export:  map[string]int{"k": 1},
			inner:   &AttemptError{Cause: ErrLimit, Callback: ErrProvider},
		}
		target := ifacePayloadError{
			payload: []string{"a"},
			Export:  map[string]int{"k": 1},
		}

		stripped := initiatingCause(incomp)
		require.NotPanics(t, func() {
			require.False(t, errors.Is(stripped, target))
		})
		require.True(t, errors.Is(stripped, ErrLimit))
		require.False(t, errors.Is(stripped, ErrProvider))

		// Comparable outer error values still match via errors.Is.
		comp := ifacePayloadError{
			payload: "same",
			Export:  42,
			inner:   &AttemptError{Cause: ErrLimit, Callback: ErrProvider},
		}
		compTarget := ifacePayloadError{
			payload: "same",
			Export:  42,
			inner:   comp.inner,
		}
		require.True(t, errors.Is(initiatingCause(comp), compTarget))
	})
}

type blockingEndStartupTelemetry struct {
	spyTelemetry
	onEndStartup func(StartupOutcome)
	onRefusal    func(kind, category string)
}

func (b *blockingEndStartupTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	ctx, _ = b.spyTelemetry.StartAttempt(ctx, info)
	return ctx, b
}

func (b *blockingEndStartupTelemetry) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	ctx, end := b.spyTelemetry.StartStartup(ctx)
	return ctx, func(out StartupOutcome) {
		if b.onEndStartup != nil {
			b.onEndStartup(out)
		}
		end(out)
	}
}

func (b *blockingEndStartupTelemetry) RecordRefusal(ctx context.Context, kind, category string) {
	if b.onRefusal != nil {
		b.onRefusal(kind, category)
	}
	b.spyTelemetry.RecordRefusal(ctx, kind, category)
}

// Synchronous startup span export must not block the supervisor loop's
// heartbeat and authority checks, or expire a healthy attempt's lease.
func TestBlockedStartupExportDoesNotBlockSupervision(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("heartbeats_continue_past_lease_while_startup_export_blocked", func(t *testing.T) {
		exportStarted := make(chan struct{})
		releaseExport := make(chan struct{})
		modelEntered := make(chan struct{})
		releaseModel := make(chan struct{})
		var once, releaseOnce, modelOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseExport) }) }
		releaseM := func() { modelOnce.Do(func() { close(releaseModel) }) }
		t.Cleanup(release)
		t.Cleanup(releaseM)
		tel := &blockingEndStartupTelemetry{
			onEndStartup: func(StartupOutcome) {
				once.Do(func() { close(exportStarted) })
				<-releaseExport
			},
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		cfg := Config{Image: digest, Heartbeat: 20 * time.Millisecond, Lease: 80 * time.Millisecond, Grace: 50 * time.Millisecond}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(ctx context.Context, c Conversation) (Answer, CallbackError) {
				close(modelEntered)
				select {
				case <-releaseModel:
					return finalModel(ctx, c)
				case <-ctx.Done():
					return Answer{}, CallbackError{Interrupted: true}
				}
			},
			Tool: noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, inferFrame)
		select {
		case <-exportStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for startup export to begin")
		}
		select {
		case <-modelEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked startup export prevented model callback dispatch")
		}

		// Receive and ack 4 heartbeats (> Lease) while startup export remains blocked.
		for wantID := 1; wantID <= 4; wantID++ {
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
			var resp Response
			require.NoError(t, dec.Decode(&resp), "expected heartbeat %d while startup export is blocked", wantID)
			require.Equal(t, "heartbeat", resp.Kind)
			require.Equal(t, wantID, resp.ID)
			send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
		}
		require.NoError(t, conn.SetReadDeadline(time.Time{}))

		// Release the model while startup export is still blocked; the reply must arrive promptly.
		releaseM()

		// Drain any in-flight heartbeats until the final model reply arrives.
		for {
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
			var resp Response
			require.NoError(t, dec.Decode(&resp))
			if resp.Kind == "heartbeat" {
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
				continue
			}
			require.Equal(t, "reply", resp.Kind)
			require.True(t, resp.Final)
			break
		}
		require.NoError(t, conn.SetReadDeadline(time.Time{}))
		release()
		send(t, conn, exitFrame)

		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, "host-result", got.result.Text)
	})

	t.Run("lease_revocation_closes_sandbox_while_startup_export_blocked", func(t *testing.T) {
		exportStarted := make(chan struct{})
		releaseExport := make(chan struct{})
		modelEntered := make(chan struct{})
		var once, releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseExport) }) }
		t.Cleanup(release)
		tel := &blockingEndStartupTelemetry{
			onEndStartup: func(StartupOutcome) {
				once.Do(func() { close(exportStarted) })
				<-releaseExport
			},
		}
		g := &grant{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		cfg := Config{Image: digest, Heartbeat: 20 * time.Millisecond, Lease: 200 * time.Millisecond, Grace: 100 * time.Millisecond}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: g,
			Telemetry: tel,
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				close(modelEntered)
				<-ctx.Done()
				return Answer{}, CallbackError{Interrupted: true}
			},
			Tool: noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, inferFrame)
		select {
		case <-exportStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for startup export to begin")
		}
		select {
		case <-modelEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked startup export prevented model callback dispatch")
		}

		// Revoke lease while startup export remains permanently blocked;
		// heartbeat authority check must tear down the sandbox and bound
		// Host.Run shutdown even before export unblocks.
		g.lost.Store(true)
		closed := make(chan error, 1)
		go func() {
			buf := make([]byte, 64)
			for {
				_, err := conn.Read(buf)
				if err != nil {
					closed <- err
					return
				}
			}
		}()

		select {
		case <-closed:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("sandbox connection was not closed promptly on lease revocation during blocked startup export")
		}

		select {
		case got := <-done:
			require.ErrorIs(t, got.err, ErrLease)
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("Host.Run hung indefinitely after lease revocation while startup export remained blocked")
		}
	})

	t.Run("terminal_failure_closes_sandbox_before_blocking_refusal_telemetry", func(t *testing.T) {
		refusalStarted := make(chan struct{})
		releaseRefusal := make(chan struct{})
		var once, releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseRefusal) }) }
		t.Cleanup(release)
		tel := &blockingEndStartupTelemetry{
			onRefusal: func(string, string) {
				once.Do(func() { close(refusalStarted) })
				<-releaseRefusal
			},
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		cfg := Config{Image: digest, Heartbeat: 100 * time.Millisecond, Lease: time.Second, Grace: 500 * time.Millisecond}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))

		send(t, conn, `{"kind":"failure","reason":"listener","category":"size"}`)
		select {
		case <-refusalStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for refusal telemetry")
		}

		// Sandbox connection must already be closed even while RecordRefusal blocks.
		err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if err == nil {
			_, err = conn.Read(make([]byte, 1))
		}
		release()
		require.Error(t, err)
		require.False(t, isNetTimeout(err), "sandbox connection should be closed before RecordRefusal blocks")

		got := <-done
		require.ErrorIs(t, got.err, ErrListener)
	})
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type slowEndTelemetry struct {
	spyTelemetry
	startupDelay time.Duration
	endDelay     time.Duration
}

func (s *slowEndTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	ctx, _ = s.spyTelemetry.StartAttempt(ctx, info)
	return ctx, s
}

func (s *slowEndTelemetry) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	ctx, end := s.spyTelemetry.StartStartup(ctx)
	return ctx, func(out StartupOutcome) {
		if s.startupDelay > 0 {
			time.Sleep(s.startupDelay)
		}
		end(out)
	}
}

func (s *slowEndTelemetry) End(ctx context.Context, res AttemptOutcome, errCat string) {
	if s.endDelay > 0 {
		time.Sleep(s.endDelay)
	}
	s.spyTelemetry.End(ctx, res, errCat)
}

// Observation.Elapsed must be captured before synchronous telemetry end/export runs.
func TestObservationElapsedExcludesTelemetryEndLatency(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("end_export_delay", func(t *testing.T) {
		tel := &slowEndTelemetry{endDelay: 120 * time.Millisecond}
		var obs Observation
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Observer:  func(o Observation) { obs = o },
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var reply Response
		require.NoError(t, dec.Decode(&reply))
		send(t, conn, exitFrame)

		got := <-done
		require.NoError(t, got.err)
		require.Less(t, obs.Elapsed, 80*time.Millisecond, "Observation.Elapsed must exclude synchronous telemetry End latency")
	})

	t.Run("startup_failure_export_delay", func(t *testing.T) {
		tel := &slowEndTelemetry{startupDelay: 120 * time.Millisecond}
		var obs Observation
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: failingStart{err: errors.New("boom")}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Observer:  func(o Observation) { obs = o },
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrSandbox)
		require.Less(t, obs.Elapsed, 80*time.Millisecond, "Observation.Elapsed must exclude deferred startup export latency")
	})
}

type failingStart struct{ err error }

func (f failingStart) Start(context.Context, Isolation) (Instance, error) { return nil, f.err }

// Preflight config, context, input, authority, wireCodec and Start frame-size
// rejections must be observed by telemetry with sanitized AttemptStart labels
// (never leaking untrusted model/tool inputs or raw authority errors).
func TestPreflightRejectionsRecordedInTelemetry(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

	makeBaseHost := func(spy *spyTelemetry, starter Starter, auth Authority, codec Codec) Host {
		return Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: codec},
			Authority: auth,
			Telemetry: spy,
			Model:     finalModel,
			Tool:      noTool,
		}
	}

	// Build an Input that passes Input.Validate() (<= MaxFrame) but exceeds
	// MaxFrame once wrapped in the Start frame envelope.
	envelopeOversizedInput := func(t *testing.T) Input {
		t.Helper()
		in := Input{
			Instructions: "ok",
			Parts:        []string{""},
			Model:        "host-model",
			MaxTokens:    64,
			MaxTurns:     1,
		}
		base, err := json.Marshal(in)
		require.NoError(t, err)
		pad := MaxFrame - len(base) - 16
		require.Greater(t, pad, 0)
		in.Parts[0] = strings.Repeat("p", pad)
		require.NoError(t, in.Validate())
		return in
	}

	codexPol, codexDigest, err := LoadPolicy("codex")
	require.NoError(t, err)

	cases := []struct {
		name           string
		setup          func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input)
		wantErr        error
		wantRefusal    string
		wantLimits     []string
		wantRuntime    string
		wantProfile    string
		forbiddenLabel string
	}{
		{
			name: "invalid_config_missing_deadline",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				ctx := WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp)
				return ctx, h, sample()
			},
			wantErr:     ErrConfig,
			wantRefusal: "preflight:config",
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "parent_deadline_exceeded",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				t.Cleanup(cancel)
				ctx = WithTraceparent(WithTelemetryMetadata(ctx, map[string]string{"tenant": "t1"}), tp)
				return ctx, h, sample()
			},
			wantErr:     context.DeadlineExceeded,
			wantRefusal: "preflight:deadline",
			wantLimits:  []string{"deadline"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "newLoop_invalid_input_and_untrusted_model_tool",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				in := sample()
				in.Model = "SECRET-UNTRUSTED-MODEL"
				in.Tools = []Definition{{Name: "SECRET BAD TOOL!", Description: "bad", Schema: json.RawMessage(`{"type":"object"}`)}}
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:        ErrToolName,
			wantRefusal:    "preflight:input",
			wantRuntime:    "runsc",
			wantProfile:    "fixture",
			forbiddenLabel: "SECRET",
		},
		{
			name: "newLoop_oversized_input",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				in := sample()
				in.Parts = []string{strings.Repeat("x", MaxFrame+10)}
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:     ErrSize,
			wantRefusal: "preflight:size",
			wantLimits:  []string{"frame_size"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "preflight_authority_check_failed",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				g := &grant{}
				g.lost.Store(true)
				h := makeBaseHost(spy, starter, g, syntheticCodec{})
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, sample()
			},
			wantErr:     ErrLease,
			wantRefusal: "preflight:lease",
			wantLimits:  []string{"lease"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "wireCodec_model_mismatch",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := Host{
					Profile: Profile{
						ID:      "codex",
						Policy:  codexDigest,
						Runtime: runscForTest,
						Config:  cfg,
						Starter: starter,
						Codec:   &wireCodec{policy: codexPol, label: "gpt-4.1"},
					},
					Authority: &grant{},
					Telemetry: spy,
					Model:     finalModel,
					Tool:      noTool,
				}
				in := sample()
				in.Model = "SECRET-WRONG-MODEL"
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:        ErrInput,
			wantRefusal:    "preflight:input",
			wantRuntime:    "runsc",
			wantProfile:    "codex",
			forbiddenLabel: "SECRET-WRONG-MODEL",
		},
		{
			name: "wireCodec_codex_multiple_parts",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := Host{
					Profile: Profile{
						ID:      "codex",
						Policy:  codexDigest,
						Runtime: runscForTest,
						Config:  cfg,
						Starter: starter,
						Codec:   &wireCodec{policy: codexPol, label: "gpt-4.1"},
					},
					Authority: &grant{},
					Telemetry: spy,
					Model:     finalModel,
					Tool:      noTool,
				}
				in := sample()
				in.Model = "gpt-4.1"
				in.Parts = []string{"one", "two"}
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:     ErrInput,
			wantRefusal: "preflight:input",
			wantRuntime: "runsc",
			wantProfile: "codex",
		},
		{
			name: "encodeFrame_start_exceeds_MaxFrame",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, envelopeOversizedInput(t)
			},
			wantErr:     ErrSize,
			wantRefusal: "preflight:size",
			wantLimits:  []string{"frame_size"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "attachment_count_exceeded",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				in := sample()
				atts := make([]Attachment, MaxAttachments+1)
				for i := range atts {
					a, aErr := NewAttachment(fmt.Sprintf("doc-%d", i), AttachmentDocument, "text/plain", "", []byte("ok"))
					require.NoError(t, aErr)
					atts[i] = a
				}
				in.Attachments = atts
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:     ErrAttachmentCount,
			wantRefusal: "preflight:attachment_count",
			wantLimits:  []string{"attachment_count"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "attachment_single_size_exceeded",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				in := sample()
				in.Attachments = []Attachment{{
					ID:        "big-1",
					Kind:      AttachmentDocument,
					MediaType: "text/plain",
					SHA256:    strings.Repeat("a", 64),
					Size:      MaxAttachmentBytes + 1,
					Data:      []byte("x"),
				}}
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:     ErrAttachmentSize,
			wantRefusal: "preflight:attachment_size",
			wantLimits:  []string{"attachment_size"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
		{
			name: "attachment_total_size_exceeded",
			setup: func(t *testing.T, spy *spyTelemetry, starter *forbiddenStarter) (context.Context, Host, Input) {
				h := makeBaseHost(spy, starter, &grant{}, syntheticCodec{})
				in := sample()
				chunk := bytes.Repeat([]byte("a"), MaxAttachmentBytes-1024)
				a1, aErr := NewAttachment("doc-1", AttachmentDocument, "text/plain", "", chunk)
				require.NoError(t, aErr)
				a2, aErr := NewAttachment("doc-2", AttachmentDocument, "text/plain", "", chunk)
				require.NoError(t, aErr)
				a3, aErr := NewAttachment("doc-3", AttachmentDocument, "text/plain", "", chunk)
				require.NoError(t, aErr)
				in.Attachments = []Attachment{a1, a2, a3}
				ctx, cancel := context.WithTimeout(WithTraceparent(WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1"}), tp), 5*time.Second)
				t.Cleanup(cancel)
				return ctx, h, in
			},
			wantErr:     ErrAttachmentTotalSize,
			wantRefusal: "preflight:attachment_total_size",
			wantLimits:  []string{"attachment_total_size"},
			wantRuntime: "runsc",
			wantProfile: "fixture",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &spyTelemetry{}
			starter := &forbiddenStarter{}
			ctx, h, in := tc.setup(t, spy, starter)

			_, runErr := h.Run(ctx, in)
			require.ErrorIs(t, runErr, tc.wantErr)
			if tc.wantErr != ErrSize {
				require.NotErrorIs(t, runErr, ErrSize)
			}
			require.False(t, starter.called, "Starter.Start must not run on preflight rejection")
			require.Len(t, spy.attempts, 1, "preflight rejection must record one telemetry attempt")
			require.Equal(t, tc.wantProfile, spy.attempts[0].Profile)
			require.Equal(t, tc.wantRuntime, spy.attempts[0].Runtime)
			require.Empty(t, spy.attempts[0].Model, "rejected preflight must omit unvalidated input model")
			require.Empty(t, spy.attempts[0].Tools, "rejected preflight must omit unvalidated input tools")
			require.Equal(t, map[string]string{"tenant": "t1"}, spy.attempts[0].Metadata)
			require.Equal(t, tp, spy.attempts[0].Traceparent)
			if tc.forbiddenLabel != "" {
				require.NotContains(t, spy.attempts[0].Model, tc.forbiddenLabel)
				require.NotContains(t, spy.attempts[0].Runtime, tc.forbiddenLabel)
			}
			require.Equal(t, 0, spy.startups, "preflight rejection must not start a startup span")
			require.Equal(t, []string{tc.wantRefusal}, spy.refusals)
			require.Equal(t, tc.wantLimits, spy.limits)
			require.Equal(t, 1, spy.ended)
			require.Equal(t, errorCategory(tc.wantErr), spy.lastErr)
		})
	}
}

type nilEndCallTelemetry struct {
	spyTelemetry
	nilModelEnd   bool
	nilToolEnd    bool
	onModel       func(context.Context) context.Context
	onTool        func(context.Context) context.Context
	modelOutcomes []ModelCallOutcome
	toolOutcomes  []ToolCallOutcome
}

func (n *nilEndCallTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	ctx, _ = n.spyTelemetry.StartAttempt(ctx, info)
	return ctx, n
}

func (n *nilEndCallTelemetry) StartModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	ctx, end := n.spyTelemetry.StartModelCall(ctx, info)
	if n.onModel != nil {
		ctx = n.onModel(ctx)
	}
	if n.nilModelEnd {
		return ctx, nil
	}
	return ctx, func(out ModelCallOutcome) {
		n.mu.Lock()
		n.modelOutcomes = append(n.modelOutcomes, out)
		n.mu.Unlock()
		end(out)
	}
}

func (n *nilEndCallTelemetry) StartToolCall(ctx context.Context, info ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	ctx, end := n.spyTelemetry.StartToolCall(ctx, info)
	if n.onTool != nil {
		ctx = n.onTool(ctx)
	}
	if n.nilToolEnd {
		return ctx, nil
	}
	return ctx, func(out ToolCallOutcome) {
		n.mu.Lock()
		n.toolOutcomes = append(n.toolOutcomes, out)
		n.mu.Unlock()
		end(out)
	}
}

// Aborted dispatches must classify aborts independently of whether the
// recorder returns an end function and record refusal decisions consistently.
func TestAbortedDispatchRefusalAccountingConsistent(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	for _, nilEnd := range []bool{false, true} {
		label := "with_end_func"
		if nilEnd {
			label = "with_nil_end_func"
		}

		t.Run("model_"+label, func(t *testing.T) {
			g := &grant{}
			tel := &nilEndCallTelemetry{
				nilModelEnd: nilEnd,
				onModel: func(c context.Context) context.Context {
					g.lost.Store(true)
					return c
				},
			}
			var modelExecs int
			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			h := Host{
				Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
				Authority: g,
				Telemetry: tel,
				Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
					modelExecs++
					return Answer{Text: "must-not-run"}, CallbackError{}
				},
				Tool: noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()

			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			conn := <-s.peer
			defer conn.Close()
			var start Start
			require.NoError(t, json.NewDecoder(conn).Decode(&start))
			send(t, conn, inferFrame)

			got := <-done
			require.ErrorIs(t, got.err, ErrLease)
			require.Equal(t, 0, modelExecs)
			require.Equal(t, []string{"infer:lease"}, tel.refusals, "aborted infer dispatch must record infer:lease regardless of end func")
			require.Equal(t, []string{"lease"}, tel.limits)
			if !nilEnd {
				require.Len(t, tel.modelOutcomes, 1)
				require.True(t, tel.modelOutcomes[0].Aborted)
				require.Equal(t, "lease", tel.modelOutcomes[0].RefusalCategory)
			}
		})

		t.Run("tool_"+label, func(t *testing.T) {
			g := &grant{}
			tel := &nilEndCallTelemetry{
				nilToolEnd: nilEnd,
				onTool: func(c context.Context) context.Context {
					g.lost.Store(true)
					return c
				},
			}
			var toolExecs int
			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			h := Host{
				Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
				Authority: g,
				Telemetry: tel,
				Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
					return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
				},
				Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
					toolExecs++
					return ToolResult{Text: "must-not-run"}, CallbackError{}
				},
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()

			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			conn := <-s.peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))
			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)

			got := <-done
			require.ErrorIs(t, got.err, ErrLease)
			require.Equal(t, 0, toolExecs)
			require.Equal(t, []string{"tool:lease"}, tel.refusals, "aborted tool dispatch must record tool:lease regardless of end func")
			require.Equal(t, []string{"lease"}, tel.limits)
			if !nilEnd {
				require.Len(t, tel.toolOutcomes, 1)
				require.True(t, tel.toolOutcomes[0].Aborted)
				require.Equal(t, "lease", tel.toolOutcomes[0].RefusalCategory)
			}
		})
	}
}

func TestErrValuesNotMisreportedAsFrameSize(t *testing.T) {
	spy := &spyTelemetry{}
	_, rec := spy.StartAttempt(t.Context(), AttemptStart{Profile: "fixture", Runtime: "runsc"})
	tel := newAttemptTelemetry(rec)
	tel.recordPreflightRefusal(t.Context(), ErrValues)
	tel.recordTerminal(t.Context(), AttemptOutcome{}, ErrValues)
	tel.closeAndWait(time.Second)

	require.Empty(t, spy.limits, "ErrValues collection overflow must not record frame_size limit hit")
	require.NotEqual(t, "size", preflightRefusalCategory(ErrValues))
	require.NotEqual(t, "size", refusalCategory(ErrValues))
	require.NotContains(t, spy.refusals, "preflight:size")
}

type startupCtxTelemetry struct {
	*spyTelemetry
	startStartupCalls atomic.Int32
	onStartStartup    func(context.Context) context.Context
	onEndStartup      func(StartupOutcome)
}

func (t *startupCtxTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	c, rec := t.spyTelemetry.StartAttempt(ctx, info)
	return c, &startupCtxRecorder{AttemptRecorder: rec, parent: t}
}

type startupCtxRecorder struct {
	AttemptRecorder
	parent *startupCtxTelemetry
}

func (r *startupCtxRecorder) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	r.parent.startStartupCalls.Add(1)
	c, end := r.AttemptRecorder.StartStartup(ctx)
	if r.parent.onStartStartup != nil {
		c = r.parent.onStartStartup(c)
	}
	return c, func(out StartupOutcome) {
		if r.parent.onEndStartup != nil {
			r.parent.onEndStartup(out)
		}
		end(out)
	}
}

func TestHostRunRechecksCancellationInsideAuthorityCheckBeforeLaunch(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("parent_canceled_inside_final_authority_check_with_telemetry", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 3 {
					cancel(context.Canceled)
				}
				return nil
			},
		}
		spy := &spyTelemetry{}
		starter := &forbiddenStarter{}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Telemetry: spy,
			Model:     finalModel,
			Tool:      noTool,
		}

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, starter.called, "Starter.Start must not run after parent cancellation inside final Authority.Check")
		require.Contains(t, spy.refusals, "preflight:canceled")
	})

	t.Run("startup_context_canceled_inside_final_authority_check", func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		var cancelStartup context.CancelCauseFunc
		tel := &startupCtxTelemetry{
			spyTelemetry: &spyTelemetry{},
			onStartStartup: func(c context.Context) context.Context {
				var sCtx context.Context
				sCtx, cancelStartup = context.WithCancelCause(c)
				return sCtx
			},
		}
		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 3 {
					cancelStartup(context.DeadlineExceeded)
				}
				return nil
			},
		}
		starter := &forbiddenStarter{}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.False(t, starter.called, "Starter.Start must not run after startup context cancellation inside final Authority.Check")
		require.Contains(t, tel.refusals, "preflight:deadline")
		require.Contains(t, tel.limits, "deadline")
	})

	t.Run("parent_canceled_inside_pre_startup_authority_check_skips_start_startup", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 2 {
					cancel(context.Canceled)
				}
				return nil
			},
		}
		tel := &startupCtxTelemetry{spyTelemetry: &spyTelemetry{}}
		starter := &forbiddenStarter{}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, int32(0), tel.startStartupCalls.Load(), "StartStartup must not run after parent cancellation inside pre-startup Authority.Check")
		require.False(t, starter.called)
		require.Contains(t, tel.refusals, "preflight:canceled")
	})

	t.Run("parent_canceled_inside_first_preflight_authority_check", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 1 {
					cancel(context.Canceled)
				}
				return nil
			},
		}
		spy := &spyTelemetry{}
		starter := &forbiddenStarter{}
		var observed bool
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Telemetry: spy,
			Observer:  func(Observation) { observed = true },
			Model:     finalModel,
			Tool:      noTool,
		}

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, starter.called)
		require.False(t, observed, "preflight cancellation during initial Authority.Check must not run Observer")
		require.Contains(t, spy.refusals, "preflight:canceled")
	})
}

func TestNoRedundantValidatedToolNameHelper(t *testing.T) {
	telSrc, err := os.ReadFile("telemetry.go")
	require.NoError(t, err)
	require.NotContains(t, string(telSrc), "validatedToolName")
	require.NotContains(t, string(telSrc), "unapprovedToolLabel")

	hostSrc, err := os.ReadFile("host.go")
	require.NoError(t, err)
	require.NotContains(t, string(hostSrc), "validatedToolName")
}

type cancellingStarter struct {
	peer     chan net.Conn
	onLaunch func(context.Context)
}

func (s cancellingStarter) Start(ctx context.Context, _ Isolation) (Instance, error) {
	a, b := net.Pipe()
	if s.onLaunch != nil {
		s.onLaunch(ctx)
	}
	s.peer <- b
	return syntheticInstance{Conn: a}, nil
}

func TestStartupCancellationPreservedThroughReadinessThenDetached(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 50 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("canceled_during_launch_does_not_send_start_or_dispatch", func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		var cancelStartup context.CancelCauseFunc
		tel := &startupCtxTelemetry{
			spyTelemetry: &spyTelemetry{},
			onStartStartup: func(c context.Context) context.Context {
				var sCtx context.Context
				sCtx, cancelStartup = context.WithCancelCause(c)
				return sCtx
			},
		}
		var modelCalls atomic.Int32
		starter := cancellingStarter{
			peer: make(chan net.Conn, 1),
			onLaunch: func(context.Context) {
				cancelStartup(context.DeadlineExceeded)
			},
		}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(c context.Context, conv Conversation) (Answer, CallbackError) {
				modelCalls.Add(1)
				return finalModel(c, conv)
			},
			Tool: noTool,
		}

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-starter.peer
		defer conn.Close()
		if setErr := conn.SetReadDeadline(time.Now().Add(time.Second)); setErr != nil {
			require.ErrorIs(t, setErr, io.ErrClosedPipe)
		}
		buf := make([]byte, 64)
		n, readErr := conn.Read(buf)
		require.Equal(t, 0, n, "cancelled startup must not send start frame: got %q", string(buf[:n]))
		require.Error(t, readErr)
		require.False(t, isNetTimeout(readErr), "sandbox connection should be closed promptly")

		got := <-done
		require.ErrorIs(t, got.err, context.DeadlineExceeded)
		require.Equal(t, int32(0), modelCalls.Load())
		ended, sErr := tel.startupStatus()
		require.Equal(t, 1, ended)
		require.Equal(t, "deadline", sErr)
		require.Contains(t, tel.limits, "deadline")
	})

	t.Run("canceled_after_launch_before_readiness_closes_sandbox_without_dispatch", func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		var cancelStartup context.CancelCauseFunc
		tel := &startupCtxTelemetry{
			spyTelemetry: &spyTelemetry{},
			onStartStartup: func(c context.Context) context.Context {
				var sCtx context.Context
				sCtx, cancelStartup = context.WithCancelCause(c)
				return sCtx
			},
		}
		var modelCalls atomic.Int32
		starter := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(c context.Context, conv Conversation) (Answer, CallbackError) {
				modelCalls.Add(1)
				return finalModel(c, conv)
			},
			Tool: noTool,
		}

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-starter.peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))

		// Cancel startup before the runner sends its first request (before readiness).
		cancelStartup(context.Canceled)

		if setErr := conn.SetReadDeadline(time.Now().Add(time.Second)); setErr != nil {
			require.ErrorIs(t, setErr, io.ErrClosedPipe)
		}
		buf := make([]byte, 64)
		for {
			_, err := conn.Read(buf)
			if err != nil {
				require.False(t, isNetTimeout(err), "sandbox connection should close on startup cancellation before readiness")
				break
			}
		}

		got := <-done
		require.ErrorIs(t, got.err, context.Canceled)
		require.Equal(t, int32(0), modelCalls.Load())
		ended, sErr := tel.startupStatus()
		require.Equal(t, 1, ended)
		require.Equal(t, "canceled", sErr)
	})

	t.Run("canceled_inside_supervise_initial_authority_check_does_not_send_start", func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		var cancelStartup context.CancelCauseFunc
		tel := &startupCtxTelemetry{
			spyTelemetry: &spyTelemetry{},
			onStartStartup: func(c context.Context) context.Context {
				var sCtx context.Context
				sCtx, cancelStartup = context.WithCancelCause(c)
				return sCtx
			},
		}
		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 4 {
					cancelStartup(context.Canceled)
				}
				return nil
			},
		}
		var modelCalls atomic.Int32
		starter := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Telemetry: tel,
			Model: func(c context.Context, conv Conversation) (Answer, CallbackError) {
				modelCalls.Add(1)
				return finalModel(c, conv)
			},
			Tool: noTool,
		}

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-starter.peer
		defer conn.Close()
		if setErr := conn.SetReadDeadline(time.Now().Add(time.Second)); setErr != nil {
			require.ErrorIs(t, setErr, io.ErrClosedPipe)
		}
		buf := make([]byte, 64)
		n, readErr := conn.Read(buf)
		require.Equal(t, 0, n, "startup canceled during supervise pre-start authority check must not send start frame")
		require.Error(t, readErr)
		require.False(t, isNetTimeout(readErr))

		got := <-done
		require.ErrorIs(t, got.err, context.Canceled)
		require.Equal(t, int32(0), modelCalls.Load())
	})

	t.Run("canceled_after_readiness_does_not_cancel_running_attempt", func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		var cancelStartup context.CancelCauseFunc
		tel := &startupCtxTelemetry{
			spyTelemetry: &spyTelemetry{},
			onStartStartup: func(c context.Context) context.Context {
				var sCtx context.Context
				sCtx, cancelStartup = context.WithCancelCause(c)
				return sCtx
			},
		}
		starter := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(c context.Context, conv Conversation) (Answer, CallbackError) {
				// Cancel the startup context after readiness; must have no effect.
				cancelStartup(context.Canceled)
				if err := c.Err(); err != nil {
					return Answer{}, CallbackError{Interrupted: true}
				}
				return finalModel(c, conv)
			},
			Tool: noTool,
		}

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-starter.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		for {
			var resp Response
			require.NoError(t, dec.Decode(&resp))
			if resp.Kind == "heartbeat" {
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
				continue
			}
			require.Equal(t, "reply", resp.Kind)
			require.True(t, resp.Final)
			break
		}
		send(t, conn, exitFrame)

		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, "host-result", got.result.Text)
		ended, sErr := tel.startupStatus()
		require.Equal(t, 1, ended)
		require.Empty(t, sErr)
	})

	t.Run("canceled_inside_end_startup_hook_does_not_cancel_running_attempt", func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		var cancelStartup context.CancelCauseFunc
		tel := &startupCtxTelemetry{
			spyTelemetry: &spyTelemetry{},
			onStartStartup: func(c context.Context) context.Context {
				var sCtx context.Context
				sCtx, cancelStartup = context.WithCancelCause(c)
				return sCtx
			},
			onEndStartup: func(out StartupOutcome) {
				if out.ErrorCategory == "" {
					cancelStartup(context.Canceled)
				}
			},
		}
		starter := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-starter.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		for {
			var resp Response
			require.NoError(t, dec.Decode(&resp))
			if resp.Kind == "heartbeat" {
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
				continue
			}
			require.Equal(t, "reply", resp.Kind)
			require.True(t, resp.Final)
			break
		}
		send(t, conn, exitFrame)

		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, "host-result", got.result.Text)
		ended, sErr := tel.startupStatus()
		require.Equal(t, 1, ended)
		require.Empty(t, sErr)
	})
}

func TestAttemptRecorderEndIsContentFreeAndImmutable(t *testing.T) {
	recType := reflect.TypeOf((*AttemptRecorder)(nil)).Elem()
	endMethod, ok := recType.MethodByName("End")
	require.True(t, ok, "AttemptRecorder must define End")
	require.Equal(t, 3, endMethod.Type.NumIn(), "End must accept (context.Context, outcome, errorCategory)")
	require.Equal(t, reflect.String, endMethod.Type.In(2).Kind(), "End errorCategory must be a closed-set string")

	outcomeType := endMethod.Type.In(1)
	require.NotEqual(t, reflect.TypeOf(Result{}), outcomeType, "AttemptRecorder.End must not receive full Result")
	require.Equal(t, reflect.Struct, outcomeType.Kind())
	timeType := reflect.TypeOf(time.Time{})
	for i := 0; i < outcomeType.NumField(); i++ {
		f := outcomeType.Field(i)
		require.NotEqual(t, "Text", f.Name, "telemetry outcome must omit model Text")
		require.NotEqual(t, "Evidence", f.Name, "telemetry outcome must omit ExitEvidence")
		if f.Type == timeType {
			continue
		}
		switch f.Type.Kind() {
		case reflect.Bool, reflect.Int, reflect.Int64, reflect.Uint64, reflect.String:
		default:
			t.Fatalf("telemetry outcome field %s has mutable/non-scalar kind %s", f.Name, f.Type.Kind())
		}
	}

	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("completed_attempt_exposes_only_content_free_summary", func(t *testing.T) {
		spy := &spyTelemetry{}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: spy,
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Text: "top-secret-model-output"}, CallbackError{}
			},
			Tool: noTool,
		}

		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var reply Response
		require.NoError(t, dec.Decode(&reply))
		require.True(t, reply.Final)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":2}`)

		got := <-done
		require.NoError(t, got.err)
		require.Equal(t, "top-secret-model-output", got.result.Text)
		require.NotNil(t, got.result.Evidence)
		require.NotNil(t, got.result.Evidence.Code)
		require.Equal(t, 0, *got.result.Evidence.Code)

		require.False(t, spy.lastRes.EndedAt.IsZero(), "AttemptOutcome.EndedAt must be captured before End")
		gotOutcome := spy.lastRes
		gotOutcome.EndedAt = time.Time{}
		require.Equal(t, AttemptOutcome{
			Stopped:    false,
			Calls:      1,
			ModelCalls: 1,
			ToolCalls:  0,
			Reason:     "cli_exit",
			Late:       2,
			Egress:     0,
		}, gotOutcome)
	})

	t.Run("callback_error_and_attempt_error_isolated_from_recorder", func(t *testing.T) {
		secretErr := errors.New("provider-secret-token-sk-12345")
		var sawModelErr, sawEndErr string
		spy := &spyTelemetry{}
		tel := callbackIsolatingTelemetry{
			spy: spy,
			onModelEnd: func(out ModelCallOutcome) {
				sawModelErr = out.ErrorCategory
			},
			onEnd: func(errCat string) {
				sawEndErr = errCat
			},
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{}, CallbackError{Independent: secretErr, NotSent: true}
			},
			Tool: noTool,
		}

		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var reply Response
		require.NoError(t, dec.Decode(&reply))
		require.Equal(t, "refuse", reply.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrProvider)
		require.ErrorIs(t, got.err, secretErr)
		var ae *AttemptError
		require.ErrorAs(t, got.err, &ae)
		require.True(t, ae.NotSent, "recorder must not be able to mutate AttemptError.NotSent")
		require.ErrorIs(t, ae.Callback, secretErr, "recorder must not be able to mutate AttemptError.Callback")

		require.Equal(t, "provider", sawModelErr)
		require.NotContains(t, sawModelErr, "provider-secret-token-sk-12345")

		require.Equal(t, "provider", sawEndErr)
		require.NotContains(t, sawEndErr, "provider-secret-token-sk-12345")
	})
}

type callbackIsolatingTelemetry struct {
	spy        *spyTelemetry
	onModelEnd func(ModelCallOutcome)
	onEnd      func(string)
}

func (c callbackIsolatingTelemetry) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	ctx, rec := c.spy.StartAttempt(ctx, info)
	return ctx, &callbackIsolatingRecorder{AttemptRecorder: rec, onModelEnd: c.onModelEnd, onEnd: c.onEnd}
}

type callbackIsolatingRecorder struct {
	AttemptRecorder
	onModelEnd func(ModelCallOutcome)
	onEnd      func(string)
}

func (r *callbackIsolatingRecorder) StartModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	ctx, end := r.AttemptRecorder.StartModelCall(ctx, info)
	return ctx, func(out ModelCallOutcome) {
		if r.onModelEnd != nil {
			r.onModelEnd(out)
		}
		end(out)
	}
}

func (r *callbackIsolatingRecorder) End(ctx context.Context, res AttemptOutcome, errCat string) {
	if r.onEnd != nil {
		r.onEnd(errCat)
	}
	r.AttemptRecorder.End(ctx, res, errCat)
}

func TestAttemptRecorderHooksReceiveClosedSetErrorCategoriesOnly(t *testing.T) {
	errType := reflect.TypeOf((*error)(nil)).Elem()
	var assertNoErrorType func(path string, typ reflect.Type)
	assertNoErrorType = func(path string, typ reflect.Type) {
		if typ == nil {
			return
		}
		if typ.Implements(errType) {
			t.Fatalf("AttemptRecorder hook %s must not accept error type %s; pass closed-set error category string instead", path, typ)
		}
		switch typ.Kind() {
		case reflect.Func:
			for i := 0; i < typ.NumIn(); i++ {
				assertNoErrorType(fmt.Sprintf("%s.in[%d]", path, i), typ.In(i))
			}
			for i := 0; i < typ.NumOut(); i++ {
				assertNoErrorType(fmt.Sprintf("%s.out[%d]", path, i), typ.Out(i))
			}
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				assertNoErrorType(path+"."+f.Name, f.Type)
			}
		case reflect.Pointer, reflect.Slice, reflect.Array:
			assertNoErrorType(path+"[]", typ.Elem())
		}
	}

	recType := reflect.TypeOf((*AttemptRecorder)(nil)).Elem()
	for i := 0; i < recType.NumMethod(); i++ {
		m := recType.Method(i)
		assertNoErrorType(m.Name, m.Type)
	}

	t.Run("errorCategory_distinguishes_ErrValues_and_ErrSize", func(t *testing.T) {
		require.Equal(t, "frame", errorCategory(ErrValues))
		require.Equal(t, "size", errorCategory(ErrSize))
		require.Equal(t, "internal", errorCategory(errors.New("secret-unclassified-text")))
		require.Equal(t, "sandbox", startupErrorCategory(errors.New("secret-startup-text")))
	})

	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("wrapped_starter_error_exposes_only_closed_category", func(t *testing.T) {
		const secret = "starter-secret-stderr-marker-991"
		spy := &spyTelemetry{}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Starter: errStarter{err: fmt.Errorf("docker failed (%s): %w", secret, errors.New("daemon-secret"))},
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: spy,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrSandbox)
		require.Contains(t, err.Error(), secret)

		ended, startupCat := spy.startupStatus()
		require.Equal(t, 1, ended)
		require.Equal(t, "sandbox", startupCat)
		require.Equal(t, "sandbox", spy.lastErr)
		require.NotContains(t, startupCat, secret)
		require.NotContains(t, spy.lastErr, secret)
	})

	t.Run("authority_error_exposes_only_closed_category", func(t *testing.T) {
		const secret = "authority-secret-token-marker-992"
		auth := secretErrAuthority{err: errors.New(secret)}

		// Preflight authority failure
		spyPre := &spyTelemetry{}
		hPre := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: auth,
			Telemetry: spyPre,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		_, err := hPre.Run(ctx, sample())
		require.ErrorIs(t, err, ErrLease)
		require.Contains(t, err.Error(), secret)
		require.Equal(t, "lease", spyPre.lastErr)
		require.Equal(t, []string{"preflight:lease"}, spyPre.refusals)
		require.NotContains(t, spyPre.lastErr, secret)

		// Dispatch authority failure during model call
		var failOnCheck atomic.Bool
		var sawModelOut ModelCallOutcome
		spyDisp := &spyTelemetry{}
		tel := callbackIsolatingTelemetry{
			spy:        spyDisp,
			onModelEnd: func(out ModelCallOutcome) { sawModelOut = out },
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		hDisp := Host{
			Profile: Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: conditionalSecretAuthority{
				fail: &failOnCheck,
				err:  errors.New(secret),
			},
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}
		done := make(chan completion, 1)
		go func() { r, e := hDisp.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		// Revoke on the dispatch check after launch.
		failOnCheck.Store(true)
		send(t, conn, inferFrame)
		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Contains(t, got.err.Error(), secret)
		require.Equal(t, "lease", spyDisp.lastErr)
		require.NotContains(t, spyDisp.lastErr, secret)
		require.NotContains(t, sawModelOut.ErrorCategory, secret)
		require.NotContains(t, sawModelOut.RefusalCategory, secret)
	})

	t.Run("cancellation_cause_error_exposes_only_closed_category", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			cause   error
			wantCat string
		}{
			{
				name:    "wrapped_canceled",
				cause:   fmt.Errorf("cancel-secret-marker-993: %w", context.Canceled),
				wantCat: "canceled",
			},
			{
				name:    "wrapped_deadline",
				cause:   fmt.Errorf("deadline-secret-marker-994: %w", context.DeadlineExceeded),
				wantCat: "deadline",
			},
			{
				name:    "arbitrary_custom_cause",
				cause:   errors.New("custom-cancel-secret-marker-995"),
				wantCat: "internal",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				spy := &spyTelemetry{}
				h := Host{
					Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
					Authority: &grant{},
					Telemetry: spy,
					Model:     finalModel,
					Tool:      noTool,
				}
				base, cancel := context.WithCancelCause(t.Context())
				ctx, stop := context.WithTimeout(base, 5*time.Second)
				defer stop()
				cancel(tc.cause)

				_, err := h.Run(ctx, sample())
				require.ErrorIs(t, err, tc.cause)
				require.Equal(t, tc.wantCat, spy.lastErr)
				require.NotContains(t, spy.lastErr, "secret-marker")
				for _, ref := range spy.refusals {
					require.NotContains(t, ref, "secret-marker")
				}
			})
		}
	})

	t.Run("codec_errors_expose_only_closed_category", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			verifyErr error
			encodeErr error
			wantCat   string
		}{
			{
				name:      "wrapped_verify_ErrRequest",
				verifyErr: fmt.Errorf("codec-verify-prompt-secret-996: %w", ErrRequest),
				wantCat:   "request",
			},
			{
				name:      "arbitrary_verify_error",
				verifyErr: errors.New("codec-verify-raw-secret-997"),
				wantCat:   "request",
			},
			{
				name:      "wrapped_encode_ErrResponse",
				encodeErr: fmt.Errorf("codec-encode-text-secret-998: %w", ErrResponse),
				wantCat:   "response",
			},
			{
				name:      "arbitrary_encode_error",
				encodeErr: errors.New("codec-encode-raw-secret-999"),
				wantCat:   "response",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var sawModelOut ModelCallOutcome
				var sawEndCat string
				spy := &spyTelemetry{}
				tel := callbackIsolatingTelemetry{
					spy:        spy,
					onModelEnd: func(out ModelCallOutcome) { sawModelOut = out },
					onEnd:      func(cat string) { sawEndCat = cat },
				}
				s := syntheticStarter{peer: make(chan net.Conn, 1)}
				h := Host{
					Profile: Profile{
						ID:      "fixture",
						Policy:  digest,
						Runtime: runscForTest,
						Config:  cfg,
						Starter: s,
						Codec:   errInjectCodec{verifyErr: tc.verifyErr, encodeErr: tc.encodeErr},
					},
					Authority: &grant{},
					Telemetry: tel,
					Model:     finalModel,
					Tool:      noTool,
				}
				ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
				defer stop()

				done := make(chan completion, 1)
				go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

				conn := <-s.peer
				defer conn.Close()
				dec := json.NewDecoder(conn)
				var start Start
				require.NoError(t, dec.Decode(&start))
				send(t, conn, inferFrame)
				var reply Response
				require.NoError(t, dec.Decode(&reply))
				require.Equal(t, "refuse", reply.Kind)
				send(t, conn, `{"kind":"failure","reason":"refused"}`)

				got := <-done
				require.Error(t, got.err)
				require.Equal(t, tc.wantCat, sawEndCat)
				require.NotContains(t, sawEndCat, "secret")
				if tc.encodeErr != nil {
					require.Equal(t, tc.wantCat, sawModelOut.ErrorCategory)
					require.NotContains(t, sawModelOut.ErrorCategory, "secret")
					require.NotContains(t, sawModelOut.RefusalCategory, "secret")
				}
				for _, ref := range spy.refusals {
					require.NotContains(t, ref, "secret")
				}
			})
		}
	})
}

type errStarter struct{ err error }

func (s errStarter) Start(context.Context, Isolation) (Instance, error) { return nil, s.err }

type secretErrAuthority struct{ err error }

func (a secretErrAuthority) Check(context.Context) error      { return a.err }
func (a secretErrAuthority) CheckLease(context.Context) error { return a.err }

type conditionalSecretAuthority struct {
	fail *atomic.Bool
	err  error
}

func (a conditionalSecretAuthority) Check(context.Context) error {
	if a.fail.Load() {
		return a.err
	}
	return nil
}
func (a conditionalSecretAuthority) CheckLease(context.Context) error {
	if a.fail.Load() {
		return a.err
	}
	return nil
}

type errInjectCodec struct {
	verifyErr error
	encodeErr error
}

func (c errInjectCodec) ToolName(name string) string { return name }
func (c errInjectCodec) Verify(string, string, json.RawMessage, Conversation) error {
	return c.verifyErr
}
func (c errInjectCodec) Encode(Answer) (json.RawMessage, error) {
	if c.encodeErr != nil {
		return nil, c.encodeErr
	}
	return json.RawMessage(`"encoded"`), nil
}

type permanentBlockRecorder struct {
	blockStage string
	blocked    chan struct{}
	release    chan struct{}
	once       sync.Once
}

func (r *permanentBlockRecorder) blockIf(stage string) {
	if r.blockStage == stage || r.blockStage == "all" {
		r.once.Do(func() { close(r.blocked) })
		<-r.release
	}
}

func (r *permanentBlockRecorder) StartAttempt(ctx context.Context, _ AttemptStart) (context.Context, AttemptRecorder) {
	return ctx, r
}

func (r *permanentBlockRecorder) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	return ctx, func(StartupOutcome) { r.blockIf("startup") }
}

func (r *permanentBlockRecorder) StartModelCall(ctx context.Context, _ ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	return ctx, func(ModelCallOutcome) { r.blockIf("model") }
}

func (r *permanentBlockRecorder) StartToolCall(ctx context.Context, _ ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	return ctx, func(ToolCallOutcome) { r.blockIf("tool") }
}

func (r *permanentBlockRecorder) RecordRefusal(context.Context, string, string) {
	r.blockIf("refusal")
}

func (r *permanentBlockRecorder) RecordLimitHit(context.Context, string) {
	r.blockIf("limit")
}

func (r *permanentBlockRecorder) End(context.Context, AttemptOutcome, string) {
	r.blockIf("end")
}

// Permanently blocked AttemptRecorder end/export callbacks must not
// prevent callback dispatch, delay sandbox replies, or hang teardown.
func TestPermanentlyBlockedAttemptRecorderDoesNotBlockDispatchRepliesOrTeardown(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 50 * time.Millisecond, Lease: 500 * time.Millisecond, Grace: 80 * time.Millisecond}

	for _, stage := range []string{"startup", "model", "tool", "end"} {
		t.Run("completion_with_blocked_"+stage, func(t *testing.T) {
			rec := &permanentBlockRecorder{
				blockStage: stage,
				blocked:    make(chan struct{}),
				release:    make(chan struct{}),
			}
			t.Cleanup(func() { close(rec.release) })

			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			h := Host{
				Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: rec,
				Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
					if len(c.History) == 0 {
						return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
					}
					return Answer{Text: "done"}, CallbackError{}
				},
				Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
					return ToolResult{Text: "ok"}, CallbackError{}
				},
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()

			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			conn := <-s.peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))

			readReply := func() Response {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
				defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
				for {
					var resp Response
					require.NoError(t, dec.Decode(&resp))
					if resp.Kind == "heartbeat" {
						send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
						continue
					}
					return resp
				}
			}

			send(t, conn, inferFrame)
			r1 := readReply()
			require.Equal(t, "reply", r1.Kind)
			require.False(t, r1.Final)

			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			r2 := readReply()
			require.Equal(t, "reply", r2.Kind)

			send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			r3 := readReply()
			require.Equal(t, "reply", r3.Kind)
			require.True(t, r3.Final)

			send(t, conn, exitFrame)

			select {
			case got := <-done:
				require.NoError(t, got.err)
				require.Equal(t, "done", got.result.Text)
			case <-time.After(1500 * time.Millisecond):
				t.Fatalf("Host.Run hung indefinitely when %s recorder hook permanently blocked", stage)
			}

			select {
			case <-rec.blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected %s recorder hook to be invoked", stage)
			}
		})
	}

	t.Run("cancellation_does_not_hang_on_blocked_model_end", func(t *testing.T) {
		rec := &permanentBlockRecorder{
			blockStage: "model",
			blocked:    make(chan struct{}),
			release:    make(chan struct{}),
		}
		t.Cleanup(func() { close(rec.release) })

		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: rec,
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
			},
			Tool: noTool,
		}
		runCtx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(runCtx, 5*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, inferFrame)
		select {
		case <-rec.blocked:
		case <-time.After(time.Second):
			t.Fatal("expected model end hook to block")
		}

		cancel(ErrLease)

		select {
		case got := <-done:
			require.ErrorIs(t, got.err, ErrLease)
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("Host.Run teardown hung indefinitely on <-active while model end hook was blocked")
		}
	})
}

type abandonTrackingRecorder struct {
	spy       *spyTelemetry
	blockOn   string
	blocked   chan struct{}
	release   chan struct{}
	blockOnce sync.Once
	abandoned atomic.Int32
}

func (r *abandonTrackingRecorder) StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder) {
	ctx, _ = r.spy.StartAttempt(ctx, info)
	return ctx, r
}

func (r *abandonTrackingRecorder) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	ctx, end := r.spy.StartStartup(ctx)
	return ctx, func(out StartupOutcome) {
		if r.blockOn == "startup" {
			r.blockOnce.Do(func() { close(r.blocked) })
			<-r.release
		}
		end(out)
	}
}

func (r *abandonTrackingRecorder) StartModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	return r.spy.StartModelCall(ctx, info)
}

func (r *abandonTrackingRecorder) StartToolCall(ctx context.Context, info ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	return r.spy.StartToolCall(ctx, info)
}

func (r *abandonTrackingRecorder) RecordRefusal(ctx context.Context, kind, category string) {
	if r.blockOn == "refusal" {
		r.blockOnce.Do(func() { close(r.blocked) })
		<-r.release
	}
	r.spy.RecordRefusal(ctx, kind, category)
}

func (r *abandonTrackingRecorder) RecordLimitHit(ctx context.Context, limit string) {
	r.spy.RecordLimitHit(ctx, limit)
}

func (r *abandonTrackingRecorder) End(ctx context.Context, outcome AttemptOutcome, errorCategory string) {
	if r.blockOn == "end" {
		r.blockOnce.Do(func() { close(r.blocked) })
		<-r.release
	}
	r.spy.End(ctx, outcome, errorCategory)
}

func (r *abandonTrackingRecorder) AbandonTelemetry() {
	r.abandoned.Add(1)
}

// Blocked telemetry exporters/recorders must not accumulate unbounded
// worker goroutines across attempts, and abandoning a queued End must trigger
// independent cleanup without dropping End on queue saturation.
func TestBlockedTelemetryWorkersBoundedAcrossAttempts(t *testing.T) {
	const attempts = 36
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		// Let blocked workers drain on exit.
		time.Sleep(30 * time.Millisecond)
	})

	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	before := runtime.NumGoroutine()

	digest := "sha256:" + strings.Repeat("a", 64)
	for i := 0; i < attempts; i++ {
		rec := &permanentBlockRecorder{
			blockStage: "end",
			blocked:    make(chan struct{}),
			release:    release,
		}
		h := Host{
			Profile: Profile{
				ID:      "", // triggers fast preflight ErrConfig
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 10 * time.Millisecond},
				Starter: &forbiddenStarter{},
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: rec,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		_, err := h.Run(ctx, sample())
		stop()
		require.ErrorIs(t, err, ErrConfig)
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	growth := after - before
	require.LessOrEqual(t, growth, 20, "blocked telemetry hooks leaked unbounded workers across %d attempts (before=%d after=%d growth=%d)", attempts, before, after, growth)
}

func TestAbandoningQueuedEndTriggersIndependentCleanupAndReservesFinalSlot(t *testing.T) {
	t.Run("abandoning_blocked_queue_calls_independent_cleanup", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		rec := &abandonTrackingRecorder{
			spy:     &spyTelemetry{},
			blockOn: "refusal",
			blocked: make(chan struct{}),
			release: release,
		}
		digest := "sha256:" + strings.Repeat("a", 64)
		h := Host{
			Profile: Profile{
				ID:      "", // triggers preflight refusal (blocks in RecordRefusal) before End
				Policy:  digest,
				Runtime: runscForTest,
				Config:  Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 25 * time.Millisecond},
				Starter: &forbiddenStarter{},
				Codec:   syntheticCodec{},
			},
			Authority: &grant{},
			Telemetry: rec,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		require.GreaterOrEqual(t, rec.abandoned.Load(), int32(1), "abandoning queued End must invoke independent cleanup")
	})

	t.Run("queue_saturation_does_not_drop_terminal_End", func(t *testing.T) {
		spy := &spyTelemetry{}
		_, rec := spy.StartAttempt(t.Context(), AttemptStart{Profile: "fixture", Runtime: "runsc"})
		tel := newAttemptTelemetry(rec)
		gate := make(chan struct{})
		entered := make(chan struct{})
		tel.enqueue(func() {
			close(entered)
			<-gate
		})
		<-entered
		for i := 0; i < maxTelemetryQueueLen+32; i++ {
			tel.enqueue(func() {})
		}
		close(gate)
		tel.closeAndWaitFinal(context.Background(), time.Second, func() {
			rec.End(context.Background(), AttemptOutcome{EndedAt: time.Now()}, "")
		})
		require.Equal(t, 1, spy.ended, "terminal End must not be dropped when queue reaches maxTelemetryQueueLen")
	})
}

type permanentBlockStartTelemetry struct {
	blockHook string
	blocked   chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (b *permanentBlockStartTelemetry) blockIf(hook string) {
	if b.blockHook == hook || b.blockHook == "all" {
		b.once.Do(func() { close(b.blocked) })
		<-b.release
	}
}

func (b *permanentBlockStartTelemetry) StartAttempt(ctx context.Context, _ AttemptStart) (context.Context, AttemptRecorder) {
	b.blockIf("StartAttempt")
	return ctx, b
}

func (b *permanentBlockStartTelemetry) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	b.blockIf("StartStartup")
	return ctx, func(StartupOutcome) {}
}

func (b *permanentBlockStartTelemetry) StartModelCall(ctx context.Context, _ ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	b.blockIf("StartModelCall")
	return ctx, func(ModelCallOutcome) {}
}

func (b *permanentBlockStartTelemetry) StartToolCall(ctx context.Context, _ ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	b.blockIf("StartToolCall")
	return ctx, func(ToolCallOutcome) {}
}

func (b *permanentBlockStartTelemetry) RecordRefusal(context.Context, string, string) {}
func (b *permanentBlockStartTelemetry) RecordLimitHit(context.Context, string)        {}
func (b *permanentBlockStartTelemetry) End(context.Context, AttemptOutcome, string)   {}

// Permanently blocked synchronous telemetry start hooks must be bounded
// independently of the attempt deadline so they cannot hang launch, dispatch,
// or cancellation, and must not accumulate unbounded workers across attempts.
func TestPermanentlyBlockedTelemetryStartHooksBounded(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 50 * time.Millisecond, Lease: 500 * time.Millisecond, Grace: 60 * time.Millisecond}

	t.Run("preflight_blocked_StartAttempt", func(t *testing.T) {
		tel := &permanentBlockStartTelemetry{
			blockHook: "StartAttempt",
			blocked:   make(chan struct{}),
			release:   make(chan struct{}),
		}
		t.Cleanup(func() { close(tel.release) })

		h := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: tel,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
		defer stop()

		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, sample()); done <- err }()

		select {
		case err := <-done:
			require.ErrorIs(t, err, ErrConfig)
		case <-time.After(600 * time.Millisecond):
			t.Fatal("preflight failure hung on permanently blocked StartAttempt")
		}
	})

	for _, hook := range []string{"StartAttempt", "StartStartup", "StartModelCall", "StartToolCall"} {
		t.Run("completion_with_blocked_"+hook, func(t *testing.T) {
			tel := &permanentBlockStartTelemetry{
				blockHook: hook,
				blocked:   make(chan struct{}),
				release:   make(chan struct{}),
			}
			t.Cleanup(func() { close(tel.release) })

			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			h := Host{
				Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: tel,
				Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
					if len(c.History) == 0 {
						return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
					}
					return Answer{Text: "done"}, CallbackError{}
				},
				Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
					return ToolResult{Text: "ok"}, CallbackError{}
				},
			}
			ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
			defer stop()

			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			var conn net.Conn
			select {
			case conn = <-s.peer:
			case <-time.After(600 * time.Millisecond):
				t.Fatalf("sandbox launch hung on permanently blocked %s", hook)
			}
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))

			readReply := func() Response {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(600*time.Millisecond)))
				defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
				for {
					var resp Response
					require.NoError(t, dec.Decode(&resp))
					if resp.Kind == "heartbeat" {
						send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
						continue
					}
					return resp
				}
			}

			send(t, conn, inferFrame)
			r1 := readReply()
			require.Equal(t, "reply", r1.Kind)
			require.False(t, r1.Final)

			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			r2 := readReply()
			require.Equal(t, "reply", r2.Kind)

			send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			r3 := readReply()
			require.Equal(t, "reply", r3.Kind)
			require.True(t, r3.Final)

			send(t, conn, exitFrame)

			select {
			case got := <-done:
				require.NoError(t, got.err)
				require.Equal(t, "done", got.result.Text)
			case <-time.After(1200 * time.Millisecond):
				t.Fatalf("Host.Run hung when %s was permanently blocked", hook)
			}
		})
	}

	for _, hook := range []string{"StartModelCall", "StartToolCall"} {
		t.Run("cancellation_with_blocked_"+hook, func(t *testing.T) {
			tel := &permanentBlockStartTelemetry{
				blockHook: hook,
				blocked:   make(chan struct{}),
				release:   make(chan struct{}),
			}
			t.Cleanup(func() { close(tel.release) })

			var modelExecs, toolExecs atomic.Int32
			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			h := Host{
				Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: tel,
				Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
					modelExecs.Add(1)
					return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
				},
				Tool: func(_ context.Context, _ Call) (ToolResult, CallbackError) {
					toolExecs.Add(1)
					return ToolResult{Text: "ok"}, CallbackError{}
				},
			}
			runCtx, cancel := context.WithCancelCause(t.Context())
			ctx, stop := context.WithTimeout(runCtx, 30*time.Second)
			defer stop()

			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			conn := <-s.peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))

			send(t, conn, inferFrame)
			if hook == "StartToolCall" {
				var r1 Response
				require.NoError(t, dec.Decode(&r1))
				send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			}

			select {
			case <-tel.blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected %s to block", hook)
			}

			cancel(ErrLease)

			select {
			case got := <-done:
				require.ErrorIs(t, got.err, ErrLease)
				if hook == "StartModelCall" {
					require.Equal(t, int32(0), modelExecs.Load(), "model callback must not run after cancellation during blocked StartModelCall")
				} else {
					require.Equal(t, int32(0), toolExecs.Load(), "tool callback must not run after cancellation during blocked StartToolCall")
				}
			case <-time.After(1200 * time.Millisecond):
				t.Fatalf("cancellation hung indefinitely on permanently blocked %s", hook)
			}
		})
	}

	t.Run("blocked_start_hooks_bound_workers_across_attempts", func(t *testing.T) {
		const attempts = 36
		release := make(chan struct{})
		t.Cleanup(func() {
			close(release)
			time.Sleep(30 * time.Millisecond)
		})

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 10 * time.Millisecond}
		for i := 0; i < attempts; i++ {
			tel := &permanentBlockStartTelemetry{
				blockHook: "StartAttempt",
				blocked:   make(chan struct{}),
				release:   release,
			}
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: tel,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}

		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 20, "blocked StartAttempt hooks leaked unbounded workers across %d attempts (before=%d after=%d growth=%d)", attempts, before, after, growth)
	})
}

type blockingAbandonRecorder struct {
	blockStart     bool
	blockOn        string
	startRelease   chan struct{}
	hookRelease    chan struct{}
	abandonRelease chan struct{}
	abandonBlocked chan struct{}
	abandonOnce    sync.Once
	startStarted   *atomic.Int32
	startReturned  *atomic.Int32
	abandonStarted *atomic.Int32
}

func (r *blockingAbandonRecorder) StartAttempt(ctx context.Context, _ AttemptStart) (context.Context, AttemptRecorder) {
	if r.startStarted != nil {
		r.startStarted.Add(1)
	}
	if r.blockStart {
		<-r.startRelease
	}
	if r.startReturned != nil {
		r.startReturned.Add(1)
	}
	return ctx, r
}

func (r *blockingAbandonRecorder) StartStartup(ctx context.Context) (context.Context, func(StartupOutcome)) {
	return ctx, func(StartupOutcome) {}
}

func (r *blockingAbandonRecorder) StartModelCall(ctx context.Context, _ ModelCallInfo) (context.Context, func(ModelCallOutcome)) {
	return ctx, func(ModelCallOutcome) {}
}

func (r *blockingAbandonRecorder) StartToolCall(ctx context.Context, _ ToolCallInfo) (context.Context, func(ToolCallOutcome)) {
	return ctx, func(ToolCallOutcome) {}
}

func (r *blockingAbandonRecorder) RecordRefusal(context.Context, string, string) {
	if r.blockOn == "refusal" {
		<-r.hookRelease
	}
}

func (r *blockingAbandonRecorder) RecordLimitHit(context.Context, string) {}

func (r *blockingAbandonRecorder) End(context.Context, AttemptOutcome, string) {
	if r.blockOn == "end" {
		<-r.hookRelease
	}
}

func (r *blockingAbandonRecorder) AbandonTelemetry() {
	if r.abandonStarted != nil {
		r.abandonStarted.Add(1)
	}
	if r.abandonBlocked != nil {
		r.abandonOnce.Do(func() { close(r.abandonBlocked) })
	}
	<-r.abandonRelease
}

// A recorder's AbandonTelemetry hook must execute through a bounded
// cleanup pool so a permanently blocked abandoner cannot hang Host.Run after
// shutdown times out, leak unbounded workers, or starve start/end pools.
func TestPermanentlyBlockedAbandonerBounded(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 20 * time.Millisecond, Lease: 500 * time.Millisecond, Grace: 25 * time.Millisecond}

	t.Run("preflight_Host_Run_does_not_hang_on_blocked_abandoner", func(t *testing.T) {
		hookRelease := make(chan struct{})
		abandonRelease := make(chan struct{})
		abandonBlocked := make(chan struct{})
		t.Cleanup(func() {
			close(hookRelease)
			close(abandonRelease)
			require.Eventually(t, func() bool {
				return hostTelemetryEndPool.ActiveWorkers() == 0 && hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		rec := &blockingAbandonRecorder{
			blockOn:        "refusal",
			hookRelease:    hookRelease,
			abandonRelease: abandonRelease,
			abandonBlocked: abandonBlocked,
		}
		h := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: rec,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
		defer stop()

		done := make(chan error, 1)
		go func() {
			_, err := h.Run(ctx, sample())
			done <- err
		}()

		select {
		case <-abandonBlocked:
		case <-time.After(time.Second):
			t.Fatal("expected AbandonTelemetry to be invoked after shutdown timeout")
		}

		select {
		case err := <-done:
			require.ErrorIs(t, err, ErrConfig)
		case <-time.After(600 * time.Millisecond):
			t.Fatal("Host.Run hung indefinitely on permanently blocked AbandonTelemetry")
		}
	})

	t.Run("normal_Host_Run_does_not_hang_on_blocked_abandoner", func(t *testing.T) {
		hookRelease := make(chan struct{})
		abandonRelease := make(chan struct{})
		abandonBlocked := make(chan struct{})
		t.Cleanup(func() {
			close(hookRelease)
			close(abandonRelease)
			require.Eventually(t, func() bool {
				return hostTelemetryEndPool.ActiveWorkers() == 0 && hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		rec := &blockingAbandonRecorder{
			blockOn:        "end",
			hookRelease:    hookRelease,
			abandonRelease: abandonRelease,
			abandonBlocked: abandonBlocked,
		}
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: rec,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
		defer stop()

		done := make(chan completion, 1)
		go func() {
			r, e := h.Run(ctx, sample())
			done <- completion{r, e}
		}()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		var resp Response
		for {
			require.NoError(t, dec.Decode(&resp))
			if resp.Kind == "heartbeat" {
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
				continue
			}
			break
		}
		require.Equal(t, "reply", resp.Kind)
		require.True(t, resp.Final)
		send(t, conn, exitFrame)

		select {
		case <-abandonBlocked:
		case <-time.After(time.Second):
			t.Fatal("expected AbandonTelemetry to be invoked after End shutdown timeout")
		}

		select {
		case got := <-done:
			require.NoError(t, got.err)
			require.Equal(t, "host-result", got.result.Text)
		case <-time.After(600 * time.Millisecond):
			t.Fatal("Host.Run hung indefinitely on permanently blocked AbandonTelemetry during normal teardown")
		}
	})

	t.Run("blocked_abandoners_bound_workers_across_attempts", func(t *testing.T) {
		const attempts = 24
		hookRelease := make(chan struct{})
		abandonRelease := make(chan struct{})
		var abandonStarted atomic.Int32
		t.Cleanup(func() {
			close(hookRelease)
			close(abandonRelease)
			require.Eventually(t, func() bool {
				return hostTelemetryEndPool.ActiveWorkers() == 0 && hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 10 * time.Millisecond}
		for i := 0; i < attempts; i++ {
			rec := &blockingAbandonRecorder{
				blockOn:        "refusal",
				hookRelease:    hookRelease,
				abandonRelease: abandonRelease,
				abandonStarted: &abandonStarted,
			}
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: rec,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}

		require.GreaterOrEqual(t, abandonStarted.Load(), int32(1))
		require.LessOrEqual(t, abandonStarted.Load(), int32(defaultMaxTelemetryWorkers))
		require.LessOrEqual(t, hostTelemetryCleanupPool.ActiveWorkers(), defaultMaxTelemetryWorkers)
		require.LessOrEqual(t, hostTelemetryEndPool.ActiveWorkers(), defaultMaxTelemetryWorkers)

		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 24, "blocked abandoners leaked unbounded workers across %d attempts (before=%d after=%d growth=%d)", attempts, before, after, growth)
	})

	t.Run("fast_abandoner_not_starved_when_end_pool_saturated", func(t *testing.T) {
		hookRelease := make(chan struct{})
		t.Cleanup(func() {
			close(hookRelease)
			require.Eventually(t, func() bool {
				return hostTelemetryEndPool.ActiveWorkers() == 0 && hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 10 * time.Millisecond}
		// Saturate every worker in hostTelemetryEndPool with blocked refusal hooks.
		for i := 0; i < defaultMaxTelemetryWorkers+2; i++ {
			rec := &permanentBlockRecorder{
				blockStage: "end",
				blocked:    make(chan struct{}),
				release:    hookRelease,
			}
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: rec,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}
		require.Equal(t, defaultMaxTelemetryWorkers, hostTelemetryEndPool.ActiveWorkers())

		// A fast Abandoner must still run immediately via the separate cleanup pool.
		fastRec := &abandonTrackingRecorder{
			spy:     &spyTelemetry{},
			blockOn: "refusal",
			blocked: make(chan struct{}),
			release: hookRelease,
		}
		h := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: fastRec,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		require.GreaterOrEqual(t, fastRec.abandoned.Load(), int32(1), "fast AbandonTelemetry must not be starved by a saturated end pool")
	})

	t.Run("late_StartAttempt_blocked_abandoner_does_not_starve_start_pool", func(t *testing.T) {
		startRelease := make(chan struct{})
		abandonRelease := make(chan struct{})
		var abandonStarted atomic.Int32
		var startReleaseOnce sync.Once
		closeStart := func() { startReleaseOnce.Do(func() { close(startRelease) }) }
		t.Cleanup(func() {
			closeStart()
			close(abandonRelease)
			require.Eventually(t, func() bool {
				return hostTelemetryStartPool.ActiveWorkers() == 0 &&
					hostTelemetryEndPool.ActiveWorkers() == 0 &&
					hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 15 * time.Millisecond}
		for i := 0; i < defaultMaxTelemetryWorkers; i++ {
			rec := &blockingAbandonRecorder{
				blockStart:     true,
				startRelease:   startRelease,
				abandonRelease: abandonRelease,
				abandonStarted: &abandonStarted,
			}
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: rec,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}

		// Release all late StartAttempt calls; their AbandonTelemetry hooks block permanently.
		closeStart()
		require.Eventually(t, func() bool {
			return abandonStarted.Load() == int32(defaultMaxTelemetryWorkers)
		}, 2*time.Second, 5*time.Millisecond)

		// Start pool workers must be freed immediately rather than pinned in AbandonTelemetry.
		require.Eventually(t, func() bool {
			return hostTelemetryStartPool.ActiveWorkers() == 0
		}, time.Second, 5*time.Millisecond, "late StartAttempt AbandonTelemetry must not pin start pool workers")

		// A healthy attempt must start and finish telemetry immediately while abandoners remain blocked.
		spy := &spyTelemetry{}
		h := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: spy,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		spy.mu.Lock()
		gotAttempts := len(spy.attempts)
		gotEnded := spy.ended
		spy.mu.Unlock()
		require.Equal(t, 1, gotAttempts, "healthy StartAttempt must not be starved by blocked late abandoners")
		require.Equal(t, 1, gotEnded)
	})

	t.Run("abandon_wait_capped_independently_of_large_shutdown_timeout", func(t *testing.T) {
		abandonRelease := make(chan struct{})
		abandonBlocked := make(chan struct{})
		t.Cleanup(func() {
			close(abandonRelease)
			require.Eventually(t, func() bool {
				return hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		rec := &blockingAbandonRecorder{
			abandonRelease: abandonRelease,
			abandonBlocked: abandonBlocked,
		}
		start := time.Now()
		slot, ok := hostTelemetryCleanupPool.Reserve()
		require.True(t, ok)
		abandonRecorder(rec, slot, telemetryAbandonTimeout(maxTelemetryShutdownTimeout))
		elapsed := time.Since(start)
		select {
		case <-abandonBlocked:
		case <-time.After(time.Second):
			t.Fatal("expected AbandonTelemetry to run on cleanup pool")
		}
		require.Less(t, elapsed, 600*time.Millisecond, "abandon wait must stay capped well below maxTelemetryShutdownTimeout")
	})
}

type nilRecorderTelemetry struct {
	starts atomic.Int32
}

func (n *nilRecorderTelemetry) StartAttempt(ctx context.Context, _ AttemptStart) (context.Context, AttemptRecorder) {
	n.starts.Add(1)
	return ctx, nil
}

// Reserving bounded cleanup-pool capacity before starting recorders ensures
// that cleanup-pool saturation never silently drops AbandonTelemetry (for
// normal teardown abandonment or late-starting StartAttempt hooks), bounds
// workers, and recovers cleanly once blocked abandoners drain.
func TestCleanupPoolSaturationNeverDropsAbandonmentAndRecovers(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("started_recorders_abandon_and_new_recorders_shed_under_cleanup_saturation_then_recover", func(t *testing.T) {
		hookRelease := make(chan struct{})
		abandonRelease := make(chan struct{})
		var releaseOnce sync.Once
		releaseAll := func() {
			releaseOnce.Do(func() {
				close(hookRelease)
				close(abandonRelease)
			})
		}
		t.Cleanup(func() {
			releaseAll()
			require.Eventually(t, func() bool {
				return hostTelemetryStartPool.ActiveWorkers() == 0 &&
					hostTelemetryEndPool.ActiveWorkers() == 0 &&
					hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 3*time.Second, 5*time.Millisecond)
		})

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		beforeGoroutines := runtime.NumGoroutine()

		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 10 * time.Millisecond}
		var started, abandoned atomic.Int32
		const attempts = 1200 // exceeds cleanup pool capacity (1024 pending + 8 active)
		const concurrency = 64

		jobs := make(chan struct{}, attempts)
		for i := 0; i < attempts; i++ {
			jobs <- struct{}{}
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < concurrency; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range jobs {
					rec := &blockingAbandonRecorder{
						blockOn:        "refusal",
						hookRelease:    hookRelease,
						abandonRelease: abandonRelease,
						startStarted:   &started,
						abandonStarted: &abandoned,
					}
					h := Host{
						Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
						Authority: &grant{},
						Telemetry: rec,
						Model:     finalModel,
						Tool:      noTool,
					}
					ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
					_, err := h.Run(ctx, sample())
					stop()
					require.ErrorIs(t, err, ErrConfig)
				}
			}()
		}
		wg.Wait()

		startedCount := started.Load()
		require.Greater(t, startedCount, int32(0), "expected recorders to start before cleanup pool saturated")
		require.Less(t, startedCount, int32(attempts),
			"cleanup-pool saturation must refuse starting new recorders beyond bounded cleanup capacity (started=%d)", startedCount)
		require.LessOrEqual(t, hostTelemetryCleanupPool.ActiveWorkers(), defaultMaxTelemetryWorkers)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		growth := runtime.NumGoroutine() - beforeGoroutines
		require.LessOrEqual(t, growth, 32, "saturated cleanup pool must keep worker goroutines bounded (growth=%d)", growth)

		// Unblock all hooks and abandoners: EVERY started recorder must run AbandonTelemetry.
		releaseAll()
		require.Eventually(t, func() bool {
			return abandoned.Load() == startedCount &&
				hostTelemetryStartPool.ActiveWorkers() == 0 &&
				hostTelemetryEndPool.ActiveWorkers() == 0 &&
				hostTelemetryCleanupPool.ActiveWorkers() == 0
		}, 3*time.Second, 5*time.Millisecond,
			"every started recorder must be abandoned with zero drops once cleanup drains (started=%d abandoned=%d)", startedCount, abandoned.Load())

		// Recovery: a subsequent attempt records telemetry cleanly.
		spy := &spyTelemetry{}
		h := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: spy,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		spy.mu.Lock()
		gotAttempts := len(spy.attempts)
		gotEnded := spy.ended
		spy.mu.Unlock()
		require.Equal(t, 1, gotAttempts, "telemetry must recover cleanly after cleanup-pool saturation drains")
		require.Equal(t, 1, gotEnded)
	})

	t.Run("late_StartAttempt_under_cleanup_pool_saturation_still_abandons_and_recovers", func(t *testing.T) {
		startRelease := make(chan struct{})
		hookRelease := make(chan struct{})
		abandonRelease := make(chan struct{})
		var releaseStartOnce, releaseRestOnce sync.Once
		releaseStart := func() { releaseStartOnce.Do(func() { close(startRelease) }) }
		releaseRest := func() {
			releaseRestOnce.Do(func() {
				close(hookRelease)
				close(abandonRelease)
			})
		}
		t.Cleanup(func() {
			releaseStart()
			releaseRest()
			require.Eventually(t, func() bool {
				return hostTelemetryStartPool.ActiveWorkers() == 0 &&
					hostTelemetryEndPool.ActiveWorkers() == 0 &&
					hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 3*time.Second, 5*time.Millisecond)
		})

		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 15 * time.Millisecond}

		// Start 3 attempts whose StartAttempt blocks and times out while holding reserved cleanup slots.
		var lateStarted, lateReturned, lateAbandoned atomic.Int32
		for i := 0; i < 3; i++ {
			rec := &blockingAbandonRecorder{
				blockStart:     true,
				startRelease:   startRelease,
				abandonRelease: abandonRelease,
				startStarted:   &lateStarted,
				startReturned:  &lateReturned,
				abandonStarted: &lateAbandoned,
			}
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: rec,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}
		require.Eventually(t, func() bool {
			return lateStarted.Load() == 3
		}, time.Second, 2*time.Millisecond)

		// Saturate hostTelemetryCleanupPool completely while the 3 StartAttempt calls remain blocked.
		var fillerStarted, fillerAbandoned atomic.Int32
		const fillerAttempts = 1200
		const concurrency = 64
		jobs := make(chan struct{}, fillerAttempts)
		for i := 0; i < fillerAttempts; i++ {
			jobs <- struct{}{}
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < concurrency; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range jobs {
					rec := &blockingAbandonRecorder{
						blockOn:        "refusal",
						hookRelease:    hookRelease,
						abandonRelease: abandonRelease,
						startStarted:   &fillerStarted,
						abandonStarted: &fillerAbandoned,
					}
					h := Host{
						Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
						Authority: &grant{},
						Telemetry: rec,
						Model:     finalModel,
						Tool:      noTool,
					}
					ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
					_, err := h.Run(ctx, sample())
					stop()
					require.ErrorIs(t, err, ErrConfig)
				}
			}()
		}
		wg.Wait()

		// Confirm cleanup pool is saturated: a probe recorder must not start.
		var probeStarted atomic.Int32
		probeRec := &blockingAbandonRecorder{
			abandonRelease: abandonRelease,
			startStarted:   &probeStarted,
		}
		probeHost := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: probeRec,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
		_, err := probeHost.Run(ctx, sample())
		stop()
		require.ErrorIs(t, err, ErrConfig)
		require.Equal(t, int32(0), probeStarted.Load(), "expected cleanup pool to be saturated before releasing late StartAttempt")

		// Release late StartAttempt calls WHILE cleanup pool is STILL saturated.
		releaseStart()
		require.Eventually(t, func() bool {
			return lateReturned.Load() == 3
		}, time.Second, 2*time.Millisecond)
		// Let onLate submit via pre-reserved cleanup slots while pool remains saturated.
		time.Sleep(20 * time.Millisecond)

		// Unblock cleanup pool: all 3 late recorders plus all started fillers must abandon.
		releaseRest()
		fillerStartedCount := fillerStarted.Load()
		require.Eventually(t, func() bool {
			return lateAbandoned.Load() == 3 &&
				fillerAbandoned.Load() == fillerStartedCount &&
				hostTelemetryStartPool.ActiveWorkers() == 0 &&
				hostTelemetryEndPool.ActiveWorkers() == 0 &&
				hostTelemetryCleanupPool.ActiveWorkers() == 0
		}, 3*time.Second, 5*time.Millisecond,
			"late-starting recorders must not lose abandonment under cleanup-pool saturation (late=%d filler=%d/%d)",
			lateAbandoned.Load(), fillerAbandoned.Load(), fillerStartedCount)

		// Recovery: a subsequent attempt records telemetry normally.
		spy := &spyTelemetry{}
		recoveryHost := Host{
			Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
			Authority: &grant{},
			Telemetry: spy,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop = context.WithTimeout(t.Context(), 2*time.Second)
		defer stop()
		_, err = recoveryHost.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		spy.mu.Lock()
		gotAttempts := len(spy.attempts)
		gotEnded := spy.ended
		spy.mu.Unlock()
		require.Equal(t, 1, gotAttempts)
		require.Equal(t, 1, gotEnded)
	})

	t.Run("non_abandoner_nil_and_canceled_starts_release_cleanup_reservations", func(t *testing.T) {
		shortCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 15 * time.Millisecond}

		// More than maxReady (1024) nil-recorder and non-abandoner attempts must not leak cleanup slots.
		nilTel := &nilRecorderTelemetry{}
		spy := &spyTelemetry{}
		for i := 0; i < 600; i++ {
			for _, tel := range []Telemetry{nilTel, spy} {
				h := Host{
					Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
					Authority: &grant{},
					Telemetry: tel,
					Model:     finalModel,
					Tool:      noTool,
				}
				ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
				_, err := h.Run(ctx, sample())
				stop()
				require.ErrorIs(t, err, ErrConfig)
			}
		}
		require.Equal(t, int32(600), nilTel.starts.Load())
		spy.mu.Lock()
		gotSpy := len(spy.attempts)
		spy.mu.Unlock()
		require.Equal(t, 600, gotSpy)

		// Canceled StartAttempt calls (queued behind saturated start workers) must release their cleanup slots.
		startRelease := make(chan struct{})
		var releaseOnce sync.Once
		closeStart := func() { releaseOnce.Do(func() { close(startRelease) }) }
		t.Cleanup(func() {
			closeStart()
			require.Eventually(t, func() bool {
				return hostTelemetryStartPool.ActiveWorkers() == 0 &&
					hostTelemetryEndPool.ActiveWorkers() == 0 &&
					hostTelemetryCleanupPool.ActiveWorkers() == 0
			}, 2*time.Second, 5*time.Millisecond)
		})

		blocker := &permanentBlockStartTelemetry{
			blockHook: "StartAttempt",
			blocked:   make(chan struct{}),
			release:   startRelease,
		}
		for i := 0; i < defaultMaxTelemetryWorkers; i++ {
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: shortCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: blocker,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}
		require.Equal(t, defaultMaxTelemetryWorkers, hostTelemetryStartPool.ActiveWorkers())

		// Run queued calls that time out before starting (onCancel).
		tinyCfg := Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 2 * time.Millisecond}
		var canceledStartCalls atomic.Int32
		for i := 0; i < 64; i++ {
			rec := &blockingAbandonRecorder{
				startStarted: &canceledStartCalls,
			}
			h := Host{
				Profile:   Profile{ID: "", Policy: digest, Runtime: runscForTest, Config: tinyCfg, Starter: &forbiddenStarter{}, Codec: syntheticCodec{}},
				Authority: &grant{},
				Telemetry: rec,
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := h.Run(ctx, sample())
			stop()
			require.ErrorIs(t, err, ErrConfig)
		}
		require.Equal(t, int32(0), canceledStartCalls.Load())
		closeStart()
	})
}
