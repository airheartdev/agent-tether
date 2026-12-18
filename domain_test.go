package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type syntheticInstance struct{ net.Conn }

func (syntheticInstance) Name() string                                 { return "fixture" }
func (syntheticInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type syntheticStarter struct{ peer chan net.Conn }

func (s syntheticStarter) Start(context.Context, Isolation) (Instance, error) {
	a, b := net.Pipe()
	s.peer <- b
	return syntheticInstance{a}, nil
}

type grant struct{ lost, pending atomic.Bool }

func (g *grant) Check(ctx context.Context) error {
	if g.pending.Load() {
		return errors.New("pending question")
	}
	return g.CheckLease(ctx)
}
func (g *grant) CheckLease(context.Context) error {
	if g.lost.Load() {
		return ErrLease
	}
	return nil
}

type completion struct {
	result Result
	err    error
}

func session(t *testing.T, model Model, tool Tool, g *grant) (net.Conn, *json.Decoder, <-chan completion) {
	t.Helper()
	peer := make(chan net.Conn, 1)
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{Profile: Profile{ID: "fixture", Policy: digest, Runtime: "runc", Config: Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}, Starter: syntheticStarter{peer}, Codec: syntheticCodec{}}, Model: model, Tool: tool, Authority: g}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	results := make(chan completion, 1)
	go func() { r, e := h.Run(ctx, sample()); results <- completion{r, e} }()
	select {
	case conn := <-peer:
		t.Cleanup(func() { conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, "start", start.Kind)
		require.Equal(t, sample(), start.Input)
		return conn, dec, results
	case r := <-results:
		t.Fatalf("Unexpected startup result: %v", r.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return nil, nil, nil
}

const inferFrame = `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`
const exitFrame = `{"kind":"exited","reason":"cli_exit","evidence":{"code":137,"sent":false},"late":2}`

func send(t *testing.T, w io.Writer, frame string) {
	t.Helper()
	_, err := fmt.Fprintln(w, frame)
	require.NoError(t, err)
}

func finalModel(context.Context, Conversation) (Answer, CallbackError) {
	return Answer{Text: "host-result"}, CallbackError{}
}
func noTool(context.Context, Call) (ToolResult, CallbackError) {
	return ToolResult{}, CallbackError{Independent: ErrTool}
}

// HOST-1 requires terminal text from the provider and a verified exit.
func TestAgentIndependentDomain(t *testing.T) {
	for _, tc := range []struct {
		name, frame string
		want        error
	}{
		{"accepted", exitFrame, nil},
		{"forged_proposal", `{"kind":"proposal","body":{"submitted":true}}`, ErrFrame},
		{"foreign_tool", `{"kind":"tool","id":2,"name":"foreign.verify","body":{}}`, ErrFrame},
		{"unknown_command", `{"kind":"unknown","id":2}`, ErrFrame},
		{"unexpected_stop", `{"kind":"stopped"}`, ErrFrame},
		{"empty_name", `{"kind":"tool","id":2,"name":"","body":{}}`, ErrFrame},
		{"null_extra", `{"kind":"failure","reason":"protocol","body":null}`, ErrFrame},
		{"wrong_oom", `{"kind":"exited","reason":"oom","evidence":{"code":137,"sent":false},"late":0}`, ErrFrame},
		{"crossed_exit", `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`, ErrCLIExit},
		{"crossed_oom", `{"kind":"failure","reason":"oom","evidence":{"signal":9,"sent":false,"before":1,"after":2}}`, ErrOOM},
		{"refused_without_refusal", `{"kind":"failure","reason":"refused"}`, ErrFrame},
		{"start_after_final", `{"kind":"failure","reason":"start"}`, ErrFrame},
		{"extra_inference", inferFrame, ErrFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, dec, results := session(t, finalModel, noTool, &grant{})
			send(t, conn, inferFrame)
			var reply Response
			require.NoError(t, dec.Decode(&reply))
			require.True(t, reply.Final)
			send(t, conn, `{"kind":"egress","count":3}`)
			send(t, conn, tc.frame)
			got := <-results
			require.ErrorIs(t, got.err, tc.want)
			require.Equal(t, 1, got.result.ModelCalls)
			require.EqualValues(t, 3, got.result.Egress)
			if tc.want == nil {
				require.Equal(t, "host-result", got.result.Text)
				require.EqualValues(t, 2, got.result.Late)
			} else {
				require.Empty(t, got.result.Text)
			}
		})
	}
}

// HOST-2 requires a lease-only commitment after publication of a question.
func TestPublishedQuestion(t *testing.T) {
	for _, lose := range []bool{false, true} {
		g := &grant{}
		conn, dec, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{"q", "lookup", json.RawMessage("{}")}}, CallbackError{}
		}, func(context.Context, Call) (ToolResult, CallbackError) {
			g.pending.Store(true)
			return ToolResult{Stop: true}, CallbackError{}
		}, g)
		send(t, conn, inferFrame)
		var model, stop Response
		require.NoError(t, dec.Decode(&model))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, dec.Decode(&stop))
		require.True(t, stop.Stop)
		g.lost.Store(lose)
		send(t, conn, `{"kind":"stopped"}`)
		got := <-done
		require.Equal(t, !lose, got.result.Stopped)
		if lose {
			require.ErrorIs(t, got.err, ErrLease)
		} else {
			require.NoError(t, got.err)
		}
	}
}

// HOST-3 fences callbacks and retains independent errors even after termination.
func TestCompletionFence(t *testing.T) {
	entered := make(chan struct{})
	late := errors.New("settlement failed")
	conn, _, done := session(t, func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
		close(entered)
		<-ctx.Done()
		return Answer{}, CallbackError{Independent: late, Interrupted: errors.Is(context.Cause(ctx), ErrTeardown), NotSent: true}
	}, noTool, &grant{})
	send(t, conn, inferFrame)
	<-entered
	send(t, conn, `{"kind":"failure","reason":"concurrency"}`)
	got := <-done
	require.ErrorIs(t, got.err, ErrConcurrent)
	require.ErrorIs(t, got.err, late)
	require.NotErrorIs(t, got.err, ErrTeardown)
}

// HOST-3 keeps a rejected provider send through a delivered refusal.
func TestRefusal(t *testing.T) {
	cause := errors.New("model unavailable")
	conn, dec, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{}, CallbackError{Independent: cause}
	}, noTool, &grant{})
	send(t, conn, inferFrame)
	var reply Response
	require.NoError(t, dec.Decode(&reply))
	require.Equal(t, "refuse", reply.Kind)
	require.Equal(t, "provider", reply.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)
	result := <-done
	require.ErrorIs(t, result.err, cause)
	require.ErrorIs(t, result.err, ErrProvider)
}
