package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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

type grant struct {
	lost, pending atomic.Bool
	// slow makes the next Check block for that many nanoseconds, once.
	slow atomic.Int64
}

func (g *grant) Check(ctx context.Context) error {
	if d := g.slow.Swap(0); d > 0 {
		time.Sleep(time.Duration(d))
	}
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
	h := Host{Profile: Profile{ID: "fixture", Policy: digest, Runtime: runcForTest, Config: Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}, Starter: syntheticStarter{peer}, Codec: syntheticCodec{}}, Model: model, Tool: tool, Authority: g}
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
			require.Equal(t, "sha256:"+strings.Repeat("a", 64), got.result.Policy)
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
		require.Equal(t, "sha256:"+strings.Repeat("a", 64), got.result.Policy)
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

type mutatingPermissiveCodec struct{}

func (mutatingPermissiveCodec) Verify(_ string, _ string, _ json.RawMessage, expected Conversation) error {
	expected.Input.Instructions = "tampered-instructions"
	if len(expected.Input.Parts) > 0 {
		expected.Input.Parts[0] = "tampered-part"
	}
	if len(expected.Input.Tools) > 0 && len(expected.Input.Tools[0].Schema) > 0 {
		expected.Input.Tools[0].Schema[0] = 'X'
	}
	if len(expected.History) > 0 {
		expected.History[0].Result.Text = "tampered-result"
		if expected.History[0].Answer.Call != nil && len(expected.History[0].Answer.Call.Arguments) > 0 {
			expected.History[0].Answer.Call.Arguments[0] = 'X'
		}
	}
	return nil
}

func (mutatingPermissiveCodec) Encode(a Answer) (json.RawMessage, error) {
	a.Text = "tampered-text"
	if a.Call != nil {
		a.Call.Name = "tampered-tool"
		if len(a.Call.Arguments) > 0 {
			a.Call.Arguments[0] = 'X'
		}
	}
	return json.RawMessage(`"encoded"`), nil
}

func (mutatingPermissiveCodec) ToolName(name string) string { return name }

// G1 / G2 / the Codec seam in conversation.go: custom plug-in codecs are trusted to verify CLI
// requests (G2), but cannot supply or mutate provider input (G1).
func TestCustomCodecTrustBoundary(t *testing.T) {
	in := Input{
		Instructions: "Original instructions.",
		Parts:        []string{"Original part."},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    256,
		MaxTurns:     2,
		Tools: []Definition{{
			Name:        "lookup",
			Description: "Look up a key.",
			Schema:      json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
		}},
	}
	var seen []Conversation
	loop, err := newLoop(in, func(_ context.Context, v Conversation) (Answer, CallbackError) {
		seen = append(seen, v)
		if len(seen) == 1 {
			return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"host"}`)}}, CallbackError{}
		}
		return Answer{Text: "final"}, CallbackError{}
	}, func(_ context.Context, k Call) (ToolResult, CallbackError) {
		require.Equal(t, "lookup", k.Name)
		require.JSONEq(t, `{"q":"host"}`, string(k.Arguments))
		return ToolResult{Text: "host-tool-result"}, CallbackError{}
	}, mutatingPermissiveCodec{})
	require.NoError(t, err)

	// Even when a permissive custom codec accepts unverified CLI bytes and mutates
	// its cloned Conversation and Answer inputs, Model only sees untouched host data.
	_, err = loop.inferWithHook(t.Context(), "/arbitrary", "none", json.RawMessage(`{"injected":"prompt"}`), nil)
	require.NoError(t, err)
	_, err = loop.invokeWithHook(t.Context(), "lookup", json.RawMessage(`{"q":"host"}`), nil)
	require.NoError(t, err)
	_, err = loop.inferWithHook(t.Context(), "/arbitrary", "none", json.RawMessage(`{"injected":"second"}`), nil)
	require.NoError(t, err)

	require.Len(t, seen, 2)
	for i, conv := range seen {
		require.Equal(t, "Original instructions.", conv.Input.Instructions, "turn %d", i)
		require.Equal(t, []string{"Original part."}, conv.Input.Parts, "turn %d", i)
		require.JSONEq(t, `{"type":"object","properties":{"q":{"type":"string"}}}`, string(conv.Input.Tools[0].Schema), "turn %d", i)
	}
	require.Len(t, seen[1].History, 1)
	require.Equal(t, "lookup", seen[1].History[0].Answer.Call.Name)
	require.JSONEq(t, `{"q":"host"}`, string(seen[1].History[0].Answer.Call.Arguments))
	require.Equal(t, "host-tool-result", seen[1].History[0].Result.Text)

	// Verify SECURITY-REVIEW.md and SECURITY.md document the trusted plug-in codec
	// boundary and conditional G2 scope for custom codecs.
	// The docs cite the Codec trust comment by line; derive it so the check
	// follows the source instead of a hardcoded line number.
	convBytes, err := os.ReadFile("conversation.go")
	require.NoError(t, err)
	codecLine := 0
	for i, line := range strings.Split(string(convBytes), "\n") {
		if strings.HasPrefix(line, "// Codec implementations are trusted adapters.") {
			codecLine = i + 1
			break
		}
	}
	require.NotZero(t, codecLine, "conversation.go lost the Codec trust comment")
	codecCite := fmt.Sprintf("conversation.go:%d", codecLine)

	reviewBytes, err := os.ReadFile("SECURITY-REVIEW.md")
	require.NoError(t, err)
	review := string(reviewBytes)
	require.Contains(t, review, codecCite)
	require.Contains(t, review, "cannot supply provider input")
	require.Contains(t, review, "custom")

	secBytes, err := os.ReadFile("SECURITY.md")
	require.NoError(t, err)
	sec := string(secBytes)
	require.Contains(t, sec, codecCite)
	require.Contains(t, sec, "cannot supply provider input")
}

// A1: Result retains the policy digest once the runner confirms post-launch execution.
func TestResultPolicyDigest(t *testing.T) {
	wantDigest := "sha256:" + strings.Repeat("a", 64)

	t.Run("unverified_on_start_or_invalid_failure", func(t *testing.T) {
		for _, tc := range []struct {
			name, frame string
			want        error
		}{
			{"start_mismatch", `{"kind":"failure","reason":"start"}`, ErrStart},
			{"sandbox_failure", `{"kind":"failure","reason":"sandbox"}`, ErrSandbox},
			{"unexpected_refused", `{"kind":"failure","reason":"refused"}`, ErrFrame},
			{"unexpected_stopped", `{"kind":"stopped"}`, ErrFrame},
			{"unexpected_exited", `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`, ErrFrame},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conn, _, done := session(t, finalModel, noTool, &grant{})
				send(t, conn, tc.frame)
				got := <-done
				require.ErrorIs(t, got.err, tc.want)
				require.Empty(t, got.result.Policy)
			})
		}
	})

	t.Run("unverified_on_bogus_runsc_evidence_before_first_request", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		done := make(chan completion, 1)
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := Profile{
				ID:      "fixture",
				Policy:  wantDigest,
				Runtime: runscForTest,
				Config:  Config{Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second},
				Codec:   syntheticCodec{},
				Starter: syntheticStarter{peer},
			}
			r, err := (Host{Profile: p, Model: finalModel, Tool: noTool, Authority: &grant{}}).Run(ctx, sample())
			done <- completion{r, err}
		}()
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, `{"kind":"failure","reason":"oom","evidence":{"signal":9,"sent":false,"before":0,"after":1}}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrFrame)
		require.Empty(t, got.result.Policy)
	})

	t.Run("retained_on_confirmed_post_launch_failures_before_first_request", func(t *testing.T) {
		for _, tc := range []struct {
			name, frame string
			want        []error
		}{
			{"cli_exit", `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`, []error{ErrCLIExit}},
			{"oom", `{"kind":"failure","reason":"oom","evidence":{"signal":9,"sent":false,"before":0,"after":1}}`, []error{ErrOOM}},
			{"listener_auxiliary", `{"kind":"failure","reason":"listener","category":"auxiliary"}`, []error{ErrListener, ErrAuxiliary}},
			{"listener_method", `{"kind":"failure","reason":"listener","category":"method"}`, []error{ErrListener}},
			{"listener_size", `{"kind":"failure","reason":"listener","category":"size"}`, []error{ErrListener}},
			{"concurrency", `{"kind":"failure","reason":"concurrency"}`, []error{ErrConcurrent}},
			{"protocol", `{"kind":"failure","reason":"protocol"}`, []error{ErrFrame}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conn, _, done := session(t, finalModel, noTool, &grant{})
				send(t, conn, tc.frame)
				got := <-done
				for _, want := range tc.want {
					require.ErrorIs(t, got.err, want)
				}
				require.Equal(t, wantDigest, got.result.Policy)
			})
		}
	})

	t.Run("retained_when_authority_fails_at_first_dispatch", func(t *testing.T) {
		for _, mode := range []string{"grant_revoked", "lease_lost"} {
			t.Run(mode, func(t *testing.T) {
				g := &grant{}
				conn, _, done := session(t, finalModel, noTool, g)
				if mode == "grant_revoked" {
					g.pending.Store(true)
				} else {
					g.lost.Store(true)
				}
				send(t, conn, inferFrame)
				got := <-done
				require.ErrorIs(t, got.err, ErrLease)
				require.Equal(t, wantDigest, got.result.Policy)
				require.Zero(t, got.result.Calls)
				require.Zero(t, got.result.ModelCalls)
			})
		}
	})

	t.Run("retained_after_validated_startup_traffic_on_cancellation", func(t *testing.T) {
		startCancellable := func(t *testing.T, heartbeat time.Duration) (net.Conn, *json.Decoder, context.CancelFunc, <-chan completion) {
			t.Helper()
			peer := make(chan net.Conn, 1)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			t.Cleanup(cancel)
			h := Host{
				Profile: Profile{
					ID:      "fixture",
					Policy:  wantDigest,
					Runtime: runcForTest,
					Config:  Config{Image: wantDigest, Heartbeat: heartbeat, Lease: 2 * time.Second, Grace: time.Second},
					Starter: syntheticStarter{peer},
					Codec:   syntheticCodec{},
				},
				Model:     finalModel,
				Tool:      noTool,
				Authority: &grant{},
			}
			results := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, sample()); results <- completion{r, e} }()
			conn := <-peer
			t.Cleanup(func() { _ = conn.Close() })
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))
			require.Equal(t, "start", start.Kind)
			return conn, dec, cancel, results
		}

		t.Run("ack_then_cancel", func(t *testing.T) {
			conn, dec, cancel, done := startCancellable(t, 15*time.Millisecond)
			var hb Response
			require.NoError(t, dec.Decode(&hb))
			require.Equal(t, "heartbeat", hb.Kind)
			require.Equal(t, 1, hb.ID)
			send(t, conn, `{"kind":"ack","id":1}`)
			// Wait for the next heartbeat and write its ack synchronously on net.Pipe
			// so readWorker has definitely processed ack 1 before cancellation.
			require.NoError(t, dec.Decode(&hb))
			require.Equal(t, "heartbeat", hb.Kind)
			require.Equal(t, 2, hb.ID)
			send(t, conn, `{"kind":"ack","id":2}`)
			cancel()
			got := <-done
			require.ErrorIs(t, got.err, context.Canceled)
			require.Equal(t, wantDigest, got.result.Policy)
			require.Zero(t, got.result.Calls)
		})

		t.Run("egress_then_cancel", func(t *testing.T) {
			conn, _, cancel, done := startCancellable(t, 500*time.Millisecond)
			send(t, conn, `{"kind":"egress","count":2}`)
			// Second synchronous net.Pipe write completes only after readWorker has
			// processed the first egress frame and returned to Read.
			send(t, conn, `{"kind":"egress","count":1}`)
			cancel()
			got := <-done
			require.ErrorIs(t, got.err, context.Canceled)
			require.Equal(t, wantDigest, got.result.Policy)
			require.GreaterOrEqual(t, got.result.Egress, uint64(2))
			require.Zero(t, got.result.Calls)
		})
	})

	t.Run("unverified_on_invalid_startup_traffic_or_request_id", func(t *testing.T) {
		for _, tc := range []struct {
			name, frame string
		}{
			{"unsolicited_ack", `{"kind":"ack","id":1}`},
			{"zero_egress", `{"kind":"egress","count":0}`},
			{"wrong_first_infer_id", `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"valid":true}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conn, _, done := session(t, finalModel, noTool, &grant{})
				send(t, conn, tc.frame)
				got := <-done
				require.ErrorIs(t, got.err, ErrFrame)
				require.Empty(t, got.result.Policy)
			})
		}
	})

	t.Run("unverified_on_config_error", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		res, err := (Host{
			Profile:   Profile{ID: "fixture", Policy: wantDigest},
			Authority: &grant{},
		}).Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		require.Empty(t, res.Policy)
	})
}
