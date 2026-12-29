package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type syntheticCodec struct{ prefix string }

func (c syntheticCodec) ToolName(name string) string { return c.prefix + name }
func (syntheticCodec) Encode(a Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}
func (syntheticCodec) Verify(route, query string, body json.RawMessage, want Conversation) error {
	if route != "inference" || query != "none" || !Equivalent(body, json.RawMessage(`{"valid":true}`)) {
		return ErrAuxiliary
	}
	want.Input.Tools[0].Schema[0] = '!'
	return nil
}

func sample() Input {
	return Input{Instructions: "Do research.", Parts: []string{"a", "b"}, Model: "host-selected", MaxTokens: 32, MaxTurns: 2, Tools: []Definition{{"lookup", "Look up a value.", json.RawMessage(`{"type":"object"}`)}}}
}

// HOST-1 and HOST-2 require equal provider input regardless of the CLI namespace.
func TestCanonicalTurns(t *testing.T) {
	var baseline []byte
	for _, prefix := range []string{"mcp__tools__", ""} {
		var calls []Conversation
		var args json.RawMessage
		in := sample()
		model := func(ctx context.Context, c Conversation) (Answer, CallbackError) {
			calls = append(calls, c.clone())
			c.Input.Parts[0] = "changed"
			if len(c.History) > 0 {
				return Answer{Text: "done"}, CallbackError{}
			}
			return Answer{Call: &Call{"id", "lookup", json.RawMessage(`{"n":9007199254740993.0}`)}}, CallbackError{}
		}
		tool := func(ctx context.Context, c Call) (ToolResult, CallbackError) {
			args = append(args, c.Arguments...)
			c.Arguments[0] = '!'
			return ToolResult{Text: "ok"}, CallbackError{}
		}
		loop, err := newLoop(in, model, tool, syntheticCodec{prefix})
		require.NoError(t, err)
		in.Tools[0].Schema[0] = '!'
		in.Parts[0] = "edited"
		wire := json.RawMessage(`{"valid":true}`)
		invalid := *loop
		_, err = invalid.inferWithHook(t.Context(), "extra", "", wire, nil)
		require.ErrorIs(t, err, ErrAuxiliary)
		require.Empty(t, calls)
		_, err = loop.inferWithHook(t.Context(), "inference", "none", wire, nil)
		require.NoError(t, err)
		invalid = *loop
		_, err = invalid.invokeWithHook(t.Context(), "lookup", json.RawMessage(`{"n":9007199254740992}`), nil)
		require.ErrorIs(t, err, ErrTool)
		_, err = invalid.invokeWithHook(t.Context(), "lookup", json.RawMessage(`{"n":9007199254740993}`), nil)
		require.ErrorIs(t, err, ErrFrame)
		require.Empty(t, args)
		_, err = loop.invokeWithHook(t.Context(), "lookup", json.RawMessage(`{"n":9007199254740993}`), nil)
		require.NoError(t, err)
		require.Equal(t, `{"n":9007199254740993.0}`, string(args))
		_, err = loop.inferWithHook(t.Context(), "inference", "none", wire, nil)
		require.NoError(t, err)
		require.Equal(t, "done", loop.final.Text)
		require.Equal(t, sample(), calls[1].Input)
		require.Equal(t, args, calls[1].History[0].Answer.Call.Arguments)
		raw, err := json.Marshal(calls)
		require.NoError(t, err)
		if baseline == nil {
			baseline = raw
		} else {
			require.Equal(t, baseline, raw)
		}
	}
}

// HOST-2 counts model turns independently of the final tool call.
func TestLastToolAndStop(t *testing.T) {
	for _, stop := range []bool{true, false} {
		in := sample()
		in.MaxTurns = 1
		loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{"id", "lookup", json.RawMessage("{}")}}, CallbackError{}
		}, func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{Stop: stop}, CallbackError{}
		}, syntheticCodec{})
		require.NoError(t, err)
		_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
		require.NoError(t, err)
		result, err := loop.invokeWithHook(t.Context(), "lookup", json.RawMessage("{}"), nil)
		require.NoError(t, err)
		require.Equal(t, stop, result.Stop)
		_, err = loop.inferWithHook(t.Context(), "inference", "none", nil, nil)
		if stop {
			require.ErrorIs(t, err, ErrFrame)
		} else {
			require.ErrorIs(t, err, ErrLimit)
		}
	}
}

// HOST-3 preserves the independent accounting failure even during interruption.
func TestIndependentFailure(t *testing.T) {
	cause := errors.New("synthetic accounting failure")
	err := callbackFault(ErrProvider, CallbackError{Independent: cause, Interrupted: true, NotSent: true})
	require.ErrorIs(t, err, ErrProvider)
	require.ErrorIs(t, err, cause)
	require.NotErrorIs(t, err, ErrTeardown)
	var failure *AttemptError
	require.ErrorAs(t, err, &failure)
	require.True(t, failure.NotSent)
}

func TestNoLegacyDispatchWrappers(t *testing.T) {
	src, err := os.ReadFile("conversation.go")
	require.NoError(t, err)
	text := string(src)
	require.NotContains(t, text, "func (l *exchangeLoop) infer(")
	require.NotContains(t, text, "func (l *exchangeLoop) invoke(")
}

type hookCodec struct {
	onVerify func()
}

func (hookCodec) ToolName(name string) string { return name }
func (hookCodec) Encode(a Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}
func (c hookCodec) Verify(route, query string, body json.RawMessage, _ Conversation) error {
	if route != "inference" || query != "none" || !Equivalent(body, json.RawMessage(`{"valid":true}`)) {
		return ErrAuxiliary
	}
	if c.onVerify != nil {
		c.onVerify()
	}
	return nil
}

type countdownAuthority struct {
	remaining atomic.Int32
}

func (a *countdownAuthority) Check(context.Context) error {
	if a.remaining.Add(-1) < 0 {
		return ErrLease
	}
	return nil
}

func (a *countdownAuthority) CheckLease(context.Context) error { return nil }

// Private callback copies must be prepared before the final authority and
// cancellation checks, and authority rechecks must run unconditionally even
// when Host.Telemetry is nil.
func TestUnconditionalAuthorityRecheckAndPreDispatchClone(t *testing.T) {
	t.Run("inferWithHook_clones_before_onDispatch", func(t *testing.T) {
		in := sample()
		att, err := NewAttachment("doc-1", AttachmentDocument, "text/plain", "note.txt", []byte("original-payload"))
		require.NoError(t, err)
		in.Attachments = []Attachment{att}

		var gotPart string
		var gotBytes []byte
		loop, err := newLoop(in, func(_ context.Context, c Conversation) (Answer, CallbackError) {
			gotPart = c.Input.Parts[0]
			gotBytes = append([]byte(nil), c.Input.Attachments[0].Data...)
			return Answer{Text: "done"}, CallbackError{}
		}, noTool, syntheticCodec{})
		require.NoError(t, err)

		_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), func(c context.Context) (context.Context, error) {
			loop.conversation.Input.Parts[0] = "mutated-during-onDispatch"
			loop.conversation.Input.Attachments[0].Data[0] = 'X'
			return c, nil
		})
		require.NoError(t, err)
		require.Equal(t, "a", gotPart, "conversation must be cloned before onDispatch")
		require.Equal(t, []byte("original-payload"), gotBytes, "attachment bytes must be cloned before onDispatch")
	})

	t.Run("invokeWithHook_clones_before_onDispatch", func(t *testing.T) {
		var gotArgs string
		loop, err := newLoop(sample(), func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":1}`)}}, CallbackError{}
		}, func(_ context.Context, c Call) (ToolResult, CallbackError) {
			gotArgs = string(c.Arguments)
			return ToolResult{Text: "ok"}, CallbackError{}
		}, syntheticCodec{})
		require.NoError(t, err)

		_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
		require.NoError(t, err)

		_, err = loop.invokeWithHook(t.Context(), "lookup", json.RawMessage(`{"k":1}`), func(c context.Context) (context.Context, error) {
			loop.pending.Call.Arguments[0] = '!'
			return c, nil
		})
		require.NoError(t, err)
		require.Equal(t, `{"k":1}`, gotArgs, "tool call arguments must be cloned before onDispatch")
	})

	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("host_rechecks_authority_without_telemetry_before_starter", func(t *testing.T) {
		auth := &countdownAuthority{}
		auth.remaining.Store(1) // Pass initial preflight check; fail pre-start recheck.
		starter := &forbiddenStarter{}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrLease)
		require.False(t, starter.called, "Starter.Start must not run after authority revocation when Telemetry is nil")
	})

	t.Run("host_rechecks_authority_without_telemetry_before_model", func(t *testing.T) {
		g := &grant{}
		var modelExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Starter: s,
				Codec: hookCodec{onVerify: func() {
					g.lost.Store(true)
				}},
			},
			Authority: g,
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
		require.Equal(t, 0, modelExecs, "Model callback must not run after revocation during Verify when Telemetry is nil")
		require.Equal(t, 0, got.result.ModelCalls)
	})

	t.Run("host_rechecks_authority_without_telemetry_before_tool", func(t *testing.T) {
		auth := &countdownAuthority{}
		auth.remaining.Store(100)
		var toolExecs int
		s := syntheticStarter{peer: make(chan net.Conn, 1)}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: s, Codec: syntheticCodec{}},
			Authority: auth,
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

		// Allow exactly 1 more Check (supervise frame arrival), then fail the
		// immediate pre-dispatch Check before Tool runs.
		auth.remaining.Store(1)
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Equal(t, 0, toolExecs, "Tool callback must not run after revocation before dispatch when Telemetry is nil")
		require.Equal(t, 0, got.result.ToolCalls)
	})

	t.Run("parent_canceled_inside_final_authority_check_blocks_starter", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		cancelErr := errors.New("canceled during final authority check")
		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 2 {
					cancel(cancelErr)
				}
				return nil
			},
		}
		starter := &forbiddenStarter{}
		h := Host{
			Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runscForTest, Config: cfg, Starter: starter, Codec: syntheticCodec{}},
			Authority: auth,
			Model:     finalModel,
			Tool:      noTool,
		}

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, cancelErr)
		require.False(t, starter.called, "Starter.Start must not run when parent is canceled during final Authority.Check")
	})

	t.Run("parent_canceled_inside_supervise_initial_authority_check_blocks_start_frame", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		cancelErr := errors.New("canceled during supervise initial authority check")
		var checks atomic.Int32
		auth := funcAuthority{
			check: func(context.Context) error {
				if checks.Add(1) == 3 {
					cancel(cancelErr)
				}
				return nil
			},
		}
		inst := &closeRecordingInstance{closed: make(chan struct{})}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Starter: funcStarter{start: func(context.Context, Isolation) (Instance, error) { return inst, nil }},
				Codec:   syntheticCodec{},
			},
			Authority: auth,
			Model:     finalModel,
			Tool:      noTool,
		}

		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, cancelErr)
		require.False(t, inst.wrote.Load(), "start frame must not be written when parent is canceled during supervise initial Authority.Check")
	})
}

type funcAuthority struct {
	check func(context.Context) error
}

func (a funcAuthority) Check(ctx context.Context) error {
	if a.check != nil {
		return a.check(ctx)
	}
	return nil
}

func (a funcAuthority) CheckLease(ctx context.Context) error { return a.Check(ctx) }

type funcStarter struct {
	start func(context.Context, Isolation) (Instance, error)
}

func (s funcStarter) Start(ctx context.Context, iso Isolation) (Instance, error) {
	return s.start(ctx, iso)
}

type closeRecordingInstance struct {
	closed chan struct{}
	once   atomic.Bool
	wrote  atomic.Bool
}

func (i *closeRecordingInstance) Read([]byte) (int, error) {
	<-i.closed
	return 0, net.ErrClosed
}

func (i *closeRecordingInstance) Write(p []byte) (int, error) {
	i.wrote.Store(true)
	return len(p), nil
}

func (i *closeRecordingInstance) Close() error {
	if i.once.CompareAndSwap(false, true) {
		close(i.closed)
	}
	return nil
}

func (*closeRecordingInstance) Name() string                                 { return "recording-instance" }
func (*closeRecordingInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

func TestDispatchContextHelperAndBothPathsPrecedence(t *testing.T) {
	type ctxKey struct{}
	hostCause := errors.New("host-cause")
	hookCause := errors.New("hook-cause")
	hookErr := errors.New("hook-err")
	cbErr := errors.New("callback-err")

	t.Run("prepareDispatchContext_precedence_and_selection", func(t *testing.T) {
		// Pre-canceled hostCtx does not invoke onDispatch.
		canceledHost, cancelHost := context.WithCancelCause(t.Context())
		cancelHost(hostCause)
		hookRan := false
		_, err := prepareDispatchContext(canceledHost, func(context.Context) (context.Context, error) {
			hookRan = true
			return nil, hookErr
		})
		require.ErrorIs(t, err, hostCause)
		require.False(t, hookRan)

		// hostCtx canceled during onDispatch takes precedence over canceled hookCtx and hookErr.
		hCtx, cancelH := context.WithCancelCause(t.Context())
		hkCtx, cancelHK := context.WithCancelCause(t.Context())
		cancelHK(hookCause)
		_, err = prepareDispatchContext(hCtx, func(context.Context) (context.Context, error) {
			cancelH(hostCause)
			return hkCtx, hookErr
		})
		require.ErrorIs(t, err, hostCause)
		require.NotErrorIs(t, err, hookCause)
		require.NotErrorIs(t, err, hookErr)

		// Canceled hookCtx takes precedence over hookErr when hostCtx is active.
		_, err = prepareDispatchContext(t.Context(), func(context.Context) (context.Context, error) {
			return hkCtx, hookErr
		})
		require.ErrorIs(t, err, hookCause)
		require.NotErrorIs(t, err, hookErr)

		// hookErr returned when both contexts are active.
		_, err = prepareDispatchContext(t.Context(), func(c context.Context) (context.Context, error) {
			return c, hookErr
		})
		require.ErrorIs(t, err, hookErr)

		// Active hookCtx replaces hostCtx; nil hookCtx preserves hostCtx.
		enriched := context.WithValue(t.Context(), ctxKey{}, "from-hook")
		got, err := prepareDispatchContext(t.Context(), func(context.Context) (context.Context, error) {
			return enriched, nil
		})
		require.NoError(t, err)
		require.Equal(t, "from-hook", got.Value(ctxKey{}))

		base := context.WithValue(t.Context(), ctxKey{}, "from-host")
		got, err = prepareDispatchContext(base, func(context.Context) (context.Context, error) {
			return nil, nil
		})
		require.NoError(t, err)
		require.Equal(t, "from-host", got.Value(ctxKey{}))
	})

	t.Run("checkDispatchOutcome_precedence", func(t *testing.T) {
		hCtx, cancelH := context.WithCancelCause(t.Context())
		cCtx, cancelC := context.WithCancelCause(t.Context())
		cancelH(hostCause)
		cancelC(hookCause)

		// CallbackError takes precedence over context causes.
		err := checkDispatchOutcome(ErrProvider, CallbackError{Independent: cbErr}, hCtx, cCtx)
		require.ErrorIs(t, err, ErrProvider)
		require.ErrorIs(t, err, cbErr)
		require.NotErrorIs(t, err, hostCause)

		// hostCtx cause takes precedence over callCtx cause.
		err = checkDispatchOutcome(ErrProvider, CallbackError{}, hCtx, cCtx)
		require.ErrorIs(t, err, hostCause)
		require.NotErrorIs(t, err, hookCause)

		// callCtx cause fails dispatch when hostCtx is active.
		err = checkDispatchOutcome(ErrTool, CallbackError{}, t.Context(), cCtx)
		require.ErrorIs(t, err, hookCause)
	})

	for _, kind := range []string{"infer", "invoke"} {
		t.Run(kind+"_path_enforces_shared_dispatch_context_precedence", func(t *testing.T) {
			runCase := func(
				t *testing.T,
				hostCtx context.Context,
				onDispatch func(context.Context) (context.Context, error),
				onCallback func(context.Context) CallbackError,
			) (called bool, err error) {
				t.Helper()
				if kind == "infer" {
					loop, lErr := newLoop(sample(), func(c context.Context, _ Conversation) (Answer, CallbackError) {
						called = true
						var fault CallbackError
						if onCallback != nil {
							fault = onCallback(c)
						}
						return Answer{Text: "done"}, fault
					}, noTool, syntheticCodec{})
					require.NoError(t, lErr)
					_, err = loop.inferWithHook(hostCtx, "inference", "none", json.RawMessage(`{"valid":true}`), onDispatch)
					if !called {
						require.Equal(t, 0, loop.turns)
					}
					return called, err
				}
				loop, lErr := newLoop(sample(), func(context.Context, Conversation) (Answer, CallbackError) {
					return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, CallbackError{}
				}, func(c context.Context, _ Call) (ToolResult, CallbackError) {
					called = true
					var fault CallbackError
					if onCallback != nil {
						fault = onCallback(c)
					}
					return ToolResult{Text: "ok"}, fault
				}, syntheticCodec{})
				require.NoError(t, lErr)
				_, lErr = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
				require.NoError(t, lErr)
				_, err = loop.invokeWithHook(hostCtx, "lookup", json.RawMessage(`{}`), onDispatch)
				if !called {
					require.Equal(t, 0, loop.toolCalls)
				}
				return called, err
			}

			// 1. hostCtx canceled during onDispatch beats canceled hookCtx and hookErr.
			hCtx, cancelH := context.WithCancelCause(t.Context())
			hkCtx, cancelHK := context.WithCancelCause(t.Context())
			cancelHK(hookCause)
			called, err := runCase(t, hCtx, func(context.Context) (context.Context, error) {
				cancelH(hostCause)
				return hkCtx, hookErr
			}, nil)
			require.False(t, called)
			require.ErrorIs(t, err, hostCause)

			// 2. Canceled hookCtx beats hookErr when hostCtx is active.
			called, err = runCase(t, t.Context(), func(context.Context) (context.Context, error) {
				return hkCtx, hookErr
			}, nil)
			require.False(t, called)
			require.ErrorIs(t, err, hookCause)

			// 3. hookErr aborts dispatch before callback.
			called, err = runCase(t, t.Context(), func(c context.Context) (context.Context, error) {
				return c, hookErr
			}, nil)
			require.False(t, called)
			require.ErrorIs(t, err, hookErr)

			// 4. Non-nil hookCtx is passed to callback.
			var gotVal any
			called, err = runCase(t, t.Context(), func(c context.Context) (context.Context, error) {
				return context.WithValue(c, ctxKey{}, "selected"), nil
			}, func(c context.Context) CallbackError {
				gotVal = c.Value(ctxKey{})
				return CallbackError{}
			})
			require.NoError(t, err)
			require.True(t, called)
			require.Equal(t, "selected", gotVal)

			// 5. Nil hookCtx falls back to hostCtx.
			gotVal = nil
			called, err = runCase(t, context.WithValue(t.Context(), ctxKey{}, "host-fallback"), func(context.Context) (context.Context, error) {
				return nil, nil
			}, func(c context.Context) CallbackError {
				gotVal = c.Value(ctxKey{})
				return CallbackError{}
			})
			require.NoError(t, err)
			require.True(t, called)
			require.Equal(t, "host-fallback", gotVal)

			// 6. Post-callback: hostCtx cancel beats callCtx cancel, and callCtx cancel alone fails.
			hCtx2, cancelH2 := context.WithCancelCause(t.Context())
			cCtx2, cancelC2 := context.WithCancelCause(t.Context())
			called, err = runCase(t, hCtx2, func(context.Context) (context.Context, error) {
				return cCtx2, nil
			}, func(context.Context) CallbackError {
				cancelC2(hookCause)
				cancelH2(hostCause)
				return CallbackError{}
			})
			require.True(t, called)
			require.ErrorIs(t, err, hostCause)
			require.NotErrorIs(t, err, hookCause)

			cCtx3, cancelC3 := context.WithCancelCause(t.Context())
			called, err = runCase(t, t.Context(), func(context.Context) (context.Context, error) {
				return cCtx3, nil
			}, func(context.Context) CallbackError {
				cancelC3(hookCause)
				return CallbackError{}
			})
			require.True(t, called)
			require.ErrorIs(t, err, hookCause)
		})
	}
}

func TestCallbackAnswerModelDoesNotOverrideAuthorizedWireModel(t *testing.T) {
	in := sample()
	loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Model: "rogue-provider-model", Text: "done"}, CallbackError{}
	}, noTool, syntheticCodec{})
	require.NoError(t, err)

	wire, err := loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
	require.NoError(t, err)
	var body string
	require.NoError(t, json.Unmarshal(wire, &body))
	var encoded Answer
	require.NoError(t, json.Unmarshal([]byte(body), &encoded))
	require.Equal(t, in.Model, encoded.Model, "Encode must receive the authorized attempt model, not callback Answer.Model")
}

type rawReplyCodec struct {
	wire json.RawMessage
}

func (rawReplyCodec) ToolName(name string) string { return name }
func (rawReplyCodec) Verify(route, query string, body json.RawMessage, _ Conversation) error {
	if route != "inference" || query != "none" || !Equivalent(body, json.RawMessage(`{"valid":true}`)) {
		return ErrAuxiliary
	}
	return nil
}
func (c rawReplyCodec) Encode(Answer) (json.RawMessage, error) { return c.wire, nil }

func TestInferRejectsNonStringCodecReplyBeforeCommit(t *testing.T) {
	cases := []struct {
		name string
		wire json.RawMessage
	}{
		{"json_object", json.RawMessage(`{"text":"ok"}`)},
		{"json_array", json.RawMessage(`["ok"]`)},
		{"json_number", json.RawMessage(`42`)},
		{"json_bool", json.RawMessage(`true`)},
		{"json_null", json.RawMessage(`null`)},
		{"whitespace_null", json.RawMessage(` null `)},
		{"empty", json.RawMessage(``)},
		{"invalid_json", json.RawMessage(`{`)},
		{"trailing_tokens", json.RawMessage(`"a" "b"`)},
		{"unpaired_surrogate", json.RawMessage(`"\ud800"`)},
	}
	answers := []struct {
		name   string
		answer Answer
	}{
		{"final_text", Answer{Text: "done"}},
		{"tool_call", Answer{Call: &Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}},
	}
	for _, ans := range answers {
		for _, tc := range cases {
			t.Run(ans.name+"/"+tc.name, func(t *testing.T) {
				loop, err := newLoop(sample(), func(context.Context, Conversation) (Answer, CallbackError) {
					return ans.answer, CallbackError{}
				}, noTool, rawReplyCodec{wire: tc.wire})
				require.NoError(t, err)

				_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
				require.ErrorIs(t, err, ErrResponse)
				require.Nil(t, loop.final, "malformed codec output must not commit final answer")
				require.Nil(t, loop.pending, "malformed codec output must not commit pending tool call")
				require.True(t, loop.failed)
			})
		}
	}
}

func TestDecodeResponseRequiresNonNullStringBody(t *testing.T) {
	for _, raw := range []string{
		`{"kind":"reply","id":1,"body":{"text":"ok"}}`,
		`{"kind":"reply","id":1,"body":["ok"]}`,
		`{"kind":"reply","id":1,"body":42}`,
		`{"kind":"reply","id":1,"body":true}`,
		`{"kind":"reply","id":1,"body":null}`,
		`{"kind":"reply","id":1,"body":"ok","stop":true}`,
	} {
		_, err := DecodeResponse([]byte(raw))
		require.ErrorIs(t, err, ErrFrame, "DecodeResponse must reject %s", raw)
	}
	for _, raw := range []string{
		`{"kind":"reply","id":1,"body":"ok"}`,
		`{"kind":"reply","id":1,"body":"","final":true}`,
		`{"kind":"reply","id":1,"stop":true}`,
	} {
		_, err := DecodeResponse([]byte(raw))
		require.NoError(t, err, "DecodeResponse must accept %s", raw)
	}
}

// limitCodec verifies under the frame limit it is given per call, as a custom
// codec may; its plain Verify refuses, as one sized for the default would.
type limitCodec struct {
	syntheticCodec
	got *int
}

func (c limitCodec) Verify(string, string, json.RawMessage, Conversation) error { return ErrSize }
func (c limitCodec) VerifyWithLimit(_, _ string, _ json.RawMessage, _ Conversation, maxFrame int) error {
	*c.got = maxFrame
	return nil
}

// D2: attempt mode gives a codec that implements VerifyWithLimit the attempt's
// configured frame limit, as it did before session mode, instead of calling
// the codec's default-limit Verify. See PROTOCOL.md.
func TestAttemptVerifiesCustomCodecUnderTheConfiguredFrameLimit(t *testing.T) {
	in := Input{Instructions: "x", Parts: []string{"x"}, Model: "m", MaxTokens: 16, MaxTurns: 1}
	var got int
	loop, err := newLoopWithLimits(in, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Text: "done"}, CallbackError{}
	}, nil, limitCodec{got: &got}, Limits{MaxFrame: 512 << 10})
	require.NoError(t, err)
	_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
	require.NoError(t, err)
	require.Equal(t, 512<<10, got)
}

// C5: a model call's usage is recorded against the id of the request that
// carried it. In code mode local tool events take ids too, so the id is not
// the one the turn count implies.
func TestAttemptUsageIsRecordedAgainstTheDispatchedRequestID(t *testing.T) {
	in := Input{Instructions: "x", Parts: []string{"x"}, Model: "m", MaxTokens: 16, MaxTurns: 1}
	loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
		three := 3
		return Answer{Text: "done", Usage: Usage{Input: &three}}, CallbackError{}
	}, nil, limitCodec{got: new(int)})
	require.NoError(t, err)
	out := dispatch(t.Context(), dispatchAuthorityForTest(t, contextAuthority{}), loop, nil, Event{Kind: "infer", ID: 4, Route: "inference", Query: "none", Body: json.RawMessage(`{"valid":true}`)}, nil)
	require.NoError(t, out.fault)
	require.Equal(t, 4, out.reply.ID)
	require.Len(t, loop.callUsage, 1)
	require.Equal(t, 4, loop.callUsage[0].RequestID)
}
