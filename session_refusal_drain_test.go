package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, HOST-3: "A teardown interruption does not replace the
// initiating error." A refusal whose refuse frame cannot be written moves the
// session to Draining; the refusal stays the error the session ends with, and
// the writer's failure is kept beside it.
func TestWriterFailureDuringRefusalKeepsTheRefusal(t *testing.T) {
	writeCause := errors.New("broken pipe to the sandbox")
	reported := fmt.Errorf("%w: %w", errWorkerWrite, writeCause)
	refusal := fmt.Errorf("ambiguous session model response: %w", ErrResponse)

	// refuseThenDrain begins a refusal and then loses the writer, either when
	// the refuse frame is queued or when the writer reports it afterwards.
	refuseThenDrain := func(t *testing.T, enqueueRefused bool) *sessionOwner {
		o := newPhaseOwner(t, sessionOpen)
		o.admitRequest(1)
		if enqueueRefused {
			o.writer.close()
		}
		require.NoError(t, o.commitReply(sessionDispatchResult{id: 1, kind: "infer", fault: refusal}))
		if !enqueueRefused {
			require.Equal(t, sessionRefusalPending, o.state)
			_, err := o.handleOp(writeFailedOp{err: reported})
			require.NoError(t, err)
		}
		require.Equal(t, sessionDraining, o.state)
		return o
	}

	for name, enqueueRefused := range map[string]bool{"refuse_frame_not_queued": true, "writer_reports_failure_afterwards": false} {
		t.Run(name, func(t *testing.T) {
			t.Run("reader_end_returns_the_refusal", func(t *testing.T) {
				o := refuseThenDrain(t, enqueueRefused)
				done, err := o.onReadDone(ErrTransport)
				require.True(t, done)
				require.ErrorIs(t, err, ErrResponse)
				require.NotErrorIs(t, err, ErrTransport)
				final := o.withWriteFailure(err)
				require.ErrorIs(t, final, ErrResponse)
				require.ErrorIs(t, final, errWorkerWrite, "the writer's failure is kept as secondary evidence")
				require.Equal(t, ErrorCodeModelError, ErrorCodeOf(final))
			})
			t.Run("refused_failure_frame_returns_the_refusal", func(t *testing.T) {
				o := refuseThenDrain(t, enqueueRefused)
				done, err := o.onFrame(sessionFrame{event: Event{Kind: "failure", Reason: "refused"}, size: 40})
				require.True(t, done)
				require.ErrorIs(t, err, ErrResponse)
				require.NotErrorIs(t, err, ErrFrame)
			})
		})
	}

	t.Run("a_drain_without_a_refusal_still_ends_on_the_transport", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		_, _ = o.handleOp(writeFailedOp{err: reported})
		done, err := o.onReadDone(ErrTransport)
		require.True(t, done)
		require.ErrorIs(t, err, ErrTransport)
		done, err = o.onFrame(sessionFrame{event: Event{Kind: "failure", Reason: "refused"}, size: 40})
		require.True(t, done)
		require.ErrorIs(t, err, ErrFrame, "a refused failure without a refusal is a frame error")
	})
}

// The same holds end to end: the model's invalid response is refused, the
// refuse frame fails to write, the sandbox goes away, and the caller still
// gets the refusal with the write failure beside it.
func TestSessionReturnsTheRefusalWhenItsRefuseFrameCannotBeWritten(t *testing.T) {
	writeCause := errors.New("broken pipe to the sandbox")
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	inst := &delayedSettleWriteInstance{
		Conn: client,
		writeFn: func(p []byte) (int, error) {
			if strings.Contains(string(p), `"kind":"refuse"`) {
				return 0, writeCause
			}
			return client.Write(p)
		},
		closeFn: client.Close,
	}
	sess, _ := startSessionOnInstanceWithModel(t, t.Context(), inst, server,
		func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{RawBody: []byte(`{}`), Answer: &Answer{Text: "both"}}, SessionCallbackError{}
		})
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)

	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrResponse, "the refusal is the session's error")
	require.NotErrorIs(t, err, ErrTransport)
	require.ErrorIs(t, err, writeCause)
	require.Equal(t, ErrorCodeModelError, ErrorCodeOf(err))
}

// PROTOCOL.md, "One teardown grace deadline": the host sends no heartbeat once
// a teardown begins, so acknowledgements that stop coming do not end the
// session early or replace why it ended.
func TestTeardownStopsTheLivenessTimer(t *testing.T) {
	for _, target := range []sessionPhase{sessionClosing, sessionRefusalPending, sessionDraining} {
		o := newPhaseOwner(t, sessionOpen)
		o.cfg.Lease = 10 * time.Millisecond
		o.armLiveness()
		o.enterTeardown(target, ErrResponse)
		time.Sleep(20 * time.Millisecond)
		require.False(t, o.livenessExpired())
		done, err := o.pollLifecycle(nil)
		require.False(t, done)
		require.NoError(t, err)
		require.NoError(t, context.Cause(o.ctx))
	}
}

// SECURITY.md, session authority: nothing is dispatched, queued
// or accepted once the session was cancelled, although the grant still stands.
func TestCancelledSessionActsOnNoAuthorityAnswer(t *testing.T) {
	o := newPhaseOwner(t, sessionOpen)
	require.NoError(t, o.lastLook())
	cause := errors.New("caller stopped")
	o.cancel(cause)
	require.ErrorIs(t, o.lastLook(), cause)
	require.NoError(t, o.lc.live(time.Now()))
}

// PROTOCOL.md, HOST-3: once the session was cancelled its box is closed from
// this side. A write that fails on that is no evidence about the sandbox.
func TestWriteFailureAfterCancellationIsNotEvidence(t *testing.T) {
	o := newPhaseOwner(t, sessionRefusalPending)
	o.cancel(ErrResponse)
	done, err := o.handleOp(writeFailedOp{err: fmt.Errorf("%w: %w", errWorkerWrite, net.ErrClosed)})
	require.True(t, done)
	require.ErrorIs(t, err, ErrResponse)
	require.NoError(t, o.writeFailure)
}

// PROTOCOL.md, HOST-3: independent callback evidence is kept, also when the
// callback ran into the same kind of failure that ended the session.
func TestCallbackEvidenceThatMatchesTheEndingCauseIsKept(t *testing.T) {
	for _, cause := range []error{context.DeadlineExceeded, ErrRevoked} {
		fault := &AttemptError{Cause: ErrProvider, Callback: cause}
		err := withCallbackEvidence(cause, []error{fault})
		var ae *AttemptError
		require.ErrorAs(t, err, &ae)
		require.ErrorIs(t, ae.Callback, cause)
		require.Equal(t, err, withCallbackEvidence(err, []error{fault}), "the same evidence is added once")
	}
}

// PROTOCOL.md, "Stable error codes" (C7): a refusal the host gave before the session
// was cancelled is part of what the session returns, wherever it ends.
func TestCancelledSessionReportsAnEarlierRefusal(t *testing.T) {
	o := newPhaseOwner(t, sessionOpen)
	require.NoError(t, o.ended())
	o.lc.refuse(ErrRevoked)
	o.cancel(context.DeadlineExceeded)
	for name, end := range map[string]func() error{
		"last_look":    o.lastLook,
		"reader":       func() error { _, err := o.onReadDone(ErrTransport); return err },
		"poll":         func() error { _, err := o.pollLifecycle(nil); return err },
		"liveness":     o.onLivenessExpired,
		"write_failed": func() error { _, err := o.handleOp(writeFailedOp{err: errWorkerWrite}); return err },
	} {
		err := end()
		require.ErrorIs(t, err, ErrRevoked, name)
		require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err), name)
	}
}

// PROTOCOL.md, "Stable error codes" (C7): an authority call that failed for
// another reason, while the host refused the session elsewhere or the session
// was cancelled, reports that and not its own expiry, whatever it was for.
func TestAFailedAuthorityCallStatesWhyTheSessionEnded(t *testing.T) {
	var answered chan msgReply
	for name, end := range map[string]func(*sessionOwner){
		"refused elsewhere": func(o *sessionOwner) { o.lc.refuse(ErrRevoked) },
		"cancelled":         func(o *sessionOwner) { o.cancel(ErrRevoked) },
	} {
		for lane, op := range map[string]func(o *sessionOwner) sessionOp{
			"start": func(o *sessionOwner) sessionOp {
				gen, _ := o.startAuth.begin(o.ctx)
				return startAuthDoneOp{gen: gen, err: ErrLease}
			},
			"heartbeat": func(o *sessionOwner) sessionOp {
				gen, _ := o.beat.begin(o.ctx)
				return beatDoneOp{gen: gen, err: ErrLease, aborted: true}
			},
			"opening renewal": func(o *sessionOwner) sessionOp {
				gen, _ := o.openRenew.begin(o.ctx)
				return openRenewDoneOp{gen: gen, err: ErrLease}
			},
			"shutdown": func(o *sessionOwner) sessionOp {
				gen, _ := o.shutdownAuth.begin(o.ctx)
				return shutdownAuthDoneOp{gen: gen, err: ErrLease}
			},
			"exit": func(o *sessionOwner) sessionOp {
				gen, _ := o.exitAuth.begin(o.ctx)
				return exitedAuthDoneOp{gen: gen, err: ErrLease}
			},
			"message": func(o *sessionOwner) sessionOp {
				msg := &pendingMessage{reply: make(chan msgReply, 1)}
				it := &outItem{kind: outMessage, msg: msg}
				o.outbox, o.authorizing = []*outItem{it}, it
				answered = msg.reply
				gen, _ := o.outAuth.begin(o.ctx)
				return outAuthDoneOp{gen: gen, err: ErrLease, aborted: true}
			},
			"failed callback's reply": func(o *sessionOwner) sessionOp {
				reply := sessionDispatchResult{fault: &AttemptError{Cause: ErrProvider, Callback: ErrTeardown}}
				it := &outItem{kind: outReply, reply: reply}
				o.outbox, o.authorizing = []*outItem{it}, it
				gen, _ := o.outAuth.begin(o.ctx)
				return outAuthDoneOp{gen: gen, err: ErrLease, aborted: true}
			},
		} {
			answered = nil
			o := newPhaseOwner(t, sessionOpen)
			failed := op(o)
			end(o)
			done, err := o.handleOp(failed)
			require.True(t, done, "%s/%s", lane, name)
			require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err), "%s/%s", lane, name)
			if lane == "failed callback's reply" {
				require.ErrorIs(t, err, ErrProvider, "the callback's failure is kept beside it")
			}
			if lane == "message" {
				require.Len(t, answered, 1, name)
				require.Equal(t, ErrorCodeRevoked, ErrorCodeOf((<-answered).err), name)
			}
		}
	}
}

// PROTOCOL.md, "request_error": a callback that sets RequestScoped has failed,
// also when it names no cause of its own.
func TestRequestScopedErrorWithoutACauseIsAnError(t *testing.T) {
	policy, _, err := LoadPolicy("claude")
	require.NoError(t, err)
	for _, notSent := range []bool{false, true} {
		cb := SessionCallbackError{RequestScoped: true, NotSent: notSent, Status: 429, PublicMessage: "rate limited"}
		model := func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{}, cb
		}
		res := invokeSessionModel(t.Context(), &wireCodec{policy: policy}, model, SessionInput{}, DefaultMaxFrame, Event{Kind: "infer", ID: 1}, SessionModelRequest{RequestID: 1})
		require.True(t, res.requestScoped)
		require.NoError(t, res.fault)
		require.Equal(t, 429, res.status)
		require.Equal(t, "rate limited", res.message)
		require.ErrorIs(t, res.internalErr, ErrProvider)
		require.ErrorIs(t, res.internalErr, errNoCallbackCause)

		tool := func(context.Context, Call) (ToolResult, SessionCallbackError) { return ToolResult{}, cb }
		res = invokeSessionTool(t.Context(), tool, Call{ID: "c1", Name: "lookup"}, DefaultMaxFrame, Event{Kind: "tool", ID: 2})
		require.True(t, res.requestScoped)
		require.NoError(t, res.fault)
		require.ErrorIs(t, res.internalErr, ErrTool)
	}
}

// PROTOCOL.md, "Launch text": text the CLI could not be started with is refused
// before a sandbox starts.
func TestInstructionsThatCannotLaunchAreRefused(t *testing.T) {
	policy, _, err := LoadPolicy("claude")
	require.NoError(t, err)
	claude := &wireCodec{policy: policy}
	require.NoError(t, launchInstructionsFit(claude, strings.Repeat("a", MaxClaudeInstructions)))
	require.ErrorIs(t, launchInstructionsFit(claude, strings.Repeat("a", MaxClaudeInstructions+1)), ErrSize)
	policy, _, err = LoadPolicy("codex")
	require.NoError(t, err)
	require.NoError(t, launchInstructionsFit(&wireCodec{policy: policy}, strings.Repeat("a", MaxClaudeInstructions+1)))

	in := Input{Instructions: "a", Parts: []string{"b"}, Model: "m", MaxTokens: 8, MaxTurns: 1}
	require.NoError(t, in.ValidateWithLimits(Limits{}))
	session := SessionInput{Instructions: "a", Model: "m", MaxTokens: 8}
	require.NoError(t, session.ValidateWithLimit(0, 0))
	for _, set := range []func(*Input, *SessionInput){
		func(i *Input, s *SessionInput) { i.Instructions, s.Instructions = "a\x00", "a\x00" },
		func(i *Input, s *SessionInput) { i.Model, s.Model = "m\x00", "m\x00" },
	} {
		i, s := in, session
		set(&i, &s)
		require.ErrorIs(t, i.ValidateWithLimits(Limits{}), ErrInput)
		require.ErrorIs(t, s.ValidateWithLimit(0, 0), ErrInput)
	}
}

// PROTOCOL.md, "Resolved frame-limit propagation": code mode keeps the default
// bound under a raised ceiling. A call whose program is already being torn down
// is recorded as cancelled and not as refused.
func TestCodeModeCallsKeepTheDefaultBoundAndTheirExecution(t *testing.T) {
	defs := []Definition{{Name: LocalToolExecPython, Schema: json.RawMessage(`{"type":"object"}`)}, {Name: "lookup", Schema: json.RawMessage(`{"type":"object"}`)}}
	grant := ProgramGrant{Tools: map[string]json.RawMessage{"lookup": nil}, MaxCalls: 1, Timeout: time.Second}
	state, err := newCodeModeState(&CodeMode{LocalTools: []string{LocalToolExecPython}, Grant: &grant}, []string{LocalToolExecPython}, defs, time.Minute)
	require.NoError(t, err)
	big := json.RawMessage(`{"code":"` + strings.Repeat("a", MaxFrame) + `"}`)
	_, err = state.startLocal(t.Context(), &exchangeLoop{maxFrame: 1 << 20}, Event{Kind: "tool", ID: 2, Name: LocalToolExecPython, Body: big})
	require.ErrorIs(t, err, ErrSize)
	require.Nil(t, state.active)

	exec := &localExecution{requestID: 2, call: Call{ID: "c1", Name: LocalToolExecPython}, programID: "prog_1", grant: newActiveGrant("c1", "prog_1", grant, time.Now().UTC())}
	loop := &exchangeLoop{conversation: Conversation{Input: Input{Tools: defs}}}
	call := Event{Kind: "tool", ID: 3, Name: "lookup", Body: big, Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"}}
	state.active = exec
	_, _, err = state.invokeProgramTool(t.Context(), dispatchAuthorityForTest(t, &blockingAuthority{}), loop, call)
	require.ErrorIs(t, err, ErrSize)

	exec.grant = newActiveGrant("c1", "prog_1", grant, time.Now().UTC())
	state.active, state.crossing = nil, &crossingExecution{exec: exec}
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(ErrTeardown)
	var audits []LocalToolAudit
	state.cfg.OnAudit = func(a LocalToolAudit) { audits = append(audits, a) }
	call.Body = json.RawMessage(`{}`)
	_, _, err = state.invokeProgramTool(ctx, dispatchAuthorityForTest(t, &blockingAuthority{}), loop, call)
	require.ErrorIs(t, err, ErrTeardown)
	state.crossing = nil
	_, _, err = state.invokeProgramTool(ctx, dispatchAuthorityForTest(t, &blockingAuthority{}), loop, call)
	require.ErrorIs(t, err, ErrTeardown)
	require.Len(t, audits, 2)
	require.Equal(t, "canceled", audits[0].Status)
	require.Equal(t, "canceled", audits[1].Status)
}

// PROTOCOL.md, "Codex session input carries its own content": media in content
// is refused. A tool's arguments and definitions may use the same words.
func TestMediaCheckLeavesToolDataAlone(t *testing.T) {
	for raw, want := range map[string]bool{
		`[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"n","input":{"type":"document","id":"d"}}]}]`:  false,
		`[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"document"}]}]}]`:           true,
		`[{"role":"user","content":[{"type":"tool_result","content":[{"type":"tool_use","input":{"type":"document"}}]}]}]`: true,
		`[{"role":"user","content":[{"type":"tool_use","input":{},"":{"type":"document"}}]}]`:                              true,
		`[{"role":"user","content":"x","":{"type":"document"}}]`:                                                           true,
		`[{"role":"user","content":[{"type":{"type":"document"}}]}]`:                                                       true,
	} {
		require.Equal(t, want, hasDisallowedMedia(json.RawMessage(raw), claudeMedia), raw)
	}
	// A system prompt holds no tool calls, so nothing in it is a tool's data.
	system := `[{"type":"text","text":"x","extra":{"type":"tool_use","input":{"type":"image"}}}]`
	require.True(t, hasDisallowedMedia(json.RawMessage(system), claudeSystemMedia))
	for raw, want := range map[string]bool{
		`[{"type":"additional_tools","tools":[{"parameters":{"default":{"file_id":"f"}}}]}]`:                  false,
		`[{"type":"tool_search_call","arguments":{"file_id":"f"}}]`:                                           false,
		`[{"type":"message","content":[{"type":"input_text","file_id":"f"}]}]`:                                true,
		`[{"type":"message","content":[{"type":"additional_tools","tools":[{"type":"input_image"}]}]}]`:       true,
		`[{"type":"message","content":[{"type":"tool_use","input":{"type":"input_image","image_url":"u"}}]}]`: true,
	} {
		require.Equal(t, want, hasDisallowedMedia(json.RawMessage(raw), responsesMedia), raw)
	}
}
