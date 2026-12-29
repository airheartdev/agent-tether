package agenttether

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, HOST-3: "Callback failures retain independent causes and
// positive evidence of a prevented send. A teardown interruption does not
// replace the initiating error."
func TestCallbackEvidenceJoinsAFailedSessionsError(t *testing.T) {
	independent := errors.New("provider settlement failed")
	fault := sessionCallbackFault(ErrProvider, SessionCallbackError{Independent: independent})
	notSent := sessionCallbackFault(ErrProvider, SessionCallbackError{Interrupted: true, NotSent: true})

	t.Run("a_clean_end_stays_clean", func(t *testing.T) {
		require.NoError(t, withCallbackEvidence(nil, []error{fault, notSent}))
	})
	t.Run("the_initiating_cause_stays_the_cause", func(t *testing.T) {
		err := withCallbackEvidence(ErrCLIExit, []error{fault, notSent})
		var ae *AttemptError
		require.ErrorAs(t, err, &ae)
		require.Equal(t, ErrCLIExit, ae.Cause)
		require.Equal(t, independent, ae.Callback)
		require.True(t, ae.NotSent)
		require.NotErrorIs(t, err, ErrProvider, "a late fault's own cause does not replace what ended the session")
	})
	t.Run("evidence_is_added_once", func(t *testing.T) {
		once := withCallbackEvidence(ErrCLIExit, []error{fault})
		again := withCallbackEvidence(once, []error{fault, fault})
		require.Equal(t, once, again)
		var ae *AttemptError
		require.ErrorAs(t, again, &ae)
		require.Equal(t, independent, ae.Callback)
	})
	t.Run("an_existing_callback_cause_is_kept", func(t *testing.T) {
		first := errors.New("tool backend failed")
		err := withCallbackEvidence(&AttemptError{Cause: ErrTool, Callback: first}, []error{fault})
		var ae *AttemptError
		require.ErrorAs(t, err, &ae)
		require.Equal(t, ErrTool, ae.Cause)
		require.ErrorIs(t, ae.Callback, first)
		require.ErrorIs(t, ae.Callback, independent)
	})
	t.Run("evidence_nested_in_a_joined_error_is_kept", func(t *testing.T) {
		first := errors.New("tool backend failed")
		joined := errors.Join(&AttemptError{Cause: ErrTool, Callback: first, NotSent: true}, errors.New("remove container: busy"))
		err := withCallbackEvidence(joined, []error{fault})
		var ae *AttemptError
		require.ErrorAs(t, err, &ae)
		require.Equal(t, joined, ae.Cause)
		require.ErrorIs(t, ae.Callback, first, "the error a caller finds carries both causes")
		require.ErrorIs(t, ae.Callback, independent)
		require.True(t, ae.NotSent)
		require.True(t, ClassifyError(err, 1).NotSent)
		require.Equal(t, ErrorCodeOf(joined), ErrorCodeOf(err))
		require.Equal(t, err, withCallbackEvidence(err, []error{fault, notSent}))
	})
	t.Run("faults_without_evidence_change_nothing", func(t *testing.T) {
		require.Equal(t, ErrCLIExit, withCallbackEvidence(ErrCLIExit, []error{nil, ErrTeardown, &AttemptError{Cause: ErrTeardown}}))
	})
}

// PROTOCOL.md, "HOST-3 and diagnostic late faults on clean shutdown": a
// callback result counts only while its request is active. Wherever the owner
// abandons a finished callback's reply, the callback's independent cause is
// kept as a late fault, for a session-fatal fault and for a request-scoped
// error alike.
func TestOwnerKeepsCallbackEvidenceOfEveryAbandonedReply(t *testing.T) {
	independent := errors.New("provider settlement failed")
	results := map[string]sessionDispatchResult{
		"session_fatal": {id: 1, kind: "infer", fault: sessionCallbackFault(ErrProvider, SessionCallbackError{Independent: independent})},
		"request_scoped": {
			id: 1, kind: "infer", requestScoped: true, status: 502, category: "provider",
			message:     PublicFaultMessage("provider"),
			internalErr: independent,
			scopedFault: sessionCallbackFault(ErrProvider, SessionCallbackError{Independent: independent}),
		},
	}
	for name, res := range results {
		t.Run(name, func(t *testing.T) {
			t.Run("reply_held_in_the_outbox_at_teardown", func(t *testing.T) {
				o := newPhaseOwner(t, sessionOpen)
				o.admitRequest(1)
				o.paused = true
				o.onReqDone(reqDoneOp{id: 1, res: res})
				require.Len(t, o.outbox, 1, "the reply is held while paused")
				require.Empty(t, o.lateFaults)
				o.abandonWork()
				require.Len(t, o.lateFaults, 1)
				require.ErrorIs(t, o.lateFaults[0], independent)
				require.Equal(t, o.lateFaults, o.abandonedFaults, "the fault joins the error of a failed session")
			})
			t.Run("result_of_a_request_no_longer_active", func(t *testing.T) {
				o := newPhaseOwner(t, sessionOpen)
				o.admitRequest(1)
				o.cancelAllInFlight(ErrTeardown)
				o.onReqDone(reqDoneOp{id: 1, res: res})
				require.Empty(t, o.outbox)
				require.Len(t, o.lateFaults, 1)
				require.ErrorIs(t, o.lateFaults[0], independent)
			})
			t.Run("reply_committed_after_its_request_ended", func(t *testing.T) {
				o := newPhaseOwner(t, sessionOpen)
				require.NoError(t, o.commitReply(res))
				require.Len(t, o.lateFaults, 1)
				require.ErrorIs(t, o.lateFaults[0], independent)
			})
			t.Run("reply_whose_authority_is_lost", func(t *testing.T) {
				o := newPhaseOwner(t, sessionOpen)
				err := o.replyAuthorityLost(res, ErrLease)
				require.ErrorIs(t, err, ErrLease)
				evidence := append([]error{&AttemptError{Callback: o.retainedCallback, NotSent: o.retainedNotSent}}, o.abandonedFaults...)
				require.ErrorIs(t, withCallbackEvidence(err, evidence), independent)
			})
			t.Run("fault_of_an_interrupted_callback_stays_diagnostic", func(t *testing.T) {
				o := newPhaseOwner(t, sessionOpen)
				cancelled := res
				cancelled.interrupted = true
				require.NoError(t, o.commitReply(cancelled))
				require.Len(t, o.lateFaults, 1)
				require.Empty(t, o.abandonedFaults)
			})
		})
	}

	t.Run("a_prevented_send_of_an_interrupted_callback_joins_the_error", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		o.abandonReply(sessionDispatchResult{id: 1, kind: "infer", interrupted: true,
			fault: sessionCallbackFault(ErrProvider, SessionCallbackError{Independent: independent, Interrupted: true, NotSent: true})})
		require.ErrorIs(t, o.lateFaults[0], independent)
		err := withCallbackEvidence(ErrLease, o.abandonedFaults)
		require.True(t, ClassifyError(err, 1).NotSent)
		require.NotErrorIs(t, err, independent, "the interruption itself stays diagnostic")
		require.Equal(t, ErrorCodeLeaseExpired, ErrorCodeOf(err))
	})

	t.Run("request_error_that_cannot_be_queued", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		o.admitRequest(1)
		o.writer.close()
		require.NoError(t, o.commitReply(results["request_scoped"]))
		require.Equal(t, sessionDraining, o.state)
		require.Empty(t, o.result.RequestErrors, "no request_error was queued, so none is recorded")
		require.Len(t, o.lateFaults, 1)
		require.ErrorIs(t, o.lateFaults[0], independent)
	})

	t.Run("a_delivered_request_error_is_recorded_once_and_is_not_a_late_fault", func(t *testing.T) {
		o := newPhaseOwner(t, sessionOpen)
		o.admitRequest(1)
		require.NoError(t, o.commitReply(results["request_scoped"]))
		require.Len(t, o.result.RequestErrors, 1)
		require.ErrorIs(t, o.result.RequestErrors[0].Cause, independent)
		require.Empty(t, o.lateFaults)
	})
}

// A request-scoped callback error keeps its callback fault for both callback
// kinds, and only a model callback can assert a prevented send.
func TestRequestScopedCallbackErrorKeepsItsCallbackFault(t *testing.T) {
	independent := errors.New("backend unavailable")
	scoped := SessionCallbackError{Independent: independent, RequestScoped: true, NotSent: true, Status: 503}

	model := invokeSessionModel(t.Context(), syntheticSessionCodec{},
		func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{}, scoped
		}, sampleSessionInput(), DefaultMaxFrame, Event{Kind: "infer", ID: 1}, SessionModelRequest{RequestID: 1})
	require.True(t, model.requestScoped)
	require.NoError(t, model.fault)
	var ae *AttemptError
	require.ErrorAs(t, model.callbackEvidence(), &ae)
	require.Equal(t, independent, ae.Callback)
	require.True(t, ae.NotSent)

	tool := invokeSessionTool(t.Context(),
		func(context.Context, Call) (ToolResult, SessionCallbackError) { return ToolResult{}, scoped },
		Call{ID: "c1", Name: "lookup"}, DefaultMaxFrame, Event{Kind: "tool", ID: 2})
	require.True(t, tool.requestScoped)
	require.NoError(t, tool.fault)
	require.ErrorAs(t, tool.callbackEvidence(), &ae)
	require.Equal(t, independent, ae.Callback)
	require.False(t, ae.NotSent, "a tool callback cannot mark a model request as not sent")
}

// PROTOCOL.md, "HOST-3 and diagnostic late faults on clean shutdown":
// "independent callback failures and NotSent evidence on fatal session
// failures remain retained on *AttemptError". This holds when the callback
// returns only after the session owner has exited: Shutdown waits for the
// callback and returns its evidence on the session's error, with the runner's
// failure still the cause.
func TestFailedSessionReturnsEvidenceOfCallbacksThatFinishAfterOwnerExit(t *testing.T) {
	independent := errors.New("provider settlement failed")
	for name, fault := range map[string]SessionCallbackError{
		"session_fatal_fault":  {Independent: independent},
		"request_scoped_error": {Independent: independent, RequestScoped: true, Status: 502},
		"prevented_send":       {Independent: independent, NotSent: true},
		"interrupted_send":     {Independent: independent, NotSent: true, Interrupted: true},
	} {
		t.Run(name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			sess, conn, _ := startTestSession(t,
				func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					close(entered)
					<-release
					return SessionModelResponse{}, fault
				},
				nil, nil, &grant{}, nil,
			)
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
			<-entered
			send(t, conn, `{"kind":"failure","reason":"concurrency"}`)

			_, waitErr := sess.Wait()
			require.ErrorIs(t, waitErr, ErrConcurrent)
			require.NotErrorIs(t, waitErr, independent, "the callback has not returned yet")
			close(release)

			for range 2 {
				res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
				require.ErrorIs(t, err, ErrConcurrent)
				var ae *AttemptError
				require.ErrorAs(t, err, &ae)
				require.Equal(t, ErrConcurrent, ae.Cause, "the runner's failure stays the cause")
				if fault.Interrupted {
					require.NoError(t, ae.Callback, "an interruption stays on LateFaults")
				} else {
					require.Equal(t, independent, ae.Callback, "the callback's cause is added exactly once")
				}
				require.Equal(t, fault.NotSent, ae.NotSent)
				require.Len(t, res.LateFaults, 1)
				require.ErrorIs(t, res.LateFaults[0], independent)
			}

			_, waitErr = sess.Wait()
			if fault.Interrupted {
				require.True(t, ClassifyError(waitErr, 1).NotSent)
				return
			}
			require.ErrorIs(t, waitErr, independent, "Wait reports the evidence once the callback has returned")
		})
	}
}

// PROTOCOL.md, "HOST-3 and diagnostic late faults on clean shutdown": a held
// reply's callback failure is not lost when a runner failure ends a paused
// session. The reply is abandoned and the callback's independent cause is
// returned on the session's error.
func TestRunnerFailureWhilePausedReturnsTheHeldReplysCallbackCause(t *testing.T) {
	independent := errors.New("provider settlement failed")
	for name, fault := range map[string]SessionCallbackError{
		"session_fatal_fault":  {Independent: independent},
		"request_scoped_error": {Independent: independent, RequestScoped: true, Status: 502},
	} {
		t.Run(name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			returned := make(chan struct{})
			sess, conn, _ := startTestSession(t,
				func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					defer close(returned)
					close(entered)
					<-release
					return SessionModelResponse{}, fault
				},
				nil, nil, &grant{}, nil,
			)
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
			<-entered
			require.NoError(t, sess.Pause())
			close(release)
			<-returned
			send(t, conn, `{"kind":"failure","reason":"concurrency"}`)

			<-sess.done
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			require.ErrorIs(t, err, ErrConcurrent)
			require.ErrorIs(t, err, independent)
			var ae *AttemptError
			require.ErrorAs(t, err, &ae)
			require.Equal(t, ErrConcurrent, ae.Cause)
			require.Equal(t, independent, ae.Callback)
			require.Len(t, res.LateFaults, 1)
			require.Empty(t, res.RequestErrors, "an abandoned request_error is not recorded as delivered")
		})
	}
}

// A callback that reports its fault as an interruption was cancelled by the
// teardown of an already failed session. Its fault is recorded on
// SessionResult.LateFaults and does not join the session's error, as
// TestSessionConcurrentCompletionFenceAndRequestErrorIsolation holds for a
// sibling cancelled before the owner exits.
func TestInterruptedCallbackFaultAfterOwnerExitStaysDiagnostic(t *testing.T) {
	independent := errors.New("settlement cancelled")
	entered := make(chan struct{})
	release := make(chan struct{})
	sess, conn, _ := startTestSession(t,
		func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			close(entered)
			<-release
			return SessionModelResponse{}, SessionCallbackError{Independent: independent, Interrupted: true, NotSent: true}
		},
		nil, nil, &grant{}, nil,
	)
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	<-entered
	send(t, conn, `{"kind":"failure","reason":"concurrency"}`)
	<-sess.done
	close(release)

	res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
	require.ErrorIs(t, err, ErrConcurrent)
	require.NotErrorIs(t, err, independent)
	require.Len(t, res.LateFaults, 1)
	require.ErrorIs(t, res.LateFaults[0], independent)
}

// PROTOCOL.md, "Host tools callable from programs (E3)": "A `tool` frame carrying `provenance` outside
// an active program is a frame error". A session runs no program, so every
// such frame is one, and the tool is not called.
func TestSessionRefusesAToolFrameThatClaimsAProgram(t *testing.T) {
	called := make(chan struct{}, 1)
	sess, conn, _ := startTestSession(t,
		func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{}, SessionCallbackError{}
		},
		func(context.Context, Call) (ToolResult, SessionCallbackError) {
			called <- struct{}{}
			return ToolResult{Text: "ok"}, SessionCallbackError{}
		}, nil, &grant{}, nil)
	send(t, conn, `{"kind":"tool","id":1,"name":"lookup","body":{},"provenance":{"model_call_id":"c1","program_id":"p1"}}`)
	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrFrame)
	require.Empty(t, called)
}

// PROTOCOL.md, "Stable error codes and `not_sent` (C7)": the late failure of a callback after something
// else ended the run does not set the code, also when what ended it was itself
// a callback or tool failure.
func TestLateCallbackEvidenceDoesNotSetTheErrorCode(t *testing.T) {
	late := &AttemptError{Cause: ErrProvider, Callback: context.DeadlineExceeded}
	for name, tc := range map[string]struct {
		err  error
		want ErrorCode
	}{
		"tool_refusal":       {ErrTool, ErrorCodeToolRefused},
		"callback_failure":   {&AttemptError{Cause: ErrProvider, Callback: errors.New("backend down")}, ErrorCodeModelError},
		"callback_timed_out": {&AttemptError{Cause: ErrProvider, Callback: context.DeadlineExceeded}, ErrorCodeTimeout},
		"cli_exit":           {ErrCLIExit, ErrorCodeOf(ErrCLIExit)},
	} {
		t.Run(name, func(t *testing.T) {
			err := withCallbackEvidence(tc.err, []error{late})
			require.Equal(t, tc.want, ErrorCodeOf(err))
			var a *AttemptError
			require.ErrorAs(t, err, &a)
			require.ErrorIs(t, a.Callback, context.DeadlineExceeded)
		})
	}
	for _, authErr := range []error{context.Canceled, ErrLease} {
		o := newPhaseOwner(t, sessionOpen)
		fault := &AttemptError{Cause: ErrProvider, Callback: ErrOOM}
		err := o.replyAuthorityLost(sessionDispatchResult{id: 1, fault: fault}, authErr)
		err = withCallbackEvidence(err, []error{&AttemptError{Callback: o.retainedCallback}})
		require.Equal(t, ErrorCodeOf(authErr), ErrorCodeOf(err))
		var a *AttemptError
		require.ErrorAs(t, err, &a)
		require.ErrorIs(t, a.Callback, ErrOOM)
	}
}

// PROTOCOL.md, "G9 terminal evidence on failures": only a run that ended on a transport loss is
// examined for an out-of-memory kill. A callback's own transport error is not
// one.
func TestACallbacksTransportErrorIsNotExaminedForOOM(t *testing.T) {
	inst := &oomAnswer{}
	err := &AttemptError{Cause: ErrProvider, Callback: fmt.Errorf("upstream: %w", ErrTransport)}
	require.Equal(t, error(err), attributeOOM(t.Context(), t.Context(), inst, time.Second, err))
	require.ErrorIs(t, attributeOOM(t.Context(), t.Context(), inst, time.Second, ErrTransport), ErrOOM)
}

type oomAnswer struct{ Instance }

func (*oomAnswer) Name() string                                 { return "box" }
func (*oomAnswer) OOMKilled(context.Context) (bool, int, error) { return true, 137, nil }

// PROTOCOL.md, "Stable error codes and not_sent (C7)": a callback failure that
// ended the run gives the code its own error names, for every code.
func TestACallbackThatEndsTheRunNamesTheErrorCode(t *testing.T) {
	for own, want := range map[error]ErrorCode{
		ErrLimit:                ErrorCodeLimitExceeded,
		ErrConfig:               ErrorCodeConfig,
		ErrQueueFull:            ErrorCodeQueueFull,
		ErrSessionClosed:        ErrorCodeSessionClosed,
		ErrRevoked:              ErrorCodeRevoked,
		errors.New("not named"): ErrorCodeModelError,
	} {
		require.Equal(t, want, ErrorCodeOf(&AttemptError{Cause: ErrProvider, Callback: own}), own)
	}
}
