package agenttether

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// finishedSession returns a session whose owner has exited with res and err
// and whose callbacks have all returned.
func finishedSession(res SessionResult, err error) *Session {
	s := &Session{
		ops:         make(chan sessionOp),
		ownerExited: make(chan struct{}),
		done:        make(chan struct{}),
		fence:       newCallbackFence(),
		res:         res,
		err:         err,
	}
	close(s.ownerExited)
	s.fence.seal(nil, res.LateFaults, err != nil)
	close(s.done)
	return s
}

// docs/session-internals.md, session mode, "SendMessage and Shutdown acceptance": Shutdown
// waits for session termination and the completion fence or the caller's ctx,
// whichever ends first. A session that has already terminated with every
// callback returned ended first, so Shutdown and Terminate return its result
// through an already cancelled ctx, every time.
func TestShutdownOfACompletedSessionReturnsItsResultThroughAnEndedContext(t *testing.T) {
	s := finishedSession(SessionResult{ShutdownReason: ShutdownCompleted, MessagesSent: 3}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 500 {
		require.NoError(t, s.fence.wait(ctx))
		res, err := s.Shutdown(ctx, ShutdownNoLongerNeeded)
		require.NoError(t, err)
		require.Equal(t, 3, res.MessagesSent)
		res, err = s.Terminate(ctx)
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)
	}

	t.Run("an_open_fence_still_yields_to_the_context", func(t *testing.T) {
		f := newCallbackFence()
		require.ErrorIs(t, f.wait(ctx), context.Canceled)
	})
	t.Run("a_failed_session_returns_its_error_not_the_cancellation", func(t *testing.T) {
		failed := finishedSession(SessionResult{}, ErrConcurrent)
		for range 500 {
			_, err := failed.Shutdown(ctx, ShutdownNoLongerNeeded)
			require.ErrorIs(t, err, ErrConcurrent)
			require.NotErrorIs(t, err, context.Canceled)
		}
	})
}

// PROTOCOL.md, "Usage accounting with cache tokens (C5)" and "HOST-3 and
// diagnostic late faults": Wait does not wait for callbacks, so it reports a
// late callback either completely or not at all. A result that counts the
// callback's usage and carries its cause on the error also lists its fault on
// LateFaults.
func TestWaitReportsALateCallbackCompletelyOrNotAtAll(t *testing.T) {
	independent := errors.New("provider settlement failed")
	billed := 11
	fault := sessionCallbackFault(ErrProvider, SessionCallbackError{Independent: independent})
	for range 3000 {
		s := &Session{
			ops:         make(chan sessionOp),
			ownerExited: make(chan struct{}),
			done:        make(chan struct{}),
			fence:       newCallbackFence(),
			err:         ErrConcurrent,
		}
		late := make(chan callbackOutcome, 1)
		close(s.ownerExited)
		s.fence.seal([]<-chan callbackOutcome{late}, nil, true)
		close(s.done)

		go func() { late <- callbackOutcome{fault: fault, reqID: 1, usage: &Usage{Input: &billed}} }()
		for {
			res, err := s.Wait()
			counted := res.Usage.Input != nil
			require.Equal(t, counted, len(res.LateFaults) == 1, "usage and late fault are reported together")
			require.Equal(t, counted, errors.Is(err, independent), "usage and error evidence are reported together")
			require.Equal(t, counted, len(res.CallUsage) == 1)
			if counted {
				break
			}
		}
	}
}

// A result returned by Wait or Shutdown belongs to its caller: changing it
// changes neither the session's own result nor what a later call returns.
func TestReturnedSessionResultsShareNoMutableStorage(t *testing.T) {
	cause := errors.New("bad request")
	late := errors.New("late fault")
	newResult := func() SessionResult {
		in, code, sent := 11, 0, false
		return SessionResult{
			ShutdownReason: ShutdownCompleted,
			Evidence:       &ExitEvidence{Code: &code, Sent: &sent},
			Usage:          UsageTotals{Input: &in},
			CallUsage:      []CallUsage{{RequestID: 1, Usage: Usage{Input: &in}}},
			RequestErrors:  []RequestErrorRecord{{RequestID: 2, Category: "request", Status: 400, Cause: cause}},
			LateFaults:     []error{late},
		}
	}
	mutate := func(res SessionResult) {
		*res.Usage.Input = 999
		*res.CallUsage[0].Usage.Input = 999
		res.CallUsage[0].RequestID = 999
		res.RequestErrors[0] = RequestErrorRecord{RequestID: 999}
		res.LateFaults[0] = nil
		*res.Evidence.Code = 99
		*res.Evidence.Sent = true
	}
	requireUntouched := func(t *testing.T, res SessionResult) {
		t.Helper()
		require.Equal(t, 11, *res.Usage.Input)
		require.Equal(t, 11, *res.CallUsage[0].Usage.Input)
		require.Equal(t, 1, res.CallUsage[0].RequestID)
		require.Equal(t, 2, res.RequestErrors[0].RequestID)
		require.ErrorIs(t, res.RequestErrors[0].Cause, cause)
		require.ErrorIs(t, res.LateFaults[0], late)
		require.Equal(t, 0, *res.Evidence.Code)
		require.False(t, *res.Evidence.Sent)
	}

	t.Run("without_late_callback_outcomes", func(t *testing.T) {
		s := finishedSession(newResult(), nil)
		first, err := s.Wait()
		require.NoError(t, err)
		mutate(first)
		second, err := s.Wait()
		require.NoError(t, err)
		requireUntouched(t, second)
		mutate(second)
		third, err := s.Shutdown(t.Context(), ShutdownNoLongerNeeded)
		require.NoError(t, err)
		requireUntouched(t, third)
	})

	t.Run("before_the_callbacks_have_returned", func(t *testing.T) {
		s := &Session{
			ops:         make(chan sessionOp),
			ownerExited: make(chan struct{}),
			done:        make(chan struct{}),
			fence:       newCallbackFence(),
			res:         newResult(),
		}
		close(s.ownerExited)
		close(s.done)
		first, _ := s.Wait()
		mutate(first)
		second, _ := s.Wait()
		requireUntouched(t, second)
	})
}
