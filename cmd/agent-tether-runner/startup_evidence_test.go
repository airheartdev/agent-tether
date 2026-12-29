//go:build unix

package main

import (
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// sessionWithStartupReport runs a session loop whose CLI wrapper reported
// the given start-up text (empty for a clean start).
func sessionWithStartupReport(t *testing.T, report string) *sessionHarness {
	t.Helper()
	h := &sessionHarness{loopHarness: newLoopHarness(t), stdout: make(chan cliStdoutLine, 4), driver: &fakeDriver{}, sink: &bufWriteCloser{}}
	startupErr := make(chan string, 1)
	startupErr <- report
	h.base.proc.startupErr = startupErr
	loop := &sessionLoop{
		runnerLoop:     h.base,
		maxConcurrency: 1,
		stdoutLines:    h.stdout,
		stdin:          newCLIWriter(h.sink, 16, 1<<20),
		driver:         h.driver,
		turnState:      newSessionTurnStateWithLimits(true, defaultTurnQueueItems, 1<<20),
	}
	h.start(loop.run)
	return h
}

// A session CLI that never started inside its confinement is a sandbox
// failure, read from the wrapper's start-up report and not from the exit
// status, whichever the loop sees first: the exit or the end of the CLI's
// stdout. See SECURITY.md, "One box loop", and PROTOCOL.md, "G9 terminal
// evidence on failures".
func TestSessionStartupFailureIsReadFromTheWrapperReportInEitherOrder(t *testing.T) {
	for _, code := range []int{126, 125, 1} {
		t.Run("exit_first", func(t *testing.T) {
			h := sessionWithStartupReport(t, "landlock: operation not permitted")
			h.exited <- exitStatus(code)
			fail := h.next()
			require.Equal(t, "failure", fail.Kind)
			require.Equal(t, "sandbox", fail.Reason)
			require.Nil(t, fail.Evidence)
			require.Equal(t, 1, h.exitCode())
		})
		t.Run("stdout_end_first", func(t *testing.T) {
			h := sessionWithStartupReport(t, "landlock: operation not permitted")
			close(h.stdout)
			// The loop is waiting for the exit that follows the closed stdout.
			time.Sleep(20 * time.Millisecond)
			h.exited <- exitStatus(code)
			fail := h.next()
			require.Equal(t, "failure", fail.Kind)
			require.Equal(t, "sandbox", fail.Reason)
			require.Nil(t, fail.Evidence)
			require.Equal(t, 1, h.exitCode())
		})
	}
}

// A CLI that started inside its confinement and then exits with status 126
// on its own, before any request, is a CLI exit with that evidence in either
// order. See PROTOCOL.md, "G9 terminal evidence on failures".
func TestSessionGenuineExit126IsACLIExitInEitherOrder(t *testing.T) {
	check := func(t *testing.T, h *sessionHarness) {
		fail := h.next()
		require.Equal(t, "failure", fail.Kind)
		require.Equal(t, "cli_exit", fail.Reason)
		require.NotNil(t, fail.Evidence)
		require.Equal(t, 126, *fail.Evidence.Code)
		require.Equal(t, 1, h.exitCode())
	}
	t.Run("exit_first", func(t *testing.T) {
		h := sessionWithStartupReport(t, "")
		h.exited <- exitStatus(126)
		check(t, h)
	})
	t.Run("stdout_end_first", func(t *testing.T) {
		h := sessionWithStartupReport(t, "")
		close(h.stdout)
		time.Sleep(20 * time.Millisecond)
		h.exited <- exitStatus(126)
		check(t, h)
	})
}

// The wrapper's report is read once and kept, and a report that never comes
// does not hold up the exit: the exit then carries its evidence.
func TestStartupReportIsReadOnceAndItsWaitIsBounded(t *testing.T) {
	startupErr := make(chan string, 1)
	startupErr <- "exec: permission denied"
	proc := &cliProcess{startupErr: startupErr, oom: func() *uint64 { return nil }}
	require.True(t, proc.startupFailed())
	require.True(t, proc.startupFailed(), "a second read must not block or change the answer")
	require.Equal(t, "sandbox", proc.exitFrame(exitStatus(126), false, 0).Reason)

	held := &cliProcess{startupErr: make(chan string), oom: func() *uint64 { return nil }}
	began := time.Now()
	ev := held.exitFrame(exitStatus(126), false, 0)
	require.Equal(t, "cli_exit", ev.Reason)
	require.Less(t, time.Since(began), 5*startupReportWait)

	none := &cliProcess{oom: func() *uint64 { return nil }}
	require.False(t, none.startupFailed())
}

// PROTOCOL.md, FRAME-2: the exit evidence states whether the runner sent the
// signal that ended the CLI, for each signal by itself.
func TestExitEvidenceNamesWhoSentTheSignal(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(*cliProcess)
		by   syscall.Signal
		sent bool
	}{
		{"own_term", (*cliProcess).terminate, syscall.SIGTERM, true},
		{"own_kill", (*cliProcess).kill, syscall.SIGKILL, true},
		{"outside_term", func(*cliProcess) {}, syscall.SIGTERM, false},
		{"outside_kill_after_own_term", (*cliProcess).terminate, syscall.SIGKILL, false},
		{"outside_term_after_own_kill", (*cliProcess).kill, syscall.SIGTERM, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &cliProcess{signal: func(syscall.Signal) error { return nil }, oom: func() *uint64 { return nil }}
			tc.do(p)
			ev, ok := p.exitEvent(killedBy(tc.by), true, 0)
			require.True(t, ok)
			require.Equal(t, tc.sent, *ev.Evidence.Sent)
		})
	}
}

// A session is ready only once its CLI runs inside its confinement: the wait
// ends with the wrapper's report, and a failed start or an early exit ends the
// session instead. See PROTOCOL.md, "G9 terminal evidence on failures".
func TestAwaitStartWaitsForTheConfinedCLI(t *testing.T) {
	newProc := func() (*cliProcess, chan string, chan syscall.WaitStatus) {
		report, exited := make(chan string, 1), make(chan syscall.WaitStatus, 1)
		return &cliProcess{startupErr: report, exited: exited, oom: func() *uint64 { return nil }}, report, exited
	}
	t.Run("started", func(t *testing.T) {
		p, report, _ := newProc()
		done := make(chan *tether.Event, 1)
		go func() { done <- p.awaitStart() }()
		select {
		case <-done:
			t.Fatal("reported a start before the wrapper let go of its pipe")
		case <-time.After(30 * time.Millisecond):
		}
		report <- ""
		require.Nil(t, <-done)
	})
	t.Run("never confined", func(t *testing.T) {
		p, report, _ := newProc()
		report <- "landlock: operation not permitted"
		ev := p.awaitStart()
		require.NotNil(t, ev)
		require.Equal(t, "sandbox", ev.Reason)
	})
	t.Run("killed before it started the CLI", func(t *testing.T) {
		for range 50 {
			p, report, exited := newProc()
			report <- ""
			exited <- exitStatus(1)
			ev := p.awaitStart()
			require.NotNil(t, ev, "a wrapper that is gone also lets go of its pipe")
			require.Equal(t, "cli_exit", ev.Reason)
		}
	})
	t.Run("exit seen before the report", func(t *testing.T) {
		p, report, exited := newProc()
		exited <- exitStatus(126)
		go func() {
			time.Sleep(20 * time.Millisecond)
			report <- "landlock: operation not permitted"
		}()
		ev := p.awaitStart()
		require.NotNil(t, ev)
		require.Equal(t, "sandbox", ev.Reason)
	})
}
