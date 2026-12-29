//go:build unix

package main

import (
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// preparedSession builds a session loop that has not started, so a test can
// queue stdout lines and the CLI exit before the loop first looks.
func preparedSession(t *testing.T, stdout chan cliStdoutLine) (*sessionHarness, *sessionLoop) {
	t.Helper()
	h := &sessionHarness{loopHarness: newLoopHarness(t), stdout: stdout, driver: &fakeDriver{}, sink: &bufWriteCloser{}}
	loop := &sessionLoop{
		runnerLoop:     h.base,
		maxConcurrency: 1,
		stdoutLines:    h.stdout,
		stdin:          newCLIWriter(h.sink, 16, 1<<20),
		driver:         h.driver,
		turnState:      newSessionTurnStateWithLimits(true, defaultTurnQueueItems, 1<<20),
	}
	h.driver.stdin = loop.stdin
	return h, loop
}

// A CLI that writes a failed turn record and exits at once has both its last
// line and its exit ready for the loop. Whichever the loop takes first, the
// host is told the turn failed before it is told the CLI exited. See
// PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)" and "G9 terminal evidence on failures".
func TestSessionLoopReportsTheLastTurnRecordBeforeTheExit(t *testing.T) {
	for _, tc := range []struct {
		ev   turnStep
		want tether.TurnStatus
	}{
		{turnEnded(tether.TurnFailed), tether.TurnFailed},
		{turnEnded(tether.TurnInterrupted), tether.TurnInterrupted},
		{turnEnded(tether.TurnCompleted), tether.TurnCompleted},
	} {
		// With both ready the loop picks at random, so that case runs a few
		// times; the exit is then also given a head start, which is the
		// order that lost the record.
		for i := range 12 {
			stdout := make(chan cliStdoutLine, 4)
			h, loop := preparedSession(t, stdout)
			h.driver.answer(tc.ev, nil)
			h.exited <- exitStatus(1)
			if i%2 == 0 {
				stdout <- cliStdoutLine{raw: []byte(`{}`)}
				close(stdout)
				h.start(loop.run)
			} else {
				h.start(loop.run)
				time.Sleep(30 * time.Millisecond)
				stdout <- cliStdoutLine{raw: []byte(`{}`)}
				close(stdout)
			}

			idle := h.next()
			require.Equal(t, "turn_idle", idle.Kind, "the exit must not hide the turn record written before it")
			require.Equal(t, string(tc.want), idle.Status)
			fail := h.next()
			require.Equal(t, "failure", fail.Kind)
			require.Equal(t, "cli_exit", fail.Reason)
			require.Equal(t, 1, *fail.Evidence.Code)
			require.Equal(t, 1, h.exitCode())
		}
	}
}

// A descendant of the CLI that holds its stdout open cannot delay the exit
// frame: the wait for the rest of stdout is bounded. See PROTOCOL.md,
// "Session turn correlation, stdout failure termination".
func TestSessionLoopExitIsNotHeldByAnOpenStdout(t *testing.T) {
	stdout := make(chan cliStdoutLine)
	h, loop := preparedSession(t, stdout)
	began := time.Now()
	h.exited <- exitStatus(2)
	h.start(loop.run)
	fail := h.next()
	require.Equal(t, "cli_exit", fail.Reason)
	require.Equal(t, 2, *fail.Evidence.Code)
	require.Less(t, time.Since(began), 8*stdoutDrainWait)
	require.Equal(t, 1, h.exitCode())
}

// A failed turn whose report was waiting for an unsettled request is
// reported when the CLI exits, in both orders the loop can learn of the
// exit, because that request will never settle. See PROTOCOL.md,
// "Distinguished CLI turn completion outcomes (`turn_idle.status`)".
func TestSessionLoopReportsADeferredTurnOutcomeWhenTheCLIExits(t *testing.T) {
	for _, stdoutEndsFirst := range []bool{false, true} {
		stdout := make(chan cliStdoutLine, 4)
		h, loop := preparedSession(t, stdout)
		h.start(loop.run)
		h.request("infer")
		require.Equal(t, "infer", h.next().Kind)
		h.driver.answer(turnEnded(tether.TurnFailed), nil)
		stdout <- cliStdoutLine{raw: []byte(`{}`)}
		// The report waits for the pending request, so only the ack follows.
		h.host(`{"kind":"heartbeat","id":1}`)
		require.Equal(t, "ack", h.next().Kind)

		if stdoutEndsFirst {
			close(stdout)
			h.awaitStdinClosed()
		}
		h.exited <- exitStatus(1)
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind)
		require.Equal(t, string(tether.TurnFailed), idle.Status)
		require.Equal(t, "cli_exit", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	}
}

// Output the dead CLI can no longer act on does not replace its exit
// evidence: neither a line the driver rejects while the last output is drained
// nor a write the driver asks for does, and a buffered boundary message is not
// sent to the dead CLI.
func TestSessionLoopDrainNeverReplacesTheExitEvidence(t *testing.T) {
	stdout := make(chan cliStdoutLine, 4)
	h, loop := preparedSession(t, stdout)
	h.start(loop.run)
	h.host(`{"kind":"message","id":1,"parts":["next"],"clean_turn_boundary":true}`)
	h.host(`{"kind":"heartbeat","id":1}`)
	require.Equal(t, "ack", h.next().Kind)

	h.driver.answer(turnStep{}, func([]byte) (turnStep, error) { return turnStep{}, errors.New("malformed record") })
	h.exited <- exitStatus(1)
	// The loop is draining stdout when the line arrives.
	time.Sleep(30 * time.Millisecond)
	stdout <- cliStdoutLine{raw: []byte(`{}`)}
	fail := h.next()
	require.Equal(t, "cli_exit", fail.Reason)
	require.Equal(t, 1, h.exitCode())
	h.driver.mu.Lock()
	require.Empty(t, h.driver.sent)
	h.driver.mu.Unlock()
}

// The turn state's exit reports carry the delivered high-water mark and
// release nothing.
func TestTurnStateExitReportsReleaseNoBufferedMessage(t *testing.T) {
	s := newTurnStateProbe(true, 4, 1<<20)
	_, err := s.OnHostMessage(tether.Response{Kind: "message", ID: 1, Parts: []string{"steer"}}, 0)
	require.NoError(t, err)
	_, err = s.OnHostMessage(tether.Response{Kind: "message", ID: 2, Parts: []string{"later"}, CleanTurnBoundary: true}, 0)
	require.NoError(t, err)
	require.Empty(t, s.TakeAll())

	next, idle, _, _ := s.OnCLITurnCompletedWithStatus(1, tether.TurnInterrupted)
	require.Nil(t, next)
	require.False(t, idle)
	require.Equal(t, []turnReport{{lastID: 1, status: tether.TurnInterrupted}}, s.TakeAll())
	require.Empty(t, s.TakeAll(), "the outcome is reported once")

	require.Equal(t, []turnReport{{lastID: 1, status: tether.TurnFailed}}, s.OnTurnStepAtEnd(turnEnded(tether.TurnFailed)))
	require.Len(t, s.buffered, 1)
}

// The scanner owns the read end of the CLI's stdout: what the CLI wrote just
// before it exited is still read after the process has been waited for, and a
// descendant that keeps the pipe open holds up neither the wait nor the lines
// already written. See PROTOCOL.md, "Session turn correlation, stdout failure
// termination".
func TestOwnedStdoutPipeOutlivesTheWaitForTheProcess(t *testing.T) {
	start := func(script string) (*exec.Cmd, <-chan cliStdoutLine) {
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		read, childEnd, err := ownStdoutPipe(cmd)
		require.NoError(t, err)
		require.NoError(t, cmd.Start())
		require.NoError(t, childEnd.Close())
		t.Cleanup(func() {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = read.Close()
		})
		// The process is waited for before the first read, as the runner's
		// wait runs beside the scanner.
		waited := make(chan error, 1)
		go func() { waited <- cmd.Wait() }()
		select {
		case err := <-waited:
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			require.Equal(t, 3, exit.ExitCode())
		case <-time.After(10 * time.Second):
			t.Fatal("the wait for the process was held by its stdout pipe")
		}
		return cmd, scanCLIStdout(read, 1<<20)
	}
	line := func(lines <-chan cliStdoutLine) cliStdoutLine {
		select {
		case item, ok := <-lines:
			require.True(t, ok, "the last line was lost")
			return item
		case <-time.After(10 * time.Second):
			t.Fatal("no line read")
			return cliStdoutLine{}
		}
	}

	_, lines := start(`printf '{"type":"result"}\n'; exit 3`)
	item := line(lines)
	require.NoError(t, item.err)
	require.JSONEq(t, `{"type":"result"}`, string(item.raw))
	_, open := <-lines
	require.False(t, open, "the stream ends when the last holder of the pipe exits")

	_, lines = start(`sleep 60 & printf 'last\n'; exit 3`)
	item = line(lines)
	require.NoError(t, item.err)
	require.Equal(t, "last", string(item.raw))
	select {
	case _, open := <-lines:
		require.True(t, open, "the stream stays open while a descendant holds the pipe")
	case <-time.After(50 * time.Millisecond):
	}
}
