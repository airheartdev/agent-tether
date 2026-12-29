package main

import (
	"os/exec"
	"syscall"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// spawnedSession runs a session loop over a real child process started the
// way the runner starts the session CLI: spawn with the start-up report pipe
// and a stdout pipe the scanner owns.
func spawnedSession(t *testing.T, script string) *loopHarness {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, childEnd, err := ownStdoutPipe(cmd)
	require.NoError(t, err)
	proc, ok := spawn(cmd, "runsc", true)
	require.NoError(t, childEnd.Close())
	require.True(t, ok)
	t.Cleanup(proc.kill)

	h := newLoopHarness(t)
	h.base.proc = proc
	writer := newCLIWriter(stdin, 16, 1<<20)
	loop := &sessionLoop{
		runnerLoop:     h.base,
		maxConcurrency: 1,
		stdoutLines:    scanCLIStdout(stdout, 1<<20),
		stdin:          writer,
		driver:         &claudeSessionDriver{},
		turnState:      newSessionTurnStateWithLimits(true, defaultTurnQueueItems, 1<<20),
	}
	h.start(loop.run)
	return h
}

// A CLI that writes its failed turn record and exits at once, with status
// 126 of its own, is reported as a failed turn and then as a CLI exit with
// that status: the record is not lost to the wait for the process and the
// status is not read as a failed start. See PROTOCOL.md, "Distinguished CLI
// turn completion outcomes (`turn_idle.status`)" and "G9 terminal evidence
// on failures".
func TestSpawnedSessionReportsTheLastTurnRecordAndAGenuineExit126(t *testing.T) {
	for range 20 {
		h := spawnedSession(t, `printf '{"type":"result","subtype":"error_during_execution","is_error":true}\n'; exit 126`)
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind)
		require.Equal(t, string(tether.TurnFailed), idle.Status)
		fail := h.next()
		require.Equal(t, "failure", fail.Kind)
		require.Equal(t, "cli_exit", fail.Reason)
		require.Equal(t, 126, *fail.Evidence.Code)
		require.Equal(t, 1, h.exitCode())
	}
}

// A wrapper that reports a failed start on the start-up pipe is a sandbox
// failure whatever its exit status. See SECURITY.md, "One box loop".
func TestSpawnedSessionReadsAFailedStartFromTheStartupPipe(t *testing.T) {
	for _, status := range []string{"126", "125", "0"} {
		h := spawnedSession(t, `printf 'landlock: operation not permitted' >&"$`+tether.StartupErrorFDEnv+`"; exit `+status)
		fail := h.next()
		require.Equal(t, "failure", fail.Kind)
		require.Equal(t, "sandbox", fail.Reason)
		require.Equal(t, 1, h.exitCode())
	}
}

// A descendant that keeps the CLI's stdout open after the CLI exits does not
// hold up the exit frame. See PROTOCOL.md, "Session turn correlation, stdout
// failure termination".
func TestSpawnedSessionExitIsNotHeldByADescendantsStdout(t *testing.T) {
	h := spawnedSession(t, `sleep 60 & exit 4`)
	fail := h.next()
	require.Equal(t, "cli_exit", fail.Reason)
	require.Equal(t, 4, *fail.Evidence.Code)
	require.Equal(t, 1, h.exitCode())
}
