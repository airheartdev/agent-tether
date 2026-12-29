//go:build unix

package main

import (
	"strings"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

const (
	codexInitialized   = `{"id":1,"result":{}}`
	codexThreadStarted = `{"id":2,"result":{"thread":{"id":"thr_1"}}}`
	codexTurnStarted   = `{"id":3,"result":{"turn":{"id":"turn_1"}}}`
)

// codexSession is a session loop with the real Codex driver, started with a
// first turn. The handshake answers are not given yet.
func codexSession(t *testing.T) (*sessionHarness, *sessionLoop) {
	t.Helper()
	h, loop := preparedSession(t, make(chan cliStdoutLine, 16))
	drv := newCodexSessionDriver("gpt-5.4", false, "/tmp", turnQueueLimits{items: 16, bytes: 1 << 20})
	require.NoError(t, drv.Start([]string{"hello"}))
	loop.driver = drv
	return h, loop
}

func (h *sessionHarness) failStdin(loop *sessionLoop) {
	h.t.Helper()
	h.sink.mu.Lock()
	h.sink.failAt = 1
	h.sink.mu.Unlock()
	require.NoError(h.t, loop.stdin.Enqueue(cliFrame{raw: []byte("x\n")}))
	awaitStdinFailureTaken(h.t, loop.stdin)
}

// Reading the CLI's output never depends on writing to the CLI. Codex has
// closed its stdin, its last lines each make the driver ask for a write, and
// the outcome comes after them. The host is told of it, with only the messages
// the turn had, and then of the exit. See PROTOCOL.md, "Distinguished CLI turn
// completion outcomes (`turn_idle.status`)" and "G9 terminal evidence on
// failures".
func TestTurnOutcomeSurvivesAFailedStdin(t *testing.T) {
	failed := string(codexTurnCompleted("turn_1", "failed"))
	steer := func(id string) string { return `{"kind":"message","id":` + id + `,"parts":["steer"]}` }
	for name, tc := range map[string]struct {
		before []string // answered while stdin works
		host   []string
		after  []string // read once stdin has failed
		want   []tether.TurnStatus
	}{
		"queued steers": {
			before: []string{codexInitialized, codexThreadStarted},
			host:   []string{steer("1"), steer("2")},
			after:  []string{codexTurnStarted, failed},
			want:   []tether.TurnStatus{tether.TurnFailed},
		},
		"next queued turn": {
			before: []string{codexInitialized, codexThreadStarted, codexTurnStarted},
			host:   []string{steer("1")},
			after:  []string{failed, `{"id":4,"error":{"code":-32600,"message":"no active turn"}}`},
			want:   []tether.TurnStatus{tether.TurnFailed},
		},
		"next queued turn after an early completion": {
			before: []string{codexInitialized, codexThreadStarted},
			host:   []string{steer("1")},
			after:  []string{failed, codexTurnStarted},
			want:   []tether.TurnStatus{tether.TurnFailed},
		},
		"handshake": {
			after: []string{codexInitialized, codexThreadStarted, codexTurnStarted, failed},
			want:  []tether.TurnStatus{tether.TurnFailed},
		},
	} {
		// The last lines come before the exit while the loop serves, or with
		// it, so that the drain at the end of the session reads them.
		for _, drained := range []bool{false, true} {
			t.Run(strings.ReplaceAll(name, " ", "_")+map[bool]string{false: "/serving", true: "/drained"}[drained], func(t *testing.T) {
				h, loop := codexSession(t)
				h.start(loop.run)
				h.says(tc.before...)
				for _, frame := range tc.host {
					h.host(frame)
				}
				h.sync(3)
				h.failStdin(loop)
				if drained {
					h.exited <- killedBy(syscall.SIGSEGV)
				}
				for _, l := range tc.after {
					h.stdout <- cliStdoutLine{raw: []byte(l)}
				}
				if !drained {
					h.exited <- killedBy(syscall.SIGSEGV)
				}
				for _, want := range tc.want {
					idle := h.next()
					require.Equal(t, "turn_idle", idle.Kind)
					require.Equal(t, string(want), idle.Status)
					require.Zero(t, *idle.LastMessageID, "the turn is not known to have had the steers")
				}
				fail := h.next()
				require.Equal(t, "failure", fail.Kind)
				require.Equal(t, "cli_exit", fail.Reason, "a failed write must not replace the exit evidence")
				require.Equal(t, int(syscall.SIGSEGV), *fail.Evidence.Signal)
				require.Equal(t, 1, h.exitCode())
			})
		}
	}
}

// The Claude driver has the same separation: a buffered message that a turn
// boundary releases to a failed stdin does not end the reading, and no report
// names it. See PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)".
func TestClaudeOutcomesSurviveAFailedStdin(t *testing.T) {
	h, loop := preparedSession(t, make(chan cliStdoutLine, 16))
	loop.driver = &claudeSessionDriver{}
	h.start(loop.run)
	h.host(`{"kind":"message","id":1,"parts":["next"],"clean_turn_boundary":true}`)
	h.sync(1)
	h.failStdin(loop)
	h.stdout <- cliStdoutLine{raw: []byte(claudeInterrupted)}
	h.stdout <- cliStdoutLine{raw: []byte(claudeFailed)}
	h.exited <- exitStatus(1)
	for _, want := range []tether.TurnStatus{tether.TurnInterrupted, tether.TurnFailed} {
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind)
		require.Equal(t, string(want), idle.Status)
		require.Zero(t, *idle.LastMessageID, "message 1 never reached the CLI")
	}
	require.Equal(t, "cli_exit", h.next().Reason)
}

// A session whose stdin failed and whose CLI lives on ends as a protocol
// failure, after what the CLI still said about its turns.
func TestFailedStdinOfALiveCLIReportsItsTurnsFirst(t *testing.T) {
	h, loop := codexSession(t)
	h.start(loop.run)
	h.says(codexInitialized, codexThreadStarted)
	h.host(`{"kind":"message","id":1,"parts":["steer"]}`)
	h.sync(3)
	h.failStdin(loop)
	h.stdout <- cliStdoutLine{raw: []byte(codexTurnStarted)}
	h.stdout <- cliStdoutLine{raw: codexTurnCompleted("turn_1", "interrupted")}
	idle := h.next()
	require.Equal(t, "turn_idle", idle.Kind)
	require.Equal(t, string(tether.TurnInterrupted), idle.Status)
	require.Equal(t, "protocol", h.next().Reason)
	require.Contains(t, h.sentSignals(), syscall.SIGKILL)
}

// Once the session has ended nothing is written to the CLI, although the last
// lines complete the handshake and would start the next turn, and a line the
// driver rejects does not hide the outcome after it.
func TestNothingIsWrittenToTheCLIAfterTheSessionEnds(t *testing.T) {
	h, loop := codexSession(t)
	h.start(loop.run)
	h.sync(1)
	require.Eventually(t, func() bool { return strings.Contains(h.sink.String(), `"initialize"`) }, 5*time.Second, time.Millisecond)
	sent := h.sink.String()
	h.host(`{`)
	h.awaitStdinClosed()
	for _, l := range []string{codexInitialized, codexThreadStarted, codexTurnStarted, `{"method":"turn/completed","params":[]}`} {
		h.stdout <- cliStdoutLine{raw: []byte(l)}
	}
	h.stdout <- cliStdoutLine{raw: codexTurnCompleted("turn_1", "failed")}
	idle := h.next()
	require.Equal(t, "turn_idle", idle.Kind)
	require.Equal(t, string(tether.TurnFailed), idle.Status)
	require.Equal(t, "protocol", h.next().Reason)
	require.Equal(t, sent, h.sink.String())
}

// A report names only a message that was sent. The steer overtakes a buffered
// message and is rejected, so the turn had neither. See PROTOCOL.md, "Session
// turn correlation, stdout failure termination, monotonic idle IDs".
func TestTurnReportNamesOnlyMessagesThatWereSent(t *testing.T) {
	h, loop := codexSession(t)
	h.start(loop.run)
	h.says(codexInitialized, codexThreadStarted, codexTurnStarted)
	h.host(`{"kind":"message","id":1,"parts":["later"],"clean_turn_boundary":true}`)
	h.host(`{"kind":"message","id":2,"parts":["steer"]}`)
	h.sync(3)
	h.stdout <- cliStdoutLine{raw: codexTurnCompleted("turn_1", "failed")}
	h.stdout <- cliStdoutLine{raw: []byte(`{"id":4,"error":{"code":-32600,"message":"no active turn"}}`)}
	idle := h.next()
	require.Equal(t, "turn_idle", idle.Kind)
	require.Zero(t, *idle.LastMessageID)
}
