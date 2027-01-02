package main

import (
	"fmt"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// startedCodexDriver returns a Codex driver whose thread is open and whose
// first turn/start request (RPC id 3) is still unanswered.
func startedCodexDriver(t *testing.T) *drivenCodex {
	t.Helper()
	w := newCLIWriter(&bufWriteCloser{}, 16, 1<<20)
	t.Cleanup(w.Close)
	drv := newDrivenCodex("gpt-5.4", false, "/tmp", w)
	require.NoError(t, drv.Start([]string{"hello"}))
	_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
	require.NoError(t, err)
	_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_1"}}}`))
	require.NoError(t, err)
	return drv
}

func codexTurnCompleted(turnID, status string) []byte {
	return []byte(fmt.Sprintf(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":%q,"status":%q}}}`, turnID, status))
}

var unsuccessfulCodexOutcomes = []struct {
	status string
	want   tether.TurnStatus
}{
	{"failed", tether.TurnFailed},
	{"interrupted", tether.TurnInterrupted},
}

// A failed or interrupted Codex turn is reported even when a rejected steer
// makes the driver start a fallback turn, and the fallback turn's own outcome
// follows it. See PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)" and docs/session-internals.md, "Turn completion outcome reporting".
func TestCodexFallbackTurnKeepsUnsuccessfulOutcomeOfRejectedSteerTurn(t *testing.T) {
	for _, tc := range unsuccessfulCodexOutcomes {
		t.Run(tc.status, func(t *testing.T) {
			drv := startedCodexDriver(t)
			_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
			require.NoError(t, err)
			require.NoError(t, drv.SendMessage(7, []string{"steer"}, false))

			ev, err := drv.HandleStdoutLine(codexTurnCompleted("turn_1", tc.status))
			require.NoError(t, err)
			require.Equal(t, turnStep{outcome: tc.want, follows: notKnownYet, nextMsgID: 7}, ev, "the outcome is handed over at once and waits for the steer to resolve")

			// The steer (RPC id 4) is rejected, so a fallback turn starts.
			ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"error":{"code":-32600,"message":"no active turn"}}`))
			require.NoError(t, err)
			require.Equal(t, turnStep{follows: followedByTurn, nextMsgID: 7}, ev, "the session is still in a turn")
			require.True(t, drv.turnStarting)

			// The fallback turn (RPC id 5) succeeds and reports only itself.
			_, err = drv.HandleStdoutLine([]byte(`{"id":5,"result":{"turn":{"id":"turn_2"}}}`))
			require.NoError(t, err)
			ev, err = drv.HandleStdoutLine(codexTurnCompleted("turn_2", "completed"))
			require.NoError(t, err)
			require.Equal(t, turnEnded(tether.TurnCompleted), ev)
		})
	}
}

// A turn/completed that arrives before its turn/start response, with steers
// still queued, starts the next turn from the queue. An unsuccessful outcome
// of the early turn is still reported. See PROTOCOL.md, "Distinguished CLI
// turn completion outcomes (`turn_idle.status`)".
func TestCodexQueuedSteerTurnKeepsUnsuccessfulOutcomeOfEarlyCompletedTurn(t *testing.T) {
	for _, tc := range unsuccessfulCodexOutcomes {
		t.Run(tc.status, func(t *testing.T) {
			drv := startedCodexDriver(t)
			require.NoError(t, drv.SendMessage(4, []string{"queued one"}, false))
			require.NoError(t, drv.SendMessage(5, []string{"queued two"}, false))

			ev, err := drv.HandleStdoutLine(codexTurnCompleted("turn_fast", tc.status))
			require.NoError(t, err)
			require.Equal(t, turnStep{}, ev)

			ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_fast"}}}`))
			require.NoError(t, err)
			require.Equal(t, turnStep{outcome: tc.want, follows: followedByTurn, nextMsgID: 4}, ev, "the early turn's unsuccessful outcome must not be lost")
			require.True(t, drv.turnStarting, "the first queued steer starts the next turn")
		})
	}

	// A completed early turn is handed over too; the turn state decides that
	// it needs no report of its own while the session goes on.
	drv := startedCodexDriver(t)
	require.NoError(t, drv.SendMessage(4, []string{"queued"}, false))
	_, err := drv.HandleStdoutLine(codexTurnCompleted("turn_fast", "completed"))
	require.NoError(t, err)
	step, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_fast"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: followedByTurn, nextMsgID: 4}, step)
}

// The report of a turn that a fallback turn follows covers only the messages
// that turn had: it stays below the message that starts the fallback turn and
// never moves back. See PROTOCOL.md, "Distinguished CLI turn completion
// outcomes (`turn_idle.status`)".
func TestSupersededTurnReportStaysBelowTheFallbackMessage(t *testing.T) {
	s := newTurnStateProbe(true, 4, 1<<20)
	for id := 1; id <= 3; id++ {
		_, err := s.OnHostMessage(tether.Response{Kind: "message", ID: id, Parts: []string{"steer"}}, 0)
		require.NoError(t, err)
	}
	superseded := func(nextID int) int {
		b, err := s.OnTurnStep(turnStep{outcome: tether.TurnFailed, follows: followedByTurn, nextMsgID: nextID}, 0)
		require.NoError(t, err)
		require.Nil(t, b.next)
		require.Len(t, b.reports, 1, "an unsuccessful turn is reported at once")
		require.Equal(t, tether.TurnFailed, b.reports[0].status)
		return b.reports[0].lastID
	}
	require.Equal(t, 1, superseded(2), "message 2 starts the fallback turn")
	require.True(t, s.turnActive, "the fallback turn keeps the session in a turn")
	require.Equal(t, 2, superseded(3))
	require.Equal(t, 2, superseded(1), "a report id never regresses")
	require.Equal(t, 3, superseded(0), "a fallback message without an id bounds nothing")

	next, idle, lastID, status := s.OnCLITurnCompletedWithStatus(0, tether.TurnCompleted)
	require.Nil(t, next)
	require.True(t, idle)
	require.Equal(t, 3, lastID)
	require.Equal(t, tether.TurnCompleted, status)
}

// fmtID fills a JSON-RPC answer template with its request id.
func fmtID(template string, id int) string { return fmt.Sprintf(template, id) }
