//go:build unix

package main

import (
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

const (
	claudeFailed      = `{"type":"result","subtype":"error_during_execution","is_error":true}`
	claudeCompleted   = `{"type":"result","subtype":"success","is_error":false}`
	claudeInterrupted = `{"type":"result","subtype":"interrupted","is_error":false}`
)

// claudeSession is a session loop with the real Claude driver, one request
// open and messages 1 and 2 sent, so that turn outcomes wait to be reported.
func claudeSession(t *testing.T) (*sessionHarness, <-chan response) {
	t.Helper()
	h, loop := preparedSession(t, make(chan cliStdoutLine, 128))
	loop.driver = &claudeSessionDriver{}
	h.start(loop.run)
	open := h.request("infer")
	require.Equal(t, "infer", h.next().Kind)
	h.host(`{"kind":"message","id":1,"parts":["one"]}`)
	h.host(`{"kind":"message","id":2,"parts":["two"]}`)
	h.sync(1)
	awaitWritten(loop.stdin)
	return h, open
}

// sync returns once the loop has handled the frames sent before it.
func (h *sessionHarness) sync(id int) {
	h.t.Helper()
	h.host(`{"kind":"heartbeat","id":` + string(rune('0'+id)) + `}`)
	require.Equal(h.t, "ack", h.next().Kind)
}

func (h *sessionHarness) says(lines ...string) {
	h.t.Helper()
	for _, l := range lines {
		h.stdout <- cliStdoutLine{raw: []byte(l)}
	}
	require.Eventually(h.t, func() bool { return len(h.stdout) == 0 }, 5*time.Second, time.Millisecond)
	h.sync(2)
}

// Turns that end while a request is still open wait for it to settle. Each
// failed or interrupted one is then reported on its own and in order, however
// many ended meanwhile and however they ended. See PROTOCOL.md, "Distinguished
// CLI turn completion outcomes (`turn_idle.status`)".
func TestTurnsThatEndWhileARequestIsOpenAreAllReported(t *testing.T) {
	for name, tc := range map[string]struct {
		lines []string
		want  []tether.TurnStatus
	}{
		"failed_then_completed":      {[]string{claudeFailed, claudeCompleted}, []tether.TurnStatus{tether.TurnFailed, tether.TurnCompleted}},
		"failed_then_failed":         {[]string{claudeFailed, claudeFailed}, []tether.TurnStatus{tether.TurnFailed, tether.TurnFailed}},
		"interrupted_then_completed": {[]string{claudeInterrupted, claudeCompleted}, []tether.TurnStatus{tether.TurnInterrupted, tether.TurnCompleted}},
		"interrupted_then_failed":    {[]string{claudeInterrupted, claudeFailed}, []tether.TurnStatus{tether.TurnInterrupted, tether.TurnFailed}},
		// The report of a later turn covers a completed one.
		"completed_then_failed":    {[]string{claudeCompleted, claudeFailed}, []tether.TurnStatus{tether.TurnFailed}},
		"completed_then_completed": {[]string{claudeCompleted, claudeCompleted}, []tether.TurnStatus{tether.TurnCompleted}},
	} {
		t.Run(name, func(t *testing.T) {
			h, open := claudeSession(t)
			h.says(tc.lines...)
			h.host(`{"kind":"reply","id":1,"body":"{}"}`)
			<-open
			for _, want := range tc.want {
				idle := h.next()
				require.Equal(t, "turn_idle", idle.Kind)
				require.Equal(t, string(want), idle.Status)
				require.Equal(t, 2, *idle.LastMessageID)
			}
			h.sync(3)
		})
	}
}

// A session that ends while outcomes are queued reports each of them, in
// order, before its terminal frame, the completed ones too: no later report
// will cover them. See PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)".
func TestSessionEndReportsEveryQueuedOutcome(t *testing.T) {
	h, _ := claudeSession(t)
	h.says(claudeFailed, claudeCompleted, claudeInterrupted, claudeCompleted, claudeFailed)
	h.exited <- exitStatus(1)
	for _, want := range []tether.TurnStatus{tether.TurnFailed, tether.TurnCompleted, tether.TurnInterrupted, tether.TurnCompleted, tether.TurnFailed} {
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind)
		require.Equal(t, string(want), idle.Status)
	}
	require.Equal(t, "cli_exit", h.next().Reason)
}

// The queue is bounded. One outcome too many ends the session, and every
// outcome, the one that did not fit included, is still reported.
func TestUnreportedOutcomesAreBoundedAndNeverDropped(t *testing.T) {
	s := newSessionTurnStateWithLimits(true, 2, 1<<20)
	for range 2 {
		_, err := s.OnTurnStep(turnEnded(tether.TurnFailed), 1)
		require.NoError(t, err)
	}
	_, err := s.OnTurnStep(turnEnded(tether.TurnInterrupted), 1)
	require.ErrorIs(t, err, errTurnOutcomeQueueFull)
	require.Equal(t, []turnReport{{status: tether.TurnFailed}, {status: tether.TurnFailed}, {status: tether.TurnInterrupted}}, s.TakeAll())

	h, _ := claudeSession(t)
	for range defaultTurnQueueItems + 1 {
		h.stdout <- cliStdoutLine{raw: []byte(claudeFailed)}
	}
	for range defaultTurnQueueItems + 1 {
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind)
		require.Equal(t, string(tether.TurnFailed), idle.Status)
	}
	require.Equal(t, "protocol", h.next().Reason)
	require.Equal(t, 1, h.exitCode())
}

// Completed turns that each start the next buffered message do not fill the
// queue, because the report that follows covers them all.
func TestCompletedTurnsDoNotFillTheOutcomeQueue(t *testing.T) {
	s := newTurnStateProbe(true, 2, 1<<20)
	for id := 1; id <= 10; id++ {
		_, err := s.OnHostMessage(tether.Response{Kind: "message", ID: id, Parts: []string{"m"}, CleanTurnBoundary: true}, 0)
		require.NoError(t, err)
		next, idle, _ := s.OnCLITurnCompleted(0)
		require.Equal(t, id, next.ID)
		require.False(t, idle)
	}
	_, idle, lastID := s.OnCLITurnCompleted(0)
	require.True(t, idle)
	require.Equal(t, 10, lastID)
}

// The real Codex driver uses the same queue. A turn that failed while a steer
// was unanswered is reported when the session ends, below the message it is
// not known to have had, and once.
func TestCodexOutcomesWaitInTheSameQueue(t *testing.T) {
	h, loop := preparedSession(t, make(chan cliStdoutLine, 16))
	drv := newCodexSessionDriver("gpt-5.4", false, "/tmp", turnQueueLimits{items: 16, bytes: 1 << 20})
	require.NoError(t, drv.Start([]string{"hello"}))
	loop.driver = drv
	h.start(loop.run)
	h.says(`{"id":1,"result":{}}`, `{"id":2,"result":{"thread":{"id":"thr_1"}}}`, `{"id":3,"result":{"turn":{"id":"turn_1"}}}`)
	h.host(`{"kind":"message","id":1,"parts":["accepted"]}`)
	h.host(`{"kind":"message","id":2,"parts":["unanswered"]}`)
	h.sync(3)
	awaitWritten(loop.stdin)
	h.says(string(codexTurnCompleted("turn_1", "failed")), `{"id":4,"result":{}}`)
	h.exited <- exitStatus(1)
	idle := h.next()
	require.Equal(t, "turn_idle", idle.Kind)
	require.Equal(t, string(tether.TurnFailed), idle.Status)
	require.Equal(t, 1, *idle.LastMessageID)
	require.Equal(t, "cli_exit", h.next().Reason)
}

// PROTOCOL.md, "Session-mode protocol clarifications": a report names only messages
// that were sent to the CLI. A message can turn out to be lost after the turn
// it was counted for ended and while the outcome is held.
func TestAHeldOutcomeDoesNotNameAMessageThatWasLostLater(t *testing.T) {
	s := newSessionTurnStateWithLimits(true, 8, 1<<20)
	lost := 0
	s.firstUnwritten = func() int { return lost }
	s.Delivered(1)
	s.Delivered(2)
	b, err := s.OnTurnStep(turnEnded(tether.TurnFailed), 1)
	require.NoError(t, err)
	require.Empty(t, b.reports)
	lost = 2
	require.Equal(t, []turnReport{{lastID: 1, status: tether.TurnFailed}}, s.OnRequestFinished(0).reports)
}

// PROTOCOL.md, "Bounded message and notification queues": the ids the runner
// keeps do not grow with the length of the session.
func TestDeliveredIDsStayBounded(t *testing.T) {
	s := newSessionTurnStateWithLimits(true, 8, 1<<20)
	for id := 1; id <= 1000; id++ {
		s.Delivered(id)
		s.Delivered(id)
	}
	require.Equal(t, []idRange{{1, 1000}}, s.delivered)
	s.Delivered(1003)
	s.Delivered(1002)
	require.Equal(t, []idRange{{1, 1000}, {1002, 1003}}, s.delivered)
	require.Equal(t, 1000, s.deliveredBelow(1002))
	require.Equal(t, 1000, s.deliveredBelow(1003), "1001 was not sent")
	require.Equal(t, 1000, s.deliveredBelow(0), "1001 was not sent")
	require.Equal(t, 41, s.deliveredBelow(42))
	s.Delivered(1001)
	require.Equal(t, []idRange{{1, 1003}}, s.delivered)
	require.Equal(t, 1003, s.deliveredBelow(0))
}
