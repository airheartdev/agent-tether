package main

import (
	"encoding/json"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestCleanTurnBoundaryNotReleasedBetweenModelReplyAndToolCall(t *testing.T) {
	// Initial prompt starts Turn 1 (turnActive = true).
	st := newSessionTurnState(true)

	// Model reply arrives and pending HTTP requests drop to 0, BEFORE the CLI
	// sends its tool call or emits turn completion.
	del, idle, _ := st.OnRequestFinished(0)
	require.Nil(t, del)
	require.False(t, idle)

	// A CleanTurnBoundary message arrives while pending == 0, still mid-turn!
	m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"boundary-1"}, CleanTurnBoundary: true}
	immediate, err := st.OnHostMessage(m1, 0)
	require.NoError(t, err)
	require.Empty(t, immediate, "boundary message must stay buffered while turn is active even with zero pending requests")

	// Tool call finishes and pending drops to 0 again; STILL mid-turn!
	del, idle, _ = st.OnRequestFinished(0)
	require.Nil(t, del, "zero pending requests must not release buffered boundary message")
	require.False(t, idle)

	// A second CleanTurnBoundary message arrives; also buffered in FIFO order.
	m2 := tether.Response{Kind: "message", ID: 2, Parts: []string{"boundary-2"}, CleanTurnBoundary: true}
	immediate, err = st.OnHostMessage(m2, 0)
	require.NoError(t, err)
	require.Empty(t, immediate)

	// CLI confirms Turn 1 completion -> releases ONLY m1 and starts Turn 2.
	del, idle, lastID := st.OnCLITurnCompleted(0)
	require.NotNil(t, del)
	require.Equal(t, 1, del.ID)
	require.False(t, idle)
	require.Equal(t, 1, lastID)

	// Mid-Turn-2 zero pending requests must still NOT release m2.
	del, idle, _ = st.OnRequestFinished(0)
	require.Nil(t, del)
	require.False(t, idle)

	// CLI confirms Turn 2 completion -> releases m2 and starts Turn 3.
	del, idle, lastID = st.OnCLITurnCompleted(0)
	require.NotNil(t, del)
	require.Equal(t, 2, del.ID)
	require.False(t, idle)
	require.Equal(t, 2, lastID)

	// CLI confirms Turn 3 completion with empty buffer -> emits turn_idle with lastMsgID=2.
	del, idle, lastID = st.OnCLITurnCompleted(0)
	require.Nil(t, del)
	require.True(t, idle)
	require.Equal(t, 2, lastID)

	// Now that the CLI is confirmed idle, a new CleanTurnBoundary message delivers immediately.
	m3 := tether.Response{Kind: "message", ID: 3, Parts: []string{"boundary-3"}, CleanTurnBoundary: true}
	immediate, err = st.OnHostMessage(m3, 0)
	require.NoError(t, err)
	require.Len(t, immediate, 1)
	require.Equal(t, 3, immediate[0].ID)
}

func TestCleanTurnBoundaryWaitsForInFlightRequestsAfterCLITurnCompletion(t *testing.T) {
	st := newSessionTurnState(true)
	m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"after-subagent"}, CleanTurnBoundary: true}
	immediate, err := st.OnHostMessage(m1, 1)
	require.NoError(t, err)
	require.Empty(t, immediate)

	// Main CLI turn completes while a background subagent request is still pending.
	del, idle, _ := st.OnCLITurnCompleted(1)
	require.Nil(t, del)
	require.False(t, idle)

	// Once that last pending request completes, the confirmed boundary releases m1.
	del, idle, lastID := st.OnRequestFinished(0)
	require.NotNil(t, del)
	require.Equal(t, 1, del.ID)
	require.False(t, idle)
	require.Equal(t, 1, lastID)
}

func TestSessionTurnStateBoundsBufferedCountAndBytes(t *testing.T) {
	t.Run("count_bound", func(t *testing.T) {
		st := newTurnStateProbe(true, 2, 1<<20)
		m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"a"}, CleanTurnBoundary: true}
		m2 := tether.Response{Kind: "message", ID: 2, Parts: []string{"b"}, CleanTurnBoundary: true}
		m3 := tether.Response{Kind: "message", ID: 3, Parts: []string{"c"}, CleanTurnBoundary: true}

		_, err := st.OnHostMessage(m1, 0)
		require.NoError(t, err)
		_, err = st.OnHostMessage(m2, 0)
		require.NoError(t, err)
		_, err = st.OnHostMessage(m3, 0)
		require.ErrorIs(t, err, errMessageQueueFull)

		// Completing the turn releases m1, freeing capacity for m3.
		next, idle, _ := st.OnCLITurnCompleted(0)
		require.False(t, idle)
		require.NotNil(t, next)
		require.Equal(t, 1, next.ID)

		_, err = st.OnHostMessage(m3, 0)
		require.NoError(t, err)
	})

	t.Run("byte_bound", func(t *testing.T) {
		st := newTurnStateProbe(true, 10, 200)
		m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{string(make([]byte, 120))}, CleanTurnBoundary: true}
		m2 := tether.Response{Kind: "message", ID: 2, Parts: []string{string(make([]byte, 120))}, CleanTurnBoundary: true}

		_, err := st.OnHostMessage(m1, 0)
		require.NoError(t, err)
		_, err = st.OnHostMessage(m2, 0)
		require.ErrorIs(t, err, errMessageQueueFull)
	})
}

func TestCleanTurnBoundaryBufferedWhileIdleWithPendingRequestReleasesWhenRequestFinishes(t *testing.T) {
	st := newSessionTurnState(false)

	// Session is idle (turnActive=false) but a background/auxiliary request is in flight.
	m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"clean-1"}, CleanTurnBoundary: true}
	m2 := tether.Response{Kind: "message", ID: 2, Parts: []string{"clean-2"}, CleanTurnBoundary: true}

	immediate, err := st.OnHostMessage(m1, 2)
	require.NoError(t, err)
	require.Empty(t, immediate)

	immediate, err = st.OnHostMessage(m2, 2)
	require.NoError(t, err)
	require.Empty(t, immediate)

	// One request finishes, one still pending -> stay buffered.
	del, idle, _ := st.OnRequestFinished(1)
	require.Nil(t, del)
	require.False(t, idle)

	// Last pending request finishes -> deferred boundary releases m1 and starts a turn.
	del, idle, lastID := st.OnRequestFinished(0)
	require.NotNil(t, del)
	require.Equal(t, 1, del.ID)
	require.False(t, idle)
	require.Equal(t, 1, lastID)

	// m2 remains buffered until m1's turn completes.
	del, idle, _ = st.OnRequestFinished(0)
	require.Nil(t, del)
	require.False(t, idle)

	del, idle, lastID = st.OnCLITurnCompleted(0)
	require.NotNil(t, del)
	require.Equal(t, 2, del.ID)
	require.False(t, idle)
	require.Equal(t, 2, lastID)
}

func TestSessionTurnStateDeliveredHighWaterMarkNeverRegresses(t *testing.T) {
	st := newSessionTurnState(true)

	// m1 (ID 1) is buffered at the clean turn boundary.
	m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"clean-1"}, CleanTurnBoundary: true}
	immediate, err := st.OnHostMessage(m1, 0)
	require.NoError(t, err)
	require.Empty(t, immediate)

	// m2 (ID 2) is immediate and overtakes m1.
	m2 := tether.Response{Kind: "message", ID: 2, Parts: []string{"steer-2"}, CleanTurnBoundary: false}
	immediate, err = st.OnHostMessage(m2, 0)
	require.NoError(t, err)
	require.Len(t, immediate, 1)
	require.Equal(t, 2, immediate[0].ID)

	// Completing the current turn releases m1 (ID 1), but the delivered high-water
	// mark must stay at 2 rather than regressing to 1.
	del, idle, lastID := st.OnCLITurnCompleted(0)
	require.NotNil(t, del)
	require.Equal(t, 1, del.ID)
	require.False(t, idle)
	require.Equal(t, 2, lastID)

	// Completing m1's turn emits turn_idle with LastMessageID=2.
	del, idle, lastID = st.OnCLITurnCompleted(0)
	require.Nil(t, del)
	require.True(t, idle)
	require.Equal(t, 2, lastID)
}

func TestSessionTurnStatePreservesFailedAndInterruptedStatusAcrossBoundaries(t *testing.T) {
	t.Run("immediate_idle_reports_failed_and_interrupted", func(t *testing.T) {
		for _, want := range []tether.TurnStatus{tether.TurnFailed, tether.TurnInterrupted} {
			st := newSessionTurnState(false)
			m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"go"}, CleanTurnBoundary: true}
			imm, err := st.OnHostMessage(m1, 0)
			require.NoError(t, err)
			require.Len(t, imm, 1)

			del, idle, lastID, status := st.OnCLITurnCompletedWithStatus(0, want)
			require.Nil(t, del)
			require.True(t, idle)
			require.Equal(t, 1, lastID)
			require.Equal(t, want, status)
		}
	})

	t.Run("deferred_pending_request_preserves_unsuccessful_status", func(t *testing.T) {
		st := newSessionTurnState(false)
		m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"go"}, CleanTurnBoundary: true}
		_, err := st.OnHostMessage(m1, 0)
		require.NoError(t, err)

		del, idle, _, status := st.OnCLITurnCompletedWithStatus(1, tether.TurnFailed)
		require.Nil(t, del)
		require.False(t, idle)
		require.Empty(t, status)

		del, idle, lastID, status := st.OnRequestFinishedWithStatus(0)
		require.Nil(t, del)
		require.True(t, idle)
		require.Equal(t, 1, lastID)
		require.Equal(t, tether.TurnFailed, status)
	})

	t.Run("buffered_clean_boundary_emits_failed_status_before_releasing_next_turn", func(t *testing.T) {
		st := newSessionTurnState(false)
		m1 := tether.Response{Kind: "message", ID: 1, Parts: []string{"turn-1"}, CleanTurnBoundary: true}
		imm, err := st.OnHostMessage(m1, 0)
		require.NoError(t, err)
		require.Len(t, imm, 1)

		m2 := tether.Response{Kind: "message", ID: 2, Parts: []string{"turn-2"}, CleanTurnBoundary: true}
		imm, err = st.OnHostMessage(m2, 0)
		require.NoError(t, err)
		require.Empty(t, imm)

		// Turn 1 fails: runner must report TurnFailed for last_message_id=1 AND still release m2.
		del, idle, lastID, status := st.OnCLITurnCompletedWithStatus(0, tether.TurnFailed)
		require.True(t, idle)
		require.Equal(t, 1, lastID)
		require.Equal(t, tether.TurnFailed, status)
		require.NotNil(t, del)
		require.Equal(t, 2, del.ID)

		// Turn 2 completes cleanly -> reports TurnCompleted for last_message_id=2.
		del, idle, lastID, status = st.OnCLITurnCompletedWithStatus(0, tether.TurnCompleted)
		require.Nil(t, del)
		require.True(t, idle)
		require.Equal(t, 2, lastID)
		require.Equal(t, tether.TurnCompleted, status)
	})

	t.Run("turn_idle_event_distinguishes_readiness_from_completed_turn", func(t *testing.T) {
		for _, status := range []tether.TurnStatus{
			tether.TurnReady,
			tether.TurnCompleted,
			tether.TurnFailed,
			tether.TurnInterrupted,
		} {
			ev := makeTurnIdleEvent(0, status)
			raw, err := json.Marshal(ev)
			require.NoError(t, err)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(raw, &fields))
			require.Equal(t, map[string]any{
				"kind":            "turn_idle",
				"last_message_id": float64(0),
				"active":          float64(0),
				"status":          string(status),
			}, fields)
		}
	})
}

// A failed turn reports turn_idle before the next buffered clean-boundary
// message starts. A steer that overtook that buffered message must not make
// the report claim the buffered message was already delivered.
func TestSessionTurnStateFailedIdleNeverCoversUndeliveredBufferedMessage(t *testing.T) {
	st := newTurnStateProbe(true, defaultTurnQueueItems, 1<<20)
	ready, err := st.OnHostMessage(tether.Response{ID: 1, Parts: []string{"clean"}, CleanTurnBoundary: true}, 0)
	require.NoError(t, err)
	require.Empty(t, ready)
	ready, err = st.OnHostMessage(tether.Response{ID: 2, Parts: []string{"steer"}}, 0)
	require.NoError(t, err)
	require.Len(t, ready, 1)

	next, idle, lastID, status := st.OnCLITurnCompletedWithStatus(0, tether.TurnFailed)
	require.NotNil(t, next)
	require.Equal(t, 1, next.ID)
	require.True(t, idle)
	require.Equal(t, tether.TurnFailed, status)
	require.Less(t, lastID, next.ID, "the failed idle must not cover the message that is only now starting")

	// The same holds when the boundary waits for an in-flight request.
	st = newTurnStateProbe(true, defaultTurnQueueItems, 1<<20)
	_, _ = st.OnHostMessage(tether.Response{ID: 1, Parts: []string{"clean"}, CleanTurnBoundary: true}, 1)
	_, _ = st.OnHostMessage(tether.Response{ID: 2, Parts: []string{"steer"}}, 1)
	_, idle, _, _ = st.OnCLITurnCompletedWithStatus(1, tether.TurnInterrupted)
	require.False(t, idle)
	next, idle, lastID, status = st.OnRequestFinishedWithStatus(0)
	require.NotNil(t, next)
	require.True(t, idle)
	require.Equal(t, tether.TurnInterrupted, status)
	require.Less(t, lastID, next.ID)

	// Later reports never regress: the next clean idle covers every message.
	next, idle, lastID, _ = st.OnCLITurnCompletedWithStatus(0, tether.TurnCompleted)
	require.Nil(t, next)
	require.True(t, idle)
	require.Equal(t, 2, lastID)
}

// B1: a failed or interrupted turn is always reported. When its report is
// waiting on a reply delivery and a host message starts the next turn first,
// the outcome is handed to the loop to report ahead of that message, with the
// last message the failed turn had seen. See PROTOCOL.md, session mode.
func TestOvertakenUnsuccessfulTurnOutcomeIsStillReported(t *testing.T) {
	for _, status := range []tether.TurnStatus{tether.TurnFailed, tether.TurnInterrupted} {
		s := newTurnStateProbe(false, 4, 1<<20)
		_, err := s.OnHostMessage(tether.Response{Kind: "message", ID: 1, Parts: []string{"go"}}, 0)
		require.NoError(t, err)
		require.Empty(t, s.overtaken)

		// The turn ends unsuccessfully while one reply delivery is unsettled.
		next, idle, _, _ := s.OnCLITurnCompletedWithStatus(1, status)
		require.Nil(t, next)
		require.False(t, idle)

		// A steer arrives before the delivery settles.
		ready, err := s.OnHostMessage(tether.Response{Kind: "message", ID: 2, Parts: []string{"steer"}}, 1)
		require.NoError(t, err)
		require.Len(t, ready, 1)
		require.Equal(t, []turnReport{{lastID: 1, status: status}}, s.overtaken)

		// The settled delivery reports nothing further for the old turn.
		next, idle, _, _ = s.OnRequestFinishedWithStatus(0)
		require.Nil(t, next)
		require.False(t, idle)
	}

	// A completed turn that a message overtakes needs no report.
	s := newTurnStateProbe(true, 4, 1<<20)
	s.OnCLITurnCompletedWithStatus(1, tether.TurnCompleted)
	_, err := s.OnHostMessage(tether.Response{Kind: "message", ID: 1, Parts: []string{"steer"}}, 1)
	require.NoError(t, err)
	require.Empty(t, s.overtaken)
}

// B1: the message id a turn report carries never moves back, whatever order
// steers, buffered boundary messages and overtaken reports arrive in. The
// host ends the session on an id that regresses.
func TestTurnReportIDsNeverRegress(t *testing.T) {
	s := newTurnStateProbe(false, 4, 1<<20)
	msg := func(id int, boundary bool) tether.Response {
		return tether.Response{Kind: "message", ID: id, Parts: []string{"m"}, CleanTurnBoundary: boundary}
	}
	_, err := s.OnHostMessage(msg(1, false), 0)
	require.NoError(t, err)
	ready, err := s.OnHostMessage(msg(2, true), 0)
	require.NoError(t, err)
	require.Empty(t, ready, "the boundary message waits for the turn to end")
	_, err = s.OnHostMessage(msg(3, false), 0)
	require.NoError(t, err)

	// The turn fails with a delivery unsettled, and a steer overtakes the report.
	s.OnCLITurnCompletedWithStatus(1, tether.TurnFailed)
	_, err = s.OnHostMessage(msg(4, false), 1)
	require.NoError(t, err)
	// Message 2 still waits for a boundary, so the report stays below it.
	require.Equal(t, []turnReport{{lastID: 1, status: tether.TurnFailed}}, s.overtaken)

	// The next turn fails too and releases the buffered boundary message.
	next, idle, second, status := s.OnCLITurnCompletedWithStatus(0, tether.TurnFailed)
	require.NotNil(t, next)
	require.Equal(t, 2, next.ID)
	require.True(t, idle)
	require.Equal(t, tether.TurnFailed, status)
	require.Equal(t, 1, second)

	// Once message 2 was delivered, the report covers everything before it.
	_, idle, third, _ := s.OnCLITurnCompletedWithStatus(0, tether.TurnCompleted)
	require.True(t, idle)
	require.Equal(t, 4, third)
}
