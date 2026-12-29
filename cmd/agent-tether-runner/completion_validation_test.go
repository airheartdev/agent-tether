package main

import (
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// A Claude result record whose outcome fields have the wrong type fails
// closed as a malformed completion instead of being skipped, while lines that
// are not result records, and subagent results, stay ignored. See
// PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)".
func TestClaudeMalformedResultRecordFailsClosed(t *testing.T) {
	drv := &claudeSessionDriver{}
	for _, line := range []string{
		`{"type":"result","subtype":"success","is_error":"false"}`,
		`{"type":"result","subtype":"success","is_error":0}`,
		`{"type":"result","subtype":"success","is_error":null}`,
		`{"type":"result","subtype":"error_during_execution","is_error":{}}`,
		`{"type":"result","subtype":7,"is_error":false}`,
		`{"type":"result","subtype":null}`,
		`{"type":"result","subtype":["success"],"is_error":true}`,
		`{"type":"result","subtype":"success","parent_tool_use_id":3}`,
		`{"type":"result","subtype":"success","parent_tool_use_id":{"id":"toolu_1"}}`,
	} {
		ev, err := drv.HandleStdoutLine([]byte(line))
		require.ErrorIs(t, err, errMalformedCompletion, line)
		require.Equal(t, turnStep{}, ev, line)
	}

	// An unknown outcome is a different failure from a malformed record.
	_, err := drv.HandleStdoutLine([]byte(`{"type":"result","subtype":"unexpected_state","is_error":false}`))
	require.ErrorIs(t, err, errUnexpectedTurnOutcome)
	require.NotErrorIs(t, err, errMalformedCompletion)

	for _, line := range []string{
		`not json`,
		`[1,2]`,
		`"result"`,
		`{"type":7,"is_error":"x"}`,
		`{"type":null,"subtype":3}`,
		`{"type":"assistant","subtype":3,"is_error":"x"}`,
		`{"type":"system","subtype":"init","is_error":"nope"}`,
		`{"type":"result","subtype":3,"is_error":"x","parent_tool_use_id":"toolu_sub_1"}`,
	} {
		ev, err := drv.HandleStdoutLine([]byte(line))
		require.NoError(t, err, line)
		require.Equal(t, turnStep{}, ev, line)
	}

	ev, err := drv.HandleStdoutLine([]byte(`{"type":"result","subtype":"success","is_error":false,"parent_tool_use_id":null}`))
	require.NoError(t, err)
	require.Equal(t, turnEnded(tether.TurnCompleted), ev)
}

// A Codex turn/completed for the session's thread whose fields have the
// wrong type fails closed, for the active turn and for a completion that
// arrives before its turn/start response. Completions that name another
// thread or turn, or none, stay ignored whatever else they carry. See
// PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)" and "Session turn correlation".
func TestCodexMalformedTurnCompletedFailsClosed(t *testing.T) {
	active := func(t *testing.T) *drivenCodex {
		drv := startedCodexDriver(t)
		_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		return drv
	}

	for _, line := range []string{
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":7}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":null}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":{"type":"failed"}}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1"}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":1,"status":"completed"}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":"turn_1"}}`,
		`{"method":"turn/completed","params":{"threadId":["thr_1"],"turn":{"id":"turn_1","status":"completed"}}}`,
		`{"method":"turn/completed","params":"thr_1"}`,
		`{"method":"turn/completed","error":"x","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":7}}}`,
	} {
		drv := active(t)
		ev, err := drv.HandleStdoutLine([]byte(line))
		require.ErrorIs(t, err, errMalformedCompletion, line)
		require.Equal(t, turnStep{}, ev, line)
		require.Equal(t, "turn_1", drv.activeTurnID, "a malformed completion must not end the turn: %s", line)
	}

	// Before the turn/start response the turn is not known, so the status
	// type is checked when the completion arrives.
	early := startedCodexDriver(t)
	_, err := early.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_fast","status":false}}}`))
	require.ErrorIs(t, err, errMalformedCompletion)

	// An unknown status is a different failure from a malformed record.
	_, err = active(t).HandleStdoutLine(codexTurnCompleted("turn_1", "inProgress"))
	require.ErrorIs(t, err, errUnexpectedTurnOutcome)
	require.NotErrorIs(t, err, errMalformedCompletion)

	drv := active(t)
	for _, line := range []string{
		`not json`,
		`{"method":7,"params":{"threadId":"thr_1","turn":{"id":"turn_1","status":7}}}`,
		`{"method":"item/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":7}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_other","turn":{"id":"turn_1","status":7}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_other","status":7}}}`,
		`{"method":"turn/completed","params":{"turn":{"id":"turn_1","status":7}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"status":7}}}`,
		`{"id":"srv-1","result":{"turn":{"id":7}}}`,
		`{"id":"srv-2","method":"item/approval","params":{}}`,
	} {
		ev, err := drv.HandleStdoutLine([]byte(line))
		require.NoError(t, err, line)
		require.Equal(t, turnStep{}, ev, line)
		require.Equal(t, "turn_1", drv.activeTurnID, line)
	}
	ev, err := drv.HandleStdoutLine(codexTurnCompleted("turn_1", "failed"))
	require.NoError(t, err)
	require.Equal(t, turnEnded(tether.TurnFailed), ev)
}

// An error answer to one of the driver's own requests is an error even when
// its error member is not the object JSON-RPC defines: a rejected steer still
// falls back to a turn of its own, and any other request still fails the
// session. See PROTOCOL.md, "Codex steer resolution at turn boundaries".
func TestCodexMalformedErrorAnswerIsStillAnError(t *testing.T) {
	drv := startedCodexDriver(t)
	_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	require.NoError(t, drv.SendMessage(2, []string{"steer"}, false))
	_, err = drv.HandleStdoutLine(codexTurnCompleted("turn_1", "completed"))
	require.NoError(t, err)

	ev, err := drv.HandleStdoutLine([]byte(`{"id":4,"error":"no active turn"}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{follows: followedByTurn, nextMsgID: 2}, ev)
	require.Empty(t, drv.inFlightSteers)
	require.True(t, drv.turnStarting, "the rejected steer starts a fallback turn")

	_, err = drv.HandleStdoutLine([]byte(`{"id":5,"error":{"code":"E_BUSY","message":["busy"]}}`))
	require.Error(t, err, "an error answer to turn/start ends the session")
}
