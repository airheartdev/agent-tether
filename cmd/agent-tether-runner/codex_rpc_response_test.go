package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An answer to one of the Codex driver's requests that has neither an error
// nor a result object is not an acknowledgement: the request stays
// outstanding, nothing advances, and the session ends with a malformed
// response. See PROTOCOL.md, "Codex steer resolution at turn boundaries" and
// "Exact-case JSON decoding, initial-lease startup continuity, and Codex
// start-RPC correlation".
func TestCodexIncompleteAnswerDoesNotConsumeItsRequest(t *testing.T) {
	for _, answer := range []string{`{"id":%d}`, `{"id":%d,"result":null}`, `{"id":%d,"result":"ok"}`, `{"id":%d,"result":[]}`} {
		t.Run("steer", func(t *testing.T) {
			drv := startedCodexDriver(t)
			_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
			require.NoError(t, err)
			require.NoError(t, drv.SendMessage(7, []string{"steer"}, false))
			_, err = drv.HandleStdoutLine(codexTurnCompleted("turn_1", "failed"))
			require.NoError(t, err)
			queued := drv.queuedBytes

			ev, err := drv.HandleStdoutLine([]byte(fmtID(answer, 4)))
			require.ErrorIs(t, err, errMalformedRPCResponse)
			require.Equal(t, turnStep{}, ev)
			require.Len(t, drv.inFlightSteers, 1, "the steer must stay outstanding")
			require.Equal(t, queued, drv.queuedBytes)
			require.True(t, drv.deferredTurnComplete, "the ended turn must still wait for the steer")
		})
		t.Run("initialize", func(t *testing.T) {
			sink := &bufWriteCloser{}
			w := newCLIWriter(sink, 16, 1<<20)
			t.Cleanup(w.Close)
			drv := newDrivenCodex("gpt-5.4", false, "/tmp", w)
			require.NoError(t, drv.Start([]string{"hello"}))
			_, err := drv.HandleStdoutLine([]byte(fmtID(answer, 1)))
			require.ErrorIs(t, err, errMalformedRPCResponse)
			require.Zero(t, drv.threadStartID, "thread/start must not be sent")
		})
	}

	// The start answers already required their results; they now name the
	// same failure.
	drv := startedCodexDriver(t)
	_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{}}`))
	require.ErrorIs(t, err, errMalformedRPCResponse)
}

// Each handshake request is answered once. A repeated initialize answer does
// not send thread/start again, and a repeated thread/start answer does not
// report the session ready during a turn or rebind the thread. An answer
// with id zero, which the driver never issues, matches nothing. See
// PROTOCOL.md, "Exact-case JSON decoding, initial-lease startup continuity,
// and Codex start-RPC correlation".
func TestCodexHandshakeAnswersAreConsumedOnce(t *testing.T) {
	sink := &bufWriteCloser{}
	w := newCLIWriter(sink, 16, 1<<20)
	t.Cleanup(w.Close)
	drv := newDrivenCodex("gpt-5.4", false, "/tmp", w)

	// Before anything is outstanding, id zero is not the unset ids.
	ev, err := drv.HandleStdoutLine([]byte(`{"id":0,"result":{"thread":{"id":"thr_zero"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)
	require.Empty(t, drv.threadID)

	require.NoError(t, drv.Start(nil))
	_, err = drv.HandleStdoutLine([]byte(`{"id":1,"result":{}}`))
	require.NoError(t, err)
	ev, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{ready: true}, ev)
	require.NoError(t, drv.SendMessage(1, []string{"go"}, true))
	_, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	nextID := drv.nextRPCID

	for _, repeated := range []string{
		`{"id":1,"result":{}}`,
		`{"id":2,"result":{"thread":{"id":"thr_other"}}}`,
		`{"id":3,"result":{"turn":{"id":"turn_other"}}}`,
		`{"id":0,"result":{"thread":{"id":"thr_zero"}}}`,
		`{"id":1,"error":{"code":-32600,"message":"again"}}`,
		`{"id":2,"error":{"code":-32600,"message":"again"}}`,
		`{"id":3,"error":{"code":-32600,"message":"again"}}`,
		`{"id":0,"error":{"code":-32600,"message":"never sent"}}`,
	} {
		ev, err = drv.HandleStdoutLine([]byte(repeated))
		require.NoError(t, err, repeated)
		require.Equal(t, turnStep{}, ev, "a repeated answer must not report readiness: %s", repeated)
		require.Equal(t, nextID, drv.nextRPCID, "a repeated answer must not send a request: %s", repeated)
		require.Equal(t, "thr_1", drv.threadID, repeated)
		require.Equal(t, "turn_1", drv.activeTurnID, repeated)
	}
}

// An error answer to a request that is still outstanding ends the session,
// for each request the driver makes once.
func TestCodexErrorAnswerToAnOutstandingRequestEndsTheSession(t *testing.T) {
	w := newCLIWriter(&bufWriteCloser{}, 16, 1<<20)
	t.Cleanup(w.Close)
	drv := newDrivenCodex("gpt-5.4", false, "/tmp", w)
	require.NoError(t, drv.Start([]string{"hello"}))
	for id, answer := range []string{`{"id":1,"result":{}}`, `{"id":2,"result":{"thread":{"id":"thr_1"}}}`, ``} {
		_, err := drv.HandleStdoutLine([]byte(fmtID(`{"id":%d,"error":{"code":-32600,"message":"no"}}`, id+1)))
		require.ErrorContains(t, err, "codex app-server error")
		if answer != "" {
			_, err = drv.HandleStdoutLine([]byte(answer))
			require.NoError(t, err)
		}
	}
}
