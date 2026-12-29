//go:build unix

package main

import (
	"errors"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// The Codex driver hands an outcome over with the line that confirms it, even
// while a steer is outstanding, and says which message the turn is not known
// to have had. The driver holds no outcome that an unanswered steer could
// lose. See PROTOCOL.md, "Distinguished CLI turn completion
// outcomes (`turn_idle.status`)".
func TestCodexDriverHandsOverAnOutcomeBeforeTheSteerIsAnswered(t *testing.T) {
	for _, tc := range unsuccessfulCodexOutcomes {
		drv := startedCodexDriver(t)
		_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		require.NoError(t, drv.SendMessage(7, []string{"steer"}, false))
		ev, err := drv.HandleStdoutLine(codexTurnCompleted("turn_1", tc.status))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tc.want, follows: notKnownYet, nextMsgID: 7}, ev)

		// An accepted steer was part of the turn after all.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"result":{}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: followedByBoundary}, ev)
	}
}

// The session loop reports a turn whose messages were still open before the frame
// that ends the session, whether it learns of the CLI's end through the exit
// or through the end of stdout, or the driver fails. See PROTOCOL.md,
// "Distinguished CLI turn completion outcomes (`turn_idle.status`)".
func TestSessionLoopReportsTheDriversHeldTurnBeforeEnding(t *testing.T) {
	held := func(t *testing.T) (*sessionHarness, chan cliStdoutLine) {
		stdout := make(chan cliStdoutLine, 4)
		h, loop := preparedSession(t, stdout)
		h.start(loop.run)
		h.host(`{"kind":"message","id":1,"parts":["first"]}`)
		h.host(`{"kind":"message","id":2,"parts":["steer"]}`)
		h.host(`{"kind":"heartbeat","id":1}`)
		require.Equal(t, "ack", h.next().Kind)
		h.driver.answer(turnStep{outcome: tether.TurnFailed, follows: notKnownYet, nextMsgID: 2}, nil)
		h.says(`{}`)
		h.driver.answer(turnStep{}, nil)
		return h, stdout
	}
	failedTurn := func(t *testing.T, h *sessionHarness) {
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind, "the held outcome must be reported before the session ends")
		require.Equal(t, string(tether.TurnFailed), idle.Status)
		require.Equal(t, 1, *idle.LastMessageID)
	}

	t.Run("exit_first", func(t *testing.T) {
		h, _ := held(t)
		h.exited <- exitStatus(1)
		failedTurn(t, h)
		require.Equal(t, "cli_exit", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("stdout_end_first", func(t *testing.T) {
		h, stdout := held(t)
		close(stdout)
		h.awaitStdinClosed()
		h.exited <- exitStatus(1)
		failedTurn(t, h)
		require.Equal(t, "cli_exit", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("driver_failure", func(t *testing.T) {
		h, stdout := held(t)
		h.driver.answer(turnStep{}, func([]byte) (turnStep, error) { return turnStep{}, errors.New("malformed record") })
		stdout <- cliStdoutLine{raw: []byte(`{}`)}
		failedTurn(t, h)
		require.Equal(t, "protocol", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
}
