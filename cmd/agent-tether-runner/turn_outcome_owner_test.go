//go:build unix

package main

import (
	"errors"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// Every way a serving session can end reports the turn outcomes the CLI had
// confirmed before the terminal frame, whatever their report was waiting
// for. See PROTOCOL.md, "Distinguished CLI turn completion outcomes
// (`turn_idle.status`)".
func TestEveryEndOfAServingSessionReportsHeldTurns(t *testing.T) {
	type session struct {
		*sessionHarness
		loop     *sessionLoop
		overload overloadSignal
	}
	holders := []struct {
		name string
		hold func(s *session)
	}{
		{"steer_unanswered", func(s *session) {
			_, _ = s.loop.turnState.OnTurnStep(turnStep{outcome: tether.TurnFailed, follows: notKnownYet}, 0)
		}},
		{"request_open", func(s *session) {
			_, _ = s.loop.turnState.OnTurnStep(turnEnded(tether.TurnFailed), 1)
		}},
	}
	const reply = `,"body":"x"}`
	ends := []struct {
		name   string
		reason string
		end    func(t *testing.T, s *session)
	}{
		{"stdin_failure", "protocol", func(t *testing.T, s *session) {
			s.sink.mu.Lock()
			s.sink.failAt = 1
			s.sink.mu.Unlock()
			require.NoError(t, s.loop.stdin.Enqueue(cliFrame{raw: []byte("x\n")}))
		}},
		{"undelivered_reply", "protocol", func(t *testing.T, s *session) {
			req := request{Event: tether.Event{Kind: "infer", Body: []byte(`{}`)}, Reply: make(chan response, 1)}
			s.requests <- req
			require.Equal(t, "infer", s.next().Kind)
			s.host(`{"kind":"reply","id":1` + reply)
			(<-req.Reply).Delivered <- errors.New("CLI went away")
		}},
		{"listener_fault", "listener", func(_ *testing.T, s *session) {
			req := request{Fault: "request", Reply: make(chan response, 1)}
			s.requests <- req
			(<-req.Reply).Delivered <- nil
		}},
		{"concurrency", "concurrency", func(t *testing.T, s *session) {
			for range 2 {
				req := request{Event: tether.Event{Kind: "infer", Body: []byte(`{}`)}, Reply: make(chan response, 1)}
				s.requests <- req
			}
			require.Equal(t, "infer", s.next().Kind)
		}},
		{"overload", "concurrency", func(_ *testing.T, s *session) { s.overload.rejected(tether.ErrBoxInferenceOverload) }},
		{"host_stream_ends", "protocol", func(_ *testing.T, s *session) { close(s.frames) }},
		{"malformed_frame", "protocol", func(_ *testing.T, s *session) { s.host(`{`) }},
		{"unknown_reply", "protocol", func(_ *testing.T, s *session) { s.host(`{"kind":"reply","id":9` + reply) }},
		{"unknown_request_error", "protocol", func(_ *testing.T, s *session) {
			s.host(`{"kind":"request_error","id":9,"category":"provider","status":503}`)
		}},
		{"unknown_refusal", "protocol", func(_ *testing.T, s *session) { s.host(`{"kind":"refuse","id":9,"category":"tool"}`) }},
		{"message_not_taken", "protocol", func(_ *testing.T, s *session) {
			s.driver.mu.Lock()
			s.driver.refuse = errors.New("stdin queue full")
			s.driver.mu.Unlock()
			s.host(`{"kind":"message","id":1,"parts":["steer"]}`)
		}},
		{"cli_exit", "cli_exit", func(_ *testing.T, s *session) {
			s.exited <- exitStatus(1)
		}},
		{"stdout_ends", "cli_exit", func(_ *testing.T, s *session) {
			close(s.stdout)
			s.exited <- exitStatus(1)
		}},
		{"driver_failure", "protocol", func(_ *testing.T, s *session) {
			s.driver.answer(turnStep{}, func([]byte) (turnStep, error) { return turnStep{}, errors.New("malformed record") })
			s.stdout <- cliStdoutLine{raw: []byte(`{}`)}
		}},
	}
	for _, holder := range holders {
		for _, tc := range ends {
			t.Run(holder.name+"/"+tc.name, func(t *testing.T) {
				h, loop := preparedSession(t, make(chan cliStdoutLine, 4))
				s := &session{sessionHarness: h, loop: loop, overload: newOverloadSignal()}
				loop.overload = s.overload
				holder.hold(s)
				h.start(loop.run)
				tc.end(t, s)
				idle := h.next()
				require.Equal(t, "turn_idle", idle.Kind, "the confirmed outcome must precede the terminal frame")
				require.Equal(t, string(tether.TurnFailed), idle.Status)
				fail := h.next()
				require.Equal(t, "failure", fail.Kind)
				require.Equal(t, tc.reason, fail.Reason)
				require.Equal(t, 1, h.exitCode())
			})
		}
	}
}

// A turn record that is on stdout when something else ends the session is
// reported too, whichever of the two the loop sees first. See PROTOCOL.md,
// "Distinguished CLI turn completion outcomes (`turn_idle.status`)".
func TestSessionEndReportsATurnRecordStillOnStdout(t *testing.T) {
	// With both ready the loop picks at random, so it runs a few times.
	for range 16 {
		stdout := make(chan cliStdoutLine, 4)
		h, loop := preparedSession(t, stdout)
		overload := newOverloadSignal()
		loop.overload = overload
		h.driver.answer(turnEnded(tether.TurnFailed), nil)
		stdout <- cliStdoutLine{raw: []byte(`{}`)}
		overload.rejected(tether.ErrBoxInferenceOverload)
		h.start(loop.run)
		idle := h.next()
		require.Equal(t, "turn_idle", idle.Kind)
		require.Equal(t, string(tether.TurnFailed), idle.Status)
		require.Equal(t, "concurrency", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	}
}

// A completed turn gets no report of its own when a buffered message starts
// the next turn at once, because the next turn's report covers it. If the
// session ends before that report, the completed turn is reported after all,
// and only for the messages it had. See PROTOCOL.md, "Distinguished CLI turn
// completion outcomes (`turn_idle.status`)".
func TestCompletedTurnIsReportedWhenTheTurnCoveringItNeverEnds(t *testing.T) {
	stdout := make(chan cliStdoutLine, 4)
	h, loop := preparedSession(t, stdout)
	h.driver.answer(turnEnded(tether.TurnCompleted), nil)
	h.start(loop.run)
	h.host(`{"kind":"message","id":1,"parts":["next"],"clean_turn_boundary":true}`)
	h.host(`{"kind":"heartbeat","id":1}`)
	require.Equal(t, "ack", h.next().Kind)
	stdout <- cliStdoutLine{raw: []byte(`{}`)}
	require.Eventually(t, func() bool {
		h.driver.mu.Lock()
		defer h.driver.mu.Unlock()
		return len(h.driver.sent) == 1
	}, 5*time.Second, time.Millisecond)
	h.host(`{"kind":"heartbeat","id":2}`)
	require.Equal(t, "ack", h.next().Kind, "a completed turn that another follows is not reported while the session runs")
	h.exited <- exitStatus(1)
	idle := h.next()
	require.Equal(t, "turn_idle", idle.Kind)
	require.Equal(t, string(tether.TurnCompleted), idle.Status)
	require.Zero(t, *idle.LastMessageID)
	require.Equal(t, "cli_exit", h.next().Reason)
}

// The report of the covering turn settles the completed turn it covers.
func TestCoveredTurnIsReportedAtMostOnce(t *testing.T) {
	s := newTurnStateProbe(true, 4, 1<<20)
	b, err := s.OnTurnStep(turnStep{outcome: tether.TurnCompleted, follows: followedByTurn}, 0)
	require.NoError(t, err)
	require.Empty(t, b.reports)
	_, idle, _, _ := s.OnCLITurnCompletedWithStatus(0, tether.TurnCompleted)
	require.True(t, idle)
	require.Empty(t, s.TakeAll())
}

// Once the runner has accepted a refusal, the session ends as refused even if
// the CLI exits before the denied request's handler has confirmed its write.
// See PROTOCOL.md, "One teardown grace deadline".
func TestAcceptedRefusalSurvivesACLIExit(t *testing.T) {
	h, loop := preparedSession(t, make(chan cliStdoutLine))
	h.start(loop.run)
	req := request{Event: tether.Event{Kind: "infer", Body: []byte(`{}`)}, Reply: make(chan response, 1)}
	h.requests <- req
	require.Equal(t, "infer", h.next().Kind)
	h.host(`{"kind":"refuse","id":1,"category":"tool"}`)
	denied := <-req.Reply
	require.True(t, denied.Denied)
	h.exited <- exitStatus(1)
	require.Eventually(t, func() bool { return len(h.exited) == 0 }, 5*time.Second, time.Millisecond)
	h.host(`{"kind":"heartbeat","id":1}`)
	require.Equal(t, "ack", h.next().Kind, "the exit must not end the session before the refusal does")
	denied.Delivered <- nil
	require.Equal(t, "refused", h.next().Reason)
	require.Equal(t, 1, h.exitCode())
}
