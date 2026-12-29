package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestCodexPolicyUsesAppServerInSessionModeAndKeepsExecInAttemptMode(t *testing.T) {
	p, _, err := tether.LoadPolicy("codex")
	require.NoError(t, err)
	require.Equal(t, "exec", p.Args[0], "attempt mode must keep exec unchanged")
	require.NotEmpty(t, p.Session.Args)
	require.Equal(t, "app-server", p.Session.Args[0])
	require.Contains(t, p.Session.Args, "--stdio")
	require.NotEmpty(t, p.Session.NativeArgs)
	require.Equal(t, "app-server", p.Session.NativeArgs[0])
	require.Contains(t, p.Session.NativeArgs, "--stdio")
}

func TestCodexSessionDriverHandshakeAndMultiTurn(t *testing.T) {
	sink := &bufWriteCloser{}
	w := newCLIWriter(sink, 32, 1<<20)
	defer w.Close()

	drv := newDrivenCodex("gpt-5.4", false, "/tmp/cli", w)
	require.NoError(t, drv.Start([]string{"turn one"}))

	// Should immediately enqueue initialize (id 1).
	require.Eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return strings.Contains(sink.buf.String(), `"method":"initialize"`)
	}, time.Second, 5*time.Millisecond)

	// Simulate initialize response -> sends initialized + thread/start (id 2).
	ev, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)

	require.Eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		s := sink.buf.String()
		return strings.Contains(s, `"method":"initialized"`) && strings.Contains(s, `"method":"thread/start"`)
	}, time.Second, 5*time.Millisecond)

	// Simulate thread/start response -> automatically launches turn/start for initial prompt.
	ev, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_abc"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)

	require.Eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		s := sink.buf.String()
		return strings.Contains(s, `"method":"turn/start"`) && strings.Contains(s, `"threadId":"thr_abc"`) && strings.Contains(s, `"turn one"`)
	}, time.Second, 5*time.Millisecond)

	// Simulate turn/start RPC response, turn/started, and turn/completed.
	ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)

	ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_abc","turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)

	ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_abc","turn":{"id":"turn_1","status":"completed"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnEnded(tether.TurnCompleted), ev)

	// Send second turn -> enqueues a second turn/start on the same threadId.
	require.NoError(t, drv.SendMessage(0, []string{"turn two"}, true))
	require.Eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return strings.Contains(sink.buf.String(), `"turn two"`)
	}, time.Second, 5*time.Millisecond)
}

func TestCodexTurnCompletedWaitsForInFlightSteersBeforeIdleOrBoundary(t *testing.T) {
	setupActiveTurn := func(t *testing.T) (*drivenCodex, *bufWriteCloser, *cliWriter) {
		t.Helper()
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 32, 1<<20)
		t.Cleanup(w.Close)
		drv := newDrivenCodex("gpt-5.4", false, "/tmp/cli", w)
		require.NoError(t, drv.Start([]string{"turn one"}))
		_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_1"}}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_1","turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		return drv, sink, w
	}

	t.Run("failed_steer_restarts_turn_without_premature_idle_or_boundary_release", func(t *testing.T) {
		drv, sink, _ := setupActiveTurn(t)
		turnState := newSessionTurnState(true)

		// Non-boundary steer message sent mid-turn (id 4 -> turn/steer).
		steerMsg := tether.Response{Kind: "message", ID: 1, Parts: []string{"steer-payload"}}
		ready, err := turnState.OnHostMessage(steerMsg, 0)
		require.NoError(t, err)
		for _, m := range ready {
			require.NoError(t, drv.SendMessage(m.ID, m.Parts, m.CleanTurnBoundary))
		}
		// A CleanTurnBoundary message also arrives and is buffered by turnState.
		boundaryMsg := tether.Response{Kind: "message", ID: 2, Parts: []string{"boundary-payload"}, CleanTurnBoundary: true}
		ready, err = turnState.OnHostMessage(boundaryMsg, 0)
		require.NoError(t, err)
		require.Empty(t, ready)

		// turn/completed arrives BEFORE the response to turn/steer (id 4).
		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: notKnownYet, nextMsgID: 1}, ev, "must not signal turn completion while a steer RPC is still unresolved")

		// Now turn/steer (id 4) fails because turn_1 already finished -> must restart a turn for steer-payload!
		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"error":{"code":-32000,"message":"turn already completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: followedByTurn, nextMsgID: 1}, ev, "failed steer restarts a turn and must not signal idle")

		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			s := sink.buf.String()
			return strings.Contains(s, `"method":"turn/start"`) && strings.Contains(s, `"steer-payload"`) && !strings.Contains(s, `"boundary-payload"`)
		}, time.Second, 5*time.Millisecond)

		// Restarted turn starts (RPC id 5) and completes -> NOW turnEnded(tether.TurnCompleted) fires and releases boundary-payload!
		ev, err = drv.HandleStdoutLine([]byte(`{"id":5,"result":{"turn":{"id":"turn_2"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_1","turn":{"id":"turn_2"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_2","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnEnded(tether.TurnCompleted), ev)

		next, idle, lastID := turnState.OnCLITurnCompleted(0)
		require.False(t, idle)
		require.NotNil(t, next)
		require.Equal(t, 2, next.ID)
		require.Equal(t, 2, lastID)
	})

	t.Run("successful_steer_after_turn_completed_publishes_deferred_idle", func(t *testing.T) {
		drv, _, _ := setupActiveTurn(t)
		require.NoError(t, drv.SendMessage(0, []string{"steer-ok"}, false))

		// turn/completed arrives before id 4's success response.
		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: notKnownYet}, ev)

		// Steer RPC id 4 succeeded -> no fallback turn needed, deferred completion now fires.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"result":{}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: followedByBoundary}, ev)
	})

	t.Run("multiple_failed_steers_run_successive_fifo_fallback_turns_through_completion", func(t *testing.T) {
		drv, sink, _ := setupActiveTurn(t)
		turnState := newSessionTurnState(true)

		for i, payload := range []string{"steer-first", "steer-second", "steer-third"} {
			ready, err := turnState.OnHostMessage(tether.Response{Kind: "message", ID: i + 1, Parts: []string{payload}}, 0)
			require.NoError(t, err)
			for _, m := range ready {
				require.NoError(t, drv.SendMessage(m.ID, m.Parts, m.CleanTurnBoundary))
			}
		}
		// Buffer a CleanTurnBoundary message that must wait until EVERY fallback turn finishes.
		ready, err := turnState.OnHostMessage(tether.Response{Kind: "message", ID: 4, Parts: []string{"boundary-after-fallbacks"}, CleanTurnBoundary: true}, 0)
		require.NoError(t, err)
		require.Empty(t, ready)

		// turn/completed arrives before any steer response (steers are RPC ids 4, 5, 6).
		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: notKnownYet, nextMsgID: 1}, ev)

		// Fail steers out of order (6, then 4, then 5).
		ev, err = drv.HandleStdoutLine([]byte(`{"id":6,"error":{"code":-32000,"message":"completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: notKnownYet, nextMsgID: 1}, ev)

		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"error":{"code":-32000,"message":"completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: notKnownYet, nextMsgID: 1}, ev)

		ev, err = drv.HandleStdoutLine([]byte(`{"id":5,"error":{"code":-32000,"message":"completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: followedByTurn, nextMsgID: 1}, ev)

		// Fallback turn 1 (RPC id 7) must start steer-first; remaining failed steers stay queued for successive turns.
		require.Equal(t, 7, drv.turnStartID)
		require.Len(t, drv.failedSteers, 2)
		require.Empty(t, drv.pendingSteers)
		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			lines := strings.Split(strings.TrimSpace(sink.buf.String()), "\n")
			last := lines[len(lines)-1]
			return strings.Contains(last, `"method":"turn/start"`) && strings.Contains(last, `"steer-first"`)
		}, time.Second, 5*time.Millisecond)

		// Confirm fallback turn_2 (id 7): must NOT retry steer-second or steer-third as turn/steer!
		ev, err = drv.HandleStdoutLine([]byte(`{"id":7,"result":{"turn":{"id":"turn_2"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_1","turn":{"id":"turn_2"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Empty(t, drv.inFlightSteers, "remaining failed steers must not be retried concurrently as turn/steer against fallback turn_2")
		require.Len(t, drv.failedSteers, 2)

		// Complete fallback turn_2 -> must start fallback turn_3 (RPC id 8) for steer-second without releasing boundary.
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_2","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: followedByTurn, nextMsgID: 2}, ev)
		require.Equal(t, 8, drv.turnStartID)
		require.Len(t, drv.failedSteers, 1)
		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			lines := strings.Split(strings.TrimSpace(sink.buf.String()), "\n")
			last := lines[len(lines)-1]
			return strings.Contains(last, `"method":"turn/start"`) && strings.Contains(last, `"steer-second"`)
		}, time.Second, 5*time.Millisecond)

		// Confirm fallback turn_3 (id 8): must NOT retry steer-third as turn/steer!
		ev, err = drv.HandleStdoutLine([]byte(`{"id":8,"result":{"turn":{"id":"turn_3"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_1","turn":{"id":"turn_3"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Empty(t, drv.inFlightSteers)
		require.Len(t, drv.failedSteers, 1)

		// Complete fallback turn_3 -> must start fallback turn_4 (RPC id 9) for steer-third.
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_3","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: followedByTurn, nextMsgID: 3}, ev)
		require.Equal(t, 9, drv.turnStartID)
		require.Empty(t, drv.failedSteers)
		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			lines := strings.Split(strings.TrimSpace(sink.buf.String()), "\n")
			last := lines[len(lines)-1]
			return strings.Contains(last, `"method":"turn/start"`) && strings.Contains(last, `"steer-third"`)
		}, time.Second, 5*time.Millisecond)

		// Confirm and complete final fallback turn_4 -> NOW turnEnded(tether.TurnCompleted) fires and releases boundary!
		ev, err = drv.HandleStdoutLine([]byte(`{"id":9,"result":{"turn":{"id":"turn_4"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_4","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnEnded(tether.TurnCompleted), ev)
		require.Zero(t, drv.queuedItems())
		require.Zero(t, drv.queuedBytes)

		sink.mu.Lock()
		sentLog := sink.buf.String()
		sink.mu.Unlock()
		require.NotContains(t, sentLog, `"expectedTurnId":"turn_2"`)
		require.NotContains(t, sentLog, `"expectedTurnId":"turn_3"`)

		next, idle, lastID := turnState.OnCLITurnCompleted(0)
		require.False(t, idle)
		require.NotNil(t, next)
		require.Equal(t, 4, next.ID)
		require.Equal(t, 4, lastID)
	})

	t.Run("mixed_steer_outcomes_and_later_fallback_steer_failure_preserve_fifo", func(t *testing.T) {
		drv, sink, _ := setupActiveTurn(t)
		require.NoError(t, drv.SendMessage(0, []string{"steer-1"}, false)) // id 4
		require.NoError(t, drv.SendMessage(0, []string{"steer-2"}, false)) // id 5
		require.NoError(t, drv.SendMessage(0, []string{"steer-3"}, false)) // id 6

		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: notKnownYet}, ev)

		// Message arriving while deferredTurnComplete waits behind earlier failed steers in FIFO order.
		require.NoError(t, drv.SendMessage(0, []string{"steer-during-defer"}, false)) // id 7

		// id 6 fails, id 4 fails, id 5 succeeds -> steer-1 starts turn_2 (id 8); steer-3 (id 6) and steer-during-defer (id 7) remain queued.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":6,"error":{"code":-32000,"message":"completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: notKnownYet}, ev)
		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"error":{"code":-32000,"message":"completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: notKnownYet}, ev)
		ev, err = drv.HandleStdoutLine([]byte(`{"id":5,"result":{}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: followedByTurn}, ev)

		// Confirm turn_2 (id 8) and send a new steer while turn_2 is active (id 9) that also fails.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":8,"result":{"turn":{"id":"turn_2"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.NoError(t, drv.SendMessage(0, []string{"steer-on-turn-2"}, false)) // id 9
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_2","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: notKnownYet}, ev)
		ev, err = drv.HandleStdoutLine([]byte(`{"id":9,"error":{"code":-32000,"message":"completed"}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{follows: followedByTurn}, ev)

		// turn_3 (id 10) must run steer-3 (id 6), then turn_4 (id 11) steer-during-defer (id 7), then turn_5 (id 12) steer-on-turn-2 (id 9).
		for _, tc := range []struct {
			rpcID   int
			turnID  string
			payload string
			final   bool
		}{
			{rpcID: 10, turnID: "turn_3", payload: "steer-3"},
			{rpcID: 11, turnID: "turn_4", payload: "steer-during-defer"},
			{rpcID: 12, turnID: "turn_5", payload: "steer-on-turn-2", final: true},
		} {
			require.Equal(t, tc.rpcID, drv.turnStartID)
			require.Eventually(t, func() bool {
				sink.mu.Lock()
				defer sink.mu.Unlock()
				lines := strings.Split(strings.TrimSpace(sink.buf.String()), "\n")
				last := lines[len(lines)-1]
				return strings.Contains(last, `"method":"turn/start"`) && strings.Contains(last, `"`+tc.payload+`"`)
			}, time.Second, 5*time.Millisecond)
			ev, err = drv.HandleStdoutLine([]byte(fmt.Sprintf(`{"id":%d,"result":{"turn":{"id":"%s"}}}`, tc.rpcID, tc.turnID)))
			require.NoError(t, err)
			require.Equal(t, turnStep{}, ev)
			ev, err = drv.HandleStdoutLine([]byte(fmt.Sprintf(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"%s","status":"completed"}}}`, tc.turnID)))
			require.NoError(t, err)
			if tc.final {
				require.Equal(t, turnEnded(tether.TurnCompleted), ev)
			} else {
				require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: followedByTurn}, ev)
			}
		}
		require.Zero(t, drv.queuedItems())
		require.Zero(t, drv.queuedBytes)
	})
}

func TestCodexSessionDriverBoundsPendingAndInFlightQueues(t *testing.T) {
	t.Run("pendingBeforeThread_count_and_byte_bounds", func(t *testing.T) {
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 2, 256)
		defer w.Close()
		drv := newDrivenCodex("gpt-5.4", false, "/tmp/cli", w)
		require.NoError(t, drv.Start([]string{"initial"}))
		require.NoError(t, drv.SendMessage(0, []string{"second"}, false))
		// 3rd message exceeds maxItems=2.
		require.ErrorIs(t, drv.SendMessage(0, []string{"third"}, false), errCLIWriteQueueFull)

		// Byte limit check.
		w2 := newCLIWriter(sink, 10, 200)
		defer w2.Close()
		drv2 := newDrivenCodex("gpt-5.4", false, "/tmp/cli", w2)
		require.NoError(t, drv2.Start(nil))
		require.NoError(t, drv2.SendMessage(0, []string{strings.Repeat("x", 100)}, false))
		require.ErrorIs(t, drv2.SendMessage(0, []string{strings.Repeat("y", 100)}, false), errCLIWriteQueueFull)
	})

	t.Run("pendingSteers_and_inFlightSteers_bounded_and_released", func(t *testing.T) {
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 32, 4096)
		defer w.Close()
		drv := newDrivenCodex("gpt-5.4", false, "/tmp/cli", w)
		drv.limits.items = 2
		require.NoError(t, drv.Start([]string{"turn one"}))
		_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_1"}}}`))
		require.NoError(t, err)

		// While turn is starting, pendingSteers accepts 2 messages and rejects the 3rd.
		require.NoError(t, drv.SendMessage(0, []string{"s1"}, false))
		require.NoError(t, drv.SendMessage(0, []string{"s2"}, false))
		require.ErrorIs(t, drv.SendMessage(0, []string{"s3"}, false), errCLIWriteQueueFull)

		// turn/start RPC response (id 3) moves s1 (id 4) and s2 (id 5) into inFlightSteers; still at capacity 2!
		_, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_1","turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		require.ErrorIs(t, drv.SendMessage(0, []string{"s3"}, false), errCLIWriteQueueFull)

		// Resolving id 4 frees 1 slot so s3 is now accepted.
		_, err = drv.HandleStdoutLine([]byte(`{"id":4,"result":{}}`))
		require.NoError(t, err)
		require.NoError(t, drv.SendMessage(0, []string{"s3"}, false))
	})
}

func TestCodexSessionDriverCorrelatesThreadAndTurnIDs(t *testing.T) {
	sink := &bufWriteCloser{}
	w := newCLIWriter(sink, 32, 1<<20)
	defer w.Close()

	drv := newDrivenCodex("gpt-5.4", true, "/tmp/cli", w)
	turnState := newSessionTurnState(true)

	require.NoError(t, drv.Start([]string{"main prompt"}))
	_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
	require.NoError(t, err)
	_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_main"}}}`))
	require.NoError(t, err)

	// Buffer a CleanTurnBoundary message while main turn is starting.
	boundaryMsg := tether.Response{Kind: "message", ID: 1, Parts: []string{"after-main-turn"}, CleanTurnBoundary: true}
	ready, err := turnState.OnHostMessage(boundaryMsg, 0)
	require.NoError(t, err)
	require.Empty(t, ready)

	// Interleaved subagent turn/started & turn/completed before main turn binds must be ignored.
	ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_sub","turn":{"id":"turn_sub_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)
	require.Empty(t, drv.activeTurnID)
	require.True(t, drv.turnStarting)

	ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_sub","turn":{"id":"turn_sub_1","status":"completed"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)

	// Main turn starts on thr_main via correlated turn/start RPC response (id 3).
	ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)
	require.Equal(t, "turn_1", drv.activeTurnID)

	ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_main","turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)
	require.Equal(t, "turn_1", drv.activeTurnID)

	// Interleaved subagent notifications, stale turn/started, stale turn/completed,
	// and notifications missing threadId or turn.id must not clear activeTurnID or release boundary.
	interleaved := []string{
		`{"method":"turn/started","params":{"threadId":"thr_sub","turn":{"id":"turn_sub_2"}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_sub","turn":{"id":"turn_sub_2","status":"completed"}}}`,
		`{"method":"turn/started","params":{"threadId":"thr_main","turn":{"id":"turn_stale"}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_stale","status":"completed"}}}`,
		`{"method":"turn/completed","params":{"turn":{"id":"turn_1","status":"completed"}}}`,
		`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"status":"completed"}}}`,
	}
	for _, line := range interleaved {
		ev, err = drv.HandleStdoutLine([]byte(line))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev, "notification %s must be ignored", line)
		require.Equal(t, "turn_1", drv.activeTurnID, "notification %s must not mutate activeTurnID", line)
	}

	// Only matching (threadId="thr_main", turn.id="turn_1") completes the active turn.
	ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_1","status":"completed"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnEnded(tether.TurnCompleted), ev)
	require.Empty(t, drv.activeTurnID)

	// Boundary message is now released.
	next, idle, _ := turnState.OnCLITurnCompleted(0)
	require.False(t, idle)
	require.NotNil(t, next)
	require.Equal(t, 1, next.ID)

	// Stale turn/started after turn_1 completes while idle must not bind a phantom turn.
	ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_main","turn":{"id":"turn_1"}}}`))
	require.NoError(t, err)
	require.Equal(t, turnStep{}, ev)
	require.Empty(t, drv.activeTurnID)
}

func TestCodexSessionDriverStartRPCCorrelationAndReorderedNotifications(t *testing.T) {
	setupThread := func(t *testing.T, initial []string) (*drivenCodex, *bufWriteCloser) {
		t.Helper()
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 32, 1<<20)
		t.Cleanup(w.Close)
		drv := newDrivenCodex("gpt-5.4", false, "/tmp/cli", w)
		require.NoError(t, drv.Start(initial))
		_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_main"}}}`))
		require.NoError(t, err)
		return drv, sink
	}

	t.Run("stale_same_thread_turn_started_during_new_start_cannot_hijack_or_prematurely_complete", func(t *testing.T) {
		drv, sink := setupThread(t, []string{"turn one"})
		// Turn 1 starts via RPC id 3 and completes.
		ev, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Equal(t, "turn_1", drv.activeTurnID)

		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnEnded(tether.TurnCompleted), ev)

		// Start turn 2 (RPC id 4) and queue a steer while turn 2 is starting.
		require.NoError(t, drv.SendMessage(0, []string{"turn two"}, true))
		require.NoError(t, drv.SendMessage(0, []string{"steer-two"}, false))
		require.True(t, drv.turnStarting)
		require.Equal(t, 4, drv.turnStartID)

		// Stale same-thread turn/started and turn/completed for turn_1 arrive before id 4 response.
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_main","turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Empty(t, drv.activeTurnID, "stale same-thread turn/started must not capture activeTurnID")
		require.True(t, drv.turnStarting, "stale turn/started must not clear turnStarting")
		require.Equal(t, 4, drv.turnStartID, "stale turn/started must not suppress turnStartID")

		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev, "stale turn/completed must not prematurely complete turn 2")

		// Actual RPC response id 4 binds turn_2 and flushes steer-two targeting turn_2.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"result":{"turn":{"id":"turn_2"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Equal(t, "turn_2", drv.activeTurnID)
		require.False(t, drv.turnStarting)
		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			s := sink.buf.String()
			return strings.Contains(s, `"method":"turn/steer"`) && strings.Contains(s, `"expectedTurnId":"turn_2"`) && strings.Contains(s, `"steer-two"`)
		}, time.Second, 5*time.Millisecond)

		// Steer RPC id 5 succeeds.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":5,"result":{}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		// Late stale turn/completed for turn_1 is ignored.
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Equal(t, "turn_2", drv.activeTurnID)

		// Real turn_2 completion finishes the turn.
		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_2","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnEnded(tether.TurnCompleted), ev)
		require.Empty(t, drv.activeTurnID)
	})

	t.Run("reordered_turn_started_before_start_rpc_response", func(t *testing.T) {
		drv, sink := setupThread(t, []string{"turn one"})
		require.NoError(t, drv.SendMessage(0, []string{"steer-a"}, false))

		// turn/started arrives before id 3 response: does not bind until id 3 confirms.
		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_main","turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Empty(t, drv.activeTurnID)
		require.True(t, drv.turnStarting)

		// RPC id 3 confirms turn_1 and flushes steer-a.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)
		require.Equal(t, "turn_1", drv.activeTurnID)
		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			return strings.Contains(sink.buf.String(), `"expectedTurnId":"turn_1"`)
		}, time.Second, 5*time.Millisecond)

		ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"result":{}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_1","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnEnded(tether.TurnCompleted), ev)
	})

	t.Run("reordered_started_and_completed_before_start_rpc_response", func(t *testing.T) {
		drv, _ := setupThread(t, []string{"fast turn"})

		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/started","params":{"threadId":"thr_main","turn":{"id":"turn_fast"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_fast","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev, "must wait for turn/start RPC correlation before completing")

		// RPC response id 3 matches turn_fast -> resolves immediately as completed.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_fast"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnEnded(tether.TurnCompleted), ev)
		require.Empty(t, drv.activeTurnID)
		require.False(t, drv.turnStarting)
	})

	t.Run("reordered_early_completion_with_pending_steer_starts_fallback_turn", func(t *testing.T) {
		drv, sink := setupThread(t, []string{"fast turn"})
		require.NoError(t, drv.SendMessage(0, []string{"queued-steer"}, false))

		ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_main","turn":{"id":"turn_fast","status":"completed"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		// RPC id 3 correlates early completion and immediately launches fallback turn for queued-steer.
		ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_fast"}}}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{outcome: tether.TurnCompleted, follows: followedByTurn}, ev)
		require.True(t, drv.turnStarting)
		require.Equal(t, 4, drv.turnStartID)
		require.Eventually(t, func() bool {
			sink.mu.Lock()
			defer sink.mu.Unlock()
			return strings.Contains(sink.buf.String(), `"queued-steer"`)
		}, time.Second, 5*time.Millisecond)
	})

	t.Run("turn_start_rpc_missing_turn_id_returns_error", func(t *testing.T) {
		drv, _ := setupThread(t, []string{"turn one"})
		_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{}}`))
		require.Error(t, err)
	})
}

func TestCodexPinnedCLITwoSuccessiveTurnsLive(t *testing.T) {
	codexBin, err := exec.LookPath("codex")
	if err != nil {
		t.Skip("codex CLI not found on PATH")
	}
	p, _, err := tether.LoadPolicy("codex")
	require.NoError(t, err)
	out, err := exec.Command(codexBin, "--version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), p.Version) {
		t.Skipf("codex CLI version %q does not match pinned %s", strings.TrimSpace(string(out)), p.Version)
	}

	var mu sync.Mutex
	var capturedBodies []json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/responses", r.URL.Path)
		require.Equal(t, p.Value, r.Header.Get(p.Credential))
		body, readErr := io.ReadAll(r.Body)
		require.NoError(t, readErr)
		mu.Lock()
		capturedBodies = append(capturedBodies, body)
		idx := len(capturedBodies)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		msgID := fmt.Sprintf("msg_%d", idx)
		respID := fmt.Sprintf("resp_%d", idx)
		replyText := fmt.Sprintf("codex-turn-reply-%d", idx)
		item := map[string]any{
			"id":      msgID,
			"type":    "message",
			"role":    "assistant",
			"content": []map[string]any{{"type": "output_text", "text": replyText, "annotations": []any{}}},
		}
		resp := map[string]any{
			"id":     respID,
			"object": "response",
			"model":  "gpt-4.1",
			"status": "completed",
			"output": []any{item},
			"usage":  map[string]any{"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
		}
		writeEv := func(name string, payload any) {
			b, _ := json.Marshal(payload)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
		}
		writeEv("response.created", map[string]any{"type": "response.created", "response": map[string]any{"id": respID, "status": "in_progress", "output": []any{}}})
		writeEv("response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": item})
		writeEv("response.completed", map[string]any{"type": "response.completed", "response": resp})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	instrPath := filepath.Join(tmp, "instructions.txt")
	require.NoError(t, os.WriteFile(instrPath, []byte("Be concise."), 0600))

	args := make([]string, 0, len(p.Session.Args)+len(p.Disabled)*2+6)
	for _, a := range p.Session.Args {
		args = append(args, strings.ReplaceAll(a, "/tmp/cli/instructions.txt", instrPath))
	}
	args = append(args, "-c", `model_providers.local={name="Local",base_url="`+srv.URL+`/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=600000}`)
	for _, name := range p.Disabled {
		args = append(args, "--disable", name)
	}

	cmd := exec.Command(codexBin, args...)
	cmd.Dir = tmp
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + tmp,
		"TMPDIR=" + tmp,
		"CODEX_HOME=" + tmp,
		"LOCAL_CREDENTIAL=placeholder",
	}
	stdinPipe, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdoutPipe, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	writer := newCLIWriter(stdinPipe, 32, 1<<20)
	defer writer.Close()
	drv := newDrivenCodex("gpt-4.1", false, tmp, writer)
	require.NoError(t, drv.Start([]string{"First turn prompt"}))

	lines := make(chan []byte, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stdoutPipe)
		sc.Buffer(make([]byte, 8192), 1<<20)
		for sc.Scan() {
			b := append([]byte(nil), sc.Bytes()...)
			lines <- b
		}
	}()

	waitTurnDone := func() {
		deadline := time.After(15 * time.Second)
		for {
			select {
			case raw, ok := <-lines:
				require.True(t, ok, "codex app-server exited before completing turn")
				ev, handleErr := drv.HandleStdoutLine(raw)
				require.NoError(t, handleErr)
				if ev == turnEnded(tether.TurnCompleted) {
					return
				}
			case err := <-writer.Err():
				t.Fatalf("stdin write failed: %v", err)
			case <-deadline:
				t.Fatal("timed out waiting for codex turn/completed")
			}
		}
	}

	// Turn 1 completes.
	waitTurnDone()

	// Send Turn 2 on the same running codex app-server process.
	require.NoError(t, drv.SendMessage(0, []string{"Second turn prompt"}, true))
	waitTurnDone()

	// Shut down cleanly via EOF on stdin.
	writer.Close()
	require.NoError(t, cmd.Wait())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, capturedBodies, 2, "expected two model calls across two successive turns")

	// Verify both requests pass SessionCodec verification with positive main-agent attribution
	// and that Turn 2 preserves Turn 1's history in input.
	profile, err := tether.Builtin("codex", runcForTest, "gpt-4.1", tether.Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	sc := profile.Codec.(tether.SessionCodec)
	sin := tether.SessionInput{Instructions: "Be concise.", Model: "gpt-4.1", AllowedModels: []string{"gpt-4.1"}, MaxTokens: 1024}

	for i, raw := range capturedBodies {
		v, verifyErr := sc.VerifySession("/v1/responses", "none", raw, sin)
		require.NoError(t, verifyErr, "turn %d failed VerifySession", i+1)
		require.Equal(t, tether.Attribution{Role: tether.AgentMain, AgentID: "/root", Positive: true}, v.Attribution)
	}
	require.Contains(t, string(capturedBodies[1]), "First turn prompt")
	require.Contains(t, string(capturedBodies[1]), "codex-turn-reply-1")
	require.Contains(t, string(capturedBodies[1]), "Second turn prompt")
}

func TestTurnCompletionOutcomesDistinguished(t *testing.T) {
	t.Run("claude_outcomes_and_boundaries", func(t *testing.T) {
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 16, 1<<20)
		defer w.Close()
		claude := newDrivenSeededDriver("claude", "claude-sonnet-4-6", "/tmp", w, "")

		// Successful turn completion.
		for _, line := range []string{
			`{"type":"result","subtype":"success","is_error":false}`,
			`{"type":"result","subtype":"success"}`,
		} {
			ev, err := claude.HandleStdoutLine([]byte(line))
			require.NoError(t, err, line)
			require.Equal(t, turnEnded(tether.TurnCompleted), ev, line)
		}

		// Failed turn completions (including contradictory subtype=success with is_error=true).
		for _, line := range []string{
			`{"type":"result","subtype":"error_during_execution","is_error":true}`,
			`{"type":"result","subtype":"error_max_turns","is_error":false}`,
			`{"type":"result","subtype":"success","is_error":true}`,
			`{"type":"result","is_error":true}`,
		} {
			ev, err := claude.HandleStdoutLine([]byte(line))
			require.NoError(t, err, line)
			require.Equal(t, turnEnded(tether.TurnFailed), ev, line)
		}

		// Interrupted / cancelled turn completions.
		for _, line := range []string{
			`{"type":"result","subtype":"interrupted","is_error":false}`,
			`{"type":"result","subtype":"interrupted","is_error":true}`,
			`{"type":"result","subtype":"cancelled"}`,
			`{"type":"result","subtype":"canceled"}`,
			`{"type":"result","subtype":"aborted"}`,
		} {
			ev, err := claude.HandleStdoutLine([]byte(line))
			require.NoError(t, err, line)
			require.Equal(t, turnEnded(tether.TurnInterrupted), ev, line)
		}

		// Subagent result (even failed) must be ignored.
		ev, err := claude.HandleStdoutLine([]byte(`{"type":"result","subtype":"error_during_execution","is_error":true,"parent_tool_use_id":"toolu_sub_1"}`))
		require.NoError(t, err)
		require.Equal(t, turnStep{}, ev)

		// Missing or unrecognized subtype without is_error must fail closed.
		for _, line := range []string{
			`{"type":"result"}`,
			`{"type":"result","subtype":"unexpected_state","is_error":false}`,
		} {
			_, err := claude.HandleStdoutLine([]byte(line))
			require.Error(t, err, line)
		}
	})

	startCodex := func(t *testing.T) (*drivenCodex, *bufWriteCloser) {
		t.Helper()
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 16, 1<<20)
		t.Cleanup(w.Close)
		drv := newDrivenCodex("gpt-5.4", false, "/tmp", w)
		require.NoError(t, drv.Start([]string{"hello"}))
		_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_1"}}}`))
		require.NoError(t, err)
		return drv, sink
	}

	t.Run("codex_completed_failed_interrupted_and_unknown_status", func(t *testing.T) {
		cases := []struct {
			status  string
			want    turnStep
			wantErr bool
		}{
			{"completed", turnEnded(tether.TurnCompleted), false},
			{"failed", turnEnded(tether.TurnFailed), false},
			{"interrupted", turnEnded(tether.TurnInterrupted), false},
			{"", turnStep{}, true},
			{"inProgress", turnStep{}, true},
		}
		for _, tc := range cases {
			t.Run("status_"+tc.status, func(t *testing.T) {
				drv, _ := startCodex(t)
				_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
				require.NoError(t, err)

				// Wrong-thread and stale failed notifications must be ignored.
				ev, err := drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_other","turn":{"id":"turn_1","status":"failed"}}}`))
				require.NoError(t, err)
				require.Equal(t, turnStep{}, ev)
				ev, err = drv.HandleStdoutLine([]byte(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_stale","status":"failed"}}}`))
				require.NoError(t, err)
				require.Equal(t, turnStep{}, ev)

				line := fmt.Sprintf(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":%q}}}`, tc.status)
				ev, err = drv.HandleStdoutLine([]byte(line))
				if tc.wantErr {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, ev)
			})
		}
	})

	t.Run("codex_reordered_early_completion_preserves_failed_interrupted_and_invalid_status", func(t *testing.T) {
		for _, tc := range []struct {
			status  string
			want    turnStep
			wantErr bool
		}{
			{"completed", turnEnded(tether.TurnCompleted), false},
			{"failed", turnEnded(tether.TurnFailed), false},
			{"interrupted", turnEnded(tether.TurnInterrupted), false},
			{"bogus", turnStep{}, true},
		} {
			t.Run("early_"+tc.status, func(t *testing.T) {
				drv, _ := startCodex(t)
				// turn/completed arrives BEFORE turn/start RPC response (id 3).
				line := fmt.Sprintf(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_fast","status":%q}}}`, tc.status)
				ev, err := drv.HandleStdoutLine([]byte(line))
				require.NoError(t, err)
				require.Equal(t, turnStep{}, ev)

				ev, err = drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_fast"}}}`))
				if tc.wantErr {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.want, ev)
			})
		}
	})

	t.Run("codex_steer_deferred_preserves_failed_and_interrupted_outcome", func(t *testing.T) {
		for _, tc := range []struct {
			status string
			want   tether.TurnStatus
		}{
			{"failed", tether.TurnFailed},
			{"interrupted", tether.TurnInterrupted},
		} {
			t.Run("steer_"+tc.status, func(t *testing.T) {
				drv, _ := startCodex(t)
				_, err := drv.HandleStdoutLine([]byte(`{"id":3,"result":{"turn":{"id":"turn_1"}}}`))
				require.NoError(t, err)
				require.NoError(t, drv.SendMessage(0, []string{"steer-msg"}, false))

				// turn/completed arrives before turn/steer RPC (id 4) resolves.
				line := fmt.Sprintf(`{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","status":%q}}}`, tc.status)
				ev, err := drv.HandleStdoutLine([]byte(line))
				require.NoError(t, err)
				require.Equal(t, turnStep{outcome: tc.want, follows: notKnownYet}, ev, "must wait for in-flight steer to resolve")

				// Steer succeeds -> the turn is followed by a boundary.
				ev, err = drv.HandleStdoutLine([]byte(`{"id":4,"result":{}}`))
				require.NoError(t, err)
				require.Equal(t, turnStep{follows: followedByBoundary}, ev)
			})
		}
	})
}

func TestSeededCLISessionDriver(t *testing.T) {
	seedText := tether.RenderSeed([]tether.SeedMessage{
		{Role: tether.SeedRoleUser, Text: "prior user"},
		{Role: tether.SeedRoleAssistant, Text: "prior assistant"},
	})

	readSink := func(sink *bufWriteCloser) string {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return sink.buf.String()
	}

	t.Run("claude_initial_parts_prepends_seed_once", func(t *testing.T) {
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 16, 1<<20)
		defer w.Close()
		drv := newDrivenSeededDriver("claude", "claude-sonnet-4-6", "/tmp", w, seedText)
		require.NoError(t, drv.Start([]string{"first prompt"}))
		require.NoError(t, drv.SendMessage(0, []string{"second prompt"}, true))
		require.Eventually(t, func() bool {
			return strings.Contains(readSink(sink), "second prompt")
		}, 2*time.Second, 10*time.Millisecond)
		written := readSink(sink)
		require.Equal(t, 1, strings.Count(written, "prior user"))
		require.Contains(t, written, "first prompt")
		require.Contains(t, written, "second prompt")
	})

	t.Run("claude_empty_initial_parts_defers_seed_to_first_message", func(t *testing.T) {
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 16, 1<<20)
		defer w.Close()
		drv := newDrivenSeededDriver("claude", "claude-sonnet-4-6", "/tmp", w, seedText)
		require.NoError(t, drv.Start(nil))
		require.NoError(t, drv.SendMessage(0, []string{"follow-up"}, true))
		require.NoError(t, drv.SendMessage(0, []string{"later"}, true))
		require.Eventually(t, func() bool {
			return strings.Contains(readSink(sink), "later")
		}, 2*time.Second, 10*time.Millisecond)
		written := readSink(sink)
		require.Equal(t, 1, strings.Count(written, "prior user"))
		require.Contains(t, written, "follow-up")
		require.Contains(t, written, "later")
	})

	t.Run("codex_prepends_seed_in_memory_without_files", func(t *testing.T) {
		sink := &bufWriteCloser{}
		w := newCLIWriter(sink, 16, 1<<20)
		defer w.Close()
		dir := t.TempDir()
		drv := newDrivenSeededDriver("codex", "gpt-5.4", dir, w, seedText)
		require.NoError(t, drv.Start([]string{"codex prompt"}))
		_, err := drv.HandleStdoutLine([]byte(`{"id":1,"result":{"userAgent":"test"}}`))
		require.NoError(t, err)
		_, err = drv.HandleStdoutLine([]byte(`{"id":2,"result":{"thread":{"id":"thr_seed"}}}`))
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			return strings.Contains(readSink(sink), "codex prompt")
		}, 2*time.Second, 10*time.Millisecond)
		written := readSink(sink)
		require.Equal(t, 1, strings.Count(written, "prior user"))
		require.Contains(t, written, "codex prompt")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Empty(t, entries, "sandbox directory must stay free of conversation files")
	})
}
