//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"sync"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// loopHarness drives a runner event loop with fakes for the CLI process, the
// host frame stream and the intercepted CLI requests.
type loopHarness struct {
	t        *testing.T
	mu       sync.Mutex
	events   []tether.Event
	signals  []syscall.Signal
	emitted  chan tether.Event
	exited   chan syscall.WaitStatus
	frames   chan line
	requests chan request
	base     runnerLoop
	code     chan int
}

func newLoopHarness(t *testing.T) *loopHarness {
	h := &loopHarness{
		t:        t,
		emitted:  make(chan tether.Event, 64),
		exited:   make(chan syscall.WaitStatus, 1),
		frames:   make(chan line),
		requests: make(chan request, 8),
		code:     make(chan int, 1),
	}
	proc := &cliProcess{
		exited: h.exited,
		oom:    func() *uint64 { return nil },
		signal: func(sig syscall.Signal) error {
			h.mu.Lock()
			h.signals = append(h.signals, sig)
			h.mu.Unlock()
			return nil
		},
	}
	h.base = runnerLoop{
		maxFrame: tether.DefaultMaxFrame,
		proc:     proc,
		frames:   h.frames,
		requests: h.requests,
		emit: func(ev tether.Event, _ int) bool {
			h.mu.Lock()
			h.events = append(h.events, ev)
			h.mu.Unlock()
			h.emitted <- ev
			return true
		},
	}
	h.base.emitRaw = func(raw []byte, maxFrame int) bool {
		var ev tether.Event
		if json.Unmarshal(raw, &ev) != nil {
			return false
		}
		return h.base.emit(ev, maxFrame)
	}
	return h
}

func (h *loopHarness) start(run func() int) { go func() { h.code <- run() }() }

func (h *loopHarness) host(raw string) { h.frames <- line{Raw: []byte(raw)} }

func (h *loopHarness) next() tether.Event {
	h.t.Helper()
	select {
	case ev := <-h.emitted:
		return ev
	case <-time.After(5 * time.Second):
		h.t.Fatal("no event emitted")
		return tether.Event{}
	}
}

func (h *loopHarness) exitCode() int {
	h.t.Helper()
	select {
	case c := <-h.code:
		return c
	case <-time.After(5 * time.Second):
		h.t.Fatal("loop did not return")
		return -1
	}
}

func (h *loopHarness) sentSignals() []syscall.Signal {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]syscall.Signal(nil), h.signals...)
}

// request plays one intercepted CLI request and acknowledges delivery the way
// the HTTP and relay handlers do.
func (h *loopHarness) request(kind string) <-chan response {
	req := request{Event: tether.Event{Kind: kind, Body: []byte(`{}`)}, Reply: make(chan response, 1)}
	got := make(chan response, 1)
	h.requests <- req
	go func() {
		resp := <-req.Reply
		if resp.Delivered != nil {
			resp.Delivered <- nil
		}
		got <- resp
	}()
	return got
}

func exitStatus(code int) syscall.WaitStatus { return syscall.WaitStatus(code << 8) }
func killedBy(sig syscall.Signal) syscall.WaitStatus {
	return syscall.WaitStatus(sig)
}

type fakeDriver struct {
	frameQueue
	mu   sync.Mutex
	sent [][]string
	next turnStep
	// handle, when set, answers HandleStdoutLine in place of next.
	handle func(raw []byte) (turnStep, error)
	// refuse, when set, is the error SendMessage returns.
	refuse error
	// stdin, when set, has written what the loop gave it before a line is
	// handled: a CLI answers only what it has read.
	stdin *cliWriter
}

// awaitWritten waits until w holds no frame that it has still to write.
func awaitWritten(w *cliWriter) {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Microsecond) {
		w.mu.Lock()
		idle := len(w.queue) == 0 && w.writing == 0
		w.mu.Unlock()
		if idle {
			return
		}
	}
}

func (d *fakeDriver) Start([]string) error { return nil }
func (d *fakeDriver) SendMessage(id int, parts []string, _ bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.refuse != nil {
		return d.refuse
	}
	d.sent = append(d.sent, parts)
	d.add([]byte("message\n"), id)
	return nil
}
func (d *fakeDriver) HandleStdoutLine(raw []byte) (turnStep, error) {
	if d.stdin != nil {
		awaitWritten(d.stdin)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handle != nil {
		return d.handle(raw)
	}
	return d.next, nil
}

// answer sets what the driver reports for the next stdout lines.
func (d *fakeDriver) answer(next turnStep, handle func([]byte) (turnStep, error)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.next, d.handle = next, handle
}

type sessionHarness struct {
	*loopHarness
	stdout chan cliStdoutLine
	driver *fakeDriver
	sink   *bufWriteCloser
}

func newSessionHarness(t *testing.T, maxConcurrency int, turnActive bool) *sessionHarness {
	h := &sessionHarness{loopHarness: newLoopHarness(t), stdout: make(chan cliStdoutLine, 4), driver: &fakeDriver{}, sink: &bufWriteCloser{}}
	loop := &sessionLoop{
		runnerLoop:     h.base,
		maxConcurrency: maxConcurrency,
		stdoutLines:    h.stdout,
		stdin:          newCLIWriter(h.sink, 16, 1<<20),
		driver:         h.driver,
		turnState:      newSessionTurnStateWithLimits(turnActive, defaultTurnQueueItems, 1<<20),
	}
	h.driver.stdin = loop.stdin
	h.start(loop.run)
	return h
}

// awaitStdinClosed waits until the loop has closed the CLI's stdin, which it
// does first when it handles the end of stdout.
func (h *sessionHarness) awaitStdinClosed() {
	h.t.Helper()
	require.Eventually(h.t, func() bool {
		h.sink.mu.Lock()
		defer h.sink.mu.Unlock()
		return h.sink.closed
	}, 5*time.Second, time.Millisecond)
}

// awaitStdinFailureTaken waits until w has failed and the loop has taken its
// error. The loop acts on the error before it takes anything else.
func awaitStdinFailureTaken(t *testing.T, w *cliWriter) {
	t.Helper()
	select {
	case <-w.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the stdin writer did not fail")
	}
	require.Eventually(t, func() bool { return len(w.errCh) == 0 }, 5*time.Second, time.Millisecond)
}

func TestSessionLoopRepliesConcurrentlyThenReportsIdleAtTurnBoundary(t *testing.T) {
	h := newSessionHarness(t, 4, true)
	first := h.request("infer")
	second := h.request("tool")
	require.Equal(t, 1, h.next().ID)
	require.Equal(t, 2, h.next().ID)

	h.host(`{"kind":"heartbeat","id":7}`)
	ack := h.next()
	require.Equal(t, "ack", ack.Kind)
	require.Equal(t, 7, ack.ID)

	// Replies may arrive out of request order.
	h.host(`{"kind":"reply","id":2,"body":"tool result"}`)
	require.Equal(t, "tool result", (<-second).Body)
	h.host(`{"kind":"request_error","id":1,"category":"provider","status":503}`)
	got := <-first
	require.Equal(t, 503, got.Status)

	h.driver.next = turnEnded(tether.TurnCompleted)
	h.stdout <- cliStdoutLine{raw: []byte(`{}`)}
	idle := h.next()
	require.Equal(t, "turn_idle", idle.Kind)
	require.Equal(t, string(tether.TurnCompleted), idle.Status)

	h.host(`{"kind":"shutdown","reason":"idle"}`)
	require.Eventually(t, func() bool { return len(h.sentSignals()) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, syscall.SIGTERM, h.sentSignals()[0])
	h.exited <- killedBy(syscall.SIGTERM)
	exited := h.next()
	require.Equal(t, "exited", exited.Kind)
	require.NotNil(t, exited.Late)
	require.Zero(t, *exited.Late)
	require.Equal(t, int(syscall.SIGTERM), *exited.Evidence.Signal)
	require.True(t, *exited.Evidence.Sent, "PROTOCOL.md, FRAME-2: the runner sent this signal")
	require.Zero(t, h.exitCode())
}

// A tool reply the host marked as an error is delivered to the CLI as a tool
// error; the flag on a model reply is a protocol violation.
func TestSessionLoopCarriesToolErrorFlag(t *testing.T) {
	h := newSessionHarness(t, 4, true)
	failed := h.request("tool")
	fine := h.request("tool")
	require.Equal(t, 1, h.next().ID)
	require.Equal(t, 2, h.next().ID)
	h.host(`{"kind":"reply","id":1,"body":"write failed","is_error":true}`)
	got := <-failed
	require.Equal(t, "write failed", got.Body)
	require.True(t, got.IsError)
	h.host(`{"kind":"reply","id":2,"body":"written"}`)
	require.False(t, (<-fine).IsError)

	h.request("infer")
	require.Equal(t, 3, h.next().ID)
	h.host(`{"kind":"reply","id":3,"body":"{}","is_error":true}`)
	fail := h.next()
	require.Equal(t, "failure", fail.Kind)
	require.Equal(t, "protocol", fail.Reason)
}

func TestSessionLoopShutdownDeniesPendingBeforeTerminating(t *testing.T) {
	h := newSessionHarness(t, 4, true)
	pending := h.request("infer")
	require.Equal(t, 1, h.next().ID)
	h.host(`{"kind":"shutdown","reason":"idle"}`)
	denied := <-pending
	require.True(t, denied.Denied)
	require.Equal(t, refusal, denied.Body)
	require.Eventually(t, func() bool { return len(h.sentSignals()) == 1 }, 5*time.Second, time.Millisecond)

	// A request arriving after shutdown is refused and counted as late.
	late := h.request("infer")
	require.True(t, (<-late).Denied)
	h.exited <- exitStatus(0)
	exited := h.next()
	require.Equal(t, "exited", exited.Kind)
	require.EqualValues(t, 1, *exited.Late)
	require.Zero(t, h.exitCode())
}

func TestSessionLoopRefuseDeniesEveryPendingRequestAndFails(t *testing.T) {
	h := newSessionHarness(t, 4, true)
	first := h.request("infer")
	second := h.request("infer")
	h.next()
	h.next()
	h.host(`{"kind":"refuse","id":1,"category":"request"}`)
	require.True(t, (<-first).Denied)
	require.True(t, (<-second).Denied)
	fail := h.next()
	require.Equal(t, "failure", fail.Kind)
	require.Equal(t, "refused", fail.Reason)
	require.Equal(t, 1, h.exitCode())
	require.Contains(t, h.sentSignals(), syscall.SIGKILL)
}

func TestSessionLoopFailsClosedOnConcurrencyOverflowAndUnknownReply(t *testing.T) {
	t.Run("concurrency", func(t *testing.T) {
		h := newSessionHarness(t, 1, true)
		h.request("infer")
		h.next()
		over := h.request("infer")
		require.True(t, (<-over).Denied)
		fail := h.next()
		require.Equal(t, "concurrency", fail.Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("unknown reply id", func(t *testing.T) {
		h := newSessionHarness(t, 1, true)
		h.host(`{"kind":"reply","id":3,"body":"x"}`)
		require.Equal(t, "protocol", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("listener fault", func(t *testing.T) {
		h := newSessionHarness(t, 1, true)
		req := request{Fault: "credential", Reply: make(chan response, 1)}
		h.requests <- req
		resp := <-req.Reply
		resp.Delivered <- nil
		fail := h.next()
		require.Equal(t, "listener", fail.Reason)
		require.Equal(t, "credential", fail.Category)
		require.Equal(t, 1, h.exitCode())
	})
}

func TestSessionLoopUnexpectedExitReportsEvidence(t *testing.T) {
	h := newSessionHarness(t, 1, true)
	h.request("infer")
	h.next()
	h.exited <- exitStatus(3)
	fail := h.next()
	require.Equal(t, "failure", fail.Kind)
	require.Equal(t, "cli_exit", fail.Reason)
	require.Equal(t, 3, *fail.Evidence.Code)
	require.Equal(t, 1, h.exitCode())
}

func TestSessionLoopDeliversHostMessagesAtCleanBoundary(t *testing.T) {
	h := newSessionHarness(t, 1, true)
	h.host(`{"kind":"message","id":1,"parts":["next"],"clean_turn_boundary":true}`)
	h.driver.next = turnEnded(tether.TurnCompleted)
	h.stdout <- cliStdoutLine{raw: []byte(`{}`)}
	require.Eventually(t, func() bool {
		h.driver.mu.Lock()
		defer h.driver.mu.Unlock()
		return len(h.driver.sent) == 1
	}, 5*time.Second, time.Millisecond)
	// The buffered message starts the next turn, so no idle is reported.
	h.host(`{"kind":"heartbeat","id":1}`)
	require.Equal(t, "ack", h.next().Kind)
}

func newAttemptHarness(t *testing.T) *loopHarness {
	h := newLoopHarness(t)
	h.requests = make(chan request)
	h.base.requests = h.requests
	loop := &attemptLoop{runnerLoop: h.base}
	h.start(loop.run)
	return h
}

func TestAttemptLoopAlternatesInferAndToolThenExitsAfterFinalReply(t *testing.T) {
	h := newAttemptHarness(t)
	infer := h.request("infer")
	require.Equal(t, 1, h.next().ID)
	h.host(`{"kind":"reply","id":1,"body":"model"}`)
	require.Equal(t, "model", (<-infer).Body)
	tool := h.request("tool")
	require.Equal(t, 2, h.next().ID)
	h.host(`{"kind":"reply","id":2,"body":"result"}`)
	require.Equal(t, "result", (<-tool).Body)
	last := h.request("infer")
	require.Equal(t, 3, h.next().ID)
	h.host(`{"kind":"reply","id":3,"body":"done","final":true}`)
	require.Equal(t, "done", (<-last).Body)
	h.exited <- exitStatus(0)
	exited := h.next()
	require.Equal(t, "exited", exited.Kind)
	require.Equal(t, 0, *exited.Evidence.Code)
	require.False(t, *exited.Evidence.Sent)
	require.Zero(t, h.exitCode())
}

func TestAttemptLoopFailsClosed(t *testing.T) {
	t.Run("tool before infer", func(t *testing.T) {
		h := newAttemptHarness(t)
		got := h.request("tool")
		require.True(t, (<-got).Denied)
		require.Equal(t, "protocol", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("second request while one is pending", func(t *testing.T) {
		h := newAttemptHarness(t)
		h.request("infer")
		h.next()
		got := h.request("infer")
		require.True(t, (<-got).Denied)
		require.Equal(t, "concurrency", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("refuse", func(t *testing.T) {
		h := newAttemptHarness(t)
		got := h.request("infer")
		h.next()
		h.host(`{"kind":"refuse","id":1,"category":"request"}`)
		require.True(t, (<-got).Denied)
		require.Equal(t, "refused", h.next().Reason)
		require.Equal(t, 1, h.exitCode())
	})
	t.Run("stop kills and reports stopped", func(t *testing.T) {
		h := newAttemptHarness(t)
		h.request("infer")
		h.next()
		h.host(`{"kind":"reply","id":1,"body":"model"}`)
		h.request("tool")
		h.next()
		h.host(`{"kind":"reply","id":2,"stop":true}`)
		require.Equal(t, "stopped", h.next().Kind)
		require.Zero(t, h.exitCode())
		require.Contains(t, h.sentSignals(), syscall.SIGKILL)
	})
	t.Run("exit before final reply is a failure with evidence", func(t *testing.T) {
		h := newAttemptHarness(t)
		h.request("infer")
		h.next()
		h.exited <- killedBy(syscall.SIGSEGV)
		fail := h.next()
		require.Equal(t, "failure", fail.Kind)
		require.Equal(t, int(syscall.SIGSEGV), *fail.Evidence.Signal)
		require.Equal(t, 1, h.exitCode())
	})
}

// A failed turn that the driver follows with a fallback turn is reported as
// its own turn_idle, below the message that starts the fallback turn, and the
// session stays in a turn until the fallback turn ends. See PROTOCOL.md,
// "Distinguished CLI turn completion outcomes (`turn_idle.status`)".
func TestSessionLoopReportsSupersededTurnBeforeTheFallbackTurnOutcome(t *testing.T) {
	h := newSessionHarness(t, 1, true)
	h.host(`{"kind":"message","id":1,"parts":["first"]}`)
	h.host(`{"kind":"message","id":2,"parts":["steer"]}`)
	h.host(`{"kind":"message","id":3,"parts":["after"],"clean_turn_boundary":true}`)

	h.driver.mu.Lock()
	h.driver.next = turnStep{outcome: tether.TurnFailed, follows: followedByTurn, nextMsgID: 2}
	h.driver.mu.Unlock()
	h.stdout <- cliStdoutLine{raw: []byte(`{}`)}
	failed := h.next()
	require.Equal(t, "turn_idle", failed.Kind)
	require.Equal(t, string(tether.TurnFailed), failed.Status)
	require.Equal(t, 1, *failed.LastMessageID)

	// The buffered boundary message is not released by the superseded turn.
	h.host(`{"kind":"heartbeat","id":1}`)
	require.Equal(t, "ack", h.next().Kind)
	h.driver.mu.Lock()
	require.Len(t, h.driver.sent, 2)
	h.driver.mu.Unlock()

	// The fallback turn ends, which releases the buffered message.
	h.driver.next = turnEnded(tether.TurnCompleted)
	h.stdout <- cliStdoutLine{raw: []byte(`{}`)}
	require.Eventually(t, func() bool {
		h.driver.mu.Lock()
		defer h.driver.mu.Unlock()
		return len(h.driver.sent) == 3
	}, 5*time.Second, time.Millisecond)
}

// A request the inference listener turned away at its in-flight bound ends a
// serving session as a concurrency failure, which the host reads as
// ErrConcurrent; a session that is already shutting down ignores it. See
// PROTOCOL.md, "Bounded active-request concurrency".
func TestSessionLoopFailsWithConcurrencyOnListenerOverload(t *testing.T) {
	overloaded := func(t *testing.T) (*loopHarness, overloadSignal) {
		h := newLoopHarness(t)
		signal := newOverloadSignal()
		loop := &sessionLoop{
			runnerLoop:     h.base,
			overload:       signal,
			maxConcurrency: 1,
			stdoutLines:    make(chan cliStdoutLine),
			stdin:          newCLIWriter(&bufWriteCloser{}, 16, 1<<20),
			driver:         &fakeDriver{},
			turnState:      newSessionTurnStateWithLimits(true, defaultTurnQueueItems, 1<<20),
		}
		h.start(loop.run)
		return h, signal
	}

	t.Run("serving", func(t *testing.T) {
		h, signal := overloaded(t)
		signal.rejected(tether.ErrBoxInferenceOverload)
		fail := h.next()
		require.Equal(t, "failure", fail.Kind)
		require.Equal(t, "concurrency", fail.Reason)
		require.Empty(t, fail.Category)
		require.Equal(t, 1, h.exitCode())
	})

	t.Run("closing", func(t *testing.T) {
		h, signal := overloaded(t)
		h.host(`{"kind":"shutdown","reason":"idle"}`)
		require.Eventually(t, func() bool { return len(h.sentSignals()) == 1 }, 5*time.Second, time.Millisecond)
		signal.rejected(tether.ErrBoxInferenceOverload)
		h.host(`{"kind":"heartbeat","id":1}`)
		require.Equal(t, "ack", h.next().Kind)
		h.exited <- killedBy(syscall.SIGTERM)
		require.Equal(t, "exited", h.next().Kind)
		require.Equal(t, 0, h.exitCode())
	})
}

// A stdin failure seen while serving arms a timer that ends the session as a
// protocol failure. A shutdown or refusal the host sends before it expires
// takes over: the shutdown ends with the CLI's exit evidence and the refusal
// is reported as refused, however long the teardown takes. See PROTOCOL.md,
// "One teardown grace deadline".
func TestSessionLoopTeardownDisarmsTheStdinFailureTimer(t *testing.T) {
	failingStdin := func(t *testing.T) *loopHarness {
		h := newLoopHarness(t)
		sink := &bufWriteCloser{failAt: 1}
		writer := newCLIWriter(sink, 16, 1<<20)
		loop := &sessionLoop{
			runnerLoop:     h.base,
			maxConcurrency: 1,
			stdoutLines:    make(chan cliStdoutLine),
			stdin:          writer,
			driver:         &claudeSessionDriver{},
			turnState:      newSessionTurnStateWithLimits(false, defaultTurnQueueItems, 1<<20),
		}
		h.start(loop.run)
		// The message is written to the CLI and the write fails.
		h.host(`{"kind":"message","id":1,"parts":["go"]}`)
		awaitStdinFailureTaken(t, writer)
		return h
	}

	t.Run("shutdown", func(t *testing.T) {
		h := failingStdin(t)
		h.host(`{"kind":"shutdown","reason":"idle"}`)
		time.Sleep(400 * time.Millisecond)
		h.exited <- killedBy(syscall.SIGTERM)
		exited := h.next()
		require.Equal(t, "exited", exited.Kind, "the armed timer must not replace the shutdown's exit evidence")
		require.Equal(t, 0, h.exitCode())
	})

	t.Run("refuse", func(t *testing.T) {
		h := failingStdin(t)
		pending := make(chan response, 1)
		req := request{Event: tether.Event{Kind: "infer", Body: []byte(`{}`)}, Reply: make(chan response, 1)}
		h.requests <- req
		require.Equal(t, "infer", h.next().Kind)
		h.host(`{"kind":"refuse","id":1,"category":"tool"}`)
		// The denied request's handler confirms its write only after the
		// timer would have fired.
		go func() {
			resp := <-req.Reply
			time.Sleep(400 * time.Millisecond)
			if resp.Delivered != nil {
				resp.Delivered <- nil
			}
			pending <- resp
		}()
		fail := h.next()
		require.Equal(t, "refused", fail.Reason, "the armed timer must not replace the accepted refusal")
		require.True(t, (<-pending).Denied)
		require.Equal(t, 1, h.exitCode())
	})
}

// requestThatHungUp plays an intercepted request whose CLI is gone: writing
// the answer fails.
func (h *loopHarness) requestThatHungUp(kind string) {
	req := request{Event: tether.Event{Kind: kind, Body: []byte(`{}`)}, Reply: make(chan response, 1)}
	h.requests <- req
	go func() {
		if resp := <-req.Reply; resp.Delivered != nil {
			resp.Delivered <- syscall.EPIPE
		}
	}()
}

// PROTOCOL.md, "Attempt-mode authority": a teardown that a refusal began ends with
// that refusal, also when the CLI hung up before it read the denial.
func TestAttemptRefusalSurvivesACLIThatHungUp(t *testing.T) {
	h := newAttemptHarness(t)
	h.requestThatHungUp("infer")
	h.next()
	h.host(`{"kind":"refuse","id":1,"category":"request"}`)
	require.Equal(t, "refused", h.next().Reason)
	require.Contains(t, h.sentSignals(), syscall.SIGKILL, "the CLI is stopped before the failure is reported")
	require.Equal(t, 1, h.exitCode())
}

// PROTOCOL.md, "G9 terminal evidence on failures": a reply the CLI did not
// take because it died is reported as that exit. A CLI that is still alive
// broke the protocol.
func TestUndeliveredReplyReportsTheExitThatCausedIt(t *testing.T) {
	for name, start := range map[string]func(*testing.T) *loopHarness{
		"attempt": newAttemptHarness,
		"session": func(t *testing.T) *loopHarness { return newSessionHarness(t, 1, true).loopHarness },
	} {
		for _, dead := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/dead=%v", name, dead), func(t *testing.T) {
				h := start(t)
				h.requestThatHungUp("infer")
				h.next()
				h.host(`{"kind":"reply","id":1,"body":"model"}`)
				if !dead {
					fail := h.next()
					require.Equal(t, "protocol", fail.Reason)
					require.Nil(t, fail.Evidence)
					return
				}
				time.Sleep(20 * time.Millisecond)
				h.exited <- killedBy(syscall.SIGSEGV)
				fail := h.next()
				require.Equal(t, "failure", fail.Kind)
				require.NotNil(t, fail.Evidence)
				require.Equal(t, int(syscall.SIGSEGV), *fail.Evidence.Signal)
				require.Equal(t, 1, h.exitCode())
			})
		}
	}
}
