package agenttether

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// gateBox records what the gate's writer sends to the box.
type gateBox struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *gateBox) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *gateBox) Close() error { return nil }

func (b *gateBox) frames() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := strings.TrimSpace(b.buf.String())
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// gateHost is an Authority whose answers the test sets.
type gateHost struct {
	check, lease atomic.Pointer[error]
	checks       atomic.Int32
}

func (h *gateHost) refuse(err error) { h.check.Store(&err); h.lease.Store(&err) }

func (h *gateHost) Check(context.Context) error {
	h.checks.Add(1)
	if e := h.check.Load(); e != nil {
		return *e
	}
	return nil
}

func (h *gateHost) CheckLease(context.Context) error {
	if e := h.lease.Load(); e != nil {
		return *e
	}
	return nil
}

func newTestGate(t *testing.T, host Authority, lease time.Duration, stopped *bool) (*attemptGate, *gateBox, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	box := &gateBox{}
	gate := newAttemptGate(attemptGateConfig{
		ctx:          ctx,
		parent:       t.Context(),
		cancel:       cancel,
		box:          box,
		maxFrame:     MaxFrame,
		host:         host,
		lease:        lease,
		started:      time.Now(),
		startupCause: func() error { return nil },
		stopped:      func() bool { return stopped != nil && *stopped },
		writeFailed:  func(error) {},
	})
	t.Cleanup(func() {
		gate.stop()
		gate.closeWriter()
		cancel(nil)
	})
	return gate, box, ctx
}

func requireFrames(t *testing.T, box *gateBox, n int) []string {
	t.Helper()
	require.Eventually(t, func() bool { return len(box.frames()) >= n }, 2*time.Second, time.Millisecond)
	// Give a frame that must not be written a moment to show up.
	time.Sleep(20 * time.Millisecond)
	got := box.frames()
	require.Len(t, got, n)
	return got
}

// G5: a frame reaches the box only on the strength of a permit the gate made
// for it, and each permit is spent once. See PROTOCOL.md, "One emit gate for
// attempt mode".
func TestAttemptGateSendsOnlyOnACurrentPermit(t *testing.T) {
	host := &gateHost{}
	gate, box, _ := newTestGate(t, host, time.Minute, nil)
	reply := Response{Kind: "reply", ID: 1}

	// No permit at all.
	err := gate.send(attemptPermit{}, reply)
	require.ErrorIs(t, err, ErrLease)
	require.ErrorIs(t, err, errPermit)

	// A permit is spent by the frame it sends.
	p, err := gate.permit(false)
	require.NoError(t, err)
	require.NoError(t, gate.send(p, reply))
	require.ErrorIs(t, gate.send(p, Response{Kind: "reply", ID: 2}), errPermit)

	// A later permit replaces an unspent one.
	old, err := gate.permit(false)
	require.NoError(t, err)
	current, err := gate.permit(false)
	require.NoError(t, err)
	require.ErrorIs(t, gate.send(old, Response{Kind: "reply", ID: 3}), errPermit)
	// The refused attempt also spent the current permit: one test, one effect.
	require.ErrorIs(t, gate.send(current, Response{Kind: "reply", ID: 4}), errPermit)

	// A permit from another gate is not this gate's.
	other, _, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
	foreign, err := other.permit(false)
	require.NoError(t, err)
	require.ErrorIs(t, gate.send(foreign, Response{Kind: "reply", ID: 5}), errPermit)

	frames := requireFrames(t, box, 1)
	require.Contains(t, frames[0], `"id":1`)
}

// A refused authority test leaves no permit, and the host's refusal is final:
// no later test passes. See PROTOCOL.md, "One emit gate for attempt mode".
func TestAttemptGateRefusalLeavesNoPermit(t *testing.T) {
	host := &gateHost{}
	gate, box, _ := newTestGate(t, host, time.Minute, nil)

	held, err := gate.permit(false)
	require.NoError(t, err)

	host.refuse(ErrRevoked)
	refused, err := gate.permit(false)
	require.ErrorIs(t, err, ErrLease)
	require.Equal(t, attemptPermit{}, refused)

	// The permit held from before the refusal is dead too.
	require.ErrorIs(t, gate.send(held, Response{Kind: "reply", ID: 1}), ErrLease)

	// The host changing its mind does not revive the run.
	host.check.Store(nil)
	host.lease.Store(nil)
	_, err = gate.permit(false)
	require.ErrorIs(t, err, ErrLease)
	_, err = gate.permit(true)
	require.ErrorIs(t, err, ErrLease)
	require.ErrorIs(t, gate.start(Start{Kind: "start"}), ErrLease)

	requireFrames(t, box, 0)
}

// A lease-only permit carries the host's stop and nothing else.
func TestAttemptGateLeaseOnlyPermitSendsOnlyAStop(t *testing.T) {
	host := &gateHost{}
	gate, box, _ := newTestGate(t, host, time.Minute, nil)

	p, err := gate.permit(true)
	require.NoError(t, err)
	require.Zero(t, host.checks.Load(), "a lease-only test does not ask for the host's consent")
	require.ErrorIs(t, gate.send(p, Response{Kind: "reply", ID: 1}), errPermit)

	p, err = gate.permit(true)
	require.NoError(t, err)
	require.NoError(t, gate.send(p, Response{Kind: "reply", ID: 2, Stop: true}))

	// Once the host has stopped the attempt, its refusal to continue is
	// expected, and the reply that reports it needs the lease only.
	stopped := true
	stoppedGate, stoppedBox, _ := newTestGate(t, host, time.Minute, &stopped)
	p, err = stoppedGate.permit(true)
	require.NoError(t, err)
	require.NoError(t, stoppedGate.send(p, Response{Kind: "refuse", ID: 3, Category: "tool"}))

	// A lease-only permit never starts a host callback.
	p, err = gate.permit(true)
	require.NoError(t, err)
	out := gate.dispatch(p, t.Context(), nil, nil, Event{Kind: "infer", ID: 9}, nil)
	require.ErrorIs(t, (<-out).fault, errPermit)

	require.Contains(t, requireFrames(t, box, 1)[0], `"stop":true`)
	require.Contains(t, requireFrames(t, stoppedBox, 1)[0], `"refuse"`)
}

// The grant is tested again where the permit is spent: a permit that outlives
// the lease writes nothing.
func TestAttemptGatePermitDoesNotOutliveTheGrant(t *testing.T) {
	gate, box, ctx := newTestGate(t, &gateHost{}, 40*time.Millisecond, nil)
	p, err := gate.permit(false)
	require.NoError(t, err)
	<-ctx.Done()
	require.ErrorIs(t, context.Cause(ctx), ErrLease)
	err = gate.send(p, Response{Kind: "reply", ID: 1})
	require.ErrorIs(t, err, ErrLease)
	require.True(t, fatalSend(err))
	requireFrames(t, box, 0)
}

// A cancelled attempt passes no authority test, even when the host would agree.
func TestAttemptGateCancelledAttemptGetsNoPermit(t *testing.T) {
	startup := errors.New("startup ended")
	var startupCause atomic.Pointer[error]
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	box := &gateBox{}
	gate := newAttemptGate(attemptGateConfig{
		ctx: ctx, parent: t.Context(), cancel: cancel, box: box, maxFrame: MaxFrame,
		host: &gateHost{}, lease: time.Minute, started: time.Now(),
		startupCause: func() error {
			if e := startupCause.Load(); e != nil {
				return *e
			}
			return nil
		},
		stopped:     func() bool { return false },
		writeFailed: func(error) {},
	})
	defer gate.stop()
	defer gate.closeWriter()

	startupCause.Store(&startup)
	_, err := gate.permit(false)
	require.ErrorIs(t, err, startup)
	require.ErrorIs(t, context.Cause(ctx), startup, "a startup failure ends the attempt")
	lost, wrote := gate.heartbeat(new(heartbeatSequence), func() bool { return true })
	require.ErrorIs(t, lost, startup)
	require.NoError(t, wrote)
	requireFrames(t, box, 0)
}

// A heartbeat is written only after the host renewed the lease.
func TestAttemptGateHeartbeatFollowsRenewal(t *testing.T) {
	host := &gateHost{}
	gate, box, _ := newTestGate(t, host, time.Minute, nil)
	var sent heartbeatSequence

	lost, wrote := gate.heartbeat(&sent, func() bool { return true })
	require.NoError(t, lost)
	require.NoError(t, wrote)
	require.Equal(t, 1, gate.renewals())

	// Renewed, but the box is owed no heartbeat: nothing is written.
	lost, wrote = gate.heartbeat(&sent, func() bool { return false })
	require.NoError(t, lost)
	require.NoError(t, wrote)
	require.Equal(t, 2, gate.renewals())

	host.refuse(ErrRevoked)
	lost, wrote = gate.heartbeat(&sent, func() bool { return true })
	require.ErrorIs(t, lost, ErrLease)
	require.NoError(t, wrote)

	frames := requireFrames(t, box, 1)
	require.Contains(t, frames[0], `"heartbeat"`)
}

// A dispatch asks the host through the lease controller, so a refusal the
// host gave to any call stops it; and a spent permit starts no callback.
func TestAttemptGateDispatchAsksThroughTheController(t *testing.T) {
	host := &gateHost{}
	gate, _, _ := newTestGate(t, host, time.Minute, nil)
	var modelCalls atomic.Int32
	in := Input{Instructions: "x", Parts: []string{"x"}, Model: "m", MaxTokens: 16, MaxTurns: 1}
	newTestLoop := func() *exchangeLoop {
		loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
			modelCalls.Add(1)
			return Answer{Text: "done"}, CallbackError{}
		}, nil, limitCodec{got: new(int)})
		require.NoError(t, err)
		return loop
	}
	infer := Event{Kind: "infer", ID: 1, Route: "inference", Query: "none", Body: []byte(`{"valid":true}`)}

	p, err := gate.permit(false)
	require.NoError(t, err)
	out := <-gate.dispatch(p, t.Context(), newTestLoop(), nil, infer, nil)
	require.NoError(t, out.fault)
	require.Equal(t, int32(1), modelCalls.Load())

	// The same permit starts nothing more.
	out = <-gate.dispatch(p, t.Context(), newTestLoop(), nil, infer, nil)
	require.ErrorIs(t, out.fault, errPermit)
	require.Equal(t, int32(1), modelCalls.Load())

	// The host refuses after the permit was given: the callback's own
	// authority check, made through the controller, stops it.
	p, err = gate.permit(false)
	require.NoError(t, err)
	host.refuse(ErrRevoked)
	out = <-gate.dispatch(p, t.Context(), newTestLoop(), nil, infer, nil)
	require.ErrorIs(t, out.fault, ErrLease)
	require.Equal(t, "refuse", out.reply.Kind)
	require.Equal(t, int32(1), modelCalls.Load())
}

// landingHost is an Authority that runs a hook while the host is being asked,
// to stand for something that ends the attempt during the authority call.
type landingHost struct{ during func() }

func (h landingHost) Check(context.Context) error      { h.during(); return nil }
func (h landingHost) CheckLease(context.Context) error { h.during(); return nil }

// A startup failure that lands while the host renews the lease stops the
// heartbeat frame that would follow. See PROTOCOL.md, "One emit gate for
// attempt mode".
func TestAttemptGateHeartbeatStopsWhenTheAttemptEndsDuringRenewal(t *testing.T) {
	startup := errors.New("startup ended during renewal")
	var startupCause atomic.Pointer[error]
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	box := &gateBox{}
	gate := newAttemptGate(attemptGateConfig{
		ctx: ctx, parent: t.Context(), cancel: cancel, box: box, maxFrame: MaxFrame,
		host:  landingHost{during: func() { startupCause.Store(&startup) }},
		lease: time.Minute, started: time.Now(),
		startupCause: func() error {
			if e := startupCause.Load(); e != nil {
				return *e
			}
			return nil
		},
		stopped:     func() bool { return false },
		writeFailed: func(error) {},
	})
	defer gate.stop()
	defer gate.closeWriter()

	lost, wrote := gate.heartbeat(new(heartbeatSequence), func() bool { return true })
	require.ErrorIs(t, lost, startup)
	require.NoError(t, wrote)
	requireFrames(t, box, 0)
}

// Accepting the box's terminal frame is an effect: it runs the authority test
// and spends the permit, so no earlier permit survives it and a refusing host
// stops it. See PROTOCOL.md, "One emit gate for attempt mode".
func TestAttemptGateAcceptsATerminalFrameOnlyWithAuthority(t *testing.T) {
	host := &gateHost{}
	gate, box, _ := newTestGate(t, host, time.Minute, nil)

	earlier, err := gate.permit(false)
	require.NoError(t, err)
	require.NoError(t, gate.accept(false))
	require.ErrorIs(t, gate.send(earlier, Response{Kind: "reply", ID: 1}), errPermit, "acceptance spends the gate")
	require.NoError(t, gate.accept(true), "the answer to the host's stop needs only the lease")

	host.refuse(ErrRevoked)
	require.ErrorIs(t, gate.accept(false), ErrLease)
	require.ErrorIs(t, gate.accept(true), ErrLease)
	requireFrames(t, box, 0)
}

// A heartbeat counts as sent only once the box can receive it, so the box
// cannot acknowledge one that was never queued. See PROTOCOL.md, "Sent means
// queued".
func TestAHeartbeatThatCannotBeQueuedIsNotCounted(t *testing.T) {
	gate, _, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
	var sent heartbeatSequence
	emit := func() bool { return true }
	lost, wrote := gate.heartbeat(&sent, emit)
	require.NoError(t, lost)
	require.NoError(t, wrote)
	require.EqualValues(t, 1, sent.Load())

	gate.closeWriter()
	lost, wrote = gate.heartbeat(&sent, emit)
	require.NoError(t, lost)
	require.ErrorIs(t, wrote, errWorkerWrite)
	require.EqualValues(t, 1, sent.Load())
}

// A program grant that runs out while the host is asked is a refused program
// call, not lost authority. See PROTOCOL.md, "Program grants extending HOST-2
// (E4)".
func TestAGrantThatEndsDuringTheAuthorityCheckIsNotALostLease(t *testing.T) {
	lc := newLeaseController(&blockingAuthority{checkFn: func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}}, time.Minute, time.Time{}, time.Now(), func(error) {})
	defer lc.stop()
	callCtx, stop := context.WithTimeoutCause(t.Context(), 20*time.Millisecond, ErrGrant)
	defer stop()
	_, err := authorizeDispatch(callCtx, callCtx, dispatchAuthority{lc})
	require.ErrorIs(t, err, ErrGrant)
	require.NotErrorIs(t, err, ErrLease)
	require.NoError(t, lc.refused())
}

// The same holds for the attempt: a permit that outlives it writes nothing, and
// the attempt ends with why it was cancelled instead of draining the box.
func TestAttemptGatePermitDoesNotOutliveTheAttempt(t *testing.T) {
	gate, box, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
	p, err := gate.permit(false)
	require.NoError(t, err)
	gate.cancel(context.Canceled)
	err = gate.send(p, Response{Kind: "reply", ID: 1})
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, fatalSend(err))
	requireFrames(t, box, 0)
}

// PROTOCOL.md, "Stable error codes" (C7): an authority call that ran into the
// expiry of the grant reports why the attempt was cancelled when it was.
func TestAttemptGateReportsTheCancellationAndNotTheExpiry(t *testing.T) {
	gate, _, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
	require.Equal(t, ErrLease, gate.lost(ErrLease))
	gate.cancel(ErrRevoked)
	require.ErrorIs(t, gate.lost(ErrLease), ErrRevoked)
}
