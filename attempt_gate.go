package agenttether

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// errPermit reports a frame or dispatch offered to the attempt gate without a
// permit it can accept: none, one already spent, one that a later permit
// replaced, or a lease-only permit for a frame that needs the host's full
// consent. It is joined with ErrLease, so the attempt ends as one that lost
// its authority, and nothing is written.
var errPermit = errors.New("attempt gate: no current permit for this effect")

// attemptGate is the only way an attempt-mode run reaches its box or starts a
// host callback. It alone holds the frame writer and the lease controller, so
// the supervise state machine cannot write a frame, begin a dispatch or accept
// the box's terminal frame except through a permit, and a permit is made only
// where the authority test passed.
//
// The authority test (permit) is: the attempt, its parent and its startup are
// not cancelled; the host answers the check through the lease controller; the
// grant is still live when that answer is consumed; and no cancellation landed
// while the host was being asked. A permit is consumed once, by the effect
// that follows it, and the grant is tested again at that moment.
//
// The gate is used by the supervise goroutine only. Dispatch goroutines ask
// the host through the dispatchAuthority the gate hands them.
type attemptGate struct {
	writer *frameWriter
	lc     *leaseController
	ctx    context.Context
	parent context.Context
	cancel context.CancelCauseFunc
	// startupCause reports why the startup phase ended early, or nil.
	startupCause func() error
	// stopped reports that the host has asked the attempt to stop. From then
	// on the host's consent to continue is moot and only the lease is tested.
	stopped func() bool

	seq   uint64
	spent bool
}

// attemptPermit is proof that the authority test passed for the next effect.
// Only attemptGate.permit makes one; the zero value is refused.
type attemptPermit struct {
	gate      *attemptGate
	seq       uint64
	leaseOnly bool
}

// attemptGateConfig is what an attempt gives its gate. The gate builds the
// frame writer for box and the lease controller for host from it; neither is
// handed back.
type attemptGateConfig struct {
	ctx, parent  context.Context
	cancel       context.CancelCauseFunc
	box          io.WriteCloser
	maxFrame     int
	host         Authority
	lease        time.Duration
	ceiling      time.Time
	started      time.Time
	startupCause func() error
	stopped      func() bool
	// writeFailed is told when a queued frame could not be written to box.
	writeFailed func(error)
}

func newAttemptGate(c attemptGateConfig) *attemptGate {
	return &attemptGate{
		writer:       newFrameWriter(c.box, c.maxFrame, defaultWriteQueueCap, c.writeFailed),
		lc:           newLeaseController(c.host, c.lease, c.ceiling, c.started, c.cancel),
		ctx:          c.ctx,
		parent:       c.parent,
		cancel:       c.cancel,
		startupCause: c.startupCause,
		stopped:      c.stopped,
	}
}

// stop ends lease timing. It does not close the writer.
func (g *attemptGate) stop() { g.lc.stop() }

// writeFailure is why a queued frame could not be written to the box, once the
// writer has found that out.
func (g *attemptGate) writeFailure() error { return g.writer.failure() }

// settleWrites is writeFailure once the write that is running has ended (see
// frameWriter.settle). Nothing can be sent afterwards.
func (g *attemptGate) settleWrites(ctx context.Context, grace time.Duration) error {
	return g.writer.settle(ctx, grace)
}

// renewals reports how many times the host renewed the lease.
func (g *attemptGate) renewals() int { return g.lc.renewalCount() }

// ended returns why the attempt was cancelled, with a refusal the host gave
// before, or nil while it was not.
func (g *attemptGate) ended() error { return g.lc.ended(g.ctx) }

// verdict returns the error the attempt ends with (leaseController.verdict).
func (g *attemptGate) verdict(err error) error { return g.lc.verdict(err) }

// cancelled returns why the attempt may not go on, if anything ended it.
func (g *attemptGate) cancelled() error {
	if cause := g.ended(); cause != nil {
		return cause
	}
	if cause := g.lc.ended(g.parent); cause != nil {
		return cause
	}
	if cause := g.startupCause(); cause != nil {
		g.cancel(cause)
		return cause
	}
	return nil
}

// lost returns why an authority call failed: why the attempt was cancelled, if
// it was, and otherwise err.
func (g *attemptGate) lost(err error) error {
	if cause := g.cancelled(); cause != nil {
		return cause
	}
	return err
}

// permit runs the authority test. leaseOnly asks the host only whether the
// lease stands (CheckLease); it is for the reply that carries the host's own
// stop and for accepting the box's answer to it.
func (g *attemptGate) permit(leaseOnly bool) (attemptPermit, error) {
	g.spent = true // a failed test leaves no usable permit behind
	if err := g.cancelled(); err != nil {
		return attemptPermit{}, err
	}
	if err := g.lc.check(g.ctx, leaseOnly); err != nil {
		return attemptPermit{}, g.lost(err)
	}
	// The authority call may block; a cancellation that lands during it
	// must stop the frame or dispatch that follows.
	if err := g.cancelled(); err != nil {
		return attemptPermit{}, err
	}
	g.seq++
	g.spent = false
	return attemptPermit{gate: g, seq: g.seq, leaseOnly: leaseOnly}, nil
}

// spend consumes p for one effect. needsHost is set for an effect that
// requires the host's full consent, which a lease-only permit does not carry.
func (g *attemptGate) spend(p attemptPermit, needsHost bool) error {
	if p.gate != g || g.spent || p.seq != g.seq || (p.leaseOnly && needsHost) {
		g.spent = true
		return fmt.Errorf("%w: %w", ErrLease, errPermit)
	}
	g.spent = true
	// The answer behind p is consumed here, so the attempt and its grant are
	// tested here: hooks and formatting may have run since the permit.
	if err := g.cancelled(); err != nil {
		return err
	}
	return g.lc.live(time.Now())
}

// send writes one reply frame on the strength of p. A reply that does not
// carry the host's stop needs a full permit.
func (g *attemptGate) send(p attemptPermit, reply Response) error {
	if err := g.spend(p, !reply.Stop && !g.stopped()); err != nil {
		return err
	}
	return g.writer.enqueue(reply)
}

// accept takes the box's terminal frame as the attempt's outcome. It is an
// effect like any other: it runs the authority test and spends the permit, so
// an outcome is never accepted on an answer whose grant has since run out.
// leaseOnly is for the box's answer to the host's own stop.
func (g *attemptGate) accept(leaseOnly bool) error {
	p, err := g.permit(leaseOnly)
	if err != nil {
		return err
	}
	return g.spend(p, !leaseOnly)
}

// deliver queues a tool result on the strength of p and settles its audit
// record from what happens here, so the record cannot say something the gate
// did not do. The program grant is tested at this point, after the permit is
// spent and with nothing but the queueing after it: the authority call behind
// p may have blocked, and a result must not reach the box once its grant has
// ended.
//
// refused is why the program grant no longer covers the result. For ErrGrant a
// refusal frame is queued in the result's place; for a program that has exited
// (ErrTeardown) nothing is queued. err is a failure to spend p or to queue.
func (g *attemptGate) deliver(p attemptPermit, reply Response, d *toolDelivery) (refused, err error) {
	if d == nil {
		return nil, g.send(p, reply)
	}
	if err := g.spend(p, !reply.Stop && !g.stopped()); err != nil {
		d.settle(err)
		return nil, err
	}
	if lost := d.lost(time.Now().UTC()); lost != nil {
		// The record is written last: its hooks may take a while, and nothing
		// may come between the test and the queueing.
		if !errors.Is(lost, ErrTeardown) {
			err = g.writer.enqueue(Response{Kind: "refuse", ID: reply.ID, Category: refusalCategory(lost)})
		}
		d.settle(lost)
		return lost, err
	}
	err = g.writer.enqueue(reply)
	d.settle(err)
	return nil, err
}

// start writes the start frame. It is the first effect of an attempt and runs
// the authority test itself.
func (g *attemptGate) start(frame Start) error {
	p, err := g.permit(false)
	if err != nil {
		return err
	}
	if err := g.spend(p, true); err != nil {
		return err
	}
	if err := g.writer.enqueue(frame); err != nil {
		if cause := g.cancelled(); cause != nil {
			return cause
		}
		if errors.Is(err, ErrSize) {
			return err
		}
		return errors.Join(ErrTransport, err)
	}
	return nil
}

// heartbeat renews the lease with the host and, when the box is still owed
// heartbeats (emit), tells the box so. A renewal the host refuses, or one whose
// grant is no longer live, ends the attempt (lost); wrote reports a heartbeat
// frame that could not be queued.
func (g *attemptGate) heartbeat(sent *heartbeatSequence, emit func() bool) (lost, wrote error) {
	g.spent = true
	if cause := g.startupCause(); cause != nil {
		g.cancel(cause)
		return cause, nil
	}
	if err := g.lc.renew(g.ctx); err != nil {
		return g.lost(err), nil
	}
	// The renewal may block; a cancellation that lands during it, or a grant
	// that ran out meanwhile, must stop the frame that follows.
	if err := g.cancelled(); err != nil {
		return err, nil
	}
	if err := g.lc.live(time.Now()); err != nil {
		return err, nil
	}
	if !emit() {
		return nil, nil
	}
	return nil, sent.issue(func(id int) error {
		return g.writer.enqueue(Response{Kind: "heartbeat", ID: id})
	})
}

// dispatch starts the host callback for event on the strength of p and
// returns the channel its outcome arrives on. The callback asks the host
// through the lease controller, never the host directly.
func (g *attemptGate) dispatch(p attemptPermit, callCtx context.Context, loop *exchangeLoop, cm *codeModeState, event Event, tel *attemptTelemetry) chan dispatchResult {
	out := make(chan dispatchResult, 1)
	if err := g.spend(p, true); err != nil {
		out <- dispatchResult{fault: err}
		return out
	}
	auth := dispatchAuthority{g.lc}
	go func() {
		// A program's call is also checked and recorded when it was cancelled:
		// invokeProgramTool tests the context before it runs anything.
		if cause := context.Cause(callCtx); cause != nil && event.Provenance == nil {
			out <- dispatchResult{fault: cause}
			return
		}
		out <- dispatch(callCtx, auth, loop, cm, event, tel)
	}()
	return out
}

// closeWriter stops the frame writer. Nothing is written afterwards.
func (g *attemptGate) closeWriter() { g.writer.close() }

// fatalSend reports a send failure that ends the attempt with that error: the
// frame does not fit, the attempt was cancelled, or the authority behind its
// permit is gone. Only a write the box did not take is not fatal: the attempt
// drains it.
func fatalSend(err error) bool { return !errors.Is(err, errWorkerWrite) }
