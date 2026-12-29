package agenttether

import "context"

// authLane lets the session owner run at most one authority call at a time for
// one purpose, and owns what becomes of a call that is withdrawn while it runs.
// A withdrawn call keeps the lane busy until the Authority method returns, so
// repeated Pause and Resume, or teardown, never stack concurrent calls on one
// lane. The owner goroutine is the only user; there are no locks.
type authLane struct {
	gen    uint64
	busy   bool
	stale  bool
	cancel context.CancelCauseFunc
}

// authVerdict is what the owner does with a finished authority call.
type authVerdict uint8

const (
	authIgnored authVerdict = iota // not this lane's current call
	authDropped                    // withdrawn while running; the result is discarded
	authFailed                     // authority was denied, or the session, grant or ceiling ended the call
	authGranted
)

// begin occupies the lane and returns the call's generation and a context the
// lane cancels when the call is withdrawn.
func (l *authLane) begin(parent context.Context) (uint64, context.Context) {
	l.gen++
	callCtx, cancel := context.WithCancelCause(parent)
	l.busy, l.stale, l.cancel = true, false, cancel
	return l.gen, callCtx
}

// invalidate withdraws the running call. The lane stays busy until the call
// returns and settle discards its result.
func (l *authLane) invalidate(cause error) {
	if l.cancel != nil {
		l.cancel(cause)
		l.cancel = nil
	}
	if l.busy {
		l.stale = true
	}
}

// abandon withdraws the running call and frees the lane at once. It is for
// lanes that never start another call afterwards; the late result is ignored.
func (l *authLane) abandon(cause error) {
	l.invalidate(cause)
	if l.busy {
		l.busy, l.stale = false, false
		l.gen++
	}
}

// settle frees the lane for the call numbered gen and says what its result is
// worth. A withdrawn call counts only when the session itself aborted it. The
// lane does not know what the host answered: settleAuth makes a refusal count
// even for a withdrawn call.
func (l *authLane) settle(gen uint64, err error, aborted bool) authVerdict {
	if !l.busy || gen != l.gen {
		return authIgnored
	}
	stale := l.stale
	l.busy, l.stale = false, false
	if l.cancel != nil {
		l.cancel(nil)
		l.cancel = nil
	}
	switch {
	case stale && !aborted:
		return authDropped
	case stale || err != nil:
		return authFailed
	}
	return authGranted
}
