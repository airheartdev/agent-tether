package agenttether

import (
	"sync"
	"time"
)

type boxLeaseOp uint8

const (
	boxLeaseCheck boxLeaseOp = iota
	boxLeaseRenew
	boxLeaseSetAttemptAndRenew
)

type boxLeaseReq struct {
	op       boxLeaseOp
	deadline time.Time
	reply    chan BoxLeaseState
}

// BoxLeaseState is the lease as its owning goroutine saw it: either expired,
// with the exit code that names why (BoxLeaseExpired or BoxDeadlineExpired),
// or live, with the time sampled and the lease expiry then in force. Stopped
// reports a watchdog that Stop ended before it expired: nothing owns the
// lease any more, so it is neither live nor expired and carries no code.
type BoxLeaseState struct {
	Code        int
	Expired     bool
	Stopped     bool
	Now         time.Time
	LeaseExpiry time.Time
}

const (
	// BoxLeaseExpired is the code for a lease that ran out without renewal.
	BoxLeaseExpired = 123
	// BoxDeadlineExpired is the code for a passed box or attempt deadline.
	BoxDeadlineExpired = 124
)

// BoxLease owns the container watchdog's lease, box deadline, and attempt
// deadline timers on one dedicated goroutine. It samples time inside the owning
// goroutine, resets timers against absolute expiry, and never drains an already-
// expired timer. On timer expiry it terminates the child process directly
// (independent of any I/O) and signals exit code 123 (lease) or 124 (deadline)
// with no callbacks, generation checks, or shared mutable deadline state.
type BoxLease struct {
	lease       time.Duration
	boxDeadline time.Time
	now         func() time.Time
	terminate   func()
	reqCh       chan boxLeaseReq
	stopCh      chan struct{}
	expired     chan int
	done        chan struct{}
	stopOnce    sync.Once
	expireCode  int // written only by the owning goroutine before closing done
}

// NewBoxLease starts the watchdog. A zero boxDeadline means no box deadline.
// terminate runs at expiry, before the code is delivered on Expired: on the
// owning goroutine, or inside NewBoxLease when the lease or the deadline is
// already over.
func NewBoxLease(lease time.Duration, boxDeadline time.Time, now func() time.Time, terminate func()) *BoxLease {
	if now == nil {
		now = time.Now
	}
	l := &BoxLease{
		lease:       lease,
		boxDeadline: boxDeadline,
		now:         now,
		terminate:   terminate,
		reqCh:       make(chan boxLeaseReq),
		stopCh:      make(chan struct{}),
		expired:     make(chan int, 1),
		done:        make(chan struct{}),
	}
	initialNow := now()
	if !boxDeadline.IsZero() && !initialNow.Before(boxDeadline) {
		if terminate != nil {
			terminate()
		}
		l.expireCode = 124
		l.expired <- 124
		close(l.done)
		return l
	}
	if lease <= 0 {
		if terminate != nil {
			terminate()
		}
		l.expireCode = 123
		l.expired <- 123
		close(l.done)
		return l
	}
	leaseExpiry := initialNow.Add(lease)
	leaseTimer := time.NewTimer(leaseExpiry.Sub(initialNow))
	var boxTimer *time.Timer
	if !boxDeadline.IsZero() {
		boxTimer = time.NewTimer(boxDeadline.Sub(initialNow))
	}
	go l.run(leaseExpiry, leaseTimer, boxTimer)
	return l
}

func (l *BoxLease) run(leaseExpiry time.Time, leaseTimer, boxTimer *time.Timer) {
	defer close(l.done)
	defer leaseTimer.Stop()
	leaseC := leaseTimer.C

	var boxC <-chan time.Time
	if boxTimer != nil {
		defer boxTimer.Stop()
		boxC = boxTimer.C
	}

	var attemptTimer *time.Timer
	var attemptC <-chan time.Time
	var attemptDeadline time.Time
	hasAttemptDeadline := false
	defer func() {
		if attemptTimer != nil {
			attemptTimer.Stop()
		}
	}()

	checkAt := func(current time.Time) (int, bool) {
		if hasAttemptDeadline && !current.Before(attemptDeadline) {
			return 124, true
		}
		if !l.boxDeadline.IsZero() && !current.Before(l.boxDeadline) {
			return 124, true
		}
		if !current.Before(leaseExpiry) {
			return 123, true
		}
		return 0, false
	}

	checkTimersFired := func() (int, bool) {
		select {
		case <-attemptC:
			return 124, true
		case <-boxC:
			return 124, true
		default:
		}
		select {
		case <-leaseC:
			return 123, true
		default:
		}
		return 0, false
	}

	expire := func(code int) {
		leaseTimer.Stop()
		if boxTimer != nil {
			boxTimer.Stop()
		}
		if attemptTimer != nil {
			attemptTimer.Stop()
		}
		if l.terminate != nil {
			l.terminate()
		}
		l.expireCode = code
		l.expired <- code
	}

	for {
		select {
		case <-l.stopCh:
			return
		case <-attemptC:
			expire(124)
			return
		case <-boxC:
			expire(124)
			return
		case <-leaseC:
			expire(123)
			return
		case req := <-l.reqCh:
			if code, fired := checkTimersFired(); fired {
				expire(code)
				req.reply <- BoxLeaseState{Code: code, Expired: true}
				return
			}
			current := l.now()
			if code, exp := checkAt(current); exp {
				expire(code)
				req.reply <- BoxLeaseState{Code: code, Expired: true}
				return
			}
			switch req.op {
			case boxLeaseCheck:
				req.reply <- BoxLeaseState{Now: current, LeaseExpiry: leaseExpiry}
			case boxLeaseRenew:
				nextExpiry := current.Add(l.lease)
				if !resetOwnedTimerAt(&leaseTimer, &leaseC, nextExpiry, current) {
					expire(123)
					req.reply <- BoxLeaseState{Code: 123, Expired: true}
					return
				}
				leaseExpiry = nextExpiry
				req.reply <- BoxLeaseState{Now: current, LeaseExpiry: leaseExpiry}
			case boxLeaseSetAttemptAndRenew:
				if !resetOwnedTimerAt(&attemptTimer, &attemptC, req.deadline, current) {
					expire(124)
					req.reply <- BoxLeaseState{Code: 124, Expired: true}
					return
				}
				attemptDeadline = req.deadline
				hasAttemptDeadline = true
				nextExpiry := current.Add(l.lease)
				if !resetOwnedTimerAt(&leaseTimer, &leaseC, nextExpiry, current) {
					expire(123)
					req.reply <- BoxLeaseState{Code: 123, Expired: true}
					return
				}
				leaseExpiry = nextExpiry
				req.reply <- BoxLeaseState{Now: current, LeaseExpiry: leaseExpiry}
			}
		}
	}
}

func (l *BoxLease) send(req boxLeaseReq) BoxLeaseState {
	req.reply = make(chan BoxLeaseState, 1)
	select {
	case <-l.done:
		if l.expireCode != 0 {
			return BoxLeaseState{Code: l.expireCode, Expired: true}
		}
		return BoxLeaseState{Stopped: true}
	case l.reqCh <- req:
		return <-req.reply
	}
}

// Check reports the lease as of now, expiring it first if a timer or the
// clock says it is over.
func (l *BoxLease) Check() BoxLeaseState {
	return l.send(boxLeaseReq{op: boxLeaseCheck})
}

// Renew extends the lease by its full length from now. It reports false, with
// the expiry code, if the lease or a deadline is already over. After a Stop
// that came before any expiry it reports false with code zero.
func (l *BoxLease) Renew() (int, bool) {
	resp := l.send(boxLeaseReq{op: boxLeaseRenew})
	return resp.Code, !resp.Expired && !resp.Stopped
}

// SetAttemptAndRenew installs the attempt deadline and renews the lease in
// one step on the owning goroutine, so a delayed delivery cannot renew across
// an expiry. It reports an expiry or a stop like Renew.
func (l *BoxLease) SetAttemptAndRenew(deadline time.Time) (int, bool) {
	resp := l.send(boxLeaseReq{op: boxLeaseSetAttemptAndRenew, deadline: deadline})
	return resp.Code, !resp.Expired && !resp.Stopped
}

// Expired delivers the expiry code once, when the lease or a deadline ends.
func (l *BoxLease) Expired() <-chan int { return l.expired }

// Stop ends the watchdog without expiring it and waits for its goroutine.
func (l *BoxLease) Stop() {
	l.stopOnce.Do(func() {
		close(l.stopCh)
	})
	<-l.done
}

func resetOwnedTimerAt(t **time.Timer, ch *<-chan time.Time, expiry, current time.Time) bool {
	rem := expiry.Sub(current)
	if rem <= 0 {
		return false
	}
	if *t == nil {
		*t = time.NewTimer(rem)
	} else {
		if !(*t).Stop() {
			return false
		}
		(*t).Reset(rem)
	}
	*ch = (*t).C
	return true
}
