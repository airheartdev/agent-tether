// Package telqueue implements the shared bounded asynchronous telemetry
// worker pool and per-attempt FIFO queue used by both the root host telemetry
// layer and the OpenTelemetry adapter.
package telqueue

import (
	"context"
	"sync"
	"time"
)

const (
	defaultMaxWorkers = 8
	minMaxReadyQueues = 1024
)

// Abandoner is optionally implemented by telemetry recorders that own
// independent asynchronous queues so outer teardown can clean them up even if
// a queued End callback is abandoned.
type Abandoner interface {
	AbandonTelemetry()
}

type pendingCall struct {
	run     func()
	started bool
	expired bool
	prev    *pendingCall
	next    *pendingCall
}

type pendingTask struct {
	run  func()
	next *pendingTask
}

// Pool executes asynchronous telemetry queues and bounded synchronous hooks
// with a strict upper bound on concurrent worker goroutines across attempts.
// Idle workers exit as soon as no work is queued; if all workers are blocked
// in hung hooks or exporters, additional attempts do not spawn extra
// goroutines.
type Pool struct {
	mu            sync.Mutex
	maxWorkers    int
	maxReady      int
	active        int
	readyHead     *Queue
	readyTail     *Queue
	readyCount    int
	callHead      *pendingCall
	callTail      *pendingCall
	callCount     int
	taskHead      *pendingTask
	taskTail      *pendingTask
	taskCount     int
	reservedTasks int
	preferTask    bool
}

// NewPool creates a Pool bounded to at most maxWorkers concurrent worker
// goroutines. Non-positive values use the default bound.
func NewPool(maxWorkers int) *Pool {
	if maxWorkers <= 0 {
		maxWorkers = defaultMaxWorkers
	}
	maxReady := maxWorkers * 64
	if maxReady < minMaxReadyQueues {
		maxReady = minMaxReadyQueues
	}
	return &Pool{
		maxWorkers: maxWorkers,
		maxReady:   maxReady,
	}
}

// ActiveWorkers returns the current number of live worker goroutines in p.
func (p *Pool) ActiveWorkers() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

func (p *Pool) pushReadyLocked(q *Queue) {
	if q.scheduled {
		return
	}
	q.scheduled = true
	q.prev = p.readyTail
	q.next = nil
	if p.readyTail != nil {
		p.readyTail.next = q
	} else {
		p.readyHead = q
	}
	p.readyTail = q
	p.readyCount++
}

func (p *Pool) popReadyLocked() *Queue {
	q := p.readyHead
	if q == nil {
		return nil
	}
	p.removeReadyLocked(q)
	return q
}

func (p *Pool) removeReadyLocked(q *Queue) {
	if !q.scheduled {
		return
	}
	if q.prev != nil {
		q.prev.next = q.next
	} else {
		p.readyHead = q.next
	}
	if q.next != nil {
		q.next.prev = q.prev
	} else {
		p.readyTail = q.prev
	}
	q.prev = nil
	q.next = nil
	q.scheduled = false
	p.readyCount--
}

func (p *Pool) pushCallLocked(pc *pendingCall) {
	pc.prev = p.callTail
	pc.next = nil
	if p.callTail != nil {
		p.callTail.next = pc
	} else {
		p.callHead = pc
	}
	p.callTail = pc
	p.callCount++
}

func (p *Pool) popCallLocked() *pendingCall {
	pc := p.callHead
	if pc == nil {
		return nil
	}
	p.removeCallLocked(pc)
	pc.started = true
	return pc
}

func (p *Pool) removeCallLocked(pc *pendingCall) {
	if pc.prev != nil {
		pc.prev.next = pc.next
	} else if p.callHead == pc {
		p.callHead = pc.next
	} else {
		return
	}
	if pc.next != nil {
		pc.next.prev = pc.prev
	} else if p.callTail == pc {
		p.callTail = pc.prev
	}
	pc.prev = nil
	pc.next = nil
	p.callCount--
}

func (p *Pool) pushTaskLocked(pt *pendingTask) {
	pt.next = nil
	if p.taskTail != nil {
		p.taskTail.next = pt
	} else {
		p.taskHead = pt
	}
	p.taskTail = pt
	p.taskCount++
}

func (p *Pool) popTaskLocked() *pendingTask {
	pt := p.taskHead
	if pt == nil {
		return nil
	}
	p.taskHead = pt.next
	if p.taskHead == nil {
		p.taskTail = nil
	}
	pt.next = nil
	p.taskCount--
	return pt
}

// Reservation holds a pre-allocated task slot in a Pool so a subsequent Submit
// cannot fail due to pool saturation. Every acquired Reservation must
// eventually be consumed by Submit or released via Release.
type Reservation struct {
	pool *Pool
	used bool
}

// Reserve pre-allocates one pending task slot on p so a subsequent
// Reservation.Submit cannot fail due to pool saturation. It returns
// (nil, false) if p is nil or if the pool's pending and reserved task capacity
// has been reached.
func (p *Pool) Reserve() (*Reservation, bool) {
	if p == nil {
		return nil, false
	}
	p.mu.Lock()
	if p.taskCount+p.reservedTasks >= p.maxReady {
		p.mu.Unlock()
		return nil, false
	}
	p.reservedTasks++
	p.mu.Unlock()
	return &Reservation{pool: p}, true
}

// Submit consumes the reservation and schedules fn for bounded asynchronous
// execution on its pool. Because capacity was already reserved when r was
// acquired, Submit cannot fail due to pool saturation; it returns false only
// if r is nil, fn is nil, or the reservation was already submitted or released.
func (r *Reservation) Submit(fn func()) bool {
	if r == nil || r.pool == nil {
		return false
	}
	p := r.pool
	p.mu.Lock()
	if r.used {
		p.mu.Unlock()
		return false
	}
	r.used = true
	p.reservedTasks--
	if fn == nil {
		p.mu.Unlock()
		return false
	}
	p.pushTaskLocked(&pendingTask{run: fn})
	p.maybeSpawnWorkerLocked()
	p.mu.Unlock()
	return true
}

// Release returns an unused reservation back to its pool. It is safe to call
// on a nil, already-submitted, or already-released reservation.
func (r *Reservation) Release() {
	if r == nil || r.pool == nil {
		return
	}
	p := r.pool
	p.mu.Lock()
	if !r.used {
		r.used = true
		p.reservedTasks--
	}
	p.mu.Unlock()
}

// Submit schedules fn for bounded asynchronous execution on p independent of
// any per-attempt Queue. It returns false if p is nil, fn is nil, or the pool's
// pending and reserved task limit has been reached.
func (p *Pool) Submit(fn func()) bool {
	if p == nil || fn == nil {
		return false
	}
	p.mu.Lock()
	if p.taskCount+p.reservedTasks >= p.maxReady {
		p.mu.Unlock()
		return false
	}
	p.pushTaskLocked(&pendingTask{run: fn})
	p.maybeSpawnWorkerLocked()
	p.mu.Unlock()
	return true
}

func (p *Pool) maybeSpawnWorkerLocked() {
	if p.active >= p.maxWorkers {
		return
	}
	p.active++
	go p.runWorker()
}

func (p *Pool) runWorker() {
	for {
		p.mu.Lock()
		if pc := p.popCallLocked(); pc != nil {
			p.mu.Unlock()
			pc.run()
			continue
		}
		if p.taskHead != nil && (p.preferTask || p.readyHead == nil) {
			pt := p.popTaskLocked()
			p.preferTask = false
			p.mu.Unlock()
			pt.run()
			continue
		}
		q := p.popReadyLocked()
		if q == nil {
			if pt := p.popTaskLocked(); pt != nil {
				p.preferTask = false
				p.mu.Unlock()
				pt.run()
				continue
			}
			p.active--
			p.mu.Unlock()
			return
		}
		if p.taskHead != nil {
			p.preferTask = true
		}
		fn, ok := q.nextLocked()
		if !ok {
			if q.closed && !q.running {
				q.closeDoneLocked()
			}
			p.mu.Unlock()
			continue
		}
		q.running = true
		p.mu.Unlock()

		fn()

		p.mu.Lock()
		q.running = false
		if !q.abandoned && (len(q.items) > 0 || q.hasFinal) {
			// Round-robin across ready queues while keeping strict FIFO within q.
			p.pushReadyLocked(q)
		} else if q.closed || q.abandoned {
			q.closeDoneLocked()
		}
		p.mu.Unlock()
	}
}

// Call runs fn on pool's bounded workers and waits up to timeout for its
// result. If timeout expires before fn completes, Call returns (zero, false),
// removes the task if it has not started yet, and invokes onLate (if non-nil)
// on the worker if fn eventually returns after timeout.
func Call[T any](p *Pool, timeout time.Duration, fn func() T, onLate func(T)) (T, bool) {
	return CallWithCancel(p, timeout, fn, onLate, nil)
}

// CallWithCancel behaves like Call, additionally invoking onCancel (if
// non-nil) whenever fn will never execute (invalid arguments, saturated call
// queue, or timeout before a worker starts fn). Exactly one of the following
// occurs: CallWithCancel returns (val, true), onLate(val) runs after fn
// finishes, or onCancel() runs because fn never started.
func CallWithCancel[T any](p *Pool, timeout time.Duration, fn func() T, onLate func(T), onCancel func()) (T, bool) {
	var zero T
	if p == nil || fn == nil || timeout <= 0 {
		if onCancel != nil {
			onCancel()
		}
		return zero, false
	}
	done := make(chan struct{})
	var res T
	pc := &pendingCall{}
	pc.run = func() {
		val := fn()
		p.mu.Lock()
		wasExpired := pc.expired
		if !wasExpired {
			res = val
			close(done)
		}
		p.mu.Unlock()
		if wasExpired && onLate != nil {
			onLate(val)
		}
	}

	p.mu.Lock()
	if p.callCount >= p.maxReady {
		p.mu.Unlock()
		if onCancel != nil {
			onCancel()
		}
		return zero, false
	}
	p.pushCallLocked(pc)
	p.maybeSpawnWorkerLocked()
	p.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return res, true
	case <-timer.C:
		p.mu.Lock()
		select {
		case <-done:
			p.mu.Unlock()
			return res, true
		default:
			pc.expired = true
			notStarted := !pc.started
			if notStarted {
				p.removeCallLocked(pc)
			}
			p.mu.Unlock()
			if notStarted && onCancel != nil {
				onCancel()
			}
			return zero, false
		}
	}
}

// Queue executes enqueued telemetry callbacks sequentially (FIFO) on a shared
// bounded Pool without keeping an idle goroutine alive per attempt.
type Queue struct {
	pool   *Pool
	maxLen int

	items      []func()
	final      func()
	hasFinal   bool
	scheduled  bool
	running    bool
	closed     bool
	abandoned  bool
	doneClosed bool
	done       chan struct{}

	prev *Queue
	next *Queue
}

// NewQueue creates a Queue backed by pool and bounded to maxLen normal pending
// callbacks (excluding the reserved terminal final callback passed to
// CloseAndWait).
func NewQueue(pool *Pool, maxLen int) *Queue {
	if pool == nil {
		pool = NewPool(defaultMaxWorkers)
	}
	return &Queue{
		pool:   pool,
		maxLen: maxLen,
		done:   make(chan struct{}),
	}
}

func (q *Queue) closeDoneLocked() {
	if !q.doneClosed {
		q.doneClosed = true
		close(q.done)
	}
}

func (q *Queue) nextLocked() (func(), bool) {
	if q.abandoned {
		return nil, false
	}
	if len(q.items) > 0 {
		fn := q.items[0]
		q.items[0] = nil
		q.items = q.items[1:]
		if len(q.items) == 0 {
			q.items = nil
		}
		return fn, true
	}
	if q.hasFinal {
		fn := q.final
		q.final = nil
		q.hasFinal = false
		return fn, true
	}
	return nil, false
}

// Enqueue appends fn for FIFO asynchronous execution. Enqueue returns false
// and is a no-op if q is nil, fn is nil, the queue is closed or abandoned, or
// the pending limit has been reached.
func (q *Queue) Enqueue(fn func()) bool {
	if q == nil || fn == nil {
		return false
	}
	p := q.pool
	p.mu.Lock()
	if q.closed || q.abandoned || (q.maxLen > 0 && len(q.items) >= q.maxLen) {
		p.mu.Unlock()
		return false
	}
	if !q.running && !q.scheduled && p.readyCount >= p.maxReady {
		p.mu.Unlock()
		return false
	}
	q.items = append(q.items, fn)
	if !q.running && !q.scheduled {
		p.pushReadyLocked(q)
		p.maybeSpawnWorkerLocked()
	}
	p.mu.Unlock()
	return true
}

// Abandon immediately marks q closed and abandoned, drops all unstarted
// callbacks, removes q from its pool's ready list and unblocks any waiter.
func (q *Queue) Abandon() {
	if q == nil {
		return
	}
	_ = q.abandonIfNotDrained()
}

func (q *Queue) abandonIfNotDrained() bool {
	p := q.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if q.doneClosed && !q.abandoned {
		return true
	}
	q.closed = true
	q.abandoned = true
	q.items = nil
	q.final = nil
	q.hasFinal = false
	p.removeReadyLocked(q)
	q.closeDoneLocked()
	return false
}

func (q *Queue) wasDrained() bool {
	p := q.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	return !q.abandoned
}

// CloseAndWait marks the queue closed, schedules an optional reserved final
// callback (never dropped by maxLen), and waits up to timeout (or ctx's
// remaining deadline when ctx is active and expires sooner) for queued work to
// drain. It returns true if all queued work including final finished cleanly,
// or false if the queue was abandoned on timeout.
func (q *Queue) CloseAndWait(ctx context.Context, timeout time.Duration, final func()) bool {
	if q == nil {
		return true
	}
	p := q.pool
	p.mu.Lock()
	if q.abandoned {
		p.mu.Unlock()
		return false
	}
	q.closed = true
	if final != nil && !q.hasFinal && !q.doneClosed {
		q.final = final
		q.hasFinal = true
	}
	if !q.running && len(q.items) == 0 && !q.hasFinal {
		q.closeDoneLocked()
		p.mu.Unlock()
		return true
	}
	if !q.running && !q.scheduled {
		p.pushReadyLocked(q)
		p.maybeSpawnWorkerLocked()
	}
	done := q.done
	p.mu.Unlock()

	wait := timeout
	if ctx != nil && ctx.Err() == nil {
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl); rem < wait {
				wait = rem
			}
		}
	}
	if wait <= 0 {
		select {
		case <-done:
			return q.wasDrained()
		default:
			return q.abandonIfNotDrained()
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
		return q.wasDrained()
	case <-timer.C:
		return q.abandonIfNotDrained()
	}
}
