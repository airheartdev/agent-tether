package main

import (
	"sync/atomic"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

// request is one CLI-originated (HTTP inference, MCP relay tool call) or
// program-originated (ProgramToolBridge) request awaiting a host reply.
// canceled, when non-nil, closes once the originator stops waiting.
// request and response are the box loop's request and reply, shared with
// insecure-dev.
type (
	request  = tether.BoxRequest
	response = tether.BoxReply
)

type deliveryResult struct {
	id  int
	err error
}

// sessionDeliverer decouples local HTTP/MCP reply writes from the runner event
// loop so stalled CLI connections cannot block heartbeats, shutdowns, or sibling
// requests, while bounding concurrent delivery goroutines.
type sessionDeliverer struct {
	slots    chan struct{}
	timeout  time.Duration
	results  chan deliveryResult
	inFlight atomic.Int32
}

func newSessionDeliverer(maxConcurrent int, timeout time.Duration) *sessionDeliverer {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	return &sessionDeliverer{
		slots:   make(chan struct{}, maxConcurrent),
		timeout: timeout,
		results: make(chan deliveryResult, maxConcurrent),
	}
}

func (d *sessionDeliverer) InFlight() int {
	return int(d.inFlight.Load())
}

// Results carries each delivery's outcome. A delivery stays in flight until
// the loop has taken its result and called Settle, so the loop never sees a
// request as finished before it has seen whether its reply was delivered.
func (d *sessionDeliverer) Results() <-chan deliveryResult {
	return d.results
}

// Settle marks one delivery, whose result the loop has just taken, finished.
func (d *sessionDeliverer) Settle() {
	d.inFlight.Add(-1)
}

func (d *sessionDeliverer) Deliver(id int, req request, resp response) error {
	select {
	case d.slots <- struct{}{}:
	default:
		return tether.ErrConcurrent
	}
	done := make(chan error, 1)
	resp.Delivered = done
	d.inFlight.Add(1)
	select {
	case req.Reply <- resp:
	default:
		d.inFlight.Add(-1)
		<-d.slots
		return tether.ErrTransport
	}
	go func() {
		err := awaitDelivery(done, d.timeout)
		// The slot is held until the result has room, so the slots bound every
		// goroutine that is still running.
		d.results <- deliveryResult{id: id, err: err}
		<-d.slots
	}()
	return nil
}

// awaitDelivery waits for a handler to report its write outcome, bounded by
// timeout.
func awaitDelivery(done <-chan error, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return tether.ErrTransport
	}
}

// deliverResponse hands one response to its waiting handler and waits for the
// write outcome. It is the synchronous form, used where the loop must know the
// outcome before its next step.
func deliverResponse(pending request, resp response, timeout time.Duration) error {
	done := make(chan error, 1)
	resp.Delivered = done
	pending.Reply <- resp
	return awaitDelivery(done, timeout)
}

// denyPendingAsync wakes every pending request handler in parallel with a
// denial response and closes the returned channel once all handlers complete
// delivery or the single shared teardown deadline expires.
func denyPendingAsync(pending map[int]request, body string, sharedDeadline time.Duration) <-chan struct{} {
	finished := make(chan struct{})
	if len(pending) == 0 {
		close(finished)
		return finished
	}
	if sharedDeadline <= 0 {
		sharedDeadline = time.Second
	}
	done := make(chan error, len(pending))
	remaining := 0
	for _, req := range pending {
		select {
		case req.Reply <- response{Body: body, Denied: true, Delivered: done}:
			remaining++
		default:
		}
	}
	if remaining == 0 {
		close(finished)
		return finished
	}
	go func() {
		defer close(finished)
		timer := time.NewTimer(sharedDeadline)
		defer timer.Stop()
		for remaining > 0 {
			select {
			case <-done:
				remaining--
			case <-timer.C:
				return
			}
		}
	}()
	return finished
}
