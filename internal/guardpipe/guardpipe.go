// Package guardpipe implements the synchronous deadline-tightening handshake
// between the watchdog process and PID 1 guard inside the sandbox container.
package guardpipe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

type deadlineOp uint8

const (
	deadlineTighten deadlineOp = iota
	deadlineExpire
)

type deadlineReq struct {
	op       deadlineOp
	deadline time.Time
	reply    chan bool
}

// DeadlineTimer owns an absolute deadline timer on one dedicated goroutine.
// It samples time inside the owning goroutine, resets timers against the
// absolute deadline, and never drains an already-expired timer.
type DeadlineTimer struct {
	now      func() time.Time
	onExpire func()
	reqCh    chan deadlineReq
	stopCh   chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// NewDeadlineTimer starts a DeadlineTimer that invokes onExpire at deadline.
func NewDeadlineTimer(deadline time.Time, now func() time.Time, onExpire func()) *DeadlineTimer {
	if now == nil {
		now = time.Now
	}
	t := &DeadlineTimer{
		now:      now,
		onExpire: onExpire,
		reqCh:    make(chan deadlineReq),
		stopCh:   make(chan struct{}),
		done:     make(chan struct{}),
	}
	initialNow := now()
	rem := deadline.Sub(initialNow)
	if rem <= 0 {
		if onExpire != nil {
			onExpire()
		}
		close(t.done)
		return t
	}
	timer := time.NewTimer(rem)
	go t.run(deadline, timer)
	return t
}

func (t *DeadlineTimer) run(deadline time.Time, timer *time.Timer) {
	defer close(t.done)
	defer timer.Stop()

	fire := func() {
		timer.Stop()
		if t.onExpire != nil {
			t.onExpire()
		}
	}

	for {
		select {
		case <-t.stopCh:
			return
		case <-timer.C:
			fire()
			return
		case req := <-t.reqCh:
			select {
			case <-timer.C:
				fire()
				req.reply <- false
				return
			default:
			}
			switch req.op {
			case deadlineExpire:
				fire()
				req.reply <- false
				return
			case deadlineTighten:
				current := t.now()
				if !current.Before(deadline) {
					fire()
					req.reply <- false
					return
				}
				if req.deadline.Before(deadline) {
					rem := req.deadline.Sub(current)
					if rem <= 0 {
						fire()
						req.reply <- false
						return
					}
					if !timer.Stop() {
						fire()
						req.reply <- false
						return
					}
					deadline = req.deadline
					timer.Reset(rem)
				}
				req.reply <- true
			}
		}
	}
}

// Tighten narrows the owning goroutine's absolute deadline if earlier than the
// current deadline. It samples time inside the owning goroutine and returns
// false if the current or requested deadline has already expired or the timer
// was stopped.
func (t *DeadlineTimer) Tighten(deadline time.Time) bool {
	reply := make(chan bool, 1)
	select {
	case <-t.done:
		return false
	case t.reqCh <- deadlineReq{op: deadlineTighten, deadline: deadline, reply: reply}:
		return <-reply
	}
}

// Expire triggers expiry once on the owning goroutine unless already stopped or expired.
func (t *DeadlineTimer) Expire() {
	reply := make(chan bool, 1)
	select {
	case <-t.done:
	case t.reqCh <- deadlineReq{op: deadlineExpire, reply: reply}:
		<-reply
	}
}

// Stop shuts down the owning goroutine and waits for it to exit so onExpire cannot run afterward.
func (t *DeadlineTimer) Stop() {
	t.stopOnce.Do(func() {
		close(t.stopCh)
	})
	<-t.done
}

const (
	ackOK       byte = 1
	ackExpired  byte = 2
	ackRejected byte = 3
)

var (
	// ErrDeadlineExpired reports that the requested or existing guard deadline
	// had already elapsed by the time PID 1 processed the tightening request.
	ErrDeadlineExpired = errors.New("guard deadline already expired")
	// ErrDeadlineRejected reports that PID 1 rejected the tightening request
	// (invalid timestamp, extension past the box ceiling, or invalid confirmation).
	ErrDeadlineRejected = errors.New("guard deadline rejected")
)

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// Serve handles a single deadline-tightening request from the watchdog on req,
// installs the tightened absolute deadline via tighten, and writes a 9-byte acknowledgement (status + effective
// deadline in Unix ms) to ack. Clean EOF on req before any byte is read returns
// nil (no tightening requested).
func Serve(req io.Reader, ack io.Writer, initialDeadline time.Time, tighten func(time.Time) bool) error {
	var buf [8]byte
	if _, err := io.ReadFull(req, buf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		_ = writeAck(ack, ackRejected, 0)
		return fmt.Errorf("read guard deadline request: %w", err)
	}
	ms := int64(binary.LittleEndian.Uint64(buf[:]))
	if ms <= 0 {
		_ = writeAck(ack, ackRejected, 0)
		return ErrDeadlineRejected
	}
	attemptDeadline := time.UnixMilli(ms)
	if attemptDeadline.After(initialDeadline) {
		_ = writeAck(ack, ackRejected, 0)
		return ErrDeadlineRejected
	}
	// The acknowledgement says the deadline is installed, so it is never
	// written without something that installs it.
	if tighten == nil {
		_ = writeAck(ack, ackRejected, 0)
		return ErrDeadlineRejected
	}
	if !tighten(attemptDeadline) {
		_ = writeAck(ack, ackExpired, attemptDeadline.UnixMilli())
		return ErrDeadlineExpired
	}
	if err := writeAck(ack, ackOK, attemptDeadline.UnixMilli()); err != nil {
		return fmt.Errorf("write guard deadline ack: %w", err)
	}
	return nil
}

// Install sends attemptDeadline to PID 1 on req and blocks until PID 1 returns
// a valid confirmation on ack with an installed deadline <= attemptDeadline.
// When ioDeadline is non-zero, both req and ack must support deadlines and
// deadline setup errors fail closed before any I/O is attempted.
func Install(req io.Writer, ack io.Reader, attemptDeadline time.Time, ioDeadline time.Time) error {
	ms := attemptDeadline.UnixMilli()
	if ms <= 0 {
		return ErrDeadlineRejected
	}
	if !ioDeadline.IsZero() {
		wd, ok := req.(writeDeadliner)
		if !ok {
			return fmt.Errorf("set guard deadline write deadline: %w", os.ErrNoDeadline)
		}
		if err := wd.SetWriteDeadline(ioDeadline); err != nil {
			return fmt.Errorf("set guard deadline write deadline: %w", err)
		}
		rd, ok := ack.(readDeadliner)
		if !ok {
			return fmt.Errorf("set guard deadline read deadline: %w", os.ErrNoDeadline)
		}
		if err := rd.SetReadDeadline(ioDeadline); err != nil {
			return fmt.Errorf("set guard deadline read deadline: %w", err)
		}
	}
	var reqBuf [8]byte
	binary.LittleEndian.PutUint64(reqBuf[:], uint64(ms))
	if err := writeAll(req, reqBuf[:]); err != nil {
		return fmt.Errorf("write guard deadline request: %w", err)
	}
	var resp [9]byte
	if _, err := io.ReadFull(ack, resp[:]); err != nil {
		return fmt.Errorf("read guard deadline ack: %w", err)
	}
	installedMs := int64(binary.LittleEndian.Uint64(resp[1:9]))
	switch resp[0] {
	case ackOK:
		if installedMs <= 0 || installedMs > ms {
			return ErrDeadlineRejected
		}
		return nil
	case ackExpired:
		return ErrDeadlineExpired
	case ackRejected:
		return ErrDeadlineRejected
	default:
		return fmt.Errorf("unexpected guard deadline ack status %d: %w", resp[0], ErrDeadlineRejected)
	}
}

func writeAck(w io.Writer, status byte, deadlineMs int64) error {
	var resp [9]byte
	resp[0] = status
	if deadlineMs > 0 {
		binary.LittleEndian.PutUint64(resp[1:9], uint64(deadlineMs))
	}
	return writeAll(w, resp[:])
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
