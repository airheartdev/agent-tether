package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

// errChunkDeliveryAborted reports that an output chunk was not handed to the
// box loop because delivery was aborted.
var errChunkDeliveryAborted = errors.New("program output chunk delivery aborted")

// chunkStallBound is how long the box loop may leave one output chunk
// untaken once nothing else bounds the wait: for a scratch tool's output, and
// for the last chunks of a program that has already exited. The loop takes a
// chunk as soon as it has written the previous frame, so only a stalled loop
// reaches the bound.
const chunkStallBound = 5 * time.Second

// chunkDelivery hands one local tool's output chunks to the box loop in
// order. A chunk is numbered only once the loop has taken it, so an aborted
// delivery leaves no gap in the sequence the host checks, and the chunks taken
// before the abort stay delivered.
type chunkDelivery struct {
	requestID int
	chunks    chan<- localOutputChunk

	mu  sync.Mutex // serializes send and guards seq
	seq int

	// sendBound, when positive, is the longest one send waits for the box
	// loop, in nanoseconds; a send that reaches it aborts the delivery.
	sendBound atomic.Int64

	abortOnce sync.Once
	aborted   chan struct{}
	cause     error // written before aborted is closed
}

func newChunkDelivery(requestID int, chunks chan<- localOutputChunk) *chunkDelivery {
	return &chunkDelivery{requestID: requestID, chunks: chunks, aborted: make(chan struct{})}
}

// send hands one chunk to the box loop and waits until the loop takes it or
// delivery is aborted. After an abort it returns errChunkDeliveryAborted
// without sending.
func (d *chunkDelivery) send(stream, encoding, data string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.aborted:
		return d.abortErr()
	default:
	}
	if d.chunks == nil {
		d.seq++
		return nil
	}
	chunk := localOutputChunk{
		RequestID: d.requestID,
		Seq:       d.seq + 1,
		Stream:    stream,
		Encoding:  encoding,
		Data:      data,
	}
	var stalled <-chan time.Time
	bound := time.Duration(d.sendBound.Load())
	if bound > 0 {
		timer := time.NewTimer(bound)
		defer timer.Stop()
		stalled = timer.C
	}
	select {
	case d.chunks <- chunk:
		d.seq++
		return nil
	case <-d.aborted:
		return d.abortErr()
	case <-stalled:
		d.abort(fmt.Errorf("output chunk not taken by the box loop within %v: %w", bound, os.ErrDeadlineExceeded))
		return d.abortErr()
	}
}

// boundSends makes every later send wait at most bound for the box loop. A
// send that reaches the bound aborts the delivery, so the chunk and whatever
// follows it are accounted for as dropped and the chunks already taken stay
// delivered.
func (d *chunkDelivery) boundSends(bound time.Duration) { d.sendBound.Store(int64(bound)) }

// abortWhenDone aborts the delivery when ctx ends, and returns the function
// that withdraws that once the tool has finished.
func (d *chunkDelivery) abortWhenDone(ctx context.Context) (stop func() bool) {
	return context.AfterFunc(ctx, func() { d.abort(context.Cause(ctx)) })
}

// abort makes a send that is waiting, and every later send, fail. It does not
// wait for a send in progress.
func (d *chunkDelivery) abort(cause error) {
	d.abortOnce.Do(func() {
		d.cause = cause
		close(d.aborted)
	})
}

func (d *chunkDelivery) abortErr() error {
	if d.cause == nil {
		return errChunkDeliveryAborted
	}
	return fmt.Errorf("%w: %w", errChunkDeliveryAborted, d.cause)
}

// abortableSink is a program output writer whose chunk delivery the executor
// can abort when the writer is stuck handing a chunk to the box loop.
type abortableSink struct {
	io.Writer
	delivery *chunkDelivery
}

var _ tether.OutputDrainAborter = abortableSink{}

// AbortOutputDrain implements tether.OutputDrainAborter.
func (s abortableSink) AbortOutputDrain(cause error) { s.delivery.abort(cause) }

// withCleanupFailure records, in a local tool's audited result, that files the
// run left in scratch could not be removed. The run becomes a failed tool
// result the model can act on, since the files still use scratch capacity; it
// does not end the attempt.
func withCleanupFailure(payload tether.LocalAuditPayload, cleanupErr error) tether.LocalAuditPayload {
	if cleanupErr == nil {
		return payload
	}
	msg := fmt.Sprintf("program cleanup incomplete: %v", cleanupErr)
	if payload.Error != "" {
		msg = payload.Error + "; " + msg
	}
	payload.Error, _ = tether.TruncateUTF8(strings.ToValidUTF8(msg, "\uFFFD"), 1024)
	payload.Status = "error"
	if payload.FailureKind == "" {
		payload.FailureKind = string(tether.ProgramFailureExit)
	}
	if payload.ExitCode != nil && *payload.ExitCode == 0 {
		payload.ExitCode = nil
	}
	return payload
}
