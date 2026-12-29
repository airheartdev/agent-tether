package main

import (
	"bytes"
	"errors"
	"io"
	"sync"
)

var (
	errCLIWriteQueueFull = errors.New("cli stdin write queue full")
	errCLIWriterClosed   = errors.New("cli stdin writer closed")
)

// cliWriter decouples CLI stdin writes from the runner event loop with bounded
// item and byte queues and immediate cancellation on Close.
type cliWriter struct {
	sink     io.WriteCloser
	maxItems int
	maxBytes int
	mu       sync.Mutex
	queue    []cliFrame
	queued   int
	closed   bool
	// writing is the message in the frame that is being written, or zero.
	writing int
	// lost is the lowest host message id in a frame that was not written,
	// because a write failed or the writer closed. Zero is none.
	lost      int
	wake      chan struct{}
	stop      chan struct{}
	errCh     chan error
	done      chan struct{}
	closeOnce sync.Once
}

func newCLIWriter(sink io.WriteCloser, maxItems, maxBytes int) *cliWriter {
	if maxItems < 1 {
		maxItems = 1
	}
	w := &cliWriter{
		sink:     sink,
		maxItems: maxItems,
		maxBytes: maxBytes,
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		errCh:    make(chan error, 1),
		done:     make(chan struct{}),
	}
	go w.run()
	return w
}

func (w *cliWriter) Enqueue(f cliFrame) error {
	f.raw = bytes.Clone(f.raw)
	w.mu.Lock()
	if w.closed {
		w.discard(f)
		w.mu.Unlock()
		return errCLIWriterClosed
	}
	if len(w.queue) >= w.maxItems || (w.maxBytes > 0 && w.queued+len(f.raw) > w.maxBytes) {
		w.mu.Unlock()
		return errCLIWriteQueueFull
	}
	w.queue = append(w.queue, f)
	w.queued += len(f.raw)
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
	return nil
}

func (w *cliWriter) Close() {
	w.closeOnce.Do(func() {
		w.mu.Lock()
		w.discard()
		w.mu.Unlock()
		close(w.stop)
		_ = w.sink.Close()
	})
}

// discard closes the queue and notes the messages in frames and in what was
// still queued as lost. The caller holds mu.
func (w *cliWriter) discard(frames ...cliFrame) {
	w.closed = true
	for _, f := range append(frames, w.queue...) {
		w.lost = lowestMessage(w.lost, f.msgID)
	}
	w.queue = nil
	w.queued = 0
}

// FirstUnwritten returns the lowest host message id the CLI cannot have seen,
// or zero: one that is still queued, or that a failed or closed writer did not
// write. A frame that is being written counts as written until it fails, since
// the CLI may already have answered it, but not on a closed writer: there Done
// tells when its fate is known.
func (w *cliWriter) FirstUnwritten() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	first := w.lost
	if w.closed {
		first = lowestMessage(first, w.writing)
	}
	for _, f := range w.queue {
		first = lowestMessage(first, f.msgID)
	}
	return first
}

// lowestMessage returns the lower of two message ids, where zero is none.
func lowestMessage(a, b int) int {
	if a == 0 || (b > 0 && b < a) {
		return b
	}
	return a
}

func (w *cliWriter) Err() <-chan error { return w.errCh }

func (w *cliWriter) Done() <-chan struct{} { return w.done }

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (w *cliWriter) run() {
	defer close(w.done)
	for {
		w.mu.Lock()
		for len(w.queue) == 0 && !w.closed {
			w.mu.Unlock()
			select {
			case <-w.stop:
				return
			case <-w.wake:
			}
			w.mu.Lock()
		}
		if w.closed {
			w.mu.Unlock()
			return
		}
		item := w.queue[0]
		w.queue[0] = cliFrame{}
		w.queue = w.queue[1:]
		w.queued -= len(item.raw)
		w.writing = item.msgID
		if len(w.queue) == 0 {
			w.queue = nil
			w.queued = 0
		}
		w.mu.Unlock()

		err := writeAll(w.sink, item.raw)

		w.mu.Lock()
		wasClosed := w.closed
		if err != nil {
			w.discard(item)
		}
		w.writing = 0
		w.mu.Unlock()
		if err != nil {
			_ = w.sink.Close()
			if !wasClosed {
				select {
				case w.errCh <- err:
				default:
				}
			}
			return
		}
	}
}
