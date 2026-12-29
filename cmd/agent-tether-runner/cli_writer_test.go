package main

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type blockingWriteCloser struct {
	mu      sync.Mutex
	entered chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newBlockingWriteCloser() *blockingWriteCloser {
	return &blockingWriteCloser{
		entered: make(chan struct{}, 1),
		closed:  make(chan struct{}),
	}
}

func (b *blockingWriteCloser) Write(p []byte) (int, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.closed
	return 0, io.ErrClosedPipe
}

func (b *blockingWriteCloser) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestCLIWriterNonBlockingEnqueueBoundedAndCancellable(t *testing.T) {
	sink := newBlockingWriteCloser()
	w := newCLIWriter(sink, 2, 1024)

	// First write enters sink.Write and blocks in the background goroutine;
	// Enqueue itself must return immediately without blocking the event loop.
	done := make(chan error, 1)
	go func() { done <- w.Enqueue(cliFrame{raw: []byte("msg-1\n")}) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Enqueue blocked while sink was stalled")
	}

	// Wait until background goroutine is blocked inside sink.Write.
	<-sink.entered

	// Fill the 2-slot queue; both succeed immediately.
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("msg-2\n")}))
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("msg-3\n")}))

	// Queue is now full: next Enqueue must fail immediately without blocking.
	require.ErrorIs(t, w.Enqueue(cliFrame{raw: []byte("msg-4\n")}), errCLIWriteQueueFull)

	// Closing cancels the stalled write and stops the writer goroutine promptly.
	w.Close()
	select {
	case <-w.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("writer goroutine did not exit after Close")
	}

	// Further enqueues fail cleanly.
	require.ErrorIs(t, w.Enqueue(cliFrame{raw: []byte("after-close\n")}), errCLIWriterClosed)
}

func TestCLIWriterByteBoundEnforced(t *testing.T) {
	sink := newBlockingWriteCloser()
	defer sink.Close()
	w := newCLIWriter(sink, 16, 10)
	defer w.Close()

	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("123456")}))
	<-sink.entered
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("12345678")}))
	require.ErrorIs(t, w.Enqueue(cliFrame{raw: []byte("1234")}), errCLIWriteQueueFull)
}

type bufWriteCloser struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	failAt int
	calls  int
	closed bool
}

func (b *bufWriteCloser) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.failAt > 0 && b.calls >= b.failAt {
		return 0, errors.New("write broken")
	}
	return b.buf.Write(p)
}

func (b *bufWriteCloser) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *bufWriteCloser) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	return nil
}

func TestCLIWriterPreservesOrderAndSurfacesErrors(t *testing.T) {
	sink := &bufWriteCloser{}
	w := newCLIWriter(sink, 8, 1024)
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("a\n")}))
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("b\n")}))
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("c\n")}))
	require.Eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return sink.buf.String() == "a\nb\nc\n"
	}, time.Second, 5*time.Millisecond)
	w.Close()
	<-w.Done()

	errSink := &bufWriteCloser{failAt: 2}
	w2 := newCLIWriter(errSink, 8, 1024)
	defer w2.Close()
	require.NoError(t, w2.Enqueue(cliFrame{raw: []byte("ok\n")}))
	require.NoError(t, w2.Enqueue(cliFrame{raw: []byte("boom\n")}))
	select {
	case err := <-w2.Err():
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("expected asynchronous write error")
	}
}

// PROTOCOL.md, "turn_idle": a message that reached the writer after it closed
// was not delivered either, so no turn report may cover it.
func TestCLIWriterCountsAMessageItRefusedAsLost(t *testing.T) {
	_, sink := io.Pipe()
	w := newCLIWriter(sink, 4, 1<<20)
	w.Close()
	require.ErrorIs(t, w.Enqueue(cliFrame{raw: []byte("x"), msgID: 5}), errCLIWriterClosed)
	require.ErrorIs(t, w.Enqueue(cliFrame{raw: []byte("x"), msgID: 3}), errCLIWriterClosed)
	require.Equal(t, 3, w.FirstUnwritten())
}

// PROTOCOL.md, "turn_idle": a report covers only messages the CLI can have
// seen, so not one that waits behind a write the CLI does not take.
func TestCLIWriterCountsAQueuedMessageAsUnwritten(t *testing.T) {
	sink := newBlockingWriteCloser()
	w := newCLIWriter(sink, 4, 1<<20)
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("a"), msgID: 1}))
	<-sink.entered
	require.Zero(t, w.FirstUnwritten(), "a frame being written may already be answered")
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("b"), msgID: 2}))
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("c"), msgID: 3}))
	require.Equal(t, 2, w.FirstUnwritten())
	w.Close()
	require.Equal(t, 1, w.FirstUnwritten(), "closing abandons the running write")
	<-w.Done()
	require.Equal(t, 1, w.FirstUnwritten())
}

func TestCLIWriterCountsAWrittenMessageAsWritten(t *testing.T) {
	r, sink := io.Pipe()
	w := newCLIWriter(sink, 4, 1<<20)
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("a"), msgID: 1}))
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("b"), msgID: 2}))
	_, err := io.ReadFull(r, make([]byte, 2))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.writing == 0
	}, 2*time.Second, time.Millisecond)
	w.Close()
	require.Zero(t, w.FirstUnwritten())
}

// closeOnWrite closes its writer in the middle of a write that succeeds.
type closeOnWrite struct{ w *cliWriter }

func (c *closeOnWrite) Write(b []byte) (int, error) { c.w.Close(); return len(b), nil }
func (c *closeOnWrite) Close() error                { return nil }

// PROTOCOL.md, "Session-mode protocol clarifications": a message whose write
// was under way when the writer closed counts as lost only until it is written.
func TestCLIWriterClosedDuringAWriteThatSucceeds(t *testing.T) {
	sink := &closeOnWrite{}
	w := newCLIWriter(sink, 4, 1<<20)
	sink.w = w
	require.NoError(t, w.Enqueue(cliFrame{raw: []byte("a"), msgID: 1}))
	<-w.Done()
	require.Zero(t, w.FirstUnwritten())
}
