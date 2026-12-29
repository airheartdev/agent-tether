package main

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

const testStallBound = 50 * time.Millisecond

// within fails the test when f does not return well inside the time a
// stalled box loop would otherwise hold it for.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked on a box loop that takes no chunks", what)
	}
}

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": a program that printed less than
// one chunk and exited has its output only in the writer's buffer, and the
// final flush hands it to the box loop after the executor's drain deadline.
// A stalled loop must not hold the flush: it ends at the bound and the audit
// reports the capture as incomplete, with the bytes counted as dropped.
func TestFinalProgramFlushIsBoundedAgainstAStalledBoxLoop(t *testing.T) {
	t.Run("sub_chunk_output", func(t *testing.T) {
		delivery := newChunkDelivery(3, make(chan localOutputChunk))
		budget := tether.NewOutputBudget(1<<20, nil)
		stdoutW := tether.NewOutputChunkWriterWithBudget("stdout", tether.DefaultOutputChunkBytes, budget, delivery.send)
		stderrW := tether.NewOutputChunkWriterWithBudget("stderr", tether.DefaultOutputChunkBytes, budget, delivery.send)
		_, err := stdoutW.Write(bytes.Repeat([]byte("a"), 100))
		require.NoError(t, err)
		_, err = stderrW.Write([]byte("warn"))
		require.NoError(t, err)

		zero := 0
		var payload tether.LocalAuditPayload
		delivery.boundSends(testStallBound)
		within(t, "the final flush", func() {
			payload = finalizeProgramAudit(tether.ProgramOutcome{OK: true, ExitCode: &zero}, stdoutW, stderrW, budget, false)
		})
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, "program output capture incomplete")
		require.Contains(t, payload.Error, "not taken by the box loop")
		require.Nil(t, payload.ExitCode)
		require.EqualValues(t, 104, payload.DroppedBytes)
		require.EqualValues(t, 104, payload.ObservedBytes)
		require.EqualValues(t, 104, payload.TotalBytes)
		require.Zero(t, delivery.seq, "an untaken chunk is never numbered")
	})

	t.Run("full_chunk_output", func(t *testing.T) {
		chunks := make(chan localOutputChunk)
		delivery := newChunkDelivery(3, chunks)
		budget := tether.NewOutputBudget(1<<20, nil)
		stdoutW := tether.NewOutputChunkWriterWithBudget("stdout", tether.DefaultOutputChunkBytes, budget, delivery.send)
		stderrW := tether.NewOutputChunkWriterWithBudget("stderr", tether.DefaultOutputChunkBytes, budget, delivery.send)

		// The loop takes the first full chunk and then stalls.
		taken := make(chan localOutputChunk, 1)
		go func() { taken <- <-chunks }()
		_, err := stdoutW.Write(bytes.Repeat([]byte("a"), tether.DefaultOutputChunkBytes+100))
		require.NoError(t, err)
		first := <-taken
		require.Equal(t, 1, first.Seq)

		zero := 0
		var payload tether.LocalAuditPayload
		delivery.boundSends(testStallBound)
		within(t, "the final flush", func() {
			payload = finalizeProgramAudit(tether.ProgramOutcome{OK: true, ExitCode: &zero}, stdoutW, stderrW, budget, false)
		})
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, "program output capture incomplete")
		require.EqualValues(t, 100, payload.DroppedBytes, "the chunk the loop took stays delivered")
		require.EqualValues(t, tether.DefaultOutputChunkBytes+100, payload.TotalBytes)
		require.EqualValues(t, tether.DefaultOutputChunkBytes, stdoutW.TotalBytes())
		require.Equal(t, 1, delivery.seq)
	})
}

// PROTOCOL.md, "Lossless binary audit output chunks and raw-byte
// accounting": a scratch tool's output has no executor to abort it, so each
// of its chunks waits a bounded time for the box loop, during the tool's run
// and in the final flush. The audit reports what was not delivered.
func TestScratchToolOutputIsBoundedAgainstAStalledBoxLoop(t *testing.T) {
	t.Run("sub_chunk_output", func(t *testing.T) {
		delivery := newChunkDelivery(5, make(chan localOutputChunk))
		delivery.boundSends(testStallBound)
		stdoutW := tether.NewOutputChunkWriter("stdout", tether.DefaultOutputChunkBytes, 1<<20, delivery.send)
		_, err := stdoutW.Write(bytes.Repeat([]byte("s"), 100))
		require.NoError(t, err)

		var payload tether.LocalAuditPayload
		within(t, "the scratch tool's final flush", func() {
			payload = finalizeScratchAudit(stdoutW, 100, 0, nil, 1)
		})
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, "not taken by the box loop")
		require.EqualValues(t, 100, payload.DroppedBytes)
		require.EqualValues(t, 100, payload.TotalBytes)
	})

	t.Run("full_chunk_output", func(t *testing.T) {
		chunks := make(chan localOutputChunk)
		delivery := newChunkDelivery(5, chunks)
		delivery.boundSends(testStallBound)
		stdoutW := tether.NewOutputChunkWriter("stdout", tether.DefaultOutputChunkBytes, 1<<20, delivery.send)
		taken := make(chan localOutputChunk, 1)
		go func() { taken <- <-chunks }()

		var writeErr error
		within(t, "the scratch tool's write", func() {
			_, writeErr = stdoutW.Write(bytes.Repeat([]byte("s"), 2*tether.DefaultOutputChunkBytes+7))
		})
		require.ErrorIs(t, writeErr, errChunkDeliveryAborted)
		require.ErrorIs(t, writeErr, os.ErrDeadlineExceeded)
		require.Equal(t, 1, (<-taken).Seq)

		total := int64(2*tether.DefaultOutputChunkBytes + 7)
		var payload tether.LocalAuditPayload
		within(t, "the scratch tool's final flush", func() {
			payload = finalizeScratchAudit(stdoutW, total, 0, writeErr, 1)
		})
		require.Equal(t, "error", payload.Status)
		require.EqualValues(t, total, payload.TotalBytes)
		require.EqualValues(t, total-int64(tether.DefaultOutputChunkBytes), payload.DroppedBytes)
		require.Equal(t, 1, delivery.seq)
	})
}

// A send without a bound still waits for the box loop, as a running
// program's output must: the bound applies only once it is set. The end of
// the launch releases a waiting send either way.
func TestChunkDeliveryWaitsUnboundedUntilTheLaunchEnds(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	delivery := newChunkDelivery(1, make(chan localOutputChunk))
	stop := delivery.abortWhenDone(ctx)
	defer stop()
	sent := make(chan error, 1)
	go func() { sent <- delivery.send("stdout", "", "x") }()
	select {
	case err := <-sent:
		t.Fatalf("an unbounded send returned %v", err)
	case <-time.After(3 * testStallBound):
	}
	cancel(os.ErrClosed)
	select {
	case err := <-sent:
		require.ErrorIs(t, err, errChunkDeliveryAborted)
		require.ErrorIs(t, err, os.ErrClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("the end of the launch did not release the waiting send")
	}
}
