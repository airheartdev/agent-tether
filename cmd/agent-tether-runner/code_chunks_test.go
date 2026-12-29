package main

import (
	"errors"
	"os"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": local_output frames carry exact
// sequence numbers. A delivery that is aborted while the box loop is not
// taking chunks fails without numbering the chunk, and the chunks the loop
// already took stay delivered.
func TestChunkDeliveryAbortFailsTheWaitingSendAndKeepsTheSequence(t *testing.T) {
	chunks := make(chan localOutputChunk, 1)
	delivery := newChunkDelivery(7, chunks)
	require.NoError(t, delivery.send("stdout", "", "first"))

	// The channel is full and nothing reads it, so this send waits.
	sent := make(chan error, 1)
	go func() { sent <- delivery.send("stderr", "", "second") }()
	select {
	case err := <-sent:
		t.Fatalf("send returned %v while the box loop was not taking chunks", err)
	case <-time.After(50 * time.Millisecond):
	}

	delivery.abort(os.ErrDeadlineExceeded)
	delivery.abort(errors.New("a second abort changes nothing"))
	select {
	case err := <-sent:
		require.ErrorIs(t, err, errChunkDeliveryAborted)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("abort did not release the waiting send")
	}

	first := <-chunks
	require.Equal(t, localOutputChunk{RequestID: 7, Seq: 1, Stream: "stdout", Data: "first"}, first)
	// The channel has room again, but an aborted delivery sends nothing more.
	err := delivery.send("stdout", "", "third")
	require.ErrorIs(t, err, errChunkDeliveryAborted)
	require.Empty(t, chunks)
	require.Equal(t, 1, delivery.seq)
}

// PROTOCOL.md, "Lossless binary audit output chunks and raw-byte accounting":
// TotalBytes + DroppedBytes == ObservedBytes on the writer. A chunk whose
// delivery was aborted is counted as dropped, never as emitted, and the sink
// the executor holds is the one that aborts it.
func TestAbortableSinkDropsTheUndeliveredChunkInTheWriterAccounting(t *testing.T) {
	chunks := make(chan localOutputChunk, 1)
	delivery := newChunkDelivery(1, chunks)
	writer := tether.NewOutputChunkWriter("stdout", 4, 0, delivery.send)
	var sink tether.OutputDrainAborter = abortableSink{Writer: writer, delivery: delivery}

	n, err := writer.Write([]byte("aaaa"))
	require.NoError(t, err)
	require.Equal(t, 4, n)

	wrote := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte("bbbbcc"))
		wrote <- err
	}()
	select {
	case err := <-wrote:
		t.Fatalf("Write returned %v while the box loop was not taking chunks", err)
	case <-time.After(50 * time.Millisecond):
	}
	sink.AbortOutputDrain(os.ErrDeadlineExceeded)
	select {
	case err := <-wrote:
		require.ErrorIs(t, err, errChunkDeliveryAborted)
	case <-time.After(5 * time.Second):
		t.Fatal("aborting the sink did not release Write")
	}

	require.ErrorIs(t, writer.Flush(), errChunkDeliveryAborted)
	require.EqualValues(t, 4, writer.TotalBytes())
	require.EqualValues(t, 6, writer.DroppedBytes())
	require.EqualValues(t, 10, writer.ObservedBytes())
	require.Equal(t, "aaaa", (<-chunks).Data)
}

// A delivery with no channel still numbers its chunks, as a local tool that
// reports no output chunks did before.
func TestChunkDeliveryWithoutAChannelCountsChunks(t *testing.T) {
	delivery := newChunkDelivery(1, nil)
	require.NoError(t, delivery.send("stdout", "", "a"))
	require.NoError(t, delivery.send("stdout", "", "b"))
	require.Equal(t, 2, delivery.seq)
}

// PROTOCOL.md, "Immediate exit notification separated from bridge directory
// cleanup": the bridge directory is removed after the program's exit was
// notified. A removal that fails turns the audited result into a failed tool
// result that passes the host's local_audit validation.
func TestWithCleanupFailureMakesAFailedToolResult(t *testing.T) {
	cleanupErr := errors.Join(tether.ErrProgramCleanup, errors.New("directory is busy"))
	zero := 0

	ok := withCleanupFailure(tether.LocalAuditPayload{Status: "ok", ExitCode: &zero, TotalBytes: 3, ObservedBytes: 3}, cleanupErr)
	require.Equal(t, "error", ok.Status)
	require.Equal(t, string(tether.ProgramFailureExit), ok.FailureKind)
	require.Nil(t, ok.ExitCode, "a failed result cannot carry exit code 0")
	require.Nil(t, ok.Signal)
	require.Contains(t, ok.Error, "directory is busy")
	require.EqualValues(t, 3, ok.TotalBytes)

	seven := 7
	failed := withCleanupFailure(tether.LocalAuditPayload{
		Status:      "error",
		FailureKind: string(tether.ProgramFailureExit),
		ExitCode:    &seven,
		Error:       "program exited with status 7",
	}, cleanupErr)
	require.Equal(t, &seven, failed.ExitCode)
	require.Contains(t, failed.Error, "program exited with status 7")
	require.Contains(t, failed.Error, "directory is busy")

	untouched := tether.LocalAuditPayload{Status: "ok", ExitCode: &zero}
	require.Equal(t, untouched, withCleanupFailure(untouched, nil))
}
