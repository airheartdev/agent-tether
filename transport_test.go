package agenttether

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

// Attempt mode and session mode share one mapping from a runner failure frame
// to a host error: start and sandbox failures count only before the runner
// has opened, and a refused failure only while a refusal is pending.
func TestTerminalFailureIsSharedByAttemptAndSessionModes(t *testing.T) {
	refusal := errors.New("refusal")
	for _, tt := range []struct {
		reason, category   string
		starting, refusing bool
		want               error
	}{
		{"start", "", true, false, ErrStart},
		{"start", "", false, false, ErrFrame},
		{"sandbox", "", true, false, ErrSandbox},
		{"sandbox", "", false, false, ErrFrame},
		{"refused", "", false, true, refusal},
		{"refused", "", false, false, ErrFrame},
		{"protocol", "", true, false, ErrFrame},
		{"concurrency", "", false, false, ErrConcurrent},
		{"listener", "auxiliary", false, false, ErrAuxiliary},
		{"listener", "model", false, false, ErrListener},
		{"oom", "", false, false, ErrOOM},
		{"cli_exit", "", false, false, ErrCLIExit},
		{"unknown", "", false, false, ErrFrame},
	} {
		got := terminalFailure(Event{Kind: "failure", Reason: tt.reason, Category: tt.category}, tt.starting, tt.refusing, false, refusal)
		require.ErrorIs(t, got, tt.want, "%s starting=%v refusing=%v", tt.reason, tt.starting, tt.refusing)
	}
}

// One rule decides whether a heartbeat ack is acceptable in both modes: the
// next id in sequence, never beyond what the host sent, and nothing else in
// the frame.
func TestValidAckIsSharedByAttemptAndSessionModes(t *testing.T) {
	require.True(t, validAck(Event{Kind: "ack", ID: 3}, 24, 2, 3))
	require.False(t, validAck(Event{Kind: "ack", ID: 3}, 24, 1, 3), "skips an id")
	require.False(t, validAck(Event{Kind: "ack", ID: 2}, 24, 2, 3), "repeats an id")
	require.False(t, validAck(Event{Kind: "ack", ID: 4}, 24, 3, 3), "acks an unsent heartbeat")
	require.False(t, validAck(Event{Kind: "ack", ID: 3}, 65, 2, 3), "oversized")
	require.False(t, validAck(Event{Kind: "ack", ID: 3, Name: "x"}, 24, 2, 3))
	require.False(t, validAck(Event{Kind: "ack", ID: 3, Reason: "x"}, 24, 2, 3))
	require.False(t, validAck(Event{Kind: "ack", ID: 3, Body: []byte(`1`)}, 24, 2, 3))
}

// Both readers scan frames through one loop: strict decode, envelope check,
// frame-size limit, and ErrTransport when the stream ends without a terminal
// frame.
func TestScanFramesClassifiesStreamEnds(t *testing.T) {
	scan := func(input string, maxFrame int) ([]string, error) {
		var kinds []string
		err := scanFrames(t.Context(), strings.NewReader(input), maxFrame, func(m Event, _ int) (bool, error) {
			kinds = append(kinds, m.Kind)
			return m.Kind == "failure", nil
		})
		return kinds, err
	}
	kinds, err := scan(`{"kind":"ack","id":1}`+"\n", MaxFrame)
	require.ErrorIs(t, err, ErrTransport)
	require.Equal(t, []string{"ack"}, kinds)

	kinds, err = scan(`{"kind":"failure","reason":"protocol"}`+"\n"+`{"kind":"ack","id":1}`+"\n", MaxFrame)
	require.NoError(t, err)
	require.Equal(t, []string{"failure"}, kinds, "nothing is read after the terminal frame")

	_, err = scan(`{"kind":"ack","id":1,"extra":true}`+"\n", MaxFrame)
	require.ErrorIs(t, err, ErrFrame)

	_, err = scan(strings.Repeat("x", MaxFrame+1)+"\n", MaxFrame)
	require.ErrorIs(t, err, ErrSize)

	stop := errors.New("stop")
	err = scanFrames(t.Context(), strings.NewReader(`{"kind":"ack","id":1}`+"\n"), MaxFrame, func(Event, int) (bool, error) { return false, stop })
	require.ErrorIs(t, err, stop)

	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(ErrTeardown)
	err = scanFrames(ctx, strings.NewReader(`{"kind":"ack","id":1}`+"\n"), MaxFrame, func(Event, int) (bool, error) { return false, nil })
	require.ErrorIs(t, err, ErrTeardown)
}

// A frame over the negotiated limit is a size error whether or not it also
// exhausts the scanner's buffer, which starts above the smallest limit. See
// PROTOCOL.md, frame limits.
func TestScanFramesReportsOversizedFramesBelowTheScannerBuffer(t *testing.T) {
	const limit = 4096
	for _, size := range []int{limit + 1, 5000, 8192, 9000} {
		const open, end = `{"kind":"ack","id":1,"reason":"`, `"}`
		frame := open + strings.Repeat("a", size-len(open)-len(end)) + end
		require.Len(t, frame, size)
		err := scanFrames(t.Context(), strings.NewReader(frame+"\n"), limit, func(Event, int) (bool, error) { return false, nil })
		require.ErrorIs(t, err, ErrSize, "frame of %d bytes", len(frame))
	}
}

// A failed read is the sandbox's failure, not a frame that breaks the
// protocol. See PROTOCOL.md, "Stable error codes (C7)".
func TestScanFramesReportsAReadFailureAsATransportFailure(t *testing.T) {
	readErr := errors.New("connection reset")
	in := io.MultiReader(strings.NewReader(`{"kind":"ack","id":1}`+"\n"), iotest.ErrReader(readErr))
	err := scanFrames(t.Context(), in, MaxFrame, func(Event, int) (bool, error) { return false, nil })
	require.ErrorIs(t, err, ErrTransport)
	require.ErrorIs(t, err, readErr)
	require.NotErrorIs(t, err, ErrFrame)
	require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
}

// Every category with a public message of its own can be sent and is accepted.
// See PROTOCOL.md, "Bounded public `request_error` messages".
func TestEveryFaultCategoryWithAPublicMessageIsAccepted(t *testing.T) {
	for _, category := range []string{"model", "tokens", "stateful", "server_tool", "tools", "media", "auxiliary", "request", "size", "limit", "compaction", "provider", "tool", "response", "output"} {
		require.NotEqual(t, PublicFaultMessage("unknown"), PublicFaultMessage(category), category)
		for _, frame := range []Response{
			{Kind: "refuse", ID: 1, Category: category},
			{Kind: "request_error", ID: 1, Category: category},
		} {
			raw, err := encodeFrame(frame)
			require.NoError(t, err)
			got, err := DecodeResponse(raw)
			require.NoError(t, err, "%s %s", frame.Kind, category)
			require.Equal(t, category, got.Category)
		}
	}
}

// A writer that failed accepts no more frames, since nothing reads its queue.
func TestFrameWriterRefusesFramesAfterAFailedWrite(t *testing.T) {
	r, dst := io.Pipe()
	require.NoError(t, r.Close())
	failed := make(chan error, 1)
	w := newFrameWriter(dst, MaxFrame, 4, func(err error) { failed <- err })
	defer w.close()
	require.NoError(t, w.enqueue(Response{Kind: "shutdown"}))
	<-failed
	require.ErrorIs(t, w.enqueue(Response{Kind: "shutdown"}), errWorkerWrite)
}
