package agenttether

import (
	"context"
	"io"
	"strings"

	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Only a correlated memory event and termination count.
func TestOOMTermination(t *testing.T) {
	require.True(t, oomTermination([]byte("tether oom <no value>\ntether die 137\n"), "tether"))
	for _, events := range []string{"tether die 137", "tether oom", "tether oom\ntether die 0", "tether-other oom\ntether die 137", "tether oom\ntether-other die 137", "tether die 137\ntether oom"} {
		require.False(t, oomTermination([]byte(events), "tether"), events)
	}
}

// A Docker startup stall has no confirmed agent execution.
func TestStartupStall(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	src, dst := io.Pipe()
	defer src.Close()
	defer dst.Close()
	done := make(chan error, 1)
	go func() {
		done <- readWorker(ctx, src, make(chan Event, 1), new(heartbeatSequence), 100*time.Millisecond, 1, cancel, func() {}, nil)
	}()
	select {
	case <-ctx.Done():
		require.ErrorIs(t, context.Cause(ctx), ErrSandbox)
	case <-time.After(2 * time.Second):
		t.Fatal("The startup watchdog did not expire.")
	}
	require.NoError(t, dst.Close())
	<-done
}

// HOST-3. A runner that ignores a refusal cannot mask the originating failure.
func TestShutdownGraceAttribution(t *testing.T) {
	conn, dec, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{}, CallbackError{Independent: ErrRequest, NotSent: true}
	}, noTool, &grant{})
	send(t, conn, inferFrame)
	var reply Response
	require.NoError(t, dec.Decode(&reply))
	require.Equal(t, "refuse", reply.Kind)
	result := <-done
	require.ErrorIs(t, result.err, ErrRequest)
	require.NotErrorIs(t, result.err, ErrTeardown)
}

// A terminal event must fence heartbeats before the host
// receives it, including when the caller blocks on a final authority check.
func TestTerminalFrameStopsRenewal(t *testing.T) {
	for kind, frame := range map[string]string{
		"exited":  `{"kind":"exited","reason":"cli_exit","evidence":{"sent":false,"code":0},"late":0}`,
		"failure": `{"kind":"failure","reason":"protocol"}`,
		"stopped": `{"kind":"stopped"}`,
	} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			beat, stop := context.WithCancel(ctx)
			defer stop()
			frames := make(chan Event)
			done := make(chan error, 1)
			go func() {
				done <- readWorker(ctx, strings.NewReader(frame), frames, new(heartbeatSequence), time.Second, 1, cancel, stop, nil)
			}()
			select {
			case <-frames:
				require.ErrorIs(t, beat.Err(), context.Canceled)
				require.NoError(t, ctx.Err())
				require.NoError(t, <-done)
			case <-ctx.Done():
				t.Fatal(context.Cause(ctx))
			case err := <-done:
				t.Fatalf("Reader exited before delivery: %v", err)
			}
		})
	}
}

func TestWorkerLeaseAndSize(t *testing.T) {
	var sent heartbeatSequence
	sent.n = 1
	ack := "{\"kind\":\"ack\",\"id\":1}\n"
	msg := "{\"kind\":\"infer\",\"id\":1,\"route\":\"model\",\"query\":\"none\",\"body\":{}}\n"
	for _, tt := range []struct {
		input string
		want  error
	}{
		{ack + ack, ErrFrame},
		{`{"kind":"ack","id":1,"reason":""}`, ErrFrame},
		{strings.Repeat("x", MaxFrame+1), ErrSize},
		{ack + msg + msg, ErrSize},
	} {
		ctx, cancel := context.WithCancelCause(t.Context())
		err := readWorker(ctx, strings.NewReader(tt.input), make(chan Event, 2), &sent, time.Second, 1, cancel, func() {}, nil)
		cancel(nil)
		require.ErrorIs(t, err, tt.want)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	src, dst := io.Pipe()
	defer src.Close()
	defer dst.Close()
	done := make(chan error, 1)
	go func() {
		done <- readWorker(ctx, src, make(chan Event, 1), &sent, 100*time.Millisecond, 1, cancel, func() {}, nil)
	}()
	_, err := io.WriteString(dst, ack+msg)
	require.NoError(t, err)
	sent.mu.Lock()
	sent.n++
	sent.mu.Unlock()
	select {
	case <-ctx.Done():
		require.ErrorIs(t, context.Cause(ctx), ErrLease)
	case <-time.After(2 * time.Second):
		t.Fatal("Missing acknowledgement did not expire the lease.")
	}
	require.NoError(t, dst.Close())
	<-done
}
