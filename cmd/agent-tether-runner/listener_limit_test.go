package main

import (
	"io"
	"net"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// The inference listener keeps a bounded number of connections open: a
// connection beyond the bound is closed before anything is read from it, and
// closing a held connection makes room for the next. See SECURITY.md, "One
// box loop".
func TestLimitListenerClosesConnectionsBeyondItsBound(t *testing.T) {
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	limited := newLimitListener(inner, 2)
	defer limited.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := limited.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	dial := func() net.Conn {
		conn, err := net.Dial("tcp4", inner.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	take := func() net.Conn {
		select {
		case conn := <-accepted:
			return conn
		case <-time.After(5 * time.Second):
			t.Fatal("no connection accepted")
			return nil
		}
	}
	closedByListener := func(conn net.Conn) {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err := conn.Read(make([]byte, 1))
		require.Error(t, err)
		var timeout net.Error
		if errors, ok := err.(net.Error); ok {
			timeout = errors
		}
		require.False(t, timeout != nil && timeout.Timeout(), "the connection beyond the bound must be closed, not left open")
	}

	dial()
	dial()
	first := take()
	take()

	// Simultaneous connections beyond the bound are each closed at once.
	for range 3 {
		closedByListener(dial())
	}
	select {
	case <-accepted:
		t.Fatal("a connection beyond the bound was handed to the server")
	default:
	}

	// Closing a held connection twice frees exactly one slot.
	require.NoError(t, first.Close())
	_ = first.Close()
	kept := dial()
	server := take()
	_, err = kept.Write([]byte("x"))
	require.NoError(t, err)
	_, err = io.ReadFull(server, make([]byte, 1))
	require.NoError(t, err)
	closedByListener(dial())
}

// A session's inference listener holds the requests the session may have
// pending plus the replies it may be delivering; an attempt keeps the shared
// default. See SECURITY.md, "One box loop".
func TestInferenceListenerBoundsFollowTheSessionConcurrency(t *testing.T) {
	require.Equal(t, tether.DefaultBoxInferenceInFlight, requestsInFlight(0))
	require.Equal(t, 1+8, requestsInFlight(1))
	require.Equal(t, 8+16, requestsInFlight(8))
	require.Equal(t, tether.HardMaxConcurrency*3, requestsInFlight(tether.HardMaxConcurrency))
	require.Equal(t, 18, inferenceConnections(requestsInFlight(1)))
}

// The overload signal keeps one rejection for the loop however many arrive.
func TestOverloadSignalNeverBlocksTheListener(t *testing.T) {
	signal := newOverloadSignal()
	for range 5 {
		signal.rejected(tether.ErrBoxInferenceOverload)
	}
	require.Len(t, signal, 1)
}
