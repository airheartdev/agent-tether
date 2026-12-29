package agenttether

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The inference listener holds a bounded number of requests. Slow clients
// that announce frame-sized bodies fill the bound while their bodies are
// read; the next request is answered 503 on a closed connection before any
// of its body is read, with ErrBoxInferenceOverload as the cause, and a slot
// a finished request gives back is usable again. See SECURITY.md, "One box
// loop".
func TestBoxInferenceListenerBoundsHeldRequestsBeforeReadingBodies(t *testing.T) {
	const bound = 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := make(chan BoxRequest, 8)
	var inspected atomic.Int32
	var mu sync.Mutex
	var causes []error
	var addr string
	handler := BoxInferenceHandlerWithLimit(ctx, func(r *http.Request) (Event, string) {
		inspected.Add(1)
		return InspectInferenceRequest(r, addr, []InferenceRoute{{Path: "/v1/messages"}}, "X-Api-Key", "placeholder", DefaultMaxFrame)
	}, time.Second, BoxInferenceLimit{MaxInFlight: bound, Rejected: func(err error) {
		mu.Lock()
		causes = append(causes, err)
		mu.Unlock()
	}}, requests)
	srv := httptest.NewServer(handler)
	addr = srv.Listener.Addr().String()
	var conns []net.Conn
	// The server waits for its handlers on Close, so the clients and the
	// box context end first.
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
		cancel()
		srv.Close()
	}()

	// open sends the headers of a request that announces a frame-sized body
	// and none of the body.
	open := func() net.Conn {
		conn, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		conns = append(conns, conn)
		_, err = fmt.Fprintf(conn, "POST /v1/messages HTTP/1.1\r\nHost: %s\r\nX-Api-Key: placeholder\r\nContent-Length: %d\r\n\r\n", addr, DefaultMaxFrame)
		require.NoError(t, err)
		return conn
	}
	status := func(conn net.Conn) *http.Response {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)
		return resp
	}

	slow := []net.Conn{open(), open()}
	require.Eventually(t, func() bool { return inspected.Load() == bound }, 5*time.Second, time.Millisecond)

	// Simultaneous requests beyond the bound are all turned away unread.
	for range 4 {
		resp := status(open())
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		require.True(t, resp.Close, "an overloaded request's connection is closed, not drained")
	}
	require.EqualValues(t, bound, inspected.Load(), "a request beyond the bound must not be inspected")
	mu.Lock()
	require.Len(t, causes, 4)
	for _, cause := range causes {
		require.ErrorIs(t, cause, ErrBoxInferenceOverload)
	}
	mu.Unlock()
	require.Empty(t, requests, "an overloaded request never reaches the loop")

	// One slow client finishes its frame-sized body and is served, which
	// frees its slot for the next request.
	body := make([]byte, DefaultMaxFrame)
	for i := range body {
		body[i] = ' '
	}
	copy(body, `{}`)
	_, err := slow[0].Write(body)
	require.NoError(t, err)
	var req BoxRequest
	select {
	case req = <-requests:
	case <-time.After(5 * time.Second):
		t.Fatal("the admitted request did not reach the loop")
	}
	require.Empty(t, req.Fault)
	require.Len(t, req.Event.Body, DefaultMaxFrame)
	req.Reply <- BoxReply{Body: "ok"}
	require.Equal(t, http.StatusOK, status(slow[0]).StatusCode)

	open()
	require.Eventually(t, func() bool { return inspected.Load() == bound+1 }, 5*time.Second, time.Millisecond)
}

// BoxInferenceHandler, which insecure-dev serves its listener with, holds at
// most DefaultBoxInferenceInFlight requests. See SECURITY.md, "One box loop".
func TestBoxInferenceHandlerAppliesTheDefaultBound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	requests := make(chan BoxRequest)
	var inspected atomic.Int32
	handler := BoxInferenceHandler(ctx, func(*http.Request) (Event, string) {
		inspected.Add(1)
		return Event{Kind: "infer"}, ""
	}, 0, requests)

	var wg sync.WaitGroup
	for range DefaultBoxInferenceInFlight {
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
		}()
	}
	require.Eventually(t, func() bool { return inspected.Load() == DefaultBoxInferenceInFlight }, 5*time.Second, time.Millisecond)

	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "close", rec.Header().Get("Connection"))
	require.EqualValues(t, DefaultBoxInferenceInFlight, inspected.Load())

	// Ending the box releases the held requests.
	cancel()
	wg.Wait()
	require.False(t, errors.Is(ErrBoxInferenceOverload, ErrConcurrent), "overload is its own cause")
}
