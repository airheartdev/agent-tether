package main

import (
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestSessionDelivererAsyncDoesNotBlockCallerAndReportsTimeout(t *testing.T) {
	d := newSessionDeliverer(4, 60*time.Millisecond)

	// Stalled handler: never sends on resp.delivered.
	stalledReq := request{Reply: make(chan response, 1)}
	start := time.Now()
	require.NoError(t, d.Deliver(1, stalledReq, response{Body: "slow"}))
	require.Less(t, time.Since(start), 20*time.Millisecond, "Deliver must not block the event loop")
	require.Equal(t, 1, d.InFlight())

	// Cooperative handler completes immediately even while request 1 is stalled.
	fastReq := request{Reply: make(chan response, 1)}
	require.NoError(t, d.Deliver(2, fastReq, response{Body: "fast"}))
	require.Equal(t, 2, d.InFlight())
	gotFast := <-fastReq.Reply
	require.Equal(t, "fast", gotFast.Body)
	gotFast.Delivered <- nil

	// A delivery stays in flight until the loop has taken its result and
	// settled it, so a failed delivery is never counted as finished unseen.
	res1 := <-d.Results()
	require.Equal(t, 2, res1.id)
	require.NoError(t, res1.err)
	require.Equal(t, 2, d.InFlight())
	d.Settle()
	require.Equal(t, 1, d.InFlight())

	// Stalled request 1 reports ErrTransport after its timeout.
	res2 := <-d.Results()
	require.Equal(t, 1, res2.id)
	require.ErrorIs(t, res2.err, tether.ErrTransport)
	require.Equal(t, 1, d.InFlight())
	d.Settle()
	require.Equal(t, 0, d.InFlight())
}

func TestDenyPendingSharesSingleTeardownDeadlineAcross32StalledRequests(t *testing.T) {
	const count = tether.HardMaxConcurrency // 32
	pending := make(map[int]request, count)
	for i := 1; i <= count; i++ {
		pending[i] = request{Reply: make(chan response, 1)}
	}

	const sharedDeadline = 80 * time.Millisecond
	start := time.Now()
	done := denyPendingAsync(pending, `{"error":"refused"}`, sharedDeadline)

	// All 32 pending requests receive the denial immediately in parallel.
	for i := 1; i <= count; i++ {
		select {
		case resp := <-pending[i].Reply:
			require.True(t, resp.Denied)
			// Intentionally do NOT write to resp.delivered (simulate 32 stalled clients).
		case <-time.After(50 * time.Millisecond):
			t.Fatalf("pending request %d did not receive parallel denial", i)
		}
	}

	select {
	case <-done:
	case <-time.After(400 * time.Millisecond):
		t.Fatal("shared teardown deadline exceeded; denials appear sequential")
	}
	elapsed := time.Since(start)
	require.Less(t, elapsed, 300*time.Millisecond, "32 stalled denials must share one deadline, not 32x")
}

func TestDenyPendingReturnsImmediatelyWhenClientsAcknowledge(t *testing.T) {
	pending := make(map[int]request, 8)
	for i := 1; i <= 8; i++ {
		req := request{Reply: make(chan response, 1)}
		pending[i] = req
		go func(r request) {
			resp := <-r.Reply
			resp.Delivered <- nil
		}(req)
	}

	start := time.Now()
	done := denyPendingAsync(pending, `{"error":"refused"}`, time.Second)
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("cooperative denials should finish promptly without waiting for teardown deadline")
	}
	require.Less(t, time.Since(start), 200*time.Millisecond)
}
