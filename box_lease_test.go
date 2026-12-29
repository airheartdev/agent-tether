package agenttether

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// SECURITY.md "One box loop": the lease watchdog (BoxLease) is shared by the container
// runner and insecure-dev. A renewal is an extension the watchdog granted. A
// watchdog that was stopped has no goroutine or timer left to extend
// anything, so it must not report a renewal; it reports that it is stopped,
// which is neither a renewal nor an expiry.
func TestBoxLeaseStoppedWatchdogDoesNotReportRenewal(t *testing.T) {
	terminated := false
	l := NewBoxLease(time.Minute, time.Time{}, nil, func() { terminated = true })

	code, ok := l.Renew()
	require.True(t, ok, "a live watchdog renews")
	require.Zero(t, code)

	l.Stop()

	code, ok = l.Renew()
	require.False(t, ok, "a stopped watchdog renewed nothing")
	require.Zero(t, code, "stopping is not an expiry")
	code, ok = l.SetAttemptAndRenew(time.Now().Add(time.Minute))
	require.False(t, ok)
	require.Zero(t, code)

	st := l.Check()
	require.True(t, st.Stopped)
	require.False(t, st.Expired)
	require.False(t, terminated, "stopping does not terminate the child")
}

// An expired watchdog keeps reporting its expiry, not a stop, after Stop.
func TestBoxLeaseExpiredWatchdogStaysExpiredAfterStop(t *testing.T) {
	l := NewBoxLease(0, time.Time{}, nil, nil)
	l.Stop()
	code, ok := l.Renew()
	require.False(t, ok)
	require.Equal(t, BoxLeaseExpired, code)
	st := l.Check()
	require.True(t, st.Expired)
	require.False(t, st.Stopped)
}
