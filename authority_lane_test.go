package agenttether

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// D7: renewals apply in the order they started, so a slow answer to an older
// RenewLease call never replaces the grant of a newer one. See PROTOCOL.md
// "Lease, ceiling and renewal".
func TestLeaseRenewalIgnoresOlderAnswerAfterNewerGrant(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	auth := &blockingRenewAuthority{
		renewFn: func(context.Context, time.Duration) (time.Time, error) {
			if calls.Add(1) == 1 {
				close(entered)
				<-release
				return time.Now().Add(300 * time.Millisecond), nil
			}
			return time.Now().Add(time.Second), nil
		},
	}
	lc := newLeaseController(auth, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), nil)
	defer lc.stop()

	older := make(chan error, 1)
	go func() { older <- lc.renew(t.Context()) }()
	<-entered
	require.NoError(t, lc.renew(t.Context()))
	newer := lc.expiry

	close(release)
	require.NoError(t, <-older)
	require.Equal(t, newer, lc.expiry, "an older renewal must not replace a newer grant")
	require.Equal(t, 2, lc.renewals)
}

// G5, D7: once the host refuses the lease, a grant from a renewal that started
// before the refusal never extends the expiry. See PROTOCOL.md "Lease, ceiling
// and renewal".
func TestLeaseRenewalNeverExtendsPastARefusal(t *testing.T) {
	for _, refuse := range []string{"renewal", "lease_check"} {
		t.Run(refuse, func(t *testing.T) {
			var calls atomic.Int32
			var lost atomic.Bool
			entered := make(chan struct{})
			release := make(chan struct{})
			auth := &blockingRenewAuthority{
				renewFn: func(context.Context, time.Duration) (time.Time, error) {
					if calls.Add(1) == 1 {
						close(entered)
						<-release
						return time.Now().Add(time.Second), nil
					}
					return time.Time{}, ErrRevoked
				},
			}
			auth.checkLeaseFn = func(context.Context) error {
				if lost.Load() {
					return ErrRevoked
				}
				return nil
			}
			lc := newLeaseController(auth, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), nil)
			defer lc.stop()
			before := lc.expiry

			older := make(chan error, 1)
			go func() { older <- lc.renew(t.Context()) }()
			<-entered
			if refuse == "renewal" {
				require.ErrorIs(t, lc.renew(t.Context()), ErrRevoked)
			} else {
				lost.Store(true)
				require.ErrorIs(t, lc.check(t.Context(), true), ErrRevoked)
			}

			close(release)
			require.ErrorIs(t, <-older, ErrLease)
			require.Equal(t, before, lc.expiry, "a stale grant must not extend a refused lease")
			require.Equal(t, 0, lc.renewals)
		})
	}
}

// D7: while the opening lease renewal is running, a heartbeat tick checks the
// lease instead of starting a second, overlapping renewal.
func TestHeartbeatDoesNotRenewWhileOpeningRenewalRuns(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)

	var renews, leaseChecks atomic.Int32
	release := make(chan struct{})
	auth := &blockingRenewAuthority{
		blockingAuthority: blockingAuthority{
			checkLeaseFn: func(context.Context) error {
				leaseChecks.Add(1)
				return nil
			},
		},
		renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) {
			renews.Add(1)
			<-release
			return time.Now().Add(dur), nil
		},
	}
	lc := newLeaseController(auth, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	defer lc.stop()
	o := &sessionOwner{
		ctx:            ctx,
		cancel:         cancel,
		cfg:            Config{Grace: time.Second, Lease: 2 * time.Second},
		limits:         Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
		lc:             lc,
		ops:            make(chan sessionOp, 32),
		ownerExited:    make(chan struct{}),
		fence:          newCallbackFence(),
		state:          sessionStarting,
		heartbeatsSent: 1,
		reqStates:      map[int]reqState{},
		ledger:         newCallLedger(),
		inFlight:       map[int]*inFlightCall{},
	}

	o.enterOpen(nil)
	require.True(t, o.openRenew.busy)
	require.Eventually(t, func() bool { return renews.Load() == 1 }, time.Second, time.Millisecond)

	o.onBeatTick()
	beat := (<-o.ops).(beatDoneOp)
	require.False(t, beat.isRenew)
	require.Equal(t, int32(1), renews.Load(), "only one renewal may run at a time")
	require.Equal(t, int32(1), leaseChecks.Load())

	close(release)
	require.NoError(t, o.onOpenRenewDone((<-o.ops).(openRenewDoneOp)))
	require.False(t, o.openRenew.busy)
}
