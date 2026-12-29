package agenttether

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The egress frame budget is measured on the owner's clock, like every other
// owner deadline, so one injected clock drives the whole owner.
func TestSessionEgressBudgetUsesOwnerClock(t *testing.T) {
	o := newPhaseOwner(t, sessionOpen)
	o.started = time.Now()
	o.nowFn = func() time.Time { return o.started.Add(10 * time.Second) }
	for i := range 13 {
		done, err := o.onFrame(sessionFrame{event: Event{Kind: "egress", Count: 1}, size: 24})
		require.NoError(t, err, "egress frame %d is inside the budget for ten elapsed seconds", i+1)
		require.False(t, done)
	}
	done, err := o.onFrame(sessionFrame{event: Event{Kind: "egress", Count: 1}, size: 24})
	require.True(t, done)
	require.ErrorIs(t, err, ErrFrame)
}

// The pause ceiling has one resolution: Config.maxPause.
func TestConfigMaxPauseResolvesDefaultOnce(t *testing.T) {
	require.Equal(t, DefaultMaxPause, Config{}.maxPause())
	require.Equal(t, time.Hour, Config{MaxPause: time.Hour}.maxPause())

	o := newPhaseOwner(t, sessionOpen)
	o.nowFn = func() time.Time { return time.Unix(1000, 0) }
	o.armPauseTimer()
	t.Cleanup(o.stopPauseTimer)
	require.Equal(t, time.Unix(1000, 0).Add(DefaultMaxPause), o.pauseDeadline)

	o.cfg.MaxPause = time.Hour
	o.armPauseTimer()
	require.Equal(t, time.Unix(1000, 0).Add(time.Hour), o.pauseDeadline)
}
