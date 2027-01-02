package agenttether

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// blockingCloseInstance records that Close was called and then blocks until
// released, like a sandbox whose removal hangs.
type blockingCloseInstance struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingCloseInstance() *blockingCloseInstance {
	a, b := net.Pipe()
	_ = b.Close()
	return &blockingCloseInstance{Conn: a, closing: make(chan struct{}), release: make(chan struct{})}
}

func (*blockingCloseInstance) Name() string                                 { return "blocking-close" }
func (*blockingCloseInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }
func (b *blockingCloseInstance) Close() error {
	b.once.Do(func() { close(b.closing) })
	<-b.release
	return b.Conn.Close()
}

type startFunc func(context.Context, Isolation) (Instance, error)

func (f startFunc) Start(ctx context.Context, iso Isolation) (Instance, error) { return f(ctx, iso) }

type startupReturn struct {
	inst Instance
	err  error
}

func runStartup(starter Starter, deadline time.Time) <-chan startupReturn {
	out := make(chan startupReturn, 1)
	go func() {
		inst, err := startInstanceBounded(context.Background(), starter, Isolation{}, deadline)
		out <- startupReturn{inst, err}
	}()
	return out
}

// docs/session-internals.md "Initial-lease continuity": custom starters are bounded by the
// initial lease grant. A starter that returns its instance just as that grant
// runs out must not hold the caller while the late instance is removed,
// whichever of the result and the deadline the supervisor sees first.
func TestStartupDoesNotWaitForLateInstanceCleanup(t *testing.T) {
	// The result and the deadline race, so the case is repeated until the
	// result has all but certainly been seen first at least once.
	for i := 0; i < 24; i++ {
		inst := newBlockingCloseInstance()
		deadline := time.Now().Add(15 * time.Millisecond)
		starter := startFunc(func(context.Context, Isolation) (Instance, error) {
			time.Sleep(time.Until(deadline))
			return inst, nil
		})
		select {
		case got := <-runStartup(starter, deadline):
			require.Nil(t, got.inst)
			require.ErrorIs(t, got.err, ErrLease)
		case <-time.After(3 * time.Second):
			close(inst.release)
			t.Fatal("startup waited for the late instance's Close")
		}
		select {
		case <-inst.closing:
		case <-time.After(3 * time.Second):
			close(inst.release)
			t.Fatal("the late instance was never closed")
		}
		close(inst.release)
	}
}

// failingCloseStartInstance fails its Close with one distinguishable error.
type failingCloseStartInstance struct {
	net.Conn
	closeErr error
}

func (*failingCloseStartInstance) Name() string                                 { return "failing-close" }
func (*failingCloseStartInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }
func (f *failingCloseStartInstance) Close() error {
	_ = f.Conn.Close()
	return f.closeErr
}

// docs/session-internals.md "Initial-lease continuity" and the Starter contract in host.go: an
// instance a starter returns together with an error is still the
// supervisor's to remove, because no caller keeps it. A removal that fails
// while startup still has time is reported with the startup error.
func TestStartupClosesInstanceReturnedWithError(t *testing.T) {
	failure := errors.New("sandbox initialisation failed")
	t.Run("close_failure_is_reported", func(t *testing.T) {
		closeFailure := errors.New("sandbox removal failed")
		a, b := net.Pipe()
		_ = b.Close()
		inst := &failingCloseStartInstance{Conn: a, closeErr: closeFailure}
		starter := startFunc(func(context.Context, Isolation) (Instance, error) {
			return inst, failure
		})
		got := <-runStartup(starter, time.Now().Add(time.Minute))
		require.Nil(t, got.inst)
		require.ErrorIs(t, got.err, failure)
		require.ErrorIs(t, got.err, closeFailure)
		require.ErrorIs(t, got.err, errDiscardInstance)
	})
	t.Run("blocked_close_is_bounded_by_the_startup_deadline", func(t *testing.T) {
		inst := newBlockingCloseInstance()
		starter := startFunc(func(context.Context, Isolation) (Instance, error) {
			return inst, failure
		})
		select {
		case got := <-runStartup(starter, time.Now().Add(200*time.Millisecond)):
			require.Nil(t, got.inst)
			require.ErrorIs(t, got.err, failure)
			require.Equal(t, ErrorCodeOf(failure), ErrorCodeOf(got.err))
		case <-time.After(3 * time.Second):
			close(inst.release)
			t.Fatal("startup waited past its deadline for the rejected instance's Close")
		}
		select {
		case <-inst.closing:
		case <-time.After(3 * time.Second):
			t.Fatal("the instance returned with an error was never closed")
		}
		close(inst.release)
	})
}

// A result that was there when the startup deadline passed is used, although
// select may see the deadline first: a rejected instance's failed removal is
// reported, and an instance is not abandoned.
func TestStartupPrefersAResultThatIsAlreadyThere(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for range 64 {
		done := make(chan int, 1)
		done <- 7
		got, ok := resultBefore(ended, done)
		require.True(t, ok)
		require.Equal(t, 7, got)
	}
	_, ok := resultBefore(ended, make(chan int))
	require.False(t, ok)
}

// docs/usage-and-errors.md, "Stable error codes (C7)": cleanup and evidence failures joined to
// the one a run ended with are visible to errors.Is and change neither the
// code nor the telemetry category, at any depth.
func TestSecondaryFailuresDoNotClassifyARun(t *testing.T) {
	for _, primary := range []error{ErrTransport, ErrLease, ErrCLIExit, context.Canceled, fmt.Errorf("start: %w", ErrStart)} {
		for _, secondary := range []error{context.DeadlineExceeded, ErrOOM, ErrConfig, ErrRevoked, fmt.Errorf("rm: %w", ErrInput)} {
			joined := joinSecondary(primary, secondary)
			for _, err := range []error{
				joined,
				fmt.Errorf("launch: %w", joined),
				&AttemptError{Cause: joined, Callback: nil, NotSent: true},
				joinWriteFailure(joined, secondary),
				joinWriteFailure(primary, secondary),
			} {
				require.ErrorIs(t, err, primary)
				require.ErrorIs(t, err, secondary)
				require.Equal(t, ErrorCodeOf(primary), ErrorCodeOf(err), "%v", err)
				require.Equal(t, errorCategory(primary), errorCategory(err), "%v", err)
			}
		}
		withCallback := &AttemptError{Cause: joinSecondary(primary, ErrOOM), Callback: ErrConfig}
		require.Equal(t, errorCategory(primary), errorCategory(withCallback), "neither the callback's failure nor a secondary one is the cause")
	}
	require.Equal(t, ErrorCodeOOM, ErrorCodeOf(joinSecondary(nil, ErrOOM)), "a failure that is the only one is the primary one")
}

// CHANGELOG.md, "WarmPool applies the Starter contract": the pool applies the Starter contract the
// supervisor does. A box returned together with an error is removed, on a
// refill and on a cold start, and neither a box nor an error is a failure.
func TestWarmPoolAppliesTheStarterContract(t *testing.T) {
	startErr := errors.New("start failed after the box was created")
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name    string
		withBox bool
		err     error
		want    error
	}{
		{"box_and_error", true, startErr, startErr},
		{"nothing", false, nil, ErrSandbox},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var started, removed atomic.Int32
			refills := make(chan PoolEvent, 64)
			pool, err := NewWarmPool(WarmPoolConfig{
				Starter: startFunc(func(context.Context, Isolation) (Instance, error) {
					started.Add(1)
					if !tc.withBox {
						return nil, tc.err
					}
					a, b := net.Pipe()
					return &recordingInstance{Conn: a, peer: b, name: "box", onClose: func() { removed.Add(1) }}, tc.err
				}),
				Runtime:        runcForTest,
				Image:          digest,
				Lease:          5 * time.Second,
				Grace:          time.Second,
				Size:           1,
				MaxAge:         2 * time.Second,
				RefillInterval: time.Hour,
				OnEvent: func(e PoolEvent) {
					select {
					case refills <- e:
					default:
					}
				},
			})
			require.NoError(t, err)
			select {
			case <-refills:
			case <-time.After(5 * time.Second):
				t.Fatal("the pool reported no refill")
			}
			inst, err := pool.Start(t.Context(), Isolation{Runtime: runcForTest, Image: digest, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)})
			require.Nil(t, inst)
			require.ErrorIs(t, err, tc.want)
			require.NoError(t, pool.Close())
			require.GreaterOrEqual(t, started.Load(), int32(2), "a refill and a cold start")
			if tc.withBox {
				require.Equal(t, started.Load(), removed.Load(), "every box is removed")
			}
		})
	}
}

// A box that a refill rejects while the pool closes, and that cannot be
// removed, is reported by Close.
func TestWarmPoolCloseReportsARejectedBoxItCouldNotRemove(t *testing.T) {
	removeErr := errors.New("remove failed")
	entered := make(chan struct{})
	pool, err := NewWarmPool(WarmPoolConfig{
		Starter: startFunc(func(ctx context.Context, _ Isolation) (Instance, error) {
			close(entered)
			<-ctx.Done()
			a, b := net.Pipe()
			box := &recordingInstance{Conn: a, peer: b, name: "box", onClose: func() {}}
			return &failingCloseInstance{Instance: box, closeErr: removeErr}, ctx.Err()
		}),
		Runtime:        runcForTest,
		Image:          "sha256:" + strings.Repeat("a", 64),
		Lease:          5 * time.Second,
		Grace:          time.Second,
		Size:           1,
		MaxAge:         2 * time.Second,
		RefillInterval: time.Hour,
	})
	require.NoError(t, err)
	<-entered
	require.ErrorIs(t, pool.Close(), removeErr)
}
