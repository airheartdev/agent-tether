package telqueue

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQueueFIFOAndBounds(t *testing.T) {
	pool := NewPool(2)
	q := NewQueue(pool, 3)
	var mu sync.Mutex
	var got []int
	for i := 1; i <= 3; i++ {
		n := i
		q.Enqueue(func() {
			mu.Lock()
			got = append(got, n)
			mu.Unlock()
		})
	}
	drained := q.CloseAndWait(context.Background(), time.Second, func() {
		mu.Lock()
		got = append(got, 99)
		mu.Unlock()
	})
	require.True(t, drained)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []int{1, 2, 3, 99}, got)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, time.Millisecond)
}

func TestQueueCloseAndWaitBoundsBlockedCallback(t *testing.T) {
	pool := NewPool(2)
	q := NewQueue(pool, 4)
	entered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	q.Enqueue(func() {
		close(entered)
		<-release
	})
	<-entered

	start := time.Now()
	drained := q.CloseAndWait(context.Background(), 50*time.Millisecond, nil)
	require.False(t, drained)
	require.Less(t, time.Since(start), time.Second)
}

func TestQueueCloseAndWaitHonorsShorterContextDeadline(t *testing.T) {
	pool := NewPool(2)
	q := NewQueue(pool, 4)
	entered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	q.Enqueue(func() {
		close(entered)
		<-release
	})
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	start := time.Now()
	drained := q.CloseAndWait(ctx, 2*time.Second, nil)
	require.False(t, drained)
	require.Less(t, time.Since(start), 500*time.Millisecond)
}

func TestPoolBoundsWorkersAcrossBlockedQueuesAndExitsIdleWorkers(t *testing.T) {
	pool := NewPool(3)
	release := make(chan struct{})
	var started atomic.Int32

	for i := 0; i < 20; i++ {
		q := NewQueue(pool, 4)
		q.Enqueue(func() {
			started.Add(1)
			<-release
		})
		drained := q.CloseAndWait(context.Background(), 5*time.Millisecond, nil)
		require.False(t, drained)
	}

	require.LessOrEqual(t, pool.ActiveWorkers(), 3)
	require.LessOrEqual(t, started.Load(), int32(3))

	close(release)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, 2*time.Millisecond)
}

func TestQueueDoesNotStrandWorkerWithoutCloseAndReservesFinalSlot(t *testing.T) {
	pool := NewPool(2)
	var ran atomic.Int32
	for i := 0; i < 10; i++ {
		q := NewQueue(pool, 2)
		q.Enqueue(func() { ran.Add(1) })
		// Intentionally do not call CloseAndWait.
	}
	require.Eventually(t, func() bool { return ran.Load() == 10 }, time.Second, 2*time.Millisecond)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, 2*time.Millisecond)

	// Reserved final slot must run even when normal queue hits maxLen.
	q := NewQueue(pool, 2)
	gate := make(chan struct{})
	entered := make(chan struct{})
	q.Enqueue(func() {
		close(entered)
		<-gate
	})
	<-entered
	for i := 0; i < 10; i++ {
		q.Enqueue(func() {})
	}
	var finalRan atomic.Bool
	close(gate)
	drained := q.CloseAndWait(context.Background(), time.Second, func() {
		finalRan.Store(true)
	})
	require.True(t, drained)
	require.True(t, finalRan.Load())
}

func TestPoolCallBoundsBlockedHooksAndInvokesOnLate(t *testing.T) {
	pool := NewPool(2)

	// Fast call succeeds.
	got, ok := Call(pool, time.Second, func() int { return 42 }, nil)
	require.True(t, ok)
	require.Equal(t, 42, got)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, time.Millisecond)

	// Permanently blocked calls bound waiting and worker count, and invoke onLate once unblocked.
	release := make(chan struct{})
	var started, lateCount atomic.Int32
	for i := 0; i < 12; i++ {
		val, ok := Call(pool, 10*time.Millisecond, func() int {
			started.Add(1)
			<-release
			return 7
		}, func(v int) {
			if v == 7 {
				lateCount.Add(1)
			}
		})
		require.False(t, ok)
		require.Equal(t, 0, val)
	}
	require.LessOrEqual(t, pool.ActiveWorkers(), 2)
	require.LessOrEqual(t, started.Load(), int32(2))

	close(release)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, 2*time.Millisecond)
	require.Equal(t, started.Load(), lateCount.Load())
}

func TestPoolSubmitBoundedAndIndependentOfClosedQueue(t *testing.T) {
	pool := NewPool(2)
	q := NewQueue(pool, 4)
	require.True(t, q.CloseAndWait(context.Background(), time.Second, nil))

	// Enqueue on a closed queue returns false and drops the task.
	var dropped atomic.Bool
	require.False(t, q.Enqueue(func() { dropped.Store(true) }))

	// Submit runs on the pool independently of the closed queue and exits workers when idle.
	var ran atomic.Int32
	for i := 0; i < 8; i++ {
		require.True(t, pool.Submit(func() { ran.Add(1) }))
	}
	require.Eventually(t, func() bool { return ran.Load() == 8 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, time.Millisecond)
	require.False(t, dropped.Load())

	// Blocked submitted tasks stay bounded by maxWorkers and maxReady.
	release := make(chan struct{})
	var started, completed atomic.Int32
	accepted := 0
	for i := 0; i < pool.maxReady+20; i++ {
		if pool.Submit(func() {
			started.Add(1)
			<-release
			completed.Add(1)
		}) {
			accepted++
		}
	}
	require.LessOrEqual(t, pool.ActiveWorkers(), 2)
	require.LessOrEqual(t, started.Load(), int32(2))
	require.LessOrEqual(t, accepted, pool.maxReady+2)

	close(release)
	require.Eventually(t, func() bool { return completed.Load() == int32(accepted) }, 2*time.Second, 2*time.Millisecond)
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, 2*time.Millisecond)
}

func TestPoolReserveGuaranteesSubmitUnderSaturationAndCallWithCancel(t *testing.T) {
	pool := NewPool(2)

	// Block both workers so submitted tasks remain queued in taskHead.
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	var completed atomic.Int32
	for i := 0; i < 2; i++ {
		require.True(t, pool.Submit(func() {
			started <- struct{}{}
			<-release
			completed.Add(1)
		}))
	}
	<-started
	<-started

	// Acquire a reservation before filling the rest of the pool.
	reserved, ok := pool.Reserve()
	require.True(t, ok)
	require.NotNil(t, reserved)

	// Acquire a second reservation that we will later release.
	released, ok := pool.Reserve()
	require.True(t, ok)
	require.NotNil(t, released)

	// Fill all remaining pending capacity with unreserved submits.
	submitted := 0
	for i := 0; i < pool.maxReady+10; i++ {
		if pool.Submit(func() { completed.Add(1) }) {
			submitted++
		}
	}
	require.Equal(t, pool.maxReady-2, submitted)

	// Pool is now completely saturated: both Reserve and Submit must fail.
	extra, ok := pool.Reserve()
	require.False(t, ok)
	require.Nil(t, extra)
	require.False(t, pool.Submit(func() {}))

	// Submitting via the pre-acquired reservation MUST succeed even while saturated.
	var reservedRan atomic.Bool
	require.True(t, reserved.Submit(func() {
		reservedRan.Store(true)
		completed.Add(1)
	}))
	// Double Submit and Release after Submit are safe no-ops.
	require.False(t, reserved.Submit(func() {}))
	reserved.Release()

	// Releasing the unused reservation frees exactly one slot.
	released.Release()
	released.Release() // idempotent
	require.False(t, released.Submit(func() {}))

	reclaimed, ok := pool.Reserve()
	require.True(t, ok)
	require.False(t, pool.Submit(func() {}))
	reclaimed.Release()

	// Unblock workers and verify every queued + reserved task drains cleanly.
	close(release)
	wantCompleted := int32(2 + submitted + 1)
	require.Eventually(t, func() bool { return completed.Load() == wantCompleted }, 2*time.Second, 2*time.Millisecond)
	require.True(t, reservedRan.Load())
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, 2*time.Millisecond)

	// CallWithCancel invokes onCancel for invalid args, and NOT when fn succeeds.
	var canceled atomic.Int32
	_, ok = CallWithCancel[int](nil, time.Second, func() int { return 1 }, nil, func() { canceled.Add(1) })
	require.False(t, ok)
	require.Equal(t, int32(1), canceled.Load())

	val, ok := CallWithCancel(pool, time.Second, func() int { return 99 }, nil, func() { canceled.Add(1) })
	require.True(t, ok)
	require.Equal(t, 99, val)
	require.Equal(t, int32(1), canceled.Load())

	// Block all workers in CallWithCancel: started calls invoke onLate, queued
	// calls that time out before starting invoke onCancel instead.
	callRelease := make(chan struct{})
	callEntered := make(chan struct{}, 2)
	var lateCount, cancelCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok := CallWithCancel(pool, 20*time.Millisecond, func() int {
				callEntered <- struct{}{}
				<-callRelease
				return 1
			}, func(v int) {
				if v == 1 {
					lateCount.Add(1)
				}
			}, func() {
				cancelCount.Add(1)
			})
			require.False(t, ok)
		}()
	}
	<-callEntered
	<-callEntered

	// While both workers are blocked, a third CallWithCancel times out before starting.
	var neverRan atomic.Bool
	_, ok = CallWithCancel(pool, 10*time.Millisecond, func() int {
		neverRan.Store(true)
		return 2
	}, func(int) {
		lateCount.Add(100)
	}, func() {
		cancelCount.Add(1)
	})
	require.False(t, ok)
	require.Equal(t, int32(1), cancelCount.Load())

	wg.Wait()
	close(callRelease)
	require.Eventually(t, func() bool { return lateCount.Load() == 2 }, time.Second, 2*time.Millisecond)
	require.False(t, neverRan.Load())
	require.Equal(t, int32(1), cancelCount.Load())
	require.Eventually(t, func() bool { return pool.ActiveWorkers() == 0 }, time.Second, 2*time.Millisecond)
}
