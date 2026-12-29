package agenttether

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

type recordingStarter struct {
	delay   time.Duration
	mu      sync.Mutex
	specs   []Isolation
	created []string
	closed  map[string]int
	nextID  atomic.Int64
	onStart func(name string, peer net.Conn)
}

func (r *recordingStarter) Start(ctx context.Context, s Isolation) (Instance, error) {
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	id := r.nextID.Add(1)
	name := fmt.Sprintf("box-%d", id)
	a, b := net.Pipe()
	r.mu.Lock()
	r.specs = append(r.specs, s)
	r.created = append(r.created, name)
	if r.closed == nil {
		r.closed = map[string]int{}
	}
	r.mu.Unlock()
	if r.onStart != nil {
		go r.onStart(name, b)
	}
	return &recordingInstance{
		Conn: a,
		peer: b,
		name: name,
		onClose: func() {
			r.mu.Lock()
			r.closed[name]++
			r.mu.Unlock()
		},
	}, nil
}

type recordingInstance struct {
	net.Conn
	peer    net.Conn
	name    string
	once    sync.Once
	onClose func()
}

func (i *recordingInstance) Name() string                                 { return i.name }
func (i *recordingInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }
func (i *recordingInstance) Close() error {
	i.once.Do(func() {
		_ = i.Conn.Close()
		_ = i.peer.Close()
		i.onClose()
	})
	return nil
}

func TestWarmPoolValidation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	base := &recordingStarter{}

	// Rejects insecure-dev runtime.
	_, err := NewWarmPool(WarmPoolConfig{
		Starter: base,
		Runtime: insecureDevForTest,
		Image:   digest,
		Lease:   5 * time.Second,
		Grace:   time.Second,
		Size:    2,
		MaxAge:  2 * time.Second,
	})
	require.ErrorIs(t, err, ErrConfig)

	// Rejects MaxAge >= Lease (box would expire its watchdog lease while idle).
	_, err = NewWarmPool(WarmPoolConfig{
		Starter: base,
		Runtime: runscForTest,
		Image:   digest,
		Lease:   2 * time.Second,
		Grace:   time.Second,
		Size:    2,
		MaxAge:  2 * time.Second,
	})
	require.ErrorIs(t, err, ErrConfig)

	// Rejects Size < 1.
	_, err = NewWarmPool(WarmPoolConfig{
		Starter: base,
		Runtime: runscForTest,
		Image:   digest,
		Lease:   5 * time.Second,
		Grace:   time.Second,
		Size:    0,
		MaxAge:  time.Second,
	})
	require.ErrorIs(t, err, ErrConfig)
}

func TestWarmPoolSingleUseConfinementAndMetrics(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	starter := &recordingStarter{
		delay: 40 * time.Millisecond,
		onStart: func(_ string, peer net.Conn) {
			defer peer.Close()
			dec := json.NewDecoder(peer)
			var start Start
			if dec.Decode(&start) != nil {
				return
			}
			_, _ = fmt.Fprintln(peer, inferFrame)
			var reply Response
			if dec.Decode(&reply) != nil {
				return
			}
			_, _ = fmt.Fprintln(peer, exitFrame)
		},
	}

	var evMu sync.Mutex
	var events []PoolEvent
	pool, err := NewWarmPool(WarmPoolConfig{
		Starter:            starter,
		Runtime:            runscForTest,
		Image:              digest,
		Lease:              5 * time.Second,
		Grace:              time.Second,
		Size:               2,
		MaxAge:             2 * time.Second,
		MaxAttemptDuration: 30 * time.Second,
		RefillInterval:     20 * time.Millisecond,
		OnEvent: func(ev PoolEvent) {
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
		},
	})
	require.NoError(t, err)
	defer pool.Close()

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWait()
	require.NoError(t, pool.WaitReady(waitCtx))

	// Run 3 sequential attempts through Host.Run using the warm pool as Starter.
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  cfg,
			Codec:   syntheticCodec{},
			Starter: pool,
		},
		Authority: &grant{},
		Model:     finalModel,
		Tool:      noTool,
	}

	for range 3 {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		res, err := h.Run(ctx, sample())
		cancel()
		require.NoError(t, err)
		require.Equal(t, "host-result", res.Text)
	}

	// Verify startup timing via StartupMetrics and single-use names on direct Start.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, pool.WaitReady(ctx))
	iso := Isolation{Runtime: runscForTest, Image: digest, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(10 * time.Second)}
	inst1, err := pool.Start(ctx, iso)
	require.NoError(t, err)
	metrics1, ok := inst1.(StartupMetrics)
	require.True(t, ok)
	require.True(t, metrics1.WasWarm(), "expected warm hit from ready pool")
	require.Less(t, metrics1.StartupDuration(), starter.delay, "warm hit must beat cold start delay")
	name1 := inst1.Name()
	require.NoError(t, inst1.Close())

	inst2, err := pool.Start(ctx, iso)
	require.NoError(t, err)
	name2 := inst2.Name()
	require.NotEqual(t, name1, name2, "no box may ever be reused")
	require.NoError(t, inst2.Close())

	require.NoError(t, pool.Close())

	// Every created box received identical confinement parameters and was destroyed once.
	starter.mu.Lock()
	defer starter.mu.Unlock()
	require.GreaterOrEqual(t, len(starter.created), 5)
	for _, spec := range starter.specs {
		require.Equal(t, "runsc", spec.Runtime.Name())
		require.Equal(t, digest, spec.Image)
		require.Equal(t, 5*time.Second, spec.Lease)
		require.Equal(t, time.Second, spec.Grace)
	}
	for _, name := range starter.created {
		require.Equal(t, 1, starter.closed[name], "box %s must be destroyed exactly once", name)
	}

	// Verify startup time was recorded in PoolEvents.
	evMu.Lock()
	defer evMu.Unlock()
	var sawWarmHit, sawDestroy bool
	for _, ev := range events {
		if ev.Kind == PoolEventWarmHit {
			sawWarmHit = true
			require.True(t, ev.Warm)
			require.GreaterOrEqual(t, ev.Startup, time.Duration(0))
			require.NotEmpty(t, ev.Instance)
		}
		if ev.Kind == PoolEventDestroy {
			sawDestroy = true
		}
	}
	require.True(t, sawWarmHit, "expected warm_hit event")
	require.True(t, sawDestroy, "expected destroy event")
}

func TestWarmPoolAgeEvictionAndColdFallback(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	starter := &recordingStarter{}

	var evMu sync.Mutex
	var evicted int
	var coldStarts int
	pool, err := NewWarmPool(WarmPoolConfig{
		Starter:            starter,
		Runtime:            runscForTest,
		Image:              digest,
		Lease:              5 * time.Second,
		Grace:              time.Second,
		Size:               1,
		MaxAge:             60 * time.Millisecond,
		MaxAttemptDuration: 10 * time.Second,
		RefillInterval:     15 * time.Millisecond,
		OnEvent: func(ev PoolEvent) {
			evMu.Lock()
			switch ev.Kind {
			case PoolEventEvict:
				evicted++
			case PoolEventColdStart:
				coldStarts++
			}
			evMu.Unlock()
		},
	})
	require.NoError(t, err)
	defer pool.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, pool.WaitReady(ctx))

	// Wait for age eviction to destroy and replace the idle box.
	require.Eventually(t, func() bool {
		evMu.Lock()
		defer evMu.Unlock()
		return evicted >= 1
	}, 2*time.Second, 15*time.Millisecond)

	// Requesting a deadline beyond the warm box's deadline falls back to a cold start.
	coldIso := Isolation{Runtime: runscForTest, Image: digest, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)}
	inst, err := pool.Start(ctx, coldIso)
	require.NoError(t, err)
	metrics := inst.(StartupMetrics)
	require.False(t, metrics.WasWarm())
	require.NoError(t, inst.Close())

	evMu.Lock()
	require.GreaterOrEqual(t, coldStarts, 1)
	evMu.Unlock()
}

func TestWarmPoolPreStartDelayCountsTowardMaxAge(t *testing.T) {
	digest := "sha256:" + strings.Repeat("d", 64)
	starter := &recordingStarter{delay: 120 * time.Millisecond}

	pool, err := NewWarmPool(WarmPoolConfig{
		Starter:            starter,
		Runtime:            runscForTest,
		Image:              digest,
		Lease:              500 * time.Millisecond,
		Grace:              100 * time.Millisecond,
		Size:               1,
		MaxAge:             80 * time.Millisecond, // Pre-start delay (120ms) already exceeds MaxAge.
		MaxAttemptDuration: 2 * time.Second,
		RefillInterval:     30 * time.Millisecond,
	})
	require.NoError(t, err)
	defer pool.Close()

	// Wait long enough for refillOne to finish; it must discard the stale box instead of pooling it.
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, 0, pool.Depth(), "box whose pre-start already exceeded MaxAge must not enter pool")
}

func TestWarmPoolNearExpiryCheckoutGetsFullLease(t *testing.T) {
	digest := "sha256:" + strings.Repeat("e", 64)
	lease := 300 * time.Millisecond
	maxAge := 220 * time.Millisecond

	// Simulate a runner whose watchdog starts ticking before Starter.Start returns
	// and resets to a full lease upon receiving the start frame (matching main_linux.go).
	starter := &recordingStarter{
		delay: 15 * time.Millisecond,
		onStart: func(_ string, peer net.Conn) {
			defer peer.Close()
			wd := time.NewTimer(lease)
			defer wd.Stop()
			lines := make(chan []byte, 4)
			go func() {
				defer close(lines)
				dec := json.NewDecoder(peer)
				for {
					var raw json.RawMessage
					if err := dec.Decode(&raw); err != nil {
						return
					}
					lines <- raw
				}
			}()

			// Wait for start frame before watchdog expires.
			select {
			case <-wd.C:
				return
			case _, ok := <-lines:
				if !ok {
					return
				}
			}
			// Reset watchdog to full lease on start frame.
			if !wd.Stop() {
				select {
				case <-wd.C:
				default:
				}
			}
			wd.Reset(lease)

			_, _ = fmt.Fprintln(peer, inferFrame)
			for {
				select {
				case <-wd.C:
					return
				case raw, ok := <-lines:
					if !ok {
						return
					}
					var resp Response
					if json.Unmarshal(raw, &resp) != nil {
						return
					}
					if resp.Kind == "heartbeat" {
						wd.Reset(lease)
						_, _ = fmt.Fprintf(peer, `{"kind":"ack","id":%d}`+"\n", resp.ID)
						continue
					}
					_, _ = fmt.Fprintln(peer, exitFrame)
					return
				}
			}
		},
	}

	var evMu sync.Mutex
	var warmHits int
	pool, err := NewWarmPool(WarmPoolConfig{
		Starter:            starter,
		Runtime:            runscForTest,
		Image:              digest,
		Lease:              lease,
		Grace:              100 * time.Millisecond,
		Size:               1,
		MaxAge:             maxAge,
		MaxAttemptDuration: 2 * time.Second,
		RefillInterval:     20 * time.Millisecond,
		OnEvent: func(ev PoolEvent) {
			if ev.Kind == PoolEventWarmHit {
				evMu.Lock()
				warmHits++
				evMu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	defer pool.Close()

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWait()
	require.NoError(t, pool.WaitReady(waitCtx))

	// Idle near MaxAge so >50% of the initial lease has elapsed before checkout.
	time.Sleep(150 * time.Millisecond)

	cfg := Config{Image: digest, Heartbeat: 220 * time.Millisecond, Lease: lease, Grace: 100 * time.Millisecond}
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  cfg,
			Codec:   syntheticCodec{},
			Starter: pool,
		},
		Authority: &grant{},
		Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
			// Delay past the original idle+lease deadline (165ms + 200ms > 300ms),
			// but within the fresh full attempt lease (200ms < 300ms).
			select {
			case <-time.After(200 * time.Millisecond):
				return Answer{Text: "near-expiry-ok"}, CallbackError{}
			case <-ctx.Done():
				return Answer{}, CallbackError{Interrupted: true}
			}
		},
		Tool: noTool,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	res, err := h.Run(ctx, sample())
	require.NoError(t, err)
	require.Equal(t, "near-expiry-ok", res.Text)
	evMu.Lock()
	require.Equal(t, 1, warmHits, "expected checkout to use the near-expiry warm box")
	evMu.Unlock()
}

func TestWarmPoolCheckoutEnforcesAttemptDeadlineInsideBox(t *testing.T) {
	digest := "sha256:" + strings.Repeat("f", 64)
	var (
		mu             sync.Mutex
		observedStarts []map[string]any
	)
	starter := &recordingStarter{
		onStart: func(_ string, peer net.Conn) {
			defer peer.Close()
			dec := json.NewDecoder(peer)
			var raw map[string]any
			if dec.Decode(&raw) != nil {
				return
			}
			mu.Lock()
			observedStarts = append(observedStarts, raw)
			mu.Unlock()
			_, _ = fmt.Fprintln(peer, inferFrame)
			var reply Response
			if dec.Decode(&reply) != nil {
				return
			}
			_, _ = fmt.Fprintln(peer, exitFrame)
		},
	}

	pool, err := NewWarmPool(WarmPoolConfig{
		Starter:            starter,
		Runtime:            runscForTest,
		Image:              digest,
		Lease:              5 * time.Second,
		Grace:              time.Second,
		Size:               2,
		MaxAge:             3 * time.Second,
		MaxAttemptDuration: 2 * time.Minute,
		RefillInterval:     20 * time.Millisecond,
	})
	require.NoError(t, err)
	defer pool.Close()

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelWait()
	require.NoError(t, pool.WaitReady(waitCtx))

	// 1. Host.Run warm checkout with a short attempt deadline must transmit that
	// deadline inside the box on the start frame (not the pool's 2-minute deadline).
	shortDeadline := time.Now().Add(4 * time.Second)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  cfg,
			Codec:   syntheticCodec{},
			Starter: pool,
		},
		Authority: &grant{},
		Model:     finalModel,
		Tool:      noTool,
	}
	runCtx, cancelRun := context.WithDeadline(t.Context(), shortDeadline)
	defer cancelRun()
	res, err := h.Run(runCtx, sample())
	require.NoError(t, err)
	require.Equal(t, "host-result", res.Text)

	mu.Lock()
	require.Len(t, observedStarts, 1)
	rawDeadline, ok := observedStarts[0]["deadline_ms"].(float64)
	mu.Unlock()
	require.True(t, ok, "start frame must carry deadline_ms for in-box enforcement")
	require.Equal(t, shortDeadline.UnixMilli(), int64(rawDeadline))

	// 2. Direct WarmPool.Start checkout: even if caller omits deadline_ms or sends
	// a longer deadline_ms on start, the warm checkout clamps it to Isolation.Deadline.
	require.NoError(t, pool.WaitReady(waitCtx))
	directDeadline := time.Now().Add(3 * time.Second)
	inst, err := pool.Start(t.Context(), Isolation{
		Runtime:  runscForTest,
		Image:    digest,
		Lease:    5 * time.Second,
		Grace:    time.Second,
		Deadline: directDeadline,
	})
	require.NoError(t, err)
	require.True(t, inst.(StartupMetrics).WasWarm())
	_, err = fmt.Fprintf(inst, `{"kind":"start","protocol":1,"deadline_ms":%d}`+"\n", time.Now().Add(time.Minute).UnixMilli())
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(observedStarts) == 2
	}, 2*time.Second, 10*time.Millisecond)
	mu.Lock()
	clampedDeadline, ok := observedStarts[1]["deadline_ms"].(float64)
	mu.Unlock()
	require.True(t, ok)
	require.Equal(t, directDeadline.UnixMilli(), int64(clampedDeadline), "warm checkout must clamp start deadline_ms to requested attempt deadline")
	require.NoError(t, inst.Close())
}

func TestWarmPoolCloseDoesNotCancelCheckedOutInstances(t *testing.T) {
	digest := "sha256:" + strings.Repeat("d", 64)

	t.Run("checked-out-attempt-survives-pool-close-and-cancels-inflight-refill", func(t *testing.T) {
		var (
			seq             atomic.Int32
			inFlightStarted = make(chan struct{}, 1)
			inFlightAborted atomic.Bool
		)
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			n := seq.Add(1)
			if n == 2 {
				// Simulate a slow in-flight refill when the pool closes.
				select {
				case inFlightStarted <- struct{}{}:
				default:
				}
				<-ctx.Done()
				inFlightAborted.Store(true)
				return nil, ctx.Err()
			}
			hostConn, peerConn := net.Pipe()
			// Simulate a starter whose instance would break if its Start ctx is cancelled.
			stop := context.AfterFunc(ctx, func() {
				_ = peerConn.Close()
				_ = hostConn.Close()
			})
			inst := &recordingInstance{
				Conn:    hostConn,
				peer:    peerConn,
				name:    fmt.Sprintf("ctx-bound-%d", n),
				onClose: func() {},
			}
			go func() {
				defer peerConn.Close()
				dec := json.NewDecoder(peerConn)
				var start map[string]any
				if dec.Decode(&start) != nil {
					return
				}
				_, _ = fmt.Fprintln(peerConn, inferFrame)
				var reply Response
				if dec.Decode(&reply) != nil {
					return
				}
				_, _ = fmt.Fprintln(peerConn, exitFrame)
			}()
			return &cancelOnCloseInstance{Instance: inst, cleanup: func() { stop() }}, nil
		})

		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             4 * time.Second,
			MaxAttemptDuration: time.Minute,
			RefillInterval:     20 * time.Millisecond,
		})
		require.NoError(t, err)

		waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelWait()
		require.NoError(t, pool.WaitReady(waitCtx))

		modelEntered := make(chan struct{})
		releaseModel := make(chan struct{})
		cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Codec:   syntheticCodec{},
				Starter: pool,
			},
			Authority: &grant{},
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				close(modelEntered)
				select {
				case <-releaseModel:
					return Answer{Text: "survived-pool-close"}, CallbackError{}
				case <-ctx.Done():
					return Answer{}, CallbackError{Interrupted: true}
				}
			},
			Tool: noTool,
		}

		runCtx, cancelRun := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelRun()
		resCh := make(chan struct {
			res Result
			err error
		}, 1)
		go func() {
			res, err := h.Run(runCtx, sample())
			resCh <- struct {
				res Result
				err error
			}{res, err}
		}()

		select {
		case <-modelEntered:
		case out := <-resCh:
			t.Fatalf("Host.Run returned before Model was called: %v", out.err)
		}
		<-inFlightStarted
		// Close the pool while an attempt is checked out and a refill is in flight.
		require.NoError(t, pool.Close())
		require.True(t, inFlightAborted.Load(), "in-flight refill must be cancelled on pool Close")

		close(releaseModel)
		out := <-resCh
		require.NoError(t, out.err, "closing WarmPool must not interrupt an already checked-out attempt")
		require.Equal(t, "survived-pool-close", out.res.Text)
	})

	t.Run("docker-checked-out-workers-survive-pool-close", func(t *testing.T) {
		// Build a tiny fake docker CLI binary that runs an in-process synthetic
		// runner on stdin/stdout and emits a start event so we test real exec.Cmd lifetime.
		dir := t.TempDir()
		useFakeDockerSocket(t)
		bin := filepath.Join(dir, "docker")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		code := `package main
import (
	"bufio"
	"fmt"
	"os"
)
func main() {` + fakeDockerSkipGlobalFlags + `
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		fmt.Println("start")
		select {}
	case "inspect":
		// Return running + matching runtime + image.
		fmt.Printf("true %s %s\n", os.Getenv("FAKE_RUNTIME"), os.Getenv("FAKE_IMAGE"))
	case "run":
		sc := bufio.NewScanner(os.Stdin)
		if !sc.Scan() {
			os.Exit(1)
		}
		fmt.Println(` + "`" + `{"kind":"infer","id":"c1","body":{"model":"claude-sonnet-4-6","max_tokens":100,"system":[{"type":"text","text":"sys"}],"messages":[{"role":"user","content":"hi"}]}}` + "`" + `)
		if !sc.Scan() {
			os.Exit(1)
		}
		fmt.Println(` + "`" + `{"kind":"exited","code":0,"text":"cli-survived-close"}` + "`" + `)
	case "rm":
		os.Exit(0)
	}
}
`
		testbin.BuildSource(t, bin, code)

		t.Setenv("FAKE_IMAGE", digest)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

		for _, tc := range []struct {
			name        string
			fakeRuntime string
			starter     Starter
		}{
			{name: "docker", fakeRuntime: "runc", starter: Docker{RequireRuntime: RuntimeRunc}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("FAKE_RUNTIME", tc.fakeRuntime)
				pool, err := NewWarmPool(WarmPoolConfig{
					Starter:            tc.starter,
					Runtime:            runcForTest,
					Image:              digest,
					Lease:              5 * time.Second,
					Grace:              time.Second,
					Size:               1,
					MaxAge:             4 * time.Second,
					MaxAttemptDuration: time.Minute,
					RefillInterval:     20 * time.Millisecond,
				})
				require.NoError(t, err)
				waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancelWait()
				require.NoError(t, pool.WaitReady(waitCtx))

				iso := Isolation{
					Runtime:  runcForTest,
					Image:    digest,
					Lease:    5 * time.Second,
					Grace:    time.Second,
					Deadline: time.Now().Add(30 * time.Second),
				}
				inst, err := pool.Start(t.Context(), iso)
				require.NoError(t, err)
				require.True(t, inst.(StartupMetrics).WasWarm())

				// Close the pool BEFORE sending the start frame to the checked-out worker.
				require.NoError(t, pool.Close())

				// Worker must still be alive and complete the full frame exchange.
				_, err = fmt.Fprintln(inst, `{"kind":"start","protocol":1}`)
				require.NoError(t, err)
				sc := bufio.NewScanner(inst)
				require.True(t, sc.Scan(), "checked-out %s worker must not be killed by pool.Close()", tc.name)
				require.Contains(t, sc.Text(), `"kind":"infer"`)
				_, err = fmt.Fprintln(inst, `{"kind":"response","id":"c1","body":"ok"}`)
				require.NoError(t, err)
				require.True(t, sc.Scan())
				require.Contains(t, sc.Text(), `"cli-survived-close"`)
				require.NoError(t, inst.Close())
			})
		}
	})
}

type starterFunc func(context.Context, Isolation) (Instance, error)

func (f starterFunc) Start(ctx context.Context, s Isolation) (Instance, error) { return f(ctx, s) }

type cancelOnCloseInstance struct {
	Instance
	cleanup func()
}

func (c *cancelOnCloseInstance) Close() error {
	if c.cleanup != nil {
		c.cleanup()
	}
	return c.Instance.Close()
}

func TestWarmPoolStartFrameStrictValidation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	newWarmInst := func(t *testing.T) (Instance, func() []byte, func()) {
		t.Helper()
		var (
			mu       sync.Mutex
			received bytes.Buffer
		)
		starter := &recordingStarter{
			onStart: func(_ string, peer net.Conn) {
				defer peer.Close()
				buf := make([]byte, 4096)
				for {
					n, err := peer.Read(buf)
					if n > 0 {
						mu.Lock()
						received.Write(buf[:n])
						mu.Unlock()
					}
					if err != nil {
						return
					}
				}
			},
		}
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             4 * time.Second,
			MaxAttemptDuration: time.Minute,
			RefillInterval:     20 * time.Millisecond,
		})
		require.NoError(t, err)
		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, pool.WaitReady(waitCtx))
		inst, err := pool.Start(t.Context(), Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: time.Now().Add(10 * time.Second),
		})
		require.NoError(t, err)
		require.True(t, inst.(StartupMetrics).WasWarm())
		getReceived := func() []byte {
			mu.Lock()
			defer mu.Unlock()
			return bytes.Clone(received.Bytes())
		}
		cleanup := func() {
			_ = inst.Close()
			_ = pool.Close()
		}
		return inst, getReceived, cleanup
	}

	t.Run("oversized-fragmented-start-rejected-without-forwarding", func(t *testing.T) {
		inst, received, cleanup := newWarmInst(t)
		defer cleanup()

		chunk1 := bytes.Repeat([]byte("a"), MaxFrame-10)
		chunk2 := bytes.Repeat([]byte("b"), 20)
		_, err := inst.Write(chunk1)
		require.NoError(t, err)
		_, err = inst.Write(chunk2)
		require.ErrorIs(t, err, ErrSize)
		// Subsequent writes must remain rejected rather than bypassing start validation.
		_, err = inst.Write([]byte(`{"kind":"start","protocol":1}` + "\n"))
		require.ErrorIs(t, err, ErrSize)
		require.Empty(t, received(), "oversized start must never be forwarded to the box")
	})

	t.Run("oversized-single-write-start-rejected", func(t *testing.T) {
		inst, received, cleanup := newWarmInst(t)
		defer cleanup()

		oversized := append(bytes.Repeat([]byte(" "), MaxFrame+1), '\n')
		_, err := inst.Write(oversized)
		require.ErrorIs(t, err, ErrSize)
		require.Empty(t, received())
	})

	for name, payload := range map[string]string{
		"duplicate-top-level-key":   `{"kind":"start","protocol":1,"protocol":2}` + "\n",
		"duplicate-deadline-key":    `{"kind":"start","protocol":1,"deadline_ms":100,"deadline_ms":9999999999999}` + "\n",
		"escaped-duplicate-key":     `{"kind":"start","\u006bind":"start","protocol":1}` + "\n",
		"unknown-field":             `{"kind":"start","protocol":1,"extra":true}` + "\n",
		"case-mismatched-field":     `{"kind":"start","Protocol":1}` + "\n",
		"malformed-deadline-string": `{"kind":"start","protocol":1,"deadline_ms":"not-a-number"}` + "\n",
		"malformed-deadline-float":  `{"kind":"start","protocol":1,"deadline_ms":123.5}` + "\n",
		"malformed-deadline-null":   `{"kind":"start","protocol":1,"deadline_ms":null}` + "\n",
		"malformed-deadline-zero":   `{"kind":"start","protocol":1,"deadline_ms":0}` + "\n",
		"malformed-deadline-neg":    `{"kind":"start","protocol":1,"deadline_ms":-5}` + "\n",
		"malformed-deadline-bool":   `{"kind":"start","protocol":1,"deadline_ms":true}` + "\n",
		"non-start-kind":            `{"kind":"heartbeat","id":1}` + "\n",
		"invalid-json":              `{"kind":"start"` + "\n",
		"trailing-json":             `{"kind":"start","protocol":1}{}` + "\n",
		"unpaired-utf16-surrogate":  `{"kind":"start","profile":"\ud800"}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			inst, received, cleanup := newWarmInst(t)
			defer cleanup()

			_, err := inst.Write([]byte(payload))
			require.ErrorIs(t, err, ErrFrame, "malformed start %q must fail strictly without rewriting or forwarding", name)
			require.Empty(t, received(), "rejected start %q must not be forwarded to the box", name)
		})
	}
}

type failingCloseInstance struct {
	Instance
	closeErr error
	closed   atomic.Int32
}

func (f *failingCloseInstance) Close() error {
	f.closed.Add(1)
	_ = f.Instance.Close()
	return f.closeErr
}

func TestContainerDestructionErrorsPreservedAcrossLifecycle(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	destroyErr := errors.New("container destroy failed")

	t.Run("warm-pool-evict-and-close-preserve-errors", func(t *testing.T) {
		var (
			evMu   sync.Mutex
			events []PoolEvent
		)
		base := &recordingStarter{}
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			inst, err := base.Start(ctx, s)
			if err != nil {
				return nil, err
			}
			return &failingCloseInstance{Instance: inst, closeErr: destroyErr}, nil
		})
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             50 * time.Millisecond,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     15 * time.Millisecond,
			OnEvent: func(ev PoolEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		})
		require.NoError(t, err)

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, pool.WaitReady(waitCtx))

		// Wait for at least one age eviction event carrying destroyErr.
		require.Eventually(t, func() bool {
			evMu.Lock()
			defer evMu.Unlock()
			for _, ev := range events {
				if ev.Kind == PoolEventEvict && errors.Is(ev.Err, destroyErr) {
					return true
				}
			}
			return false
		}, 2*time.Second, 15*time.Millisecond, "evict event must preserve Close() error")

		// Ensure there is an idle box when Close runs, and Close must return destroyErr.
		require.NoError(t, pool.WaitReady(waitCtx))
		closeErr := pool.Close()
		require.ErrorIs(t, closeErr, destroyErr, "WarmPool.Close must return idle box destruction errors")
	})

	t.Run("warm-pool-discarded-refill-preserves-error", func(t *testing.T) {
		var (
			evMu   sync.Mutex
			events []PoolEvent
			nowMu  sync.Mutex
			now    = time.Now()
		)
		clock := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			// Advance clock past MaxAge during Start so refillOne discards the box.
			nowMu.Lock()
			now = now.Add(2 * time.Second)
			nowMu.Unlock()
			a, b := net.Pipe()
			return &failingCloseInstance{
				Instance: &recordingInstance{Conn: a, peer: b, name: "discarded-box", onClose: func() {}},
				closeErr: destroyErr,
			}, nil
		})
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     20 * time.Millisecond,
			Clock:              clock,
			OnEvent: func(ev PoolEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		})
		require.NoError(t, err)
		defer pool.Close()

		require.Eventually(t, func() bool {
			evMu.Lock()
			defer evMu.Unlock()
			for _, ev := range events {
				if ev.Kind == PoolEventDestroy && ev.Instance == "discarded-box" && errors.Is(ev.Err, destroyErr) {
					return true
				}
			}
			return false
		}, 2*time.Second, 15*time.Millisecond, "discarded refill must emit destroy event with Close() error")
	})

	t.Run("warm-pool-checkout-eviction-preserves-error", func(t *testing.T) {
		var (
			evMu   sync.Mutex
			events []PoolEvent
			nowMu  sync.Mutex
			now    = time.Now()
		)
		clock := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		var n atomic.Int32
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			a, b := net.Pipe()
			return &failingCloseInstance{
				Instance: &recordingInstance{Conn: a, peer: b, name: fmt.Sprintf("checkout-evict-%d", n.Add(1)), onClose: func() {}},
				closeErr: destroyErr,
			}, nil
		})
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     time.Hour,
			Clock:              clock,
			OnEvent: func(ev PoolEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		})
		require.NoError(t, err)
		defer pool.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, pool.WaitReady(waitCtx))

		// Advance clock past MaxAge so Start() itself evicts the idle box.
		nowMu.Lock()
		now = now.Add(2 * time.Second)
		nowMu.Unlock()

		inst, err := pool.Start(t.Context(), Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: clock().Add(5 * time.Second),
		})
		require.NoError(t, err)
		_ = inst.Close()

		evMu.Lock()
		var sawEvictErr bool
		for _, ev := range events {
			if ev.Kind == PoolEventEvict && errors.Is(ev.Err, destroyErr) {
				sawEvictErr = true
			}
		}
		evMu.Unlock()
		require.True(t, sawEvictErr, "checkout-time eviction must preserve Close() error in PoolEventEvict")
	})

	t.Run("host-run-preserves-close-error-on-success-and-cancel", func(t *testing.T) {
		for _, cancelMidRun := range []bool{false, true} {
			name := "normal-completion"
			if cancelMidRun {
				name = "context-cancel"
			}
			t.Run(name, func(t *testing.T) {
				starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						dec := json.NewDecoder(b)
						var start Start
						if dec.Decode(&start) != nil {
							return
						}
						if cancelMidRun {
							// Stay alive until closed by host cancellation.
							_, _ = fmt.Fprintln(b, inferFrame)
							var reply Response
							_ = dec.Decode(&reply)
							return
						}
						_, _ = fmt.Fprintln(b, inferFrame)
						var reply Response
						if dec.Decode(&reply) != nil {
							return
						}
						_, _ = fmt.Fprintln(b, exitFrame)
					}()
					return &failingCloseInstance{
						Instance: &recordingInstance{Conn: a, peer: b, name: "host-close-box", onClose: func() {}},
						closeErr: destroyErr,
					}, nil
				})

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				h := Host{
					Profile: Profile{
						ID:      "fixture",
						Policy:  digest,
						Runtime: runscForTest,
						Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second},
						Codec:   syntheticCodec{},
						Starter: starter,
					},
					Authority: &grant{},
					Model: func(mCtx context.Context, _ Conversation) (Answer, CallbackError) {
						if cancelMidRun {
							cancel()
							return Answer{}, CallbackError{Interrupted: true}
						}
						return Answer{Text: "done"}, CallbackError{}
					},
					Tool: noTool,
				}
				_, err := h.Run(ctx, sample())
				require.ErrorIs(t, err, destroyErr, "Host.Run must preserve container destruction error on %s", name)
			})
		}
	})
}

func TestWarmPoolRecoversRefillSlotAfterStalledStarter(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	var calls atomic.Int32
	starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
		if calls.Add(1) == 1 {
			// Stall forever unless WarmPool bounds the refill context.
			<-ctx.Done()
			return nil, ctx.Err()
		}
		a, b := net.Pipe()
		return &recordingInstance{Conn: a, peer: b, name: "recovered-box", onClose: func() {}}, nil
	})

	pool, err := NewWarmPool(WarmPoolConfig{
		Starter:            starter,
		Runtime:            runscForTest,
		Image:              digest,
		Lease:              120 * time.Millisecond,
		Grace:              60 * time.Millisecond,
		Size:               1,
		MaxAge:             90 * time.Millisecond,
		MaxAttemptDuration: time.Second,
		RefillInterval:     20 * time.Millisecond,
	})
	require.NoError(t, err)
	defer pool.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	require.NoError(t, pool.WaitReady(waitCtx), "WarmPool must bound stalled refills and recover the slot")
	require.GreaterOrEqual(t, calls.Load(), int32(2))
}

func TestWarmPoolRevalidatesAgeAndCancellationAfterDelayedEviction(t *testing.T) {
	digest := "sha256:" + strings.Repeat("5", 64)

	t.Run("delayed-eviction-discards-now-expired-picked-box-and-falls-back", func(t *testing.T) {
		var nowMu sync.Mutex
		now := time.Now()
		clock := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			nowMu.Lock()
			now = now.Add(d)
			nowMu.Unlock()
		}

		var (
			evMu      sync.Mutex
			events    []PoolEvent
			closedSet = make(map[string]int)
			n         atomic.Int32
		)
		// Construct a pool of size 2 where box-1 is created at t=0 and box-2 at t=600ms.
		// Closing box-1 simulates slow teardown by advancing clock by 800ms.
		box1Started := make(chan struct{})
		allowBox2 := make(chan struct{})
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			id := n.Add(1)
			name := fmt.Sprintf("delayed-evict-box-%d", id)
			if id == 1 {
				close(box1Started)
			} else if id == 2 {
				<-allowBox2
			}
			a, b := net.Pipe()
			return &recordingInstance{
				Conn: a,
				peer: b,
				name: name,
				onClose: func() {
					if id == 1 {
						// Slow eviction consumes 800ms while box-2 is already picked.
						advance(800 * time.Millisecond)
					}
					evMu.Lock()
					closedSet[name]++
					evMu.Unlock()
				},
			}, nil
		})

		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               2,
			MaxAge:             time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     time.Hour,
			Clock:              clock,
			OnEvent: func(ev PoolEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		})
		require.NoError(t, err)
		defer pool.Close()

		// Wait for box-1 to be created at t=0 and added to pool.
		<-box1Started
		require.Eventually(t, func() bool { return pool.Depth() == 1 }, 2*time.Second, 5*time.Millisecond)

		// Advance clock to t=600ms and allow box-2 to be created.
		// Note: box-2's refillOne already captured started=t=0 before calling starter!
		// Wait until box-2 is in the pool, then adjust its created timestamp deterministically
		// via a fresh pool refill? Better: let's set box-2's created timestamp directly under lock
		// or start with Size:1 -> no, let's check: refillOne captured started before calling Starter!
		// Setting created timestamps via pool.mu ensures exact t=0 (box-1) and t=600ms (box-2).
		close(allowBox2)
		require.Eventually(t, func() bool { return pool.Depth() == 2 }, 2*time.Second, 5*time.Millisecond)

		pool.mu.Lock()
		base := now
		// Ensure deterministic ordering: box-1 first (t=0), box-2 second (t=600ms).
		if pool.boxes[0].inst.Name() != "delayed-evict-box-1" {
			pool.boxes[0], pool.boxes[1] = pool.boxes[1], pool.boxes[0]
		}
		pool.boxes[0].created = base
		pool.boxes[1].created = base.Add(600 * time.Millisecond)
		pool.mu.Unlock()

		// Advance to t=1100ms: box-1 age=1100ms (>= 1s, expired), box-2 age=500ms (< 1s, picked).
		// Closing box-1 advances clock to t=1900ms, making box-2 age=1300ms (>= 1s, now expired!).
		advance(1100 * time.Millisecond)

		inst, err := pool.Start(t.Context(), Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: base.Add(5 * time.Second),
		})
		require.NoError(t, err)
		defer inst.Close()

		// box-2 MUST NOT be checked out after aging past MaxAge during box-1's eviction!
		require.NotEqual(t, "delayed-evict-box-2", inst.Name(), "expired picked box must be discarded after delayed eviction")
		metrics, ok := inst.(StartupMetrics)
		require.True(t, ok)
		require.False(t, metrics.WasWarm(), "must fall back to cold start when picked box expires during eviction")

		evMu.Lock()
		defer evMu.Unlock()
		require.Equal(t, 1, closedSet["delayed-evict-box-1"], "expired box-1 must be closed")
		require.Equal(t, 1, closedSet["delayed-evict-box-2"], "expired picked box-2 must be closed and discarded")
		var evictedBox1, evictedBox2, warmHitBox2 bool
		for _, ev := range events {
			if ev.Kind == PoolEventEvict && ev.Instance == "delayed-evict-box-1" {
				evictedBox1 = true
			}
			if ev.Kind == PoolEventEvict && ev.Instance == "delayed-evict-box-2" {
				evictedBox2 = true
			}
			if ev.Kind == PoolEventWarmHit && ev.Instance == "delayed-evict-box-2" {
				warmHitBox2 = true
			}
		}
		require.True(t, evictedBox1, "box-1 must emit PoolEventEvict")
		require.True(t, evictedBox2, "expired picked box-2 must emit PoolEventEvict")
		require.False(t, warmHitBox2, "expired picked box-2 must never emit PoolEventWarmHit")
	})

	t.Run("cancellation-during-delayed-eviction-aborts-checkout-without-leaking-picked-box", func(t *testing.T) {
		var nowMu sync.Mutex
		now := time.Now()
		clock := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var (
			evMu   sync.Mutex
			events []PoolEvent
			n      atomic.Int32
		)
		starter := starterFunc(func(sCtx context.Context, s Isolation) (Instance, error) {
			id := n.Add(1)
			name := fmt.Sprintf("cancel-evict-box-%d", id)
			a, b := net.Pipe()
			return &recordingInstance{
				Conn: a,
				peer: b,
				name: name,
				onClose: func() {
					if id == 1 {
						// Caller context cancels while box-1 is being evicted.
						cancel()
					}
				},
			}, nil
		})

		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               2,
			MaxAge:             time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     time.Hour,
			Clock:              clock,
			OnEvent: func(ev PoolEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		})
		require.NoError(t, err)
		defer pool.Close()

		require.Eventually(t, func() bool { return pool.Depth() == 2 }, 2*time.Second, 5*time.Millisecond)

		pool.mu.Lock()
		base := now
		if pool.boxes[0].inst.Name() != "cancel-evict-box-1" {
			pool.boxes[0], pool.boxes[1] = pool.boxes[1], pool.boxes[0]
		}
		pool.boxes[0].created = base
		pool.boxes[1].created = base.Add(900 * time.Millisecond)
		pool.mu.Unlock()

		// Advance to t=1100ms: box-1 is expired, box-2 is still fresh (age=200ms).
		nowMu.Lock()
		now = base.Add(1100 * time.Millisecond)
		nowMu.Unlock()

		inst, err := pool.Start(ctx, Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: base.Add(5 * time.Second),
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, inst)

		evMu.Lock()
		for _, ev := range events {
			require.NotEqual(t, PoolEventWarmHit, ev.Kind, "cancelled checkout must not emit PoolEventWarmHit")
		}
		evMu.Unlock()

		// Still-fresh box-2 must be returned to the pool (not leaked) and usable by a live caller.
		liveInst, err := pool.Start(t.Context(), Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: base.Add(5 * time.Second),
		})
		require.NoError(t, err)
		defer liveInst.Close()
		require.Equal(t, "cancel-evict-box-2", liveInst.Name())
		metrics, ok := liveInst.(StartupMetrics)
		require.True(t, ok)
		require.True(t, metrics.WasWarm())
	})

	t.Run("precancelled-context-does-not-consume-warm-box", func(t *testing.T) {
		var n atomic.Int32
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			a, b := net.Pipe()
			return &recordingInstance{Conn: a, peer: b, name: fmt.Sprintf("precancel-%d", n.Add(1)), onClose: func() {}}, nil
		})
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     time.Hour,
		})
		require.NoError(t, err)
		defer pool.Close()

		waitCtx, waitCancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer waitCancel()
		require.NoError(t, pool.WaitReady(waitCtx))

		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		inst, err := pool.Start(cancelled, Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: time.Now().Add(5 * time.Second),
		})
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, inst)
		require.Equal(t, 1, pool.Depth(), "pre-cancelled Start must leave warm box untouched")
	})
}

func TestWarmPoolRejectsStartAfterClose(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	otherDigest := "sha256:" + strings.Repeat("d", 64)

	t.Run("closed-pool-rejects-matching-and-mismatched-isolation-without-cold-start", func(t *testing.T) {
		var (
			starts atomic.Int32
			evMu   sync.Mutex
			events []PoolEvent
		)
		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			id := starts.Add(1)
			a, b := net.Pipe()
			return &recordingInstance{Conn: a, peer: b, name: fmt.Sprintf("after-close-%d", id), onClose: func() {}}, nil
		})
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runcForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             4 * time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     time.Hour,
			OnEvent: func(ev PoolEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		})
		require.NoError(t, err)

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, pool.WaitReady(waitCtx))
		require.NoError(t, pool.Close())

		startsBefore := starts.Load()
		evMu.Lock()
		eventsBefore := len(events)
		evMu.Unlock()

		cases := []struct {
			name string
			iso  Isolation
		}{
			{
				name: "matching-isolation",
				iso: Isolation{
					Runtime:  runcForTest,
					Image:    digest,
					Lease:    5 * time.Second,
					Grace:    time.Second,
					Deadline: time.Now().Add(5 * time.Second),
				},
			},
			{
				name: "mismatched-image",
				iso: Isolation{
					Runtime:  runcForTest,
					Image:    otherDigest,
					Lease:    5 * time.Second,
					Grace:    time.Second,
					Deadline: time.Now().Add(5 * time.Second),
				},
			},
			{
				name: "mismatched-runtime",
				iso: Isolation{
					Runtime:  runscForTest,
					Image:    digest,
					Lease:    5 * time.Second,
					Grace:    time.Second,
					Deadline: time.Now().Add(5 * time.Second),
				},
			},
			{
				name: "mismatched-lease-and-grace",
				iso: Isolation{
					Runtime:  runcForTest,
					Image:    digest,
					Lease:    10 * time.Second,
					Grace:    2 * time.Second,
					Deadline: time.Now().Add(5 * time.Second),
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				inst, err := pool.Start(t.Context(), tc.iso)
				require.ErrorIs(t, err, ErrSandbox, "closed pool must reject %s", tc.name)
				require.Nil(t, inst)
			})
		}

		require.Equal(t, startsBefore, starts.Load(), "closed pool must never invoke backing Starter.Start")
		evMu.Lock()
		afterEvents := events[eventsBefore:]
		evMu.Unlock()
		require.Empty(t, afterEvents, "closed pool must not emit warm or cold start events")
	})

	t.Run("pool-closed-during-eviction-rejects-cold-fallback", func(t *testing.T) {
		var (
			nowMu  sync.Mutex
			now    = time.Now()
			starts atomic.Int32
			pool   *WarmPool
		)
		clock := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}

		starter := starterFunc(func(ctx context.Context, s Isolation) (Instance, error) {
			id := starts.Add(1)
			a, b := net.Pipe()
			return &recordingInstance{
				Conn: a,
				peer: b,
				name: fmt.Sprintf("close-mid-evict-%d", id),
				onClose: func() {
					if id == 1 && pool != nil {
						// Close the pool synchronously while Start is evicting expired box-1
						// before falling through to cold start.
						_ = pool.Close()
					}
				},
			}, nil
		})

		var err error
		pool, err = NewWarmPool(WarmPoolConfig{
			Starter:            starter,
			Runtime:            runscForTest,
			Image:              digest,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             time.Second,
			MaxAttemptDuration: 10 * time.Second,
			RefillInterval:     time.Hour,
			Clock:              clock,
		})
		require.NoError(t, err)
		defer pool.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, pool.WaitReady(waitCtx))

		// Age box-1 past MaxAge so Start evicts it, triggering pool.Close() during eviction.
		nowMu.Lock()
		now = now.Add(2 * time.Second)
		nowMu.Unlock()

		inst, err := pool.Start(t.Context(), Isolation{
			Runtime:  runscForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: clock().Add(5 * time.Second),
		})
		require.ErrorIs(t, err, ErrSandbox, "Start must reject cold fallback after pool closes during eviction")
		require.Nil(t, inst)
		require.EqualValues(t, 1, starts.Load(), "must not start a cold container after pool closed during eviction")
	})
}

// SECURITY.md, "Runtime admission": each launch boundary asks the runtime
// again. A pool made before the process was marked production does not
// prestart a runc box after it.
func TestWarmPoolRefillAsksTheRuntimeAgain(t *testing.T) {
	unsetProductionEnv(t)
	started := make(chan Isolation, 64)
	refills := make(chan error, 64)
	pool, err := NewWarmPool(WarmPoolConfig{
		Starter: starterFunc(func(_ context.Context, s Isolation) (Instance, error) {
			started <- s
			return nil, errors.New("no box yet")
		}),
		Runtime: runcForTest, Image: "sha256:" + strings.Repeat("c", 64),
		Lease: 2 * time.Second, Grace: time.Second, Size: 1, MaxAge: time.Second,
		RefillInterval: 10 * time.Millisecond,
		OnEvent: func(ev PoolEvent) {
			if ev.Kind == PoolEventRefill {
				select {
				case refills <- ev.Err:
				default:
				}
			}
		},
	})
	require.NoError(t, err)
	defer pool.Close()
	<-started

	t.Setenv(ProductionEnvVar, "1")
	require.Eventually(t, func() bool { return errors.Is(<-refills, ErrRuntimePinned) }, 5*time.Second, time.Millisecond)
	for len(started) > 0 {
		<-started
	}
	require.ErrorIs(t, <-refills, ErrRuntimePinned)
	require.Empty(t, started, "a refused runtime never reaches the starter")
}
