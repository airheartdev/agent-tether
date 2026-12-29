package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/guardpipe"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestWatchLoopResetsLeaseOnStartFrame(t *testing.T) {
	lease := 240 * time.Millisecond
	inR, inW := io.Pipe()
	childR, childW := io.Pipe()
	defer inW.Close()
	defer childR.Close()

	done := make(chan int, 1)
	exitCode := make(chan int, 1)
	go func() {
		exitCode <- watchLoop(inR, childW, lease, time.Now().Add(time.Minute), nil, done)
		_ = childW.Close()
	}()

	// Consume 70% of the initial lease while idle (simulating a near-expiry warm box).
	time.Sleep(170 * time.Millisecond)

	// Deliver the start frame; watchLoop must reset the watchdog to a full lease.
	_, err := io.WriteString(inW, `{"kind":"start"}`+"\n")
	require.NoError(t, err)

	line, err := bufio.NewReader(childR).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, `{"kind":"start"}`+"\n", line)

	// Wait past the original 240ms lease (170ms + 150ms = 320ms > 240ms) without any heartbeat.
	// The watchdog must remain alive because the start frame granted a full 240ms attempt lease.
	select {
	case code := <-exitCode:
		t.Fatalf("watchdog expired early after start frame (exit=%d); idle time consumed attempt lease", code)
	case <-time.After(150 * time.Millisecond):
	}

	// Eventually, without heartbeats, the full post-start lease expires with exit code 123.
	select {
	case code := <-exitCode:
		require.Equal(t, 123, code)
	case <-time.After(time.Second):
		t.Fatal("watchdog did not expire after full post-start lease elapsed")
	}
}

func TestWatchLoopEnforcesStartDeadlineIndependently(t *testing.T) {
	lease := 2 * time.Second
	boxDeadline := time.Now().Add(10 * time.Second)
	attemptDeadline := time.Now().Add(200 * time.Millisecond)

	inR, inW := io.Pipe()
	childR, childW := io.Pipe()
	defer inW.Close()
	defer childR.Close()

	// Drain childR in background so writes never block.
	go func() { _, _ = io.Copy(io.Discard, childR) }()

	var (
		mu             sync.Mutex
		tightenedTo    time.Time
		tightenedCount int
	)
	done := make(chan int, 1)
	exitCode := make(chan int, 1)
	go func() {
		exitCode <- watchLoop(inR, childW, lease, boxDeadline, func(d time.Time) error {
			mu.Lock()
			tightenedTo = d
			tightenedCount++
			mu.Unlock()
			return nil
		}, done)
		_ = childW.Close()
	}()

	_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", attemptDeadline.UnixMilli())
	require.NoError(t, err)

	// Keep sending valid heartbeats so the lease never expires; the checkout deadline must still terminate with 124.
	stopHB := make(chan struct{})
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		seq := 0
		for {
			select {
			case <-stopHB:
				return
			case <-ticker.C:
				seq++
				if _, err := fmt.Fprintf(inW, `{"kind":"heartbeat","id":%d}`+"\n", seq); err != nil {
					return
				}
			}
		}
	}()
	defer close(stopHB)

	select {
	case code := <-exitCode:
		require.Equal(t, 124, code, "checkout attempt deadline must exit 124 independently of pool deadline and heartbeats")
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("watchdog failed to enforce start deadline_ms independently inside the box")
	}

	mu.Lock()
	require.Equal(t, 1, tightenedCount)
	require.Equal(t, attemptDeadline.UnixMilli(), tightenedTo.UnixMilli())
	mu.Unlock()
}

func TestWatchLoopRejectsInvalidOrExtendedStartDeadline(t *testing.T) {
	lease := time.Second
	boxDeadline := time.Now().Add(5 * time.Second)

	t.Run("beyond-box-deadline", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, io.Discard, lease, boxDeadline, nil, done)
		}()
		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", boxDeadline.Add(time.Minute).UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 125, <-exitCode)
	})

	t.Run("already-expired", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, io.Discard, lease, boxDeadline, nil, done)
		}()
		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", time.Now().Add(-time.Second).UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 124, <-exitCode)
	})

	malformedStarts := map[string]string{
		"explicit-null":  `{"kind":"start","deadline_ms":null}`,
		"explicit-zero":  `{"kind":"start","deadline_ms":0}`,
		"negative-zero":  `{"kind":"start","deadline_ms":-0}`,
		"negative":       `{"kind":"start","deadline_ms":-5}`,
		"float":          `{"kind":"start","deadline_ms":123.5}`,
		"string":         `{"kind":"start","deadline_ms":"123"}`,
		"bool":           `{"kind":"start","deadline_ms":true}`,
		"duplicate-key":  `{"kind":"start","deadline_ms":100,"deadline_ms":9999999999999}`,
		"non-start-kind": `{"kind":"heartbeat","id":1}`,
	}
	for name, frame := range malformedStarts {
		t.Run("watchLoop/"+name, func(t *testing.T) {
			inR, inW := io.Pipe()
			defer inW.Close()
			done := make(chan int, 1)
			exitCode := make(chan int, 1)
			go func() {
				exitCode <- watchLoop(inR, io.Discard, lease, boxDeadline, nil, done)
			}()
			_, err := fmt.Fprintln(inW, frame)
			require.NoError(t, err)
			require.Equal(t, 125, <-exitCode, "watchLoop must reject %s with exit 125", name)
		})
	}

	for name, rawDeadline := range map[string]string{
		"explicit-null": "null",
		"explicit-zero": "0",
		"negative":      "-5",
	} {
		t.Run("run/"+name, func(t *testing.T) {
			inR, inW, err := os.Pipe()
			require.NoError(t, err)
			outR, outW, err := os.Pipe()
			require.NoError(t, err)
			origIn, origOut := os.Stdin, os.Stdout
			os.Stdin, os.Stdout = inR, outW
			t.Cleanup(func() {
				os.Stdin, os.Stdout = origIn, origOut
				_ = inR.Close()
				_ = inW.Close()
				_ = outR.Close()
				_ = outW.Close()
			})

			frame := fmt.Sprintf(`{"kind":"start","protocol":1,"profile":"claude","policy":"sha256:0000000000000000000000000000000000000000000000000000000000000000","runtime":"runc","memory":1073741824,"input":{"instructions":"test","parts":["hi"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1},"lease_ms":5000,"deadline_ms":%s}`+"\n", rawDeadline)
			_, err = inW.WriteString(frame)
			require.NoError(t, err)
			require.NoError(t, inW.Close())

			code := run("5000", tether.DefaultMaxFrame)
			require.NoError(t, outW.Close())
			require.Equal(t, 1, code)
			var ev tether.Event
			require.NoError(t, json.NewDecoder(outR).Decode(&ev))
			require.Equal(t, "failure", ev.Kind)
			require.Equal(t, "start", ev.Reason)
		})
	}
}

func TestWatchLoopRequiresConfirmedGuardDeadlineBeforeForwarding(t *testing.T) {
	lease := 2 * time.Second
	boxDeadline := time.Now().Add(10 * time.Second)
	attemptDeadline := time.Now().Add(2 * time.Second)

	t.Run("pipe-error-aborts-before-forwarding-start", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		var childBuf bytes.Buffer
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, &childBuf, lease, boxDeadline, func(time.Time) error {
				return errors.New("broken guard pipe")
			}, done)
		}()

		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", attemptDeadline.UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 125, <-exitCode)
		require.Empty(t, childBuf.String(), "start frame must never be forwarded when guard deadline installation fails")
	})

	t.Run("guard-expired-ack-exits-124-without-forwarding", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		var childBuf bytes.Buffer
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, &childBuf, lease, boxDeadline, func(time.Time) error {
				return guardpipe.ErrDeadlineExpired
			}, done)
		}()

		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", attemptDeadline.UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 124, <-exitCode)
		require.Empty(t, childBuf.String(), "start frame must never be forwarded when PID 1 reports expiry")
	})

	t.Run("missing-guard-installer-with-box-deadline-fails-closed", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		var childBuf bytes.Buffer
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, &childBuf, lease, boxDeadline, nil, done)
		}()

		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", attemptDeadline.UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 125, <-exitCode)
		require.Empty(t, childBuf.String(), "start frame must not be forwarded without a guard deadline installer")
	})

	t.Run("unacknowledged-guard-pipe-eof-fails-before-forwarding", func(t *testing.T) {
		reqR, reqW, err := os.Pipe()
		require.NoError(t, err)
		ackR, ackW, err := os.Pipe()
		require.NoError(t, err)
		defer reqW.Close()
		defer ackR.Close()
		// Drain request bytes and close ack without confirming installation.
		go func() {
			var b [8]byte
			_, _ = io.ReadFull(reqR, b[:])
			_ = reqR.Close()
			_ = ackW.Close()
		}()

		inR, inW := io.Pipe()
		defer inW.Close()
		var childBuf bytes.Buffer
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, &childBuf, lease, boxDeadline, func(d time.Time) error {
				return guardpipe.Install(reqW, ackR, d, time.Now().Add(time.Second))
			}, done)
		}()

		_, err = fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", attemptDeadline.UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 125, <-exitCode)
		require.Empty(t, childBuf.String(), "start frame must not be forwarded without PID 1 confirmation")
	})

	t.Run("confirmed-guard-pipe-forwards-start-only-after-ack", func(t *testing.T) {
		reqR, reqW, err := os.Pipe()
		require.NoError(t, err)
		ackR, ackW, err := os.Pipe()
		require.NoError(t, err)
		defer reqW.Close()
		defer ackR.Close()

		guardInstalled := make(chan struct{})
		releaseAck := make(chan struct{})
		go func() {
			defer reqR.Close()
			defer ackW.Close()
			_ = guardpipe.Serve(reqR, ackW, boxDeadline, func(time.Time) bool {
				close(guardInstalled)
				<-releaseAck
				return true
			})
		}()

		inR, inW := io.Pipe()
		childR, childW := io.Pipe()
		defer inW.Close()
		defer childR.Close()

		forwarded := make(chan string, 1)
		go func() {
			line, err := bufio.NewReader(childR).ReadString('\n')
			if err == nil {
				forwarded <- line
			}
		}()

		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoop(inR, childW, lease, boxDeadline, func(d time.Time) error {
				return guardpipe.Install(reqW, ackR, d, time.Now().Add(time.Second))
			}, done)
			_ = childW.Close()
		}()

		_, err = fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", attemptDeadline.UnixMilli())
		require.NoError(t, err)

		<-guardInstalled
		select {
		case line := <-forwarded:
			t.Fatalf("start frame forwarded before PID 1 ack: %q", line)
		case <-time.After(50 * time.Millisecond):
		}

		close(releaseAck)
		select {
		case line := <-forwarded:
			require.Contains(t, line, `"kind":"start"`)
		case <-time.After(time.Second):
			t.Fatal("start frame was not forwarded after PID 1 confirmation")
		}
		require.NoError(t, inW.Close())
		require.Equal(t, 0, <-exitCode)
	})
}

func TestOpenInheritedPipeEnablesDeadlines(t *testing.T) {
	reqR, reqW, err := os.Pipe()
	require.NoError(t, err)
	defer reqR.Close()
	defer reqW.Close()
	ackR, ackW, err := os.Pipe()
	require.NoError(t, err)
	defer ackR.Close()
	defer ackW.Close()

	// Drain reqR so writes succeed, but leave ackW open without writing (stalled PID 1).
	go func() { _, _ = io.Copy(io.Discard, reqR) }()

	dupBlocking := func(f *os.File) int {
		fd, err := unix.Dup(int(f.Fd()))
		require.NoError(t, err)
		require.NoError(t, unix.SetNonblock(fd, false))
		return fd
	}

	inheritedReq, err := openInheritedPipe(dupBlocking(reqW), "guard-deadline")
	require.NoError(t, err)
	defer inheritedReq.Close()
	inheritedAck, err := openInheritedPipe(dupBlocking(ackR), "guard-deadline-ack")
	require.NoError(t, err)
	defer inheritedAck.Close()

	start := time.Now()
	err = guardpipe.Install(inheritedReq, inheritedAck, time.Now().Add(time.Minute), time.Now().Add(80*time.Millisecond))
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Less(t, time.Since(start), time.Second)
}

func TestWatchLoopRejectsExpiredLeaseRenewal(t *testing.T) {
	t.Run("start-after-monotonic-lease-expiry", func(t *testing.T) {
		lease := time.Minute
		var mu sync.Mutex
		cur := time.Now()
		initOnce := sync.Once{}
		initialized := make(chan struct{})
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			// Runs after the return value is read, so an advance cannot come first.
			defer initOnce.Do(func() { close(initialized) })
			return cur
		}
		advance := func(d time.Duration) {
			mu.Lock()
			cur = cur.Add(d)
			mu.Unlock()
		}

		boxDeadline := cur.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		defer inW.Close()
		var childBuf bytes.Buffer
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		var guardCalled bool
		go func() {
			exitCode <- watchLoopWithClock(inR, &childBuf, lease, boxDeadline, func(_, _ time.Time) error {
				guardCalled = true
				return nil
			}, done, nowFn)
		}()

		// Wait for watchLoopWithClock to initialize leaseExpiry, then advance clock
		// to exact lease expiry before start arrives.
		<-initialized
		advance(lease)
		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", nowFn().Add(5*time.Minute).UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 123, <-exitCode)
		require.False(t, guardCalled, "expired start must not invoke guard installer")
		require.Empty(t, childBuf.String(), "expired start must never be forwarded")
	})

	t.Run("guard-ack-completes-after-monotonic-lease-expiry", func(t *testing.T) {
		lease := time.Minute
		var mu sync.Mutex
		cur := time.Now()
		initOnce := sync.Once{}
		initialized := make(chan struct{})
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			// Runs after the return value is read, so an advance cannot come first.
			defer initOnce.Do(func() { close(initialized) })
			return cur
		}
		advance := func(d time.Duration) {
			mu.Lock()
			cur = cur.Add(d)
			mu.Unlock()
		}

		boxDeadline := cur.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		defer inW.Close()
		var childBuf bytes.Buffer
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		var gotIODeadline time.Time
		go func() {
			exitCode <- watchLoopWithClock(inR, &childBuf, lease, boxDeadline, func(_, ioDeadline time.Time) error {
				gotIODeadline = ioDeadline
				// Guard ack succeeds right after the idle lease elapses.
				advance(30 * time.Second)
				return nil
			}, done, nowFn)
		}()

		// Wait for leaseExpiry initialization, then consume 70% of idle lease before start arrives.
		<-initialized
		advance(42 * time.Second)
		startNow := nowFn()
		expectedLeaseExpiry := startNow.Add(18 * time.Second)
		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", startNow.Add(5*time.Minute).UnixMilli())
		require.NoError(t, err)
		require.Equal(t, 123, <-exitCode)
		require.Equal(t, expectedLeaseExpiry.UnixNano(), gotIODeadline.UnixNano(), "guard I/O deadline must be clamped to remaining idle lease")
		require.Empty(t, childBuf.String(), "start must not be forwarded when lease expired during guard ack")
	})

	t.Run("heartbeat-after-monotonic-lease-expiry", func(t *testing.T) {
		lease := time.Minute
		var mu sync.Mutex
		cur := time.Now()
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}
		advance := func(d time.Duration) {
			mu.Lock()
			cur = cur.Add(d)
			mu.Unlock()
		}

		boxDeadline := cur.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		childR, childW := io.Pipe()
		defer inW.Close()
		defer childR.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoopWithClock(inR, childW, lease, boxDeadline, func(_, _ time.Time) error {
				return nil
			}, done, nowFn)
			_ = childW.Close()
		}()

		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", nowFn().Add(5*time.Minute).UnixMilli())
		require.NoError(t, err)
		line, err := bufio.NewReader(childR).ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, line, `"kind":"start"`)

		// Advance monotonic clock past active lease before heartbeat #1 arrives.
		advance(lease)
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		require.Equal(t, 123, <-exitCode)
		_, err = bufio.NewReader(childR).ReadString('\n')
		require.ErrorIs(t, err, io.EOF, "expired heartbeat must not be forwarded to child")
	})

	t.Run("start-without-deadline-uses-single-monotonic-timestamp", func(t *testing.T) {
		lease := time.Minute
		base := time.Now()
		var mu sync.Mutex
		cur := base
		var queued []time.Time
		initOnce := sync.Once{}
		initialized := make(chan struct{})
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			// Runs after the return value is read, so an advance cannot come first.
			defer initOnce.Do(func() { close(initialized) })
			if len(queued) > 0 {
				ts := queued[0]
				queued = queued[1:]
				cur = ts
				return ts
			}
			return cur
		}
		setSchedule := func(ts ...time.Time) {
			mu.Lock()
			queued = append([]time.Time(nil), ts...)
			mu.Unlock()
		}
		setNow := func(ts time.Time) {
			mu.Lock()
			queued = nil
			cur = ts
			mu.Unlock()
		}

		boxDeadline := base.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		childR, childW := io.Pipe()
		defer inW.Close()
		defer childR.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoopWithClock(inR, childW, lease, boxDeadline, nil, done, nowFn)
			_ = childW.Close()
		}()

		<-initialized
		// Simulate a scheduling pause across old leaseExpiry (base+60s) right after
		// renewLease's expiry check returns base+55s: a second clock read would see
		// base+75s and extend leaseExpiry to base+135s instead of base+115s.
		setSchedule(
			base.Add(50*time.Second), // outer checkExpired on start frame
			base.Add(55*time.Second), // renewLease expiry check + new lease base
			base.Add(75*time.Second), // only reached if renewLease reads the clock a second time
		)
		_, err := io.WriteString(inW, `{"kind":"start"}`+"\n")
		require.NoError(t, err)
		childReader := bufio.NewReader(childR)
		line, err := childReader.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, `{"kind":"start"}`+"\n", line)

		// At base+115s (exact expiry of base+55s+lease), heartbeat #1 must be rejected.
		setNow(base.Add(115 * time.Second))
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		select {
		case code := <-exitCode:
			require.Equal(t, 123, code)
		case <-time.After(250 * time.Millisecond):
			_ = inW.Close()
			t.Fatal("start renewal extended lease across expiry via a second clock read")
		}
		_, err = childReader.ReadString('\n')
		require.ErrorIs(t, err, io.EOF, "heartbeat past single-timestamp start lease must not be forwarded")
	})

	t.Run("start-with-deadline-uses-single-monotonic-timestamp", func(t *testing.T) {
		lease := time.Minute
		base := time.Now()
		var mu sync.Mutex
		cur := base
		var queued []time.Time
		initOnce := sync.Once{}
		initialized := make(chan struct{})
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			// Runs after the return value is read, so an advance cannot come first.
			defer initOnce.Do(func() { close(initialized) })
			if len(queued) > 0 {
				ts := queued[0]
				queued = queued[1:]
				cur = ts
				return ts
			}
			return cur
		}
		setSchedule := func(ts ...time.Time) {
			mu.Lock()
			queued = append([]time.Time(nil), ts...)
			mu.Unlock()
		}
		setNow := func(ts time.Time) {
			mu.Lock()
			queued = nil
			cur = ts
			mu.Unlock()
		}

		boxDeadline := base.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		childR, childW := io.Pipe()
		defer inW.Close()
		defer childR.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoopWithClock(inR, childW, lease, boxDeadline, func(_, _ time.Time) error {
				// After PID 1 acks, simulate a pause across old leaseExpiry (base+60s)
				// if multiple clock reads occur between post-ack check and lease reset.
				setSchedule(
					base.Add(55*time.Second), // post-ack check + lease base
					base.Add(58*time.Second), // only reached if renewLease re-reads clock
					base.Add(75*time.Second), // only reached if renewLease splits check and add
				)
				return nil
			}, done, nowFn)
			_ = childW.Close()
		}()

		<-initialized
		setNow(base.Add(50 * time.Second))
		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", base.Add(5*time.Minute).UnixMilli())
		require.NoError(t, err)
		childReader := bufio.NewReader(childR)
		line, err := childReader.ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, line, `"kind":"start"`)

		// At base+115s (exact expiry of base+55s+lease), heartbeat #1 must be rejected.
		setNow(base.Add(115 * time.Second))
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		select {
		case code := <-exitCode:
			require.Equal(t, 123, code)
		case <-time.After(250 * time.Millisecond):
			_ = inW.Close()
			t.Fatal("post-ack start renewal extended lease across expiry via a second clock read")
		}
		_, err = childReader.ReadString('\n')
		require.ErrorIs(t, err, io.EOF, "heartbeat past single-timestamp post-ack start lease must not be forwarded")
	})

	t.Run("heartbeat-uses-single-monotonic-timestamp", func(t *testing.T) {
		lease := time.Minute
		base := time.Now()
		var mu sync.Mutex
		cur := base
		var queued []time.Time
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if len(queued) > 0 {
				ts := queued[0]
				queued = queued[1:]
				cur = ts
				return ts
			}
			return cur
		}
		setSchedule := func(ts ...time.Time) {
			mu.Lock()
			queued = append([]time.Time(nil), ts...)
			mu.Unlock()
		}
		setNow := func(ts time.Time) {
			mu.Lock()
			queued = nil
			cur = ts
			mu.Unlock()
		}

		boxDeadline := base.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		childR, childW := io.Pipe()
		defer inW.Close()
		defer childR.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoopWithClock(inR, childW, lease, boxDeadline, func(_, _ time.Time) error {
				return nil
			}, done, nowFn)
			_ = childW.Close()
		}()

		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", base.Add(5*time.Minute).UnixMilli())
		require.NoError(t, err)
		childReader := bufio.NewReader(childR)
		line, err := childReader.ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, line, `"kind":"start"`)

		// Simulate a scheduling pause across leaseExpiry (base+60s) right after
		// heartbeat #1's renewal expiry check returns base+55s.
		setSchedule(
			base.Add(50*time.Second), // outer checkExpired on heartbeat #1
			base.Add(55*time.Second), // renewLease expiry check + new lease base
			base.Add(75*time.Second), // only reached if renewLease reads the clock a second time
		)
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		line, err = childReader.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, `{"kind":"heartbeat","id":1}`+"\n", line)

		// At base+115s (exact expiry of base+55s+lease), heartbeat #2 must be rejected.
		setNow(base.Add(115 * time.Second))
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":2}`+"\n")
		require.NoError(t, err)
		select {
		case code := <-exitCode:
			require.Equal(t, 123, code)
		case <-time.After(250 * time.Millisecond):
			_ = inW.Close()
			t.Fatal("heartbeat renewal extended lease across expiry via a second clock read")
		}
		_, err = childReader.ReadString('\n')
		require.ErrorIs(t, err, io.EOF, "heartbeat #2 past single-timestamp renewal lease must not be forwarded")
	})

	t.Run("heartbeat-rejects-pause-crossing-expiry-before-renew", func(t *testing.T) {
		lease := time.Minute
		base := time.Now()
		var mu sync.Mutex
		cur := base
		var queued []time.Time
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if len(queued) > 0 {
				ts := queued[0]
				queued = queued[1:]
				cur = ts
				return ts
			}
			return cur
		}
		setSchedule := func(ts ...time.Time) {
			mu.Lock()
			queued = append([]time.Time(nil), ts...)
			mu.Unlock()
		}

		boxDeadline := base.Add(10 * time.Minute)
		inR, inW := io.Pipe()
		childR, childW := io.Pipe()
		defer inW.Close()
		defer childR.Close()
		done := make(chan int, 1)
		exitCode := make(chan int, 1)
		go func() {
			exitCode <- watchLoopWithClock(inR, childW, lease, boxDeadline, func(_, _ time.Time) error {
				return nil
			}, done, nowFn)
			_ = childW.Close()
		}()

		_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", base.Add(5*time.Minute).UnixMilli())
		require.NoError(t, err)
		childReader := bufio.NewReader(childR)
		line, err := childReader.ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, line, `"kind":"start"`)

		// Outer check passes at base+55s, then clock crosses base+60s before renewLease.
		setSchedule(
			base.Add(55*time.Second),
			base.Add(60*time.Second),
		)
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		require.Equal(t, 123, <-exitCode)
		_, err = childReader.ReadString('\n')
		require.ErrorIs(t, err, io.EOF, "heartbeat whose renewal crossed expiry must not be forwarded")
	})
}

func TestWatchLoopLeaseOwnerTerminatesIndependentlyOfIO(t *testing.T) {
	t.Run("lease-expires-and-terminates-while-onDeadline-stalled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inR, inW := io.Pipe()
			defer inW.Close()
			var childBuf bytes.Buffer
			done := make(chan int, 1)
			exitCode := make(chan int, 1)

			var terminated atomic.Int32
			releaseGuard := make(chan struct{})
			defer close(releaseGuard)

			go func() {
				exitCode <- watchLoopWithClockAndTerminate(
					inR,
					&childBuf,
					100*time.Millisecond,
					time.Now().Add(time.Minute),
					func(_, _ time.Time) error {
						<-releaseGuard
						return nil
					},
					done,
					time.Now,
					func() { terminated.Add(1) },
				)
			}()

			_, err := fmt.Fprintf(inW, `{"kind":"start","deadline_ms":%d}`+"\n", time.Now().Add(30*time.Second).UnixMilli())
			require.NoError(t, err)

			// Advance to lease expiry while onDeadline is permanently blocked.
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			require.Equal(t, 123, <-exitCode)
			require.Equal(t, int32(1), terminated.Load(), "lease owner must terminate child directly independent of stalled guard I/O")
			require.Empty(t, childBuf.String())
		})
	})

	t.Run("box-deadline-expires-while-idle-without-frames", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inR, inW := io.Pipe()
			defer inW.Close()
			done := make(chan int, 1)
			exitCode := make(chan int, 1)

			var terminated atomic.Int32
			go func() {
				exitCode <- watchLoopWithClockAndTerminate(
					inR,
					io.Discard,
					time.Minute,
					time.Now().Add(150*time.Millisecond),
					nil,
					done,
					time.Now,
					func() { terminated.Add(1) },
				)
			}()

			time.Sleep(150 * time.Millisecond)
			synctest.Wait()

			require.Equal(t, 124, <-exitCode)
			require.Equal(t, int32(1), terminated.Load())
		})
	})

	t.Run("heartbeat-renewal-resets-owned-timer-and-expires-after-new-lease", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inR, inW := io.Pipe()
			childR, childW := io.Pipe()
			defer inW.Close()
			defer childR.Close()
			go func() { _, _ = io.Copy(io.Discard, childR) }()

			done := make(chan int, 1)
			exitCode := make(chan int, 1)
			var terminated atomic.Int32
			go func() {
				exitCode <- watchLoopWithClockAndTerminate(
					inR,
					childW,
					100*time.Millisecond,
					time.Now().Add(time.Minute),
					nil,
					done,
					time.Now,
					func() { terminated.Add(1) },
				)
				_ = childW.Close()
			}()

			_, err := io.WriteString(inW, `{"kind":"start"}`+"\n")
			require.NoError(t, err)
			time.Sleep(60 * time.Millisecond)
			_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
			require.NoError(t, err)

			// Past original 100ms lease (t=120ms): must stay alive.
			time.Sleep(60 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(0), terminated.Load())

			// Past renewed 160ms lease (t=170ms): must terminate and exit 123.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, 123, <-exitCode)
			require.Equal(t, int32(1), terminated.Load())
		})
	})

	t.Run("delayed-renewal-cannot-win-against-expired-timer", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			synctest.Test(t, func(t *testing.T) {
				var terminated atomic.Int32
				pauseCheck := make(chan struct{})
				inCheck := make(chan struct{})
				var gateArmed atomic.Bool
				nowFn := func() time.Time {
					ts := time.Now()
					if gateArmed.CompareAndSwap(true, false) {
						close(inCheck)
						<-pauseCheck
					}
					return ts
				}

				wd := tether.NewBoxLease(50*time.Millisecond, time.Now().Add(time.Minute), nowFn, func() {
					terminated.Add(1)
				})
				defer wd.Stop()

				time.Sleep(20 * time.Millisecond)
				gateArmed.Store(true)
				checkDone := make(chan tether.BoxLeaseState, 1)
				go func() { checkDone <- wd.Check() }()
				<-inCheck

				// Queue a renewal while the lease is still active (t=20ms < 50ms).
				type renewRes struct {
					code int
					ok   bool
				}
				renewDone := make(chan renewRes, 1)
				go func() {
					code, ok := wd.Renew()
					renewDone <- renewRes{code: code, ok: ok}
				}()
				synctest.Wait()

				// Advance past the 50ms expiry while the renewal waits on reqCh.
				time.Sleep(40 * time.Millisecond)
				close(pauseCheck)

				st := <-checkDone
				require.False(t, st.Expired)
				res := <-renewDone
				require.False(t, res.ok, "iteration %d: delayed renewal must not renew expired runner lease", i)
				require.Equal(t, 123, res.code)
				require.Equal(t, 123, <-wd.Expired())
				require.Equal(t, int32(1), terminated.Load())
			})
		}
	})

	t.Run("delayed-set-attempt-resets-against-absolute-expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var terminated atomic.Int32
			pauseCheck := make(chan struct{})
			inCheck := make(chan struct{})
			var gateArmed atomic.Bool
			nowFn := func() time.Time {
				ts := time.Now()
				if gateArmed.CompareAndSwap(true, false) {
					close(inCheck)
					<-pauseCheck
				}
				return ts
			}

			base := time.Now()
			wd := tether.NewBoxLease(time.Minute, base.Add(10*time.Minute), nowFn, func() {
				terminated.Add(1)
			})
			defer wd.Stop()

			attemptDeadline := base.Add(80 * time.Millisecond)
			time.Sleep(10 * time.Millisecond)
			gateArmed.Store(true)
			checkDone := make(chan tether.BoxLeaseState, 1)
			go func() { checkDone <- wd.Check() }()
			<-inCheck

			// Queue setAttemptAndRenew at t=10ms, then delay delivery until t=50ms.
			type setRes struct {
				code int
				ok   bool
			}
			setDone := make(chan setRes, 1)
			go func() {
				code, ok := wd.SetAttemptAndRenew(attemptDeadline)
				setDone <- setRes{code: code, ok: ok}
			}()
			synctest.Wait()
			time.Sleep(40 * time.Millisecond)
			close(pauseCheck)

			require.False(t, (<-checkDone).Expired)
			res := <-setDone
			require.True(t, res.ok)

			// Timer must expire at absolute t=80ms (30ms remaining), not t=120ms.
			time.Sleep(29 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(0), terminated.Load())
			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, 124, <-wd.Expired())
			require.Equal(t, int32(1), terminated.Load())
		})
	})
}

// PROTOCOL.md, "Warm checkout attempt deadline (D4)": the watchdog's exit code
// names the expiry, and not what stopping the child at expiry made it report.
func TestWatchLoopNamesTheExpiryAndNotItsEffects(t *testing.T) {
	for i := 0; i < 50; i++ {
		inR, inW := io.Pipe()
		done := make(chan int, 1)
		code := watchLoopWithClockAndTerminate(inR, io.Discard, 5*time.Millisecond, time.Time{}, nil, done, time.Now, func() {
			done <- 125
			time.Sleep(time.Millisecond)
		})
		_ = inW.Close()
		require.Equal(t, 123, code)
	}
}

// slowWriter takes its first write only once released.
type slowWriter struct {
	release <-chan struct{}
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (w *slowWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *slowWriter) lines() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Count(w.buf.Bytes(), []byte("\n"))
}

// PROTOCOL.md, "Session-mode protocol clarifications": a host may send a burst of messages. The
// watchdog holds them back until the child reads, and forwards every one.
func TestWatchLoopForwardsABurstInFull(t *testing.T) {
	const messages = 60
	var in bytes.Buffer
	in.WriteString("{\"kind\":\"start\"}\n")
	for i := 1; i <= messages; i++ {
		fmt.Fprintf(&in, `{"kind":"message","id":%d,"parts":["x"]}`+"\n", i)
	}
	inR, inW := io.Pipe()
	defer inW.Close()
	release := make(chan struct{})
	child := &slowWriter{release: release}
	exitCode := make(chan int, 1)
	go func() {
		exitCode <- watchLoopWithClock(inR, child, 5*time.Second, time.Time{}, nil, make(chan int), time.Now)
	}()
	written := make(chan struct{})
	go func() { _, _ = inW.Write(in.Bytes()); close(written) }()
	select {
	case code := <-exitCode:
		t.Fatalf("a burst ended the box with %d", code)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-written
	require.Eventually(t, func() bool { return child.lines() == messages+1 }, 5*time.Second, time.Millisecond)
	_ = inW.Close()
	require.Zero(t, <-exitCode)
}

// A child that never reads again cannot hold the box past its lease.
func TestWatchLoopEndsAStalledChildAtTheLease(t *testing.T) {
	inR, inW := io.Pipe()
	defer inW.Close()
	release := make(chan struct{})
	defer close(release)
	exitCode := make(chan int, 1)
	go func() {
		exitCode <- watchLoopWithClock(inR, &slowWriter{release: release}, 100*time.Millisecond, time.Time{}, nil, make(chan int), time.Now)
	}()
	go func() {
		_, _ = io.WriteString(inW, "{\"kind\":\"start\"}\n")
		for i := 1; ; i++ {
			if _, err := fmt.Fprintf(inW, `{"kind":"heartbeat","id":%d}`+"\n", i); err != nil {
				return
			}
		}
	}()
	select {
	case code := <-exitCode:
		require.Equal(t, 123, code)
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled child held the box past its lease")
	}
}

// closedChild refuses every write, like a child that has ended, and reports the
// exit a little later.
type closedChild struct{ exited chan<- int }

func (c closedChild) Write([]byte) (int, error) {
	time.AfterFunc(20*time.Millisecond, func() { c.exited <- 0 })
	return 0, io.ErrClosedPipe
}

// PROTOCOL.md, "Warm checkout attempt deadline (D4)": a frame that a child
// ending cleanly no longer took does not change the exit code.
func TestWatchLoopReturnsTheExitOfAChildThatStoppedReading(t *testing.T) {
	inR, inW := io.Pipe()
	defer inW.Close()
	done := make(chan int, 1)
	go func() { _, _ = io.WriteString(inW, "{\"kind\":\"start\"}\n") }()
	require.Zero(t, watchLoopWithClock(inR, closedChild{done}, 5*time.Second, time.Time{}, nil, done, time.Now))
}

// docs/threat-model.md, G9: the host reports a memory limit when the runtime
// recorded an OOM kill and the container exited 137, so a runner process that
// the kernel killed has to show as 137.
func TestChildExitCodeKeepsAKill(t *testing.T) {
	for script, want := range map[string]int{
		"exit 0":        0,
		"exit 123":      123,
		"kill -KILL $$": 137,
		"kill -TERM $$": 125,
	} {
		cmd := exec.Command("/bin/sh", "-c", script)
		_ = cmd.Run()
		status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		require.True(t, ok)
		require.Equal(t, want, childExitCode(unix.WaitStatus(status)), script)
	}
}
