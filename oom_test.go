package agenttether

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"testing"
	"testing/synctest"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

// Only a correlated memory event and termination count.
func TestOOMTermination(t *testing.T) {
	require.True(t, oomTermination([]byte("tether oom <no value>\ntether die 137\n"), "tether"))
	for _, events := range []string{"tether die 137", "tether oom", "tether oom\ntether die 0", "tether-other oom\ntether die 137", "tether oom\ntether-other die 137", "tether die 137\ntether oom"} {
		require.False(t, oomTermination([]byte(events), "tether"), events)
	}
}

func TestTerminationMissingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events string
	}{
		{name: "empty", events: ""},
		{name: "oom-only", events: "tether oom <no value>\n"},
		{name: "other-container-die-only", events: "tether-other die 0\n"},
		{name: "oom-with-other-container-die", events: "tether oom <no value>\ntether-other die 137\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oom, code, err := termination([]byte(tc.events), "tether")
			require.False(t, oom)
			require.Equal(t, 0, code)
			require.ErrorIs(t, err, ErrTerminationEvidence)
		})
	}

	oom, code, err := termination([]byte("tether die 137\n"), "tether")
	require.NoError(t, err)
	require.False(t, oom)
	require.Equal(t, 137, code)

	oom, code, err = termination([]byte("tether oom <no value>\ntether die 137\n"), "tether")
	require.NoError(t, err)
	require.True(t, oom)
	require.Equal(t, 137, code)

	_, _, err = termination([]byte("tether die\n"), "tether")
	require.ErrorIs(t, err, ErrFrame)
	require.NotErrorIs(t, err, ErrTerminationEvidence)
}

// A Docker startup stall has no confirmed agent execution.
func TestStartupStall(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	src, dst := io.Pipe()
	defer src.Close()
	defer dst.Close()
	done := make(chan error, 1)
	go func() {
		done <- readWorker(ctx, src, make(chan Event, 1), new(heartbeatSequence), 100*time.Millisecond, 1, cancel, func() {}, nil, nil)
	}()
	select {
	case <-ctx.Done():
		require.ErrorIs(t, context.Cause(ctx), ErrSandbox)
	case <-time.After(2 * time.Second):
		t.Fatal("The startup watchdog did not expire.")
	}
	require.NoError(t, dst.Close())
	<-done
}

// HOST-3. A runner that ignores a refusal cannot mask the originating failure.
func TestShutdownGraceAttribution(t *testing.T) {
	conn, dec, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{}, CallbackError{Independent: ErrRequest, NotSent: true}
	}, noTool, &grant{})
	send(t, conn, inferFrame)
	var reply Response
	require.NoError(t, dec.Decode(&reply))
	require.Equal(t, "refuse", reply.Kind)
	result := <-done
	require.ErrorIs(t, result.err, ErrRequest)
	require.NotErrorIs(t, result.err, ErrTeardown)
}

// A terminal event must fence heartbeats before the host
// receives it, including when the caller blocks on a final authority check.
func TestTerminalFrameStopsRenewal(t *testing.T) {
	for kind, frame := range map[string]string{
		"exited":  `{"kind":"exited","reason":"cli_exit","evidence":{"sent":false,"code":0},"late":0}`,
		"failure": `{"kind":"failure","reason":"protocol"}`,
		"stopped": `{"kind":"stopped"}`,
	} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			beat, stop := context.WithCancel(ctx)
			defer stop()
			frames := make(chan Event)
			done := make(chan error, 1)
			go func() {
				done <- readWorker(ctx, strings.NewReader(frame), frames, new(heartbeatSequence), time.Second, 1, cancel, stop, nil, nil)
			}()
			select {
			case <-frames:
				require.ErrorIs(t, beat.Err(), context.Canceled)
				require.NoError(t, ctx.Err())
				require.NoError(t, <-done)
			case <-ctx.Done():
				t.Fatal(context.Cause(ctx))
			case err := <-done:
				t.Fatalf("Reader exited before delivery: %v", err)
			}
		})
	}
}

func TestWorkerLeaseAndSize(t *testing.T) {
	var sent heartbeatSequence
	sent.n = 1
	ack := "{\"kind\":\"ack\",\"id\":1}\n"
	msg := "{\"kind\":\"infer\",\"id\":1,\"route\":\"model\",\"query\":\"none\",\"body\":{}}\n"
	for _, tt := range []struct {
		input string
		want  error
	}{
		{ack + ack, ErrFrame},
		{`{"kind":"ack","id":1,"reason":""}`, ErrFrame},
		{strings.Repeat("x", MaxFrame+1), ErrSize},
		{ack + msg + msg, ErrSize},
	} {
		ctx, cancel := context.WithCancelCause(t.Context())
		err := readWorker(ctx, strings.NewReader(tt.input), make(chan Event, 2), &sent, time.Second, 1, cancel, func() {}, nil, nil)
		cancel(nil)
		require.ErrorIs(t, err, tt.want)
	}
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	src, dst := io.Pipe()
	defer src.Close()
	defer dst.Close()
	done := make(chan error, 1)
	go func() {
		done <- readWorker(ctx, src, make(chan Event, 1), &sent, 100*time.Millisecond, 1, cancel, func() {}, nil, nil)
	}()
	_, err := io.WriteString(dst, ack+msg)
	require.NoError(t, err)
	sent.mu.Lock()
	sent.n++
	sent.mu.Unlock()
	select {
	case <-ctx.Done():
		require.ErrorIs(t, context.Cause(ctx), ErrLease)
	case <-time.After(2 * time.Second):
		t.Fatal("Missing acknowledgement did not expire the lease.")
	}
	require.NoError(t, dst.Close())
	<-done
}

func TestWorkerLeaseSingleOwnerGoroutine(t *testing.T) {
	t.Run("renewals-reset-owned-timer-and-later-expiry-cancels-with-err-lease", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var sent heartbeatSequence
			sent.n = 2
			src, dst := io.Pipe()
			defer src.Close()
			defer dst.Close()
			frames := make(chan Event, 2)
			done := make(chan error, 1)

			go func() {
				done <- readWorker(ctx, src, frames, &sent, 100*time.Millisecond, 2, cancel, func() {}, nil, nil)
			}()

			// Renew at t=60ms (deadline moves to 160ms, ready flips false -> true).
			time.Sleep(60 * time.Millisecond)
			_, err := io.WriteString(dst, `{"kind":"ack","id":1}`+"\n")
			require.NoError(t, err)

			// Advance past original 100ms deadline (t=120ms): renewed lease must stay alive.
			time.Sleep(60 * time.Millisecond)
			synctest.Wait()
			require.NoError(t, ctx.Err(), "original deadline must not cancel renewed lease")

			// Renew again at t=120ms (deadline moves to 220ms).
			_, err = io.WriteString(dst, `{"kind":"ack","id":2}`+"\n")
			require.NoError(t, err)

			// Advance past second deadline 160ms (t=180ms): still alive and accepts data frame.
			time.Sleep(60 * time.Millisecond)
			synctest.Wait()
			require.NoError(t, ctx.Err())

			_, err = io.WriteString(dst, `{"kind":"infer","id":1,"route":"model","query":"none","body":{}}`+"\n")
			require.NoError(t, err)
			ev := <-frames
			require.Equal(t, "infer", ev.Kind)

			// Advance past t=220ms without further acks: owned timer cancels ctx with ErrLease.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			require.ErrorIs(t, context.Cause(ctx), ErrLease)
			require.NoError(t, dst.Close())
			require.ErrorIs(t, <-done, ErrLease)
		})
	})

	t.Run("expiry-while-blocked-on-frame-delivery-cancels-independently-of-io", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var sent heartbeatSequence
			src, dst := io.Pipe()
			defer src.Close()
			defer dst.Close()
			// Unbuffered frames channel with no receiver blocks readWorker on frame delivery.
			frames := make(chan Event)
			done := make(chan error, 1)

			go func() {
				done <- readWorker(ctx, src, frames, &sent, 100*time.Millisecond, 2, cancel, func() {}, nil, nil)
			}()

			_, err := io.WriteString(dst, `{"kind":"infer","id":1,"route":"model","query":"none","body":{}}`+"\n")
			require.NoError(t, err)
			synctest.Wait()
			require.NoError(t, ctx.Err())

			// Lease expires while readWorker is blocked trying to send on frames.
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			require.ErrorIs(t, context.Cause(ctx), ErrLease)
			require.ErrorIs(t, <-done, ErrLease)
			require.NoError(t, dst.Close())
		})
	})

	t.Run("expiry-before-ack-prevents-resurrection", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var sent heartbeatSequence
			sent.n = 1
			src, dst := io.Pipe()
			defer src.Close()
			defer dst.Close()
			done := make(chan error, 1)

			go func() {
				done <- readWorker(ctx, src, make(chan Event, 1), &sent, 100*time.Millisecond, 1, cancel, func() {}, nil, nil)
			}()

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			require.ErrorIs(t, context.Cause(ctx), ErrSandbox)

			// Subsequent ack must fail closed with ErrSandbox and never resurrect the lease.
			_, _ = io.WriteString(dst, `{"kind":"ack","id":1}`+"\n")
			_ = dst.Close()
			require.ErrorIs(t, <-done, ErrSandbox)
		})
	})

	t.Run("terminal-frame-shuts-down-lease-goroutine-cleanly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			frames := make(chan Event, 1)
			done := make(chan error, 1)
			frame := `{"kind":"exited","reason":"cli_exit","evidence":{"sent":false,"code":0},"late":0}` + "\n"

			go func() {
				done <- readWorker(ctx, strings.NewReader(frame), frames, new(heartbeatSequence), 100*time.Millisecond, 1, cancel, func() {}, nil, nil)
			}()

			require.NoError(t, <-done)
			ev := <-frames
			require.Equal(t, "exited", ev.Kind)

			// Advance well past the lease duration: stopped goroutine must never cancel ctx.
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			require.NoError(t, ctx.Err(), "shut down lease goroutine must not cancel ctx")
		})
	})

	t.Run("delayed-renewal-cannot-win-against-expired-timer", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)

				// Gate the owning goroutine on an in-flight check while a renewal is
				// queued before expiry, then advance virtual time past lease expiry so
				// both timer.C and reqCh are simultaneously ready when the gate opens.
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

				w := newWorkerLease(ctx, cancel, 50*time.Millisecond, nowFn)
				defer w.close()

				time.Sleep(20 * time.Millisecond)
				gateArmed.Store(true)
				checkDone := make(chan error, 1)
				go func() { checkDone <- w.check() }()
				<-inCheck

				// Queue a renewal while the lease is still active (t=20ms < 50ms).
				renewDone := make(chan error, 1)
				go func() { renewDone <- w.renew() }()
				synctest.Wait()

				// Advance past the 50ms lease expiry while the renewal is queued.
				time.Sleep(40 * time.Millisecond)
				close(pauseCheck)

				require.NoError(t, <-checkDone, "iteration %d: pre-expiry check already sampled time before pause", i)
				err := <-renewDone
				require.ErrorIs(t, err, ErrSandbox, "iteration %d: delayed renewal must not renew expired lease", i)
				require.ErrorIs(t, context.Cause(ctx), ErrSandbox)
			})
		}
	})
}

// TestOOMKilledBoundedWaitAndEventWindow verifies G9 under short grace periods:
// exit waiting and event inspection cannot starve each other, and Docker CLI
// queries a completed nanosecond-precision event window rather than rounding
// until into the future.
func TestOOMKilledBoundedWaitAndEventWindow(t *testing.T) {
	t.Run("docker-cli-short-grace-and-stalled-done", func(t *testing.T) {
		dir := t.TempDir()
		useFakeDockerSocket(t)
		bin := filepath.Join(dir, "docker")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		argsFile := filepath.Join(dir, "events-args.txt")
		src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 || os.Args[1] != "events" {
		os.Exit(1)
	}
	_ = os.WriteFile(%q, []byte(strings.Join(os.Args[2:], "\n")), 0o600)
	fmt.Println("tether-short oom <no value>")
	fmt.Println("tether-short die 137")
}
`, argsFile)
		testbin.BuildSource(t, bin, src)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

		stalledDone := make(chan struct{})
		inst := &dockerInstance{
			name:    "tether-short",
			started: time.Now().UTC().Add(-20 * time.Millisecond),
			grace:   80 * time.Millisecond,
			done:    stalledDone,
		}

		callCtx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		killed, code, err := inst.OOMKilled(callCtx)
		require.NoError(t, err)
		require.True(t, killed)
		require.Equal(t, 137, code)

		rawArgs, err := os.ReadFile(argsFile)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(rawArgs)), "\n")
		var sinceRaw, untilRaw string
		for i := 0; i+1 < len(lines); i++ {
			if lines[i] == "--since" {
				sinceRaw = lines[i+1]
			}
			if lines[i] == "--until" {
				untilRaw = lines[i+1]
			}
		}
		sinceParsed, err := parseDockerEngineTimestamp(sinceRaw)
		require.NoError(t, err, "since must be Docker Unix seconds.nanoseconds, got %q", sinceRaw)
		untilParsed, err := parseDockerEngineTimestamp(untilRaw)
		require.NoError(t, err, "until must be Docker Unix seconds.nanoseconds, got %q", untilRaw)
		require.Contains(t, sinceRaw, ".", "since must include sub-second precision, got %q", sinceRaw)
		require.Contains(t, untilRaw, ".", "until must include sub-second precision, got %q", untilRaw)
		require.False(t, untilParsed.Before(sinceParsed), "event window must not be inverted")
		require.False(t, untilParsed.After(time.Now().UTC().Add(5*time.Millisecond)), "until must represent a completed window, not a future timestamp")
	})
}

// parseDockerEngineTimestamp mirrors Docker Engine's timetypes.ParseTimestamps
// for /events query parameters: only Unix seconds or seconds.nanoseconds (up to
// 9 fractional ASCII digits) are accepted; RFC3339/RFC3339Nano strings are rejected.
func parseDockerEngineTimestamp(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	secPart, fracPart, hasDot := strings.Cut(raw, ".")
	if secPart == "" {
		return time.Time{}, fmt.Errorf("invalid unix seconds in %q", raw)
	}
	for i := 0; i < len(secPart); i++ {
		if secPart[i] < '0' || secPart[i] > '9' {
			return time.Time{}, fmt.Errorf("invalid unix seconds in %q", raw)
		}
	}
	sec, err := strconv.ParseInt(secPart, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	if !hasDot {
		return time.Unix(sec, 0).UTC(), nil
	}
	if fracPart == "" || len(fracPart) > 9 {
		return time.Time{}, fmt.Errorf("invalid unix nanoseconds in %q", raw)
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return time.Time{}, fmt.Errorf("invalid unix nanoseconds in %q", raw)
		}
	}
	padded := fracPart + strings.Repeat("0", 9-len(fracPart))
	nsec, err := strconv.ParseInt(padded, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(sec, nsec).UTC(), nil
}

func TestDockerEventTimestampsUseUnixSecondsNanoseconds(t *testing.T) {
	_, err := parseDockerEngineTimestamp(time.Now().UTC().Format(time.RFC3339Nano))
	require.Error(t, err, "Docker Engine /events rejects RFC3339Nano")

	started := time.Unix(1700000000, 5).UTC()
	since, until := completedEventWindow(started)
	require.Equal(t, "1700000000.000000005", since, "sub-second nanoseconds must be zero-padded to 9 digits")
	sinceParsed, err := parseDockerEngineTimestamp(since)
	require.NoError(t, err)
	require.Equal(t, started, sinceParsed)
	untilParsed, err := parseDockerEngineTimestamp(until)
	require.NoError(t, err)
	require.Contains(t, until, ".")
	require.False(t, untilParsed.Before(sinceParsed))
	require.False(t, untilParsed.After(time.Now().UTC().Add(5*time.Millisecond)))

	zeroSince, zeroUntil := completedEventWindow(time.Time{})
	zs, err := parseDockerEngineTimestamp(zeroSince)
	require.NoError(t, err)
	zu, err := parseDockerEngineTimestamp(zeroUntil)
	require.NoError(t, err)
	require.False(t, zu.Before(zs))

	preEpochSince, preEpochUntil := completedEventWindow(time.Unix(-10, 123).UTC())
	require.Equal(t, "0.000000000", preEpochSince)
	_, err = parseDockerEngineTimestamp(preEpochUntil)
	require.NoError(t, err)
}

type scriptedOOMInstance struct {
	name      string
	read      *io.PipeReader
	write     *io.PipeWriter
	onOOM     func(call int) (bool, int, error)
	onClose   func() error
	oomCalls  atomic.Int32
	closeOnce sync.Once
	closeErr  error
}

func (s *scriptedOOMInstance) Name() string               { return s.name }
func (s *scriptedOOMInstance) Read(b []byte) (int, error) { return s.read.Read(b) }
func (s *scriptedOOMInstance) Write(b []byte) (int, error) {
	return s.write.Write(b)
}
func (s *scriptedOOMInstance) OOMKilled(context.Context) (bool, int, error) {
	n := int(s.oomCalls.Add(1))
	return s.onOOM(n)
}
func (s *scriptedOOMInstance) Close() error {
	s.closeOnce.Do(func() {
		_ = s.write.Close()
		_ = s.read.Close()
		if s.onClose != nil {
			s.closeErr = s.onClose()
		}
	})
	return s.closeErr
}

func TestHostRunPreservesPreAndPostCloseOOMErrors(t *testing.T) {
	digest := "sha256:" + strings.Repeat("9", 64)
	cfg := Config{Image: digest, Heartbeat: 100 * time.Millisecond, Lease: 5 * time.Second, Grace: 200 * time.Millisecond}

	makeStarter := func(onOOM func(call int) (bool, int, error), onClose func() error) Starter {
		return starterFunc(func(ctx context.Context, iso Isolation) (Instance, error) {
			hostR, runnerW := io.Pipe()
			runnerR, hostW := io.Pipe()
			go func() {
				defer runnerR.Close()
				// Read start frame, then close stdout to trigger EOF (ErrTransport) with readDone == nil.
				buf := make([]byte, 4096)
				_, _ = runnerR.Read(buf)
				_ = runnerW.Close()
			}()
			return &scriptedOOMInstance{
				name:    "tether-oom-scripted",
				read:    hostR,
				write:   hostW,
				onOOM:   onOOM,
				onClose: onClose,
			}, nil
		})
	}

	t.Run("retry-failure-joins-both-pre-close-and-post-close-causes", func(t *testing.T) {
		errPre := fmt.Errorf("pre-close inspect failed: daemon timeout")
		errPost := fmt.Errorf("post-close inspect failed: container removed")
		var calls atomic.Int32

		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Codec:   syntheticCodec{},
				Starter: makeStarter(func(call int) (bool, int, error) {
					calls.Store(int32(call))
					if call == 1 {
						return false, 0, errPre
					}
					return false, 0, errPost
				}, nil),
			},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := h.Run(ctx, sample())
		require.EqualValues(t, 2, calls.Load(), "Host.Run must attempt pre-close and post-close OOM inspection")
		require.ErrorIs(t, err, ErrTransport)
		require.ErrorIs(t, err, errPre, "original pre-close OOM inspection cause must be preserved when retry fails")
		require.ErrorIs(t, err, errPost, "post-close OOM inspection cause must also be preserved")
		require.NotErrorIs(t, err, ErrOOM)
	})

	t.Run("retry-success-attributes-oom-without-stale-pre-close-error", func(t *testing.T) {
		errPre := fmt.Errorf("pre-close container still exiting")
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Codec:   syntheticCodec{},
				Starter: makeStarter(func(call int) (bool, int, error) {
					if call == 1 {
						return false, 0, errPre
					}
					return true, 137, nil
				}, nil),
			},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrTransport)
		require.ErrorIs(t, err, ErrOOM)
		require.NotErrorIs(t, err, errPre, "resolved transient pre-close error should not pollute successful retry")
	})

	t.Run("parent-cancel-during-close-preserves-pre-close-error", func(t *testing.T) {
		errPre := fmt.Errorf("pre-close inspect failed before parent cancel")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Codec:   syntheticCodec{},
				Starter: makeStarter(func(call int) (bool, int, error) {
					if call == 1 {
						return false, 0, errPre
					}
					t.Errorf("post-close inspect should not run after parent cancellation")
					return false, 0, nil
				}, func() error {
					cancel()
					return nil
				}),
			},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrTransport)
		require.ErrorIs(t, err, errPre)
	})
}

// TestHostRunDelayedOOMEventsRetryDocker verifies G9 when the daemon has
// not yet recorded a `die` event during pre-close inspection: missing evidence
// returns ErrTerminationEvidence rather than (false, 0, nil), allowing the
// post-close retry to attribute ErrOOM on the Docker CLI starter
// (and surfacing ErrTerminationEvidence if `die` remains absent after close).
func TestHostRunDelayedOOMEventsRetryDocker(t *testing.T) {
	digest := "sha256:" + strings.Repeat("7", 64)
	cfg := Config{Image: digest, Heartbeat: 200 * time.Millisecond, Lease: 10 * time.Second, Grace: 2 * time.Second}

	buildFakeDockerOOM := func(t *testing.T, mode, closedFile, queryLog string) string {
		t.Helper()
		dir := t.TempDir()
		useFakeDockerSocket(t)
		bin := filepath.Join(dir, "docker")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		src := fmt.Sprintf(`package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	mode := %q
	digest := %q
	closedFile := %q
	queryLog := %q
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		hasUntil := false
		sinceRaw := ""
		untilRaw := ""
		cname := ""
		for i := 2; i < len(os.Args); i++ {
			if os.Args[i] == "--since" && i+1 < len(os.Args) {
				sinceRaw = os.Args[i+1]
			}
			if os.Args[i] == "--until" && i+1 < len(os.Args) {
				hasUntil = true
				untilRaw = os.Args[i+1]
			}
			if os.Args[i] == "--filter" && i+1 < len(os.Args) && strings.HasPrefix(os.Args[i+1], "container=") {
				cname = strings.TrimPrefix(os.Args[i+1], "container=")
			}
		}
		isUnixTS := func(raw string) bool {
			if raw == "" {
				return false
			}
			sec, frac, hasDot := strings.Cut(raw, ".")
			if sec == "" {
				return false
			}
			for i := 0; i < len(sec); i++ {
				if sec[i] < '0' || sec[i] > '9' {
					return false
				}
			}
			if !hasDot {
				return true
			}
			if frac == "" || len(frac) > 9 {
				return false
			}
			for i := 0; i < len(frac); i++ {
				if frac[i] < '0' || frac[i] > '9' {
					return false
				}
			}
			return true
		}
		if !isUnixTS(sinceRaw) || (hasUntil && !isUnixTS(untilRaw)) {
			os.Exit(2)
		}
		if !hasUntil {
			fmt.Println("start")
			time.Sleep(30 * time.Second)
			return
		}
		f, _ := os.OpenFile(queryLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if f != nil {
			_, _ = f.WriteString("1\n")
			_ = f.Close()
		}
		_, closedErr := os.Stat(closedFile)
		if closedErr != nil {
			if mode == "delayed-oom-only" || mode == "missing-persists" {
				fmt.Printf("%%s oom <no value>\n", cname)
			}
			return
		}
		if mode == "missing-persists" {
			fmt.Printf("%%s oom <no value>\n", cname)
			return
		}
		if mode == "delayed-non-oom" {
			fmt.Printf("%%s die 1\n", cname)
			return
		}
		fmt.Printf("%%s oom <no value>\n%%s die 137\n", cname, cname)
	case "inspect":
		fmt.Println("true runc " + digest)
	case "run":
		scan := bufio.NewScanner(os.Stdin)
		_ = scan.Scan()
		_ = os.Stdout.Close()
		for scan.Scan() {
		}
		_ = os.WriteFile(closedFile, []byte("closed"), 0600)
		os.Exit(137)
	case "rm":
		_ = os.WriteFile(closedFile, []byte("closed"), 0600)
		os.Exit(0)
	}
}
`, mode, digest, closedFile, queryLog)
		testbin.BuildSource(t, bin, src)
		return dir
	}

	for _, mode := range []string{"delayed-empty", "delayed-oom-only", "delayed-non-oom", "missing-persists"} {
		t.Run("docker-cli/"+mode, func(t *testing.T) {
			work := t.TempDir()
			closedFile := filepath.Join(work, "closed.flag")
			queryLog := filepath.Join(work, "events.log")
			binDir := buildFakeDockerOOM(t, mode, closedFile, queryLog)
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			h := Host{
				Profile: Profile{
					ID:      "fixture",
					Policy:  digest,
					Runtime: runcForTest,
					Config:  cfg,
					Codec:   syntheticCodec{},
					Starter: Docker{RequireRuntime: RuntimeRunc},
				},
				Authority: &grant{},
				Model:     finalModel,
				Tool:      noTool,
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			_, err := h.Run(ctx, sample())
			require.ErrorIs(t, err, ErrTransport)
			raw, rerr := os.ReadFile(queryLog)
			require.NoError(t, rerr)
			require.Equal(t, 2, len(strings.Fields(string(raw))), "missing pre-close die event must trigger post-close retry")
			switch mode {
			case "missing-persists":
				require.ErrorIs(t, err, ErrTerminationEvidence)
				require.NotErrorIs(t, err, ErrOOM)
			case "delayed-non-oom":
				require.NotErrorIs(t, err, ErrOOM)
				require.NotErrorIs(t, err, ErrTerminationEvidence)
			default:
				require.ErrorIs(t, err, ErrOOM)
				require.NotErrorIs(t, err, ErrTerminationEvidence)
			}
		})
	}
}
