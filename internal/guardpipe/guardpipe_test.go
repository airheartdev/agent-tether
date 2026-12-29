package guardpipe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGuardDeadlineHandshakeTightensAndConfirms(t *testing.T) {
	reqR, reqW := io.Pipe()
	ackR, ackW := io.Pipe()
	defer reqW.Close()
	defer ackR.Close()

	boxDeadline := time.UnixMilli(20000)
	attemptDeadline := time.UnixMilli(14000)

	var (
		mu       sync.Mutex
		gotDL    time.Time
		resetCnt int
	)
	serveDone := make(chan error, 1)
	go func() {
		defer reqR.Close()
		defer ackW.Close()
		serveDone <- Serve(reqR, ackW, boxDeadline, func(d time.Time) bool {
			mu.Lock()
			gotDL = d
			resetCnt++
			mu.Unlock()
			return true
		})
	}()

	err := Install(reqW, ackR, attemptDeadline, time.Time{})
	require.NoError(t, err)
	require.NoError(t, <-serveDone)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, resetCnt)
	require.Equal(t, attemptDeadline, gotDL)
}

func TestGuardDeadlineHandshakeAcceptsEqualDeadlineWithoutReset(t *testing.T) {
	reqR, reqW := io.Pipe()
	ackR, ackW := io.Pipe()
	defer reqW.Close()
	defer ackR.Close()

	boxDeadline := time.UnixMilli(20000)

	var gotDL time.Time
	serveDone := make(chan error, 1)
	go func() {
		defer reqR.Close()
		defer ackW.Close()
		serveDone <- Serve(reqR, ackW, boxDeadline, func(d time.Time) bool {
			gotDL = d
			return true
		})
	}()

	require.NoError(t, Install(reqW, ackR, boxDeadline, time.Time{}))
	require.NoError(t, <-serveDone)
	require.Equal(t, boxDeadline, gotDL)
}

func TestGuardDeadlineHandshakeRejectsExtendedAndExpiredDeadlines(t *testing.T) {
	t.Run("extended-past-box-deadline", func(t *testing.T) {
		reqR, reqW := io.Pipe()
		ackR, ackW := io.Pipe()
		defer reqW.Close()
		defer ackR.Close()

		boxDeadline := time.UnixMilli(20000)

		serveDone := make(chan error, 1)
		go func() {
			defer reqR.Close()
			defer ackW.Close()
			serveDone <- Serve(reqR, ackW, boxDeadline, func(time.Time) bool {
				t.Error("extended deadline must never reset timer")
				return false
			})
		}()

		err := Install(reqW, ackR, time.UnixMilli(25000), time.Time{})
		require.ErrorIs(t, err, ErrDeadlineRejected)
		require.ErrorIs(t, <-serveDone, ErrDeadlineRejected)
	})

	t.Run("already-expired-at-guard", func(t *testing.T) {
		reqR, reqW := io.Pipe()
		ackR, ackW := io.Pipe()
		defer reqW.Close()
		defer ackR.Close()

		now := time.UnixMilli(15000)
		boxDeadline := time.UnixMilli(20000)
		var expired atomic.Int32
		dt := NewDeadlineTimer(boxDeadline, func() time.Time { return now }, func() {
			expired.Add(1)
		})
		defer dt.Stop()

		serveDone := make(chan error, 1)
		go func() {
			defer reqR.Close()
			defer ackW.Close()
			serveDone <- Serve(reqR, ackW, boxDeadline, dt.Tighten)
		}()

		err := Install(reqW, ackR, time.UnixMilli(14000), time.Time{})
		require.ErrorIs(t, err, ErrDeadlineExpired)
		require.ErrorIs(t, <-serveDone, ErrDeadlineExpired)
		require.Equal(t, int32(1), expired.Load())
	})
}

func TestGuardDeadlineInstallFailsClosedOnPipeAndAckFaults(t *testing.T) {
	attemptDeadline := time.UnixMilli(14000)

	t.Run("closed-request-pipe", func(t *testing.T) {
		reqR, reqW := io.Pipe()
		_ = reqR.Close()
		err := Install(reqW, bytes.NewReader(nil), attemptDeadline, time.Time{})
		require.Error(t, err)
	})

	t.Run("closed-ack-pipe-without-confirmation", func(t *testing.T) {
		var reqBuf bytes.Buffer
		ackR, ackW := io.Pipe()
		_ = ackW.Close()
		err := Install(&reqBuf, ackR, attemptDeadline, time.Time{})
		require.Error(t, err)
	})

	t.Run("truncated-ack", func(t *testing.T) {
		var reqBuf bytes.Buffer
		err := Install(&reqBuf, bytes.NewReader([]byte{1, 2, 3}), attemptDeadline, time.Time{})
		require.Error(t, err)
	})

	t.Run("ack-reports-looser-deadline-than-requested", func(t *testing.T) {
		var reqBuf bytes.Buffer
		var ack [9]byte
		ack[0] = byte(ackOK)
		binary.LittleEndian.PutUint64(ack[1:9], uint64(attemptDeadline.Add(time.Second).UnixMilli()))
		err := Install(&reqBuf, bytes.NewReader(ack[:]), attemptDeadline, time.Time{})
		require.ErrorIs(t, err, ErrDeadlineRejected)
	})

	t.Run("stalled-ack-honors-deadline", func(t *testing.T) {
		reqR, reqW, err := os.Pipe()
		require.NoError(t, err)
		defer reqR.Close()
		defer reqW.Close()
		ackR, ackW, err := os.Pipe()
		require.NoError(t, err)
		defer ackR.Close()
		defer ackW.Close()

		// Drain req so write succeeds, but never write ack.
		go func() { _, _ = io.Copy(io.Discard, reqR) }()

		start := time.Now()
		err = Install(reqW, ackR, time.Now().Add(time.Minute), time.Now().Add(80*time.Millisecond))
		require.Error(t, err)
		require.True(t, errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ErrDeadlineExpired), "expected deadline error, got %v", err)
		require.Less(t, time.Since(start), time.Second)
	})

	t.Run("unsupported-deadlines-fail-closed-when-ioDeadline-set", func(t *testing.T) {
		reqR, reqW := io.Pipe()
		ackR, ackW := io.Pipe()
		defer reqR.Close()
		defer reqW.Close()
		defer ackR.Close()
		defer ackW.Close()

		// Neither io.PipeWriter nor io.PipeReader supports deadlines.
		// Install must fail closed immediately without blocking on write/read.
		start := time.Now()
		err := Install(reqW, ackR, time.Now().Add(time.Minute), time.Now().Add(50*time.Millisecond))
		require.Error(t, err)
		require.ErrorIs(t, err, os.ErrNoDeadline)
		require.Less(t, time.Since(start), 200*time.Millisecond)
	})

	t.Run("deadline-setup-errors-fail-closed-without-io", func(t *testing.T) {
		stubReq := &failingDeadlineWriter{err: os.ErrNoDeadline}
		stubAck := &failingDeadlineReader{err: os.ErrNoDeadline}

		err := Install(stubReq, stubAck, time.Now().Add(time.Minute), time.Now().Add(50*time.Millisecond))
		require.Error(t, err)
		require.ErrorIs(t, err, os.ErrNoDeadline)
		require.False(t, stubReq.wrote, "Install must not write when SetWriteDeadline fails")
		require.False(t, stubAck.read, "Install must not read when SetWriteDeadline fails")

		okReq := &failingDeadlineWriter{}
		err = Install(okReq, stubAck, time.Now().Add(time.Minute), time.Now().Add(50*time.Millisecond))
		require.Error(t, err)
		require.ErrorIs(t, err, os.ErrNoDeadline)
		require.False(t, okReq.wrote, "Install must not write when SetReadDeadline fails")
		require.False(t, stubAck.read, "Install must not read when SetReadDeadline fails")
	})
}

type failingDeadlineWriter struct {
	err   error
	wrote bool
}

func (w *failingDeadlineWriter) SetWriteDeadline(time.Time) error { return w.err }
func (w *failingDeadlineWriter) Write(p []byte) (int, error) {
	w.wrote = true
	return len(p), nil
}

type failingDeadlineReader struct {
	err  error
	read bool
}

func (r *failingDeadlineReader) SetReadDeadline(time.Time) error { return r.err }
func (r *failingDeadlineReader) Read(p []byte) (int, error) {
	r.read = true
	return 0, io.EOF
}

func TestDeadlineTimerSingleOwnerGoroutine(t *testing.T) {
	t.Run("tighten-replaces-timer-against-absolute-deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var expired atomic.Int32
			base := time.Now()
			dt := NewDeadlineTimer(base.Add(200*time.Millisecond), time.Now, func() {
				expired.Add(1)
			})
			defer dt.Stop()

			time.Sleep(60 * time.Millisecond)
			require.True(t, dt.Tighten(base.Add(120*time.Millisecond)))

			// Advance to t=110ms: must NOT expire yet.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(0), expired.Load())

			// Advance past tightened absolute deadline t=120ms: must expire once.
			time.Sleep(15 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(1), expired.Load(), "tightened deadline must trigger expiry exactly once")

			// Subsequent Expire and Tighten must fail closed without firing again.
			dt.Expire()
			require.False(t, dt.Tighten(base.Add(500*time.Millisecond)))
			synctest.Wait()
			require.Equal(t, int32(1), expired.Load())
		})
	})

	t.Run("tighten-never-loosens-existing-deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var expired atomic.Int32
			base := time.Now()
			dt := NewDeadlineTimer(base.Add(100*time.Millisecond), time.Now, func() {
				expired.Add(1)
			})
			defer dt.Stop()

			// Attempting to pass a later deadline leaves the original 100ms deadline intact.
			require.True(t, dt.Tighten(base.Add(500*time.Millisecond)))

			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(1), expired.Load(), "later deadline must never loosen original deadline")
		})
	})

	t.Run("stop-prevents-expiry-and-subsequent-expire-or-tighten", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var expired atomic.Int32
			base := time.Now()
			dt := NewDeadlineTimer(base.Add(100*time.Millisecond), time.Now, func() {
				expired.Add(1)
			})

			time.Sleep(50 * time.Millisecond)
			dt.Stop()
			dt.Expire()
			require.False(t, dt.Tighten(base.Add(60*time.Millisecond)))

			time.Sleep(200 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(0), expired.Load(), "stopped timer must never trigger expiry")
		})
	})

	t.Run("elapsed-deadline-and-expire-trigger-once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var expired atomic.Int32
			base := time.Now()
			dt := NewDeadlineTimer(base.Add(time.Minute), time.Now, func() {
				expired.Add(1)
			})
			defer dt.Stop()

			require.False(t, dt.Tighten(base))
			require.Equal(t, int32(1), expired.Load())
			dt.Expire()
			require.Equal(t, int32(1), expired.Load())
		})
	})

	t.Run("delayed-tighten-cannot-win-against-expired-timer", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			synctest.Test(t, func(t *testing.T) {
				var expired atomic.Int32
				pauseFirst := make(chan struct{})
				inFirst := make(chan struct{})
				var gateArmed atomic.Bool
				nowFn := func() time.Time {
					ts := time.Now()
					if gateArmed.CompareAndSwap(true, false) {
						close(inFirst)
						<-pauseFirst
					}
					return ts
				}

				base := time.Now()
				dt := NewDeadlineTimer(base.Add(50*time.Millisecond), nowFn, func() {
					expired.Add(1)
				})
				defer dt.Stop()

				time.Sleep(20 * time.Millisecond)
				gateArmed.Store(true)
				firstDone := make(chan bool, 1)
				go func() { firstDone <- dt.Tighten(base.Add(50 * time.Millisecond)) }()
				<-inFirst

				// Queue a second tighten while active, then advance past the 50ms expiry.
				delayedDone := make(chan bool, 1)
				go func() { delayedDone <- dt.Tighten(base.Add(45 * time.Millisecond)) }()
				synctest.Wait()
				time.Sleep(40 * time.Millisecond)
				close(pauseFirst)

				require.True(t, <-firstDone)
				require.False(t, <-delayedDone, "iteration %d: delayed tighten must not extend expired deadline timer", i)
				require.Equal(t, int32(1), expired.Load())
			})
		}
	})
}

// PROTOCOL.md "Warm checkout attempt deadline (D4)": an acknowledgement means
// the deadline is installed, so nothing is acknowledged without an installer.
func TestGuardDeadlineIsNotConfirmedWithoutAnInstaller(t *testing.T) {
	reqR, reqW := io.Pipe()
	ackR, ackW := io.Pipe()
	defer reqW.Close()
	defer ackR.Close()
	served := make(chan error, 1)
	go func() {
		defer reqR.Close()
		defer ackW.Close()
		served <- Serve(reqR, ackW, time.UnixMilli(20000), nil)
	}()
	require.ErrorIs(t, Install(reqW, ackR, time.UnixMilli(14000), time.Time{}), ErrDeadlineRejected)
	require.ErrorIs(t, <-served, ErrDeadlineRejected)
}
