package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// stallWriteInstance lets a number of writes through and then blocks every
// later write until the instance is closed, like a box that stopped reading
// its input without closing anything.
type stallWriteInstance struct {
	net.Conn
	writes   atomic.Int64
	passes   int64
	released chan struct{}
}

func (s *stallWriteInstance) Write(p []byte) (int, error) {
	if s.writes.Add(1) > s.passes {
		<-s.released
		return 0, errors.New("write abandoned at close")
	}
	return s.Conn.Write(p)
}

func (s *stallWriteInstance) Close() error {
	select {
	case <-s.released:
	default:
		close(s.released)
	}
	return s.Conn.Close()
}
func (*stallWriteInstance) Name() string                                 { return "fixture" }
func (*stallWriteInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

func teardownHost(inst Instance, model Model, cfg Config) Host {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg.Image = digest
	return Host{
		Profile:   Profile{ID: "fixture", Policy: digest, Runtime: runcForTest, Config: cfg, Starter: fixedStarter{inst: inst}, Codec: syntheticCodec{}},
		Model:     model,
		Tool:      noTool,
		Authority: &grant{},
	}
}

// docs/session-internals.md "Grace-bounded teardown": attempt refusalPending enforces
// Config.Grace through one teardown deadline. A refusal whose frame the box
// never takes must still end the attempt at that deadline, and with the
// refusal as its error, whether the box then leaves its output open or
// closes it.
func TestAttemptRefusalDeadlineSurvivesWriteFailure(t *testing.T) {
	fault := errors.New("model provider is unavailable")
	model := func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{}, CallbackError{Independent: fault}
	}
	for _, tc := range []struct {
		name      string
		closesOut bool
	}{
		{"box_leaves_output_open", false},
		{"box_closes_output", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aConn, bConn := net.Pipe()
			t.Cleanup(func() { _ = bConn.Close() })
			// Write 1 is the start frame; write 2, the refusal, fails.
			inst := &failWriteInstance{Conn: aConn, failAtWrite: 1}
			h := teardownHost(inst, model, Config{Heartbeat: time.Second, Lease: 4 * time.Second, Grace: 300 * time.Millisecond})
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			t.Cleanup(cancel)
			done := make(chan completion, 1)
			began := time.Now()
			go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

			dec := json.NewDecoder(bConn)
			var start Start
			require.NoError(t, dec.Decode(&start))
			send(t, bConn, inferFrame)
			if tc.closesOut {
				// Let the refusal's write fail before the box goes away.
				time.Sleep(100 * time.Millisecond)
				_ = bConn.Close()
			}

			res := <-done
			require.Less(t, time.Since(began), 3*time.Second, "the refusal deadline was abandoned")
			require.ErrorIs(t, res.err, fault)
			cause := initiatingCause(res.err)
			require.NotErrorIs(t, cause, ErrTransport)
			require.NotErrorIs(t, cause, context.DeadlineExceeded)
		})
	}
}

// docs/session-internals.md "Grace-bounded teardown": a write the box cannot take moves the
// attempt to draining, and draining is bounded by Config.Grace like every
// other teardown. Here the box stops reading, the heartbeat queue fills and
// a heartbeat is rejected at the queue, while the box keeps its output open.
func TestAttemptDrainingIsBoundedAfterQueueRejection(t *testing.T) {
	aConn, bConn := net.Pipe()
	t.Cleanup(func() { _ = bConn.Close() })
	// Write 1 is the start frame; every later write blocks.
	inst := &stallWriteInstance{Conn: aConn, passes: 1, released: make(chan struct{})}
	h := teardownHost(inst, finalModel, Config{Heartbeat: 2 * time.Millisecond, Lease: 4 * time.Second, Grace: 300 * time.Millisecond})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	done := make(chan completion, 1)
	began := time.Now()
	go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

	dec := json.NewDecoder(bConn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	res := <-done
	require.Less(t, time.Since(began), 3*time.Second, "draining had no deadline")
	require.ErrorIs(t, res.err, errAttemptDrainGrace)
	require.ErrorIs(t, res.err, ErrTransport)
	require.NotErrorIs(t, res.err, context.DeadlineExceeded)
}

// causeWriteInstance lets a number of writes through and then fails every
// later write with one distinguishable error.
type causeWriteInstance struct {
	net.Conn
	writes atomic.Int64
	passes int64
	cause  error
}

func (c *causeWriteInstance) Write(p []byte) (int, error) {
	if c.writes.Add(1) > c.passes {
		return 0, c.cause
	}
	return c.Conn.Write(p)
}
func (*causeWriteInstance) Name() string                                 { return "fixture" }
func (*causeWriteInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

// failedWriteInstance fails a write while the supervisor is held in an
// authority call, and first ends its output if closeOutput is set.
type failedWriteInstance struct {
	*causeWriteInstance
	entered, held chan struct{}
	closeOutput   func() error
}

func (f *failedWriteInstance) Write(p []byte) (int, error) {
	n, err := f.causeWriteInstance.Write(p)
	if err == nil {
		return n, nil
	}
	close(f.entered)
	<-f.held
	if f.closeOutput != nil {
		_ = f.closeOutput()
	}
	return n, err
}

// holdingAuthority holds its caller, once inst is failing a write, for long
// enough that everything the failure causes has happened.
type holdingAuthority struct {
	grant
	inst *failedWriteInstance
	once sync.Once
}

func (a *holdingAuthority) Check(ctx context.Context) error { return a.CheckLease(ctx) }

func (a *holdingAuthority) CheckLease(ctx context.Context) error {
	select {
	case <-a.inst.entered:
		a.once.Do(func() {
			close(a.inst.held)
			time.Sleep(30 * time.Millisecond)
		})
	default:
	}
	return a.grant.CheckLease(ctx)
}

// docs/session-internals.md "Grace-bounded teardown": a failed write drains the attempt, and
// the attempt then ends as a transport failure when the box goes away or the
// teardown deadline passes. That transport failure must still say why the
// write failed, without becoming a different kind of failure for the error
// code and the telemetry category, whatever the write failed with.
func TestAttemptWriteFailureCauseReachesTheCaller(t *testing.T) {
	for name, writeCause := range map[string]error{
		"opaque":   errors.New("broken pipe to the sandbox"),
		"deadline": fmt.Errorf("write: %w", context.DeadlineExceeded),
		"canceled": fmt.Errorf("write: %w", context.Canceled),
		"sentinel": fmt.Errorf("write: %w", ErrOOM),
	} {
		for _, tc := range []struct {
			name      string
			closesOut bool
			rounds    int
			want      error
		}{
			{"drain_grace_expires", false, 1, errAttemptDrainGrace},
			// The end of the output and the writer's report are both waiting
			// when the supervisor next looks, and it picks either.
			{"box_closes_output", true, 8, ErrTransport},
		} {
			check := func(t *testing.T) {
				aConn, bConn := net.Pipe()
				t.Cleanup(func() { _ = bConn.Close() })
				// Write 1 is the start frame; write 2, the reply, fails.
				inst := &failedWriteInstance{
					causeWriteInstance: &causeWriteInstance{Conn: aConn, passes: 1, cause: writeCause},
					entered:            make(chan struct{}),
					held:               make(chan struct{}),
				}
				if tc.closesOut {
					inst.closeOutput = bConn.Close
				}
				h := teardownHost(inst, finalModel, Config{Heartbeat: 20 * time.Millisecond, Lease: 4 * time.Second, Grace: 100 * time.Millisecond})
				h.Authority = &holdingAuthority{inst: inst}
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				t.Cleanup(cancel)
				done := make(chan completion, 1)
				go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()

				dec := json.NewDecoder(bConn)
				var start Start
				require.NoError(t, dec.Decode(&start))
				send(t, bConn, inferFrame)
				go func() { _, _ = io.Copy(io.Discard, bConn) }()

				res := <-done
				require.ErrorIs(t, res.err, tc.want)
				require.ErrorIs(t, res.err, ErrTransport)
				require.ErrorIs(t, res.err, writeCause, "the write's own failure is part of the returned error")
				require.ErrorIs(t, res.err, errWorkerWrite)
				require.NotErrorIs(t, res.err, ErrSandbox)
				require.Equal(t, ErrorCodeOf(ErrTransport), ErrorCodeOf(res.err))
				require.Equal(t, errorCategory(ErrTransport), errorCategory(res.err))
			}
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				for range tc.rounds {
					check(t)
				}
			})
		}
	}
}

// The write failure is diagnosis only. It never joins an error that is not a
// transport failure, so a refusal, a lost lease and a terminal frame keep
// their own errors, and it is not attached twice.
func TestAttemptWriteCauseJoinsOnlyTransportFailures(t *testing.T) {
	writeCause := errors.New("broken pipe to the sandbox")
	failure := fmt.Errorf("%w: %w", errWorkerWrite, writeCause)

	require.Equal(t, ErrLease, withAttemptWriteFailure(ErrLease, failure))
	require.Equal(t, ErrCLIExit, withAttemptWriteFailure(ErrCLIExit, failure))
	require.NoError(t, withAttemptWriteFailure(nil, failure))
	require.Equal(t, ErrTransport, withAttemptWriteFailure(ErrTransport, nil))

	joined := withAttemptWriteFailure(ErrTransport, failure)
	require.ErrorIs(t, joined, ErrTransport)
	require.ErrorIs(t, joined, writeCause)
	require.NotErrorIs(t, joined, ErrSandbox, "the write failure does not reclassify the attempt")
	require.Equal(t, joined, withAttemptWriteFailure(joined, failure))

	oom := withAttemptWriteFailure(errors.Join(ErrOOM, ErrTransport), failure)
	require.Equal(t, ErrorCodeOOM, ErrorCodeOf(oom))
	require.Equal(t, "oom", errorCategory(oom))

	var carried *secondaryError
	require.ErrorAs(t, joined, &carried)
}
