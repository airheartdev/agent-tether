package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// refusingAuthority answers every call with a grant until the call that block
// names, which it holds until its context is cancelled and then refuses.
type refusingAuthority struct {
	blockingAuthority
	mu      sync.Mutex
	arm     bool
	entered chan struct{}
}

func newRefusingAuthority() *refusingAuthority {
	a := &refusingAuthority{entered: make(chan struct{})}
	a.checkFn = func(ctx context.Context) error {
		a.mu.Lock()
		armed := a.arm
		a.arm = false
		a.mu.Unlock()
		if !armed {
			return nil
		}
		close(a.entered)
		<-ctx.Done()
		return ErrRevoked
	}
	return a
}

func (a *refusingAuthority) holdNextCheck() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.arm = true
}

// The host revokes in answer to a check the session had withdrawn. The
// revocation wins over the withdrawal: the session ends at once, not at the
// next heartbeat, and as revoked. See PROTOCOL.md,
// "Stable error codes" (C7).
func TestRevocationOfAWithdrawnCheckEndsTheSessionAtOnce(t *testing.T) {
	for name, withdraw := range map[string]func(*testing.T, *Session){
		"pause": func(t *testing.T, s *Session) { require.NoError(t, s.Pause()) },
		"shutdown": func(t *testing.T, s *Session) {
			go func() { _, _ = s.Shutdown(context.WithoutCancel(t.Context()), ShutdownIdle) }()
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			inst := &delayedSettleWriteInstance{Conn: client, writeFn: client.Write, closeFn: client.Close}
			auth := newRefusingAuthority()
			model := func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			}
			// No heartbeat falls into the test, so only the withdrawn check can
			// tell the session.
			quiet := func(c *Config) {
				c.Heartbeat, c.Lease, c.Grace, c.LeaseCeiling = 20*time.Second, 30*time.Second, 10*time.Second, time.Minute
			}
			sess, dec := startSessionOnInstanceWith(t, t.Context(), inst, server, quiet, model, func(h *SessionHost) { h.Authority = auth })
			go func() {
				for {
					var f Response
					if dec.Decode(&f) != nil {
						return
					}
				}
			}()
			auth.holdNextCheck()
			send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
			<-auth.entered
			withdraw(t, sess)

			ended := make(chan error, 1)
			go func() { _, err := sess.Wait(); ended <- err }()
			select {
			case err := <-ended:
				require.ErrorIs(t, err, ErrRevoked)
				require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err))
			case <-time.After(5 * time.Second):
				t.Fatal("the revoked session is still running")
			}
		})
	}
}

// A refusal keeps its reason: whichever call the host refused first, every
// later check, renewal and test of the grant fails with that refusal and not
// with a plain lost lease. See PROTOCOL.md, "Stable error codes" (C7).
func TestARefusalKeepsItsReason(t *testing.T) {
	auth := newRefusingAuthority()
	lc := newLeaseController(auth, 2*time.Second, time.Time{}, time.Now(), func(error) {})
	defer lc.stop()
	auth.holdNextCheck()
	callCtx, withdraw := context.WithCancel(t.Context())
	refused := make(chan error, 1)
	go func() {
		err, _ := lc.checkCancellable(t.Context(), callCtx, false)
		refused <- err
	}()
	<-auth.entered
	withdraw()
	require.ErrorIs(t, <-refused, ErrRevoked)
	for name, err := range map[string]error{
		"check":       lc.check(t.Context(), false),
		"lease check": lc.check(t.Context(), true),
		"renewal":     lc.renew(t.Context()),
		"live":        lc.live(time.Now()),
	} {
		require.ErrorIs(t, err, ErrRevoked, name)
		require.ErrorIs(t, err, ErrLease, name)
		require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err), name)
	}
}

// PROTOCOL.md, "Stable error codes" (C7): a host that revokes as the grant
// runs out has still revoked. The answer is not read as an expiry.
func TestARevocationAnsweredAtTheExpiryIsARevocation(t *testing.T) {
	for _, exp := range []error{ErrLease, ErrLeaseCeiling, context.DeadlineExceeded} {
		err := endedGrant(exp, ErrRevoked)
		require.ErrorIs(t, err, exp)
		require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err))
		require.Equal(t, exp, endedGrant(exp, context.DeadlineExceeded))
	}
	deadline := time.Now().Add(30 * time.Millisecond)
	late := &blockingAuthority{checkFn: func(ctx context.Context) error {
		time.Sleep(time.Until(deadline))
		return ErrRevoked
	}}
	err := checkAuthorityBoundedAt(t.Context(), late, deadline)
	// The expiry may be seen before the answer is; both say the grant ended.
	require.ErrorIs(t, err, ErrLease)

	// Nor is it lost when the run is cancelled at the same moment, at the start
	// or later.
	for _, cause := range []error{ErrLeaseCeiling, context.DeadlineExceeded} {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		revokes := &blockingAuthority{checkFn: func(context.Context) error {
			cancel(cause)
			return ErrRevoked
		}}
		require.Equal(t, cause, withRefusal(cause, errors.New("unreachable")))
		require.ErrorIs(t, withRefusal(cause, ErrLease), ErrLease)
		err := withRefusal(cause, ErrRevoked)
		require.ErrorIs(t, err, cause)
		require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err))
		// The cancellation may be seen before the answer is; the answer counts
		// when it was received.
		if got := checkAuthorityBoundedAt(ctx, revokes, time.Now().Add(time.Minute)); got != cause {
			require.ErrorIs(t, got, ErrRevoked)
		}
	}

	// A ceiling that falls together with the lease names itself.
	ctx, stop := context.WithDeadlineCause(t.Context(), deadline.Add(30*time.Millisecond), ErrLeaseCeiling)
	defer stop()
	hang := &blockingAuthority{checkFn: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}
	require.ErrorIs(t, checkAuthorityBoundedAt(ctx, hang, deadline.Add(30*time.Millisecond)), ErrLeaseCeiling)
}

// verdict is the last word on every exit: a refusal the host gave is part of
// the error, whatever end was noticed first, and a clean end stays clean. See
// PROTOCOL.md, "Stable error codes" (C7).
func TestTheFinalErrorStatesTheRefusal(t *testing.T) {
	backendDown := errors.Join(ErrLease, fmt.Errorf("ask the backend: %w", context.DeadlineExceeded))
	for _, tc := range []struct {
		name         string
		err, refusal error
		code         ErrorCode
	}{
		{"clean end", nil, ErrRevoked, ""},
		{"nothing refused", ErrTransport, nil, ErrorCodeSandbox},
		{"transport", ErrTransport, ErrRevoked, ErrorCodeRevoked},
		{"timeout", context.DeadlineExceeded, ErrRevoked, ErrorCodeRevoked},
		{"expiry", ErrLease, ErrRevoked, ErrorCodeRevoked},
		{"a callback's own refusal", joinSecondary(context.DeadlineExceeded, &AttemptError{Cause: ErrProvider, Callback: ErrRevoked}), ErrRevoked, ErrorCodeRevoked},
		{"timeout after the backend went away", context.DeadlineExceeded, backendDown, ErrorCodeLeaseExpired},
	} {
		lc := newLeaseController(newRefusingAuthority(), 2*time.Second, time.Time{}, time.Now(), func(error) {})
		if tc.refusal != nil {
			lc.refuse(tc.refusal)
		}
		err := lc.verdict(tc.err)
		lc.stop()
		require.ErrorIs(t, err, tc.err, tc.name)
		require.Equal(t, tc.code, ErrorCodeOf(err), tc.name)
		require.Equal(t, err, lc.verdict(err), "%s: the refusal is added once", tc.name)
	}
}

// brokenWriteInstance fails every write once it is broken.
type brokenWriteInstance struct {
	net.Conn
	broken atomic.Bool
}

func (b *brokenWriteInstance) Write(p []byte) (int, error) {
	if b.broken.Load() {
		return 0, errors.New("broken pipe to the sandbox")
	}
	return b.Conn.Write(p)
}
func (*brokenWriteInstance) Name() string                                 { return "fixture" }
func (*brokenWriteInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

// A failed heartbeat drains the attempt and stops the authority call that is
// running, and the host answers that call with a revocation. The attempt then
// ends at the teardown deadline, as revoked. See
// PROTOCOL.md, "Stable error codes" (C7).
func TestRevocationDuringADrainIsTheAttemptsError(t *testing.T) {
	aConn, bConn := net.Pipe()
	t.Cleanup(func() { _ = bConn.Close() })
	inst := &brokenWriteInstance{Conn: aConn}
	// The first check after armed lets the request be dispatched. The second is
	// the dispatch's own: it is held until the drain stops it.
	var armed atomic.Bool
	var asked atomic.Int64
	entered := make(chan struct{})
	auth := &blockingAuthority{checkFn: func(ctx context.Context) error {
		if !armed.Load() || asked.Add(1) != 2 {
			return nil
		}
		close(entered)
		<-ctx.Done()
		return ErrRevoked
	}}
	// The deadline passes before the next heartbeat could ask the host again.
	h := teardownHost(inst, finalModel, Config{Heartbeat: time.Second, Lease: 8 * time.Second, Grace: 500 * time.Millisecond})
	h.Authority = auth
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	done := make(chan completion, 1)
	go func() { r, e := h.Run(ctx, sample()); done <- completion{r, e} }()
	var start Start
	require.NoError(t, json.NewDecoder(bConn).Decode(&start))
	go func() { _, _ = io.Copy(io.Discard, bConn) }()
	armed.Store(true)
	send(t, bConn, inferFrame)
	<-entered
	inst.broken.Store(true)
	err := (<-done).err
	require.ErrorIs(t, err, errAttemptDrainGrace)
	require.ErrorIs(t, err, ErrRevoked)
	require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err))
}
