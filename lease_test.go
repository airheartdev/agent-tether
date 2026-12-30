package agenttether

import (
	"context"
	"encoding/json"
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

type renewableGrant struct {
	grant
	renewals atomic.Int64
	revokeAt int64
	denyErr  error
	expired  atomic.Bool
}

func (g *renewableGrant) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	if err := g.CheckLease(ctx); err != nil {
		return time.Time{}, err
	}
	n := g.renewals.Add(1)
	if g.revokeAt > 0 && n >= g.revokeAt {
		if g.denyErr != nil {
			return time.Time{}, g.denyErr
		}
		return time.Time{}, errors.New("authority revoked renewal")
	}
	if g.expired.Load() {
		return time.Now().Add(-time.Second), nil
	}
	return time.Now().Add(dur), nil
}

func TestLeaseCeilingConfigValidation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	base := Config{Image: digest, Heartbeat: 100 * time.Millisecond, Lease: time.Second, Grace: 200 * time.Millisecond}
	require.NoError(t, base.Validate())

	okCfg := base
	okCfg.LeaseCeiling = 2 * time.Hour
	require.NoError(t, okCfg.Validate())

	for _, bad := range []time.Duration{-time.Second, 500 * time.Millisecond, HardMaxLeaseCeiling + time.Second} {
		cfg := base
		cfg.LeaseCeiling = bad
		require.ErrorIs(t, cfg.Validate(), ErrConfig)
	}
}

func TestLeaseRenewalThroughAuthorityAndCeilingEnforcement(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	peer := make(chan net.Conn, 1)
	g := &renewableGrant{}
	h := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image:        digest,
				Heartbeat:    30 * time.Millisecond,
				Lease:        120 * time.Millisecond,
				Grace:        50 * time.Millisecond,
				LeaseCeiling: 260 * time.Millisecond,
			},
			Starter: syntheticStarter{peer},
			Codec:   syntheticCodec{},
		},
		Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
			<-ctx.Done()
			return Answer{}, CallbackError{Interrupted: true}
		},
		Tool:      noTool,
		Authority: g,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() {
		r, e := h.Run(ctx, sample())
		done <- completion{r, e}
	}()
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	send(t, conn, inferFrame)

	// Acknowledge heartbeats so the host keeps renewing until the operator ceiling hits.
	go func() {
		for {
			var frame Response
			if err := dec.Decode(&frame); err != nil {
				return
			}
			if frame.Kind == "heartbeat" {
				_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, frame.ID)) + "}\n"))
			}
		}
	}()

	got := <-done
	require.ErrorIs(t, got.err, ErrLease)
	require.ErrorIs(t, got.err, ErrLeaseCeiling)
	require.GreaterOrEqual(t, g.renewals.Load(), int64(2), "authority should renew the lease across multiple heartbeats before the ceiling")
	require.GreaterOrEqual(t, got.result.LeaseRenewals, 2)
}

func TestLeaseRenewalRevocationCancelsInFlightCallback(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	peer := make(chan net.Conn, 1)
	cause := errors.New("operator revoked lease")
	g := &renewableGrant{revokeAt: 2, denyErr: cause}
	observed := make(chan error, 1)
	h := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image:        digest,
				Heartbeat:    30 * time.Millisecond,
				Lease:        200 * time.Millisecond,
				Grace:        50 * time.Millisecond,
				LeaseCeiling: 5 * time.Second,
			},
			Starter: syntheticStarter{peer},
			Codec:   syntheticCodec{},
		},
		Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
			<-ctx.Done()
			observed <- context.Cause(ctx)
			return Answer{}, CallbackError{Interrupted: true}
		},
		Tool:      noTool,
		Authority: g,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() {
		r, e := h.Run(ctx, sample())
		done <- completion{r, e}
	}()
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	send(t, conn, inferFrame)
	go func() {
		for {
			var frame Response
			if err := dec.Decode(&frame); err != nil {
				return
			}
			if frame.Kind == "heartbeat" {
				_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, frame.ID)) + "}\n"))
			}
		}
	}()

	got := <-done
	require.ErrorIs(t, got.err, ErrLease)
	require.ErrorIs(t, got.err, cause)
	require.ErrorIs(t, <-observed, ErrLease)
}

func TestLeaseRenewalRejectsExpiredGrant(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	peer := make(chan net.Conn, 1)
	g := &renewableGrant{}
	g.expired.Store(true)
	h := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image:        digest,
				Heartbeat:    30 * time.Millisecond,
				Lease:        200 * time.Millisecond,
				Grace:        50 * time.Millisecond,
				LeaseCeiling: 2 * time.Second,
			},
			Starter: syntheticStarter{peer},
			Codec:   syntheticCodec{},
		},
		Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
			<-ctx.Done()
			return Answer{}, CallbackError{Interrupted: true}
		},
		Tool:      noTool,
		Authority: g,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() {
		r, e := h.Run(ctx, sample())
		done <- completion{r, e}
	}()
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	send(t, conn, inferFrame)

	got := <-done
	require.ErrorIs(t, got.err, ErrLease)
}

type customExpiryGrant struct {
	grant
	fn func(ctx context.Context, dur time.Duration) (time.Time, error)
}

func (g *customExpiryGrant) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	return g.fn(ctx, dur)
}

// D7: A lease expiry returned by Authority.RenewLease that has already elapsed
// by the time RenewLease returns (even if after pre-renewal time) must fail
// immediately with ErrLease.
func TestLeaseRenewalRejectsExpiryElapsedDuringRenewalCall(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	peer := make(chan net.Conn, 1)
	g := &customExpiryGrant{
		fn: func(_ context.Context, _ time.Duration) (time.Time, error) {
			before := time.Now()
			time.Sleep(30 * time.Millisecond)
			// After pre-renewal time, but already expired when RenewLease returns.
			return before.Add(10 * time.Millisecond), nil
		},
	}
	h := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config: Config{
				Image:        digest,
				Heartbeat:    30 * time.Millisecond,
				Lease:        500 * time.Millisecond,
				Grace:        100 * time.Millisecond,
				LeaseCeiling: 5 * time.Second,
			},
			Starter: syntheticStarter{peer},
			Codec:   syntheticCodec{},
		},
		Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
			<-ctx.Done()
			return Answer{}, CallbackError{Interrupted: true}
		},
		Tool:      noTool,
		Authority: g,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() {
		r, e := h.Run(ctx, sample())
		done <- completion{r, e}
	}()
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	send(t, conn, inferFrame)

	got := <-done
	require.ErrorIs(t, got.err, ErrLease)
	require.Equal(t, 0, got.result.LeaseRenewals)
}

// D7: Granted lease deadline returned by Authority.RenewLease is enforced
// independently of heartbeat cadence in both attempt mode and session mode.
func TestLeaseRenewalEnforcesShortGrantedDeadlineIndependentlyOfHeartbeat(t *testing.T) {
	t.Run("attempt", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		peer := make(chan net.Conn, 1)
		var renewals atomic.Int32
		var renewedAt atomic.Int64
		g := &customExpiryGrant{
			fn: func(_ context.Context, _ time.Duration) (time.Time, error) {
				renewals.Add(1)
				now := time.Now()
				renewedAt.Store(now.UnixNano())
				// Granted expiry is much shorter than the 400ms heartbeat cadence.
				return now.Add(40 * time.Millisecond), nil
			},
		}
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    400 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        100 * time.Millisecond,
					LeaseCeiling: 10 * time.Second,
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticCodec{},
			},
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				<-ctx.Done()
				return Answer{}, CallbackError{Interrupted: true}
			},
			Tool:      noTool,
			Authority: g,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() {
			r, e := h.Run(ctx, sample())
			done <- completion{r, e}
		}()
		conn := <-peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, inferFrame)
		go func() {
			for {
				var frame Response
				if err := dec.Decode(&frame); err != nil {
					return
				}
				if frame.Kind == "heartbeat" {
					_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, frame.ID)) + "}\n"))
				}
			}
		}()

		got := <-done
		elapsedSinceRenewal := time.Since(time.Unix(0, renewedAt.Load()))
		require.ErrorIs(t, got.err, ErrLease)
		require.Equal(t, int32(1), renewals.Load(), "must expire before the next heartbeat fires")
		require.Less(t, elapsedSinceRenewal, 250*time.Millisecond, "must enforce granted deadline independently of 400ms heartbeat")
	})

	t.Run("session", func(t *testing.T) {
		var renewals atomic.Int32
		var renewedAt atomic.Int64
		g := &customExpiryGrant{
			fn: func(_ context.Context, _ time.Duration) (time.Time, error) {
				renewals.Add(1)
				now := time.Now()
				renewedAt.Store(now.UnixNano())
				return now.Add(40 * time.Millisecond), nil
			},
		}
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				<-ctx.Done()
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, g,
			func(cfg *Config) {
				cfg.Heartbeat = 400 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 100 * time.Millisecond
				cfg.LeaseCeiling = 10 * time.Second
			},
		)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, f.ID)) + "}\n"))
				}
			}
		}()

		_, err := sess.Wait()
		elapsedSinceRenewal := time.Since(time.Unix(0, renewedAt.Load()))
		require.ErrorIs(t, err, ErrLease)
		require.Equal(t, int32(1), renewals.Load(), "session must expire before the next heartbeat fires")
		require.Less(t, elapsedSinceRenewal, 250*time.Millisecond, "session must enforce granted deadline independently of 400ms heartbeat")
	})
}

type blockingAuthority struct {
	checkFn      func(context.Context) error
	checkLeaseFn func(context.Context) error
}

func (a *blockingAuthority) Check(ctx context.Context) error {
	if a.checkFn != nil {
		return a.checkFn(ctx)
	}
	return nil
}

func (a *blockingAuthority) CheckLease(ctx context.Context) error {
	if a.checkLeaseFn != nil {
		return a.checkLeaseFn(ctx)
	}
	return nil
}

type blockingRenewAuthority struct {
	blockingAuthority
	renewFn func(context.Context, time.Duration) (time.Time, error)
}

func (a *blockingRenewAuthority) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	return a.renewFn(ctx, dur)
}

// Blocking authority renewal (RenewLease or CheckLease fallback) must be
// cancelled independently when the previous grant expires and must never revive
// an already-expired grant even if the call ignores ctx or returns a future time.
func TestBlockingAuthorityRenewalCannotOutliveCurrentGrant(t *testing.T) {
	t.Run("RenewLease ignores ctx and blocks past grant", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		var sawCancel atomic.Bool
		auth := &blockingRenewAuthority{
			renewFn: func(ctx context.Context, dur time.Duration) (time.Time, error) {
				go func() {
					<-ctx.Done()
					sawCancel.Store(true)
				}()
				<-unblock
				return time.Now().Add(dur), nil
			},
		}
		lc := newLeaseController(auth, 50*time.Millisecond, time.Now().Add(5*time.Second), time.Now(), nil)
		defer lc.stop()

		started := time.Now()
		err := lc.renew(t.Context())
		elapsed := time.Since(started)
		require.ErrorIs(t, err, ErrLease)
		require.Less(t, elapsed, 250*time.Millisecond, "renew must not wait for an unresponsive authority call")
		require.Equal(t, 0, lc.renewals)
		require.Eventually(t, sawCancel.Load, time.Second, 5*time.Millisecond, "authority call context must be cancelled on expiry")
	})

	t.Run("RenewLease returns future expiry after previous grant elapsed", func(t *testing.T) {
		auth := &blockingRenewAuthority{
			renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) {
				time.Sleep(60 * time.Millisecond)
				return time.Now().Add(dur), nil
			},
		}
		lc := newLeaseController(auth, 30*time.Millisecond, time.Now().Add(5*time.Second), time.Now(), nil)
		defer lc.stop()

		err := lc.renew(t.Context())
		require.ErrorIs(t, err, ErrLease)
		require.Equal(t, 0, lc.renewals)
	})

	t.Run("CheckLease fallback ignores ctx and blocks past grant", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		auth := &blockingAuthority{
			checkLeaseFn: func(context.Context) error {
				<-unblock
				return nil
			},
		}
		lc := newLeaseController(auth, 50*time.Millisecond, time.Now().Add(5*time.Second), time.Now(), nil)
		defer lc.stop()

		started := time.Now()
		err := lc.renew(t.Context())
		elapsed := time.Since(started)
		require.ErrorIs(t, err, ErrLease)
		require.Less(t, elapsed, 250*time.Millisecond)
		require.Equal(t, 0, lc.renewals)
	})

	t.Run("CheckLease fallback returns nil after previous grant elapsed", func(t *testing.T) {
		auth := &blockingAuthority{
			checkLeaseFn: func(context.Context) error {
				time.Sleep(60 * time.Millisecond)
				return nil
			},
		}
		lc := newLeaseController(auth, 30*time.Millisecond, time.Now().Add(5*time.Second), time.Now(), nil)
		defer lc.stop()

		err := lc.renew(t.Context())
		require.ErrorIs(t, err, ErrLease)
		require.Equal(t, 0, lc.renewals)
	})
}

// Blocking Authority.Check during dispatch must cancel independently at grant
// expiry and never dispatch a model callback after the grant expires.
func TestBlockingAuthorityCheckCannotDispatchAfterGrantExpiry(t *testing.T) {
	t.Run("attempt", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		peer := make(chan net.Conn, 1)
		var checkCount atomic.Int32
		var modelCalled atomic.Bool
		unblock := make(chan struct{})
		defer close(unblock)
		auth := &blockingAuthority{
			checkFn: func(context.Context) error {
				// Calls 1-3 are preflight, the pre-starter recheck and the
				// supervise start check; call 4 is on infer dispatch.
				if checkCount.Add(1) >= 4 {
					<-unblock
				}
				return nil
			},
		}
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    40 * time.Millisecond,
					Lease:        80 * time.Millisecond,
					Grace:        40 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticCodec{},
			},
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				modelCalled.Store(true)
				return Answer{Text: "should not run"}, CallbackError{}
			},
			Tool:      noTool,
			Authority: auth,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() {
			r, e := h.Run(ctx, sample())
			done <- completion{r, e}
		}()
		conn := <-peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		started := time.Now()
		send(t, conn, inferFrame)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.False(t, modelCalled.Load(), "model callback must never dispatch after grant expiry")
		require.Less(t, time.Since(started), 400*time.Millisecond)
	})

	t.Run("session", func(t *testing.T) {
		var checkCount atomic.Int32
		var modelCalled atomic.Bool
		unblock := make(chan struct{})
		defer close(unblock)
		auth := &blockingAuthority{
			checkFn: func(context.Context) error {
				// Calls 1 & 2 are pre-start and post-start; call 3 is on infer dispatch.
				if checkCount.Add(1) >= 3 {
					<-unblock
				}
				return nil
			},
		}
		sess, conn, _ := startTestSession(t,
			func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalled.Store(true)
				return SessionModelResponse{Answer: &Answer{Text: "should not run"}}, SessionCallbackError{}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Heartbeat = 40 * time.Millisecond
				cfg.Lease = 80 * time.Millisecond
				cfg.Grace = 40 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)
		started := time.Now()
		send(t, conn, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":100,"messages":[]}}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrLease)
		require.False(t, modelCalled.Load(), "session model callback must never dispatch after grant expiry")
		require.Less(t, time.Since(started), 400*time.Millisecond)
	})

	t.Run("pre-launch Host.Run and SessionHost.Start enforce independent cancellation", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		unblock := make(chan struct{})
		defer close(unblock)
		auth := &blockingAuthority{
			checkFn: func(context.Context) error {
				<-unblock
				return nil
			},
		}
		cfg := Config{
			Image:     digest,
			Heartbeat: 20 * time.Millisecond,
			Lease:     60 * time.Millisecond,
			Grace:     20 * time.Millisecond,
		}
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config:  cfg,
				Starter: syntheticStarter{make(chan net.Conn, 1)},
				Codec:   syntheticCodec{},
			},
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Text: "ok"}, CallbackError{}
			},
			Tool:      noTool,
			Authority: auth,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		started := time.Now()
		_, err := h.Run(ctx, sample())
		require.ErrorIs(t, err, ErrLease)
		require.Less(t, time.Since(started), 400*time.Millisecond)

		sh := SessionHost{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config:  cfg,
				Starter: syntheticStarter{make(chan net.Conn, 1)},
				Codec:   syntheticSessionCodec{},
			},
			Model: func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: auth,
		}
		started = time.Now()
		_, err = sh.Start(t.Context(), SessionInput{
			Instructions: "test",
			Model:        "claude-sonnet-4-6",
			MaxTokens:    100,
		})
		require.ErrorIs(t, err, ErrLease)
		require.Less(t, time.Since(started), 400*time.Millisecond)
	})

	t.Run("ceiling elapsed during RenewLease returns ErrLeaseCeiling", func(t *testing.T) {
		auth := &blockingRenewAuthority{
			renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) {
				time.Sleep(80 * time.Millisecond)
				return time.Now().Add(dur), nil
			},
		}
		now := time.Now()
		lc := newLeaseController(auth, 200*time.Millisecond, now.Add(40*time.Millisecond), now, nil)
		defer lc.stop()

		err := lc.renew(t.Context())
		require.ErrorIs(t, err, ErrLeaseCeiling)
		require.Equal(t, 0, lc.renewals)
	})
}

// Blocking transport writes (stdin.Write) must not prevent either supervisor
// from enforcing granted lease expiry or ceiling deadlines independently,
// cancelling in-flight callbacks and interrupting the blocked write.
func TestBlockingWriteEnforcesGrantExpiry(t *testing.T) {
	t.Run("attempt_short_renewed_grant_during_blocked_heartbeat_write", func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		peer := make(chan net.Conn, 1)
		var renewedAt atomic.Int64
		callbackCause := make(chan error, 1)
		g := &customExpiryGrant{
			fn: func(_ context.Context, _ time.Duration) (time.Time, error) {
				now := time.Now()
				renewedAt.Store(now.UnixNano())
				return now.Add(60 * time.Millisecond), nil
			},
		}
		h := Host{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image:     digest,
					Heartbeat: 25 * time.Millisecond,
					// The lease must run out before the blocked write has
					// filled the write queue with heartbeats (64 of them, 1.6s):
					// a full queue moves the attempt to draining, which ends
					// it as a transport failure after Config.Grace instead.
					Lease:        time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 10 * time.Second,
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticCodec{},
			},
			Model: func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
				<-ctx.Done()
				callbackCause <- context.Cause(ctx)
				return Answer{}, CallbackError{Interrupted: true}
			},
			Tool:      noTool,
			Authority: g,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan completion, 1)
		go func() {
			r, e := h.Run(ctx, sample())
			done <- completion{r, e}
		}()
		conn := <-peer
		defer conn.Close()
		var start Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		// Send infer and intentionally stop reading from conn so the next
		// supervisor write (the renewal heartbeat) blocks inside stdin.Write.
		send(t, conn, inferFrame)

		got := <-done
		require.NotZero(t, renewedAt.Load(), "renewal should have occurred before blocking write")
		elapsed := time.Since(time.Unix(0, renewedAt.Load()))
		require.ErrorIs(t, got.err, ErrLease)
		require.ErrorIs(t, <-callbackCause, ErrLease)
		require.Less(t, elapsed, 400*time.Millisecond, "blocked write must not delay granted expiry enforcement until full lease")
	})

	t.Run("session_short_renewed_grant_during_blocked_message_write", func(t *testing.T) {
		var renewedAt atomic.Int64
		var grantExp atomic.Int64
		callbackCause := make(chan error, 1)
		g := &customExpiryGrant{
			fn: func(_ context.Context, _ time.Duration) (time.Time, error) {
				if exp := grantExp.Load(); exp != 0 {
					return time.Unix(0, exp), nil
				}
				now := time.Now()
				renewedAt.Store(now.UnixNano())
				exp := now.Add(80 * time.Millisecond)
				grantExp.Store(exp.UnixNano())
				return exp, nil
			},
		}
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				<-ctx.Done()
				callbackCause <- context.Cause(ctx)
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, g,
			func(cfg *Config) {
				cfg.Heartbeat = 25 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 50 * time.Millisecond
				cfg.LeaseCeiling = 10 * time.Second
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)

		// Read and ack the first heartbeat so the short 80ms grant is active,
		// then stop reading so the writer blocks inside stdin.Write on the message.
		var hb Response
		require.NoError(t, dec.Decode(&hb))
		require.Equal(t, "heartbeat", hb.Kind)
		_, err := conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, hb.ID)) + "}\n"))
		require.NoError(t, err)

		// Sent means queued: SendMessage queues the message on the
		// single writer and returns immediately while dst.Write is blocked.
		msgID, msgErr := sess.SendMessage(t.Context(), Message{Parts: []string{"blocked-msg"}})
		require.NoError(t, msgErr)
		require.Equal(t, 1, msgID)

		_, err = sess.Wait()
		require.NotZero(t, renewedAt.Load())
		elapsed := time.Since(time.Unix(0, renewedAt.Load()))
		require.ErrorIs(t, err, ErrLease)
		require.ErrorIs(t, <-callbackCause, ErrLease)
		require.Less(t, elapsed, 400*time.Millisecond, "blocked write must not delay session granted expiry enforcement")
	})

	t.Run("session_ceiling_enforced_during_blocked_write", func(t *testing.T) {
		callbackCause := make(chan error, 1)
		g := &renewableGrant{}
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				<-ctx.Done()
				callbackCause <- context.Cause(ctx)
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, g,
			func(cfg *Config) {
				cfg.Heartbeat = 40 * time.Millisecond
				cfg.Lease = 300 * time.Millisecond
				cfg.Grace = 50 * time.Millisecond
				cfg.LeaseCeiling = 340 * time.Millisecond
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)

		// Ack the first 3 heartbeats (~40ms, ~80ms, ~120ms) so readSessionWorker's
		// watchdog is pushed out to ~420ms, past the 340ms ceiling, then stop
		// reading so the 4th heartbeat (~160ms) blocks inside stdin.Write.
		for range 3 {
			var f Response
			require.NoError(t, dec.Decode(&f))
			require.Equal(t, "heartbeat", f.Kind)
			_, err := conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, f.ID)) + "}\n"))
			require.NoError(t, err)
		}

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrLeaseCeiling)
		require.ErrorIs(t, <-callbackCause, ErrLeaseCeiling)
	})
}

type delayedStarter struct {
	sawDeadline chan time.Time
	sawIso      chan Isolation
}

func (s delayedStarter) Start(ctx context.Context, iso Isolation) (Instance, error) {
	if s.sawIso != nil {
		s.sawIso <- iso
	}
	if d, ok := ctx.Deadline(); ok && s.sawDeadline != nil {
		s.sawDeadline <- d
	} else if s.sawDeadline != nil {
		s.sawDeadline <- time.Time{}
	}
	<-ctx.Done()
	return nil, context.Cause(ctx)
}

func TestStartupBoundedByEarliestLifetimeOrCeilingDeadline(t *testing.T) {
	t.Run("session_max_lifetime_bounds_delayed_starter", func(t *testing.T) {
		sawD := make(chan time.Time, 1)
		sawIso := make(chan Isolation, 1)
		h := SessionHost{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    25 * time.Millisecond,
					Lease:        5 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
					Limits:       Limits{MaxLifetime: 80 * time.Millisecond},
				},
				Codec:   syntheticSessionCodec{},
				Starter: delayedStarter{sawDeadline: sawD, sawIso: sawIso},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := h.Start(parent, SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, elapsed, 400*time.Millisecond)
		iso := <-sawIso
		gotD := <-sawD
		require.False(t, gotD.IsZero(), "starter context must carry resolved deadline")
		require.LessOrEqual(t, gotD.Sub(iso.Deadline).Abs(), 5*time.Millisecond)
	})

	t.Run("session_lease_ceiling_bounds_delayed_starter", func(t *testing.T) {
		sawD := make(chan time.Time, 1)
		sawIso := make(chan Isolation, 1)
		h := SessionHost{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    15 * time.Millisecond,
					Lease:        80 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: 80 * time.Millisecond,
					Limits:       Limits{MaxLifetime: 5 * time.Second},
				},
				Codec:   syntheticSessionCodec{},
				Starter: delayedStarter{sawDeadline: sawD, sawIso: sawIso},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := h.Start(parent, SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, ErrLeaseCeiling)
		require.Less(t, elapsed, 400*time.Millisecond)
		iso := <-sawIso
		gotD := <-sawD
		require.False(t, gotD.IsZero())
		require.LessOrEqual(t, gotD.Sub(iso.Deadline).Abs(), 5*time.Millisecond)
	})

	t.Run("attempt_lease_ceiling_bounds_delayed_starter", func(t *testing.T) {
		sawD := make(chan time.Time, 1)
		sawIso := make(chan Isolation, 1)
		h := Host{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    15 * time.Millisecond,
					Lease:        80 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: 80 * time.Millisecond,
					Limits:       Limits{MaxLifetime: 5 * time.Second},
				},
				Codec:   syntheticCodec{},
				Starter: delayedStarter{sawDeadline: sawD, sawIso: sawIso},
			},
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Text: "ok"}, CallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := h.Run(parent, Input{
			Instructions: "Work.",
			Parts:        []string{"go"},
			Model:        "test-model",
			MaxTokens:    1024,
			MaxTurns:     2,
		})
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, ErrLeaseCeiling)
		require.Less(t, elapsed, 400*time.Millisecond)
		iso := <-sawIso
		gotD := <-sawD
		require.False(t, gotD.IsZero())
		require.LessOrEqual(t, gotD.Sub(iso.Deadline).Abs(), 5*time.Millisecond)
	})

	t.Run("docker_startup_deadline_clamps_to_earliest_of_lease_and_deadline", func(t *testing.T) {
		now := time.Unix(1_700_000_000, 0)
		earlier := now.Add(200 * time.Millisecond)
		later := now.Add(10 * time.Second)
		require.Equal(t, earlier, dockerStartupDeadline(now, 5*time.Second, earlier))
		require.Equal(t, now.Add(5*time.Second), dockerStartupDeadline(now, 5*time.Second, later))
	})

	t.Run("docker_startup_keeps_the_ceiling_as_cause_when_both_end_together", func(t *testing.T) {
		for range 200 {
			ceiling := time.Now().Add(time.Millisecond)
			run, stop := context.WithDeadlineCause(t.Context(), ceiling, ErrLeaseCeiling)
			startup, cancel := dockerStartupContext(run, time.Minute, ceiling)
			<-startup.Done()
			require.ErrorIs(t, context.Cause(startup), ErrLeaseCeiling)
			cancel()
			stop()
		}
	})
}

type ignoringCtxStarter struct {
	delay  time.Duration
	closed chan struct{}
}

type closeTrackingInstance struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *closeTrackingInstance) Name() string                                 { return "late" }
func (c *closeTrackingInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }
func (c *closeTrackingInstance) Close() error {
	c.once.Do(func() {
		if c.closed != nil {
			close(c.closed)
		}
	})
	return c.Conn.Close()
}

func (s ignoringCtxStarter) Start(context.Context, Isolation) (Instance, error) {
	time.Sleep(s.delay)
	a, b := net.Pipe()
	_ = b.Close()
	return &closeTrackingInstance{Conn: a, closed: s.closed}, nil
}

type slowLiveStarter struct {
	delay      time.Duration
	peer       chan net.Conn
	returnedAt chan time.Time
}

func (s slowLiveStarter) Start(ctx context.Context, _ Isolation) (Instance, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	a, b := net.Pipe()
	if s.returnedAt != nil {
		s.returnedAt <- time.Now()
	}
	s.peer <- b
	return syntheticInstance{a}, nil
}

func TestInitialLeaseBoundsStartupAndPreservesDeadlineInSupervision(t *testing.T) {
	t.Run("session_initial_lease_bounds_delayed_starter", func(t *testing.T) {
		sawD := make(chan time.Time, 1)
		sawIso := make(chan Isolation, 1)
		h := SessionHost{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    15 * time.Millisecond,
					Lease:        60 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: time.Second,
					Limits:       Limits{MaxLifetime: time.Second},
				},
				Codec:   syntheticSessionCodec{},
				Starter: delayedStarter{sawDeadline: sawD, sawIso: sawIso},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := h.Start(parent, SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, ErrLease)
		require.NotErrorIs(t, err, ErrLeaseCeiling)
		require.Less(t, elapsed, 300*time.Millisecond)
		iso := <-sawIso
		gotD := <-sawD
		require.False(t, gotD.IsZero())
		require.True(t, gotD.Before(iso.Deadline), "startup ctx deadline must be clamped by initial lease before ceiling")
		require.LessOrEqual(t, gotD.Sub(start.Add(60*time.Millisecond)).Abs(), 30*time.Millisecond)
	})

	t.Run("attempt_initial_lease_bounds_delayed_starter", func(t *testing.T) {
		sawD := make(chan time.Time, 1)
		sawIso := make(chan Isolation, 1)
		h := Host{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    15 * time.Millisecond,
					Lease:        60 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: time.Second,
					Limits:       Limits{MaxLifetime: time.Second},
				},
				Codec:   syntheticCodec{},
				Starter: delayedStarter{sawDeadline: sawD, sawIso: sawIso},
			},
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Text: "ok"}, CallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := h.Run(parent, Input{
			Instructions: "Work.",
			Parts:        []string{"go"},
			Model:        "test-model",
			MaxTokens:    1024,
			MaxTurns:     2,
		})
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, ErrLease)
		require.NotErrorIs(t, err, ErrLeaseCeiling)
		require.Less(t, elapsed, 300*time.Millisecond)
		iso := <-sawIso
		gotD := <-sawD
		require.False(t, gotD.IsZero())
		require.True(t, gotD.Before(iso.Deadline))
		require.LessOrEqual(t, gotD.Sub(start.Add(60*time.Millisecond)).Abs(), 30*time.Millisecond)
	})

	t.Run("uncooperative_starter_ignoring_ctx_bounded_and_cleaned_up", func(t *testing.T) {
		closed := make(chan struct{})
		h := SessionHost{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    15 * time.Millisecond,
					Lease:        60 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Codec:   syntheticSessionCodec{},
				Starter: ignoringCtxStarter{delay: 220 * time.Millisecond, closed: closed},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := h.Start(parent, SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, ErrLease)
		require.Less(t, elapsed, 170*time.Millisecond, "uncooperative starter must not outlive initial lease")
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("late-returned instance from timed-out starter was not closed")
		}
	})

	t.Run("attempt_supervision_preserves_initial_lease_after_slow_startup", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		returnedAt := make(chan time.Time, 1)
		h := Host{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    160 * time.Millisecond,
					Lease:        180 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Codec:   syntheticCodec{},
				Starter: slowLiveStarter{delay: 110 * time.Millisecond, peer: peer, returnedAt: returnedAt},
			},
			Model: func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Text: "ok"}, CallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		go func() {
			c := <-peer
			defer c.Close()
			var startFrame Start
			_ = json.NewDecoder(c).Decode(&startFrame)
			// Stay silent until host closes due to initial lease expiry.
			buf := make([]byte, 64)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}()
		_, err := h.Run(parent, Input{
			Instructions: "Work.",
			Parts:        []string{"go"},
			Model:        "test-model",
			MaxTokens:    1024,
			MaxTurns:     2,
		})
		require.ErrorIs(t, err, ErrLease)
		afterStart := time.Since(<-returnedAt)
		require.Less(t, afterStart, 125*time.Millisecond, "supervision must preserve initial lease deadline rather than starting a fresh 180ms lease after 110ms startup")
	})

	t.Run("session_supervision_preserves_initial_lease_after_slow_startup", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		returnedAt := make(chan time.Time, 1)
		h := SessionHost{
			Profile: Profile{
				ID:      "claude",
				Policy:  "sha256:" + strings.Repeat("1", 64),
				Runtime: runcForTest,
				Config: Config{
					Image:        "sha256:" + strings.Repeat("2", 64),
					Heartbeat:    160 * time.Millisecond,
					Lease:        180 * time.Millisecond,
					Grace:        30 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Codec:   syntheticSessionCodec{},
				Starter: slowLiveStarter{delay: 110 * time.Millisecond, peer: peer, returnedAt: returnedAt},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		go func() {
			c := <-peer
			defer c.Close()
			var startFrame Start
			_ = json.NewDecoder(c).Decode(&startFrame)
			buf := make([]byte, 64)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}()
		sess, err := h.Start(parent, SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		require.NoError(t, err)
		_, err = sess.Wait()
		require.ErrorIs(t, err, ErrLease)
		afterStart := time.Since(<-returnedAt)
		require.Less(t, afterStart, 125*time.Millisecond, "session supervision must preserve initial lease deadline rather than starting a fresh 180ms lease after 110ms startup")
	})
}

func TestInitialAuthorityCheckBoundedByMaxLifetime(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("attempt_max_lifetime_bounds_blocking_initial_authority_check", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		sawDeadline := make(chan time.Time, 1)
		auth := &blockingAuthority{
			checkFn: func(ctx context.Context) error {
				d, _ := ctx.Deadline()
				sawDeadline <- d
				<-unblock
				return nil
			},
		}
		h := Host{
			Profile: Profile{
				ID: "claude", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image:     digest,
					Heartbeat: 25 * time.Millisecond,
					Lease:     5 * time.Second,
					Grace:     50 * time.Millisecond,
					Limits:    Limits{MaxLifetime: 80 * time.Millisecond},
				},
				Codec:   syntheticCodec{},
				Starter: delayedStarter{},
			},
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Text: "ok"}, CallbackError{}
			},
			Tool:      noTool,
			Authority: auth,
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		started := time.Now()
		_, err := h.Run(parent, Input{
			Instructions: "Work.",
			Parts:        []string{"go"},
			Model:        "test-model",
			MaxTokens:    1024,
			MaxTurns:     2,
		})
		elapsed := time.Since(started)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NotErrorIs(t, err, ErrLease)
		require.Less(t, elapsed, 400*time.Millisecond, "initial authority check must not outlive MaxLifetime")
		gotD := <-sawDeadline
		require.False(t, gotD.IsZero())
		require.LessOrEqual(t, gotD.Sub(started.Add(80*time.Millisecond)).Abs(), 40*time.Millisecond)
	})

	t.Run("session_max_lifetime_bounds_blocking_initial_authority_check", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			ceiling time.Duration
		}{
			{name: "explicit_ceiling_longer_than_lifetime", ceiling: 5 * time.Second},
			{name: "zero_ceiling_defaults_to_lifetime", ceiling: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				unblock := make(chan struct{})
				defer close(unblock)
				sawDeadline := make(chan time.Time, 1)
				auth := &blockingAuthority{
					checkFn: func(ctx context.Context) error {
						d, _ := ctx.Deadline()
						sawDeadline <- d
						<-unblock
						return nil
					},
				}
				sh := SessionHost{
					Profile: Profile{
						ID: "claude", Policy: digest, Runtime: runcForTest,
						Config: Config{
							Image:        digest,
							Heartbeat:    25 * time.Millisecond,
							Lease:        5 * time.Second,
							Grace:        50 * time.Millisecond,
							LeaseCeiling: tc.ceiling,
							Limits:       Limits{MaxLifetime: 80 * time.Millisecond},
						},
						Codec:   syntheticSessionCodec{},
						Starter: delayedStarter{},
					},
					Model: func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
						return SessionModelResponse{}, SessionCallbackError{}
					},
					Authority: auth,
				}
				parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				started := time.Now()
				_, err := sh.Start(parent, SessionInput{
					Instructions:  "Work.",
					Model:         "test-model",
					AllowedModels: []string{"test-model"},
					MaxTokens:     1024,
				})
				elapsed := time.Since(started)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.NotErrorIs(t, err, ErrLease)
				require.Less(t, elapsed, 400*time.Millisecond, "session initial authority check must not outlive MaxLifetime")
				gotD := <-sawDeadline
				require.False(t, gotD.IsZero())
				require.LessOrEqual(t, gotD.Sub(started.Add(80*time.Millisecond)).Abs(), 40*time.Millisecond)
			})
		}
	})

	t.Run("equal_lease_and_ceiling_preserves_ceiling_cause_during_initial_check", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		auth := &blockingAuthority{
			checkFn: func(context.Context) error {
				<-unblock
				return nil
			},
		}
		cfg := Config{
			Image:        digest,
			Heartbeat:    15 * time.Millisecond,
			Lease:        70 * time.Millisecond,
			Grace:        30 * time.Millisecond,
			LeaseCeiling: 70 * time.Millisecond,
			Limits:       Limits{MaxLifetime: 5 * time.Second},
		}
		parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		h := Host{
			Profile: Profile{
				ID: "claude", Policy: digest, Runtime: runcForTest,
				Config: cfg, Codec: syntheticCodec{}, Starter: delayedStarter{},
			},
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Text: "ok"}, CallbackError{}
			},
			Tool:      noTool,
			Authority: auth,
		}
		started := time.Now()
		_, err := h.Run(parent, Input{
			Instructions: "Work.",
			Parts:        []string{"go"},
			Model:        "test-model",
			MaxTokens:    1024,
			MaxTurns:     2,
		})
		require.ErrorIs(t, err, ErrLeaseCeiling)
		require.Less(t, time.Since(started), 350*time.Millisecond)

		sh := SessionHost{
			Profile: Profile{
				ID: "claude", Policy: digest, Runtime: runcForTest,
				Config: cfg, Codec: syntheticSessionCodec{}, Starter: delayedStarter{},
			},
			Model: func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: auth,
		}
		started = time.Now()
		_, err = sh.Start(parent, SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		require.ErrorIs(t, err, ErrLeaseCeiling)
		require.Less(t, time.Since(started), 350*time.Millisecond)
	})
}

// A renewal answer that returns just before the previous grant expires, but is
// installed only after it has expired, must not revive the grant: the previous
// grant is checked against the clock at installation, not at the time the
// authority call returned.
func TestRenewalInstalledAfterExpiryDoesNotReviveGrant(t *testing.T) {
	const lease = 80 * time.Millisecond
	var lc *leaseController
	released := make(chan struct{})
	auth := &blockingRenewAuthority{
		renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) {
			// Answer in time, then hold the controller's lock past the
			// previous grant's expiry so the installation is late.
			lc.mu.Lock()
			go func() {
				time.Sleep(2 * lease)
				lc.mu.Unlock()
				close(released)
			}()
			return time.Now().Add(dur), nil
		},
	}
	var cancelled atomic.Bool
	lc = newLeaseController(auth, lease, time.Now().Add(5*time.Second), time.Now(), func(error) { cancelled.Store(true) })
	defer lc.stop()
	first := lc.expiry

	err := lc.renew(t.Context())
	<-released
	require.ErrorIs(t, err, ErrLease)
	lc.mu.Lock()
	defer lc.mu.Unlock()
	require.Equal(t, 0, lc.renewals)
	require.Equal(t, first, lc.expiry, "the expired grant must not be replaced")
}

// G5: a renewal that started before the host revoked authority must not extend
// the grant when its answer arrives after the refusal, whichever call the host
// refused (Check or CheckLease). See ROADMAP.md and PROTOCOL.md.
func TestStaleRenewalDoesNotExtendGrantPastRevoke(t *testing.T) {
	for _, leaseOnly := range []bool{false, true} {
		name := "Check refused"
		if leaseOnly {
			name = "CheckLease refused"
		}
		t.Run(name, func(t *testing.T) {
			const lease = 2 * time.Second
			revoked := errors.New("revoked by host")
			renewStarted := make(chan struct{})
			releaseRenew := make(chan struct{})
			var once sync.Once
			auth := &blockingRenewAuthority{
				blockingAuthority: blockingAuthority{
					checkFn:      func(context.Context) error { return revoked },
					checkLeaseFn: func(context.Context) error { return revoked },
				},
				renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) {
					once.Do(func() { close(renewStarted) })
					<-releaseRenew
					return time.Now().Add(dur), nil
				},
			}
			lc := newLeaseController(auth, lease, time.Time{}, time.Now(), func(error) {})
			defer lc.stop()
			first := lc.expiry

			renewErr := make(chan error, 1)
			go func() { renewErr <- lc.renew(t.Context()) }()
			<-renewStarted
			err := lc.check(t.Context(), leaseOnly)
			require.ErrorIs(t, err, ErrLease)
			require.ErrorIs(t, err, revoked)
			close(releaseRenew)
			require.ErrorIs(t, <-renewErr, ErrLease)
			require.ErrorIs(t, lc.renew(t.Context()), ErrLease, "no later renewal extends a revoked grant")
			lc.mu.Lock()
			defer lc.mu.Unlock()
			require.Equal(t, first, lc.expiry, "a stale renewal must not extend the grant past the revoke")
			require.Equal(t, 0, lc.renewals)
		})
	}
}

// A check the caller withdrew (as Pause does) is not the host's verdict,
// whether the host returns the context's error or its transport's own
// cancellation error: it must not latch a refusal, so the next check passes
// and the next renewal still extends the grant.
func TestWithdrawnCallWithItsOwnCancelErrorIsNoVerdict(t *testing.T) {
	for _, cancelErr := range []error{nil, errors.New("rpc aborted on cancel")} {
		for _, leaseOnly := range []bool{false, true} {
			withdrawnCheckIsNoVerdict(t, leaseOnly, cancelErr)
		}
	}
}

func withdrawnCheckIsNoVerdict(t *testing.T, leaseOnly bool, cancelErr error) {
	{
		const lease = 2 * time.Second
		var withdrawn atomic.Bool
		blocked := func(ctx context.Context) error {
			if withdrawn.Load() {
				return nil
			}
			<-ctx.Done()
			if cancelErr != nil {
				return cancelErr
			}
			return ctx.Err()
		}
		auth := &blockingRenewAuthority{
			blockingAuthority: blockingAuthority{checkFn: blocked, checkLeaseFn: blocked},
			renewFn:           func(_ context.Context, dur time.Duration) (time.Time, error) { return time.Now().Add(dur), nil },
		}
		lc := newLeaseController(auth, lease, time.Time{}, time.Now(), func(error) {})
		callCtx, withdraw := context.WithCancel(t.Context())
		done := make(chan bool, 1)
		go func() {
			_, aborted := lc.checkCancellable(t.Context(), callCtx, leaseOnly)
			done <- aborted
		}()
		withdraw()
		require.False(t, <-done, "a withdrawn check does not abort the session")
		withdrawn.Store(true)
		err, _ := lc.checkCancellable(t.Context(), t.Context(), leaseOnly)
		require.NoError(t, err, "the host is asked again and its answer stands")
		require.NoError(t, lc.renew(t.Context()))
		require.Equal(t, 1, lc.renewalCount())
		lc.stop()
	}
}

// G5: a revocation the host stated (ErrRevoked or another ErrLease) still
// latches when the caller withdrew the call at the same moment (Pause, an
// evicted notification), alone or joined to the cancellation. Otherwise a
// renewal in flight could extend the grant after the host revoked. Any other
// error from a withdrawn call is the host's cancellation, not a verdict; see
// TestWithdrawnCallWithItsOwnCancelErrorIsNoVerdict.
func TestWithdrawnCallThatWasRefusedStillLatches(t *testing.T) {
	refusal := fmt.Errorf("revoked by host: %w", ErrRevoked)
	for _, revoked := range []error{refusal, ErrLease, errors.Join(context.Canceled, refusal), fmt.Errorf("authority: %w", errors.Join(refusal, context.Canceled))} {
		for _, call := range []string{"check", "checkLease", "renew"} {
			t.Run(call+"/"+revoked.Error(), func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				refuse := func(context.Context) error { close(entered); <-release; return revoked }
				renewals := 0
				auth := &blockingRenewAuthority{
					renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) {
						renewals++
						if call == "renew" && renewals == 1 {
							return time.Time{}, refuse(nil)
						}
						return time.Now().Add(dur), nil
					},
				}
				if call == "check" {
					auth.checkFn = refuse
				}
				if call == "checkLease" {
					auth.checkLeaseFn = refuse
				}
				lc := newLeaseController(auth, 2*time.Second, time.Time{}, time.Now(), func(error) {})
				defer lc.stop()
				first := lc.expiry
				callCtx, withdraw := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() {
					defer close(done)
					if call == "renew" {
						_, _ = lc.renewCancellable(t.Context(), callCtx)
					} else {
						_, _ = lc.checkCancellable(t.Context(), callCtx, call == "checkLease")
					}
				}()
				<-entered
				withdraw()
				close(release)
				<-done
				// The refusal is final: no later call is authorized, and the host
				// is not asked again.
				auth.checkFn = func(context.Context) error { t.Error("the host was asked again after refusing"); return nil }
				auth.checkLeaseFn = auth.checkFn
				require.ErrorIs(t, lc.renew(t.Context()), ErrLease, "a later renewal must not extend a refused grant")
				for _, leaseOnly := range []bool{false, true} {
					err, aborted := lc.checkCancellable(t.Context(), t.Context(), leaseOnly)
					require.ErrorIs(t, err, ErrLease, "a later check must not pass after a refusal")
					require.False(t, aborted)
				}
				require.LessOrEqual(t, renewals, 1)
				lc.mu.Lock()
				defer lc.mu.Unlock()
				require.Equal(t, first, lc.expiry)
			})
		}
	}
}

// G5: once the host has refused, nothing is authorized afterwards on any
// path. An attempt's dispatch check goes through the controller and stops at
// the refusal without asking the host, and a check that was already running
// when the refusal arrived does not succeed with its older answer.
func TestRefusalIsFinalForDispatchAndForChecksInFlight(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var asked atomic.Int32
	auth := &blockingRenewAuthority{
		blockingAuthority: blockingAuthority{
			checkFn: func(context.Context) error {
				if asked.Add(1) == 1 {
					close(entered)
					<-release
				}
				return nil
			},
			checkLeaseFn: func(context.Context) error { return ErrRevoked },
		},
		renewFn: func(_ context.Context, dur time.Duration) (time.Time, error) { return time.Now().Add(dur), nil },
	}
	lc := newLeaseController(auth, 2*time.Second, time.Time{}, time.Now(), func(error) {})
	defer lc.stop()

	inFlight := make(chan error, 1)
	go func() { inFlight <- dispatchAuthority{lc}.Check(t.Context()) }()
	<-entered
	require.ErrorIs(t, lc.check(t.Context(), true), ErrLease, "the host refuses the lease")
	close(release)
	require.ErrorIs(t, <-inFlight, ErrLease, "a check in flight does not succeed after the refusal")

	require.ErrorIs(t, dispatchAuthority{lc}.Check(t.Context()), ErrLease)
	require.Equal(t, int32(1), asked.Load(), "the host is not asked again")
}

// G5: a granted answer that reaches the session owner after the host refused
// another call is not acted on. The lane reports a failure with ErrLease.
func TestOwnerDoesNotActOnAGrantOlderThanARefusal(t *testing.T) {
	auth := &blockingAuthority{checkLeaseFn: func(context.Context) error { return ErrRevoked }}
	lc := newLeaseController(auth, 2*time.Second, time.Time{}, time.Now(), func(error) {})
	defer lc.stop()
	o := &sessionOwner{lc: lc}

	gen, _ := o.outAuth.begin(t.Context())
	var err error
	require.Equal(t, authGranted, o.settleAuth(&o.outAuth, gen, &err, false), "a grant counts while nothing was refused")

	gen, _ = o.outAuth.begin(t.Context())
	require.ErrorIs(t, lc.check(t.Context(), true), ErrLease)
	require.Equal(t, authFailed, o.settleAuth(&o.outAuth, gen, &err, false))
	require.ErrorIs(t, err, ErrLease)
}

// G5: a refusal is latched where the host's answer is received, inside the
// authority call, not later when the caller classifies it. So no other
// goroutine can act on a grant once the host has refused, even while the
// refused call's caller has not run yet. A renewal that grants no future time
// is such a refusal.
func TestRefusalIsLatchedWhereTheHostAnswers(t *testing.T) {
	answers := map[string]func(context.Context) (time.Time, error){
		"a revoked check":         func(context.Context) (time.Time, error) { return time.Time{}, ErrRevoked },
		"any other error":         func(context.Context) (time.Time, error) { return time.Time{}, errors.New("host says no") },
		"a renewal with no grant": func(context.Context) (time.Time, error) { return renewalAnswer(time.Time{}, nil) },
		"a renewal already over":  func(context.Context) (time.Time, error) { return renewalAnswer(time.Now().Add(-time.Second), nil) },
	}
	for name, answer := range answers {
		lc := newLeaseController(&blockingAuthority{}, 2*time.Second, time.Time{}, time.Now(), func(error) {})
		_, _, err, aborted, ran := lc.authorityCall(t.Context(), t.Context(), answer)
		require.Error(t, err, name)
		require.False(t, aborted, name)
		require.True(t, ran, name)
		require.ErrorIs(t, lc.refused(), ErrLease, name)
		lc.stop()
	}

	lc := newLeaseController(&blockingAuthority{}, 2*time.Second, time.Time{}, time.Now(), func(error) {})
	defer lc.stop()
	_, _, err, _, _ := lc.authorityCall(t.Context(), t.Context(), func(context.Context) (time.Time, error) {
		return renewalAnswer(time.Now().Add(time.Second), nil)
	})
	require.NoError(t, err)
	require.NoError(t, lc.refused(), "a grant into the future is not a refusal")
}

// G5: the owner tests the grant when it consumes an answer. A grant that
// reaches it after the lease ran out is a failure, whether or not the
// watchdog has ended the run yet.
func TestOwnerDoesNotActOnAGrantAfterExpiry(t *testing.T) {
	lc := newLeaseController(&blockingAuthority{}, 30*time.Millisecond, time.Time{}, time.Now(), func(error) {})
	defer lc.stop()
	o := &sessionOwner{lc: lc}
	gen, _ := o.outAuth.begin(t.Context())
	time.Sleep(60 * time.Millisecond)
	var err error
	require.Equal(t, authFailed, o.settleAuth(&o.outAuth, gen, &err, false))
	require.ErrorIs(t, err, ErrLease)
}

// lateTimerContext has a deadline that has passed and a timer that has not
// fired yet: Done stays open and Err stays nil until fire is closed.
type lateTimerContext struct {
	context.Context
	deadline time.Time
	fire     chan struct{}
}

func (c lateTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c lateTimerContext) Done() <-chan struct{}       { return c.fire }
func (c lateTimerContext) Err() error {
	select {
	case <-c.fire:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// A result that arrives after a context's deadline is late even when the
// timer that ends the context has not run.
func TestContextSpentOnceItsDeadlineHasPassed(t *testing.T) {
	late := lateTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond), fire: make(chan struct{})}
	require.NoError(t, context.Cause(late), "the timer has not fired")
	time.AfterFunc(20*time.Millisecond, func() { close(late.fire) })
	require.ErrorIs(t, contextSpent(late), context.DeadlineExceeded)

	live, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	require.NoError(t, contextSpent(live))
	require.NoError(t, contextSpent(t.Context()))
}
