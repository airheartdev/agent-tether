package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The session owner commits each frame's meaning when it queues the frame in
// order on the single writer: a SendMessage success, the sent-message count
// and tool authorizations mean the frame is queued, not that its bytes were
// written.
func TestSessionOneWriterOneQueue(t *testing.T) {
	t.Run("fifo_order_and_size_error_at_choice", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})

		failedCh := make(chan error, 1)
		w := newFrameWriter(client, HardMinFrame, 4, func(err error) {
			failedCh <- err
		})
		t.Cleanup(w.close)

		// Enqueue oversize frame -> ErrSize returned synchronously at choice
		// without failing the writer or transport.
		oversize := Response{Kind: "message", ID: 99, Parts: []string{strings.Repeat("x", HardMinFrame+1)}}
		require.ErrorIs(t, w.enqueue(oversize), ErrSize)
		select {
		case err := <-failedCh:
			t.Fatalf("size error must not fail transport writer: %v", err)
		default:
		}

		// Enqueue multiple frames in order; single goroutine writes them in FIFO order.
		for i := 1; i <= 3; i++ {
			require.NoError(t, w.enqueue(Response{Kind: "heartbeat", ID: i}))
		}

		dec := json.NewDecoder(server)
		for i := 1; i <= 3; i++ {
			var got Response
			require.NoError(t, dec.Decode(&got))
			require.Equal(t, "heartbeat", got.Kind)
			require.Equal(t, i, got.ID)
		}
	})
}

// The session owner commits each frame's meaning when it queues the frame in
// order on the single writer, and each request id has one terminal state fixed
// by the owner when it chooses the frame to write; the first terminal event wins.
func TestSessionOutcomesFixedAtChoice(t *testing.T) {
	t.Run("send_message_and_ledger_and_resume_commit_while_writer_blocked", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})

		writeEntered := make(chan struct{})
		releaseWrite := make(chan struct{})
		var enterOnce, releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(releaseWrite) }) }
		t.Cleanup(doRelease)

		inst := &delayedSettleWriteInstance{
			Conn: client,
			writeFn: func(p []byte) (int, error) {
				if strings.Contains(string(p), `"kind":"reply"`) {
					enterOnce.Do(func() { close(writeEntered) })
					<-releaseWrite
				}
				return client.Write(p)
			},
			closeFn: func() error {
				doRelease()
				return client.Close()
			},
		}

		digest := "sha256:" + strings.Repeat("a", 64)
		toolRan := make(chan Call, 1)
		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        200 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{
					Calls: []Call{{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
				}, SessionCallbackError{}
			},
			Tool: func(_ context.Context, c Call) (ToolResult, SessionCallbackError) {
				toolRan <- c
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
			Authority: &grant{},
		}

		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))

		// Trigger model reply which blocks inside dst.Write on the single writer.
		send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-writeEntered

		// While reply bytes are still blocked in dst.Write:
		// 1. G3 ledger authorization is ALREADY committed at choice, so tool id=2 dispatches.
		send(t, server, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`)
		select {
		case c := <-toolRan:
			require.Equal(t, "call-1", c.ID)
		case <-time.After(time.Second):
			t.Fatal("tool authorization did not commit at choice while writer was blocked")
		}

		// 2. SendMessage commits message id=1 and returns immediately at choice while writer is blocked.
		msgID, msgErr := sess.SendMessage(t.Context(), Message{Parts: []string{"queued-while-blocked"}})
		require.NoError(t, msgErr)
		require.Equal(t, 1, msgID)

		// Unblock writer and drain frames in FIFO order: reply(1), reply(2), message(1), shutdown.
		doRelease()
		seen := make(map[string]int)
		var order []string
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					continue
				}
				order = append(order, f.Kind)
				seen[f.Kind]++
				if f.Kind == "shutdown" {
					send(t, server, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()

		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)
		require.Equal(t, 1, res.MessagesSent)
		require.Equal(t, 1, res.ToolCalls)
	})
}

// Any later write failure ends the session with a transport error; there is
// no per-frame write settlement.
func TestSessionWriterReportsOnlyTransportFailed(t *testing.T) {
	t.Run("full_queue_transitions_to_draining_clears_ledger_and_fails_queued_messages", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})

		writeEntered := make(chan struct{})
		releaseWrite := make(chan struct{})
		var enterOnce, releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(releaseWrite) }) }
		t.Cleanup(doRelease)

		w := &delayedSettleWriteInstance{
			Conn: client,
			writeFn: func(p []byte) (int, error) {
				enterOnce.Do(func() { close(writeEntered) })
				<-releaseWrite
				return len(p), nil
			},
			closeFn: func() error {
				doRelease()
				return client.Close()
			},
		}

		lc := newLeaseController(&grant{}, time.Second, time.Now().Add(time.Minute), time.Now(), cancel)
		defer lc.stop()

		o := &sessionOwner{
			ctx:                ctx,
			cancel:             cancel,
			cfg:                Config{Grace: 50 * time.Millisecond, Lease: time.Second},
			limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			lc:                 lc,
			ops:                make(chan sessionOp, 8),
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			drainGraceErr:      errors.New("drain grace expired: " + ErrTransport.Error()),
			state:              sessionOpen,
			reqStates:          map[int]reqState{},
			ledger:             newCallLedger(),
			inFlight:           map[int]*inFlightCall{},
			maxPendingMsgBytes: 1 << 20,
		}
		o.writer = newFrameWriter(w, DefaultMaxFrame, 1, func(err error) {
			o.sendBgOp(writeFailedOp{err: err})
		})
		defer o.stopGrace()
		defer o.writer.close()

		// Populate G3 ledger and a queued message.
		tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
		prep, err := o.ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":1}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		o.ledger.commit(prep)
		require.Equal(t, 1, o.ledger.outstandingCount())

		queued := &pendingMessage{msg: Message{Parts: []string{"queued"}}, reply: make(chan msgReply, 1)}
		queueMessage(o, queued)

		// Fill the writer: first frame enters blocked Write, second fills cap=1 queue.
		require.NoError(t, o.writer.enqueue(Response{Kind: "heartbeat", ID: 1}))
		<-writeEntered
		require.NoError(t, o.writer.enqueue(Response{Kind: "heartbeat", ID: 2}))

		// Third enqueue overflows the bounded FIFO -> single Draining transition.
		sending := &pendingMessage{msg: Message{Parts: []string{"overflow"}}, reply: make(chan msgReply, 1)}
		markAuthorizing(o, queueMessage(o, sending))
		require.NoError(t, authDone(o))

		require.Equal(t, sessionDraining, o.state)
		require.Equal(t, 0, o.ledger.outstandingCount(), "Draining must clear ledger")
		require.ErrorIs(t, (<-sending.reply).err, ErrTransport)
		require.ErrorIs(t, (<-queued.reply).err, ErrSessionClosed)
		require.NotNil(t, o.graceTimer, "entering Draining must arm Config.Grace")
	})
}

// Entering Closing, Refusal pending, or Draining arms Config.Grace once via
// one transition function; nothing stops or re-arms it until the owner exits.
func TestSessionOneTeardownDeadline(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)

	o := &sessionOwner{
		lc:            leaseControllerForTest(t, contextAuthority{}),
		ctx:           ctx,
		cancel:        cancel,
		cfg:           Config{Grace: 30 * time.Millisecond},
		ops:           make(chan sessionOp, 4),
		ownerExited:   make(chan struct{}),
		fence:         newCallbackFence(),
		drainGraceErr: ErrTransport,
		state:         sessionOpen,
		ledger:        newCallLedger(),
		inFlight:      map[int]*inFlightCall{},
		reqStates:     map[int]reqState{},
	}
	defer o.stopGrace()

	firstCause := errors.New("initial refusal cause")
	o.enterTeardown(sessionRefusalPending, firstCause)
	firstTimer := o.graceTimer
	require.NotNil(t, firstTimer)
	require.Equal(t, sessionRefusalPending, o.state)

	// Transitioning to Draining must NOT stop or re-arm the grace timer.
	o.enterTeardown(sessionDraining, ErrTransport)
	require.Equal(t, sessionDraining, o.state)
	require.Same(t, firstTimer, o.graceTimer, "grace timer must not be replaced on subsequent teardown transitions")

	// The original cause fires at the original deadline.
	select {
	case <-ctx.Done():
		require.ErrorIs(t, context.Cause(ctx), firstCause)
	case <-time.After(time.Second):
		t.Fatal("teardown grace timer did not fire with original cause")
	}
}

// On exit the owner cancels worker contexts, closes the transport, closes
// ownerExited and publishes the result without waiting for any worker.
func TestSessionOwnerNeverWaitsForWorker(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			close(entered)
			// Deliberately ignore ctx.Done() until test cleanup releases us.
			<-release
			return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
		},
		nil, nil, &grant{}, nil,
	)

	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
	<-entered

	// Trigger runner failure so the session ends while the model callback is wedged.
	send(t, conn, `{"kind":"failure","reason":"concurrency"}`)
	_ = dec

	// Owner must close ownerExited and publish result (Wait returns) immediately
	// without waiting for the wedged callback worker.
	waitDone := make(chan error, 1)
	go func() {
		_, err := sess.Wait()
		waitDone <- err
	}()

	select {
	case err := <-waitDone:
		require.ErrorIs(t, err, ErrConcurrent)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("owner waited for wedged callback worker instead of exiting and publishing result")
	}

	select {
	case <-sess.ownerExited:
	default:
		t.Fatal("ownerExited must be closed on owner exit")
	}
}

// Faults a cancelled callback reports after a clean end are recorded on the
// session result for diagnosis and do not turn the clean end into an error.
// A result a cancelled callback returns late is discarded.
func TestSessionLateResultsDroppedByIDAndCleanEndDiagnosticFaults(t *testing.T) {
	for _, afterExited := range []bool{false, true} {
		name := "fault_before_exited"
		if afterExited {
			name = "fault_after_exited_before_fence_completes"
		}
		t.Run(name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			lateErr := errors.New("late provider settlement error")

			sess, conn, dec := startTestSession(t,
				func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					close(entered)
					<-ctx.Done()
					<-release
					return SessionModelResponse{}, SessionCallbackError{
						Independent: lateErr,
						Interrupted: true,
						NotSent:     true,
					}
				},
				nil, nil, &grant{}, nil,
			)

			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
			<-entered

			type shutOut struct {
				res SessionResult
				err error
			}
			shutCh := make(chan shutOut, 1)
			go func() {
				res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
				shutCh <- shutOut{res: res, err: err}
			}()

			var frame Response
			for {
				require.NoError(t, dec.Decode(&frame))
				if frame.Kind == "heartbeat" {
					continue
				}
				break
			}
			require.Equal(t, "shutdown", frame.Kind)

			if afterExited {
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				// Wait for owner to exit while callback is still running.
				<-sess.done
				close(release)
			} else {
				close(release)
				time.Sleep(25 * time.Millisecond)
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			}

			out := <-shutCh
			require.NoError(t, out.err, "cancelled callback fault must never turn a clean end into an error")
			require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
			require.NotEmpty(t, out.res.LateFaults, "cancelled callback fault must be recorded on SessionResult for diagnosis")
			require.ErrorIs(t, out.res.LateFaults[0], lateErr)
			var ae *AttemptError
			require.ErrorAs(t, out.res.LateFaults[0], &ae)
			require.True(t, ae.NotSent)
		})
	}
}

// Shutdown waits for all active callbacks to return (a completion fence), so no
// callback still holds domain state or provider-budget handles when the
// adopter tears the session down; the wait also ends when the caller's context
// ends, so a callback that itself calls Shutdown with its own context cannot
// deadlock.
func TestSessionCompletionFenceOutsideOwner(t *testing.T) {
	t.Run("callback_calling_shutdown_with_own_context_does_not_deadlock", func(t *testing.T) {
		var sessPtr atomic.Pointer[Session]
		sessReady := make(chan struct{})
		cbShutErr := make(chan error, 1)

		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				<-sessReady
				_, err := sessPtr.Load().Shutdown(ctx, ShutdownCompleted)
				cbShutErr <- err
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, &grant{}, nil,
		)
		sessPtr.Store(sess)
		close(sessReady)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		select {
		case err := <-cbShutErr:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("callback calling Shutdown with its own context deadlocked")
		}

		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)
	})

	t.Run("shutdown_waits_for_external_fence_until_callback_returns_or_ctx_ends", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var exited atomic.Bool

		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(entered)
				<-ctx.Done()
				<-release
				exited.Store(true)
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-entered

		shutDone := make(chan error, 1)
		go func() {
			_, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
			shutDone <- err
		}()

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		// Owner exits immediately (s.done closes), but Shutdown must still wait on the fence.
		<-sess.done
		select {
		case err := <-shutDone:
			t.Fatalf("Shutdown returned before callback exited fence: %v", err)
		case <-time.After(30 * time.Millisecond):
		}

		close(release)
		require.NoError(t, <-shutDone)
		require.True(t, exited.Load(), "callback must have finished before Shutdown returned")
	})
}

// In sessionOwner.run, deadline checks happen before a channel receive, never
// between receiving a value and handling it (including readDone).
func TestSessionHandleWhatYouReceive(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	lc := newLeaseController(&grant{}, time.Hour, time.Now().Add(2*time.Hour), time.Now(), cancel)
	defer lc.stop()

	var nowNano atomic.Int64
	base := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	nowNano.Store(base.UnixNano())

	readDoneCh := make(chan error)
	refusalCause := errors.New("tool rejected")
	sink := &gatingWriteCloser{}

	o := &sessionOwner{
		ctx:                ctx,
		cancel:             cancel,
		cfg:                Config{Grace: time.Hour, Lease: time.Hour, MaxPause: time.Hour},
		limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
		start:              Start{Kind: "start"},
		lc:                 lc,
		frames:             make(chan sessionFrame),
		readDone:           readDoneCh,
		ops:                make(chan sessionOp),
		ownerExited:        make(chan struct{}),
		fence:              newCallbackFence(),
		nowFn:              func() time.Time { return time.Unix(0, nowNano.Load()).UTC() },
		state:              sessionRefusalPending,
		refusal:            refusalCause,
		nextReqID:          1,
		maxPendingMsgBytes: 1 << 20,
		reqStates:          map[int]reqState{},
		ledger:             newCallLedger(),
		inFlight:           map[int]*inFlightCall{},
	}
	o.writer = newFrameWriter(sink, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
		o.sendBgOp(writeFailedOp{err: err})
	})
	defer o.stopLiveness()
	defer o.stopGrace()
	defer o.writer.close()

	runErr := make(chan error, 1)
	go func() {
		runErr <- o.run(nil)
	}()

	// Park run() in its blocking select (synchronize via a no-op op).
	pReply := make(chan error, 1)
	o.ops <- pauseOp{reply: pReply}
	require.ErrorIs(t, <-pReply, ErrSessionClosed)
	time.Sleep(15 * time.Millisecond)

	// Advance clock past liveness deadline while run() is parked in select, then
	// deliver readDone(ErrTransport). Handling the received readDone directly
	// returns refusalCause in sessionRefusalPending rather than discarding it
	// due to a post-receive liveness check.
	nowNano.Add(int64(2 * time.Hour))
	readDoneCh <- ErrTransport

	err := <-runErr
	require.ErrorIs(t, err, refusalCause, "received readDone must be handled directly rather than replaced by post-receive liveness check")
	require.NotErrorIs(t, err, ErrLease)
}

type scriptedReplyAuthAuthority struct {
	enabled  atomic.Bool
	target   int32
	calls    atomic.Int32
	entered  chan struct{}
	once     sync.Once
	release  chan struct{}
	unblock  chan struct{}
	ignoreCx bool
	retErr   error
}

func (a *scriptedReplyAuthAuthority) Check(ctx context.Context) error {
	if !a.enabled.Load() {
		return nil
	}
	if a.calls.Add(1) == a.target {
		a.once.Do(func() {
			if a.entered != nil {
				close(a.entered)
			}
		})
		if a.release != nil {
			if a.ignoreCx {
				<-a.release
			} else {
				select {
				case <-a.release:
				case <-ctx.Done():
					if a.unblock != nil {
						close(a.unblock)
					}
					return ctx.Err()
				}
			}
			if a.unblock != nil {
				close(a.unblock)
			}
		}
		return a.retErr
	}
	return nil
}

func (a *scriptedReplyAuthAuthority) CheckLease(context.Context) error { return nil }

func TestShutdownRetainsPendingReplyAuthFaults(t *testing.T) {
	t.Run("model_fault_awaiting_reply_auth", func(t *testing.T) {
		auth := newBlockingReplyCheckAuthority(2) // 1=dispatch infer#1, 2=replyAuth infer#1
		defer close(auth.release)
		modelErr := errors.New("completed model fault awaiting reply auth")
		modelReturned := make(chan struct{})

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				defer close(modelReturned)
				return SessionModelResponse{}, SessionCallbackError{
					Independent: modelErr,
					NotSent:     true,
				}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)
		auth.postStartEnabled.Store(true)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-modelReturned
		<-auth.entered

		type shutOut struct {
			res SessionResult
			err error
		}
		shutCh := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutCh <- shutOut{res: res, err: err}
		}()

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-shutCh
		require.NoError(t, out.err, "pending reply-auth fault must not turn clean shutdown into an error")
		require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
		require.Len(t, out.res.LateFaults, 1, "completed model fault awaiting reply auth must be retained on SessionResult.LateFaults")
		require.ErrorIs(t, out.res.LateFaults[0], modelErr)
		require.ErrorIs(t, out.res.LateFaults[0], ErrProvider)
		var ae *AttemptError
		require.ErrorAs(t, out.res.LateFaults[0], &ae)
		require.True(t, ae.NotSent)
	})

	t.Run("tool_fault_awaiting_reply_auth", func(t *testing.T) {
		auth := newBlockingReplyCheckAuthority(2) // 1=dispatch tool#2, 2=replyAuth tool#2
		defer close(auth.release)
		toolErr := errors.New("completed tool fault awaiting reply auth")
		toolReturned := make(chan struct{})

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{
					Calls: []Call{{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
				}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				defer close(toolReturned)
				return ToolResult{}, SessionCallbackError{
					Independent: toolErr,
					NotSent:     true,
				}
			},
			nil, auth,
			func(cfg *Config) {
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)

		// Authorize the tool call via infer#1 first.
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		var reply Response
		for {
			require.NoError(t, dec.Decode(&reply))
			if reply.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "reply", reply.Kind)
		require.Equal(t, 1, reply.ID)

		// Now block reply auth for tool#2 after the tool callback completes with a fault.
		auth.postStartEnabled.Store(true)
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`)
		<-toolReturned
		<-auth.entered

		type shutOut struct {
			res SessionResult
			err error
		}
		shutCh := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutCh <- shutOut{res: res, err: err}
		}()

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-shutCh
		require.NoError(t, out.err, "pending reply-auth tool fault must not turn clean shutdown into an error")
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
		require.Len(t, out.res.LateFaults, 1, "completed tool fault awaiting reply auth must be retained on SessionResult.LateFaults")
		require.ErrorIs(t, out.res.LateFaults[0], toolErr)
		require.ErrorIs(t, out.res.LateFaults[0], ErrTool)
		var ae *AttemptError
		require.ErrorAs(t, out.res.LateFaults[0], &ae)
		// PROTOCOL.md, stable error codes: NotSent is the model-send
		// guarantee, so a tool callback's claim is not carried on the error.
		require.False(t, ae.NotSent)
	})

	t.Run("resumed_held_reply_fault_awaiting_reply_auth", func(t *testing.T) {
		auth := newBlockingReplyCheckAuthority(2) // 1=dispatch infer#1, 2=replyAuth when Resume drains held fault#1
		defer close(auth.release)
		modelEntered := make(chan struct{})
		modelRelease := make(chan struct{})
		modelReturned := make(chan struct{})

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(modelEntered)
				<-modelRelease
				defer close(modelReturned)
				return SessionModelResponse{}, SessionCallbackError{
					Interrupted: true,
					NotSent:     true,
				}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)
		auth.postStartEnabled.Store(true)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-modelEntered
		require.NoError(t, sess.Pause())
		close(modelRelease)
		<-modelReturned
		// Let onReqDone move fault#1 into heldReplies while paused.
		time.Sleep(25 * time.Millisecond)
		require.NoError(t, sess.Pause())

		// Resume pops fault#1 from heldReplies into startReplyAuth.
		require.NoError(t, sess.Resume())
		<-auth.entered

		type shutOut struct {
			res SessionResult
			err error
		}
		shutCh := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownIdle)
			shutCh <- shutOut{res: res, err: err}
		}()

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-shutCh
		require.NoError(t, out.err)
		require.Equal(t, ShutdownIdle, out.res.ShutdownReason)
		require.Len(t, out.res.LateFaults, 1)
		var ae *AttemptError
		require.ErrorAs(t, out.res.LateFaults[0], &ae)
		require.True(t, ae.NotSent)
	})

	t.Run("uncooperative_reply_auth_unblocks_after_owner_exit_no_duplicate", func(t *testing.T) {
		auth := &scriptedReplyAuthAuthority{
			target:   2, // 1=dispatch infer#1, 2=replyAuth infer#1
			entered:  make(chan struct{}),
			release:  make(chan struct{}),
			unblock:  make(chan struct{}),
			ignoreCx: true,
		}
		modelErr := errors.New("uncooperative auth fault")
		modelReturned := make(chan struct{})

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				defer close(modelReturned)
				return SessionModelResponse{}, SessionCallbackError{
					Independent: modelErr,
					NotSent:     true,
				}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)
		auth.enabled.Store(true)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-modelReturned
		<-auth.entered

		type shutOut struct {
			res SessionResult
			err error
		}
		shutCh := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutCh <- shutOut{res: res, err: err}
		}()

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-shutCh
		require.NoError(t, out.err)
		require.Len(t, out.res.LateFaults, 1)
		require.ErrorIs(t, out.res.LateFaults[0], modelErr)

		// Now unblock the orphaned reply-auth goroutine after ownerExited is closed;
		// the fault must not be recorded a second time.
		close(auth.release)
		<-auth.unblock
		time.Sleep(20 * time.Millisecond)
		require.Len(t, sess.fence.snapshotLateFaults(), 1)
	})

	t.Run("reply_auth_error_retains_not_sent_on_teardown_fault", func(t *testing.T) {
		auth := &scriptedReplyAuthAuthority{
			target: 2, // 1=dispatch infer#1, 2=replyAuth infer#1 returns ErrLease
			retErr: ErrLease,
		}
		sess, conn, _ := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{}, SessionCallbackError{
					Interrupted: true,
					NotSent:     true,
				}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)
		auth.enabled.Store(true)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrLease)
		require.NotErrorIs(t, err, ErrTeardown)
		var ae *AttemptError
		require.ErrorAs(t, err, &ae)
		require.True(t, ae.NotSent, "NotSent evidence must be retained when reply authorization fails")
	})
}

var _ io.WriteCloser = (*gatingWriteCloser)(nil)

func TestLockFreeOwnerCallbackFence(t *testing.T) {
	t.Run("session_go_uses_no_locks_or_atomics", func(t *testing.T) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "session.go", nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range file.Imports {
			path, unqErr := strconv.Unquote(imp.Path.Value)
			require.NoError(t, unqErr)
			require.NotEqual(t, "sync", path, "session.go must not use sync locks")
			require.NotEqual(t, "sync/atomic", path, "session.go must not use sync/atomic")
		}
	})

	t.Run("external_completion_notification_waits_for_post_exit_callbacks_and_merges_late_faults", func(t *testing.T) {
		firstDone := make(chan struct{})
		secondEntered := make(chan struct{})
		secondRelease := make(chan struct{})
		lateErr := errors.New("post-exit callback fault")
		var callCount atomic.Int32

		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if callCount.Add(1) == 1 {
					defer close(firstDone)
					return SessionModelResponse{Answer: &Answer{Text: "first"}}, SessionCallbackError{}
				}
				close(secondEntered)
				<-ctx.Done()
				<-secondRelease
				return SessionModelResponse{}, SessionCallbackError{Independent: lateErr, NotSent: true}
			},
			nil, nil, &grant{}, nil,
		)

		// Complete one normal callback first so owner tracks and untracks it cleanly.
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-firstDone
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "reply", frame.Kind)

		// Start a second callback that remains blocked across owner exit.
		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"turn":2}}`)
		<-secondEntered

		type shutOut struct {
			res SessionResult
			err error
		}
		shutA := make(chan shutOut, 1)
		shutB := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutA <- shutOut{res: res, err: err}
		}()

		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)

		// Complete exited while callback #2 is still running.
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		// Owner must exit immediately without waiting for callback #2.
		select {
		case <-sess.done:
		case <-time.After(time.Second):
			t.Fatal("session owner blocked waiting for in-flight callback")
		}

		// A concurrent Shutdown with a bounded ctx must time out on the external fence
		// while another concurrent Shutdown waits until callback #2 returns.
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutB <- shutOut{res: res, err: err}
		}()
		shortCtx, shortCancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer shortCancel()
		_, shortErr := sess.Shutdown(shortCtx, ShutdownCompleted)
		require.ErrorIs(t, shortErr, context.DeadlineExceeded)

		select {
		case out := <-shutA:
			t.Fatalf("Shutdown A returned before callback finished: %+v", out)
		case out := <-shutB:
			t.Fatalf("Shutdown B returned before callback finished: %+v", out)
		default:
		}

		// Release callback #2; both waiting Shutdown callers and Wait must observe LateFaults.
		close(secondRelease)
		for _, out := range []shutOut{<-shutA, <-shutB} {
			require.NoError(t, out.err)
			require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
			require.Len(t, out.res.LateFaults, 1)
			require.ErrorIs(t, out.res.LateFaults[0], lateErr)
			var ae *AttemptError
			require.ErrorAs(t, out.res.LateFaults[0], &ae)
			require.True(t, ae.NotSent)
		}
		waitRes, waitErr := sess.Wait()
		require.NoError(t, waitErr)
		require.Len(t, waitRes.LateFaults, 1)
		require.ErrorIs(t, waitRes.LateFaults[0], lateErr)
	})
}

func TestOwnerExitPublishesBeforeContainerCleanup(t *testing.T) {
	runCase := func(t *testing.T, cancelDriven bool) {
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})

		closeEntered := make(chan struct{})
		releaseClose := make(chan struct{})
		var enterOnce, releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(releaseClose) }) }
		t.Cleanup(doRelease)

		var closeCalls atomic.Int32
		inst := &delayedSettleWriteInstance{
			Conn: client,
			writeFn: func(p []byte) (int, error) {
				return client.Write(p)
			},
			closeFn: func() error {
				closeCalls.Add(1)
				enterOnce.Do(func() { close(closeEntered) })
				<-releaseClose
				return client.Close()
			},
		}

		parentCtx, parentCancel := context.WithCancel(t.Context())
		defer parentCancel()

		digest := "sha256:" + strings.Repeat("b", 64)
		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        200 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
			Authority: &grant{},
		}

		sess, err := h.Start(parentCtx, sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))

		// Open session.
		send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		require.NoError(t, sess.Resume())

		shutDone := make(chan error, 1)
		if cancelDriven {
			parentCancel()
		} else {
			go func() {
				_, shutErr := sess.Shutdown(t.Context(), ShutdownCompleted)
				shutDone <- shutErr
			}()
			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "heartbeat" {
					continue
				}
				require.Equal(t, "shutdown", f.Kind)
				break
			}
			send(t, server, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		}

		// Wait until container cleanup (conn.Close) is actively blocked.
		select {
		case <-closeEntered:
		case <-time.After(time.Second):
			t.Fatal("conn.Close was not called")
		}

		// Owner exit must be published before container cleanup finishes so Pause,
		// Resume, and SendMessage never block on an unserviced ops channel.
		select {
		case <-sess.ownerExited:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("ownerExited remained open while conn.Close blocked")
		}

		pauseErrCh := make(chan error, 1)
		go func() { pauseErrCh <- sess.Pause() }()
		select {
		case pErr := <-pauseErrCh:
			require.ErrorIs(t, pErr, ErrSessionClosed)
		case <-time.After(300 * time.Millisecond):
			t.Fatal("Pause blocked while conn.Close was in progress")
		}

		resumeErrCh := make(chan error, 1)
		go func() { resumeErrCh <- sess.Resume() }()
		select {
		case rErr := <-resumeErrCh:
			require.ErrorIs(t, rErr, ErrSessionClosed)
		case <-time.After(300 * time.Millisecond):
			t.Fatal("Resume blocked while conn.Close was in progress")
		}

		msgErrCh := make(chan error, 1)
		go func() {
			_, mErr := sess.SendMessage(t.Context(), Message{Parts: []string{"late"}})
			msgErrCh <- mErr
		}()
		select {
		case mErr := <-msgErrCh:
			require.ErrorIs(t, mErr, ErrSessionClosed)
		case <-time.After(300 * time.Millisecond):
			t.Fatal("SendMessage blocked while conn.Close was in progress")
		}

		// Session done must still wait for container cleanup to complete.
		select {
		case <-sess.done:
			t.Fatal("sess.done closed before conn.Close completed")
		default:
		}

		// Bounded Shutdown must still respect caller ctx while cleanup blocks.
		shortCtx, shortCancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer shortCancel()
		_, shortErr := sess.Shutdown(shortCtx, ShutdownCompleted)
		require.ErrorIs(t, shortErr, context.DeadlineExceeded)

		// Unblock container cleanup; session completes cleanly with single Close call.
		doRelease()
		if cancelDriven {
			_, waitErr := sess.Wait()
			require.ErrorIs(t, waitErr, context.Canceled)
		} else {
			require.NoError(t, <-shutDone)
		}
		require.Equal(t, int32(1), closeCalls.Load(), "conn.Close must be invoked exactly once")
	}

	t.Run("clean_exit_publishes_owner_exit_before_slow_close", func(t *testing.T) {
		runCase(t, false)
	})

	t.Run("cancel_exit_publishes_owner_exit_before_slow_close", func(t *testing.T) {
		runCase(t, true)
	})
}
