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

// pushReply stamps a finished callback result into the owner's outbox, as
// onReqDone does.
func pushReply(o *sessionOwner, res sessionDispatchResult) {
	o.push(&outItem{kind: outReply, reply: res})
}

// authDone reports a passing authority check for the item the owner is
// authorizing, for tests whose Authority blocks.
func authDone(o *sessionOwner) error {
	return o.onOutAuthDone(outAuthDoneOp{gen: o.outAuth.gen})
}

// markAuthorizing puts it in the owner's authorization slot as if authorize had
// started its authority check, for tests that deliver the result by hand.
func markAuthorizing(o *sessionOwner, it *outItem) {
	o.authorizing = it
	o.outAuth.busy = true
}

// authorizingMsg returns the message the owner is authorizing, or nil.
func authorizingMsg(o *sessionOwner) *pendingMessage {
	if o.authorizing == nil {
		return nil
	}
	return o.authorizing.msg
}

// requestAuthDone stamps ev into the owner's outbox as the request being
// authorized and delivers op as its authority result.
func requestAuthDone(o *sessionOwner, ev Event, op outAuthDoneOp) error {
	it := &outItem{kind: outRequest, event: ev}
	o.outSeq++
	it.seq = o.outSeq
	o.outbox = append(o.outbox, it)
	markAuthorizing(o, it)
	op.gen = o.outAuth.gen
	return o.onOutAuthDone(op)
}

// queueMessage places a message in the owner's outbox without starting work.
func queueMessage(o *sessionOwner, m *pendingMessage) *outItem {
	it := &outItem{kind: outMessage, msg: m}
	o.outSeq++
	it.seq = o.outSeq
	o.outbox = append(o.outbox, it)
	o.pendingMsgCount++
	o.pendingMsgBytes += m.bytes
	return it
}

// S5 (PROTOCOL.md, host-only pause/resume): "already-dispatched callbacks
// complete with replies held", and Resume writes held replies in completion
// order. A reply whose authority check spans Pause must keep its place ahead
// of a reply that completes during the pause, whether the check returns
// before or after Resume.
func TestSessionReplyAuthorizedAcrossPauseKeepsCompletionOrder(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		authReturnsBeforeResume bool
	}{
		{name: "authority_check_returns_while_paused", authReturnsBeforeResume: true},
		{name: "authority_check_returns_after_resume", authReturnsBeforeResume: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth := newBlockingReplyCheckAuthority(1)
			released := false
			release := func() {
				if !released {
					released = true
					close(auth.release)
				}
			}
			defer release()

			entered := map[int]chan struct{}{1: make(chan struct{}), 2: make(chan struct{})}
			finish := map[int]chan struct{}{1: make(chan struct{}), 2: make(chan struct{})}
			sess, conn, dec := startTestSession(t,
				func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					close(entered[req.RequestID])
					<-finish[req.RequestID]
					return SessionModelResponse{Answer: &Answer{Text: fmt.Sprintf("r%d", req.RequestID)}}, SessionCallbackError{}
				},
				nil, nil, auth, nil,
			)
			wireCh := make(chan Response, 32)
			go func() {
				for {
					var f Response
					if err := dec.Decode(&f); err != nil {
						close(wireCh)
						return
					}
					if f.Kind == "heartbeat" {
						send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
						continue
					}
					wireCh <- f
				}
			}()

			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
			send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
			<-entered[1]
			<-entered[2]

			// Request 1 completes before Pause; its reply's authority check blocks.
			auth.postStartEnabled.Store(true)
			close(finish[1])
			<-auth.entered
			require.NoError(t, sess.Pause())

			// Request 2 completes during the pause.
			close(finish[2])
			time.Sleep(30 * time.Millisecond)

			if tc.authReturnsBeforeResume {
				release()
				time.Sleep(30 * time.Millisecond)
			}
			require.NoError(t, sess.Pause())
			select {
			case f := <-wireCh:
				t.Fatalf("frame written while paused: %+v", f)
			case <-time.After(50 * time.Millisecond):
			}

			require.NoError(t, sess.Resume())
			release()

			first, second := <-wireCh, <-wireCh
			require.Equal(t, "reply", first.Kind)
			require.Equal(t, 1, first.ID, "the reply that completed first must be written first")
			require.Equal(t, "reply", second.Kind)
			require.Equal(t, 2, second.ID)

			shutDone := make(chan error, 1)
			go func() {
				_, err := sess.Shutdown(t.Context(), ShutdownCompleted)
				shutDone <- err
			}()
			for f := range wireCh {
				if f.Kind == "shutdown" {
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					break
				}
			}
			require.NoError(t, <-shutDone)
		})
	}
}

// S5 (PROTOCOL.md, host-only pause/resume): while paused the owner "stops
// dispatching"; replies are held and new requests, messages and OnIdle
// notifications wait in one arrival-ordered outbox behind one pause gate.
// Resume authorizes and drains every item by kind priority (replies, then
// requests, then messages, then OnIdle), FIFO within each kind, one item at a
// time. This drives every kind of emission through one pause and checks that
// nothing starts or reaches the wire until Resume, and that Resume commits
// every item in kind-priority order.
func TestSessionOutboxHoldsEveryEmissionWhilePaused(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	defer lc.stop()

	type dispatch struct {
		kind          string
		id            int
		heldReplySent bool
		messagesSent  int
	}
	var o *sessionOwner
	var dispatches []dispatch
	var idleMu sync.Mutex
	var idles []IdleEvent
	modelRelease := map[int]chan struct{}{1: make(chan struct{}), 2: make(chan struct{})}
	toolRelease := make(chan struct{})

	sink := &gatingWriteCloser{}
	o = &sessionOwner{
		ctx:    ctx,
		cancel: cancel,
		h: SessionHost{
			Model: func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				<-modelRelease[req.RequestID]
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				<-toolRelease
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
			OnIdle: func(ev IdleEvent) {
				idleMu.Lock()
				idles = append(idles, ev)
				idleMu.Unlock()
			},
		},
		hooks: &sessionOwnerHooks{onCallbackDispatch: func(kind string, id int) {
			dispatches = append(dispatches, dispatch{
				kind:          kind,
				id:            id,
				heldReplySent: o.reqStates[1] == reqReplied,
				messagesSent:  o.result.MessagesSent,
			})
		}},
		sc:                 syntheticSessionCodec{},
		in:                 sampleSessionInput(),
		cfg:                Config{Grace: time.Second, Lease: 2 * time.Second},
		limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 8, MaxModelCalls: 10},
		lc:                 lc,
		ops:                make(chan sessionOp, 32),
		ownerExited:        make(chan struct{}),
		fence:              newCallbackFence(),
		state:              sessionOpen,
		nextReqID:          1,
		maxPendingMsgBytes: 1 << 20,
		reqStates:          map[int]reqState{},
		ledger:             newCallLedger(),
		inFlight:           map[int]*inFlightCall{},
	}
	o.writer = newFrameWriter(sink, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
		o.sendBgOp(writeFailedOp{err: err})
	})
	defer o.writer.close()
	defer close(o.ownerExited)

	prep, err := o.ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}}, o.in.Tools, DefaultMaxFrame)
	require.NoError(t, err)
	o.ledger.commit(prep)

	step := func() {
		t.Helper()
		select {
		case op := <-o.ops:
			done, err := o.handleOp(op)
			require.NoError(t, err)
			require.False(t, done)
		case <-time.After(2 * time.Second):
			t.Fatalf("owner received no op; outbox=%d authorizing=%v", len(o.outbox), o.authorizing != nil)
		}
	}
	frame := func(raw string) {
		t.Helper()
		var ev Event
		require.NoError(t, json.Unmarshal([]byte(raw), &ev))
		done, err := o.onFrame(sessionFrame{event: ev, size: len(raw)})
		require.NoError(t, err)
		require.False(t, done)
	}
	sendMsg := func(text string) *pendingMessage {
		m := &pendingMessage{msg: Message{Parts: []string{text}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: m})
		return m
	}

	// Request 1 is dispatched before the pause.
	frame(`{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
	step()
	require.Equal(t, []dispatch{{kind: "model", id: 1}}, dispatches)

	pauseReply := make(chan error, 1)
	o.onPause(pauseOp{reply: pauseReply})
	require.NoError(t, <-pauseReply)

	// One of everything arrives during the pause.
	frame(`{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
	frame(`{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
	m1 := sendMsg("m1")
	close(modelRelease[1])
	step() // request 1's callback result arrives at the owner
	frame(`{"kind":"tool","id":3,"name":"lookup","body":{"k":"v"}}`)
	m2 := sendMsg("m2")
	frame(`{"kind":"turn_idle","last_message_id":0,"active":0,"status":"interrupted"}`)

	// Nothing started and nothing was queued for the wire.
	require.Len(t, dispatches, 1, "no callback may dispatch while paused")
	require.Nil(t, o.authorizing, "no authority check may start while paused")
	require.False(t, o.idleActive)
	require.Zero(t, o.result.MessagesSent)
	require.Equal(t, reqActive, o.reqStates[1], "a held reply must not settle its request")
	time.Sleep(30 * time.Millisecond)
	require.Empty(t, sink.frames(t), "no frame may be written while paused")

	// Everything waits in one queue, stamped in arrival order.
	kinds := make([]outKind, 0, len(o.outbox))
	for i, it := range o.outbox {
		kinds = append(kinds, it.kind)
		if i > 0 {
			require.Greater(t, it.seq, o.outbox[i-1].seq)
		}
	}
	require.Equal(t, []outKind{outIdle, outRequest, outMessage, outReply, outRequest, outMessage, outIdle}, kinds)

	resumeReply := make(chan error, 1)
	o.onResume(resumeOp{reply: resumeReply})
	require.NoError(t, <-resumeReply)

	for len(o.outbox) > 0 || o.authorizing != nil || o.idleActive {
		step()
	}

	// Resume must authorize and drain every item by kind priority (replies,
	// then requests, then messages, then OnIdle), FIFO within each kind:
	//   reply:1 -> infer:2 -> tool:3 -> m1 -> m2 -> outIdle(completed) -> outIdle(interrupted).
	require.Equal(t, []dispatch{
		{kind: "model", id: 1, heldReplySent: false, messagesSent: 0},
		{kind: "model", id: 2, heldReplySent: true, messagesSent: 0},
		{kind: "tool", id: 3, heldReplySent: true, messagesSent: 0},
		{kind: "idle", id: 0, heldReplySent: true, messagesSent: 2},
		{kind: "idle", id: 0, heldReplySent: true, messagesSent: 2},
	}, dispatches)
	r1, r2 := <-m1.reply, <-m2.reply
	require.NoError(t, r1.err)
	require.NoError(t, r2.err)
	require.Equal(t, 1, r1.id)
	require.Equal(t, 2, r2.id)
	require.Eventually(t, func() bool { return len(sink.frames(t)) == 3 }, time.Second, 5*time.Millisecond)
	frames := sink.frames(t)
	require.Equal(t, []string{"reply:1", "message:1", "message:2"},
		[]string{
			fmt.Sprintf("%s:%d", frames[0].Kind, frames[0].ID),
			fmt.Sprintf("%s:%d", frames[1].Kind, frames[1].ID),
			fmt.Sprintf("%s:%d", frames[2].Kind, frames[2].ID),
		})
	idleMu.Lock()
	require.Equal(t, []IdleEvent{
		{LastMessageID: 0, Status: TurnCompleted},
		{LastMessageID: 0, Status: TurnInterrupted},
	}, idles, "OnIdle notifications must be delivered after Resume in arrival order")
	idleMu.Unlock()

	// The requests dispatched after Resume still complete normally.
	close(modelRelease[2])
	close(toolRelease)
	for o.unansweredRequestCount() > 0 {
		step()
	}
	require.Equal(t, reqReplied, o.reqStates[2])
	require.Equal(t, reqReplied, o.reqStates[3])
}

// An active OnIdle callback with another queued OnIdle notification must not
// head-of-line block higher-priority wire items (replies, requests, messages).
func TestSessionOutboxActiveIdleDoesNotBlockWireItems(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	defer lc.stop()

	idleEntered := make(chan struct{})
	idleRelease := make(chan struct{})
	var releaseOnce sync.Once
	releaseIdle := func() { releaseOnce.Do(func() { close(idleRelease) }) }
	defer releaseIdle()
	idleDone := make(chan IdleEvent, 4)
	sink := &gatingWriteCloser{}
	o := &sessionOwner{
		ctx:    ctx,
		cancel: cancel,
		h: SessionHost{
			OnIdle: func(ev IdleEvent) {
				if ev.Status == TurnReady {
					close(idleEntered)
					<-idleRelease
				}
				idleDone <- ev
			},
		},
		sc:                 syntheticSessionCodec{},
		in:                 sampleSessionInput(),
		cfg:                Config{Grace: time.Second, Lease: 2 * time.Second},
		limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 8, MaxModelCalls: 10},
		lc:                 lc,
		ops:                make(chan sessionOp, 32),
		ownerExited:        make(chan struct{}),
		fence:              newCallbackFence(),
		state:              sessionOpen,
		nextReqID:          1,
		maxPendingMsgBytes: 1 << 20,
		reqStates:          map[int]reqState{},
		ledger:             newCallLedger(),
		inFlight:           map[int]*inFlightCall{},
	}
	o.writer = newFrameWriter(sink, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
		o.sendBgOp(writeFailedOp{err: err})
	})
	defer o.writer.close()
	defer close(o.ownerExited)

	step := func() {
		t.Helper()
		select {
		case op := <-o.ops:
			done, err := o.handleOp(op)
			require.NoError(t, err)
			require.False(t, done)
		case <-time.After(2 * time.Second):
			t.Fatalf("owner received no op; outbox=%d authorizing=%v idleActive=%v", len(o.outbox), o.authorizing != nil, o.idleActive)
		}
	}

	// Start first OnIdle callback and block inside it.
	o.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnReady})
	step() // outAuthDone -> startIdle
	<-idleEntered
	require.True(t, o.idleActive)

	// Queue a second OnIdle notification (at outbox[0]), then push a message.
	o.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnCompleted})
	require.Len(t, o.outbox, 1)
	require.Equal(t, outIdle, o.outbox[0].kind)
	require.Nil(t, o.authorizing, "second OnIdle must wait while first OnIdle callback is active")

	m1 := &pendingMessage{msg: Message{Parts: []string{"m1"}}, reply: make(chan msgReply, 1)}
	o.onSendMsg(sendMsgOp{entry: m1})
	require.NotNil(t, o.authorizing, "wire message must not be head-of-line blocked by a waiting OnIdle")
	require.Equal(t, outMessage, o.authorizing.kind)
	step() // outAuthDone -> commitMessage
	res := <-m1.reply
	require.NoError(t, res.err)
	require.Equal(t, 1, res.id)

	// Releasing the active OnIdle callback now drains the queued TurnCompleted idle.
	releaseIdle()
	require.Equal(t, TurnReady, (<-idleDone).Status)
	for len(o.outbox) > 0 || o.authorizing != nil || o.idleActive {
		step()
	}
	require.Equal(t, TurnCompleted, (<-idleDone).Status)
}

// OnIdle must pass through sessionOwner.authorize and commit only
// after successful Authority.Check; revocation must prevent OnIdle dispatch on
// fresh, queued-after-pause, and pause-invalidated idle notifications, and
// maxIdleQueue eviction of an authorizing idle must invalidate it instead of
// dispatching the evicted notification.
func TestSessionOnIdleRequiresAuthorityAuthorization(t *testing.T) {
	readWire := func(conn net.Conn, dec *json.Decoder) <-chan Response {
		ch := make(chan Response, 32)
		go func() {
			defer close(ch)
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
					continue
				}
				ch <- f
			}
		}()
		return ch
	}

	t.Run("fresh_turn_idle_denied_when_authority_revoked", func(t *testing.T) {
		revokeErr := errors.New("revoked before turn_idle")
		auth := &pauseBlockingAuthority{
			blockOnCall: 99, // never block
			entered:     make(chan struct{}),
			canceled:    make(chan struct{}),
			release:     make(chan struct{}),
			revokeErr:   revokeErr,
		}
		var idleCalled atomic.Int32
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(_ IdleEvent) {
				idleCalled.Add(1)
			},
			auth,
			nil,
		)
		wireCh := readWire(conn, dec)

		// Open session via infer#1 while authority is valid.
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		r1 := <-wireCh
		require.Equal(t, "reply", r1.Kind)

		// Revoke authority before turn_idle arrives.
		auth.postStartEnabled.Store(true)
		auth.failAfterFirst.Store(true)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)

		waitDone := make(chan error, 1)
		go func() {
			_, err := sess.Wait()
			waitDone <- err
		}()
		select {
		case err := <-waitDone:
			require.ErrorIs(t, err, ErrLease)
			require.ErrorIs(t, err, revokeErr)
		case <-time.After(time.Second):
			t.Fatalf("session did not fail on revoked OnIdle (idleCalled=%d)", idleCalled.Load())
		}
		require.Zero(t, idleCalled.Load(), "OnIdle must not dispatch after authority revocation")
	})

	t.Run("queued_turn_idle_after_resume_denied_when_revoked_while_paused", func(t *testing.T) {
		revokeErr := errors.New("revoked during pause before idle")
		auth := &pauseBlockingAuthority{
			blockOnCall: 99,
			entered:     make(chan struct{}),
			canceled:    make(chan struct{}),
			release:     make(chan struct{}),
			revokeErr:   revokeErr,
		}
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				idleCh <- ev
			},
			auth,
			nil,
		)
		_ = readWire(conn, dec)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		require.Equal(t, TurnReady, (<-idleCh).Status)

		require.NoError(t, sess.Pause())
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
		require.NoError(t, sess.Pause())

		auth.postStartEnabled.Store(true)
		auth.failAfterFirst.Store(true)
		require.NoError(t, sess.Resume())

		waitDone := make(chan error, 1)
		go func() {
			_, err := sess.Wait()
			waitDone <- err
		}()
		select {
		case err := <-waitDone:
			require.ErrorIs(t, err, ErrLease)
			require.ErrorIs(t, err, revokeErr)
		case <-time.After(time.Second):
			t.Fatal("session did not fail on revoked queued OnIdle after Resume")
		}
		select {
		case ev := <-idleCh:
			t.Fatalf("queued OnIdle dispatched after revocation: %+v", ev)
		default:
		}
	})

	t.Run("in_flight_idle_auth_invalidated_by_pause_and_reauthorized_on_resume", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				idleCh <- ev
			},
			auth,
			nil,
		)
		_ = readWire(conn, dec)

		// Open with ready idle before enabling blocking check.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		require.Equal(t, TurnReady, (<-idleCh).Status)

		// Next turn_idle must enter Authority.Check and block before dispatching OnIdle.
		auth.postStartEnabled.Store(true)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
		select {
		case <-auth.entered:
		case <-time.After(time.Second):
			t.Fatal("OnIdle bypassed Authority.Check")
		}
		select {
		case ev := <-idleCh:
			t.Fatalf("OnIdle dispatched before Authority.Check completed: %+v", ev)
		case <-time.After(30 * time.Millisecond):
		}

		// Pause invalidates the in-flight OnIdle authorization; revoke before Resume.
		require.NoError(t, sess.Pause())
		select {
		case <-auth.canceled:
		case <-time.After(time.Second):
			t.Fatal("Pause did not cancel in-flight OnIdle authorization context")
		}
		auth.failAfterFirst.Store(true)
		require.NoError(t, sess.Resume())
		require.Equal(t, int32(1), auth.postStartCalls.Load())
		release()

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrLease)
		require.ErrorIs(t, err, auth.revokeErr)
		require.Equal(t, int32(1), auth.maxConcurrent.Load())
		select {
		case ev := <-idleCh:
			t.Fatalf("stale pre-pause OnIdle authorization dispatched callback after revocation: %+v", ev)
		default:
		}
	})

	t.Run("overflow_evicting_authorizing_idle_does_not_dispatch_evicted_notification", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		auth := newBlockingReplyCheckAuthority(1)
		defer close(auth.release)
		lc := newLeaseController(auth, 2*time.Second, time.Now().Add(time.Minute), time.Now(), cancel)
		defer lc.stop()

		idleCh := make(chan IdleEvent, 4)
		o := &sessionOwner{
			ctx:          ctx,
			cancel:       cancel,
			h:            SessionHost{OnIdle: func(ev IdleEvent) { idleCh <- ev }},
			lc:           lc,
			maxIdleQueue: 1,
			ops:          make(chan sessionOp, 16),
			ownerExited:  make(chan struct{}),
			fence:        newCallbackFence(),
			state:        sessionOpen,
		}
		defer close(o.ownerExited)

		auth.postStartEnabled.Store(true)
		o.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnReady})
		select {
		case <-auth.entered:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("enqueueIdle bypassed Authority.Check")
		}
		require.NotNil(t, o.authorizing)
		require.Equal(t, outIdle, o.authorizing.kind)
		staleGen := o.outAuth.gen

		// Enqueueing a second idle with maxIdleQueue=1 evicts the authorizing oldest idle.
		o.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnCompleted})
		require.True(t, o.outAuth.stale, "evicting the authorizing idle must mark its in-flight check stale")

		// Stale completion for evicted TurnReady must not dispatch TurnReady, and
		// must start authorizing TurnCompleted instead.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: staleGen}))
		require.False(t, o.idleActive)
		require.NotNil(t, o.authorizing)
		require.Equal(t, outIdle, o.authorizing.kind)
		require.Equal(t, TurnCompleted, o.authorizing.idle.Status)

		for o.authorizing != nil || o.idleActive {
			done, err := o.handleOp(<-o.ops)
			require.NoError(t, err)
			require.False(t, done)
		}
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnCompleted, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("latest idle notification did not dispatch after fresh authorization")
		}
		select {
		case ev := <-idleCh:
			t.Fatalf("evicted idle notification was unexpectedly dispatched: %+v", ev)
		default:
		}
	})
}

// S5 / PROTOCOL.md: if Pause and Resume both happen before an outstanding
// outbox authorization returns, the pre-pause authorization must be
// invalidated so it cannot commit out of resume order or skip reauthorization.
// Exercises all three wire emission types: reply, request (infer & tool), and
// message.
func TestSessionPauseResumeInvalidatesOutstandingAuthorization(t *testing.T) {
	type dispatch struct {
		kind          string
		id            int
		heldReplySent bool
		messagesSent  int
	}

	newOwner := func(t *testing.T, modelFn SessionModel, toolFn SessionTool) (*sessionOwner, *blockingReplyCheckAuthority, *gatingWriteCloser, *[]dispatch) {
		t.Helper()
		ctx, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(nil) })

		auth := newBlockingReplyCheckAuthority(1)
		t.Cleanup(func() {
			select {
			case <-auth.release:
			default:
				close(auth.release)
			}
		})
		lc := newLeaseController(auth, 2*time.Second, time.Now().Add(time.Minute), time.Now(), cancel)
		t.Cleanup(lc.stop)

		var dispatches []dispatch
		var o *sessionOwner
		sink := &gatingWriteCloser{}
		o = &sessionOwner{
			ctx:    ctx,
			cancel: cancel,
			h: SessionHost{
				Model: modelFn,
				Tool:  toolFn,
			},
			hooks: &sessionOwnerHooks{onCallbackDispatch: func(kind string, id int) {
				dispatches = append(dispatches, dispatch{
					kind:          kind,
					id:            id,
					heldReplySent: o.reqStates[1] == reqReplied,
					messagesSent:  o.result.MessagesSent,
				})
			}},
			sc:                 syntheticSessionCodec{},
			in:                 sampleSessionInput(),
			cfg:                Config{Grace: time.Second, Lease: 2 * time.Second},
			limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 8, MaxModelCalls: 10},
			lc:                 lc,
			ops:                make(chan sessionOp, 32),
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			state:              sessionOpen,
			nextReqID:          1,
			maxPendingMsgBytes: 1 << 20,
			reqStates:          map[int]reqState{},
			ledger:             newCallLedger(),
			inFlight:           map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(sink, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
			o.sendBgOp(writeFailedOp{err: err})
		})
		t.Cleanup(func() {
			o.writer.close()
			close(o.ownerExited)
		})
		return o, auth, sink, &dispatches
	}

	pause := func(t *testing.T, o *sessionOwner) {
		t.Helper()
		reply := make(chan error, 1)
		o.onPause(pauseOp{reply: reply})
		require.NoError(t, <-reply)
	}
	resume := func(t *testing.T, o *sessionOwner) {
		t.Helper()
		reply := make(chan error, 1)
		o.onResume(resumeOp{reply: reply})
		require.NoError(t, <-reply)
	}
	frame := func(t *testing.T, o *sessionOwner, raw string) {
		t.Helper()
		var ev Event
		require.NoError(t, json.Unmarshal([]byte(raw), &ev))
		done, err := o.onFrame(sessionFrame{event: ev, size: len(raw)})
		require.NoError(t, err)
		require.False(t, done)
	}

	t.Run("request_infer_behind_held_reply", func(t *testing.T) {
		o, auth, sink, dispatches := newOwner(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
		)
		// Request 1 is already in flight before the race begins.
		o.admitRequest(1)
		o.nextReqID = 2

		// Request 2 arrives first and blocks in pre-pause authorization.
		auth.postStartEnabled.Store(true)
		frame(t, o, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
		<-auth.entered
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		staleGen := o.outAuth.gen

		// Pause invalidates the outstanding authorization while keeping the
		// authorization slot occupied until the underlying check returns.
		pause(t, o)
		require.NotNil(t, o.authorizing, "Pause must keep the authorization slot occupied until the check returns")
		require.True(t, o.outAuth.stale, "Pause must mark the in-flight authorization stale")
		require.Equal(t, staleGen, o.outAuth.gen)

		// Request 1 completes while paused; its held reply takes priority over req#2 on Resume.
		pushReply(o, sessionDispatchResult{id: 1, kind: "infer", body: json.RawMessage(`"r1"`)})

		// Resume (even repeated Pause/Resume) must NOT start a second check
		// while the stale check still occupies the slot.
		resume(t, o)
		pause(t, o)
		resume(t, o)
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		require.True(t, o.outAuth.stale)
		require.Equal(t, staleGen, o.outAuth.gen)
		require.Equal(t, int32(1), auth.postStartCalls.Load(), "repeated Pause/Resume must not start concurrent checks")

		// When the stale pre-pause authorization for req#2 finally returns after
		// Resume, its result must be discarded (no dispatch, no cached verify)
		// and pump must reauthorize held reply#1 first by kind priority.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{
			gen:      staleGen,
			verified: true,
			req:      SessionModelRequest{RequestID: 2},
		}))
		require.Empty(t, *dispatches, "stale pre-pause authorization must not dispatch req#2")
		require.Equal(t, reqActive, o.reqStates[1])
		require.NotNil(t, o.authorizing)
		require.Equal(t, outReply, o.authorizing.kind, "after stale check returns, Resume must authorize held reply#1 before req#2")
		require.Equal(t, 1, o.authorizing.reply.id)
		require.False(t, o.outAuth.stale)
		replyGen := o.outAuth.gen
		require.NotEqual(t, staleGen, replyGen)

		// Replaying staleGen while reply#1 is authorizing must still be ignored.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{
			gen:      staleGen,
			verified: true,
			req:      SessionModelRequest{RequestID: 2},
		}))
		require.Empty(t, *dispatches)

		// Fresh post-resume authorization commits reply#1 first, then reauthorizes req#2.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: replyGen}))
		require.Equal(t, reqReplied, o.reqStates[1])
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		require.False(t, o.authorizing.verified, "discarded stale check must not cache verification")

		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{
			gen:      o.outAuth.gen,
			verified: true,
			req:      SessionModelRequest{RequestID: 2},
		}))
		require.Equal(t, []dispatch{{kind: "model", id: 2, heldReplySent: true}}, *dispatches)
		require.Eventually(t, func() bool { return len(sink.frames(t)) == 1 }, time.Second, 5*time.Millisecond)
		require.Equal(t, "reply", sink.frames(t)[0].Kind)
		require.Equal(t, 1, sink.frames(t)[0].ID)
	})

	t.Run("request_tool_behind_held_reply", func(t *testing.T) {
		o, auth, sink, dispatches := newOwner(t,
			nil,
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)
		prep, err := o.ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}}, o.in.Tools, DefaultMaxFrame)
		require.NoError(t, err)
		o.ledger.commit(prep)
		o.admitRequest(1)
		o.nextReqID = 2

		auth.postStartEnabled.Store(true)
		frame(t, o, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`)
		<-auth.entered
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		staleGen := o.outAuth.gen

		pause(t, o)
		require.NotNil(t, o.authorizing, "Pause must keep the authorization slot occupied until the tool check returns")
		require.True(t, o.outAuth.stale)
		require.Equal(t, staleGen, o.outAuth.gen)

		pushReply(o, sessionDispatchResult{id: 1, kind: "infer", body: json.RawMessage(`"r1"`)})

		resume(t, o)
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		require.True(t, o.outAuth.stale)
		require.Equal(t, int32(1), auth.postStartCalls.Load())

		// Stale pre-pause tool authorization returning after Resume must be
		// discarded (never dispatching tool#2) and authorize held reply#1 first
		// by kind priority before reauthorizing tool#2.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: staleGen}))
		require.Empty(t, *dispatches)
		require.NotNil(t, o.authorizing)
		require.Equal(t, outReply, o.authorizing.kind, "after stale check returns, Resume must authorize held reply#1 before tool#2")
		require.Equal(t, 1, o.authorizing.reply.id)
		require.False(t, o.outAuth.stale)
		replyGen := o.outAuth.gen
		require.NotEqual(t, staleGen, replyGen)

		// Fresh post-resume authorization commits reply#1 first, then dispatches tool#2.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: replyGen}))
		require.Equal(t, reqReplied, o.reqStates[1])
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: o.outAuth.gen}))
		require.Equal(t, []dispatch{{kind: "tool", id: 2, heldReplySent: true}}, *dispatches)
		require.Eventually(t, func() bool { return len(sink.frames(t)) == 1 }, time.Second, 5*time.Millisecond)
		require.Equal(t, "reply", sink.frames(t)[0].Kind)
		require.Equal(t, 1, sink.frames(t)[0].ID)
	})

	t.Run("message_behind_held_reply_and_request", func(t *testing.T) {
		o, auth, sink, dispatches := newOwner(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
		)
		o.admitRequest(1)
		o.nextReqID = 2

		auth.postStartEnabled.Store(true)
		m1 := &pendingMessage{msg: Message{Parts: []string{"m1"}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: m1})
		<-auth.entered
		require.Equal(t, m1, authorizingMsg(o))
		staleGen := o.outAuth.gen

		pause(t, o)
		require.NotNil(t, o.authorizing, "Pause must keep the authorization slot occupied until the message check returns")
		require.True(t, o.outAuth.stale)
		require.Equal(t, staleGen, o.outAuth.gen)
		require.Equal(t, 1, o.pendingMsgCount)
		require.Positive(t, o.pendingMsgBytes)

		// While paused, a reply completes second and a new request arrives third.
		pushReply(o, sessionDispatchResult{id: 1, kind: "infer", body: json.RawMessage(`"r1"`)})
		frame(t, o, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)

		resume(t, o)
		require.Equal(t, m1, authorizingMsg(o))
		require.True(t, o.outAuth.stale)
		require.Equal(t, int32(1), auth.postStartCalls.Load())

		// Stale pre-pause message authorization returning after Resume must be
		// discarded and authorize held reply#1 first by kind priority.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: staleGen}))
		require.Zero(t, o.result.MessagesSent)
		select {
		case r := <-m1.reply:
			t.Fatalf("stale pre-pause authorization committed message without post-resume reauthorization: %+v", r)
		default:
		}
		require.NotNil(t, o.authorizing)
		require.Equal(t, outReply, o.authorizing.kind, "after stale check returns, Resume must authorize held reply#1 before m1")
		require.Equal(t, 1, o.authorizing.reply.id)
		require.False(t, o.outAuth.stale)
		replyGen := o.outAuth.gen
		require.NotEqual(t, staleGen, replyGen)

		// Replaying staleGen while reply#1 is authorizing must still be ignored.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: staleGen}))
		require.Zero(t, o.result.MessagesSent)

		// 1. Held reply#1 commits first.
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: replyGen}))
		require.Equal(t, reqReplied, o.reqStates[1])

		// 2. Queued request#2 dispatches second (ahead of m1).
		require.NotNil(t, o.authorizing)
		require.Equal(t, outRequest, o.authorizing.kind)
		require.Equal(t, 2, o.authorizing.event.ID)
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{
			gen:      o.outAuth.gen,
			verified: true,
			req:      SessionModelRequest{RequestID: 2},
		}))
		require.Equal(t, []dispatch{{kind: "model", id: 2, heldReplySent: true, messagesSent: 0}}, *dispatches)

		// 3. Queued message m1 reauthorizes and commits third.
		require.Equal(t, m1, authorizingMsg(o))
		require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: o.outAuth.gen}))
		res := <-m1.reply
		require.NoError(t, res.err)
		require.Equal(t, 1, res.id)

		require.Eventually(t, func() bool { return len(sink.frames(t)) == 2 }, time.Second, 5*time.Millisecond)
		frames := sink.frames(t)
		require.Equal(t, []string{"reply:1", "message:1"}, []string{
			fmt.Sprintf("%s:%d", frames[0].Kind, frames[0].ID),
			fmt.Sprintf("%s:%d", frames[1].Kind, frames[1].ID),
		})
	})

	t.Run("reply_must_reauthorize_after_pause_and_resume", func(t *testing.T) {
		for _, revokeOnResume := range []bool{false, true} {
			name := "succeeds_on_reauth"
			if revokeOnResume {
				name = "fails_if_revoked_across_pause"
			}
			t.Run(name, func(t *testing.T) {
				o, auth, sink, _ := newOwner(t, nil, nil)
				o.admitRequest(1)
				o.admitRequest(2)

				auth.postStartEnabled.Store(true)
				pushReply(o, sessionDispatchResult{id: 1, kind: "infer", body: json.RawMessage(`"r1"`)})
				<-auth.entered
				require.NotNil(t, o.authorizing)
				require.Equal(t, outReply, o.authorizing.kind)
				require.Equal(t, 1, o.authorizing.reply.id)
				staleGen := o.outAuth.gen

				pause(t, o)
				require.NotNil(t, o.authorizing, "Pause must keep the authorization slot occupied until the reply check returns")
				require.True(t, o.outAuth.stale)
				require.Equal(t, staleGen, o.outAuth.gen)

				pushReply(o, sessionDispatchResult{id: 2, kind: "infer", body: json.RawMessage(`"r2"`)})

				resume(t, o)
				require.NotNil(t, o.authorizing)
				require.Equal(t, outReply, o.authorizing.kind)
				require.Equal(t, 1, o.authorizing.reply.id)
				require.True(t, o.outAuth.stale)
				require.Equal(t, int32(1), auth.postStartCalls.Load())

				// Stale passing pre-pause authorization must NOT commit reply#1 after Resume;
				// it clears the slot and triggers fresh reauthorization of reply#1 ahead of reply#2.
				require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: staleGen}))
				require.Equal(t, reqActive, o.reqStates[1], "stale pre-pause authorization must not commit reply#1")
				require.NotNil(t, o.authorizing)
				require.Equal(t, outReply, o.authorizing.kind)
				require.Equal(t, 1, o.authorizing.reply.id, "reply#1 must keep its completion-order place ahead of reply#2")
				require.False(t, o.outAuth.stale)
				resumeGen := o.outAuth.gen
				require.NotEqual(t, staleGen, resumeGen)
				require.Empty(t, sink.frames(t))

				if revokeOnResume {
					err := o.onOutAuthDone(outAuthDoneOp{gen: resumeGen, err: ErrLease})
					require.ErrorIs(t, err, ErrLease)
					require.Equal(t, reqActive, o.reqStates[1])
					require.Empty(t, sink.frames(t))
					return
				}

				require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: resumeGen}))
				require.Equal(t, reqReplied, o.reqStates[1])
				require.NotNil(t, o.authorizing)
				require.Equal(t, outReply, o.authorizing.kind)
				require.Equal(t, 2, o.authorizing.reply.id)
				require.NoError(t, o.onOutAuthDone(outAuthDoneOp{gen: o.outAuth.gen}))
				require.Equal(t, reqReplied, o.reqStates[2])
				require.Eventually(t, func() bool { return len(sink.frames(t)) == 2 }, time.Second, 5*time.Millisecond)
				frames := sink.frames(t)
				require.Equal(t, []string{"reply:1", "reply:2"}, []string{
					fmt.Sprintf("%s:%d", frames[0].Kind, frames[0].ID),
					fmt.Sprintf("%s:%d", frames[1].Kind, frames[1].ID),
				})
			})
		}
	})
}

// pauseBlockingAuthority blocks one chosen post-start Check call on release
// even if ctx is cancelled (recording cancellation), so end-to-end tests can
// verify that Pause + Resume keeps the authorization slot occupied until the
// underlying Check returns and discards its stale result before reauthorizing.
type pauseBlockingAuthority struct {
	postStartEnabled atomic.Bool
	blockOnCall      int32
	postStartCalls   atomic.Int32
	activeCalls      atomic.Int32
	maxConcurrent    atomic.Int32
	entered          chan struct{}
	enteredOnce      sync.Once
	canceled         chan struct{}
	canceledOnce     sync.Once
	release          chan struct{}
	failAfterFirst   atomic.Bool
	revokeErr        error
}

func newPauseBlockingAuthority(blockOnCall int32) *pauseBlockingAuthority {
	return &pauseBlockingAuthority{
		blockOnCall: blockOnCall,
		entered:     make(chan struct{}),
		canceled:    make(chan struct{}),
		release:     make(chan struct{}),
		revokeErr:   errors.New("revoked during pause"),
	}
}

func (a *pauseBlockingAuthority) Check(ctx context.Context) error {
	if !a.postStartEnabled.Load() {
		return nil
	}
	cur := a.activeCalls.Add(1)
	defer a.activeCalls.Add(-1)
	for {
		prev := a.maxConcurrent.Load()
		if cur <= prev || a.maxConcurrent.CompareAndSwap(prev, cur) {
			break
		}
	}
	n := a.postStartCalls.Add(1)
	if n == a.blockOnCall {
		a.enteredOnce.Do(func() { close(a.entered) })
		go func() {
			<-ctx.Done()
			a.canceledOnce.Do(func() { close(a.canceled) })
		}()
		<-a.release
		return nil
	}
	if a.failAfterFirst.Load() {
		return a.revokeErr
	}
	return nil
}

func (a *pauseBlockingAuthority) CheckLease(context.Context) error { return nil }

// End-to-end verification across a live Session that Pause + Resume before an
// outstanding authorization returns serializes Authority.Check (at most one
// active check even across repeated Pause/Resume), discards the stale result
// when the check returns, and reauthorizes by kind priority (replies, then
// requests, then messages, FIFO within each kind) for request (infer & tool),
// message, and reply emissions.
func TestSessionPauseResumeStaleAuthEndToEnd(t *testing.T) {
	readWire := func(t *testing.T, conn net.Conn, dec *json.Decoder) <-chan Response {
		ch := make(chan Response, 32)
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					close(ch)
					return
				}
				if f.Kind == "heartbeat" {
					_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
					continue
				}
				ch <- f
			}
		}()
		return ch
	}

	shutdownClean := func(t *testing.T, sess *Session, conn net.Conn, wireCh <-chan Response) {
		t.Helper()
		shutDone := make(chan error, 1)
		go func() {
			_, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- err
		}()
		for f := range wireCh {
			if f.Kind == "shutdown" {
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				break
			}
		}
		require.NoError(t, <-shutDone)
	}

	assertSerializedWhileBlocked := func(t *testing.T, sess *Session, auth *pauseBlockingAuthority, wireCh <-chan Response) {
		t.Helper()
		// Repeated Pause/Resume while the underlying Check has not returned
		// must not launch a second concurrent Authority.Check or emit frames.
		for range 3 {
			require.NoError(t, sess.Pause())
			require.NoError(t, sess.Resume())
		}
		select {
		case f, ok := <-wireCh:
			if !ok {
				t.Fatal("session closed while prior Authority.Check was still running")
			}
			t.Fatalf("frame written while prior Authority.Check was still running: %+v", f)
		case <-time.After(40 * time.Millisecond):
		}
		require.Equal(t, int32(1), auth.postStartCalls.Load(), "Resume must keep the authorization slot occupied until the in-flight Check returns")
		require.Equal(t, int32(1), auth.maxConcurrent.Load(), "at most one Authority.Check may run concurrently")
	}

	t.Run("request_infer", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		req1Entered := make(chan struct{})
		req1Finish := make(chan struct{})
		req2Entered := make(chan struct{})
		req2Finish := make(chan struct{}, 1)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if req.RequestID == 1 {
					close(req1Entered)
					<-req1Finish
					return SessionModelResponse{Answer: &Answer{Text: "r1"}}, SessionCallbackError{}
				}
				close(req2Entered)
				<-req2Finish
				return SessionModelResponse{Answer: &Answer{Text: "r2"}}, SessionCallbackError{}
			},
			nil, nil, auth, nil,
		)
		wireCh := readWire(t, conn, dec)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-req1Entered

		// Block pre-pause authorization for infer#2.
		auth.postStartEnabled.Store(true)
		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
		<-auth.entered

		// Pause must cancel infer#2's in-flight authority check context.
		require.NoError(t, sess.Pause())
		select {
		case <-auth.canceled:
		case <-time.After(time.Second):
			t.Fatal("Pause did not cancel outstanding request authorization context")
		}

		// Finish infer#1 while paused so held reply#1 takes priority over infer#2 on Resume.
		close(req1Finish)
		time.Sleep(30 * time.Millisecond)

		// Resume BEFORE releasing the pre-pause check goroutine must stay serialized.
		require.NoError(t, sess.Resume())
		assertSerializedWhileBlocked(t, sess, auth, wireCh)

		// Releasing the stale check discards its result and reauthorizes in S5
		// kind-priority order: held reply#1 writes first, then infer#2 dispatches.
		release()

		first := <-wireCh
		require.Equal(t, "reply", first.Kind)
		require.Equal(t, 1, first.ID)
		<-req2Entered

		req2Finish <- struct{}{}
		second := <-wireCh
		require.Equal(t, "reply", second.Kind)
		require.Equal(t, 2, second.ID)

		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxConcurrent.Load(), "Authority.Check calls must remain serialized")
		require.GreaterOrEqual(t, auth.postStartCalls.Load(), int32(3), "Resume must reauthorize queued request and held reply")
	})

	t.Run("request_tool", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		req2Entered := make(chan struct{})
		req2Finish := make(chan struct{})
		toolEntered := make(chan struct{})
		toolFinish := make(chan struct{}, 1)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if req.RequestID == 1 {
					return SessionModelResponse{
						Calls: []Call{{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
					}, SessionCallbackError{}
				}
				close(req2Entered)
				<-req2Finish
				return SessionModelResponse{Answer: &Answer{Text: "r2"}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				close(toolEntered)
				<-toolFinish
				return ToolResult{Text: "tool-ok"}, SessionCallbackError{}
			},
			nil, auth, nil,
		)
		wireCh := readWire(t, conn, dec)

		// Authorize tool call via infer#1.
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		r1 := <-wireCh
		require.Equal(t, "reply", r1.Kind)
		require.Equal(t, 1, r1.ID)

		// Start infer#2 in flight.
		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
		<-req2Entered

		// Block pre-pause authorization for tool#3.
		auth.postStartEnabled.Store(true)
		send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"k":"v"}}`)
		<-auth.entered

		require.NoError(t, sess.Pause())
		select {
		case <-auth.canceled:
		case <-time.After(time.Second):
			t.Fatal("Pause did not cancel outstanding tool authorization context")
		}

		// Finish infer#2 while paused so held reply#2 takes priority over tool#3 on Resume.
		close(req2Finish)
		time.Sleep(30 * time.Millisecond)

		require.NoError(t, sess.Resume())
		assertSerializedWhileBlocked(t, sess, auth, wireCh)

		release()
		r2 := <-wireCh
		require.Equal(t, "reply", r2.Kind)
		require.Equal(t, 2, r2.ID)
		<-toolEntered

		toolFinish <- struct{}{}
		r3 := <-wireCh
		require.Equal(t, "reply", r3.Kind)
		require.Equal(t, 3, r3.ID)

		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxConcurrent.Load(), "Authority.Check calls must remain serialized")
	})

	t.Run("message", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		req1Entered := make(chan struct{})
		req1Finish := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if req.RequestID == 1 {
					close(req1Entered)
					<-req1Finish
					return SessionModelResponse{Answer: &Answer{Text: "r1"}}, SessionCallbackError{}
				}
				return SessionModelResponse{Answer: &Answer{Text: "r2"}}, SessionCallbackError{}
			},
			nil, nil, auth, nil,
		)
		wireCh := readWire(t, conn, dec)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-req1Entered

		// Block pre-pause authorization for SendMessage.
		auth.postStartEnabled.Store(true)
		msgDone := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m1"}})
			msgDone <- err
		}()
		<-auth.entered

		require.NoError(t, sess.Pause())
		select {
		case <-auth.canceled:
		case <-time.After(time.Second):
			t.Fatal("Pause did not cancel outstanding message authorization context")
		}

		// Finish infer#1 while paused so held reply#1 takes priority over message#1 on Resume.
		close(req1Finish)
		time.Sleep(30 * time.Millisecond)

		require.NoError(t, sess.Resume())
		assertSerializedWhileBlocked(t, sess, auth, wireCh)

		release()
		first, second := <-wireCh, <-wireCh
		require.Equal(t, []string{"reply:1", "message:1"}, []string{
			fmt.Sprintf("%s:%d", first.Kind, first.ID),
			fmt.Sprintf("%s:%d", second.Kind, second.ID),
		}, "held reply#1 must be written ahead of queued message#1 after Pause/Resume")
		require.NoError(t, <-msgDone)

		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxConcurrent.Load(), "Authority.Check calls must remain serialized")
	})

	t.Run("reply_revoked_across_pause", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		req1Entered := make(chan struct{})
		req1Finish := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(req1Entered)
				<-req1Finish
				return SessionModelResponse{Answer: &Answer{Text: "r1"}}, SessionCallbackError{}
			},
			nil, nil, auth, nil,
		)
		wireCh := readWire(t, conn, dec)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-req1Entered

		// Block pre-pause authorization for reply#1.
		auth.postStartEnabled.Store(true)
		close(req1Finish)
		<-auth.entered

		require.NoError(t, sess.Pause())
		select {
		case <-auth.canceled:
		case <-time.After(time.Second):
			t.Fatal("Pause did not cancel outstanding reply authorization context")
		}

		// Revoke authority while paused, then Resume before releasing the stale pre-pause check.
		auth.failAfterFirst.Store(true)
		require.NoError(t, sess.Resume())
		assertSerializedWhileBlocked(t, sess, auth, wireCh)

		release()

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrLease, "Resume must reauthorize held reply and observe revocation")
		require.ErrorIs(t, err, auth.revokeErr)
		require.Equal(t, int32(1), auth.maxConcurrent.Load(), "Authority.Check calls must remain serialized")

		for f := range wireCh {
			if f.Kind == "reply" {
				t.Fatalf("stale pre-pause authorization wrote reply after revocation: %+v", f)
			}
		}
	})

	t.Run("repeated_pause_resume_does_not_accumulate_checks", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		req1Entered := make(chan struct{})
		req1Finish := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if req.RequestID == 1 {
					close(req1Entered)
					<-req1Finish
				}
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, nil,
		)
		wireCh := readWire(t, conn, dec)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-req1Entered

		auth.postStartEnabled.Store(true)
		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
		<-auth.entered

		// Repeatedly pause and resume while the single uncooperative Check is still blocked.
		for range 16 {
			require.NoError(t, sess.Pause())
			require.NoError(t, sess.Resume())
		}
		require.Equal(t, int32(1), auth.postStartCalls.Load(), "repeated Pause/Resume must not spawn additional Authority.Check calls")
		require.Equal(t, int32(1), auth.maxConcurrent.Load(), "Authority.Check concurrency must stay bounded at 1")

		close(req1Finish)
		time.Sleep(25 * time.Millisecond)
		require.Equal(t, int32(1), auth.postStartCalls.Load())
		require.Equal(t, int32(1), auth.maxConcurrent.Load())

		release()

		first, second := <-wireCh, <-wireCh
		require.Equal(t, "reply", first.Kind)
		require.Equal(t, "reply", second.Kind)
		require.ElementsMatch(t, []int{1, 2}, []int{first.ID, second.ID})

		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxConcurrent.Load())
	})

	t.Run("cooperative_custom_cancel_error_across_pause_does_not_fail_session", func(t *testing.T) {
		auth := &cooperativeCancelErrorAuthority{
			entered:   make(chan struct{}),
			cancelErr: errors.New("custom rpc aborted on cancel"),
		}
		req1Entered := make(chan struct{})
		req1Finish := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if req.RequestID == 1 {
					close(req1Entered)
					<-req1Finish
				}
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, nil,
		)
		wireCh := readWire(t, conn, dec)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-req1Entered

		auth.blockNext.Store(true)
		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
		<-auth.entered

		// Pause cancels the cooperative Check which returns a custom non-context error;
		// the stale error must be discarded without failing the session.
		require.NoError(t, sess.Pause())
		close(req1Finish)
		time.Sleep(25 * time.Millisecond)

		require.NoError(t, sess.Resume())
		first, second := <-wireCh, <-wireCh
		require.Equal(t, "reply", first.Kind)
		require.Equal(t, "reply", second.Kind)
		require.ElementsMatch(t, []int{1, 2}, []int{first.ID, second.ID})

		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxConcurrent.Load())
	})

	t.Run("uncooperative_paused_check_still_aborts_on_lease_expiry", func(t *testing.T) {
		auth := newPauseBlockingAuthority(1)
		defer close(auth.release)

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 80 * time.Millisecond
				cfg.Lease = 120 * time.Millisecond
				cfg.Grace = 50 * time.Millisecond
				cfg.LeaseCeiling = 500 * time.Millisecond
			},
		)
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
			}
		}()

		auth.postStartEnabled.Store(true)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-auth.entered

		require.NoError(t, sess.Pause())
		<-auth.canceled

		start := time.Now()
		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrLease)
		require.Less(t, time.Since(start), 400*time.Millisecond, "uncooperative paused Check must still abort promptly on lease expiry")
		require.Equal(t, int32(1), auth.maxConcurrent.Load())
	})
}

type cooperativeCancelErrorAuthority struct {
	blockNext     atomic.Bool
	entered       chan struct{}
	enteredOnce   sync.Once
	cancelErr     error
	activeCalls   atomic.Int32
	maxConcurrent atomic.Int32
}

func (a *cooperativeCancelErrorAuthority) Check(ctx context.Context) error {
	cur := a.activeCalls.Add(1)
	defer a.activeCalls.Add(-1)
	for {
		prev := a.maxConcurrent.Load()
		if cur <= prev || a.maxConcurrent.CompareAndSwap(prev, cur) {
			break
		}
	}
	if a.blockNext.CompareAndSwap(true, false) {
		a.enteredOnce.Do(func() { close(a.entered) })
		<-ctx.Done()
		return a.cancelErr
	}
	return nil
}

func (a *cooperativeCancelErrorAuthority) CheckLease(context.Context) error { return nil }

type blockingBeatRenewAuthority struct {
	blockRenew        atomic.Bool
	entered           chan struct{}
	enteredOnce       sync.Once
	release           chan struct{}
	activeBeat        atomic.Int32
	maxBeatConcurrent atomic.Int32
	checkCnt          atomic.Int32
	checkLeaseCnt     atomic.Int32
	renewCnt          atomic.Int32
}

func (a *blockingBeatRenewAuthority) enterBeat() func() {
	cur := a.activeBeat.Add(1)
	for {
		prev := a.maxBeatConcurrent.Load()
		if cur <= prev || a.maxBeatConcurrent.CompareAndSwap(prev, cur) {
			break
		}
	}
	return func() { a.activeBeat.Add(-1) }
}

func (a *blockingBeatRenewAuthority) Check(context.Context) error {
	a.checkCnt.Add(1)
	return nil
}

func (a *blockingBeatRenewAuthority) CheckLease(context.Context) error {
	defer a.enterBeat()()
	a.checkLeaseCnt.Add(1)
	return nil
}

func (a *blockingBeatRenewAuthority) RenewLease(_ context.Context, dur time.Duration) (time.Time, error) {
	defer a.enterBeat()()
	a.renewCnt.Add(1)
	if a.blockRenew.CompareAndSwap(true, false) {
		a.enteredOnce.Do(func() { close(a.entered) })
		<-a.release
	}
	return time.Now().Add(dur), nil
}

// awaitOpeningRenewal waits until the session has renewed its lease, then starts
// the count of concurrent heartbeat calls afresh. The opening renewal has a lane
// of its own and may run beside a heartbeat, so a test about heartbeats waits
// for it to end.
func awaitOpeningRenewal(t *testing.T, renewals, active, concurrent *atomic.Int32) {
	t.Helper()
	require.Eventually(t, func() bool { return renewals.Load() > 0 && active.Load() == 0 }, 10*time.Second, time.Millisecond)
	concurrent.Store(0)
}

// Heartbeat-lane serialization with independent shutdown progress: tearing down
// while an uncooperative heartbeat RenewLease is still running keeps
// beatPending occupied so Closing heartbeat ticks do not spawn concurrent
// CheckLease calls, while shutdown's Authority.Check proceeds independently and
// a late RenewLease return neither extends the lease nor fails clean shutdown.
func TestSessionTeardownSerializesHeartbeatChecks(t *testing.T) {
	auth := &blockingBeatRenewAuthority{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	released := false
	release := func() {
		if !released {
			released = true
			close(auth.release)
		}
	}
	defer release()

	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil, nil, auth, func(cfg *Config) {
			cfg.Heartbeat = 10 * time.Millisecond
			cfg.Lease = 2 * time.Second
			cfg.Grace = 500 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		},
	)

	wireCh := make(chan Response, 32)
	go func() {
		defer close(wireCh)
		for {
			var f Response
			if err := dec.Decode(&f); err != nil {
				return
			}
			if f.Kind == "heartbeat" {
				_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
				continue
			}
			wireCh <- f
		}
	}()

	// Open the session, then block the next Open RenewLease tick.
	send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
	awaitOpeningRenewal(t, &auth.renewCnt, &auth.activeBeat, &auth.maxBeatConcurrent)
	auth.blockRenew.Store(true)
	<-auth.entered
	checksAtBlock := auth.checkLeaseCnt.Load()

	// Initiate clean Shutdown while RenewLease is still blocked: shutdown's
	// Authority.Check must proceed independently and emit the shutdown frame.
	shutDone := make(chan struct {
		res SessionResult
		err error
	}, 1)
	go func() {
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		shutDone <- struct {
			res SessionResult
			err error
		}{res, err}
	}()

	for f := range wireCh {
		if f.Kind == "shutdown" {
			break
		}
	}

	// Let several Closing heartbeat ticks fire while RenewLease is still blocked:
	// beatPending stays occupied so Closing ticks do not overlap with CheckLease.
	time.Sleep(45 * time.Millisecond)
	require.Equal(t, checksAtBlock, auth.checkLeaseCnt.Load(), "Closing heartbeat ticks must not start concurrent CheckLease while RenewLease is still running")
	require.Equal(t, int32(1), auth.maxBeatConcurrent.Load(), "heartbeat authority checks must stay serialized")

	// Release RenewLease and finish clean shutdown: stale RenewLease must not
	// fail shutdown or record a post-shutdown renewal.
	release()
	time.Sleep(25 * time.Millisecond)
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

	out := <-shutDone
	require.NoError(t, out.err)
	require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
	require.Equal(t, int32(1), auth.maxBeatConcurrent.Load(), "heartbeat authority checks must remain serialized")
}

// laneTrackingAuthority tracks per-lane concurrency for Check (outbox/lifecycle)
// and heartbeat calls (CheckLease/RenewLease) and can block a single chosen
// call uncooperatively (ignoring ctx.Done) until release is closed.
type laneTrackingAuthority struct {
	blockCheck      atomic.Bool
	blockCheckLease atomic.Bool
	blockRenew      atomic.Bool
	blockNthCheck   atomic.Int32 // if >0, block when checkCnt reaches this value

	entered     chan struct{}
	enteredOnce sync.Once
	canceled    chan struct{}
	cancelOnce  sync.Once
	release     chan struct{}

	activeCheck        atomic.Int32
	maxCheckConcurrent atomic.Int32
	activeBeat         atomic.Int32
	maxBeatConcurrent  atomic.Int32
	checkCnt           atomic.Int32
	checkLeaseCnt      atomic.Int32
	renewCnt           atomic.Int32
}

func newLaneTrackingAuthority() *laneTrackingAuthority {
	return &laneTrackingAuthority{
		entered:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
	}
}

func recordMax(active, maxVal *atomic.Int32) func() {
	cur := active.Add(1)
	for {
		prev := maxVal.Load()
		if cur <= prev || maxVal.CompareAndSwap(prev, cur) {
			break
		}
	}
	return func() { active.Add(-1) }
}

func (a *laneTrackingAuthority) blockUncooperative(ctx context.Context) {
	a.enteredOnce.Do(func() { close(a.entered) })
	go func() {
		<-ctx.Done()
		a.cancelOnce.Do(func() { close(a.canceled) })
	}()
	<-a.release
}

func (a *laneTrackingAuthority) Check(ctx context.Context) error {
	defer recordMax(&a.activeCheck, &a.maxCheckConcurrent)()
	n := a.checkCnt.Add(1)
	if a.blockCheck.CompareAndSwap(true, false) || (a.blockNthCheck.Load() > 0 && n == a.blockNthCheck.Load()) {
		a.blockUncooperative(ctx)
	}
	return nil
}

func (a *laneTrackingAuthority) CheckLease(ctx context.Context) error {
	defer recordMax(&a.activeBeat, &a.maxBeatConcurrent)()
	a.checkLeaseCnt.Add(1)
	if a.blockCheckLease.CompareAndSwap(true, false) {
		a.blockUncooperative(ctx)
	}
	return nil
}

func (a *laneTrackingAuthority) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	defer recordMax(&a.activeBeat, &a.maxBeatConcurrent)()
	a.renewCnt.Add(1)
	if a.blockRenew.CompareAndSwap(true, false) {
		a.blockUncooperative(ctx)
	}
	return time.Now().Add(dur), nil
}

// Verifies outbox-only authority serialization (at most one active outbox
// Authority.Check at a time) alongside independent lifecycle progress across
// heartbeats, startup, open renewal, shutdown, and exited checks.
func TestSessionOutboxSerializationAndIndependentLifecycleProgress(t *testing.T) {
	readWire := func(conn net.Conn, dec *json.Decoder) <-chan Response {
		ch := make(chan Response, 32)
		go func() {
			defer close(ch)
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
					continue
				}
				ch <- f
			}
		}()
		return ch
	}

	shutdownClean := func(t *testing.T, sess *Session, conn net.Conn, wireCh <-chan Response) SessionResult {
		t.Helper()
		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		for f := range wireCh {
			if f.Kind == "shutdown" {
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				break
			}
		}
		out := <-shutDone
		require.NoError(t, out.err)
		return out.res
	}

	t.Run("blocked_outbox_check_serializes_outbox_without_starving_heartbeat_renew", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 10 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)
		wireCh := readWire(conn, dec)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		awaitOpeningRenewal(t, &auth.renewCnt, &auth.activeBeat, &auth.maxBeatConcurrent)

		// Block the outbox Authority.Check for infer#1, then enqueue another
		// request and a host message into the outbox.
		auth.blockCheck.Store(true)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-auth.entered
		checksAtBlock := auth.checkCnt.Load()
		renewsAtBlock := auth.renewCnt.Load()

		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
		msgDone := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m1"}})
			msgDone <- err
		}()

		// Heartbeat lease renewals must continue independently while outbox
		// items stay strictly serialized behind the single occupied outbox slot.
		require.Eventually(t, func() bool { return auth.renewCnt.Load() >= renewsAtBlock+2 }, time.Second, 5*time.Millisecond,
			"heartbeat RenewLease must make progress independently of a blocked outbox Check")
		require.Equal(t, checksAtBlock, auth.checkCnt.Load(), "outbox items must stay strictly serialized while an outbox Check is in flight")
		require.Equal(t, int32(1), auth.maxCheckConcurrent.Load(), "at most one outbox Authority.Check may run at a time")

		release()
		got := make([]string, 0, 3)
		for len(got) < 3 {
			f := <-wireCh
			got = append(got, fmt.Sprintf("%s:%d", f.Kind, f.ID))
		}
		require.ElementsMatch(t, []string{"reply:1", "reply:2", "message:1"}, got)
		require.NoError(t, <-msgDone)

		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxCheckConcurrent.Load())
		require.Equal(t, int32(1), auth.maxBeatConcurrent.Load())
	})

	t.Run("blocked_heartbeat_renew_serializes_heartbeats_without_blocking_outbox", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 10 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)
		wireCh := readWire(conn, dec)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		awaitOpeningRenewal(t, &auth.renewCnt, &auth.activeBeat, &auth.maxBeatConcurrent)
		auth.blockRenew.Store(true)
		<-auth.entered
		renewsAtBlock := auth.renewCnt.Load()

		// While heartbeat RenewLease is blocked, outbox requests and messages
		// must continue making independent progress, while heartbeat ticks stay
		// serialized to one in-flight call.
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		msgDone := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m1"}})
			msgDone <- err
		}()

		f1, f2 := <-wireCh, <-wireCh
		require.ElementsMatch(t, []string{"reply:1", "message:1"}, []string{
			fmt.Sprintf("%s:%d", f1.Kind, f1.ID),
			fmt.Sprintf("%s:%d", f2.Kind, f2.ID),
		}, "outbox Check must make progress independently of a blocked heartbeat RenewLease")
		require.NoError(t, <-msgDone)
		time.Sleep(35 * time.Millisecond)
		require.Equal(t, renewsAtBlock, auth.renewCnt.Load(), "heartbeat ticks must stay serialized while RenewLease is blocked")
		require.Equal(t, int32(1), auth.maxBeatConcurrent.Load())
		require.Equal(t, int32(1), auth.maxCheckConcurrent.Load())

		release()
		shutdownClean(t, sess, conn, wireCh)
		require.Equal(t, int32(1), auth.maxBeatConcurrent.Load())
	})

	t.Run("blocked_startup_check_does_not_block_starting_heartbeat", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		// Call #1 is SessionHost.Start's pre-launch Check; call #2 is sessionOwner.run's startAuth Check.
		auth.blockNthCheck.Store(2)
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		peer := make(chan net.Conn, 1)
		digest := "sha256:" + strings.Repeat("a", 64)
		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    10 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        500 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: syntheticStarter{peer},
				Codec:   syntheticSessionCodec{},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			Tool:      noSessionTool,
			Authority: auth,
		}
		startCtx, stopStart := context.WithTimeout(t.Context(), 5*time.Second)
		defer stopStart()
		sess, err := h.Start(startCtx, sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })

		<-auth.entered
		require.Eventually(t, func() bool { return auth.checkLeaseCnt.Load() >= 1 }, time.Second, 5*time.Millisecond,
			"Starting heartbeat CheckLease must progress independently of startup Authority.Check")
		require.Equal(t, int32(1), auth.maxBeatConcurrent.Load())

		release()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, "start", start.Kind)

		wireCh := readWire(conn, dec)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		awaitOpeningRenewal(t, &auth.renewCnt, &auth.activeBeat, &auth.maxBeatConcurrent)
		shutdownClean(t, sess, conn, wireCh)
		require.LessOrEqual(t, auth.maxBeatConcurrent.Load(), int32(1))
	})

	t.Run("blocked_outbox_check_does_not_block_shutdown", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "must-not-run"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 20 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)
		wireCh := readWire(conn, dec)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		time.Sleep(15 * time.Millisecond)

		auth.blockCheck.Store(true)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-auth.entered

		// Shutdown must cancel the invalidated outbox Check and proceed with
		// shutdown's own Authority.Check and clean teardown without waiting for
		// the uncooperative outbox Check to unblock.
		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		<-auth.canceled

		for f := range wireCh {
			if f.Kind == "shutdown" {
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				break
			}
		}
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownForceDrain, out.res.ShutdownReason)
		require.Equal(t, 0, out.res.ModelCalls)
		release()
	})

	t.Run("blocked_open_renew_does_not_block_shutdown", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 10 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)

		hbSeen := make(chan struct{}, 1)
		wireCh := make(chan Response, 32)
		go func() {
			defer close(wireCh)
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					select {
					case hbSeen <- struct{}{}:
					default:
					}
					_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
					continue
				}
				wireCh <- f
			}
		}()

		// Wait for at least one Starting heartbeat so enterOpen triggers openRenew.
		<-hbSeen
		auth.blockRenew.Store(true)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		<-auth.entered

		// Shutdown must cancel openRenew and complete clean shutdown
		// independently without waiting for the blocked openRenew call.
		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownIdle)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		<-auth.canceled

		for f := range wireCh {
			if f.Kind == "shutdown" {
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				break
			}
		}
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownIdle, out.res.ShutdownReason)
		require.Equal(t, 0, out.res.LeaseRenewals, "invalidated openRenew must not record a lease renewal")
		release()
	})

	t.Run("blocked_closing_heartbeat_does_not_block_exited_check", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		released := false
		release := func() {
			if !released {
				released = true
				close(auth.release)
			}
		}
		defer release()

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 10 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)
		wireCh := readWire(conn, dec)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		awaitOpeningRenewal(t, &auth.renewCnt, &auth.activeBeat, &auth.maxBeatConcurrent)

		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		for f := range wireCh {
			if f.Kind == "shutdown" {
				break
			}
		}

		// Block Closing CheckLease, then send exited: exited's Authority.Check
		// must complete clean shutdown independently of the blocked heartbeat.
		auth.blockCheckLease.Store(true)
		<-auth.entered
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
		require.Equal(t, int32(1), auth.maxBeatConcurrent.Load())
		release()
	})

	t.Run("blocked_heartbeat_past_grace_aborts_shutdown_promptly", func(t *testing.T) {
		auth := newLaneTrackingAuthority()
		defer close(auth.release)

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, auth, func(cfg *Config) {
				cfg.Heartbeat = 10 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 60 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)
		_ = readWire(conn, dec)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		awaitOpeningRenewal(t, &auth.renewCnt, &auth.activeBeat, &auth.maxBeatConcurrent)
		auth.blockRenew.Store(true)
		<-auth.entered

		start := time.Now()
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		require.ErrorIs(t, err, ErrTransport)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, time.Since(start), 400*time.Millisecond)
		require.Equal(t, int32(1), auth.maxBeatConcurrent.Load(), "heartbeat ticks must remain serialized")
	})
}

func TestLeaseControllerIndependentCallsAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)

	auth := newLaneTrackingAuthority()
	released := false
	release := func() {
		if !released {
			released = true
			close(auth.release)
		}
	}
	defer release()

	lc := newLeaseController(auth, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	defer lc.stop()

	// An uncooperative checkCancellable must not block an independent
	// renewCancellable call on the same leaseController.
	auth.blockCheck.Store(true)
	checkDone := make(chan struct {
		err     error
		aborted bool
	}, 1)
	checkCancelCtx, stopCheck := context.WithCancelCause(ctx)
	go func() {
		err, aborted := lc.checkCancellable(ctx, checkCancelCtx, false)
		checkDone <- struct {
			err     error
			aborted bool
		}{err, aborted}
	}()
	<-auth.entered

	renewErr, renewAborted := lc.renewCancellable(ctx, ctx)
	require.NoError(t, renewErr, "renewCancellable must proceed independently of an in-flight checkCancellable")
	require.False(t, renewAborted)
	require.Equal(t, int32(1), auth.renewCnt.Load())

	// Cooperative cancellation signals only the targeted check's context while
	// waiting for the uncooperative Authority.Check to return (without aborting
	// the session).
	stopCheck(ErrTeardown)
	<-auth.canceled
	select {
	case res := <-checkDone:
		t.Fatalf("uncooperative checkCancellable returned before release on non-fatal cancelCtx: %+v", res)
	case <-time.After(30 * time.Millisecond):
	}

	release()
	cRes := <-checkDone
	require.NoError(t, cRes.err)
	require.False(t, cRes.aborted)

	// Fatal abortParent cancellation aborts an uncooperative call promptly.
	abortCtx, stopAbort := context.WithCancelCause(t.Context())
	lc2 := newLeaseController(newLaneTrackingAuthority(), 2*time.Second, time.Now().Add(10*time.Second), time.Now(), stopAbort)
	defer lc2.stop()
	auth2 := lc2.host.(*laneTrackingAuthority)
	defer close(auth2.release)
	auth2.blockCheck.Store(true)

	fatalDone := make(chan struct {
		err     error
		aborted bool
	}, 1)
	go func() {
		err, aborted := lc2.checkCancellable(abortCtx, abortCtx, false)
		fatalDone <- struct {
			err     error
			aborted bool
		}{err, aborted}
	}()
	<-auth2.entered
	stopAbort(ErrLease)

	fRes := <-fatalDone
	require.ErrorIs(t, fRes.err, ErrLease)
	require.True(t, fRes.aborted)
}
