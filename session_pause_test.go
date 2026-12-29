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

// TestSessionPauseResumePerRequestTerminalState verifies that each request id
// has one terminal state, fixed by the owner when it chooses the frame to
// write; the first terminal event wins.
func TestSessionPauseResumePerRequestTerminalState(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	defer lc.stop()

	sink := &gatingWriteCloser{}
	o := &sessionOwner{
		ctx:         ctx,
		cancel:      cancel,
		cfg:         Config{Grace: time.Second, Lease: 2 * time.Second},
		limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
		lc:          lc,
		ops:         make(chan sessionOp, 32),
		ownerExited: make(chan struct{}),
		fence:       newCallbackFence(),
		state:       sessionOpen,
		nextReqID:   1,
		reqStates:   map[int]reqState{},
		ledger:      newCallLedger(),
		inFlight:    map[int]*inFlightCall{},
	}
	o.writer = newFrameWriter(sink, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
		o.sendBgOp(writeFailedOp{err: err})
	})
	defer o.writer.close()

	// Admit request 1: starts in reqActive.
	o.admitRequest(1)
	require.Equal(t, reqActive, o.reqStates[1])
	require.Equal(t, 1, o.unansweredRequestCount())

	// First terminal decision (reply) fixes state to reqReplied and queues one reply frame.
	pushReply(o, sessionDispatchResult{
		id:   1,
		kind: "infer",
		body: json.RawMessage(`"first-reply"`),
	})
	authOp1 := (<-o.ops).(outAuthDoneOp)
	require.NoError(t, o.onOutAuthDone(authOp1))
	require.Equal(t, reqReplied, o.reqStates[1])
	require.Equal(t, 0, o.unansweredRequestCount())

	// A competing second terminal event (request_error) for the same request id 1
	// must be ignored: first terminal event wins and no second frame is written.
	pushReply(o, sessionDispatchResult{
		id:            1,
		kind:          "infer",
		requestScoped: true,
		status:        400,
		category:      "request",
		message:       "duplicate",
	})
	authOp2 := (<-o.ops).(outAuthDoneOp)
	require.NoError(t, o.onOutAuthDone(authOp2))
	require.Equal(t, reqReplied, o.reqStates[1])

	// Admit request 2 and settle it as errored; a subsequent reply must not overwrite reqErrored.
	o.admitRequest(2)
	require.Equal(t, 1, o.unansweredRequestCount())
	pushReply(o, sessionDispatchResult{
		id:            2,
		kind:          "infer",
		requestScoped: true,
		status:        400,
		category:      "request",
		message:       "bad request",
	})
	authOp3 := (<-o.ops).(outAuthDoneOp)
	require.NoError(t, o.onOutAuthDone(authOp3))
	require.Equal(t, reqErrored, o.reqStates[2])
	require.Equal(t, 0, o.unansweredRequestCount())

	pushReply(o, sessionDispatchResult{
		id:   2,
		kind: "infer",
		body: json.RawMessage(`"late-reply"`),
	})
	authOp4 := (<-o.ops).(outAuthDoneOp)
	require.NoError(t, o.onOutAuthDone(authOp4))
	require.Equal(t, reqErrored, o.reqStates[2])

	require.Eventually(t, func() bool { return len(sink.frames(t)) >= 2 }, time.Second, 5*time.Millisecond)
	frames := sink.frames(t)
	var id1Count, id2Count int
	for _, f := range frames {
		if f.ID == 1 {
			id1Count++
			require.Equal(t, "reply", f.Kind)
		}
		if f.ID == 2 {
			id2Count++
			require.Equal(t, "request_error", f.Kind)
		}
	}
	require.Equal(t, 1, id1Count, "request 1 must receive exactly one terminal frame")
	require.Equal(t, 1, id2Count, "request 2 must receive exactly one terminal frame")
}

// TestSessionPauseResumePauseHoldsRepliesAndQueuesWork verifies that pause is
// host-only: the session owner stops dispatching, already-dispatched model and
// tool calls run to completion with their replies held, new infer/tool requests
// and host messages queue in arrival order, and Pause is idempotent.
func TestSessionPauseResumePauseHoldsRepliesAndQueuesWork(t *testing.T) {
	model1Entered := make(chan struct{})
	model1Release := make(chan struct{})
	model1Done := make(chan struct{})
	var model1CtxErr atomic.Value

	toolEntered := make(chan struct{})
	toolRelease := make(chan struct{})
	toolDone := make(chan struct{})
	var toolCtxErr atomic.Value

	var dispatchedMu sync.Mutex
	var dispatched []string

	var modelSeq atomic.Int32
	sess, conn, dec := startTestSession(t,
		func(ctx context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			dispatchedMu.Lock()
			dispatched = append(dispatched, fmt.Sprintf("infer:%d", req.RequestID))
			dispatchedMu.Unlock()
			n := modelSeq.Add(1)
			switch n {
			case 1:
				// Authorize a tool call before pause.
				return SessionModelResponse{
					Calls: []Call{{ID: "c-pre", Name: "lookup", Arguments: json.RawMessage(`{"k":"pre"}`)}},
				}, SessionCallbackError{}
			case 2:
				close(model1Entered)
				<-model1Release
				if ctx.Err() != nil {
					model1CtxErr.Store(ctx.Err())
				}
				close(model1Done)
				return SessionModelResponse{Answer: &Answer{Text: "held-model-reply"}}, SessionCallbackError{}
			default:
				return SessionModelResponse{Answer: &Answer{Text: fmt.Sprintf("resumed-model-%d", req.RequestID)}}, SessionCallbackError{}
			}
		},
		func(ctx context.Context, call Call) (ToolResult, SessionCallbackError) {
			dispatchedMu.Lock()
			dispatched = append(dispatched, "tool:"+call.ID)
			dispatchedMu.Unlock()
			close(toolEntered)
			<-toolRelease
			if ctx.Err() != nil {
				toolCtxErr.Store(ctx.Err())
			}
			close(toolDone)
			return ToolResult{Text: "held-tool-reply"}, SessionCallbackError{}
		},
		nil,
		&grant{},
		nil,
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

	// Request 1: authorize tool call "c-pre".
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"step":1}}`)
	r1 := <-wireCh
	require.Equal(t, "reply", r1.Kind)
	require.Equal(t, 1, r1.ID)

	// Start in-flight model call (id=2) and tool call (id=3) before Pause().
	send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"step":2}}`)
	send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"k":"pre"}}`)
	<-model1Entered
	<-toolEntered

	// Pause is idempotent.
	require.NoError(t, sess.Pause())
	require.NoError(t, sess.Pause())

	// Release already-dispatched callbacks: both must run to completion with uncanceled contexts.
	close(model1Release)
	close(toolRelease)
	<-model1Done
	<-toolDone
	require.Nil(t, model1CtxErr.Load(), "Pause must not cancel already-dispatched Model callback")
	require.Nil(t, toolCtxErr.Load(), "Pause must not cancel already-dispatched Tool callback")
	// Synchronize with owner loop so both completed replies enter the outbox
	// ahead of the new request and messages that arrive next.
	time.Sleep(15 * time.Millisecond)
	require.NoError(t, sess.Pause())

	// Send new infer request (id=4) and two SendMessage messages while paused.
	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"step":4}}`)
	msg1Done := make(chan msgReply, 1)
	msg2Done := make(chan msgReply, 1)
	go func() {
		id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"queued-msg-1"}})
		msg1Done <- msgReply{id: id, err: err}
	}()
	// Wait briefly to guarantee arrival order between msg1 and msg2.
	time.Sleep(15 * time.Millisecond)
	go func() {
		id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"queued-msg-2"}})
		msg2Done <- msgReply{id: id, err: err}
	}()

	// While paused, NO reply, request_error, or message frame may be written, and id=4 must not be dispatched.
	select {
	case f := <-wireCh:
		t.Fatalf("unexpected frame written while paused: %+v", f)
	case <-time.After(80 * time.Millisecond):
	}
	dispatchedMu.Lock()
	require.NotContains(t, dispatched, "infer:4", "queued infer must not be dispatched while paused")
	dispatchedMu.Unlock()

	// Resume releases held replies, dispatches id=4, and delivers queued messages.
	require.NoError(t, sess.Resume())

	seen := make([]Response, 0, 5)
	for len(seen) < 5 {
		seen = append(seen, <-wireCh)
	}
	// Held replies for 2 and 3 arrive before queued messages 1 and 2.
	require.Equal(t, "reply", seen[0].Kind)
	require.Equal(t, "reply", seen[1].Kind)
	require.ElementsMatch(t, []int{2, 3}, []int{seen[0].ID, seen[1].ID})

	// Clean up.
	m1 := <-msg1Done
	m2 := <-msg2Done
	require.NoError(t, m1.err)
	require.NoError(t, m2.err)
	require.Equal(t, 1, m1.id)
	require.Equal(t, 2, m2.id)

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

// pacedAuthority grants everything. Once paced, the check of each of the two
// emissions after the first waits until a reply has reached the peer.
type pacedAuthority struct {
	grant
	paced   atomic.Bool
	checks  atomic.Int32
	replies <-chan int
}

func (a *pacedAuthority) Check(ctx context.Context) error {
	if a.paced.Load() {
		if n := a.checks.Add(1); n == 2 || n == 3 {
			select {
			case <-a.replies:
			case <-time.After(5 * time.Second):
			}
		}
	}
	return a.grant.Check(ctx)
}

// TestSessionPauseResumeOrderAndIdempotence verifies S5 resume
// kind priority (replies, then requests, then messages, then OnIdle), FIFO
// within each kind, plus Resume idempotence and no-op when not paused.
func TestSessionPauseResumeOrderAndIdempotence(t *testing.T) {
	model1Entered := make(chan struct{})
	model1Release := make(chan struct{})
	model2Entered := make(chan struct{})
	model2Release := make(chan struct{})

	var eventsMu sync.Mutex
	var events []string
	record := func(e string) {
		eventsMu.Lock()
		events = append(events, e)
		eventsMu.Unlock()
	}

	// The hook runs on the session owner as it dispatches. The callbacks
	// themselves run at the same time as each other, in no fixed order.
	hooks := &sessionOwnerHooks{onCallbackDispatch: func(kind string, id int) {
		record(fmt.Sprintf("dispatch:%s:%d", kind, id))
	}}
	claimed := make(chan string, 1)
	// The owner authorizes one queued emission at a time, in the order it
	// takes them. After Resume, each authorization waits for the reply before
	// it to reach the peer, so the recorded order is the owner's order and not
	// that of the goroutines between the owner and this test.
	wireReplies := make(chan int, 4)
	authority := &pacedAuthority{replies: wireReplies}
	sess, conn, dec := startTestSessionWithHooks(t,
		func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			switch req.RequestID {
			case 1:
				close(model1Entered)
				<-model1Release
				// Authorize a tool call that queued request id=3 will claim after Resume writes held reply 1.
				return SessionModelResponse{
					Calls: []Call{{ID: "t-from-held-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"from-1"}`)}},
				}, SessionCallbackError{}
			case 2:
				close(model2Entered)
				<-model2Release
				return SessionModelResponse{Answer: &Answer{Text: "held-2"}}, SessionCallbackError{}
			default:
				return SessionModelResponse{Answer: &Answer{Text: fmt.Sprintf("reply-%d", req.RequestID)}}, SessionCallbackError{}
			}
		},
		func(_ context.Context, call Call) (ToolResult, SessionCallbackError) {
			claimed <- call.ID
			return ToolResult{Text: "tool-ok"}, SessionCallbackError{}
		},
		nil,
		authority,
		nil,
		hooks,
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
			record(fmt.Sprintf("wire:%s:%d", f.Kind, f.ID))
			if f.Kind == "reply" {
				wireReplies <- f.ID
			}
			wireCh <- f
		}
	}()

	// Open session; Resume when not paused is an idempotent no-op.
	send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
	require.NoError(t, sess.Resume())
	require.NoError(t, sess.Resume())

	// Start two concurrent model calls (id=1, id=2) before Pause().
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
	send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
	<-model1Entered
	<-model2Entered

	require.NoError(t, sess.Pause())

	// Complete id=1 then id=2 in deterministic order while paused.
	close(model1Release)
	time.Sleep(20 * time.Millisecond)
	close(model2Release)
	time.Sleep(20 * time.Millisecond)

	// Queue two requests while paused: id=3 (tool authorized by held reply 1) then id=4 (infer).
	send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"k":"from-1"}}`)
	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"n":4}}`)
	time.Sleep(20 * time.Millisecond)

	// Queue two messages while paused: m1 then m2.
	m1Ch := make(chan msgReply, 1)
	m2Ch := make(chan msgReply, 1)
	go func() {
		id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m1"}})
		m1Ch <- msgReply{id: id, err: err}
	}()
	time.Sleep(15 * time.Millisecond)
	go func() {
		id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m2"}})
		m2Ch <- msgReply{id: id, err: err}
	}()
	time.Sleep(20 * time.Millisecond)

	// Resume (idempotent) drains queued emissions by kind priority (replies,
	// then requests, then messages), FIFO within each kind:
	// reply#1, reply#2, tool#3, infer#4, m1, m2.
	authority.paced.Store(true)
	require.NoError(t, sess.Resume())
	require.NoError(t, sess.Resume())

	// Collect all 6 wire frames: 2 held replies + 2 queued request replies + 2 messages.
	got := make([]Response, 0, 6)
	for len(got) < 6 {
		got = append(got, <-wireCh)
	}
	// First two wire frames MUST be held replies 1 then 2 (in completion order).
	require.Equal(t, "reply", got[0].Kind)
	require.Equal(t, 1, got[0].ID)
	require.Equal(t, "reply", got[1].Kind)
	require.Equal(t, 2, got[1].ID)

	// Both queued messages must arrive in order (1 then 2), after queued requests are dispatched.
	m1 := <-m1Ch
	m2 := <-m2Ch
	require.NoError(t, m1.err)
	require.NoError(t, m2.err)
	require.Equal(t, 1, m1.id)
	require.Equal(t, 2, m2.id)

	eventsMu.Lock()
	evCopy := append([]string(nil), events...)
	eventsMu.Unlock()

	idxOf := func(target string) int {
		for i, e := range evCopy {
			if e == target {
				return i
			}
		}
		return -1
	}
	require.Equal(t, "t-from-held-1", <-claimed, "the queued tool claims the call held reply 1 authorized")
	w1 := idxOf("wire:reply:1")
	w2 := idxOf("wire:reply:2")
	d3 := idxOf("dispatch:tool:3")
	d4 := idxOf("dispatch:model:4")
	wm1 := idxOf("wire:message:1")
	wm2 := idxOf("wire:message:2")
	require.GreaterOrEqual(t, w1, 0, "events=%v", evCopy)
	require.Greater(t, w2, w1, "held replies must be written in completion order; events=%v", evCopy)
	require.Greater(t, d3, w2, "queued tool must dispatch after held replies are written; events=%v", evCopy)
	require.Greater(t, d4, d3, "queued requests must dispatch in arrival order; events=%v", evCopy)
	require.Greater(t, wm1, d4, "queued messages must deliver after queued requests are dispatched; events=%v", evCopy)
	require.Greater(t, wm2, wm1, "queued messages must deliver in arrival order; events=%v", evCopy)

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

	// Interleaved arrival order: message#1 arrives before tool#2 (authorized by
	// held reply#1), which arrives before held reply#1, which arrives before
	// message#2. Resume must enforce kind priority (reply -> request -> message,
	// FIFO within each kind): reply#1 commits first (authorizing tool#2), then
	// tool#2 dispatches, then message#1 and message#2 deliver in FIFO order.
	t.Run("interleaved_messages_and_request_yield_to_kind_priority", func(t *testing.T) {
		m1Entered := make(chan struct{})
		m1Release := make(chan struct{})
		tool2Entered := make(chan struct{})
		tool2Release := make(chan struct{})
		sess2, conn2, dec2 := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(m1Entered)
				<-m1Release
				return SessionModelResponse{
					Calls: []Call{{ID: "t-from-held-interleaved", Name: "lookup", Arguments: json.RawMessage(`{"k":"interleaved"}`)}},
				}, SessionCallbackError{}
			},
			func(_ context.Context, call Call) (ToolResult, SessionCallbackError) {
				require.Equal(t, "t-from-held-interleaved", call.ID)
				close(tool2Entered)
				<-tool2Release
				return ToolResult{Text: "tool-2-ok"}, SessionCallbackError{}
			},
			nil, &grant{}, nil,
		)
		wire2 := make(chan Response, 16)
		go func() {
			defer close(wire2)
			for {
				var f Response
				if err := dec2.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					send(t, conn2, fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
					continue
				}
				wire2 <- f
			}
		}()

		send(t, conn2, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-m1Entered
		require.NoError(t, sess2.Pause())

		// 1. Message 1 arrives FIRST while paused.
		msg1Res := make(chan msgReply, 1)
		go func() {
			id, err := sess2.SendMessage(t.Context(), Message{Parts: []string{"first"}})
			msg1Res <- msgReply{id: id, err: err}
		}()
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, sess2.Pause())

		// 2. Tool request 2 arrives SECOND while paused (depends on held reply#1's G3 authorization).
		send(t, conn2, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"interleaved"}}`)
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, sess2.Pause())

		// 3. Held reply 1 arrives THIRD while paused.
		close(m1Release)
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, sess2.Pause())

		// 4. Message 2 arrives FOURTH while paused.
		msg2Res := make(chan msgReply, 1)
		go func() {
			id, err := sess2.SendMessage(t.Context(), Message{Parts: []string{"fourth"}})
			msg2Res <- msgReply{id: id, err: err}
		}()
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, sess2.Pause())

		require.NoError(t, sess2.Resume())

		f1, f2, f3 := <-wire2, <-wire2, <-wire2
		select {
		case <-tool2Entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("queued tool#2 did not dispatch after held reply#1; first frames=%v", []string{
				fmt.Sprintf("%s:%d", f1.Kind, f1.ID),
				fmt.Sprintf("%s:%d", f2.Kind, f2.ID),
				fmt.Sprintf("%s:%d", f3.Kind, f3.ID),
			})
		}
		close(tool2Release)
		f4 := <-wire2
		require.Equal(t, []string{"reply:1", "message:1", "message:2", "reply:2"}, []string{
			fmt.Sprintf("%s:%d", f1.Kind, f1.ID),
			fmt.Sprintf("%s:%d", f2.Kind, f2.ID),
			fmt.Sprintf("%s:%d", f3.Kind, f3.ID),
			fmt.Sprintf("%s:%d", f4.Kind, f4.ID),
		}, "Resume must write held reply#1 ahead of queued tool#2 and messages, preserving FIFO order within messages")
		require.NoError(t, (<-msg1Res).err)
		require.NoError(t, (<-msg2Res).err)

		shut2 := make(chan error, 1)
		go func() {
			_, err := sess2.Shutdown(t.Context(), ShutdownCompleted)
			shut2 <- err
		}()
		for f := range wire2 {
			if f.Kind == "shutdown" {
				send(t, conn2, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				break
			}
		}
		require.NoError(t, <-shut2)
	})
}

// TestSessionPauseResumeNoDropsOrRefusals verifies that nothing is dropped or
// refused by pause or resume: every admitted request id gets exactly one reply
// or request_error, and every accepted message is delivered exactly once.
func TestSessionPauseResumeNoDropsOrRefusals(t *testing.T) {
	sess, conn, dec := startTestSession(t,
		func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			if req.RequestID%3 == 0 {
				return SessionModelResponse{}, SessionCallbackError{
					Independent:   ErrRequest,
					RequestScoped: true,
					Status:        400,
					Category:      "request",
					PublicMessage: "scoped-err",
				}
			}
			return SessionModelResponse{Answer: &Answer{Text: fmt.Sprintf("ok-%d", req.RequestID)}}, SessionCallbackError{}
		},
		nil,
		nil,
		&grant{},
		func(cfg *Config) {
			cfg.Limits.MaxConcurrency = 16
		},
	)

	var wireMu sync.Mutex
	reqFrames := map[int][]string{}
	msgFrames := map[int]int{}
	shutCh := make(chan struct{}, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			var f Response
			if err := dec.Decode(&f); err != nil {
				return
			}
			switch f.Kind {
			case "heartbeat":
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
			case "reply", "request_error":
				wireMu.Lock()
				reqFrames[f.ID] = append(reqFrames[f.ID], f.Kind)
				wireMu.Unlock()
			case "message":
				wireMu.Lock()
				msgFrames[f.ID]++
				wireMu.Unlock()
			case "shutdown":
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				select {
				case shutCh <- struct{}{}:
				default:
				}
				return
			}
		}
	}()

	const totalReqs = 9
	const totalMsgs = 6
	var msgWG sync.WaitGroup
	var ackMu sync.Mutex
	ackedMsgs := map[int]int{}

	// Pause and resume repeatedly while requests and messages stream in.
	require.NoError(t, sess.Pause())
	for id := 1; id <= 3; id++ {
		send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":%d}}`, id, id))
	}
	for m := 1; m <= 3; m++ {
		msgWG.Add(1)
		go func(idx int) {
			defer msgWG.Done()
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{fmt.Sprintf("msg-%d", idx)}})
			require.NoError(t, err)
			ackMu.Lock()
			ackedMsgs[id]++
			ackMu.Unlock()
		}(m)
	}
	time.Sleep(25 * time.Millisecond)
	require.NoError(t, sess.Resume())
	require.NoError(t, sess.Pause())
	for id := 4; id <= totalReqs; id++ {
		send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":%d}}`, id, id))
	}
	for m := 4; m <= totalMsgs; m++ {
		msgWG.Add(1)
		go func(idx int) {
			defer msgWG.Done()
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{fmt.Sprintf("msg-%d", idx)}})
			require.NoError(t, err)
			ackMu.Lock()
			ackedMsgs[id]++
			ackMu.Unlock()
		}(m)
	}
	time.Sleep(25 * time.Millisecond)
	require.NoError(t, sess.Resume())

	msgWG.Wait()
	require.Eventually(t, func() bool {
		wireMu.Lock()
		defer wireMu.Unlock()
		return len(reqFrames) == totalReqs && len(msgFrames) == totalMsgs
	}, 2*time.Second, 5*time.Millisecond)

	res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
	require.NoError(t, err)
	<-readerDone

	wireMu.Lock()
	defer wireMu.Unlock()
	for id := 1; id <= totalReqs; id++ {
		wantKind := "reply"
		if id%3 == 0 {
			wantKind = "request_error"
		}
		require.Equal(t, []string{wantKind}, reqFrames[id], "request %d must get exactly one %s", id, wantKind)
	}
	require.Equal(t, totalMsgs, res.MessagesSent)
	for id := 1; id <= totalMsgs; id++ {
		require.Equal(t, 1, msgFrames[id], "message %d must be delivered on wire exactly once", id)
		require.Equal(t, 1, ackedMsgs[id], "message %d must be acknowledged exactly once", id)
	}
}

type pauseCountingRenewer struct {
	grant
	renewals atomic.Int32
}

func (r *pauseCountingRenewer) RenewLease(ctx context.Context, d time.Duration) (time.Time, error) {
	if err := r.CheckLease(ctx); err != nil {
		return time.Time{}, err
	}
	r.renewals.Add(1)
	return time.Now().Add(d), nil
}

// TestSessionPauseResumeLifecycleServicedWhilePaused verifies that heartbeats,
// deadlines and runner frames keep being serviced while paused via the bounded
// op loop.
func TestSessionPauseResumeLifecycleServicedWhilePaused(t *testing.T) {
	renewer := &pauseCountingRenewer{}
	idles := make(chan IdleEvent, 8)
	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil,
		func(ev IdleEvent) { idles <- ev },
		renewer,
		func(cfg *Config) {
			cfg.Heartbeat = 20 * time.Millisecond
			cfg.Lease = 200 * time.Millisecond
			cfg.Grace = 100 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		},
	)

	var hbCount atomic.Int32
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			var f Response
			if err := dec.Decode(&f); err != nil {
				return
			}
			switch f.Kind {
			case "heartbeat":
				hbCount.Add(1)
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
			case "shutdown":
				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				return
			}
		}
	}()

	// Open session and pause.
	send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
	require.Equal(t, TurnReady, (<-idles).Status)
	require.NoError(t, sess.Pause())

	// Even under continuous idempotent Pause() ops while paused, heartbeats,
	// lease renewals, egress frames, and turn_idle frames keep being serviced.
	stopOps := make(chan struct{})
	opsDone := make(chan struct{})
	go func() {
		defer close(opsDone)
		for {
			select {
			case <-stopOps:
				return
			default:
				_ = sess.Pause()
			}
		}
	}()

	beforeHB := hbCount.Load()
	send(t, conn, `{"kind":"egress","count":3}`)
	send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)

	require.Eventually(t, func() bool {
		return hbCount.Load() >= beforeHB+3 && renewer.renewals.Load() >= 2
	}, time.Second, 10*time.Millisecond, "heartbeats and lease renewals must continue while paused")

	// turn_idle frames are serviced and queued by the owner while paused,
	// without dispatching OnIdle until Resume.
	select {
	case ev := <-idles:
		t.Fatalf("OnIdle must not dispatch while paused: %+v", ev)
	case <-time.After(30 * time.Millisecond):
	}

	close(stopOps)
	<-opsDone

	require.NoError(t, sess.Resume())
	select {
	case ev := <-idles:
		require.Equal(t, TurnCompleted, ev.Status)
	case <-time.After(time.Second):
		t.Fatal("queued turn_idle notification did not drain on Resume")
	}

	res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
	require.NoError(t, err)
	<-readerDone
	require.Equal(t, uint64(3), res.Egress, "egress frame must be accounted while paused")
}

// TestSessionPauseResumeMaxPauseCleanShutdownAndTerminate verifies that a pause
// longer than the configurable maximum (default 30 minutes) ends the session
// cleanly with shutdown, and that Terminate performs a clean shutdown
// abandoning all in-flight work with nothing resumable.
func TestSessionPauseResumeMaxPauseCleanShutdownAndTerminate(t *testing.T) {
	require.Equal(t, 30*time.Minute, DefaultMaxPause)

	t.Run("pause_exceeding_max_pause_ends_cleanly_with_shutdown", func(t *testing.T) {
		modelEntered := make(chan struct{})
		modelCanceled := make(chan error, 1)
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(modelEntered)
				<-ctx.Done()
				modelCanceled <- context.Cause(ctx)
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil,
			nil,
			&grant{},
			func(cfg *Config) {
				cfg.MaxPause = 60 * time.Millisecond
			},
		)

		shutReceived := make(chan Response, 1)
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
					continue
				}
				if f.Kind == "shutdown" {
					shutReceived <- f
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-modelEntered

		require.NoError(t, sess.Pause())
		// Idempotent re-pause must NOT reset the max-pause timer.
		time.Sleep(35 * time.Millisecond)
		require.NoError(t, sess.Pause())

		select {
		case f := <-shutReceived:
			require.Equal(t, string(ShutdownIdle), f.Reason)
		case <-time.After(time.Second):
			t.Fatal("pause exceeding MaxPause did not send shutdown")
		}
		require.ErrorIs(t, <-modelCanceled, ErrTeardown)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownIdle, res.ShutdownReason)
		require.ErrorIs(t, sess.Resume(), ErrSessionClosed)
	})

	t.Run("terminate_shuts_down_cleanly_abandoning_in_flight_and_paused_work", func(t *testing.T) {
		modelEntered := make(chan struct{})
		modelCanceled := make(chan error, 1)
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(modelEntered)
				<-ctx.Done()
				modelCanceled <- context.Cause(ctx)
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil,
			nil,
			&grant{},
			nil,
		)

		shutReceived := make(chan Response, 1)
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
					continue
				}
				if f.Kind == "shutdown" {
					shutReceived <- f
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		<-modelEntered
		require.NoError(t, sess.Pause())

		msgErrCh := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"abandoned"}})
			msgErrCh <- err
		}()
		time.Sleep(15 * time.Millisecond)

		res, err := sess.Terminate(t.Context())
		require.NoError(t, err)
		require.Equal(t, ShutdownNoLongerNeeded, res.ShutdownReason)
		require.ErrorIs(t, <-modelCanceled, ErrTeardown)
		require.ErrorIs(t, <-msgErrCh, ErrSessionClosed)
		require.Equal(t, string(ShutdownNoLongerNeeded), (<-shutReceived).Reason)
		require.ErrorIs(t, sess.Pause(), ErrSessionClosed)
		require.ErrorIs(t, sess.Resume(), ErrSessionClosed)
	})
}

// TestSessionPauseResumeStartCarriesCLIRequestTimeoutAboveMaxPause verifies
// that the host start frame sets each profile's CLI request timeout above the
// maximum pause, so a held call is never retried by the CLI.
func TestSessionPauseResumeStartCarriesCLIRequestTimeoutAboveMaxPause(t *testing.T) {
	for _, tc := range []struct {
		name     string
		maxPause time.Duration
		wantMin  time.Duration
	}{
		{"default_30m", 0, DefaultMaxPause},
		{"custom_45m", 45 * time.Minute, 45 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := make(chan net.Conn, 1)
			digest := "sha256:" + strings.Repeat("a", 64)
			h := SessionHost{
				Profile: Profile{
					ID:      "synthetic",
					Policy:  digest,
					Runtime: runcForTest,
					Codec:   syntheticSessionCodec{},
					Starter: syntheticStarter{peer},
					Config: Config{
						Image:     digest,
						Heartbeat: 100 * time.Millisecond,
						Lease:     time.Second,
						Grace:     200 * time.Millisecond,
						MaxPause:  tc.maxPause,
					},
				},
				Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
				},
				Authority: &grant{},
			}
			sess, err := h.Start(t.Context(), SessionInput{
				Instructions:  "Test",
				Model:         "synth",
				AllowedModels: []string{"synth"},
				MaxTokens:     100,
			})
			require.NoError(t, err)
			conn := <-peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))
			require.NotNil(t, start.Session)
			require.Greater(t, start.Session.RequestTimeoutMillis, tc.wantMin.Milliseconds(),
				"SessionStart.RequestTimeoutMillis must be strictly above MaxPause")

			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
			go func() {
				for {
					var f Response
					if err := dec.Decode(&f); err != nil {
						return
					}
					if f.Kind == "shutdown" {
						send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
						return
					}
				}
			}()
			_, err = sess.Terminate(t.Context())
			require.NoError(t, err)
		})
	}
}

// TestSessionPauseResumeNoCancelOrCancelledFrames verifies that there is no
// cancel frame and the runner never interrupts the CLI.
func TestSessionPauseResumeNoCancelOrCancelledFrames(t *testing.T) {
	// Host-to-runner cancel frame is rejected by DecodeResponseWithLimit.
	_, err := DecodeResponse([]byte(`{"kind":"cancel","id":1}`))
	require.ErrorIs(t, err, ErrFrame)

	// Runner-to-host cancelled frame is rejected by Event.validEnvelope and ends session with ErrFrame.
	rawCancelled := []byte(`{"kind":"cancelled","id":1,"last_message_id":0,"active":0}`)
	var ev Event
	require.NoError(t, StrictDecode(rawCancelled, &ev))
	require.False(t, ev.validEnvelope(rawCancelled), "cancelled event must not be valid on the wire")

	sess, conn, _ := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil, nil, &grant{}, nil,
	)
	send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
	send(t, conn, string(rawCancelled))
	_, waitErr := sess.Wait()
	require.ErrorIs(t, waitErr, ErrFrame)
}

// TestSessionExpiredPauseAndLivenessDeadlinesCannotBeDiscarded verifies that
// once an absolute pause or liveness deadline has passed, a concurrent Resume,
// Pause, SendMessage, or runner frame cannot win against the expired timer and
// discard mandatory shutdown or liveness termination.
func TestSessionExpiredPauseAndLivenessDeadlinesCannotBeDiscarded(t *testing.T) {
	newUnitOwner := func(t *testing.T, lease, maxPause time.Duration) (*sessionOwner, *gatingWriteCloser, context.CancelCauseFunc) {
		t.Helper()
		ctx, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(ErrTeardown) })
		lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
		t.Cleanup(lc.stop)
		sink := &gatingWriteCloser{}
		o := &sessionOwner{
			ctx:                ctx,
			cancel:             cancel,
			cfg:                Config{Grace: time.Second, Lease: lease, MaxPause: maxPause},
			limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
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
			o.stopPauseTimer()
			o.stopLiveness()
			o.stopGrace()
			o.writer.close()
		})
		return o, sink, cancel
	}

	t.Run("resume_cannot_win_after_pause_timer_expired", func(t *testing.T) {
		o, _, _ := newUnitOwner(t, 2*time.Second, 15*time.Millisecond)
		pauseReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply})
		require.NoError(t, <-pauseReply)
		require.True(t, o.paused)

		// Wait until after the absolute pause deadline has elapsed, without
		// letting the run loop drain pauseTimer.C first.
		time.Sleep(35 * time.Millisecond)

		resumeReply := make(chan error, 1)
		o.onResume(resumeOp{reply: resumeReply})
		require.ErrorIs(t, <-resumeReply, ErrSessionClosed)
		require.True(t, o.shutdownAccepted(), "expired pause must trigger mandatory shutdown")
		require.Equal(t, ShutdownIdle, o.shutdownReason)
		require.Equal(t, sessionClosing, o.state)
		require.False(t, o.paused)
	})

	t.Run("idempotent_pause_cannot_ignore_expired_pause_deadline", func(t *testing.T) {
		o, _, _ := newUnitOwner(t, 2*time.Second, 15*time.Millisecond)
		pauseReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply})
		require.NoError(t, <-pauseReply)

		time.Sleep(35 * time.Millisecond)

		pauseReply2 := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply2})
		require.ErrorIs(t, <-pauseReply2, ErrSessionClosed)
		require.True(t, o.shutdownAccepted())
		require.Equal(t, ShutdownIdle, o.shutdownReason)
		require.Equal(t, sessionClosing, o.state)
	})

	t.Run("send_message_cannot_queue_after_pause_deadline_expired", func(t *testing.T) {
		o, _, _ := newUnitOwner(t, 2*time.Second, 15*time.Millisecond)
		pauseReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply})
		require.NoError(t, <-pauseReply)

		time.Sleep(35 * time.Millisecond)

		entry := &pendingMessage{msg: Message{Parts: []string{"late"}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{ctx: t.Context(), entry: entry})
		select {
		case r := <-entry.reply:
			require.ErrorIs(t, r.err, ErrSessionClosed)
		default:
			t.Fatal("SendMessage queued onto an already-expired pause instead of failing with ErrSessionClosed")
		}
		require.True(t, o.shutdownAccepted())
		require.Equal(t, ShutdownIdle, o.shutdownReason)
		require.Equal(t, sessionClosing, o.state)
	})

	t.Run("run_loop_select_race_resume_cannot_beat_expired_pause", func(t *testing.T) {
		for iter := 0; iter < 30; iter++ {
			o, sink, cancel := newUnitOwner(t, 2*time.Second, 10*time.Millisecond)
			framesCh := make(chan sessionFrame, 4)
			readDoneCh := make(chan error, 1)
			o.frames = framesCh
			o.readDone = readDoneCh
			o.start = Start{Kind: "start"}

			// Pause before entering run, let the pause deadline expire, and
			// queue a concurrent Resume op in o.ops so both pauseC and o.ops
			// are ready simultaneously.
			pReply := make(chan error, 1)
			o.onPause(pauseOp{reply: pReply})
			require.NoError(t, <-pReply)
			time.Sleep(25 * time.Millisecond)

			rReply := make(chan error, 1)
			o.ops <- resumeOp{reply: rReply}

			runErr := make(chan error, 1)
			go func() { runErr <- o.run(nil) }()

			err := <-rReply
			require.ErrorIs(t, err, ErrSessionClosed, "iter %d: Resume won against expired pause timer", iter)

			// Wait for the shutdown frame to be written, then cleanly finish.
			require.Eventually(t, func() bool {
				for _, f := range sink.frames(t) {
					if f.Kind == "shutdown" && f.Reason == string(ShutdownIdle) {
						return true
					}
				}
				return false
			}, time.Second, 5*time.Millisecond, "iter %d: mandatory idle shutdown frame not written", iter)
			cancel(ErrTeardown)
			<-runErr
		}
	})

	t.Run("ack_frame_cannot_reset_already_expired_liveness_timer", func(t *testing.T) {
		o, _, _ := newUnitOwner(t, 15*time.Millisecond, DefaultMaxPause)
		frames := make(chan sessionFrame, 1)
		o.frames = frames
		o.heartbeatsSent = 1
		o.armLiveness()

		time.Sleep(35 * time.Millisecond)
		frames <- sessionFrame{event: Event{Kind: "ack", ID: 1}, size: 24}
		done, err := o.pollLifecycle(nil)
		require.True(t, done, "already-expired liveness timer must fire before receiving ack frame")
		require.ErrorIs(t, err, ErrLease)
	})

	t.Run("resume_rejected_when_absolute_pause_deadline_elapsed_before_timer_fires", func(t *testing.T) {
		o, _, _ := newUnitOwner(t, 2*time.Second, time.Hour)
		cur := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		o.nowFn = func() time.Time { return cur }

		pauseReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply})
		require.NoError(t, <-pauseReply)
		require.True(t, o.paused)
		require.Equal(t, cur.Add(time.Hour), o.pauseDeadline)

		// Advance clock exactly to the absolute pause deadline while the
		// real 1h pauseTimer has not fired on pauseTimer.C yet.
		cur = cur.Add(time.Hour)

		resumeReply := make(chan error, 1)
		o.onResume(resumeOp{reply: resumeReply})
		require.ErrorIs(t, <-resumeReply, ErrSessionClosed)
		require.True(t, o.shutdownAccepted())
		require.Equal(t, ShutdownIdle, o.shutdownReason)
		require.Equal(t, sessionClosing, o.state)
		require.False(t, o.paused)
		require.Nil(t, o.pauseTimer)
		require.True(t, o.pauseDeadline.IsZero())
	})

	t.Run("frames_rejected_when_absolute_liveness_deadline_elapsed_before_timer_fires", func(t *testing.T) {
		o, _, _ := newUnitOwner(t, time.Hour, DefaultMaxPause)
		cur := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		o.nowFn = func() time.Time { return cur }
		o.state = sessionStarting
		frames := make(chan sessionFrame, 1)
		o.frames = frames
		o.armLiveness()

		cur = cur.Add(time.Hour)
		zero := 0
		frames <- sessionFrame{
			event: Event{Kind: "turn_idle", LastMessageID: &zero, Active: &zero, Status: string(TurnReady)},
			size:  48,
		}
		done, err := o.pollLifecycle(nil)
		require.True(t, done)
		require.ErrorIs(t, err, ErrSandbox)
		require.Equal(t, sessionStarting, o.state)
		require.Nil(t, o.livenessTimer)
		require.True(t, o.livenessDeadline.IsZero())
	})
}

func TestSessionLivenessExpiryHandlesReceivedOps(t *testing.T) {
	newParkedOwner := func(t *testing.T, setup func(*sessionOwner)) (*sessionOwner, *atomic.Int64, <-chan error) {
		t.Helper()
		ctx, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(ErrTeardown) })
		lc := newLeaseController(&grant{}, time.Hour, time.Now().Add(2*time.Hour), time.Now(), cancel)
		t.Cleanup(lc.stop)

		var nowNano atomic.Int64
		base := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		nowNano.Store(base.UnixNano())

		sink := &gatingWriteCloser{}
		o := &sessionOwner{
			ctx:                ctx,
			cancel:             cancel,
			cfg:                Config{Grace: time.Second, Lease: time.Hour, MaxPause: time.Hour},
			limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			start:              Start{Kind: "start"},
			lc:                 lc,
			frames:             make(chan sessionFrame),
			readDone:           make(chan error),
			ops:                make(chan sessionOp),
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			nowFn:              func() time.Time { return time.Unix(0, nowNano.Load()).UTC() },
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
		if setup != nil {
			setup(o)
		}
		t.Cleanup(func() {
			o.stopPauseTimer()
			o.stopLiveness()
			o.stopGrace()
			o.writer.close()
		})

		runErr := make(chan error, 1)
		go func() {
			runErr <- o.run(nil)
		}()

		// Synchronize past initial startAuthDoneOp so owner.run is parked in
		// the blocking select.
		rReply := make(chan error, 1)
		o.ops <- resumeOp{reply: rReply}
		require.NoError(t, <-rReply)
		time.Sleep(15 * time.Millisecond)

		return o, &nowNano, runErr
	}

	t.Run("reqDoneOp_received_with_elapsed_liveness_is_handled_then_exits_with_lease", func(t *testing.T) {
		o, nowNano, runErr := newParkedOwner(t, func(o *sessionOwner) {
			callCtx, callCancel := context.WithCancelCause(o.ctx)
			o.admitRequest(1)
			o.inFlight[1] = &inFlightCall{ctx: callCtx, cancel: callCancel}
		})

		cbErr := errors.New("provider boom")
		nowNano.Add(int64(time.Hour))
		o.ops <- reqDoneOp{
			id: 1,
			res: sessionDispatchResult{
				id:    1,
				kind:  "infer",
				fault: &AttemptError{Cause: ErrProvider, Callback: cbErr, NotSent: true},
			},
		}

		require.ErrorIs(t, <-runErr, ErrLease)
		require.Empty(t, o.inFlight)
	})

	t.Run("outAuthDoneOp_received_with_elapsed_liveness_is_handled", func(t *testing.T) {
		for _, kind := range []string{"infer", "tool"} {
			t.Run(kind, func(t *testing.T) {
				o, nowNano, runErr := newParkedOwner(t, func(o *sessionOwner) {
					it := &outItem{kind: outRequest, event: Event{Kind: kind, ID: 1}}
					o.outbox = []*outItem{it}
					markAuthorizing(o, it)
				})

				nowNano.Add(int64(time.Hour))
				o.ops <- outAuthDoneOp{gen: 0}

				require.ErrorIs(t, <-runErr, ErrLease)
				require.Nil(t, o.authorizing)
				require.Empty(t, o.inFlight)
			})
		}
	})

	t.Run("idleDoneOp_received_with_elapsed_liveness_clears_idle_and_exits", func(t *testing.T) {
		o, nowNano, runErr := newParkedOwner(t, func(o *sessionOwner) {
			o.idleActive = true
		})

		nowNano.Add(int64(time.Hour))
		o.ops <- idleDoneOp{}

		require.ErrorIs(t, <-runErr, ErrLease)
		require.False(t, o.idleActive)
	})

	t.Run("readDone_received_is_handled_directly_and_cleared", func(t *testing.T) {
		readDoneCh := make(chan error, 1)
		o, nowNano, runErr := newParkedOwner(t, func(o *sessionOwner) {
			o.readDone = readDoneCh
		})

		nowNano.Add(int64(time.Hour))
		readDoneCh <- ErrTransport

		require.ErrorIs(t, <-runErr, ErrTransport)
		require.Nil(t, o.readDone)
	})
}

// TestSessionPauseOnIdleGating verifies that neither fresh nor queued OnIdle
// callbacks dispatch while paused, and that pending idle notifications drain in
// FIFO order on Resume (and drop cleanly on Shutdown).
func TestSessionPauseOnIdleGating(t *testing.T) {
	t.Run("fresh_turn_idle_while_paused_queues_until_resume", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 8)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				idleCh <- ev
			},
			&grant{},
			nil,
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

		// Transition session to Open via an initial ready turn_idle and wait for OnIdle.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		select {
		case ev := <-idleCh:
			require.Equal(t, IdleEvent{LastMessageID: 0, Status: TurnReady}, ev)
		case <-time.After(time.Second):
			t.Fatal("initial OnIdle did not fire")
		}

		// Pause the session, then emit fresh turn_idle frames while no OnIdle is active.
		require.NoError(t, sess.Pause())
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"interrupted"}`)

		// Synchronize with owner loop and confirm no OnIdle dispatched while paused.
		require.NoError(t, sess.Pause())
		select {
		case ev := <-idleCh:
			t.Fatalf("fresh OnIdle dispatched while paused: %+v", ev)
		case <-time.After(60 * time.Millisecond):
		}

		// Resume must drain the queued notifications in FIFO order.
		require.NoError(t, sess.Resume())
		for _, want := range []TurnStatus{TurnCompleted, TurnInterrupted} {
			select {
			case ev := <-idleCh:
				require.Equal(t, IdleEvent{LastMessageID: 0, Status: want}, ev)
			case <-time.After(time.Second):
				t.Fatalf("queued OnIdle (%s) did not drain on Resume", want)
			}
		}

		go func() {
			for f := range wireCh {
				if f.Kind == "shutdown" {
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()
		_, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		require.NoError(t, err)
	})

	t.Run("queued_turn_idle_does_not_dispatch_when_active_idle_finishes_while_paused", func(t *testing.T) {
		idle1Entered := make(chan struct{})
		idle1Release := make(chan struct{})
		idle2Entered := make(chan struct{})
		idle2Release := make(chan struct{})
		var idle2Once sync.Once
		idleCh := make(chan IdleEvent, 8)
		var callNum atomic.Int32

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				n := callNum.Add(1)
				switch n {
				case 1:
					close(idle1Entered)
					<-idle1Release
				case 2:
					idle2Once.Do(func() { close(idle2Entered) })
					<-idle2Release
				}
				idleCh <- ev
			},
			&grant{},
			nil,
		)
		t.Cleanup(func() {
			select {
			case <-idle1Release:
			default:
				close(idle1Release)
			}
			select {
			case <-idle2Release:
			default:
				close(idle2Release)
			}
		})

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

		// Start OnIdle #1 before Pause.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		<-idle1Entered

		// Pause while OnIdle #1 is active, then queue #2 and #3.
		require.NoError(t, sess.Pause())
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"failed"}`)
		// Wait briefly so the frames are consumed into idleQueue before #1 finishes.
		time.Sleep(30 * time.Millisecond)

		// Finish OnIdle #1 while still paused: #2 must NOT start until Resume.
		close(idle1Release)
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnReady, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("OnIdle #1 did not finish")
		}
		select {
		case <-idle2Entered:
			t.Fatal("queued OnIdle #2 dispatched while session was still paused")
		case <-time.After(60 * time.Millisecond):
		}

		// Resume dispatches #2; re-pausing while #2 is active must hold #3.
		require.NoError(t, sess.Resume())
		select {
		case <-idle2Entered:
		case <-time.After(time.Second):
			t.Fatal("queued OnIdle #2 did not dispatch on Resume")
		}
		require.NoError(t, sess.Pause())
		close(idle2Release)
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnCompleted, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("OnIdle #2 did not finish")
		}
		select {
		case ev := <-idleCh:
			t.Fatalf("queued OnIdle #3 dispatched after re-pause: %+v", ev)
		case <-time.After(60 * time.Millisecond):
		}

		// Final Resume drains #3.
		require.NoError(t, sess.Resume())
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnFailed, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("queued OnIdle #3 did not drain on second Resume")
		}

		go func() {
			for f := range wireCh {
				if f.Kind == "shutdown" {
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()
		_, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		require.NoError(t, err)
	})

	t.Run("paused_before_open_renew_holds_initial_idle_until_resume", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
		defer lc.stop()

		idleCh := make(chan IdleEvent, 4)
		o := &sessionOwner{
			ctx:            ctx,
			cancel:         cancel,
			h:              SessionHost{OnIdle: func(ev IdleEvent) { idleCh <- ev }},
			cfg:            Config{Grace: time.Second, Lease: 2 * time.Second, MaxPause: time.Hour},
			limits:         Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			lc:             lc,
			ops:            make(chan sessionOp, 32),
			ownerExited:    make(chan struct{}),
			fence:          newCallbackFence(),
			state:          sessionStarting,
			heartbeatsSent: 1,
			reqStates:      map[int]reqState{},
			ledger:         newCallLedger(),
			inFlight:       map[int]*inFlightCall{},
		}

		// Pause during sessionStarting, then open with a renewal in flight.
		pReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pReply})
		require.NoError(t, <-pReply)

		ev0 := IdleEvent{LastMessageID: 0, Status: TurnReady}
		o.enterOpen(&ev0)
		require.True(t, o.openRenew.busy)

		// A duplicate turn_idle arriving during openRenewing must not overtake ev0 or dispatch while paused.
		o.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnCompleted})
		require.False(t, o.idleActive)

		renewOp := (<-o.ops).(openRenewDoneOp)
		require.NoError(t, o.onOpenRenewDone(renewOp))
		require.False(t, o.idleActive, "OnIdle must not dispatch while paused after openRenewDone")
		select {
		case ev := <-idleCh:
			t.Fatalf("OnIdle dispatched while paused: %+v", ev)
		case <-time.After(30 * time.Millisecond):
		}

		// Resuming authorizes and drains ev0 then the queued completed event in FIFO order.
		rReply := make(chan error, 1)
		o.onResume(resumeOp{reply: rReply})
		require.NoError(t, <-rReply)

		done, err := o.handleOp(<-o.ops)
		require.NoError(t, err)
		require.False(t, done)
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnReady, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("initial OnIdle did not dispatch on Resume")
		}
		done1 := (<-o.ops).(idleDoneOp)
		o.onIdleDone(done1)

		done, err = o.handleOp(<-o.ops)
		require.NoError(t, err)
		require.False(t, done)
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnCompleted, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("second queued OnIdle did not dispatch after first finished")
		}
		done2 := (<-o.ops).(idleDoneOp)
		o.onIdleDone(done2)
		close(o.ownerExited)
	})

	t.Run("shutdown_while_paused_drops_queued_idle", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				idleCh <- ev
			},
			&grant{},
			nil,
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

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		select {
		case ev := <-idleCh:
			require.Equal(t, TurnReady, ev.Status)
		case <-time.After(time.Second):
			t.Fatal("initial OnIdle did not fire")
		}

		require.NoError(t, sess.Pause())
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
		require.NoError(t, sess.Pause())

		go func() {
			for f := range wireCh {
				if f.Kind == "shutdown" {
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()
		_, err := sess.Terminate(t.Context())
		require.NoError(t, err)

		select {
		case ev := <-idleCh:
			t.Fatalf("queued OnIdle dispatched despite Shutdown while paused: %+v", ev)
		default:
		}
	})
}
