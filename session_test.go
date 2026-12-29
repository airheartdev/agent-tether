package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type syntheticSessionCodec struct {
	prefix string
}

func (c syntheticSessionCodec) ToolName(name string) string { return c.prefix + name }
func (syntheticSessionCodec) Encode(a Answer) (json.RawMessage, error) {
	return json.Marshal(a)
}
func (syntheticSessionCodec) Verify(route, query string, body json.RawMessage, want Conversation) error {
	return syntheticCodec{}.Verify(route, query, body, want)
}
func (c syntheticSessionCodec) VerifySession(route, query string, body json.RawMessage, in SessionInput) (VerifiedRequest, error) {
	if route != "inference" && route != "count_tokens" {
		return VerifiedRequest{}, ErrAuxiliary
	}
	var obj map[string]json.RawMessage
	if err := StrictDecodeWithLimit(body, &obj, HardMaxFrame); err != nil {
		return VerifiedRequest{}, &RequestFault{Category: "body"}
	}
	model := in.Model
	if rawModel, ok := obj["model"]; ok {
		var m string
		if json.Unmarshal(rawModel, &m) == nil && m != "" {
			model = m
		}
	}
	attr := Attribution{Role: AgentMain, Positive: true}
	if rawAgent, ok := obj["agent"]; ok {
		var a string
		if json.Unmarshal(rawAgent, &a) == nil && a != "" && a != "main" {
			attr = Attribution{Role: AgentSubagent, AgentID: a, Positive: true}
		}
	}
	return VerifiedRequest{
		Model:        model,
		MaxTokens:    in.MaxTokens,
		IsTokenCount: route == "count_tokens",
		Body:         body,
		Attribution:  attr,
	}, nil
}

// EncodeSession wraps the synthetic document in a JSON string, because a reply
// frame's body is a non-null JSON string (PROTOCOL.md, frame table, reply).
func (c syntheticSessionCodec) EncodeSession(resp SessionModelResponse) (json.RawMessage, error) {
	var doc []byte
	var err error
	switch {
	case len(resp.RawBody) > 0:
		doc = resp.RawBody
	case resp.Answer != nil:
		doc, err = json.Marshal(resp.Answer)
	default:
		doc, err = json.Marshal(map[string]any{"calls": resp.Calls})
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(doc))
}

// syntheticReplyDocument returns the document inside an encoded synthetic
// reply body.
func syntheticReplyDocument(body json.RawMessage) json.RawMessage {
	var doc string
	if json.Unmarshal(body, &doc) != nil {
		return body
	}
	return json.RawMessage(doc)
}

func (c syntheticSessionCodec) ExtractToolCalls(rawBody json.RawMessage, tools []Definition) ([]Call, error) {
	rawBody = syntheticReplyDocument(rawBody)
	if len(rawBody) == 0 || len(tools) == 0 {
		return nil, nil
	}
	var multi struct {
		Calls []Call `json:"calls"`
	}
	if json.Unmarshal(rawBody, &multi) == nil && len(multi.Calls) > 0 {
		return multi.Calls, nil
	}
	var ans Answer
	if json.Unmarshal(rawBody, &ans) == nil && ans.Call != nil {
		return []Call{*ans.Call}, nil
	}
	return nil, nil
}

func sampleSessionInput() SessionInput {
	return SessionInput{
		Instructions: "Assist the user across turns.",
		Parts:        []string{"Initial turn"},
		Model:        "host-selected",
		MaxTokens:    4096,
		Tools: []Definition{
			{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
}

func noSessionTool(context.Context, Call) (ToolResult, SessionCallbackError) {
	return ToolResult{}, SessionCallbackError{Independent: ErrTool}
}

type shutdownDispatchObserver struct {
	shutAccepted          atomic.Bool
	shutAcceptCount       atomic.Int32
	shutAcceptedCh        chan struct{}
	shutAcceptOnce        sync.Once
	dispatchAfterShutdown atomic.Bool
	modelDispatched       atomic.Int32
	toolDispatched        atomic.Int32
	idleDispatched        atomic.Int32
}

func newShutdownDispatchObserver() *shutdownDispatchObserver {
	return &shutdownDispatchObserver{
		shutAcceptedCh: make(chan struct{}),
	}
}

func (obs *shutdownDispatchObserver) hooks() *sessionOwnerHooks {
	return &sessionOwnerHooks{
		onShutdownAccepted: func(_ ShutdownReason) {
			obs.shutAcceptCount.Add(1)
			obs.shutAccepted.Store(true)
			obs.shutAcceptOnce.Do(func() { close(obs.shutAcceptedCh) })
		},
		onCallbackDispatch: func(kind string, _ int) {
			switch kind {
			case "model":
				obs.modelDispatched.Add(1)
			case "tool":
				obs.toolDispatched.Add(1)
			case "idle":
				obs.idleDispatched.Add(1)
			}
			if obs.shutAccepted.Load() {
				obs.dispatchAfterShutdown.Store(true)
			}
		},
	}
}

func startTestSession(t *testing.T, model SessionModel, tool SessionTool, onIdle func(IdleEvent), g Authority, cfgMod func(*Config)) (*Session, net.Conn, *json.Decoder) {
	t.Helper()
	return startTestSessionWithHooks(t, model, tool, onIdle, g, cfgMod, nil)
}

func startTestSessionWithHooks(t *testing.T, model SessionModel, tool SessionTool, onIdle func(IdleEvent), g Authority, cfgMod func(*Config), hooks *sessionOwnerHooks) (*Session, net.Conn, *json.Decoder) {
	t.Helper()
	return startTestSessionWithInput(t, sampleSessionInput(), model, tool, onIdle, g, cfgMod, hooks)
}

func startTestSessionWithInput(t *testing.T, in SessionInput, model SessionModel, tool SessionTool, onIdle func(IdleEvent), g Authority, cfgMod func(*Config), hooks *sessionOwnerHooks) (*Session, net.Conn, *json.Decoder) {
	t.Helper()
	if tool == nil && len(in.Tools) > 0 {
		tool = noSessionTool
	}
	peer := make(chan net.Conn, 1)
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{
		Image:        digest,
		Heartbeat:    200 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        500 * time.Millisecond,
		LeaseCeiling: 30 * time.Second,
	}
	if cfgMod != nil {
		cfgMod(&cfg)
	}
	h := SessionHost{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runcForTest,
			Config:  cfg,
			Starter: syntheticStarter{peer},
			Codec:   syntheticSessionCodec{},
		},
		Model:      model,
		Tool:       tool,
		OnIdle:     onIdle,
		Authority:  g,
		ownerHooks: hooks,
	}
	sess, err := h.Start(t.Context(), in)
	require.NoError(t, err)
	conn := <-peer
	t.Cleanup(func() { _ = conn.Close() })
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	require.Equal(t, "start", start.Kind)
	require.NotNil(t, start.Session)
	require.Equal(t, "session", start.Session.Mode)
	return sess, conn, dec
}

// S1: Long-lived session accepts host messages while running, reports turn_idle,
// and ends cleanly via shutdown -> exited.
func TestSessionLifecycleMessagesAndCleanIdleShutdown(t *testing.T) {
	idles := make(chan IdleEvent, 4)
	var turns atomic.Int32
	sess, conn, dec := startTestSession(t,
		func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			turns.Add(1)
			return SessionModelResponse{Answer: &Answer{Text: "reply"}}, SessionCallbackError{}
		},
		func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			return ToolResult{Text: "ok"}, SessionCallbackError{}
		},
		func(ev IdleEvent) { idles <- ev },
		&renewableGrant{},
		nil,
	)

	// Turn 1 (initial prompt).
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	require.Equal(t, "reply", r1.Kind)
	require.Equal(t, 1, r1.ID)
	require.False(t, r1.Final, "session replies never carry final=true")
	require.False(t, r1.Stop, "session replies never carry stop=true")

	send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
	ev := <-idles
	require.Equal(t, 0, ev.LastMessageID)

	// Host sends a follow-up message while the session is running.
	msgRes := make(chan struct {
		id  int
		err error
	}, 1)
	go func() {
		id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"Follow-up"}, CleanTurnBoundary: true})
		msgRes <- struct {
			id  int
			err error
		}{id, err}
	}()

	var m1 Response
	require.NoError(t, dec.Decode(&m1))
	require.Equal(t, "message", m1.Kind)
	require.Equal(t, 1, m1.ID)
	require.Equal(t, []string{"Follow-up"}, m1.Parts)
	require.True(t, m1.CleanTurnBoundary)

	sentMsg := <-msgRes
	require.NoError(t, sentMsg.err)
	require.Equal(t, 1, sentMsg.id)

	// Turn 2 driven by the follow-up message.
	send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"turn":2}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "reply", r2.Kind)
	require.Equal(t, 2, r2.ID)

	send(t, conn, `{"kind":"turn_idle","last_message_id":1,"active":0}`)
	ev = <-idles
	require.Equal(t, 1, ev.LastMessageID)

	// Clean idle end: shutdown -> exited.
	shutdownDone := make(chan struct {
		res SessionResult
		err error
	}, 1)
	go func() {
		res, err := sess.Shutdown(t.Context(), ShutdownIdle)
		shutdownDone <- struct {
			res SessionResult
			err error
		}{res, err}
	}()

	var shut Response
	require.NoError(t, dec.Decode(&shut))
	require.Equal(t, "shutdown", shut.Kind)
	require.Equal(t, string(ShutdownIdle), shut.Reason)

	send(t, conn, `{"kind":"egress","count":2}`)
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":1}`)

	out := <-shutdownDone
	require.NoError(t, out.err)
	require.Equal(t, ShutdownIdle, out.res.ShutdownReason)
	require.Equal(t, 2, out.res.ModelCalls)
	require.Equal(t, 1, out.res.MessagesSent)
	require.EqualValues(t, 1, out.res.Late)
	require.EqualValues(t, 2, out.res.Egress)
	require.Equal(t, "cli_exit", out.res.Reason)
	require.Equal(t, int32(2), turns.Load())

	// No reattach (S2 rejected): ended session rejects further messages.
	_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"too late"}})
	require.ErrorIs(t, err, ErrSessionClosed)
}

// S1 + G6: Session mode rejects attempt-only stopped frame and premature exited frame.
func TestSessionRejectsStoppedAndPrematureExited(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame string
	}{
		{"stopped_frame", `{"kind":"stopped"}`},
		{"premature_exited", `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`},
		{"bad_turn_idle_active", `{"kind":"turn_idle","last_message_id":0,"active":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess, conn, _ := startTestSession(t,
				func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
				},
				nil, nil, &grant{}, nil,
			)
			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
			send(t, conn, tc.frame)
			_, err := sess.Wait()
			require.ErrorIs(t, err, ErrFrame)
		})
	}
}

// S1 + D7: Session renews lease through Authority up to ceiling and revokes cleanly.
func TestSessionLeaseRenewalAndCeiling(t *testing.T) {
	g := &renewableGrant{}
	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil, nil, g,
		func(cfg *Config) {
			cfg.Heartbeat = 25 * time.Millisecond
			cfg.Lease = 120 * time.Millisecond
			cfg.Grace = 50 * time.Millisecond
			cfg.LeaseCeiling = 200 * time.Millisecond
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
	res, err := sess.Wait()
	require.ErrorIs(t, err, ErrLease)
	require.ErrorIs(t, err, ErrLeaseCeiling)
	require.GreaterOrEqual(t, res.LeaseRenewals, 2)
}

// S1: Request-scoped error returns request_error without ending the session;
// session-fatal error sends refuse and ends the session.
func TestSessionRequestErrorVsFatalRefuse(t *testing.T) {
	var count atomic.Int32
	fatalErr := errors.New("spend ceiling exceeded")
	sess, conn, dec := startTestSession(t,
		func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			if count.Add(1) == 1 {
				return SessionModelResponse{}, SessionCallbackError{
					Independent:   errors.New("prompt rejected"),
					RequestScoped: true,
					Status:        400,
					Category:      "request",
					PublicMessage: "blocked by policy",
				}
			}
			return SessionModelResponse{}, SessionCallbackError{
				Independent: fatalErr,
				NotSent:     true,
			}
		},
		nil, nil, &grant{}, nil,
	)

	// Request 1 fails per-request -> request_error, session stays open.
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
	var e1 Response
	require.NoError(t, dec.Decode(&e1))
	require.Equal(t, "request_error", e1.Kind)
	require.Equal(t, 1, e1.ID)
	require.Equal(t, 400, e1.Status)
	require.Equal(t, "request", e1.Category)
	require.Equal(t, "blocked by policy", e1.Message)

	// Request 2 fails fatally -> refuse, session ends on failure(refused).
	send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{"n":2}}`)
	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, 2, ref.ID)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	_, err := sess.Wait()
	require.ErrorIs(t, err, fatalErr)
	var ae *AttemptError
	require.ErrorAs(t, err, &ae)
	require.True(t, ae.NotSent)
}

// S1: Start and sandbox failures are accepted only in Starting; S2 reattach fields are rejected.
func TestSessionStartFailuresAndNoReattach(t *testing.T) {
	// Unknown reattach field in Start frame is rejected by StrictDecode (S2 rejected).
	var s Start
	require.ErrorIs(t, StrictDecode([]byte(`{"kind":"start","protocol":1,"profile":"claude","policy":"sha256:0000000000000000000000000000000000000000000000000000000000000000","runtime":"runc","memory":1073741824,"input":{},"lease_ms":1000,"reattach_id":"abc"}`), &s), ErrUnknown)

	// failure(sandbox) in Starting returns ErrSandbox.
	sess, conn, _ := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil, nil, &grant{}, nil,
	)
	send(t, conn, `{"kind":"failure","reason":"sandbox"}`)
	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrSandbox)

	// failure(sandbox) after Open returns ErrFrame.
	sess2, conn2, _ := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil, nil, &grant{}, nil,
	)
	send(t, conn2, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
	send(t, conn2, `{"kind":"failure","reason":"sandbox"}`)
	_, err = sess2.Wait()
	require.ErrorIs(t, err, ErrFrame)

	// Invalid shutdown reason returns ErrConfig.
	sess3, conn3, _ := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		nil, nil, &grant{}, nil,
	)
	_, err = sess3.Shutdown(t.Context(), ShutdownReason("bogus"))
	require.ErrorIs(t, err, ErrConfig)
	send(t, conn3, `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`)
	_, err = sess3.Wait()
	require.ErrorIs(t, err, ErrCLIExit)
}

func TestSessionOwnerIdleQueueBoundsAndKeepsLatest(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)

	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var mu sync.Mutex
	var got []int

	lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
	defer lc.stop()

	o := &sessionOwner{
		ctx:          ctx,
		cancel:       cancel,
		lc:           lc,
		maxIdleQueue: 4,
		ops:          make(chan sessionOp, 16),
		ownerExited:  make(chan struct{}),
		state:        sessionOpen,
		h: SessionHost{
			OnIdle: func(ev IdleEvent) {
				if ev.LastMessageID == 1 {
					close(firstEntered)
					<-gate
				}
				mu.Lock()
				got = append(got, ev.LastMessageID)
				mu.Unlock()
			},
		},
	}

	o.enqueueIdle(IdleEvent{LastMessageID: 1})
	done, err := o.handleOp(<-o.ops)
	require.NoError(t, err)
	require.False(t, done)
	<-firstEntered
	for i := 2; i <= 20; i++ {
		o.enqueueIdle(IdleEvent{LastMessageID: i})
	}
	close(gate)
	for o.idleActive || len(o.outbox) > 0 || o.authorizing != nil {
		done, err := o.handleOp(<-o.ops)
		require.NoError(t, err)
		require.False(t, done)
	}
	require.Empty(t, o.activeCallbacks)

	mu.Lock()
	defer mu.Unlock()
	require.LessOrEqual(t, len(got), 5, "bounded queue must drop oldest overflow notifications")
	require.Equal(t, 1, got[0])
	require.Equal(t, 20, got[len(got)-1], "latest idle notification must be preserved on overflow")
}

func TestSessionPendingMessagesQueueBoundedByCountAndBytes(t *testing.T) {
	t.Run("count_bound", func(t *testing.T) {
		sess, conn, dec := startTestSession(t,
			func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, &grant{}, nil,
		)
		type sendRes struct {
			id  int
			err error
		}
		total := defaultMaxQueuedMessages + 1
		results := make(chan sendRes, total)
		for range total {
			go func() {
				id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"queued"}})
				results <- sendRes{id, err}
			}()
		}
		// Exactly one of the 65 concurrent SendMessage calls must fail immediately with ErrQueueFull.
		select {
		case r := <-results:
			require.ErrorIs(t, r.err, ErrQueueFull)
		case <-time.After(2 * time.Second):
			t.Fatal("expected overflow SendMessage to fail with ErrQueueFull")
		}

		// Opening the session flushes the 64 queued messages cleanly.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		receivedMsgs := 0
		for receivedMsgs < defaultMaxQueuedMessages {
			var f Response
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "heartbeat" {
				continue
			}
			require.Equal(t, "message", f.Kind)
			receivedMsgs++
		}
		for range defaultMaxQueuedMessages {
			r := <-results
			require.NoError(t, r.err)
			require.Positive(t, r.id)
		}

		go func() { _, _ = sess.Shutdown(t.Context(), ShutdownCompleted) }()
		for {
			var f Response
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "shutdown" {
				break
			}
		}
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)
	})

	t.Run("byte_bound", func(t *testing.T) {
		sess, _, _ := startTestSession(t,
			func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, &grant{}, nil,
		)
		bigPart := strings.Repeat("a", 240<<10)
		errs := make(chan error, 5)
		for range 5 {
			go func() {
				_, err := sess.SendMessage(t.Context(), Message{Parts: []string{bigPart}})
				errs <- err
			}()
		}
		select {
		case err := <-errs:
			require.ErrorIs(t, err, ErrQueueFull)
		case <-time.After(2 * time.Second):
			t.Fatal("expected byte-bound overflow SendMessage to fail with ErrQueueFull")
		}
	})

	t.Run("sending_message_reserves_slot_across_pause", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		auth := newBlockingReplyCheckAuthority(1)
		defer close(auth.release)
		auth.postStartEnabled.Store(true)
		lc := newLeaseController(auth, time.Second, time.Now().Add(time.Minute), time.Now(), cancel)
		defer lc.stop()

		rPipe, wPipe := io.Pipe()
		go func() { _, _ = io.Copy(io.Discard, rPipe) }()
		defer func() {
			_ = wPipe.Close()
			_ = rPipe.Close()
		}()

		o := &sessionOwner{
			ctx:                ctx,
			cancel:             cancel,
			cfg:                Config{Grace: time.Second, Lease: 2 * time.Second},
			limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			lc:                 lc,
			ops:                make(chan sessionOp, 8),
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			state:              sessionOpen,
			maxPendingMsgBytes: 1 << 20,
			reqStates:          map[int]reqState{},
			ledger:             newCallLedger(),
			inFlight:           map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(wPipe, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
			o.sendBgOp(writeFailedOp{err: err})
		})
		defer o.writer.close()
		defer close(o.ownerExited)

		entries := make([]*pendingMessage, defaultMaxQueuedMessages)
		for i := range defaultMaxQueuedMessages {
			e := &pendingMessage{
				msg:   Message{Parts: []string{fmt.Sprintf("m-%d", i+1)}},
				reply: make(chan msgReply, 1),
			}
			entries[i] = e
			o.onSendMsg(sendMsgOp{entry: e})
		}
		require.Equal(t, entries[0], authorizingMsg(o))
		require.Equal(t, defaultMaxQueuedMessages, o.pendingMsgCount)

		// 65th message must be rejected with ErrQueueFull while msg #1 awaits authority.
		overflow := &pendingMessage{msg: Message{Parts: []string{"overflow"}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: overflow})
		select {
		case r := <-overflow.reply:
			require.ErrorIs(t, r.err, ErrQueueFull)
		default:
			t.Fatal("65th message should have failed immediately with ErrQueueFull while sendingMsg awaits authority")
		}

		// Pause while msg #1 awaits authority, then settle msg #1 auth -> it keeps its place at the front without exceeding 64.
		pauseReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply})
		require.NoError(t, <-pauseReply)
		require.NoError(t, authDone(o))
		require.Nil(t, o.authorizing)
		require.Equal(t, defaultMaxQueuedMessages, o.pendingMsgCount)
		require.Equal(t, entries[0], o.outbox[0].msg)

		// Resume authorizes msg #1 again; settling it frees one slot so another message fits.
		resumeReply := make(chan error, 1)
		o.onResume(resumeOp{reply: resumeReply})
		require.NoError(t, <-resumeReply)
		require.Equal(t, entries[0], authorizingMsg(o))
		require.NoError(t, authDone(o))
		r := <-entries[0].reply
		require.NoError(t, r.err)
		require.Equal(t, 1, r.id)

		admitted := &pendingMessage{msg: Message{Parts: []string{"slot-freed"}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: admitted})
		select {
		case ar := <-admitted.reply:
			t.Fatalf("expected message after settlement to be admitted, got immediate reply: %+v", ar)
		default:
		}
		require.Equal(t, defaultMaxQueuedMessages, o.pendingMsgCount)
		require.NotNil(t, o.authorizing)
	})

	t.Run("sending_message_reserves_bytes_across_pause", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		auth := newBlockingReplyCheckAuthority(1)
		defer close(auth.release)
		auth.postStartEnabled.Store(true)
		lc := newLeaseController(auth, time.Second, time.Now().Add(time.Minute), time.Now(), cancel)
		defer lc.stop()

		rPipe, wPipe := io.Pipe()
		go func() { _, _ = io.Copy(io.Discard, rPipe) }()
		defer func() {
			_ = wPipe.Close()
			_ = rPipe.Close()
		}()

		payload := strings.Repeat("b", 1024)
		raw1, err := encodeFrameWithLimit(Response{Kind: "message", ID: 1, Parts: []string{payload}}, DefaultMaxFrame)
		require.NoError(t, err)
		raw2, err := encodeFrameWithLimit(Response{Kind: "message", ID: 2, Parts: []string{payload}}, DefaultMaxFrame)
		require.NoError(t, err)
		budget := len(raw1) + len(raw2) + 16

		o := &sessionOwner{
			ctx:                ctx,
			cancel:             cancel,
			cfg:                Config{Grace: time.Second, Lease: 2 * time.Second},
			limits:             Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			lc:                 lc,
			ops:                make(chan sessionOp, 8),
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			state:              sessionOpen,
			maxPendingMsgBytes: budget,
			reqStates:          map[int]reqState{},
			ledger:             newCallLedger(),
			inFlight:           map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(wPipe, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
			o.sendBgOp(writeFailedOp{err: err})
		})
		defer o.writer.close()
		defer close(o.ownerExited)

		e1 := &pendingMessage{msg: Message{Parts: []string{payload}}, reply: make(chan msgReply, 1)}
		e2 := &pendingMessage{msg: Message{Parts: []string{payload}}, reply: make(chan msgReply, 1)}
		e3 := &pendingMessage{msg: Message{Parts: []string{payload}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: e1})
		o.onSendMsg(sendMsgOp{entry: e2})
		require.Equal(t, e1, authorizingMsg(o))
		require.Equal(t, len(raw1)+len(raw2), o.pendingMsgBytes)

		// 3rd message must fail with ErrQueueFull because e1's bytes are still reserved.
		o.onSendMsg(sendMsgOp{entry: e3})
		select {
		case r := <-e3.reply:
			require.ErrorIs(t, r.err, ErrQueueFull)
		default:
			t.Fatal("3rd message should have failed with ErrQueueFull while e1 awaits authority")
		}

		// Pause and restore e1; pendingMsgBytes must remain exact and <= budget.
		pauseReply := make(chan error, 1)
		o.onPause(pauseOp{reply: pauseReply})
		require.NoError(t, <-pauseReply)
		require.NoError(t, authDone(o))
		require.Equal(t, len(raw1)+len(raw2), o.pendingMsgBytes)
		require.LessOrEqual(t, o.pendingMsgBytes, budget)

		// Resume and settle e1; freeing e1's bytes allows a 3rd message to be admitted.
		resumeReply := make(chan error, 1)
		o.onResume(resumeOp{reply: resumeReply})
		require.NoError(t, <-resumeReply)
		require.NoError(t, authDone(o))
		r1 := <-e1.reply
		require.NoError(t, r1.err)
		require.Equal(t, 1, r1.id)
		require.Equal(t, len(raw2), o.pendingMsgBytes)

		e4 := &pendingMessage{msg: Message{Parts: []string{payload}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: e4})
		select {
		case r := <-e4.reply:
			t.Fatalf("expected e4 to be admitted after e1 settled, got: %+v", r)
		default:
		}
		require.Equal(t, len(raw2)+e4.bytes, o.pendingMsgBytes)
	})

	t.Run("sending_message_reserves_prospective_id_for_size_bound", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		auth := newBlockingReplyCheckAuthority(1)
		defer close(auth.release)
		auth.postStartEnabled.Store(true)
		lc := newLeaseController(auth, time.Second, time.Now().Add(time.Minute), time.Now(), cancel)
		defer lc.stop()

		rPipe, wPipe := io.Pipe()
		go func() { _, _ = io.Copy(io.Discard, rPipe) }()
		defer func() {
			_ = wPipe.Close()
			_ = rPipe.Close()
		}()

		o := &sessionOwner{
			ctx:                ctx,
			cancel:             cancel,
			cfg:                Config{Grace: time.Second, Lease: 2 * time.Second},
			limits:             Limits{MaxFrame: HardMinFrame, MaxConcurrency: 4, MaxModelCalls: 10},
			lc:                 lc,
			ops:                make(chan sessionOp, 8),
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			state:              sessionOpen,
			nextMsgID:          8,
			maxPendingMsgBytes: 1 << 20,
			reqStates:          map[int]reqState{},
			ledger:             newCallLedger(),
			inFlight:           map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(wPipe, HardMinFrame, defaultWriteQueueCap, func(err error) {
			o.sendBgOp(writeFailedOp{err: err})
		})
		defer o.writer.close()
		defer close(o.ownerExited)

		// Message #1 takes prospective ID 9 and awaits authority in sendingMsg.
		e1 := &pendingMessage{msg: Message{Parts: []string{"short"}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: e1})
		require.Equal(t, e1, authorizingMsg(o))

		// Build a message that fits HardMinFrame at ID=9 (1 digit) but overflows by 1 byte at ID=10 (2 digits).
		baseRaw, err := encodeFrameWithLimit(Response{Kind: "message", ID: 9, Parts: []string{""}}, HardMinFrame)
		require.NoError(t, err)
		exactAtID9 := strings.Repeat("x", HardMinFrame-len(baseRaw))
		rawAtID9, err := encodeFrameWithLimit(Response{Kind: "message", ID: 9, Parts: []string{exactAtID9}}, HardMinFrame)
		require.NoError(t, err)
		require.Equal(t, HardMinFrame, len(rawAtID9))

		tooLargeAtID10 := &pendingMessage{msg: Message{Parts: []string{exactAtID9}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: tooLargeAtID10})
		select {
		case r := <-tooLargeAtID10.reply:
			require.ErrorIs(t, r.err, ErrSize, "prospective ID 10 must reject frame that only fits at ID 9")
		default:
			t.Fatal("message exceeding MaxFrame at prospective ID 10 must be rejected immediately with ErrSize")
		}

		// One byte shorter fits at prospective ID 10 and commits cleanly once e1 settles at ID 9.
		fitsAtID10 := &pendingMessage{msg: Message{Parts: []string{exactAtID9[:len(exactAtID9)-1]}}, reply: make(chan msgReply, 1)}
		o.onSendMsg(sendMsgOp{entry: fitsAtID10})
		require.NoError(t, authDone(o))
		r1 := <-e1.reply
		require.NoError(t, r1.err)
		require.Equal(t, 9, r1.id)

		require.Equal(t, fitsAtID10, authorizingMsg(o))
		require.NoError(t, authDone(o))
		r2 := <-fitsAtID10.reply
		require.NoError(t, r2.err)
		require.Equal(t, 10, r2.id)
		require.Equal(t, 0, o.pendingMsgBytes)
	})
}

// Calling Shutdown or Wait from inside OnIdle must not deadlock teardown.
func TestSessionOnIdleReentrantShutdownAndWait(t *testing.T) {
	t.Run("reentrant_shutdown_from_OnIdle", func(t *testing.T) {
		var sessPtr atomic.Pointer[Session]
		sessReady := make(chan struct{})
		type shutOut struct {
			res SessionResult
			err error
		}
		idleResult := make(chan shutOut, 1)

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				<-sessReady
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				res, err := sessPtr.Load().Shutdown(ctx, ShutdownIdle)
				idleResult <- shutOut{res, err}
			},
			&grant{},
			nil,
		)
		sessPtr.Store(sess)
		close(sessReady)

		// Trigger OnIdle, which reentrantly invokes sess.Shutdown.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)

		var shut Response
		for {
			require.NoError(t, dec.Decode(&shut))
			if shut.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", shut.Kind)
		require.Equal(t, string(ShutdownIdle), shut.Reason)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		select {
		case out := <-idleResult:
			require.ErrorIs(t, out.err, context.DeadlineExceeded, "reentrant Shutdown from OnIdle must end when its ctx ends rather than deadlocking on its own fence")
		case <-time.After(2 * time.Second):
			t.Fatal("reentrant Shutdown from OnIdle deadlocked")
		}

		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownIdle, res.ShutdownReason)
	})

	t.Run("reentrant_wait_from_OnIdle", func(t *testing.T) {
		var sessPtr atomic.Pointer[Session]
		sessReady := make(chan struct{})
		entered := make(chan struct{})
		waitErr := make(chan error, 1)

		sess, conn, _ := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(ev IdleEvent) {
				<-sessReady
				close(entered)
				_, err := sessPtr.Load().Wait()
				waitErr <- err
			},
			&grant{},
			nil,
		)
		sessPtr.Store(sess)
		close(sessReady)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		<-entered
		send(t, conn, `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`)

		select {
		case err := <-waitErr:
			require.ErrorIs(t, err, ErrCLIExit)
		case <-time.After(2 * time.Second):
			t.Fatal("reentrant Wait from OnIdle deadlocked")
		}

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrCLIExit)
	})
}

func TestSessionRejectsInvalidTurnIdleLastMessageID(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("future_id_in_starting", func(t *testing.T) {
		sess, conn, _ := startTestSession(t, noopModel, nil, nil, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":1,"active":0}`)
		select {
		case <-sess.done:
			_, err := sess.Wait()
			require.ErrorIs(t, err, ErrFrame)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("host accepted impossible future last_message_id=1 in Starting")
		}
	})

	sendAndReadMsg := func(t *testing.T, sess *Session, dec *json.Decoder, text string) int {
		t.Helper()
		type out struct {
			id  int
			err error
		}
		ch := make(chan out, 1)
		go func() {
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{text}})
			ch <- out{id, err}
		}()
		var m Response
		for {
			require.NoError(t, dec.Decode(&m))
			if m.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "message", m.Kind)
		res := <-ch
		require.NoError(t, res.err)
		return res.id
	}

	t.Run("future_id_in_open", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		id := sendAndReadMsg(t, sess, dec, "m1")
		require.Equal(t, 1, id)

		// Runner acknowledges impossible future message ID 2 -> ErrFrame.
		send(t, conn, `{"kind":"turn_idle","last_message_id":2,"active":0}`)
		select {
		case <-sess.done:
			_, err := sess.Wait()
			require.ErrorIs(t, err, ErrFrame)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("host accepted impossible future last_message_id=2 in Open")
		}
	})

	t.Run("regressed_id_in_open", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		require.Equal(t, 1, sendAndReadMsg(t, sess, dec, "m1"))
		require.Equal(t, 2, sendAndReadMsg(t, sess, dec, "m2"))

		// Acknowledge ID 2, then regress to ID 1 -> ErrFrame.
		send(t, conn, `{"kind":"turn_idle","last_message_id":2,"active":0}`)
		require.Equal(t, 2, (<-idleCh).LastMessageID)
		send(t, conn, `{"kind":"turn_idle","last_message_id":1,"active":0}`)
		select {
		case <-sess.done:
			_, err := sess.Wait()
			require.ErrorIs(t, err, ErrFrame)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("host accepted regressed last_message_id=1 after acknowledging 2")
		}
	})
}

func TestSessionStartingShutdownAndStartupBound(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("heartbeats_do_not_renew_or_extend_stalled_starting_session", func(t *testing.T) {
		g := &renewableGrant{}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, func(cfg *Config) {
			cfg.Heartbeat = 15 * time.Millisecond
			cfg.Lease = 80 * time.Millisecond
			cfg.Grace = 30 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})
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

		started := time.Now()
		res, err := sess.Wait()
		elapsed := time.Since(started)
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrLease) || errors.Is(err, ErrSandbox), "expected ErrLease or ErrSandbox, got %v", err)
		require.NotErrorIs(t, err, ErrLeaseCeiling)
		require.Equal(t, 0, res.LeaseRenewals, "Starting session must not renew leases before opening")
		require.Less(t, elapsed, 400*time.Millisecond, "stalled Starting session must fail within startup bound rather than renewing up to ceiling")
	})

	t.Run("owner_ack_does_not_mark_ready_or_reset_startup_watchdog", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		frames := make(chan sessionFrame, 4)
		readDone := make(chan error, 1)
		go func() {
			readDone <- readSessionWorker(ctx, client, frames, DefaultMaxFrame)
		}()
		lc := newLeaseController(&grant{}, time.Second, time.Now().Add(time.Second), time.Now(), cancel)
		defer lc.stop()
		owner := &sessionOwner{
			ctx:            ctx,
			cancel:         cancel,
			cfg:            Config{Lease: 80 * time.Millisecond, Grace: 50 * time.Millisecond},
			limits:         Limits{MaxFrame: DefaultMaxFrame},
			started:        time.Now(),
			lc:             lc,
			frames:         frames,
			readDone:       readDone,
			ops:            make(chan sessionOp, 4),
			ownerExited:    make(chan struct{}),
			fence:          newCallbackFence(),
			state:          sessionStarting,
			heartbeatsSent: 100,
			ledger:         newCallLedger(),
			inFlight:       map[int]*inFlightCall{},
		}
		owner.writer = newFrameWriter(client, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
			owner.sendBgOp(writeFailedOp{err: err})
		})
		defer owner.writer.close()
		go func() {
			// Drain start frame written by owner.run.
			var start Start
			_ = json.NewDecoder(server).Decode(&start)
			ticker := time.NewTicker(15 * time.Millisecond)
			defer ticker.Stop()
			for id := 1; ; id++ {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := io.WriteString(server, `{"kind":"ack","id":`+string(mustJSON(t, id))+"}\n"); err != nil {
						return
					}
				}
			}
		}()
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- owner.run(nil)
		}()
		select {
		case err := <-runErrCh:
			require.ErrorIs(t, err, ErrSandbox)
			require.True(t, owner.state.starting())
		case <-time.After(500 * time.Millisecond):
			t.Fatal("ack frames kept startup watchdog alive indefinitely")
		}
		cancel(ErrTeardown)
		_ = client.Close()
		_ = server.Close()
		<-readDone
		close(owner.ownerExited)
	})

	t.Run("shutdown_in_starting_rejects_queued_and_new_messages_and_prioritizes_shutdown", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)

		msg1Err := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"queued-before-shutdown"}})
			msg1Err <- err
		}()
		// Give msg1 a moment to enter pendingMsgs while session is Starting.
		time.Sleep(25 * time.Millisecond)

		shutCh := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutCh <- struct {
				res SessionResult
				err error
			}{res, err}
		}()

		// Queued msg1 must be rejected immediately once shutdown is requested.
		select {
		case err := <-msg1Err:
			require.ErrorIs(t, err, ErrSessionClosed)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("queued message in Starting was not rejected on Shutdown")
		}

		// Subsequent SendMessage while still Starting must also be rejected immediately.
		_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"sent-after-shutdown"}})
		require.ErrorIs(t, err, ErrSessionClosed)

		// Now open the session; host must send shutdown immediately without flushing any message.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind, "shutdown must take priority over queued messages on open")
		require.Equal(t, string(ShutdownNoLongerNeeded), frame.Reason)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutCh
		require.NoError(t, out.err)
		require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
		require.Equal(t, 0, out.res.MessagesSent)
		require.Empty(t, idleCh, "closing on open should not publish a spurious idle event")
	})

	t.Run("shutdown_in_starting_with_ack_only_worker_fails_within_startup_bound", func(t *testing.T) {
		g := &renewableGrant{}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, func(cfg *Config) {
			cfg.Heartbeat = 15 * time.Millisecond
			cfg.Lease = 80 * time.Millisecond
			cfg.Grace = 30 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})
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

		started := time.Now()
		res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
		elapsed := time.Since(started)
		require.Error(t, err)
		require.True(t, errors.Is(err, ErrLease) || errors.Is(err, ErrSandbox), "expected ErrLease or ErrSandbox, got %v", err)
		require.Equal(t, 0, res.LeaseRenewals)
		require.Less(t, elapsed, 400*time.Millisecond)
	})

	for _, tc := range []struct {
		name       string
		readyFrame string
	}{
		{"turn_idle", `{"kind":"turn_idle","last_message_id":0,"active":0}`},
		{"infer", `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`},
	} {
		t.Run("shutdown_queued_before_readiness_"+tc.name+"_never_flushes_messages", func(t *testing.T) {
			for range 20 {
				var modelCalls atomic.Int32
				g := &gatingLeaseCheckAuthority{
					entered: make(chan struct{}),
					release: make(chan struct{}),
				}
				idleCh := make(chan IdleEvent, 4)
				sess, conn, dec := startTestSession(t,
					func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
						modelCalls.Add(1)
						return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
					},
					nil,
					func(ev IdleEvent) { idleCh <- ev },
					g,
					func(cfg *Config) {
						cfg.Heartbeat = 10 * time.Millisecond
						cfg.Lease = 2 * time.Second
						cfg.Grace = 500 * time.Millisecond
					},
				)

				// Drain heartbeats continuously so an early tick before g.arm()
				// cannot block on the unbuffered net.Pipe and prevent the next
				// heartbeat from reaching CheckLease.
				gotFrames := make(chan Response, 8)
				go func() {
					defer close(gotFrames)
					for {
						var f Response
						if err := dec.Decode(&f); err != nil {
							return
						}
						if f.Kind == "heartbeat" {
							continue
						}
						gotFrames <- f
					}
				}()

				// Queue a message while Starting before pausing the supervisor in CheckLease.
				msgErr := make(chan error, 1)
				go func() {
					_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"must-not-flush"}})
					msgErr <- err
				}()
				time.Sleep(5 * time.Millisecond)

				// Pause the supervisor loop inside beat.C -> lc.check(ctx, true).
				g.arm()
				<-g.entered

				// Request Shutdown while Starting (even while CheckLease is blocked),
				// then send the readiness frame; shutdown must take priority without
				// flushing queued messages or dispatching readiness infer.
				shutDone := make(chan struct {
					res SessionResult
					err error
				}, 1)
				go func() {
					res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
					shutDone <- struct {
						res SessionResult
						err error
					}{res, err}
				}()
				require.Eventually(t, func() bool {
					return errors.Is(sess.Pause(), ErrSessionClosed)
				}, time.Second, time.Millisecond)
				send(t, conn, tc.readyFrame)
				close(g.release)

				frame := <-gotFrames
				require.Equal(t, "shutdown", frame.Kind, "queued shutdown must win over %s readiness without flushing queued messages", tc.name)
				require.Equal(t, string(ShutdownNoLongerNeeded), frame.Reason)

				send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
				out := <-shutDone
				require.NoError(t, out.err)
				require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
				require.Equal(t, 0, out.res.MessagesSent)
				require.Equal(t, int32(0), modelCalls.Load(), "readiness infer must not dispatch after shutdown was requested")
				require.ErrorIs(t, <-msgErr, ErrSessionClosed)
				require.Empty(t, idleCh)
				for extra := range gotFrames {
					t.Fatalf("unexpected extra frame after shutdown: %+v", extra)
				}
			}
		})
	}

	t.Run("shutdown_during_flush_check_aborts_delivery_of_claimed_and_remaining_messages", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, nil)

		msg1Err := make(chan error, 1)
		msg2Err := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m1"}})
			msg1Err <- err
		}()
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"m2"}})
			msg2Err <- err
		}()
		time.Sleep(20 * time.Millisecond)

		// Gate Check inside sendMsgNow for the first queued message during open flush.
		g.arm()
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		<-g.entered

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
		time.Sleep(10 * time.Millisecond)
		close(g.release)

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind, "shutdown requested during sendMsgNow Check must prevent message delivery")
		require.Equal(t, string(ShutdownForceDrain), frame.Reason)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, 0, out.res.MessagesSent)
		require.ErrorIs(t, <-msg1Err, ErrSessionClosed)
		require.ErrorIs(t, <-msg2Err, ErrSessionClosed)
	})
}

type gatingLeaseCheckAuthority struct {
	mu      sync.Mutex
	gate    bool
	entered chan struct{}
	release chan struct{}
}

func (a *gatingLeaseCheckAuthority) arm() {
	a.mu.Lock()
	a.gate = true
	a.mu.Unlock()
}

func (a *gatingLeaseCheckAuthority) Check(ctx context.Context) error {
	return context.Cause(ctx)
}

func (a *gatingLeaseCheckAuthority) CheckLease(ctx context.Context) error {
	a.mu.Lock()
	g := a.gate
	if g {
		a.gate = false
	}
	a.mu.Unlock()
	if g {
		close(a.entered)
		select {
		case <-a.release:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	return context.Cause(ctx)
}

type trackingRenewer struct {
	afterGate atomic.Bool
	pre       atomic.Int32
	post      atomic.Int32
}

func (r *trackingRenewer) Check(ctx context.Context) error      { return context.Cause(ctx) }
func (r *trackingRenewer) CheckLease(ctx context.Context) error { return context.Cause(ctx) }
func (r *trackingRenewer) RenewLease(ctx context.Context, d time.Duration) (time.Time, error) {
	if cause := context.Cause(ctx); cause != nil {
		return time.Time{}, cause
	}
	if r.afterGate.Load() {
		r.post.Add(1)
	} else {
		r.pre.Add(1)
	}
	return time.Now().Add(d), nil
}

func TestSessionTeardownBoundsAndNoAuthorityExtension(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("closing_missing_exited_with_continuing_acks_bounded_and_stops_renewals", func(t *testing.T) {
		g := &trackingRenewer{}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, func(cfg *Config) {
			cfg.Heartbeat = 15 * time.Millisecond
			cfg.Lease = 180 * time.Millisecond
			cfg.Grace = 50 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})

		var postShutdownHeartbeats atomic.Int32
		shutdownSeen := make(chan struct{})
		go func() {
			var sawShutdown bool
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				switch f.Kind {
				case "heartbeat":
					if sawShutdown {
						postShutdownHeartbeats.Add(1)
					}
					_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, f.ID)) + "}\n"))
				case "shutdown":
					if !sawShutdown {
						sawShutdown = true
						g.afterGate.Store(true)
						close(shutdownSeen)
					}
				}
			}
		}()

		// Open the session and wait briefly so Open heartbeats/renewals work normally.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(35 * time.Millisecond)

		shutStart := time.Now()
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		elapsed := time.Since(shutStart)
		<-shutdownSeen

		require.Error(t, err)
		require.ErrorIs(t, err, ErrTransport, "missing exited during Closing must fail when shutdown grace expires")
		require.NotErrorIs(t, err, ErrLeaseCeiling)
		require.Empty(t, res.ShutdownReason, "unconfirmed shutdown must not commit ShutdownReason")
		require.Less(t, elapsed, 400*time.Millisecond, "Closing must be bounded independently of LeaseCeiling")
		require.Zero(t, g.post.Load(), "must not renew lease during Closing")
		require.Zero(t, postShutdownHeartbeats.Load(), "must not emit new heartbeats during Closing")
	})

	t.Run("closing_in_flight_ack_does_not_extend_shutdown_grace", func(t *testing.T) {
		g := &trackingRenewer{}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, func(cfg *Config) {
			cfg.Heartbeat = 20 * time.Millisecond
			cfg.Lease = 400 * time.Millisecond
			cfg.Grace = 50 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		// Read the first Open heartbeat, hold its ack until after shutdown arrives.
		var hb Response
		require.NoError(t, dec.Decode(&hb))
		require.Equal(t, "heartbeat", hb.Kind)

		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		shutStart := time.Now()
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownIdle)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()

		var f Response
		for {
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "shutdown" {
				g.afterGate.Store(true)
				break
			}
		}
		// Reply ack to the pre-shutdown heartbeat after entering Closing, but never send exited.
		_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, hb.ID)) + "}\n"))

		out := <-shutDone
		elapsed := time.Since(shutStart)
		require.ErrorIs(t, out.err, ErrTransport)
		require.Empty(t, out.res.ShutdownReason)
		require.Less(t, elapsed, 300*time.Millisecond, "late ack in Closing must not extend shutdown beyond Grace")
		require.Zero(t, g.post.Load(), "must not renew lease after shutdown")
	})

	t.Run("refusal_pending_does_not_renew_lease_or_emit_heartbeats", func(t *testing.T) {
		g := &trackingRenewer{}
		sess, conn, dec := startTestSession(t, noopModel,
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
			nil, g, func(cfg *Config) {
				cfg.Heartbeat = 15 * time.Millisecond
				cfg.Lease = 300 * time.Millisecond
				cfg.Grace = 60 * time.Millisecond
				cfg.LeaseCeiling = 5 * time.Second
			},
		)

		var postRefuseHeartbeats atomic.Int32
		refuseSeen := make(chan struct{})
		go func() {
			var sawRefuse bool
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				switch f.Kind {
				case "heartbeat":
					if sawRefuse {
						postRefuseHeartbeats.Add(1)
					}
					_, _ = conn.Write([]byte(`{"kind":"ack","id":` + string(mustJSON(t, f.ID)) + "}\n"))
				case "refuse":
					if !sawRefuse {
						sawRefuse = true
						g.afterGate.Store(true)
						close(refuseSeen)
					}
				}
			}
		}()

		// Forged tool call triggers sessionRefusalPending; worker never sends failure(refused).
		send(t, conn, `{"kind":"tool","id":1,"name":"read","body":{"path":"secret"}}`)
		<-refuseSeen
		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Zero(t, g.post.Load(), "must not renew lease during RefusalPending")
		require.Zero(t, postRefuseHeartbeats.Load(), "must not emit heartbeats during RefusalPending")
	})
}

type gatingCheckAuthority struct {
	mu      sync.Mutex
	gate    bool
	entered chan struct{}
	release chan struct{}
}

func (a *gatingCheckAuthority) arm() {
	a.mu.Lock()
	a.gate = true
	a.mu.Unlock()
}

func (a *gatingCheckAuthority) Check(ctx context.Context) error {
	a.mu.Lock()
	g := a.gate
	if g {
		a.gate = false
	}
	a.mu.Unlock()
	if g {
		close(a.entered)
		select {
		case <-a.release:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	return context.Cause(ctx)
}

func (a *gatingCheckAuthority) CheckLease(ctx context.Context) error {
	return context.Cause(ctx)
}

func TestSessionSendMessageCancellationAtomicity(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("taken_starting_send_ignores_post_receipt_caller_cancel_and_delivers_on_open", func(t *testing.T) {
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, &grant{}, nil)

		cancelCtx, cancel := context.WithCancel(t.Context())
		type sendRes struct {
			id  int
			err error
		}
		firstDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(cancelCtx, Message{Parts: []string{"first-attempt"}})
			firstDone <- sendRes{id: id, err: err}
		}()
		// Submit a second live message to prove the owner already received first-attempt.
		secondDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"second-attempt"}})
			secondDone <- sendRes{id: id, err: err}
		}()
		time.Sleep(25 * time.Millisecond)

		// Cancel caller context after owner receipt: SendMessage must NOT withdraw
		// the queued message or return context.Canceled.
		cancel()
		select {
		case out := <-firstDone:
			t.Fatalf("taken SendMessage returned prematurely on caller cancel: id=%d err=%v", out.id, out.err)
		case <-time.After(30 * time.Millisecond):
		}

		// Open the session: both taken messages must be delivered in order.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		var frames []Response
		for len(frames) < 2 {
			var frame Response
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			frames = append(frames, frame)
		}
		require.Equal(t, "message", frames[0].Kind)
		require.Equal(t, 1, frames[0].ID)
		require.Equal(t, "message", frames[1].Kind)
		require.Equal(t, 2, frames[1].ID)

		out1 := <-firstDone
		out2 := <-secondDone
		require.NoError(t, out1.err)
		require.NoError(t, out2.err)
		require.ElementsMatch(t, []int{1, 2}, []int{out1.id, out2.id})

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
		sOut := <-shutDone
		require.NoError(t, sOut.err)
		require.Equal(t, 2, sOut.res.MessagesSent)
	})

	t.Run("cancelled_starting_sends_taken_at_receipt_stay_queued_and_deliver_on_open", func(t *testing.T) {
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, &grant{}, nil)

		// Fill the entire pre-open queue with defaultMaxQueuedMessages+1 live sends;
		// exactly one returns ErrQueueFull immediately once all slots are queued.
		type sendRes struct {
			id  int
			err error
		}
		total := defaultMaxQueuedMessages + 1
		cancels := make([]context.CancelFunc, total)
		results := make(chan sendRes, defaultMaxQueuedMessages)
		overflowCh := make(chan error, 1)
		for i := range total {
			c, cancel := context.WithCancel(t.Context())
			cancels[i] = cancel
			go func(idx int) {
				id, err := sess.SendMessage(c, Message{Parts: []string{fmt.Sprintf("queued-%d", idx)}})
				if errors.Is(err, ErrQueueFull) {
					overflowCh <- err
					return
				}
				results <- sendRes{id: id, err: err}
			}(i)
		}
		select {
		case err := <-overflowCh:
			require.ErrorIs(t, err, ErrQueueFull)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for pre-open queue to fill")
		}

		// Cancel every caller context after owner receipt.
		for _, cancel := range cancels {
			cancel()
		}

		// Post-receipt cancellation must NOT withdraw queued sends or free queue slots.
		select {
		case out := <-results:
			t.Fatalf("taken SendMessage returned prematurely on caller cancel: id=%d err=%v", out.id, out.err)
		case <-time.After(30 * time.Millisecond):
		}
		_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"still-full"}})
		require.ErrorIs(t, err, ErrQueueFull)

		// Opening the session delivers all queued messages and settles every caller cleanly.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		for expectedID := 1; expectedID <= defaultMaxQueuedMessages; expectedID++ {
			var frame Response
			for {
				require.NoError(t, dec.Decode(&frame))
				if frame.Kind == "heartbeat" {
					continue
				}
				break
			}
			require.Equal(t, "message", frame.Kind)
			require.Equal(t, expectedID, frame.ID)
		}

		gotIDs := make([]int, 0, defaultMaxQueuedMessages)
		for range defaultMaxQueuedMessages {
			out := <-results
			require.NoError(t, out.err)
			gotIDs = append(gotIDs, out.id)
		}
		require.Len(t, gotIDs, defaultMaxQueuedMessages)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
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
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, defaultMaxQueuedMessages, res.MessagesSent)
	})

	t.Run("open_session_post_receipt_cancellation_during_authority_check_still_delivers", func(t *testing.T) {
		auth := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, auth, nil)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		auth.arm()
		cancelCtx, cancel := context.WithCancel(t.Context())
		type sendRes struct {
			id  int
			err error
		}
		takenDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(cancelCtx, Message{Parts: []string{"taken-in-check"}})
			takenDone <- sendRes{id: id, err: err}
		}()

		// Wait until supervisor entered Authority.Check for the taken SendMessage call, then cancel caller.
		<-auth.entered
		cancel()

		// Caller cancellation after owner receipt must NOT withdraw the request.
		select {
		case out := <-takenDone:
			t.Fatalf("taken SendMessage returned prematurely during Authority.Check on caller cancel: id=%d err=%v", out.id, out.err)
		case <-time.After(30 * time.Millisecond):
		}
		close(auth.release)

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "message", frame.Kind)
		require.Equal(t, 1, frame.ID)
		require.Equal(t, []string{"taken-in-check"}, frame.Parts)

		out := <-takenDone
		require.NoError(t, out.err)
		require.Equal(t, 1, out.id)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
		}()
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, 1, res.MessagesSent)
	})

	t.Run("open_session_cancellation_during_in_progress_write_settles_delivery", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(doRelease)
		idleCh := make(chan IdleEvent, 4)

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Lease:        2 * time.Second,
					Heartbeat:    500 * time.Millisecond,
					Grace:        300 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"message"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Authority: &grant{},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)

		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, "start", start.Kind)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		cancelCtx, cancel := context.WithCancel(t.Context())
		type sendRes struct {
			id  int
			err error
		}
		sendDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(cancelCtx, Message{Parts: []string{"in-flight-write"}})
			sendDone <- sendRes{id: id, err: err}
		}()

		// Wait until the message write is actively in progress in the single writer,
		// then cancel the caller context. Because sent means queued,
		// SendMessage already committed (1, nil) at choice when queued.
		<-entered
		cancel()

		out := <-sendDone
		require.NoError(t, out.err)
		require.Equal(t, 1, out.id)

		// Allow the in-progress write to complete; the runner receives the frame
		// and Shutdown reports MessagesSent == 1.
		doRelease()
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "message", frame.Kind)
		require.Equal(t, 1, frame.ID)
		require.Equal(t, []string{"in-flight-write"}, frame.Parts)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
		}()
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, 1, res.MessagesSent)
	})

	t.Run("open_session_cancellation_during_in_progress_write_settles_transport_error", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(doRelease)
		idleCh := make(chan IdleEvent, 4)

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Lease:        2 * time.Second,
					Heartbeat:    500 * time.Millisecond,
					Grace:        300 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"message"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Authority: &grant{},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		dec := json.NewDecoder(conn)

		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		cancelCtx, cancel := context.WithCancel(t.Context())
		type sendRes struct {
			id  int
			err error
		}
		sendDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(cancelCtx, Message{Parts: []string{"broken-write"}})
			sendDone <- sendRes{id: id, err: err}
		}()

		<-entered
		cancel()

		// Sent means queued: SendMessage committed (1, nil) at choice
		// when queued; the subsequent broken write ends the session with ErrTransport.
		out := <-sendDone
		require.NoError(t, out.err)
		require.Equal(t, 1, out.id)

		_ = conn.Close()
		doRelease()
		_, waitErr := sess.Wait()
		require.ErrorIs(t, waitErr, ErrTransport)
	})
}

func TestSessionCleanShutdownPreservesCallbackFailuresAndNotSent(t *testing.T) {
	t.Run("independent_callback_failure_before_exited_is_preserved", func(t *testing.T) {
		entered := make(chan struct{})
		returned := make(chan struct{})
		cbErr := errors.New("upstream ledger error during teardown")
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(entered)
				<-ctx.Done()
				defer close(returned)
				return SessionModelResponse{}, SessionCallbackError{
					Independent: cbErr,
					Interrupted: true,
					NotSent:     true,
				}
			},
			nil, nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-entered

		shutCh := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutCh <- struct {
				res SessionResult
				err error
			}{res, err}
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
		<-returned
		// Allow superviseSession loop to observe doneCh before exited arrives.
		time.Sleep(25 * time.Millisecond)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutCh
		require.NoError(t, out.err, "cancelled callback fault must not turn clean shutdown into an error")
		require.NotEmpty(t, out.res.LateFaults)
		require.ErrorIs(t, out.res.LateFaults[0], cbErr)
		require.ErrorIs(t, out.res.LateFaults[0], ErrProvider)
		var ae *AttemptError
		require.ErrorAs(t, out.res.LateFaults[0], &ae)
		require.True(t, ae.NotSent)
		require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
		require.NotNil(t, out.res.Evidence)
	})

	t.Run("independent_callback_failure_after_exited_in_completion_fence_is_preserved", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		lateErr := errors.New("late provider error in fence")
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(entered)
				<-ctx.Done()
				<-release
				return SessionModelResponse{}, SessionCallbackError{
					Independent: lateErr,
				}
			},
			nil, nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-entered

		shutCh := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutCh <- struct {
				res SessionResult
				err error
			}{res, err}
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

		// Send exited while callback is still running so it finishes in the external completion fence.
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		time.Sleep(25 * time.Millisecond)
		close(release)

		out := <-shutCh
		require.NoError(t, out.err, "cancelled callback fault must not turn clean shutdown into an error")
		require.NotEmpty(t, out.res.LateFaults)
		require.ErrorIs(t, out.res.LateFaults[0], lateErr)
		require.ErrorIs(t, out.res.LateFaults[0], ErrProvider)
		var ae *AttemptError
		require.ErrorAs(t, out.res.LateFaults[0], &ae)
		require.False(t, ae.NotSent)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
		require.NotNil(t, out.res.Evidence)
	})

	t.Run("not_sent_teardown_evidence_preserved_across_clean_shutdown", func(t *testing.T) {
		entered := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(entered)
				<-ctx.Done()
				return SessionModelResponse{}, SessionCallbackError{
					Interrupted: true,
					NotSent:     true,
				}
			},
			nil, nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-entered

		shutCh := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownIdle)
			shutCh <- struct {
				res SessionResult
				err error
			}{res, err}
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
		require.NoError(t, out.err, "NotSent from cancelled callback must not turn clean shutdown into an error")
		require.NotEmpty(t, out.res.LateFaults)
		var ae *AttemptError
		require.ErrorAs(t, out.res.LateFaults[0], &ae)
		require.True(t, ae.NotSent)
		require.Equal(t, ShutdownIdle, out.res.ShutdownReason)
		require.NotNil(t, out.res.Evidence)
	})

	t.Run("plain_teardown_interruption_without_not_sent_still_succeeds", func(t *testing.T) {
		entered := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(entered)
				<-ctx.Done()
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-entered

		shutCh := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownIdle)
			shutCh <- struct {
				res SessionResult
				err error
			}{res, err}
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
		require.NotNil(t, out.res.Evidence)
	})
}

func TestSupervisorsPopulateExitAndOOMEvidenceOnFailure(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("attempt_cli_exit_failure_populates_evidence_and_reason", func(t *testing.T) {
		conn, _, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Text: "ok"}, CallbackError{}
		}, noTool, &grant{})
		send(t, conn, `{"kind":"failure","reason":"cli_exit","evidence":{"code":42,"sent":false}}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrCLIExit)
		require.Equal(t, "cli_exit", got.result.Reason)
		require.NotNil(t, got.result.Evidence)
		require.NotNil(t, got.result.Evidence.Code)
		require.Equal(t, 42, *got.result.Evidence.Code)
		require.NotNil(t, got.result.Evidence.Sent)
		require.False(t, *got.result.Evidence.Sent)
	})

	t.Run("attempt_oom_failure_populates_evidence_and_reason", func(t *testing.T) {
		conn, _, done := session(t, func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Text: "ok"}, CallbackError{}
		}, noTool, &grant{})
		send(t, conn, `{"kind":"failure","reason":"oom","evidence":{"signal":9,"sent":false,"before":0,"after":1}}`)
		got := <-done
		require.ErrorIs(t, got.err, ErrOOM)
		require.Equal(t, "oom", got.result.Reason)
		require.NotNil(t, got.result.Evidence)
		require.NotNil(t, got.result.Evidence.Signal)
		require.Equal(t, 9, *got.result.Evidence.Signal)
		require.NotNil(t, got.result.Evidence.Before)
		require.Equal(t, uint64(0), *got.result.Evidence.Before)
		require.NotNil(t, got.result.Evidence.After)
		require.Equal(t, uint64(1), *got.result.Evidence.After)
	})

	t.Run("session_cli_exit_failure_populates_evidence_and_reason", func(t *testing.T) {
		sess, conn, _ := startTestSession(t, noopModel, nil, nil, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		send(t, conn, `{"kind":"failure","reason":"cli_exit","evidence":{"code":17,"sent":false}}`)
		res, err := sess.Wait()
		require.ErrorIs(t, err, ErrCLIExit)
		require.Equal(t, "cli_exit", res.Reason)
		require.NotNil(t, res.Evidence)
		require.NotNil(t, res.Evidence.Code)
		require.Equal(t, 17, *res.Evidence.Code)
	})

	t.Run("session_oom_failure_populates_evidence_and_reason", func(t *testing.T) {
		sess, conn, _ := startTestSession(t, noopModel, nil, nil, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		send(t, conn, `{"kind":"failure","reason":"oom","evidence":{"signal":9,"sent":false,"before":1,"after":2}}`)
		res, err := sess.Wait()
		require.ErrorIs(t, err, ErrOOM)
		require.Equal(t, "oom", res.Reason)
		require.NotNil(t, res.Evidence)
		require.NotNil(t, res.Evidence.Signal)
		require.Equal(t, 9, *res.Evidence.Signal)
		require.NotNil(t, res.Evidence.After)
		require.Equal(t, uint64(2), *res.Evidence.After)
	})

	t.Run("session_exited_populates_evidence_even_when_commit_authority_fails", func(t *testing.T) {
		g := &grant{}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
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
		// Revoke authority right before exited arrives.
		g.lost.Store(true)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.ErrorIs(t, err, ErrLease)
		require.Empty(t, res.ShutdownReason, "unauthorized shutdown must not commit ShutdownReason")
		require.Equal(t, "cli_exit", res.Reason)
		require.NotNil(t, res.Evidence)
	})
}

type secretErrorSessionCodec struct {
	syntheticSessionCodec
	verifyErr error
}

func (c secretErrorSessionCodec) VerifySession(route, query string, body json.RawMessage, in SessionInput) (VerifiedRequest, error) {
	return VerifiedRequest{}, c.verifyErr
}

func TestSessionRequestErrorMessagesArePublicBoundedAndRetainInternalCause(t *testing.T) {
	t.Run("verification_error_string_does_not_cross_into_sandbox", func(t *testing.T) {
		secretErr := fmt.Errorf("internal secret token=sk-live-secret-999: %w", ErrAuxiliary)
		peer := make(chan net.Conn, 1)
		digest := "sha256:" + strings.Repeat("c", 64)
		h := SessionHost{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        500 * time.Millisecond,
					LeaseCeiling: 10 * time.Second,
				},
				Starter: syntheticStarter{peer},
				Codec:   secretErrorSessionCodec{verifyErr: secretErr},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				t.Fatal("model must not be called when verification fails")
				return SessionModelResponse{}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		require.NoError(t, err)
		conn := <-peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		var resp Response
		require.NoError(t, dec.Decode(&resp))
		require.Equal(t, "request_error", resp.Kind)
		require.Equal(t, 403, resp.Status)
		require.Equal(t, "auxiliary", resp.Category)
		require.NotContains(t, resp.Message, "sk-live-secret-999")
		require.NotContains(t, resp.Message, "internal secret")
		require.LessOrEqual(t, len(resp.Message), 256)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
		}()
		for {
			require.NoError(t, dec.Decode(&resp))
			if resp.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", resp.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)
		require.Len(t, res.RequestErrors, 1)
		require.Equal(t, 1, res.RequestErrors[0].RequestID)
		require.Equal(t, "auxiliary", res.RequestErrors[0].Category)
		require.Equal(t, 403, res.RequestErrors[0].Status)
		require.ErrorIs(t, res.RequestErrors[0].Cause, secretErr)
	})

	t.Run("oversized_and_multiline_callback_messages_are_bounded_and_sanitized", func(t *testing.T) {
		var count atomic.Int32
		cause1 := errors.New("raw provider trace with secret-db-host")
		cause2 := errors.New("internal stack trace")
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				n := count.Add(1)
				if n == 1 {
					return SessionModelResponse{}, SessionCallbackError{
						Independent:   cause1,
						RequestScoped: true,
						Status:        429,
						Category:      "provider",
						PublicMessage: strings.Repeat("x", 1024),
					}
				}
				return SessionModelResponse{}, SessionCallbackError{
					Independent:   cause2,
					RequestScoped: true,
					Status:        400,
					Category:      "request",
					PublicMessage: "line1\nline2-secret",
				}
			},
			nil, nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		require.Equal(t, "request_error", r1.Kind)
		require.LessOrEqual(t, len(r1.Message), MaxPublicErrorMessage)
		require.Equal(t, PublicFaultMessage("provider"), r1.Message)
		require.NotContains(t, r1.Message, "xxxx")

		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "request_error", r2.Kind)
		require.Equal(t, PublicFaultMessage("request"), r2.Message)
		require.NotContains(t, r2.Message, "\n")
		require.NotContains(t, r2.Message, "line2-secret")

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
		}()
		var shut Response
		for {
			require.NoError(t, dec.Decode(&shut))
			if shut.Kind == "heartbeat" {
				continue
			}
			break
		}
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Len(t, res.RequestErrors, 2)
		require.ErrorIs(t, res.RequestErrors[0].Cause, cause1)
		require.ErrorIs(t, res.RequestErrors[1].Cause, cause2)
	})

	t.Run("decode_response_rejects_oversized_or_control_request_error_message", func(t *testing.T) {
		over := `{"kind":"request_error","id":1,"category":"request","message":"` + strings.Repeat("a", MaxPublicErrorMessage+1) + `"}`
		_, err := DecodeResponse([]byte(over))
		require.ErrorIs(t, err, ErrFrame)

		multiline := `{"kind":"request_error","id":1,"category":"request","message":"a\nb"}`
		_, err = DecodeResponse([]byte(multiline))
		require.ErrorIs(t, err, ErrFrame)

		valid := `{"kind":"request_error","id":1,"category":"request","status":400,"message":"blocked by policy"}`
		resp, err := DecodeResponse([]byte(valid))
		require.NoError(t, err)
		require.Equal(t, "blocked by policy", resp.Message)
	})
}

func TestSessionTurnIdleStatusValidationAndPropagation(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("propagates_ready_completed_failed_interrupted_and_omitted_default", func(t *testing.T) {
		idles := make(chan IdleEvent, 8)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idles <- ev }, &grant{}, nil)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		ev := <-idles
		require.Equal(t, IdleEvent{LastMessageID: 0, Status: TurnReady}, ev)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)
		ev = <-idles
		require.Equal(t, IdleEvent{LastMessageID: 0, Status: TurnReady}, ev)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"failed"}`)
		ev = <-idles
		require.Equal(t, IdleEvent{LastMessageID: 0, Status: TurnFailed}, ev)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"interrupted"}`)
		ev = <-idles
		require.Equal(t, IdleEvent{LastMessageID: 0, Status: TurnInterrupted}, ev)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`)
		ev = <-idles
		require.Equal(t, IdleEvent{LastMessageID: 0, Status: TurnCompleted}, ev)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
		}()
		var shut Response
		for {
			require.NoError(t, dec.Decode(&shut))
			if shut.Kind == "heartbeat" {
				continue
			}
			break
		}
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		_, err := sess.Wait()
		require.NoError(t, err)
	})

	t.Run("rejects_unknown_turn_idle_status_with_ErrFrame", func(t *testing.T) {
		for _, badStatus := range []string{"unknown", "inProgress", ""} {
			t.Run("status_"+badStatus, func(t *testing.T) {
				sess, conn, _ := startTestSession(t, noopModel, nil, nil, &grant{}, nil)
				send(t, conn, fmt.Sprintf(`{"kind":"turn_idle","last_message_id":0,"active":0,"status":%q}`, badStatus))
				_, err := sess.Wait()
				require.ErrorIs(t, err, ErrFrame)
			})
		}
	})
}

type blockingWriteInstance struct {
	net.Conn
	blockSubstr string
	entered     chan struct{}
	release     chan struct{}
	closed      chan struct{}
	enterOnce   sync.Once
	closeOnce   sync.Once
}

func (b *blockingWriteInstance) Name() string { return "blocking-write" }
func (b *blockingWriteInstance) OOMKilled(context.Context) (bool, int, error) {
	return false, 0, nil
}
func (b *blockingWriteInstance) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return b.Conn.Close()
}
func (b *blockingWriteInstance) Write(p []byte) (int, error) {
	if b.blockSubstr != "" && strings.Contains(string(p), b.blockSubstr) {
		b.enterOnce.Do(func() { close(b.entered) })
		select {
		case <-b.release:
		case <-b.closed:
			return 0, io.ErrClosedPipe
		}
	}
	return b.Conn.Write(p)
}

type blockingWriteStarter struct {
	peer        chan<- net.Conn
	blockSubstr string
	entered     chan struct{}
	release     chan struct{}
}

func (s blockingWriteStarter) Start(_ context.Context, _ Isolation) (Instance, error) {
	hostEnd, workerEnd := net.Pipe()
	s.peer <- workerEnd
	return &blockingWriteInstance{
		Conn:        hostEnd,
		blockSubstr: s.blockSubstr,
		entered:     s.entered,
		release:     s.release,
		closed:      make(chan struct{}),
	}, nil
}

type uncooperativeBlockingAuthority struct {
	blockCheck      atomic.Bool
	blockCheckLease atomic.Bool
	entered         chan struct{}
	enterOnce       sync.Once
	release         chan struct{}
}

func (a *uncooperativeBlockingAuthority) Check(_ context.Context) error {
	if a.blockCheck.Load() {
		a.enterOnce.Do(func() { close(a.entered) })
		<-a.release
	}
	return nil
}

func (a *uncooperativeBlockingAuthority) CheckLease(_ context.Context) error {
	if a.blockCheckLease.Load() {
		a.enterOnce.Do(func() { close(a.entered) })
		<-a.release
	}
	return nil
}

func TestSessionGraceInterruptsStalledShutdownAndChecks(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("stalled_shutdown_write_unblocked_by_close", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    500 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"shutdown"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		shutStart := time.Now()
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		elapsed := time.Since(shutStart)
		<-entered

		require.ErrorIs(t, err, ErrTransport)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled shutdown write must be interrupted by Grace")
	})

	t.Run("stalled_authority_check_in_begin_shutdown_interrupted_by_grace", func(t *testing.T) {
		auth := &uncooperativeBlockingAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() { close(auth.release) })

		sess, conn, _ := startTestSession(t, noopModel, nil, nil, auth, func(cfg *Config) {
			cfg.Heartbeat = 200 * time.Millisecond
			cfg.Lease = 2 * time.Second
			cfg.Grace = 50 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		auth.blockCheck.Store(true)
		shutStart := time.Now()
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		elapsed := time.Since(shutStart)
		<-auth.entered

		require.ErrorIs(t, err, ErrTransport)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled beginShutdown Check must not outlast Grace")
	})

	t.Run("stalled_beat_check_lease_during_closing_interrupted_by_grace", func(t *testing.T) {
		auth := &uncooperativeBlockingAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() { close(auth.release) })

		sess, conn, dec := startTestSession(t, noopModel, nil, nil, auth, func(cfg *Config) {
			cfg.Heartbeat = 15 * time.Millisecond
			cfg.Lease = 2 * time.Second
			cfg.Grace = 60 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		shutStart := time.Now()
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownIdle)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()

		var f Response
		for {
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "shutdown" {
				auth.blockCheckLease.Store(true)
				break
			}
		}
		<-auth.entered
		out := <-shutDone
		elapsed := time.Since(shutStart)

		require.ErrorIs(t, out.err, ErrTransport)
		require.Empty(t, out.res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled Closing CheckLease must not outlast Grace")
	})

	t.Run("stalled_exited_authority_check_during_closing_interrupted_by_grace", func(t *testing.T) {
		auth := &uncooperativeBlockingAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() { close(auth.release) })

		sess, conn, dec := startTestSession(t, noopModel, nil, nil, auth, func(cfg *Config) {
			cfg.Heartbeat = 200 * time.Millisecond
			cfg.Lease = 2 * time.Second
			cfg.Grace = 50 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		shutStart := time.Now()
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()

		var f Response
		for {
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "shutdown" {
				break
			}
		}
		auth.blockCheck.Store(true)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		<-auth.entered

		out := <-shutDone
		elapsed := time.Since(shutStart)

		require.ErrorIs(t, out.err, ErrTransport)
		require.Empty(t, out.res.ShutdownReason, "grace expiry during exited authority check must not commit ShutdownReason")
		require.Less(t, elapsed, 400*time.Millisecond, "stalled exited Check must not outlast Grace")
	})

	t.Run("stalled_refuse_write_interrupted_by_grace", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"refuse"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		startWait := time.Now()
		send(t, conn, `{"kind":"tool","id":1,"name":"lookup","body":{"k":"v"}}`)
		<-entered
		_, err = sess.Wait()
		elapsed := time.Since(startWait)

		require.ErrorIs(t, err, ErrTool)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled refuse write must not outlast Grace")
	})

	t.Run("stalled_beat_check_lease_during_refusal_pending_interrupted_by_grace", func(t *testing.T) {
		auth := &uncooperativeBlockingAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() { close(auth.release) })

		sess, conn, dec := startTestSession(t, noopModel, nil, nil, auth, func(cfg *Config) {
			cfg.Heartbeat = 15 * time.Millisecond
			cfg.Lease = 2 * time.Second
			cfg.Grace = 60 * time.Millisecond
			cfg.LeaseCeiling = 5 * time.Second
		})

		startWait := time.Now()
		send(t, conn, `{"kind":"tool","id":1,"name":"lookup","body":{"k":"v"}}`)
		var f Response
		for {
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "refuse" {
				auth.blockCheckLease.Store(true)
				break
			}
		}
		<-auth.entered
		_, err := sess.Wait()
		elapsed := time.Since(startWait)

		require.ErrorIs(t, err, ErrTool)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled RefusalPending CheckLease must not outlast Grace")
	})

	t.Run("attempt_mode_stalled_refuse_write_interrupted_by_grace", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		cause := errors.New("provider failure")
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:     digest,
					Heartbeat: 200 * time.Millisecond,
					Lease:     2 * time.Second,
					Grace:     50 * time.Millisecond,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"refuse"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticCodec{},
			},
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{}, CallbackError{Independent: cause}
			},
			Tool:      noTool,
			Authority: &grant{},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := h.Run(ctx, sample())
			done <- err
		}()
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		startWait := time.Now()
		send(t, conn, inferFrame)
		<-entered
		err := <-done
		elapsed := time.Since(startWait)

		require.ErrorIs(t, err, ErrProvider)
		require.ErrorIs(t, err, cause)
		require.Less(t, elapsed, 400*time.Millisecond, "attempt-mode stalled refuse write must not outlast Grace")
	})
}

type gatingRenewAuthority struct {
	mu      sync.Mutex
	gate    bool
	entered chan struct{}
	release chan struct{}
}

func (a *gatingRenewAuthority) arm() {
	a.mu.Lock()
	a.gate = true
	a.mu.Unlock()
}

func (a *gatingRenewAuthority) Check(ctx context.Context) error      { return context.Cause(ctx) }
func (a *gatingRenewAuthority) CheckLease(ctx context.Context) error { return context.Cause(ctx) }
func (a *gatingRenewAuthority) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	a.mu.Lock()
	g := a.gate
	if g {
		a.gate = false
	}
	a.mu.Unlock()
	if g {
		close(a.entered)
		select {
		case <-a.release:
		case <-ctx.Done():
			return time.Time{}, context.Cause(ctx)
		}
	}
	return time.Now().Add(dur), nil
}

func TestSessionShutdownDuringBlockingCheckPreventsDispatchAndDelivery(t *testing.T) {
	t.Run("shutdown_during_infer_authority_check_prevents_model_dispatch", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		var modelCalls atomic.Int32
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalls.Add(1)
				return SessionModelResponse{Answer: &Answer{Text: "must-not-run"}}, SessionCallbackError{}
			},
			nil, nil, g, nil,
		)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		g.arm()
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-g.entered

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
		time.Sleep(15 * time.Millisecond)
		close(g.release)

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind, "shutdown during infer Check must prevent model dispatch")
		require.Equal(t, string(ShutdownForceDrain), frame.Reason)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownForceDrain, out.res.ShutdownReason)
		require.Zero(t, modelCalls.Load(), "model callback must not run after shutdown requested during Check")
		require.Equal(t, 0, out.res.ModelCalls)
		require.Equal(t, 0, out.res.Calls)
	})

	t.Run("shutdown_during_tool_authority_check_prevents_tool_dispatch", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		var toolCalls atomic.Int32
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{
					Calls: []Call{{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
				}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolCalls.Add(1)
				return ToolResult{Text: "must-not-run"}, SessionCallbackError{}
			},
			nil, g, nil,
		)

		// Authorize a tool call via turn 1 model reply.
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		var r1 Response
		for {
			require.NoError(t, dec.Decode(&r1))
			if r1.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "reply", r1.Kind)

		// Gate Authority.Check during tool admission.
		g.arm()
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`)
		<-g.entered

		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		time.Sleep(15 * time.Millisecond)
		close(g.release)

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind, "shutdown during tool Check must prevent tool dispatch")
		require.Equal(t, string(ShutdownNoLongerNeeded), frame.Reason)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
		require.Zero(t, toolCalls.Load(), "tool callback must not run after shutdown requested during Check")
		require.Equal(t, 0, out.res.ToolCalls)
		require.Equal(t, 1, out.res.Calls)
	})

	t.Run("shutdown_during_doneCh_authority_check_prevents_reply_delivery", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		modelEntered := make(chan struct{})
		modelRelease := make(chan struct{})
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(modelEntered)
				<-modelRelease
				return SessionModelResponse{
					Calls: []Call{{ID: "call-2", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
				}, SessionCallbackError{}
			},
			nil, nil, g, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-modelEntered
		// Arm Check so it blocks in case outcome := <-doneCh before sending reply.
		g.arm()
		close(modelRelease)
		<-g.entered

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
		time.Sleep(15 * time.Millisecond)
		close(g.release)

		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind, "shutdown during doneCh Check must prevent reply delivery")
		require.Equal(t, string(ShutdownCompleted), frame.Reason)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
	})

	t.Run("shutdown_during_beat_renew_prevents_post_shutdown_heartbeat", func(t *testing.T) {
		g := &gatingRenewAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil, nil, g, func(cfg *Config) {
				cfg.Heartbeat = 15 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
			},
		)

		g.arm()
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		<-g.entered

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
		time.Sleep(15 * time.Millisecond)
		close(g.release)

		var frame Response
		require.NoError(t, dec.Decode(&frame))
		require.Equal(t, "shutdown", frame.Kind, "shutdown during RenewLease must prevent emitting a post-shutdown heartbeat")
		require.Equal(t, string(ShutdownIdle), frame.Reason)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownIdle, out.res.ShutdownReason)
	})

	t.Run("concurrent_shutdown_racing_dispatch_commitment_is_serialized", func(t *testing.T) {
		for range 30 {
			g := &gatingCheckAuthority{
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			obs := newShutdownDispatchObserver()
			var invoked atomic.Int32
			sess, conn, dec := startTestSessionWithHooks(t,
				func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					invoked.Add(1)
					select {
					case <-ctx.Done():
						return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
					default:
						return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
					}
				},
				nil, nil, g, nil, obs.hooks(),
			)

			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
			time.Sleep(5 * time.Millisecond)

			g.arm()
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
			<-g.entered

			// Request shutdown strictly before releasing Authority.Check so any
			// post-check commitment must observe owner shutdown acceptance.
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
			select {
			case <-obs.shutAcceptedCh:
			case <-time.After(time.Second):
				close(g.release)
				t.Fatal("owner did not accept shutdown")
			}
			close(g.release)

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
			out := <-shutDone
			require.NoError(t, out.err)
			require.Equal(t, int32(1), obs.shutAcceptCount.Load(), "owner must accept shutdown once")
			require.False(t, obs.dispatchAfterShutdown.Load(), "owner must never dispatch callback after shutdown acceptance")
			require.Zero(t, obs.modelDispatched.Load(), "model callback must never dispatch after shutdown acceptance")
			require.Zero(t, invoked.Load(), "model callback must never start after shutdown acceptance")
			require.Equal(t, 0, out.res.ModelCalls)
			require.Equal(t, 0, out.res.Calls)
		}
	})
}

type gatingVerifySessionCodec struct {
	syntheticSessionCodec
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *gatingVerifySessionCodec) VerifySession(route, query string, body json.RawMessage, in SessionInput) (VerifiedRequest, error) {
	c.once.Do(func() {
		close(c.entered)
		<-c.release
	})
	return c.syntheticSessionCodec.VerifySession(route, query, body, in)
}

func TestSessionShutdownSerializesCallbackAdmissionAndCancellation(t *testing.T) {
	t.Run("shutdown_during_verify_session_prevents_model_dispatch_and_counting", func(t *testing.T) {
		vc := &gatingVerifySessionCodec{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		var modelCalls atomic.Int32
		peer := make(chan net.Conn, 1)
		digest := "sha256:" + strings.Repeat("a", 64)
		h := SessionHost{
			Profile: Profile{
				ID: "fixture", Policy: digest, Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        500 * time.Millisecond,
					LeaseCeiling: 10 * time.Second,
				},
				Starter: syntheticStarter{peer},
				Codec:   vc,
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalls.Add(1)
				return SessionModelResponse{Answer: &Answer{Text: "must-not-run"}}, SessionCallbackError{}
			},
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), SessionInput{
			Instructions:  "Work.",
			Model:         "test-model",
			AllowedModels: []string{"test-model"},
			MaxTokens:     1024,
		})
		require.NoError(t, err)
		conn := <-peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-vc.entered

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
		require.Eventually(t, func() bool {
			return errors.Is(sess.Pause(), ErrSessionClosed)
		}, time.Second, time.Millisecond)
		close(vc.release)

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

		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownForceDrain, out.res.ShutdownReason)
		require.Zero(t, modelCalls.Load(), "model callback must not run after shutdown during VerifySession")
		require.Equal(t, 0, out.res.ModelCalls, "unadmitted infer must not count toward ModelCalls")
		require.Equal(t, 0, out.res.Calls, "unadmitted infer must not count toward Calls")
	})

	t.Run("shutdown_request_cancels_admitted_model_before_begin_shutdown_check", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		modelEntered := make(chan struct{})
		ctxCanceled := make(chan error, 1)
		sess, conn, dec := startTestSession(t,
			func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				close(modelEntered)
				<-ctx.Done()
				ctxCanceled <- context.Cause(ctx)
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			},
			nil, nil, g, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-modelEntered

		// Block beginShutdown's Authority.Check so only immediate cancellation
		// during shutdown.request can cancel the admitted callback's context.
		g.arm()
		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		<-g.entered

		select {
		case cause := <-ctxCanceled:
			require.ErrorIs(t, cause, ErrTeardown)
		case <-time.After(150 * time.Millisecond):
			close(g.release)
			t.Fatal("admitted model callback context was not canceled immediately on shutdown request")
		}

		close(g.release)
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
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
		require.Equal(t, 1, out.res.ModelCalls)
		require.Equal(t, 1, out.res.Calls)
	})

	t.Run("shutdown_request_cancels_admitted_tool_before_begin_shutdown_check", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		toolEntered := make(chan struct{})
		ctxCanceled := make(chan error, 1)
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{
					Calls: []Call{{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
				}, SessionCallbackError{}
			},
			func(ctx context.Context, _ Call) (ToolResult, SessionCallbackError) {
				close(toolEntered)
				<-ctx.Done()
				ctxCanceled <- context.Cause(ctx)
				return ToolResult{}, SessionCallbackError{Interrupted: true}
			},
			nil, g, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		var r1 Response
		for {
			require.NoError(t, dec.Decode(&r1))
			if r1.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "reply", r1.Kind)

		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`)
		<-toolEntered

		g.arm()
		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		<-g.entered

		select {
		case cause := <-ctxCanceled:
			require.ErrorIs(t, cause, ErrTeardown)
		case <-time.After(150 * time.Millisecond):
			close(g.release)
			t.Fatal("admitted tool callback context was not canceled immediately on shutdown request")
		}

		close(g.release)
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
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownNoLongerNeeded, out.res.ShutdownReason)
		require.Equal(t, 1, out.res.ModelCalls)
		require.Equal(t, 1, out.res.ToolCalls)
		require.Equal(t, 2, out.res.Calls)
	})

	t.Run("racing_shutdown_and_tool_admission_serializes_cancel_before_shutdown_accepted", func(t *testing.T) {
		for range 30 {
			obs := newShutdownDispatchObserver()
			var invoked atomic.Int32
			var sawUncanceledAfterShutdown atomic.Bool
			var ranAfterShutdownReturn atomic.Bool
			var shutReturned atomic.Bool
			var sess *Session
			startGate := make(chan struct{})
			sess, conn, dec := startTestSessionWithHooks(t,
				func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return SessionModelResponse{
						Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
					}, SessionCallbackError{}
				},
				func(cbCtx context.Context, _ Call) (ToolResult, SessionCallbackError) {
					invoked.Add(1)
					if obs.shutAccepted.Load() && cbCtx.Err() == nil {
						sawUncanceledAfterShutdown.Store(true)
					}
					if shutReturned.Load() {
						ranAfterShutdownReturn.Store(true)
					}
					return ToolResult{Text: "ok"}, SessionCallbackError{}
				},
				nil, &grant{}, nil, obs.hooks(),
			)

			// Authorize c1 via infer #1.
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
			var r1 Response
			for {
				require.NoError(t, dec.Decode(&r1))
				if r1.Kind == "heartbeat" {
					continue
				}
				break
			}
			require.Equal(t, "reply", r1.Kind)

			shutDone := make(chan struct {
				res SessionResult
				err error
			}, 1)
			go func() {
				<-startGate
				res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
				shutReturned.Store(true)
				shutDone <- struct {
					res SessionResult
					err error
				}{res, err}
			}()
			reqSent := make(chan error, 1)
			go func() {
				<-startGate
				_, err := io.WriteString(conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`+"\n")
				reqSent <- err
			}()
			close(startGate)

			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "shutdown" {
					break
				}
			}
			require.NoError(t, <-reqSent)
			send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			out := <-shutDone
			require.NoError(t, out.err)
			require.Equal(t, int32(1), obs.shutAcceptCount.Load())
			require.False(t, obs.dispatchAfterShutdown.Load(), "owner must never dispatch tool callback after shutdown acceptance")
			require.False(t, sawUncanceledAfterShutdown.Load(), "admitted tool callback must never observe shutdown acceptance with uncanceled context")
			require.False(t, ranAfterShutdownReturn.Load(), "admitted tool callback must never run after Shutdown returns")
			require.Equal(t, int(obs.toolDispatched.Load()), int(invoked.Load()))
			require.Equal(t, int(invoked.Load()), out.res.ToolCalls)
			require.Equal(t, 1+int(invoked.Load()), out.res.Calls)
		}
	})

	t.Run("racing_shutdown_and_model_admission_serializes_cancel_before_shutdown_accepted", func(t *testing.T) {
		for range 30 {
			obs := newShutdownDispatchObserver()
			var invoked atomic.Int32
			var sawUncanceledAfterShutdown atomic.Bool
			var ranAfterShutdownReturn atomic.Bool
			var shutReturned atomic.Bool
			var sess *Session
			startGate := make(chan struct{})
			sess, conn, dec := startTestSessionWithHooks(t,
				func(cbCtx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					invoked.Add(1)
					if obs.shutAccepted.Load() && cbCtx.Err() == nil {
						sawUncanceledAfterShutdown.Store(true)
					}
					if shutReturned.Load() {
						ranAfterShutdownReturn.Store(true)
					}
					return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
				},
				nil, nil, &grant{}, nil, obs.hooks(),
			)

			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
			time.Sleep(5 * time.Millisecond)

			shutDone := make(chan struct {
				res SessionResult
				err error
			}, 1)
			go func() {
				<-startGate
				res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
				shutReturned.Store(true)
				shutDone <- struct {
					res SessionResult
					err error
				}{res, err}
			}()
			reqSent := make(chan error, 1)
			go func() {
				<-startGate
				_, err := io.WriteString(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`+"\n")
				reqSent <- err
			}()
			close(startGate)

			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "shutdown" {
					break
				}
			}
			require.NoError(t, <-reqSent)
			send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			out := <-shutDone
			require.NoError(t, out.err)
			require.Equal(t, int32(1), obs.shutAcceptCount.Load())
			require.False(t, obs.dispatchAfterShutdown.Load(), "owner must never dispatch model callback after shutdown acceptance")
			require.False(t, sawUncanceledAfterShutdown.Load(), "admitted model callback must never observe shutdown acceptance with uncanceled context")
			require.False(t, ranAfterShutdownReturn.Load(), "admitted model callback must never run after Shutdown returns")
			require.Equal(t, int(obs.modelDispatched.Load()), int(invoked.Load()))
			require.Equal(t, int(invoked.Load()), out.res.ModelCalls)
			require.Equal(t, int(invoked.Load()), out.res.Calls)
		}
	})
}

func TestSessionOwnerSerializesShutdownWithoutBlockingOnChecks(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("shutdown_in_starting_immediately_fails_queued_message_while_check_lease_blocks", func(t *testing.T) {
		g := &gatingLeaseCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() {
			select {
			case <-g.release:
			default:
				close(g.release)
			}
		})
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, g, func(cfg *Config) {
			cfg.Heartbeat = 40 * time.Millisecond
			cfg.Lease = 2 * time.Second
			cfg.Grace = 500 * time.Millisecond
		})

		gotFrames := make(chan Response, 8)
		go func() {
			defer close(gotFrames)
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					continue
				}
				gotFrames <- f
			}
		}()

		msgErr := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"queued"}})
			msgErr <- err
		}()
		time.Sleep(10 * time.Millisecond)

		g.arm()
		<-g.entered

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

		// Owner goroutine must process Shutdown and reject queued messages immediately
		// without blocking behind the in-flight CheckLease call.
		select {
		case err := <-msgErr:
			require.ErrorIs(t, err, ErrSessionClosed)
		case <-time.After(200 * time.Millisecond):
			t.Fatal("queued SendMessage was not failed while CheckLease was blocked")
		}

		close(g.release)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		frame := <-gotFrames
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownForceDrain, out.res.ShutdownReason)
	})

	t.Run("shutdown_cancels_blocked_infer_authority_check_and_sends_shutdown_immediately", func(t *testing.T) {
		g := &gatingCheckAuthority{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		t.Cleanup(func() {
			select {
			case <-g.release:
			default:
				close(g.release)
			}
		})
		var modelCalls atomic.Int32
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalls.Add(1)
				return SessionModelResponse{Answer: &Answer{Text: "must-not-run"}}, SessionCallbackError{}
			},
			nil, nil, g, nil,
		)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		g.arm()
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-g.entered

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

		// Without releasing g.release, Shutdown must cancel infer's Check context
		// and emit the shutdown frame immediately.
		frameCh := make(chan Response, 1)
		go func() {
			var f Response
			for {
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "heartbeat" {
					continue
				}
				frameCh <- f
				return
			}
		}()
		select {
		case frame := <-frameCh:
			require.Equal(t, "shutdown", frame.Kind)
			require.Equal(t, string(ShutdownForceDrain), frame.Reason)
		case <-time.After(250 * time.Millisecond):
			t.Fatal("shutdown frame was blocked behind infer Authority.Check")
		}

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownForceDrain, out.res.ShutdownReason)
		require.Zero(t, modelCalls.Load())
		require.Equal(t, 0, out.res.ModelCalls)
		require.Equal(t, 0, out.res.Calls)
	})
}

func TestSessionCallbackAdmissionSerializedWithShutdown(t *testing.T) {
	t.Run("canceled_owner_ctx_prevents_model_reservation_and_invocation", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(ErrLease)

		var invoked atomic.Int32
		owner := &sessionOwner{
			lc:     leaseControllerForTest(t, contextAuthority{}),
			ctx:    ctx,
			cancel: cancel,
			h: SessionHost{Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				invoked.Add(1)
				return SessionModelResponse{}, SessionCallbackError{}
			}},
			sc:          syntheticSessionCodec{},
			limits:      Limits{MaxModelCalls: 8, MaxFrame: DefaultMaxFrame},
			ops:         make(chan sessionOp, 4),
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionOpen,
			reqStates:   map[int]reqState{1: reqActive},
			inFlight:    map[int]*inFlightCall{},
		}
		// A passing check that lands after cancellation ends the session too.
		require.ErrorIs(t, requestAuthDone(owner, Event{Kind: "infer", ID: 1}, outAuthDoneOp{verified: true, req: SessionModelRequest{RequestID: 1}}), ErrLease)
		// A check that reports the cancellation ends the session with its cause.
		err := requestAuthDone(owner, Event{Kind: "infer", ID: 1}, outAuthDoneOp{err: context.Canceled})
		require.ErrorIs(t, err, ErrLease)
		require.Equal(t, 0, owner.modelCallsReserved, "canceled owner context must not reserve model call budget")
		require.Empty(t, owner.inFlight, "an undispatched infer must not be tracked in flight")
		require.Zero(t, invoked.Load())
	})

	t.Run("canceled_owner_ctx_prevents_tool_claim_and_invocation", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(ErrLease)

		ledger := newCallLedger()
		tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
		prep, err := ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(prep)

		var invoked atomic.Int32
		owner := &sessionOwner{
			lc:     leaseControllerForTest(t, contextAuthority{}),
			ctx:    ctx,
			cancel: cancel,
			h: SessionHost{Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				invoked.Add(1)
				return ToolResult{}, SessionCallbackError{}
			}},
			limits:      Limits{MaxFrame: DefaultMaxFrame},
			ops:         make(chan sessionOp, 4),
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionOpen,
			reqStates:   map[int]reqState{2: reqActive},
			ledger:      ledger,
			inFlight:    map[int]*inFlightCall{},
		}
		toolEvent := Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"k":"v"}`)}
		// A passing check that lands after cancellation ends the session too.
		require.ErrorIs(t, requestAuthDone(owner, toolEvent, outAuthDoneOp{}), ErrLease)
		// A check that reports the cancellation ends the session with its cause.
		err = requestAuthDone(owner, toolEvent, outAuthDoneOp{err: context.Canceled})
		require.ErrorIs(t, err, ErrLease)
		require.Equal(t, 1, ledger.outstandingCount(), "canceled owner context must not consume ledger authorization")
		require.Empty(t, owner.inFlight, "an undispatched tool must not be tracked in flight")
		require.Zero(t, invoked.Load())
	})

	t.Run("canceled_owner_ctx_prevents_on_idle_invocation", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(ErrLease)

		var invoked atomic.Int32
		owner := &sessionOwner{
			lc:          leaseControllerForTest(t, contextAuthority{}),
			ctx:         ctx,
			cancel:      cancel,
			h:           SessionHost{OnIdle: func(_ IdleEvent) { invoked.Add(1) }},
			ops:         make(chan sessionOp, 4),
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionOpen,
		}
		owner.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnReady})
		require.Empty(t, owner.activeCallbacks)
		require.False(t, owner.idleActive, "canceled owner context must not dispatch OnIdle from enqueueIdle")
		require.Zero(t, invoked.Load())

		owner.idleActive = true
		owner.outbox = []*outItem{{kind: outIdle, idle: IdleEvent{LastMessageID: 0, Status: TurnCompleted}}}
		owner.onIdleDone(idleDoneOp{})
		require.Empty(t, owner.activeCallbacks)
		owner.sealFence()
		require.NoError(t, owner.fence.wait(t.Context()))
		require.False(t, owner.idleActive, "canceled owner context must not dispatch queued OnIdle from onIdleDone")
		require.Zero(t, invoked.Load())
	})

	t.Run("on_shutdown_cancels_in_flight_synchronously", func(t *testing.T) {
		for range 200 {
			ctx, cancel := context.WithCancelCause(t.Context())
			callCtx, callCancel := context.WithCancelCause(ctx)
			owner := &sessionOwner{
				lc:          leaseControllerForTest(t, contextAuthority{}),
				ctx:         ctx,
				cancel:      cancel,
				cfg:         Config{Grace: time.Second},
				ops:         make(chan sessionOp, 4),
				ownerExited: make(chan struct{}),
				fence:       newCallbackFence(),
				state:       sessionStarting,
				reqStates:   map[int]reqState{1: reqActive},
				inFlight:    map[int]*inFlightCall{1: {ctx: callCtx, cancel: callCancel}},
			}
			owner.onShutdown(shutdownOp{reason: ShutdownForceDrain})
			require.ErrorIs(t, context.Cause(callCtx), ErrTeardown, "in-flight callback context must be canceled synchronously by onShutdown")
			require.False(t, owner.isRequestActive(1))
			cancel(nil)
		}
	})

	t.Run("on_shutdown_replies_after_canceling_in_flight_and_marking_accepted", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		callCtx, callCancel := context.WithCancelCause(ctx)
		cancelEntered := make(chan struct{})
		owner := &sessionOwner{
			lc:          leaseControllerForTest(t, contextAuthority{}),
			ctx:         ctx,
			cancel:      cancel,
			cfg:         Config{Grace: time.Second},
			ops:         make(chan sessionOp, 4),
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionStarting,
			reqStates:   map[int]reqState{1: reqActive},
			inFlight: map[int]*inFlightCall{
				1: {
					ctx: callCtx,
					cancel: func(err error) {
						callCancel(err)
						close(cancelEntered)
					},
				},
			},
		}

		reply := make(chan error)
		done := make(chan struct{})
		go func() {
			defer close(done)
			owner.onShutdown(shutdownOp{reason: ShutdownForceDrain, reply: reply})
		}()

		select {
		case <-cancelEntered:
		case <-time.After(100 * time.Millisecond):
			<-reply
			<-done
			t.Fatal("onShutdown attempted to reply before canceling in-flight callbacks")
		}

		require.NoError(t, <-reply)
		require.ErrorIs(t, context.Cause(callCtx), ErrTeardown, "in-flight callback context must already be canceled when shutdown reply arrives")
		<-done
		require.True(t, owner.shutdownAccepted())
		require.False(t, owner.isRequestActive(1))
	})

	t.Run("owner_records_model_and_tool_admission_synchronously_before_returning", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		modelBlock := make(chan struct{})
		toolBlock := make(chan struct{})
		defer close(modelBlock)
		defer close(toolBlock)

		ledger := newCallLedger()
		tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
		prep, err := ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(prep)

		owner := &sessionOwner{
			lc:     leaseControllerForTest(t, contextAuthority{}),
			ctx:    ctx,
			cancel: cancel,
			h: SessionHost{
				Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					<-modelBlock
					return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
				},
				Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
					<-toolBlock
					return ToolResult{Text: "ok"}, SessionCallbackError{}
				},
			},
			sc:          syntheticSessionCodec{},
			in:          sampleSessionInput(),
			limits:      Limits{MaxModelCalls: 8, MaxFrame: DefaultMaxFrame},
			ops:         make(chan sessionOp, 4),
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionOpen,
			reqStates:   map[int]reqState{1: reqActive, 2: reqActive},
			ledger:      ledger,
			inFlight:    map[int]*inFlightCall{},
		}

		require.NoError(t, requestAuthDone(owner, Event{Kind: "infer", ID: 1}, outAuthDoneOp{verified: true, req: SessionModelRequest{RequestID: 1}}))
		require.Equal(t, 1, owner.result.ModelCalls, "owner must serialize model admission and count synchronously before returning")
		require.Equal(t, 1, owner.result.Calls)

		require.NoError(t, requestAuthDone(owner, Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"k":"v"}`)}, outAuthDoneOp{}))
		require.Equal(t, 1, owner.result.ToolCalls, "owner must serialize tool admission and count synchronously before returning")
		require.Equal(t, 2, owner.result.Calls)
	})
}

func TestSessionWritesInterruptibleByShutdownAndCallerCancel(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("shutdown_honors_caller_cancel_before_and_after_owner_receipt", func(t *testing.T) {
		// Unserviced ops channel: caller cancellation must abort submission immediately.
		s1 := &Session{
			ops:         make(chan sessionOp),
			ownerExited: make(chan struct{}),
			done:        make(chan struct{}),
			fence:       newCallbackFence(),
		}
		ctx1, cancel1 := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel1()
		start := time.Now()
		_, err := s1.Shutdown(ctx1, ShutdownForceDrain)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, time.Since(start), 300*time.Millisecond)

		// Once posted, Shutdown waits for session/fence or its own context,
		// whichever ends first, so caller cancellation unblocks Shutdown immediately.
		ops := make(chan sessionOp)
		done := make(chan struct{})
		s2 := &Session{
			ops:         ops,
			ownerExited: make(chan struct{}),
			done:        done,
			fence:       newCallbackFence(),
		}
		ctx2, cancel2 := context.WithCancel(t.Context())
		type shutOut struct {
			res SessionResult
			err error
		}
		shutDone := make(chan shutOut, 1)
		go func() {
			res, err := s2.Shutdown(ctx2, ShutdownForceDrain)
			shutDone <- shutOut{res: res, err: err}
		}()
		req := (<-ops).(shutdownOp)
		require.NoError(t, req.ctx.Err())
		req.reply <- nil
		cancel2()
		select {
		case out := <-shutDone:
			require.ErrorIs(t, out.err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("Shutdown did not unblock when caller context cancelled")
		}
		close(done)
	})

	t.Run("stalled_start_write_accepts_shutdown_and_exits_within_grace", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"start"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		<-entered

		shutStart := time.Now()
		shutCtx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()
		res, err := sess.Shutdown(shutCtx, ShutdownForceDrain)
		elapsed := time.Since(shutStart)
		// Shutdown ends when its own context ends while Starting has not opened.
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled start write must not block Shutdown past its context")
	})

	t.Run("stalled_message_write_accepts_shutdown_and_exits_within_grace", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"message"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		time.Sleep(15 * time.Millisecond)

		// Sent means queued: both messages commit at choice onto the
		// single FIFO writer while dst.Write is blocked on the first message.
		id1, err := sess.SendMessage(t.Context(), Message{Parts: []string{"stalled"}})
		require.NoError(t, err)
		require.Equal(t, 1, id1)
		<-entered

		id2, err := sess.SendMessage(t.Context(), Message{Parts: []string{"queued-behind-stalled"}})
		require.NoError(t, err)
		require.Equal(t, 2, id2)

		// Shutdown must not be blocked by the stalled message write and must finish within Grace.
		shutStart := time.Now()
		shutCtx, shutCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer shutCancel()
		res, err := sess.Shutdown(shutCtx, ShutdownForceDrain)
		elapsed := time.Since(shutStart)
		require.ErrorIs(t, err, ErrTransport)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled message write must not block Shutdown")
	})

	t.Run("stalled_heartbeat_write_accepts_shutdown_within_grace", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    500 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"heartbeat"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		<-entered

		shutStart := time.Now()
		shutCtx, shutCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer shutCancel()
		res, err := sess.Shutdown(shutCtx, ShutdownForceDrain)
		elapsed := time.Since(shutStart)
		require.ErrorIs(t, err, ErrTransport)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled heartbeat write must not block Shutdown")
	})

	t.Run("stalled_reply_write_accepts_shutdown_within_grace", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        50 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"reply"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{
					Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
				}, SessionCallbackError{}
			},
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-entered

		shutStart := time.Now()
		shutCtx, shutCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer shutCancel()
		res, err := sess.Shutdown(shutCtx, ShutdownForceDrain)
		elapsed := time.Since(shutStart)
		require.ErrorIs(t, err, ErrTransport)
		require.Empty(t, res.ShutdownReason)
		require.Less(t, elapsed, 400*time.Millisecond, "stalled reply write must not block Shutdown")
	})
}

func TestSessionCallbackEntrySerializedAgainstShutdown(t *testing.T) {
	t.Run("shutdown_acceptance_waits_for_admitted_model_and_tool_callbacks_to_finish", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		modelEntered := make(chan struct{})
		modelRelease := make(chan struct{})
		toolEntered := make(chan struct{})
		toolRelease := make(chan struct{})

		ledger := newCallLedger()
		tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
		prep, err := ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(prep)

		ops := make(chan sessionOp, 8)
		owner := &sessionOwner{
			lc:     leaseControllerForTest(t, contextAuthority{}),
			ctx:    ctx,
			cancel: cancel,
			cfg:    Config{Grace: time.Second},
			h: SessionHost{
				Model: func(cbCtx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					close(modelEntered)
					<-modelRelease
					return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
				},
				Tool: func(cbCtx context.Context, _ Call) (ToolResult, SessionCallbackError) {
					close(toolEntered)
					<-toolRelease
					return ToolResult{}, SessionCallbackError{Interrupted: true}
				},
			},
			sc:          syntheticSessionCodec{},
			in:          sampleSessionInput(),
			limits:      Limits{MaxModelCalls: 8, MaxFrame: DefaultMaxFrame},
			ops:         ops,
			ownerExited: make(chan struct{}),
			fence:       newCallbackFence(),
			state:       sessionOpen,
			reqStates:   map[int]reqState{1: reqActive, 2: reqActive},
			ledger:      ledger,
			inFlight:    map[int]*inFlightCall{},
		}

		require.NoError(t, requestAuthDone(owner, Event{Kind: "infer", ID: 1}, outAuthDoneOp{verified: true, req: SessionModelRequest{RequestID: 1}}))
		require.NoError(t, requestAuthDone(owner, Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"k":"v"}`)}, outAuthDoneOp{}))
		<-modelEntered
		<-toolEntered
		callCtx1, callCtx2 := owner.inFlight[1].ctx, owner.inFlight[2].ctx

		// Request shutdown while callbacks are active. Contexts must cancel immediately,
		// and sealing the owner's fence must wait externally until both callbacks finish.
		owner.state = sessionStarting
		owner.onShutdown(shutdownOp{reason: ShutdownForceDrain})
		require.ErrorIs(t, context.Cause(callCtx1), ErrTeardown)
		require.ErrorIs(t, context.Cause(callCtx2), ErrTeardown)
		close(owner.ownerExited)
		owner.sealFence()

		fenceDone := make(chan error, 1)
		go func() { fenceDone <- owner.fence.wait(t.Context()) }()

		select {
		case err := <-fenceDone:
			t.Fatalf("fence completed while admitted callbacks were still active: %v", err)
		case <-time.After(20 * time.Millisecond):
		}

		close(modelRelease)
		select {
		case err := <-fenceDone:
			t.Fatalf("fence completed while tool callback was still active: %v", err)
		case <-time.After(20 * time.Millisecond):
		}

		close(toolRelease)
		require.NoError(t, <-fenceDone)
	})

	t.Run("model_callback_never_runs_after_shutdown_returns", func(t *testing.T) {
		var sawAdmitted int
		for i := range 60 {
			obs := newShutdownDispatchObserver()
			var shutReturned atomic.Bool
			var uncanceledAfterShutdown atomic.Bool
			var ranAfterShutdown atomic.Bool
			var invoked atomic.Int32
			modelEntered := make(chan struct{}, 1)

			sess, conn, dec := startTestSessionWithHooks(t,
				func(cbCtx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					invoked.Add(1)
					if obs.shutAccepted.Load() && cbCtx.Err() == nil {
						uncanceledAfterShutdown.Store(true)
					}
					if shutReturned.Load() {
						ranAfterShutdown.Store(true)
					}
					select {
					case modelEntered <- struct{}{}:
					default:
					}
					time.Sleep(time.Millisecond)
					if obs.shutAccepted.Load() && cbCtx.Err() == nil {
						uncanceledAfterShutdown.Store(true)
					}
					if shutReturned.Load() {
						ranAfterShutdown.Store(true)
					}
					select {
					case <-cbCtx.Done():
						return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
					default:
						return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
					}
				},
				nil, nil, &grant{}, nil, obs.hooks(),
			)

			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
			if i%2 == 0 {
				<-modelEntered
			}

			shutDone := make(chan struct {
				res SessionResult
				err error
			}, 1)
			go func() {
				res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
				shutReturned.Store(true)
				shutDone <- struct {
					res SessionResult
					err error
				}{res, err}
			}()

			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "shutdown" {
					break
				}
			}
			send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			out := <-shutDone
			require.NoError(t, out.err, "iter=%d", i)
			require.Equal(t, int32(1), obs.shutAcceptCount.Load(), "iter=%d", i)
			require.False(t, obs.dispatchAfterShutdown.Load(), "iter=%d: owner dispatched model callback after shutdown acceptance", i)
			require.False(t, uncanceledAfterShutdown.Load(), "iter=%d: model callback observed shutdown acceptance with uncanceled context", i)
			require.False(t, ranAfterShutdown.Load(), "iter=%d: model callback ran after Shutdown returned", i)
			require.Equal(t, int(obs.modelDispatched.Load()), int(invoked.Load()), "iter=%d", i)
			require.Equal(t, int(invoked.Load()), out.res.ModelCalls, "iter=%d: every admitted model call must be counted once", i)
			require.Equal(t, int(invoked.Load()), out.res.Calls, "iter=%d", i)
			sawAdmitted += int(invoked.Load())
		}
		require.Positive(t, sawAdmitted, "test must exercise admitted model callbacks racing shutdown")
	})

	t.Run("tool_callback_never_runs_after_shutdown_returns", func(t *testing.T) {
		var sawAdmitted int
		for i := range 60 {
			obs := newShutdownDispatchObserver()
			var shutReturned atomic.Bool
			var uncanceledAfterShutdown atomic.Bool
			var ranAfterShutdown atomic.Bool
			var invoked atomic.Int32
			toolEntered := make(chan struct{}, 1)

			sess, conn, dec := startTestSessionWithHooks(t,
				func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return SessionModelResponse{
						Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}},
					}, SessionCallbackError{}
				},
				func(cbCtx context.Context, _ Call) (ToolResult, SessionCallbackError) {
					invoked.Add(1)
					if obs.shutAccepted.Load() && cbCtx.Err() == nil {
						uncanceledAfterShutdown.Store(true)
					}
					if shutReturned.Load() {
						ranAfterShutdown.Store(true)
					}
					select {
					case toolEntered <- struct{}{}:
					default:
					}
					time.Sleep(time.Millisecond)
					if obs.shutAccepted.Load() && cbCtx.Err() == nil {
						uncanceledAfterShutdown.Store(true)
					}
					if shutReturned.Load() {
						ranAfterShutdown.Store(true)
					}
					select {
					case <-cbCtx.Done():
						return ToolResult{}, SessionCallbackError{Interrupted: true}
					default:
						return ToolResult{Text: "ok"}, SessionCallbackError{}
					}
				},
				nil, &grant{}, nil, obs.hooks(),
			)

			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
			for {
				var r1 Response
				require.NoError(t, dec.Decode(&r1))
				if r1.Kind == "reply" {
					break
				}
			}

			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"v"}}`)
			if i%2 == 0 {
				<-toolEntered
			}

			shutDone := make(chan struct {
				res SessionResult
				err error
			}, 1)
			go func() {
				res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
				shutReturned.Store(true)
				shutDone <- struct {
					res SessionResult
					err error
				}{res, err}
			}()

			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "shutdown" {
					break
				}
			}
			send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			out := <-shutDone
			require.NoError(t, out.err, "iter=%d", i)
			require.Equal(t, int32(1), obs.shutAcceptCount.Load(), "iter=%d", i)
			require.False(t, obs.dispatchAfterShutdown.Load(), "iter=%d: owner dispatched tool callback after shutdown acceptance", i)
			require.False(t, uncanceledAfterShutdown.Load(), "iter=%d: tool callback observed shutdown acceptance with uncanceled context", i)
			require.False(t, ranAfterShutdown.Load(), "iter=%d: tool callback ran after Shutdown returned", i)
			require.Equal(t, int(obs.toolDispatched.Load()), int(invoked.Load()), "iter=%d", i)
			require.Equal(t, int(invoked.Load()), out.res.ToolCalls, "iter=%d: every admitted tool call must be counted once", i)
			require.Equal(t, 1+int(invoked.Load()), out.res.Calls, "iter=%d", i)
			sawAdmitted += int(invoked.Load())
		}
		require.Positive(t, sawAdmitted, "test must exercise admitted tool callbacks racing shutdown")
	})

	t.Run("shutdown_waits_for_active_on_idle_via_fence", func(t *testing.T) {
		obs := newShutdownDispatchObserver()
		idleEntered := make(chan struct{})
		idleRelease := make(chan struct{})
		var ranAfterShutdown atomic.Bool
		var shutReturned atomic.Bool

		sess, conn, dec := startTestSessionWithHooks(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
			func(_ IdleEvent) {
				if shutReturned.Load() {
					ranAfterShutdown.Store(true)
				}
				close(idleEntered)
				<-idleRelease
				if shutReturned.Load() {
					ranAfterShutdown.Store(true)
				}
			},
			&grant{},
			nil,
			obs.hooks(),
		)

		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		<-idleEntered

		shutDone := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
			shutReturned.Store(true)
			shutDone <- struct {
				res SessionResult
				err error
			}{res, err}
		}()

		for {
			var f Response
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "shutdown" {
				break
			}
		}

		// A turn_idle arriving between shutdown acceptance and exited must never dispatch.
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		<-sess.done

		// Owner exited immediately, but OnIdle is still active so Shutdown must stay blocked on the fence.
		select {
		case out := <-shutDone:
			t.Fatalf("Shutdown returned while OnIdle callback was still active: res=%+v err=%v", out.res, out.err)
		case <-time.After(30 * time.Millisecond):
		}

		close(idleRelease)

		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, int32(1), obs.shutAcceptCount.Load())
		require.False(t, obs.dispatchAfterShutdown.Load(), "owner must never dispatch OnIdle after shutdown acceptance")
		require.Equal(t, int32(1), obs.idleDispatched.Load(), "only pre-shutdown OnIdle may be dispatched")
		require.False(t, ranAfterShutdown.Load(), "OnIdle must never execute after Shutdown returns")
	})

	t.Run("on_idle_never_runs_after_shutdown_returns", func(t *testing.T) {
		var sawIdle int
		for i := range 60 {
			obs := newShutdownDispatchObserver()
			var shutReturned atomic.Bool
			var ranAfterShutdown atomic.Bool
			var invoked atomic.Int32
			idleEntered := make(chan struct{}, 1)

			sess, conn, dec := startTestSessionWithHooks(t,
				func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
				},
				nil,
				func(_ IdleEvent) {
					invoked.Add(1)
					if shutReturned.Load() {
						ranAfterShutdown.Store(true)
					}
					select {
					case idleEntered <- struct{}{}:
					default:
					}
					time.Sleep(time.Millisecond)
					if shutReturned.Load() {
						ranAfterShutdown.Store(true)
					}
				},
				&grant{},
				nil,
				obs.hooks(),
			)

			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
			if i%2 == 0 {
				<-idleEntered
			}
			send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)

			shutDone := make(chan struct {
				res SessionResult
				err error
			}, 1)
			go func() {
				res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
				shutReturned.Store(true)
				shutDone <- struct {
					res SessionResult
					err error
				}{res, err}
			}()

			for {
				var f Response
				require.NoError(t, dec.Decode(&f))
				if f.Kind == "shutdown" {
					break
				}
			}
			send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			out := <-shutDone
			require.NoError(t, out.err, "iter=%d", i)
			require.Equal(t, int32(1), obs.shutAcceptCount.Load(), "iter=%d", i)
			require.False(t, obs.dispatchAfterShutdown.Load(), "iter=%d: owner dispatched OnIdle after shutdown acceptance", i)
			require.False(t, ranAfterShutdown.Load(), "iter=%d: OnIdle ran after Shutdown returned", i)
			require.Equal(t, int(obs.idleDispatched.Load()), int(invoked.Load()), "iter=%d", i)
			sawIdle += int(invoked.Load())
		}
		require.Positive(t, sawIdle, "test must exercise OnIdle callbacks racing shutdown")
	})
}

func TestSessionConcurrentSendPauseResumeShutdownAndCallbacks(t *testing.T) {
	const iterations = 60
	var totalModelDispatched, totalToolDispatched, totalIdleDispatched int
	for iter := range iterations {
		obs := newShutdownDispatchObserver()
		var shutReturned atomic.Bool
		var uncanceledAfterShutdown atomic.Bool
		var callbackAfterShutdownReturn atomic.Bool
		var modelRuns atomic.Int32
		var toolRuns atomic.Int32
		var idleRuns atomic.Int32
		var modelSeq atomic.Int32

		sess, conn, dec := startTestSessionWithHooks(t,
			func(cbCtx context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				if obs.shutAccepted.Load() && cbCtx.Err() == nil {
					uncanceledAfterShutdown.Store(true)
				}
				if shutReturned.Load() {
					callbackAfterShutdownReturn.Store(true)
				}
				modelRuns.Add(1)
				n := modelSeq.Add(1)
				runtime.Gosched()
				if obs.shutAccepted.Load() && cbCtx.Err() == nil {
					uncanceledAfterShutdown.Store(true)
				}
				if shutReturned.Load() {
					callbackAfterShutdownReturn.Store(true)
				}
				select {
				case <-cbCtx.Done():
					return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
				default:
				}
				return SessionModelResponse{
					Calls: []Call{{
						ID:        fmt.Sprintf("call-%d-%d", iter, n),
						Name:      "lookup",
						Arguments: json.RawMessage(fmt.Sprintf(`{"n":%d}`, n)),
					}},
				}, SessionCallbackError{}
			},
			func(cbCtx context.Context, call Call) (ToolResult, SessionCallbackError) {
				if obs.shutAccepted.Load() && cbCtx.Err() == nil {
					uncanceledAfterShutdown.Store(true)
				}
				if shutReturned.Load() {
					callbackAfterShutdownReturn.Store(true)
				}
				toolRuns.Add(1)
				runtime.Gosched()
				if obs.shutAccepted.Load() && cbCtx.Err() == nil {
					uncanceledAfterShutdown.Store(true)
				}
				if shutReturned.Load() {
					callbackAfterShutdownReturn.Store(true)
				}
				select {
				case <-cbCtx.Done():
					return ToolResult{}, SessionCallbackError{Interrupted: true}
				default:
				}
				return ToolResult{Text: "ok:" + call.ID}, SessionCallbackError{}
			},
			func(_ IdleEvent) {
				idleRuns.Add(1)
				if shutReturned.Load() {
					callbackAfterShutdownReturn.Store(true)
				}
				runtime.Gosched()
				if shutReturned.Load() {
					callbackAfterShutdownReturn.Store(true)
				}
			},
			&grant{},
			func(cfg *Config) {
				cfg.Heartbeat = 50 * time.Millisecond
				cfg.Lease = 2 * time.Second
				cfg.Grace = 500 * time.Millisecond
				cfg.Limits.MaxConcurrency = 16
			},
			obs.hooks(),
		)

		var wireMu sync.Mutex
		wireMsgIDs := map[int]int{}
		var nextReqID atomic.Int32
		nextReqID.Store(0)
		var sendMu sync.Mutex
		sendFrame := func(line string) {
			sendMu.Lock()
			defer sendMu.Unlock()
			_, _ = io.WriteString(conn, line+"\n")
		}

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
					sendFrame(fmt.Sprintf(`{"kind":"ack","id":%d}`, f.ID))
				case "message":
					wireMu.Lock()
					wireMsgIDs[f.ID]++
					wireMu.Unlock()
					reqID := int(nextReqID.Add(1))
					sendFrame(fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"m":%d}}`, reqID, f.ID))
				case "reply":
					var multi struct {
						Calls []Call `json:"calls"`
					}
					if json.Unmarshal(syntheticReplyDocument(f.Body), &multi) == nil {
						for _, c := range multi.Calls {
							reqID := int(nextReqID.Add(1))
							sendFrame(fmt.Sprintf(`{"kind":"tool","id":%d,"name":%q,"body":%s}`, reqID, c.Name, string(c.Arguments)))
						}
					}
				case "shutdown":
					// Exercise arriving frames strictly between owner shutdown acceptance and exited.
					sendFrame(`{"kind":"turn_idle","last_message_id":0,"active":0}`)
					reqID := int(nextReqID.Add(1))
					sendFrame(fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"late":true}}`, reqID))
					sendFrame(`{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()

		sendFrame(`{"kind":"turn_idle","last_message_id":0,"active":0}`)

		var wg sync.WaitGroup
		var ackMu sync.Mutex
		ackedIDs := map[int]int{}
		var failedSends atomic.Int32

		const numSenders = 6
		for s := range numSenders {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				id, err := sess.SendMessage(t.Context(), Message{Parts: []string{fmt.Sprintf("msg-%d-%d", iter, idx)}})
				if err == nil {
					ackMu.Lock()
					ackedIDs[id]++
					ackMu.Unlock()
					return
				}
				require.ErrorIs(t, err, ErrSessionClosed, "iter=%d idx=%d unexpected SendMessage error: %v", iter, idx, err)
				failedSends.Add(1)
			}(s)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(iter%2) * time.Millisecond)
			if err := sess.Pause(); err != nil {
				require.ErrorIs(t, err, ErrSessionClosed, "iter=%d", iter)
				return
			}
			time.Sleep(time.Millisecond)
			if err := sess.Resume(); err != nil {
				require.ErrorIs(t, err, ErrSessionClosed, "iter=%d", iter)
			}
		}()

		shutResCh := make(chan struct {
			res SessionResult
			err error
		}, 2)
		for s := range 2 {
			wg.Add(1)
			go func(delay int) {
				defer wg.Done()
				time.Sleep(time.Duration(delay*2+2+iter%3) * time.Millisecond)
				res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
				shutReturned.Store(true)
				shutResCh <- struct {
					res SessionResult
					err error
				}{res, err}
			}(s)
		}

		wg.Wait()
		<-readerDone
		close(shutResCh)

		var finalRes SessionResult
		for out := range shutResCh {
			require.NoError(t, out.err, "iter=%d", iter)
			require.Equal(t, ShutdownForceDrain, out.res.ShutdownReason, "iter=%d", iter)
			finalRes = out.res
		}

		require.Equal(t, int32(1), obs.shutAcceptCount.Load(), "iter=%d: owner must accept shutdown exactly once", iter)
		require.False(t, obs.dispatchAfterShutdown.Load(), "iter=%d: owner dispatched callback after shutdown acceptance", iter)
		require.False(t, uncanceledAfterShutdown.Load(), "iter=%d: callback observed shutdown acceptance with uncanceled context", iter)
		require.False(t, callbackAfterShutdownReturn.Load(), "iter=%d: callback executed after Shutdown returned", iter)
		require.Equal(t, int(obs.modelDispatched.Load()), int(modelRuns.Load()), "iter=%d: dispatched vs executed model callback mismatch", iter)
		require.Equal(t, int(obs.toolDispatched.Load()), int(toolRuns.Load()), "iter=%d: dispatched vs executed tool callback mismatch", iter)
		require.Equal(t, int(obs.idleDispatched.Load()), int(idleRuns.Load()), "iter=%d: dispatched vs executed idle callback mismatch", iter)
		require.Equal(t, int(modelRuns.Load()), finalRes.ModelCalls, "iter=%d: model callback count mismatch", iter)
		require.Equal(t, int(toolRuns.Load()), finalRes.ToolCalls, "iter=%d: tool callback count mismatch", iter)
		require.Equal(t, finalRes.ModelCalls+finalRes.ToolCalls, finalRes.Calls, "iter=%d: total call count mismatch", iter)
		totalModelDispatched += int(obs.modelDispatched.Load())
		totalToolDispatched += int(obs.toolDispatched.Load())
		totalIdleDispatched += int(obs.idleDispatched.Load())

		ackMu.Lock()
		wireMu.Lock()
		require.Equal(t, finalRes.MessagesSent, len(ackedIDs), "iter=%d: every committed admission must be acknowledged exactly once", iter)
		require.Equal(t, numSenders, len(ackedIDs)+int(failedSends.Load()), "iter=%d: every SendMessage must either commit or return ErrSessionClosed", iter)
		for id, count := range ackedIDs {
			require.Equal(t, 1, count, "iter=%d: message id %d acknowledged %d times", iter, id, count)
			require.GreaterOrEqual(t, id, 1, "iter=%d", iter)
			require.Equal(t, 1, wireMsgIDs[id], "iter=%d: acknowledged message id %d must appear on wire exactly once", iter, id)
		}
		for id, count := range wireMsgIDs {
			require.Equal(t, 1, count, "iter=%d: wire message id %d sent %d times", iter, id, count)
		}
		require.Equal(t, wireMsgIDs, ackedIDs, "iter=%d: wire message deliveries and caller acknowledgements must match exactly", iter)
		wireMu.Unlock()
		ackMu.Unlock()
	}
	require.Positive(t, totalModelDispatched, "concurrency test must exercise model callback dispatches")
	require.Positive(t, totalToolDispatched, "concurrency test must exercise tool callback dispatches")
	require.Positive(t, totalIdleDispatched, "concurrency test must exercise OnIdle callback dispatches")
}

func TestSessionNonBlockingCallbackLaunchAndAccountingParity(t *testing.T) {
	t.Run("nonblocking_launch_and_shutdown_accounting_parity", func(t *testing.T) {
		const iterations = 40
		for i := range iterations {
			ctx, cancel := context.WithCancelCause(t.Context())
			lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)

			obs := newShutdownDispatchObserver()
			var idleEntered, modelEntered, toolEntered atomic.Int32
			var fenceDrained atomic.Bool
			var ranAfterFence atomic.Bool
			rPipe, wPipe := io.Pipe()
			go func() { _, _ = io.Copy(io.Discard, rPipe) }()

			o := &sessionOwner{
				ctx:    ctx,
				cancel: cancel,
				h: SessionHost{
					Model: func(cbCtx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
						if fenceDrained.Load() {
							ranAfterFence.Store(true)
						}
						modelEntered.Add(1)
						return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
					},
					Tool: func(cbCtx context.Context, _ Call) (ToolResult, SessionCallbackError) {
						if fenceDrained.Load() {
							ranAfterFence.Store(true)
						}
						toolEntered.Add(1)
						return ToolResult{}, SessionCallbackError{Interrupted: true}
					},
					OnIdle: func(_ IdleEvent) {
						if fenceDrained.Load() {
							ranAfterFence.Store(true)
						}
						idleEntered.Add(1)
					},
				},
				sc:          syntheticSessionCodec{},
				cfg:         Config{Grace: time.Second, Lease: 2 * time.Second},
				limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4, MaxModelCalls: 10},
				lc:          lc,
				ops:         make(chan sessionOp, 16),
				ownerExited: make(chan struct{}),
				fence:       newCallbackFence(),
				hooks:       obs.hooks(),
				state:       sessionOpen,
				reqStates:   map[int]reqState{1: reqActive, 2: reqActive, 3: reqActive, 4: reqActive},
				ledger:      newCallLedger(),
				inFlight:    map[int]*inFlightCall{},
				in: SessionInput{
					Tools: []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
				},
			}
			o.writer = newFrameWriter(wPipe, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
				o.sendBgOp(writeFailedOp{err: err})
			})

			// Authorize two tool calls: id=2 before shutdown, id=4 attempted after shutdown.
			prepared, err := o.ledger.prepare([]Call{
				{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":1}`)},
				{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"k":2}`)},
			}, o.in.Tools, DefaultMaxFrame)
			require.NoError(t, err)
			o.ledger.commit(prepared)

			// Admit OnIdle, Model, and Tool without blocking the owner, then immediately invoke onShutdown.
			o.startIdle(IdleEvent{LastMessageID: 0, Status: TurnCompleted})
			require.NoError(t, requestAuthDone(o, Event{Kind: "infer", ID: 1}, outAuthDoneOp{verified: true, req: SessionModelRequest{RequestID: 1}}))
			require.NoError(t, requestAuthDone(o, Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"k":1}`)}, outAuthDoneOp{}))
			o.onShutdown(shutdownOp{reason: ShutdownForceDrain})

			// Post-acceptance dispatch attempts must never launch callbacks between acceptance and fence completion.
			o.enqueueIdle(IdleEvent{LastMessageID: 0, Status: TurnCompleted})
			require.NoError(t, requestAuthDone(o, Event{Kind: "infer", ID: 3}, outAuthDoneOp{verified: true, req: SessionModelRequest{RequestID: 3}}))
			require.NoError(t, requestAuthDone(o, Event{Kind: "tool", ID: 4, Name: "lookup", Body: json.RawMessage(`{"k":2}`)}, outAuthDoneOp{}))

			// External fence waits for all 3 callbacks without requiring owner to drain them.
			close(o.ownerExited)
			o.sealFence()
			require.NoError(t, o.fence.wait(t.Context()))
			fenceDrained.Store(true)

			o.stopGrace()
			o.writer.close()
			lc.stop()
			cancel(nil)
			_ = wPipe.Close()
			_ = rPipe.Close()

			require.Equal(t, int32(1), obs.shutAcceptCount.Load(), "iter=%d", i)
			require.False(t, obs.dispatchAfterShutdown.Load(), "iter=%d: owner must never dispatch callback after shutdown acceptance", i)
			require.Equal(t, int32(1), obs.modelDispatched.Load(), "iter=%d", i)
			require.Equal(t, int32(1), obs.toolDispatched.Load(), "iter=%d", i)
			require.Equal(t, int32(1), obs.idleDispatched.Load(), "iter=%d", i)
			require.False(t, ranAfterFence.Load(), "iter=%d: callback must never run after the completion fence drains", i)
			require.Equal(t, int(modelEntered.Load()), o.result.ModelCalls, "iter=%d: ModelCalls must match actual invocations", i)
			require.Equal(t, int(modelEntered.Load()), o.modelCallsReserved, "iter=%d: modelCallsReserved must match actual invocations", i)
			require.Equal(t, int(toolEntered.Load()), o.result.ToolCalls, "iter=%d: ToolCalls must match actual invocations", i)
			require.Equal(t, o.result.ModelCalls+o.result.ToolCalls, o.result.Calls, "iter=%d: Calls must equal ModelCalls+ToolCalls", i)
		}
	})
}

func TestSessionDispatchedCallbackRunsToCompletionAndDiscardsResult(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(ErrTeardown)

	var modelEntered, toolEntered atomic.Int32
	modelRes := invokeSessionModel(ctx, syntheticSessionCodec{}, func(cbCtx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		modelEntered.Add(1)
		require.ErrorIs(t, context.Cause(cbCtx), ErrTeardown)
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}, sampleSessionInput(), DefaultMaxFrame, Event{Kind: "infer", ID: 1}, SessionModelRequest{RequestID: 1})
	require.Equal(t, int32(1), modelEntered.Load(), "dispatched model callback must run to completion with cancelled context")
	require.Empty(t, modelRes.body, "cancelled model callback result must be discarded")
	require.Empty(t, modelRes.authCalls, "cancelled model callback must not authorize tools")
	require.ErrorIs(t, modelRes.fault, ErrTeardown)

	toolRes := invokeSessionTool(ctx, func(cbCtx context.Context, _ Call) (ToolResult, SessionCallbackError) {
		toolEntered.Add(1)
		require.ErrorIs(t, context.Cause(cbCtx), ErrTeardown)
		return ToolResult{Text: "ok"}, SessionCallbackError{}
	}, Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":1}`)}, DefaultMaxFrame, Event{Kind: "tool", ID: 2, Name: "lookup"})
	require.Equal(t, int32(1), toolEntered.Load(), "dispatched tool callback must run to completion with cancelled context")
	require.Empty(t, toolRes.body, "cancelled tool callback result must be discarded")
	require.ErrorIs(t, toolRes.fault, ErrTeardown)
}

func TestSessionOwnerReceiptContextAndResultSettlement(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("taken_shutdown_returns_owner_result_when_caller_ctx_cancels_before_exited", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		shutCtx, cancelShut := context.WithCancel(t.Context())
		type shutOut struct {
			res SessionResult
			err error
		}
		shutDone := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(shutCtx, ShutdownCompleted)
			shutDone <- shutOut{res: res, err: err}
		}()

		// Wait until the owner has taken Shutdown and written the shutdown frame.
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)

		// Once posted, Shutdown waits for session/fence or its own context,
		// whichever ends first, while the session itself still shuts down cleanly.
		cancelShut()
		out := <-shutDone
		require.ErrorIs(t, out.err, context.Canceled)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownCompleted, res.ShutdownReason)
	})

	t.Run("taken_shutdown_unblocks_when_caller_ctx_cancels_while_waiting_on_fence", func(t *testing.T) {
		modelEntered := make(chan struct{})
		modelCanceled := make(chan error, 1)
		modelRelease := make(chan struct{})
		t.Cleanup(func() {
			select {
			case <-modelRelease:
			default:
				close(modelRelease)
			}
		})

		sess, conn, dec := startTestSession(t, func(cbCtx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			close(modelEntered)
			<-cbCtx.Done()
			modelCanceled <- context.Cause(cbCtx)
			<-modelRelease
			return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
		}, nil, nil, &grant{}, nil)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-modelEntered

		shutCtx, cancelShut := context.WithCancel(t.Context())
		type shutOut struct {
			res SessionResult
			err error
		}
		shutDone := make(chan shutOut, 1)
		go func() {
			res, err := sess.Shutdown(shutCtx, ShutdownForceDrain)
			shutDone <- shutOut{res: res, err: err}
		}()

		// Wait until the owner took Shutdown and cancelled the active callback.
		require.ErrorIs(t, <-modelCanceled, ErrTeardown)
		cancelShut()

		out := <-shutDone
		require.ErrorIs(t, out.err, context.Canceled)

		close(modelRelease)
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

		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, ShutdownForceDrain, res.ShutdownReason)
	})

	t.Run("cancelled_send_msg_op_rejected_at_owner_receipt", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		entry := &pendingMessage{
			msg:   Message{Parts: []string{"already-cancelled"}},
			reply: make(chan msgReply, 1),
		}
		sess.ops <- sendMsgOp{ctx: canceledCtx, entry: entry}
		r := <-entry.reply
		require.ErrorIs(t, r.err, context.Canceled)
		require.Zero(t, r.id)

		// A subsequent live message must be the first and only message delivered (ID 1).
		liveDone := make(chan struct {
			id  int
			err error
		}, 1)
		go func() {
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"live"}})
			liveDone <- struct {
				id  int
				err error
			}{id, err}
		}()
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "message", frame.Kind)
		require.Equal(t, 1, frame.ID)
		require.Equal(t, []string{"live"}, frame.Parts)
		liveOut := <-liveDone
		require.NoError(t, liveOut.err)
		require.Equal(t, 1, liveOut.id)

		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
		}()
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, 1, res.MessagesSent)
	})

	t.Run("taken_send_msg_proceeds_to_wire_write_in_onMsgAuthDone_after_caller_cancel", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		// Also verify pre-submission already-cancelled context returns immediately
		// without entering the owner or consuming IDs.
		preCanceled, preCancel := context.WithCancel(t.Context())
		preCancel()
		_, preErr := sess.SendMessage(preCanceled, Message{Parts: []string{"pre-cancelled"}})
		require.ErrorIs(t, preErr, context.Canceled)

		// Direct unserviced ops channel: caller cancellation aborts submission before receipt.
		unserviced := &Session{
			ops:         make(chan sessionOp),
			ownerExited: make(chan struct{}),
			done:        make(chan struct{}),
			fence:       newCallbackFence(),
		}
		timeoutCtx, timeoutCancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer timeoutCancel()
		_, subErr := unserviced.SendMessage(timeoutCtx, Message{Parts: []string{"blocked-before-receipt"}})
		require.ErrorIs(t, subErr, context.DeadlineExceeded)

		// Clean shutdown proves pre-cancelled send did not deliver anything.
		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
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
		res, err := sess.Wait()
		require.NoError(t, err)
		require.Equal(t, 0, res.MessagesSent)
	})

	t.Run("cancelled_shutdown_op_rejected_at_owner_receipt_keeps_session_open", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		reply := make(chan error, 1)
		sess.ops <- shutdownOp{ctx: canceledCtx, reason: ShutdownForceDrain, reply: reply}
		require.ErrorIs(t, <-reply, context.Canceled)

		// Session must still be Open and able to deliver messages and later shut down cleanly.
		msgDone := make(chan struct {
			id  int
			err error
		}, 1)
		go func() {
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"still-open"}})
			msgDone <- struct {
				id  int
				err error
			}{id, err}
		}()
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "message", frame.Kind)
		require.Equal(t, 1, frame.ID)
		require.Equal(t, []string{"still-open"}, frame.Parts)
		mOut := <-msgDone
		require.NoError(t, mOut.err)
		require.Equal(t, 1, mOut.id)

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
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		sOut := <-shutDone
		require.NoError(t, sOut.err)
		require.Equal(t, ShutdownCompleted, sOut.res.ShutdownReason)
		require.Equal(t, 1, sOut.res.MessagesSent)
	})
}

func TestSessionInFlightMessageWritePreservedAcrossShutdownAndTeardown(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	digest := "sha256:" + strings.Repeat("a", 64)

	t.Run("shutdown_while_write_in_progress_commits_delivered_message_before_shutdown_frame", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(doRelease)
		idleCh := make(chan IdleEvent, 4)

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Lease:        2 * time.Second,
					Heartbeat:    500 * time.Millisecond,
					Grace:        300 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"message"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Authority: &grant{},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)

		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		type sendRes struct {
			id  int
			err error
		}
		sendDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"delivered-during-shutdown"}})
			sendDone <- sendRes{id: id, err: err}
		}()
		<-entered

		type shutRes struct {
			res SessionResult
			err error
		}
		shutDone := make(chan shutRes, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- shutRes{res: res, err: err}
		}()

		// Sent means queued: SendMessage already committed (1, nil)
		// when queued on the single writer, before the write unblocked.
		out := <-sendDone
		require.NoError(t, out.err)
		require.Equal(t, 1, out.id)

		// Unblock the write before Grace expires: message arrives BEFORE shutdown
		// on the single FIFO writer, and Shutdown reports MessagesSent == 1.
		doRelease()
		var frames []Response
		for len(frames) < 2 {
			var frame Response
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			frames = append(frames, frame)
		}
		require.Equal(t, "message", frames[0].Kind)
		require.Equal(t, 1, frames[0].ID)
		require.Equal(t, "shutdown", frames[1].Kind)

		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		sOut := <-shutDone
		require.NoError(t, sOut.err)
		require.Equal(t, ShutdownCompleted, sOut.res.ShutdownReason)
		require.Equal(t, 1, sOut.res.MessagesSent)
	})

	t.Run("teardown_cancel_during_successful_message_write_commits_delivered_message", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		entered := make(chan struct{})
		closeStarted := make(chan struct{})
		releaseWrite := make(chan struct{})
		writeFinished := make(chan struct{})
		var enterOnce, closeOnce, releaseOnce, finishOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(releaseWrite) }) }
		doFinish := func() { finishOnce.Do(func() { close(writeFinished) }) }
		t.Cleanup(func() {
			doRelease()
			doFinish()
		})

		inst := &delayedSettleWriteInstance{
			Conn: client,
			writeFn: func(p []byte) (int, error) {
				if strings.Contains(string(p), `"kind":"message"`) {
					enterOnce.Do(func() { close(entered) })
					<-releaseWrite
					n, err := client.Write(p)
					doFinish()
					return n, err
				}
				return client.Write(p)
			},
			closeFn: func() error {
				closeOnce.Do(func() { close(closeStarted) })
				// Wait until the racing write finishes writing to peer before closing conn.
				<-writeFinished
				return client.Close()
			},
		}

		idleCh := make(chan IdleEvent, 4)
		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Lease:        2 * time.Second,
					Heartbeat:    500 * time.Millisecond,
					Grace:        500 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Authority: &grant{},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)

		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		type sendRes struct {
			id  int
			err error
		}
		sendDone := make(chan sendRes, 1)
		go func() {
			id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"delivered-during-teardown-race"}})
			sendDone <- sendRes{id: id, err: err}
		}()
		<-entered

		// Trigger session teardown via runner failure while message Write is mid-flight.
		send(t, server, `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`)
		select {
		case <-closeStarted:
		case <-time.After(time.Second):
			t.Fatal("teardown did not close instance")
		}

		// Read the message frame on the peer while releasing the in-flight Write
		// so the write genuinely delivers the message to the runner.
		gotMsg := make(chan Response, 1)
		go func() {
			for {
				var f Response
				if err := dec.Decode(&f); err != nil {
					return
				}
				if f.Kind == "message" {
					gotMsg <- f
					return
				}
			}
		}()
		doRelease()

		select {
		case f := <-gotMsg:
			require.Equal(t, 1, f.ID)
		case <-time.After(time.Second):
			t.Fatal("runner did not receive delivered message frame")
		}

		out := <-sendDone
		require.NoError(t, out.err, "successfully delivered message must not be acknowledged as failed")
		require.Equal(t, 1, out.id)

		res, waitErr := sess.Wait()
		require.ErrorIs(t, waitErr, ErrCLIExit)
		require.Equal(t, 1, res.MessagesSent)
	})

	t.Run("shutdown_while_heartbeat_write_in_progress_still_delivers_shutdown_cleanly", func(t *testing.T) {
		peer := make(chan net.Conn, 1)
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(doRelease)
		idleCh := make(chan IdleEvent, 4)

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Lease:        2 * time.Second,
					Heartbeat:    20 * time.Millisecond,
					Grace:        400 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: blockingWriteStarter{
					peer:        peer,
					blockSubstr: `"kind":"heartbeat"`,
					entered:     entered,
					release:     release,
				},
				Codec: syntheticSessionCodec{},
			},
			Authority: &grant{},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		conn := <-peer
		t.Cleanup(func() { _ = conn.Close() })
		dec := json.NewDecoder(conn)

		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)
		<-entered

		type shutRes struct {
			res SessionResult
			err error
		}
		shutDone := make(chan shutRes, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- shutRes{res: res, err: err}
		}()

		time.Sleep(25 * time.Millisecond)
		doRelease()

		var gotShutdown bool
		for !gotShutdown {
			var frame Response
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "shutdown" {
				require.Equal(t, string(ShutdownCompleted), frame.Reason)
				gotShutdown = true
			}
		}
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		out := <-shutDone
		require.NoError(t, out.err)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
	})
}

type settlementTestWriteCloser struct {
	writeFn func([]byte) (int, error)
	closeFn func() error
}

func (s *settlementTestWriteCloser) Write(p []byte) (int, error) { return s.writeFn(p) }
func (s *settlementTestWriteCloser) Close() error                { return s.closeFn() }

type delayedSettleWriteInstance struct {
	net.Conn
	writeFn func([]byte) (int, error)
	closeFn func() error
}

func (d *delayedSettleWriteInstance) Name() string { return "delayed-settle" }
func (d *delayedSettleWriteInstance) OOMKilled(context.Context) (bool, int, error) {
	return false, 0, nil
}
func (d *delayedSettleWriteInstance) Write(p []byte) (int, error) { return d.writeFn(p) }
func (d *delayedSettleWriteInstance) Close() error                { return d.closeFn() }

func TestSessionUntakenRequestsReturnCtxErrNotCustomCause(t *testing.T) {
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	customCancelCause := errors.New("secret-custom-cancel-cause")
	customDeadlineCause := errors.New("secret-custom-deadline-cause")

	makeCanceled := func(t *testing.T) context.Context {
		t.Helper()
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(customCancelCause)
		return ctx
	}
	makeTimedOut := func(t *testing.T) context.Context {
		t.Helper()
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), customDeadlineCause)
		t.Cleanup(cancel)
		return ctx
	}
	assertExactCtxErr := func(t *testing.T, got, want, forbidden error) {
		t.Helper()
		require.ErrorIs(t, got, want)
		require.Equal(t, want, got)
		require.NotErrorIs(t, got, forbidden)
	}

	t.Run("pre_submission_and_owner_receipt", func(t *testing.T) {
		idleCh := make(chan IdleEvent, 4)
		sess, conn, dec := startTestSession(t, noopModel, nil, func(ev IdleEvent) { idleCh <- ev }, &grant{}, nil)
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		// 1. SendMessage pre-submission (session.go:640)
		_, err := sess.SendMessage(makeCanceled(t), Message{Parts: []string{"pre-cancel"}})
		assertExactCtxErr(t, err, context.Canceled, customCancelCause)
		_, err = sess.SendMessage(makeTimedOut(t), Message{Parts: []string{"pre-deadline"}})
		assertExactCtxErr(t, err, context.DeadlineExceeded, customDeadlineCause)

		// 2. Shutdown pre-submission (session.go:727)
		_, err = sess.Shutdown(makeCanceled(t), ShutdownForceDrain)
		assertExactCtxErr(t, err, context.Canceled, customCancelCause)
		_, err = sess.Shutdown(makeTimedOut(t), ShutdownForceDrain)
		assertExactCtxErr(t, err, context.DeadlineExceeded, customDeadlineCause)

		// 3. onSendMsg owner receipt (session.go:2084)
		for _, tc := range []struct {
			ctx       context.Context
			want      error
			forbidden error
		}{
			{makeCanceled(t), context.Canceled, customCancelCause},
			{makeTimedOut(t), context.DeadlineExceeded, customDeadlineCause},
		} {
			entry := &pendingMessage{
				msg:   Message{Parts: []string{"owner-receipt-msg"}},
				reply: make(chan msgReply, 1),
			}
			sess.ops <- sendMsgOp{ctx: tc.ctx, entry: entry}
			r := <-entry.reply
			require.Zero(t, r.id)
			assertExactCtxErr(t, r.err, tc.want, tc.forbidden)
		}

		// 4. onShutdown owner receipt (session.go:2004)
		for _, tc := range []struct {
			ctx       context.Context
			want      error
			forbidden error
		}{
			{makeCanceled(t), context.Canceled, customCancelCause},
			{makeTimedOut(t), context.DeadlineExceeded, customDeadlineCause},
		} {
			reply := make(chan error, 1)
			sess.ops <- shutdownOp{ctx: tc.ctx, reason: ShutdownForceDrain, reply: reply}
			assertExactCtxErr(t, <-reply, tc.want, tc.forbidden)
		}

		// Session remains Open and shuts down cleanly with zero messages sent.
		go func() {
			_, _ = sess.Shutdown(t.Context(), ShutdownCompleted)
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
		res, waitErr := sess.Wait()
		require.NoError(t, waitErr)
		require.Equal(t, 0, res.MessagesSent)
	})

	t.Run("blocked_submission_select_ctx_done", func(t *testing.T) {
		unserviced := &Session{
			ops:         make(chan sessionOp),
			ownerExited: make(chan struct{}),
			done:        make(chan struct{}),
			fence:       newCallbackFence(),
		}

		// 5. SendMessage blocked submission
		ctxCancel, cancel := context.WithCancelCause(t.Context())
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel(customCancelCause)
		}()
		_, err := unserviced.SendMessage(ctxCancel, Message{Parts: []string{"blocked-cancel"}})
		assertExactCtxErr(t, err, context.Canceled, customCancelCause)

		ctxTimeout, stopTimeout := context.WithTimeoutCause(t.Context(), 15*time.Millisecond, customDeadlineCause)
		defer stopTimeout()
		_, err = unserviced.SendMessage(ctxTimeout, Message{Parts: []string{"blocked-timeout"}})
		assertExactCtxErr(t, err, context.DeadlineExceeded, customDeadlineCause)

		// 6. Shutdown blocked submission
		shutCancel, cancelShut := context.WithCancelCause(t.Context())
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancelShut(customCancelCause)
		}()
		_, err = unserviced.Shutdown(shutCancel, ShutdownForceDrain)
		assertExactCtxErr(t, err, context.Canceled, customCancelCause)

		shutTimeout, stopShutTimeout := context.WithTimeoutCause(t.Context(), 15*time.Millisecond, customDeadlineCause)
		defer stopShutTimeout()
		_, err = unserviced.Shutdown(shutTimeout, ShutdownForceDrain)
		assertExactCtxErr(t, err, context.DeadlineExceeded, customDeadlineCause)
	})
}

func TestSessionBoundsShutdownAcksAndReplyWorkers(t *testing.T) {
	t.Run("concurrent_shutdown_callers_all_receive_settled_acks", func(t *testing.T) {
		modelEntered := make(chan struct{}, 1)
		modelRelease := make(chan struct{})
		model := func(ctx context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			select {
			case modelEntered <- struct{}{}:
			default:
			}
			<-modelRelease
			return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
		}
		sess, conn, dec := startTestSession(t, model, nil, nil, &grant{}, nil)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
		<-modelEntered

		const callers = 200
		type shutOutcome struct {
			res SessionResult
			err error
		}
		outcomes := make(chan shutOutcome, callers)
		for range callers {
			go func() {
				res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
				outcomes <- shutOutcome{res: res, err: err}
			}()
		}

		// Wait until shutdown wire frame is emitted.
		var frame Response
		for {
			require.NoError(t, dec.Decode(&frame))
			if frame.Kind == "heartbeat" {
				continue
			}
			break
		}
		require.Equal(t, "shutdown", frame.Kind)

		// Release the active callback and complete shutdown.
		close(modelRelease)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		for i := range callers {
			out := <-outcomes
			require.NoError(t, out.err, "shutdown caller %d must receive clean settled result", i)
			require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
		}
	})
}

func TestSessionOwnerRunDoesNotStarveLifecycleUnderContinuousOps(t *testing.T) {
	newOwnerFixture := func(t *testing.T, lease time.Duration) (
		owner *sessionOwner,
		cancel context.CancelCauseFunc,
		framesCh chan sessionFrame,
		readDoneCh chan error,
		beatC chan time.Time,
		writtenCh chan Response,
		stopFlood func(),
	) {
		t.Helper()
		hostConn, peerConn := net.Pipe()
		t.Cleanup(func() {
			_ = hostConn.Close()
			_ = peerConn.Close()
		})

		writtenCh = make(chan Response, 32)
		go func() {
			dec := json.NewDecoder(peerConn)
			for {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return
				}
				var resp Response
				if json.Unmarshal(raw, &resp) == nil && resp.Kind != "" {
					select {
					case writtenCh <- resp:
					default:
					}
				}
			}
		}()

		ctx, cancelFn := context.WithCancelCause(t.Context())
		started := time.Now()
		cfg := Config{
			Heartbeat:    10 * time.Millisecond,
			Lease:        lease,
			Grace:        200 * time.Millisecond,
			LeaseCeiling: 30 * time.Second,
		}
		limits, err := Limits{}.Resolve(true)
		require.NoError(t, err)
		lc := newLeaseController(&grant{}, cfg.Lease, started.Add(cfg.LeaseCeiling), started, cancelFn)
		t.Cleanup(lc.stop)

		ops := make(chan sessionOp, 512)
		framesCh = make(chan sessionFrame, 8)
		readDoneCh = make(chan error, 1)
		owner = &sessionOwner{
			ctx:                ctx,
			cancel:             cancelFn,
			conn:               syntheticInstance{Conn: hostConn},
			h:                  SessionHost{Authority: &grant{}},
			sc:                 syntheticSessionCodec{},
			in:                 sampleSessionInput(),
			cfg:                cfg,
			limits:             limits,
			start:              Start{Kind: "start", Protocol: ProtocolVersion},
			started:            started,
			lc:                 lc,
			maxIdleQueue:       defaultMaxIdleQueue,
			frames:             framesCh,
			readDone:           readDoneCh,
			ops:                ops,
			ownerExited:        make(chan struct{}),
			fence:              newCallbackFence(),
			shutdownGraceErr:   fmt.Errorf("shutdown grace expired: %w", ErrTransport),
			drainGraceErr:      fmt.Errorf("drain grace expired: %w", ErrTransport),
			nextReqID:          1,
			maxPendingMsgBytes: max(4*limits.MaxFrame, 1<<20),
			ledger:             newCallLedgerWithLimits(defaultMaxLedgerPendingEntries, max(4*limits.MaxFrame, 1<<20), defaultMaxLedgerSeenIDs),
			inFlight:           map[int]*inFlightCall{},
		}
		owner.writer = newFrameWriter(hostConn, limits.MaxFrame, defaultWriteQueueCap, func(wErr error) {
			owner.sendBgOp(writeFailedOp{err: wErr})
		})
		t.Cleanup(owner.writer.close)

		// Pre-fill and continuously saturate o.ops from multiple producers with
		// fast-rejecting host ops so an unbounded priority select would never
		// reach the main select.
		canceledCtx, cancelReq := context.WithCancel(context.Background())
		cancelReq()
		floodDone := make(chan struct{})
		var floodWG sync.WaitGroup
		makeOp := func() sendMsgOp {
			return sendMsgOp{
				ctx:   canceledCtx,
				entry: &pendingMessage{msg: Message{Parts: []string{"flood"}}, reply: make(chan msgReply, 1)},
			}
		}
		for range cap(ops) {
			ops <- makeOp()
		}
		for range 4 {
			floodWG.Add(1)
			go func() {
				defer floodWG.Done()
				for {
					select {
					case <-floodDone:
						return
					case ops <- makeOp():
					}
				}
			}()
		}

		var stopOnce sync.Once
		stopFlood = func() {
			stopOnce.Do(func() {
				close(floodDone)
				done := make(chan struct{})
				go func() {
					floodWG.Wait()
					close(done)
				}()
				for {
					select {
					case <-done:
						return
					case <-ops:
					}
				}
			})
		}
		t.Cleanup(stopFlood)

		beatC = make(chan time.Time, 1)
		return owner, cancelFn, framesCh, readDoneCh, beatC, writtenCh, stopFlood
	}

	t.Run("bounded_priority_batch_services_lifecycle_and_frames_without_draining_backlog", func(t *testing.T) {
		const backlog = 256
		makeBacklogOwner := func(t *testing.T) (*sessionOwner, context.CancelCauseFunc, chan sessionFrame, chan error, chan time.Time, chan sessionOp, *atomic.Int32) {
			t.Helper()
			hostConn, peerConn := net.Pipe()
			t.Cleanup(func() {
				_ = hostConn.Close()
				_ = peerConn.Close()
			})
			go func() {
				_, _ = io.Copy(io.Discard, peerConn)
			}()
			ctx, cancelFn := context.WithCancelCause(t.Context())
			started := time.Now()
			cfg := Config{
				Heartbeat:    10 * time.Millisecond,
				Lease:        5 * time.Second,
				Grace:        200 * time.Millisecond,
				LeaseCeiling: 30 * time.Second,
			}
			limits, err := Limits{}.Resolve(true)
			require.NoError(t, err)
			lc := newLeaseController(&grant{}, cfg.Lease, started.Add(cfg.LeaseCeiling), started, cancelFn)
			t.Cleanup(lc.stop)

			ops := make(chan sessionOp, backlog+16)
			framesCh := make(chan sessionFrame, 4)
			readDoneCh := make(chan error, 1)
			beatC := make(chan time.Time, 1)

			canceledCtx, cancelReq := context.WithCancel(context.Background())
			cancelReq()
			processed := &atomic.Int32{}
			for range backlog {
				reply := make(chan msgReply, 1)
				ops <- sendMsgOp{
					ctx:   canceledCtx,
					entry: &pendingMessage{msg: Message{Parts: []string{"queued"}}, reply: reply},
				}
			}

			owner := &sessionOwner{
				ctx:                ctx,
				cancel:             cancelFn,
				conn:               syntheticInstance{Conn: hostConn},
				h:                  SessionHost{Authority: &grant{}},
				sc:                 syntheticSessionCodec{},
				in:                 sampleSessionInput(),
				cfg:                cfg,
				limits:             limits,
				start:              Start{Kind: "start", Protocol: ProtocolVersion},
				started:            started,
				lc:                 lc,
				maxIdleQueue:       defaultMaxIdleQueue,
				frames:             framesCh,
				readDone:           readDoneCh,
				ops:                ops,
				ownerExited:        make(chan struct{}),
				fence:              newCallbackFence(),
				shutdownGraceErr:   fmt.Errorf("shutdown grace expired: %w", ErrTransport),
				drainGraceErr:      fmt.Errorf("drain grace expired: %w", ErrTransport),
				state:              sessionOpen,
				nextReqID:          1,
				maxPendingMsgBytes: max(4*limits.MaxFrame, 1<<20),
				ledger:             newCallLedgerWithLimits(defaultMaxLedgerPendingEntries, max(4*limits.MaxFrame, 1<<20), defaultMaxLedgerSeenIDs),
				inFlight:           map[int]*inFlightCall{},
			}
			owner.writer = newFrameWriter(hostConn, limits.MaxFrame, defaultWriteQueueCap, func(wErr error) {
				owner.sendBgOp(writeFailedOp{err: wErr})
			})
			t.Cleanup(owner.writer.close)
			return owner, cancelFn, framesCh, readDoneCh, beatC, ops, processed
		}

		t.Run("ctx_done_before_backlog_drained", func(t *testing.T) {
			owner, cancelFn, _, _, beatC, ops, _ := makeBacklogOwner(t)
			cancelFn(context.DeadlineExceeded)
			err := owner.run(beatC)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Greater(t, len(ops), backlog-32, "must not drain entire op backlog before observing ctx.Done")
		})

		t.Run("read_done_before_backlog_drained", func(t *testing.T) {
			owner, cancelFn, _, readDoneCh, beatC, ops, _ := makeBacklogOwner(t)
			defer cancelFn(ErrTeardown)
			readDoneCh <- ErrTransport
			err := owner.run(beatC)
			require.ErrorIs(t, err, ErrTransport)
			require.Greater(t, len(ops), backlog-32, "must not drain entire op backlog before observing readDone")
		})

		t.Run("runner_frame_before_backlog_drained", func(t *testing.T) {
			owner, cancelFn, framesCh, _, beatC, ops, _ := makeBacklogOwner(t)
			defer cancelFn(ErrTeardown)
			code := 1
			sentFlag := false
			framesCh <- sessionFrame{event: Event{
				Kind:     "failure",
				Reason:   "cli_exit",
				Evidence: &ExitEvidence{Code: &code, Sent: &sentFlag},
			}}
			err := owner.run(beatC)
			require.ErrorIs(t, err, ErrCLIExit)
			require.Greater(t, len(ops), backlog-32, "must not drain entire op backlog before servicing runner frame")
		})

		t.Run("heartbeat_tick_before_backlog_drained", func(t *testing.T) {
			owner, cancelFn, framesCh, _, beatC, ops, _ := makeBacklogOwner(t)
			defer cancelFn(ErrTeardown)
			beatC <- time.Now()
			code := 1
			sentFlag := false
			framesCh <- sessionFrame{event: Event{
				Kind:     "failure",
				Reason:   "cli_exit",
				Evidence: &ExitEvidence{Code: &code, Sent: &sentFlag},
			}}
			err := owner.run(beatC)
			require.ErrorIs(t, err, ErrCLIExit)
			require.Empty(t, beatC, "beatC tick must be consumed before draining entire op backlog")
			require.True(t, owner.beat.busy, "onBeatTick must run before draining entire op backlog")
			require.Greater(t, len(ops), backlog-32, "must service beatC and frame within bounded priority ops")
		})
	})

	t.Run("cancellation_deadline_not_starved", func(t *testing.T) {
		owner, cancelFn, _, _, beatC, _, stopFlood := newOwnerFixture(t, 5*time.Second)
		runErr := make(chan error, 1)
		go func() { runErr <- owner.run(beatC) }()

		cancelFn(context.DeadlineExceeded)
		select {
		case err := <-runErr:
			require.ErrorIs(t, err, context.DeadlineExceeded)
		case <-time.After(500 * time.Millisecond):
			stopFlood()
			<-runErr
			t.Fatal("sessionOwner.run starved ctx.Done under continuous host ops")
		}
		stopFlood()
	})

	t.Run("liveness_timer_not_starved", func(t *testing.T) {
		owner, cancelFn, _, _, beatC, _, stopFlood := newOwnerFixture(t, 25*time.Millisecond)
		defer cancelFn(ErrTeardown)
		// An open session loses its lease; a session still starting would
		// report the sandbox as unavailable instead.
		owner.state = sessionOpen
		runErr := make(chan error, 1)
		go func() { runErr <- owner.run(beatC) }()

		select {
		case err := <-runErr:
			require.ErrorIs(t, err, ErrLease)
		case <-time.After(500 * time.Millisecond):
			cancelFn(ErrTeardown)
			stopFlood()
			<-runErr
			t.Fatal("sessionOwner.run starved liveness watchdog under continuous host ops")
		}
		stopFlood()
	})

	t.Run("read_done_not_starved", func(t *testing.T) {
		owner, cancelFn, _, readDoneCh, beatC, _, stopFlood := newOwnerFixture(t, 5*time.Second)
		defer cancelFn(ErrTeardown)
		runErr := make(chan error, 1)
		go func() { runErr <- owner.run(beatC) }()

		readDoneCh <- ErrTransport
		select {
		case err := <-runErr:
			require.ErrorIs(t, err, ErrTransport)
		case <-time.After(500 * time.Millisecond):
			cancelFn(ErrTeardown)
			stopFlood()
			<-runErr
			t.Fatal("sessionOwner.run starved readDone under continuous host ops")
		}
		stopFlood()
	})

	t.Run("heartbeat_tick_not_starved", func(t *testing.T) {
		owner, cancelFn, _, _, beatC, writtenCh, stopFlood := newOwnerFixture(t, 5*time.Second)
		defer cancelFn(ErrTeardown)
		runErr := make(chan error, 1)
		go func() { runErr <- owner.run(beatC) }()

		// Wait for start frame to finish writing.
		select {
		case resp := <-writtenCh:
			require.Equal(t, "start", resp.Kind)
		case <-time.After(500 * time.Millisecond):
			cancelFn(ErrTeardown)
			stopFlood()
			<-runErr
			t.Fatal("timed out waiting for start frame")
		}

		// Deliver heartbeat ticks while ops remains continuously saturated.
		beatSent := false
		deadline := time.After(500 * time.Millisecond)
		for !beatSent {
			select {
			case beatC <- time.Now():
			default:
			}
			select {
			case resp := <-writtenCh:
				if resp.Kind == "heartbeat" {
					beatSent = true
				}
			case <-deadline:
				cancelFn(ErrTeardown)
				stopFlood()
				<-runErr
				t.Fatal("sessionOwner.run starved heartbeat tick under continuous host ops")
			case <-time.After(5 * time.Millisecond):
			}
		}

		cancelFn(ErrTeardown)
		<-runErr
		stopFlood()
	})

	t.Run("runner_frames_not_starved", func(t *testing.T) {
		owner, cancelFn, framesCh, _, beatC, writtenCh, stopFlood := newOwnerFixture(t, 5*time.Second)
		defer cancelFn(ErrTeardown)
		idleSeen := make(chan IdleEvent, 1)
		owner.h.OnIdle = func(ev IdleEvent) {
			select {
			case idleSeen <- ev:
			default:
			}
		}
		runErr := make(chan error, 1)
		go func() { runErr <- owner.run(beatC) }()

		// The runner only speaks after it has read the start frame.
		select {
		case resp := <-writtenCh:
			require.Equal(t, "start", resp.Kind)
		case <-time.After(500 * time.Millisecond):
			cancelFn(ErrTeardown)
			stopFlood()
			<-runErr
			t.Fatal("timed out waiting for start frame")
		}

		zero := 0
		framesCh <- sessionFrame{event: Event{
			Kind:          "turn_idle",
			LastMessageID: &zero,
			Active:        &zero,
			Status:        string(TurnCompleted),
		}}
		select {
		case ev := <-idleSeen:
			require.Equal(t, TurnCompleted, ev.Status)
		case <-time.After(500 * time.Millisecond):
			cancelFn(ErrTeardown)
			stopFlood()
			<-runErr
			t.Fatal("sessionOwner.run starved non-terminal turn_idle frame under continuous host ops")
		}

		code := 1
		sentFlag := false
		framesCh <- sessionFrame{event: Event{
			Kind:     "failure",
			Reason:   "cli_exit",
			Evidence: &ExitEvidence{Code: &code, Sent: &sentFlag},
		}}
		select {
		case err := <-runErr:
			require.ErrorIs(t, err, ErrCLIExit)
		case <-time.After(500 * time.Millisecond):
			cancelFn(ErrTeardown)
			stopFlood()
			<-runErr
			t.Fatal("sessionOwner.run starved terminal runner frame under continuous host ops")
		}
		stopFlood()
	})

	t.Run("session_end_to_end_services_heartbeats_frames_and_shutdown_under_flood", func(t *testing.T) {
		noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		}
		sess, conn, dec := startTestSession(t, noopModel, nil, nil, &grant{}, func(c *Config) {
			c.Heartbeat = 15 * time.Millisecond
			c.Lease = 2 * time.Second
			c.Grace = 500 * time.Millisecond
		})
		send(t, conn, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`)

		// Flood o.ops continuously from multiple goroutines.
		floodStop := make(chan struct{})
		var floodWG sync.WaitGroup
		canceledCtx, cancelReq := context.WithCancel(context.Background())
		cancelReq()
		for range 4 {
			floodWG.Add(1)
			go func() {
				defer floodWG.Done()
				for {
					select {
					case <-floodStop:
						return
					default:
						_, _ = sess.SendMessage(canceledCtx, Message{Parts: []string{"spam"}})
					}
				}
			}()
		}
		defer func() {
			close(floodStop)
			floodWG.Wait()
		}()

		// Heartbeat must still be serviced under continuous host ops.
		gotBeat := make(chan int, 1)
		gotShutdown := make(chan struct{}, 1)
		go func() {
			var frame Response
			for dec.Decode(&frame) == nil {
				switch frame.Kind {
				case "heartbeat":
					select {
					case gotBeat <- frame.ID:
					default:
					}
					send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, frame.ID))
				case "shutdown":
					select {
					case gotShutdown <- struct{}{}:
					default:
					}
					send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
					return
				}
			}
		}()

		select {
		case id := <-gotBeat:
			require.GreaterOrEqual(t, id, 1)
		case <-time.After(time.Second):
			t.Fatal("heartbeat starved under continuous host SendMessage requests")
		}

		shutDone := make(chan error, 1)
		go func() {
			_, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			shutDone <- err
		}()
		select {
		case err := <-shutDone:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("shutdown starved under continuous host SendMessage requests")
		}
	})
}

type gatingWriteCloser struct {
	mu          sync.Mutex
	buf         strings.Builder
	blockPrefix string
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
	closed      bool
}

func (g *gatingWriteCloser) Write(p []byte) (int, error) {
	if g.blockPrefix != "" && strings.Contains(string(p), g.blockPrefix) {
		g.enteredOnce.Do(func() {
			if g.entered != nil {
				close(g.entered)
			}
		})
		if g.release != nil {
			<-g.release
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, io.ErrClosedPipe
	}
	return g.buf.Write(p)
}

func (g *gatingWriteCloser) Close() error {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	return nil
}

func (g *gatingWriteCloser) frames(t *testing.T) []Response {
	t.Helper()
	g.mu.Lock()
	raw := g.buf.String()
	g.mu.Unlock()
	var out []Response
	dec := json.NewDecoder(strings.NewReader(raw))
	for {
		var f Response
		err := dec.Decode(&f)
		if errors.Is(err, io.EOF) {
			return out
		}
		require.NoError(t, err)
		out = append(out, f)
	}
}
