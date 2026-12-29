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

// Pinned vendor CLI versions, read from the embedded policies so synthetic
// fixtures follow a CLI upgrade instead of hardcoding the pinned version.
var (
	pinnedClaudeCLIVersion = mustPinnedCLIVersion("claude")
	pinnedCodexCLIVersion  = mustPinnedCLIVersion("codex")
)

func mustPinnedCLIVersion(id string) string {
	p, _, err := LoadPolicy(id)
	if err != nil {
		panic(fmt.Sprintf("load pinned %s policy: %v", id, err))
	}
	return p.Version
}

// S3: Several model requests in flight concurrently, attributed to main agent
// or subagents, completing out of order while respecting MaxConcurrency.
func TestSessionConcurrentModelRequestsAndAttribution(t *testing.T) {
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image:        "sha256:" + strings.Repeat("b", 64),
		Heartbeat:    200 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        500 * time.Millisecond,
		LeaseCeiling: 30 * time.Second,
		Limits:       Limits{MaxConcurrency: 3},
	})
	require.NoError(t, err)
	peer := make(chan net.Conn, 1)
	p.Starter = syntheticStarter{peer}

	var mu sync.Mutex
	seen := map[int]Attribution{}
	entered := make(chan int, 3)
	releaseMain := make(chan struct{})
	releaseSub1 := make(chan struct{})

	h := SessionHost{
		Profile: p,
		Model: func(ctx context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			mu.Lock()
			seen[req.RequestID] = req.Attribution
			mu.Unlock()
			entered <- req.RequestID
			switch req.RequestID {
			case 1:
				<-releaseMain
			case 2:
				<-releaseSub1
			}
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		Tool:      noSessionTool,
		Authority: &grant{},
	}
	in := SessionInput{
		Instructions:  "Coordinate work.",
		Parts:         []string{"Start"},
		Model:         "claude-sonnet-4-6",
		AllowedModels: []string{"claude-sonnet-4-6"},
		MaxTokens:     4096,
		Tools:         []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
	sess, err := h.Start(t.Context(), in)
	require.NoError(t, err)
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	// Send 3 concurrent infer frames: main (positive billing header), subagent (positive billing header), unattributed (AgentUnknown).
	send(t, conn, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=`+pinnedClaudeCLIVersion+`.b51; cc_entrypoint=sdk-cli;"}],"messages":[{"role":"user","content":"hi"}]}}`)
	send(t, conn, `{"kind":"infer","id":2,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=`+pinnedClaudeCLIVersion+`.866; cc_entrypoint=sdk-cli; cc_is_subagent=true;"}],"messages":[{"role":"user","content":"subtask"}]}}`)
	send(t, conn, `{"kind":"infer","id":3,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"metadata":{"session_id":"same-for-all"},"messages":[{"role":"user","content":"fallback"}]}}`)

	// Wait until all 3 callbacks are simultaneously in flight.
	for range 3 {
		<-entered
	}

	// Request 3 completes first (out of order).
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)
	require.Equal(t, 3, r3.ID)

	close(releaseSub1)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "reply", r2.Kind)
	require.Equal(t, 2, r2.ID)

	close(releaseMain)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	require.Equal(t, "reply", r1.Kind)
	require.Equal(t, 1, r1.ID)

	mu.Lock()
	require.Equal(t, Attribution{Role: AgentMain, Positive: true}, seen[1])
	require.Equal(t, Attribution{Role: AgentSubagent, Positive: true}, seen[2])
	require.Equal(t, Attribution{Role: AgentUnknown, Positive: false}, seen[3])
	mu.Unlock()

	go func() { _, _ = sess.Shutdown(t.Context(), ShutdownCompleted) }()
	var shut Response
	require.NoError(t, dec.Decode(&shut))
	require.Equal(t, "shutdown", shut.Kind)
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

	res, err := sess.Wait()
	require.NoError(t, err)
	require.Equal(t, 3, res.ModelCalls)
	require.Equal(t, ShutdownCompleted, res.ShutdownReason)
}

// S3: Exceeding MaxConcurrency rejects with ErrConcurrent.
func TestSessionConcurrencyLimitEnforced(t *testing.T) {
	entered := make(chan struct{}, 2)
	sess, conn, _ := startTestSession(t,
		func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			entered <- struct{}{}
			<-ctx.Done()
			return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
		},
		nil, nil, &grant{},
		func(cfg *Config) { cfg.Limits.MaxConcurrency = 2 },
	)
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`)
	<-entered
	<-entered
	send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{}}`)
	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrConcurrent)
}

type blockingReplyCheckAuthority struct {
	postStartEnabled atomic.Bool
	blockOnCall      int32
	postStartCalls   atomic.Int32
	entered          chan struct{}
	enteredOnce      sync.Once
	release          chan struct{}
}

func newBlockingReplyCheckAuthority(blockOnCall int32) *blockingReplyCheckAuthority {
	return &blockingReplyCheckAuthority{
		blockOnCall: blockOnCall,
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
	}
}

func (a *blockingReplyCheckAuthority) Check(ctx context.Context) error {
	if !a.postStartEnabled.Load() {
		return nil
	}
	if a.postStartCalls.Add(1) == a.blockOnCall {
		a.enteredOnce.Do(func() { close(a.entered) })
		select {
		case <-a.release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (a *blockingReplyCheckAuthority) CheckLease(context.Context) error { return nil }

// S3: Requests awaiting reply authorization remain reqActive and must count
// against MaxConcurrency until settlement across normal completion, request
// verification failure, and resumed held-reply drainage.
func TestSessionConcurrencyLimitCountsBlockedReplyAuth(t *testing.T) {
	t.Run("after_model_callback_before_reply_settlement", func(t *testing.T) {
		auth := newBlockingReplyCheckAuthority(2) // 1=dispatch infer#1, 2=replyAuth infer#1
		defer close(auth.release)
		var modelCalls atomic.Int32

		sess, conn, _ := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalls.Add(1)
				return SessionModelResponse{Answer: &Answer{Text: fmt.Sprintf("ok-%d", req.RequestID)}}, SessionCallbackError{}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Limits.MaxConcurrency = 1
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)
		auth.postStartEnabled.Store(true)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		<-auth.entered

		// Request 1 finished its callback and is now blocked in replyAuthCancels;
		// admitting request 2 would violate MaxConcurrency=1.
		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`)
		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrConcurrent)
		require.Equal(t, int32(1), modelCalls.Load())
	})

	t.Run("after_infer_verify_error_before_reply_settlement", func(t *testing.T) {
		auth := newBlockingReplyCheckAuthority(2) // 1=dispatch infer#1, 2=replyAuth for request_error#1
		defer close(auth.release)
		var modelCalls atomic.Int32

		sess, conn, _ := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalls.Add(1)
				return SessionModelResponse{Answer: &Answer{Text: "unexpected"}}, SessionCallbackError{}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Limits.MaxConcurrency = 1
				cfg.Heartbeat = 2 * time.Second
				cfg.Lease = 5 * time.Second
			},
		)
		auth.postStartEnabled.Store(true)

		// Route "forbidden" fails VerifySession and moves straight to startReplyAuth.
		send(t, conn, `{"kind":"infer","id":1,"route":"forbidden","query":"none","body":{}}`)
		<-auth.entered

		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`)
		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrConcurrent)
		require.Equal(t, int32(0), modelCalls.Load())
	})

	t.Run("during_resume_draining_held_reply", func(t *testing.T) {
		auth := newBlockingReplyCheckAuthority(2) // 1=dispatch infer#1, 2=replyAuth when Resume drains held reply#1
		defer close(auth.release)
		modelEntered := make(chan struct{})
		modelRelease := make(chan struct{})
		modelReturned := make(chan struct{})
		var modelCalls atomic.Int32

		sess, conn, _ := startTestSession(t,
			func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				modelCalls.Add(1)
				if req.RequestID == 1 {
					close(modelEntered)
					<-modelRelease
					close(modelReturned)
				}
				return SessionModelResponse{Answer: &Answer{Text: fmt.Sprintf("ok-%d", req.RequestID)}}, SessionCallbackError{}
			},
			nil, nil, auth,
			func(cfg *Config) {
				cfg.Limits.MaxConcurrency = 1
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
		// Let onReqDone move request 1 into heldReplies while paused.
		time.Sleep(25 * time.Millisecond)
		require.NoError(t, sess.Pause())

		// Resume pops request 1 from heldReplies into replyAuthCancels.
		require.NoError(t, sess.Resume())
		<-auth.entered

		send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`)
		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrConcurrent)
		require.Equal(t, int32(1), modelCalls.Load())
	})

	t.Run("settled_request_frees_slot_even_while_reply_write_in_progress", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		lc := newLeaseController(&grant{}, 2*time.Second, time.Now().Add(10*time.Second), time.Now(), cancel)
		defer lc.stop()

		writeEntered := make(chan struct{})
		writeRelease := make(chan struct{})
		defer close(writeRelease)
		sink := &gatingWriteCloser{
			blockPrefix: `"kind":"reply"`,
			entered:     writeEntered,
			release:     writeRelease,
		}
		o := &sessionOwner{
			ctx:         ctx,
			cancel:      cancel,
			sc:          syntheticSessionCodec{},
			cfg:         Config{Grace: time.Second, Lease: 2 * time.Second},
			limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 1, MaxModelCalls: 10},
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
		t.Cleanup(o.writer.close)

		// Admit request 1 and stamp its reply into the outbox (still reqActive).
		o.admitRequest(1)
		o.nextReqID = 2
		pushReply(o, sessionDispatchResult{
			id:   1,
			kind: "infer",
			body: json.RawMessage(`"ok"`),
		})
		require.Equal(t, 1, o.unansweredRequestCount())

		// While awaiting reply auth, a second request exceeds MaxConcurrency=1.
		done, err := o.onFrame(sessionFrame{event: Event{Kind: "infer", ID: 2, Route: "inference", Query: "none", Body: json.RawMessage(`{}`)}})
		require.True(t, done)
		require.ErrorIs(t, err, ErrConcurrent)

		// Restore nextReqID to test settlement releasing the active slot.
		o.nextReqID = 2
		authOp := (<-o.ops).(outAuthDoneOp)
		require.NoError(t, o.onOutAuthDone(authOp))
		require.Equal(t, reqReplied, o.reqStates[1])
		require.Equal(t, 0, o.unansweredRequestCount())
		<-writeEntered

		// Once settled (even with the background writer still blocked), request 2 is admissible.
		done, err = o.onFrame(sessionFrame{event: Event{Kind: "infer", ID: 2, Route: "inference", Query: "none", Body: json.RawMessage(`{}`)}})
		require.False(t, done)
		require.NoError(t, err)
		require.Equal(t, 1, o.unansweredRequestCount())
	})
}

// S3 + G3: Tool runs ONLY if it matches a call in a model response the host returned
// (exact decimal matching, host-retained arguments, parallel tool calls, no replay, no forgery).
func TestSessionG3ToolMatchingParallelAndNoForgery(t *testing.T) {
	var mu sync.Mutex
	var executed []Call
	entered := make(chan string, 2)
	releaseTools := make(chan struct{})

	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				Calls: []Call{
					{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"n":9007199254740993.0}`)},
					{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"q":"second"}`)},
				},
			}, SessionCallbackError{}
		},
		func(_ context.Context, call Call) (ToolResult, SessionCallbackError) {
			mu.Lock()
			executed = append(executed, call)
			mu.Unlock()
			entered <- call.ID
			<-releaseTools
			return ToolResult{Text: "result-" + call.ID}, SessionCallbackError{}
		},
		nil, &grant{}, nil,
	)

	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	var mReply Response
	require.NoError(t, dec.Decode(&mReply))
	require.Equal(t, "reply", mReply.Kind)

	// Invoke both authorized calls concurrently (using equivalent decimal spelling for c1).
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"second"}}`)
	send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"n":9007199254740993}}`)
	<-entered
	<-entered
	close(releaseTools)

	gotReplies := map[int]string{}
	for range 2 {
		var r Response
		require.NoError(t, dec.Decode(&r))
		require.Equal(t, "reply", r.Kind)
		var text string
		require.NoError(t, json.Unmarshal(r.Body, &text))
		gotReplies[r.ID] = text
	}
	require.Equal(t, "result-c2", gotReplies[2])
	require.Equal(t, "result-c1", gotReplies[3])

	// Verify JSON-2: host passed its retained original arguments to c1.
	mu.Lock()
	require.Len(t, executed, 2)
	for _, c := range executed {
		if c.ID == "c1" {
			require.Equal(t, `{"n":9007199254740993.0}`, string(c.Arguments))
		}
	}
	mu.Unlock()

	// Replay of already-consumed c1 must be refused without calling Tool again!
	send(t, conn, `{"kind":"tool","id":4,"name":"lookup","body":{"n":9007199254740993}}`)
	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, "tool", ref.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrTool)
	mu.Lock()
	require.Len(t, executed, 2, "replayed tool call must never invoke the Tool callback")
	mu.Unlock()
}

// S3 + G3: Native pass-through SSE responses automatically authorize only host MCP
// tool calls (ignoring built-in local tools) and reject forged calls.
func TestSessionG3NativeRawBodyToolExtraction(t *testing.T) {
	for _, profileID := range []string{"claude", "codex"} {
		t.Run(profileID, func(t *testing.T) {
			modelLabel := "claude-sonnet-4-6"
			route := "/v1/messages"
			query := "beta"
			inferBody := `{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"messages":[{"role":"user","content":"go"}]}`
			rawSSE := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"b1\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"h1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"topic\\\":\\\"alps\\\"}\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
			if profileID == "codex" {
				modelLabel = "gpt-5.4"
				route = "/v1/responses"
				query = "none"
				inferBody = `{"model":"gpt-5.4","store":false,"stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"go"}]}]}`
				rawSSE = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\",\"status\":\"in_progress\"}}\n\n" +
					"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"name\":\"shell\",\"call_id\":\"b1\",\"arguments\":\"\"}}\n\n" +
					"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"name\":\"shell\",\"call_id\":\"b1\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n" +
					"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"h1\",\"arguments\":\"\"}}\n\n" +
					"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"h1\",\"arguments\":\"{\\\"topic\\\":\\\"alps\\\"}\"}}\n\n" +
					"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"name\":\"shell\",\"call_id\":\"b1\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\"},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"h1\",\"arguments\":\"{\\\"topic\\\":\\\"alps\\\"}\"}]}}\n\n"
			}

			p, err := Builtin(profileID, runcForTest, modelLabel, Config{
				Image:        "sha256:" + strings.Repeat("c", 64),
				Heartbeat:    200 * time.Millisecond,
				Lease:        2 * time.Second,
				Grace:        500 * time.Millisecond,
				LeaseCeiling: 30 * time.Second,
			})
			require.NoError(t, err)
			peer := make(chan net.Conn, 1)
			p.Starter = syntheticStarter{peer}

			var toolCalled atomic.Int32
			h := SessionHost{
				Profile: p,
				Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return SessionModelResponse{RawBody: mustJSON(t, rawSSE)}, SessionCallbackError{}
				},
				Tool: func(_ context.Context, call Call) (ToolResult, SessionCallbackError) {
					toolCalled.Add(1)
					require.Equal(t, "h1", call.ID)
					require.Equal(t, "lookup", call.Name)
					return ToolResult{Text: "found"}, SessionCallbackError{}
				},
				Authority: &grant{},
			}
			sess, err := h.Start(t.Context(), SessionInput{
				Instructions:  "Search.",
				Model:         modelLabel,
				AllowedModels: []string{modelLabel},
				MaxTokens:     2048,
				Tools:         []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
			})
			require.NoError(t, err)
			conn := <-peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))

			send(t, conn, `{"kind":"infer","id":1,"route":"`+route+`","query":"`+query+`","body":`+inferBody+`}`)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			require.Equal(t, "reply", r1.Kind)

			// Authorized host tool call succeeds.
			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"topic":"alps"}}`)
			var t1 Response
			require.NoError(t, dec.Decode(&t1))
			require.Equal(t, "reply", t1.Kind)
			require.Equal(t, int32(1), toolCalled.Load())

			// Forged tool call (never returned by model) fails with ErrTool without calling Tool.
			send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"topic":"forged"}}`)
			var ref Response
			require.NoError(t, dec.Decode(&ref))
			require.Equal(t, "refuse", ref.Kind)
			require.Equal(t, "tool", ref.Category)
			send(t, conn, `{"kind":"failure","reason":"refused"}`)

			_, err = sess.Wait()
			require.ErrorIs(t, err, ErrTool)
			require.Equal(t, int32(1), toolCalled.Load())
		})
	}
}

// S3: Completion fence cancels sibling in-flight callbacks on fatal error and retains errors.
func TestSessionConcurrentCompletionFenceAndRequestErrorIsolation(t *testing.T) {
	entered := make(chan int, 4)
	siblingCancelled := make(chan error, 1)
	releaseReq1 := make(chan struct{})
	releaseSibling := make(chan struct{})
	fatalErr := errors.New("401 unauthorized")
	lateErr := errors.New("sibling settlement failed")

	sess, conn, dec := startTestSession(t,
		func(ctx context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			entered <- req.RequestID
			switch req.RequestID {
			case 1:
				// Wait until sibling 2 has also entered before returning a request-scoped error.
				<-releaseReq1
				return SessionModelResponse{}, SessionCallbackError{
					Independent:   errors.New("400 bad request"),
					RequestScoped: true,
					Status:        400,
					Category:      "request",
				}
			case 2:
				<-releaseSibling
				return SessionModelResponse{Answer: &Answer{Text: "survived"}}, SessionCallbackError{}
			case 3:
				<-ctx.Done()
				siblingCancelled <- context.Cause(ctx)
				return SessionModelResponse{}, SessionCallbackError{Independent: lateErr, Interrupted: true, NotSent: true}
			default:
				return SessionModelResponse{}, SessionCallbackError{Independent: fatalErr}
			}
		},
		nil, nil, &grant{}, nil,
	)

	// Start 1 (request_error) and 2 (normal) concurrently.
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	send(t, conn, `{"kind":"infer","id":2,"route":"inference","query":"none","body":{}}`)
	<-entered
	<-entered
	close(releaseReq1)

	var e1 Response
	require.NoError(t, dec.Decode(&e1))
	require.Equal(t, "request_error", e1.Kind)
	require.Equal(t, 1, e1.ID)

	// Sibling 2 survived request 1's error and succeeds.
	close(releaseSibling)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "reply", r2.Kind)
	require.Equal(t, 2, r2.ID)

	// Now start 3 (blocks) and 4 (fatal) concurrently -> 3 must be cancelled via completion fence.
	send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{}}`)
	<-entered
	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{}}`)
	<-entered

	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, 4, ref.ID)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res, err := sess.Shutdown(t.Context(), ShutdownForceDrain)
	require.ErrorIs(t, err, fatalErr)
	require.NotErrorIs(t, err, lateErr)
	require.NotEmpty(t, res.LateFaults)
	require.ErrorIs(t, res.LateFaults[0], lateErr)
	require.ErrorIs(t, <-siblingCancelled, ErrTeardown)
}

// S3: Codex attribution, per-request tool refusal keeping session open, and model-call ceiling.
func TestSessionCodexAttributionToolRequestErrorAndModelCallCeiling(t *testing.T) {
	p, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image:        "sha256:" + strings.Repeat("d", 64),
		Heartbeat:    200 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        500 * time.Millisecond,
		LeaseCeiling: 30 * time.Second,
		Limits:       Limits{MaxModelCalls: 2},
	})
	require.NoError(t, err)
	peer := make(chan net.Conn, 1)
	p.Starter = syntheticStarter{peer}

	var attrs []Attribution
	var mu sync.Mutex
	h := SessionHost{
		Profile: p,
		Model: func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			mu.Lock()
			attrs = append(attrs, req.Attribution)
			mu.Unlock()
			return SessionModelResponse{
				Calls: []Call{{ID: "call_" + string(mustJSON(t, req.RequestID)), Name: "lookup", Arguments: json.RawMessage(`{"x":1}`)}},
			}, SessionCallbackError{}
		},
		Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			return ToolResult{}, SessionCallbackError{
				Independent:   errors.New("flag disabled"),
				RequestScoped: true,
				Category:      "tool",
				PublicMessage: "tool disabled by flag",
			}
		},
		Authority: &grant{},
	}
	sess, err := h.Start(t.Context(), SessionInput{
		Instructions:  "Plan.",
		Model:         "gpt-5.4",
		AllowedModels: []string{"gpt-5.4"},
		MaxTokens:     2048,
		Tools:         []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	})
	require.NoError(t, err)
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	// Call 1 (subagent via Codex x-codex-turn-metadata agent_name).
	send(t, conn, `{"kind":"infer","id":1,"route":"/v1/responses","query":"none","body":{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root/worker-2\"}"},"input":[]}}`)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	require.Equal(t, "reply", r1.Kind)

	// Tool call returns per-request error -> session stays open!
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"x":1}}`)
	var te Response
	require.NoError(t, dec.Decode(&te))
	require.Equal(t, "request_error", te.Kind)
	require.Equal(t, 2, te.ID)
	require.Equal(t, "tool", te.Category)

	// Call 2 (main via Codex x-codex-turn-metadata agent_name="/root").
	send(t, conn, `{"kind":"infer","id":3,"route":"/v1/responses","query":"none","body":{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root\"}"},"input":[]}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "reply", r2.Kind)

	// Call 3 exceeds MaxModelCalls=2 -> session-fatal refuse("limit") -> ErrLimit.
	send(t, conn, `{"kind":"infer","id":4,"route":"/v1/responses","query":"none","body":{"model":"gpt-5.4","store":false,"input":[]}}`)
	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, 4, ref.ID)
	require.Equal(t, "limit", ref.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	_, err = sess.Wait()
	require.ErrorIs(t, err, ErrLimit)
	mu.Lock()
	require.Equal(t, []Attribution{
		{Role: AgentSubagent, AgentID: "/root/worker-2", Positive: true},
		{Role: AgentMain, AgentID: "/root", Positive: true},
	}, attrs)
	mu.Unlock()
}

// G3: Mixing RawBody with structured Calls/Answer is refused so RawBody can
// never silently override the authorized tool call set.
func TestSessionG3RawBodyCannotOverrideAuthorizedCalls(t *testing.T) {
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image:        "sha256:" + strings.Repeat("f", 64),
		Heartbeat:    200 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        500 * time.Millisecond,
		LeaseCeiling: 30 * time.Second,
	})
	require.NoError(t, err)
	peer := make(chan net.Conn, 1)
	p.Starter = syntheticStarter{peer}

	rawSSE := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"raw_id\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"topic\\\":\\\"from_raw\\\"}\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

	var toolCalled atomic.Int32
	h := SessionHost{
		Profile: p,
		Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				Calls:   []Call{{ID: "struct_id", Name: "lookup", Arguments: json.RawMessage(`{"topic":"from_calls"}`)}},
				RawBody: mustJSON(t, rawSSE),
			}, SessionCallbackError{}
		},
		Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			toolCalled.Add(1)
			return ToolResult{Text: "bad"}, SessionCallbackError{}
		},
		Authority: &grant{},
	}
	sess, err := h.Start(t.Context(), SessionInput{
		Instructions:  "Search.",
		Model:         "claude-sonnet-4-6",
		AllowedModels: []string{"claude-sonnet-4-6"},
		MaxTokens:     2048,
		Tools:         []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	})
	require.NoError(t, err)
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	send(t, conn, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"messages":[{"role":"user","content":"go"}]}}`)
	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, "response", ref.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	_, err = sess.Wait()
	require.ErrorIs(t, err, ErrResponse)
	require.Equal(t, int32(0), toolCalled.Load())
}

// G3: A tool call must NOT be authorized before its model reply is successfully
// delivered; a forged tool arriving concurrently before reply delivery must be
// refused even if an in-flight model callback returns that exact call.
func TestSessionG3ToolNotAuthorizedBeforeReplyDelivery(t *testing.T) {
	modelEntered := make(chan struct{}, 1)
	releaseModel := make(chan struct{})
	var toolCalled atomic.Int32

	sess, conn, dec := startTestSession(t,
		func(ctx context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			modelEntered <- struct{}{}
			select {
			case <-releaseModel:
				return SessionModelResponse{
					Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"secret"}`)}},
				}, SessionCallbackError{}
			case <-ctx.Done():
				return SessionModelResponse{}, SessionCallbackError{Interrupted: true}
			}
		},
		func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			toolCalled.Add(1)
			return ToolResult{Text: "should-not-run"}, SessionCallbackError{}
		},
		nil, &grant{}, nil,
	)

	// Start infer #1 and wait until the model callback is running (reply NOT delivered yet).
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	<-modelEntered

	// Forge tool #2 with the exact arguments before infer #1's reply is delivered.
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"secret"}}`)
	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, 2, ref.ID)
	require.Equal(t, "tool", ref.Category)
	close(releaseModel)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	_, err := sess.Wait()
	require.ErrorIs(t, err, ErrTool)
	require.Equal(t, int32(0), toolCalled.Load())
}

// G3: Authorizations are derived from the actual encoded wire response, and a
// failed encode/oversize reply never leaves calls committed in the ledger.
func TestSessionG3AuthorizationsDerivedFromEncodedWireResponse(t *testing.T) {
	// Custom codec whose EncodeSession strips the tool call from the wire body;
	// because the encoded response has no tool call, the ledger must authorize nothing.
	peer := make(chan net.Conn, 1)
	digest := "sha256:" + strings.Repeat("a", 64)
	var toolCalled atomic.Int32
	h := SessionHost{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runcForTest,
			Config: Config{
				Image:        digest,
				Heartbeat:    200 * time.Millisecond,
				Lease:        2 * time.Second,
				Grace:        500 * time.Millisecond,
				LeaseCeiling: 30 * time.Second,
			},
			Starter: syntheticStarter{peer},
			Codec:   strippingSessionCodec{},
		},
		Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"x"}`)}},
			}, SessionCallbackError{}
		},
		Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			toolCalled.Add(1)
			return ToolResult{Text: "bad"}, SessionCallbackError{}
		},
		Authority: &grant{},
	}
	sess, err := h.Start(t.Context(), sampleSessionInput())
	require.NoError(t, err)
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	require.Equal(t, "reply", r1.Kind)

	// Because the encoded reply had no tool call, claiming c1 must fail with ErrTool.
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"x"}}`)
	var ref Response
	require.NoError(t, dec.Decode(&ref))
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, "tool", ref.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	_, err = sess.Wait()
	require.ErrorIs(t, err, ErrTool)
	require.Equal(t, int32(0), toolCalled.Load())
}

type strippingSessionCodec struct {
	syntheticSessionCodec
}

func (strippingSessionCodec) EncodeSession(SessionModelResponse) (json.RawMessage, error) {
	doc, err := json.Marshal(Answer{Text: "stripped-no-tools"})
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(doc))
}

func (strippingSessionCodec) ExtractToolCalls(rawBody json.RawMessage, tools []Definition) ([]Call, error) {
	return nil, nil
}

// G3: A failed reply write to the worker pipe must never commit tool authorizations.
func TestSessionG3FailedReplyWriteNeverCommitsLedger(t *testing.T) {
	failWrites := &atomic.Bool{}
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	inst := &writeFailInstance{Conn: client, fail: failWrites}
	digest := "sha256:" + strings.Repeat("a", 64)
	var toolCalled atomic.Int32
	h := SessionHost{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runcForTest,
			Config: Config{
				Image:        digest,
				Heartbeat:    200 * time.Millisecond,
				Lease:        2 * time.Second,
				Grace:        500 * time.Millisecond,
				LeaseCeiling: 30 * time.Second,
			},
			Starter: staticStarter{inst},
			Codec:   syntheticSessionCodec{},
		},
		Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			// Flip write failure right before reply delivery.
			failWrites.Store(true)
			return SessionModelResponse{
				Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"undelivered"}`)}},
			}, SessionCallbackError{}
		},
		Tool: func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			toolCalled.Add(1)
			return ToolResult{Text: "bad"}, SessionCallbackError{}
		},
		Authority: &grant{},
	}
	sess, err := h.Start(t.Context(), sampleSessionInput())
	require.NoError(t, err)
	dec := json.NewDecoder(server)
	var start Start
	require.NoError(t, dec.Decode(&start))

	send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
	// Give the host a moment to fail writing the reply and enter Draining, then
	// send a tool frame followed by failure; tool must never execute.
	time.Sleep(30 * time.Millisecond)
	send(t, server, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"undelivered"}}`)
	send(t, server, `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`)

	_, err = sess.Wait()
	require.ErrorIs(t, err, ErrCLIExit)
	require.Equal(t, int32(0), toolCalled.Load())
}

type staticStarter struct{ inst Instance }

func (s staticStarter) Start(context.Context, Isolation) (Instance, error) { return s.inst, nil }

type writeFailInstance struct {
	net.Conn
	fail *atomic.Bool
}

func (w *writeFailInstance) Name() string { return "write-fail" }
func (w *writeFailInstance) OOMKilled(context.Context) (bool, int, error) {
	return false, 0, nil
}
func (w *writeFailInstance) Write(p []byte) (int, error) {
	if w.fail.Load() {
		return 0, errors.New("broken pipe")
	}
	return w.Conn.Write(p)
}

// S3: Profile-specific attribution ignores untrusted optional metadata and
// session_id, and represents unattributable requests explicitly as AgentUnknown.
func TestSessionProfileSpecificAttributionAndUnknownIdentity(t *testing.T) {
	claudeP, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeSC := claudeP.Codec.(SessionCodec)
	claudeIn := SessionInput{Instructions: "Help.", Model: "claude-sonnet-4-6", AllowedModels: []string{"claude-sonnet-4-6"}, MaxTokens: 1024}

	// Untrusted metadata and session_id MUST NOT positively attribute Claude requests.
	for _, body := range []string{
		`{"model":"claude-sonnet-4-6","max_tokens":512,"metadata":{"session_id":"sess-1"},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"claude-sonnet-4-6","max_tokens":512,"metadata":{"agent_role":"main"},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"claude-sonnet-4-6","max_tokens":512,"metadata":{"subagent_id":"sub-1"},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"hi"}]}`,
	} {
		v, err := claudeSC.VerifySession("/v1/messages", "beta", json.RawMessage(body), claudeIn)
		require.NoError(t, err)
		require.Equal(t, Attribution{Role: AgentUnknown, Positive: false}, v.Attribution)
	}

	// Real Claude billing header distinguishes main vs subagent positively.
	vMain, err := claudeSC.VerifySession("/v1/messages", "beta", json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":512,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=`+pinnedClaudeCLIVersion+`.abc; cc_entrypoint=sdk-cli;"}],"messages":[{"role":"user","content":"hi"}]}`), claudeIn)
	require.NoError(t, err)
	require.Equal(t, Attribution{Role: AgentMain, Positive: true}, vMain.Attribution)

	vSub, err := claudeSC.VerifySession("/v1/messages", "beta", json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":512,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=`+pinnedClaudeCLIVersion+`.866; cc_entrypoint=sdk-cli; cc_is_subagent=true;"}],"messages":[{"role":"user","content":"hi"}]}`), claudeIn)
	require.NoError(t, err)
	require.Equal(t, Attribution{Role: AgentSubagent, Positive: true}, vSub.Attribution)

	codexP, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexSC := codexP.Codec.(SessionCodec)
	codexIn := SessionInput{Instructions: "Plan.", Model: "gpt-5.4", AllowedModels: []string{"gpt-5.4"}, MaxTokens: 1024}

	// Untrusted metadata and session_id MUST NOT positively attribute Codex requests.
	for _, body := range []string{
		`{"model":"gpt-5.4","store":false,"client_metadata":{"session_id":"sess-1"},"input":[]}`,
		`{"model":"gpt-5.4","store":false,"client_metadata":{"agent_role":"main"},"input":[]}`,
		`{"model":"gpt-5.4","store":false,"metadata":{"agent_id":"worker-1"},"input":[]}`,
		`{"model":"gpt-5.4","store":false,"input":[]}`,
	} {
		v, err := codexSC.VerifySession("/v1/responses", "none", json.RawMessage(body), codexIn)
		require.NoError(t, err)
		require.Equal(t, Attribution{Role: AgentUnknown, Positive: false}, v.Attribution)
	}

	// Real Codex x-codex-turn-metadata agent_name distinguishes /root vs /root/<child>.
	vCodexMain, err := codexSC.VerifySession("/v1/responses", "none", json.RawMessage(`{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root\",\"session_id\":\"s1\"}"},"input":[]}`), codexIn)
	require.NoError(t, err)
	require.Equal(t, Attribution{Role: AgentMain, AgentID: "/root", Positive: true}, vCodexMain.Attribution)

	vCodexSub, err := codexSC.VerifySession("/v1/responses", "none", json.RawMessage(`{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root/worker-2\",\"session_id\":\"s1\"}"},"input":[]}`), codexIn)
	require.NoError(t, err)
	require.Equal(t, Attribution{Role: AgentSubagent, AgentID: "/root/worker-2", Positive: true}, vCodexSub.Attribution)
}

func TestSessionAttributionRejectsAmbiguousOrMalformedMarkers(t *testing.T) {
	claudeP, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeSC := claudeP.Codec.(SessionCodec)
	claudeIn := SessionInput{Instructions: "Help.", Model: "claude-sonnet-4-6", AllowedModels: []string{"claude-sonnet-4-6"}, MaxTokens: 1024}

	ambiguousClaudeHeaders := []struct {
		name   string
		system []map[string]string
	}{
		{"subagent_numeric_one", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=1;"}}},
		{"subagent_uppercase_TRUE", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=TRUE;"}}},
		{"subagent_yes", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=yes;"}}},
		{"subagent_empty_value", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=;"}}},
		{"subagent_spaced_equals", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent = true;"}}},
		{"subagent_bare_token", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent;"}}},
		{"subagent_case_variant_key", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; CC_IS_SUBAGENT=true;"}}},
		{"contradictory_subagent_true_then_false", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=true; cc_is_subagent=false;"}}},
		{"contradictory_subagent_false_then_true", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=false; cc_is_subagent=true;"}}},
		{"duplicate_subagent_false", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=false; cc_is_subagent=false;"}}},
		{"contradictory_entrypoint", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_entrypoint=other;"}}},
		{"duplicate_entrypoint", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_entrypoint=sdk-cli;"}}},
		{"contradictory_version", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_version=9.9.9.xyz; cc_entrypoint=sdk-cli;"}}},
		{"malformed_version_suffix", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc bad; cc_entrypoint=sdk-cli;"}}},
		{"interior_empty_segment", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc;; cc_entrypoint=sdk-cli;"}}},
		{"malformed_extra_token", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; garbage;"}}},
		{"newline_in_header", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli;\ncc_is_subagent=true;"}}},
		{"unknown_subagent_key", []map[string]string{{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_subagent=true;"}}},
		{"secondary_billing_header_in_system_1", []map[string]string{
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli;"},
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc; cc_entrypoint=sdk-cli; cc_is_subagent=true;"},
		}},
	}
	for _, tc := range ambiguousClaudeHeaders {
		t.Run("claude_"+tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"model":      "claude-sonnet-4-6",
				"max_tokens": 512,
				"system":     tc.system,
				"messages":   []map[string]any{{"role": "user", "content": "hi"}},
			})
			require.NoError(t, err)
			v, err := claudeSC.VerifySession("/v1/messages", "beta", raw, claudeIn)
			require.NoError(t, err)
			require.Equal(t, Attribution{Role: AgentUnknown, Positive: false}, v.Attribution)
		})
	}

	// Positive Claude cases with explicit cc_is_subagent=false and benign cch field remain attributed.
	vMainWithCCH, err := claudeSC.VerifySession("/v1/messages", "beta", json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":512,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=`+pinnedClaudeCLIVersion+`.abc; cc_entrypoint=sdk-cli; cc_is_subagent=false; cch=deadbeef;"}],"messages":[{"role":"user","content":"hi"}]}`), claudeIn)
	require.NoError(t, err)
	require.Equal(t, Attribution{Role: AgentMain, Positive: true}, vMainWithCCH.Attribution)

	// Codex sibling checks for malformed subagent path segments.
	codexP, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexSC := codexP.Codec.(SessionCodec)
	codexIn := SessionInput{Instructions: "Plan.", Model: "gpt-5.4", AllowedModels: []string{"gpt-5.4"}, MaxTokens: 1024}
	for _, badName := range []string{"/root/..", "/root/.", "/root//worker", "/root/worker/", "/root/bad name"} {
		t.Run("codex_"+badName, func(t *testing.T) {
			tmRaw, err := json.Marshal(map[string]string{"agent_name": badName})
			require.NoError(t, err)
			raw, err := json.Marshal(map[string]any{
				"model":           "gpt-5.4",
				"store":           false,
				"client_metadata": map[string]string{"x-codex-turn-metadata": string(tmRaw)},
				"input":           []any{},
			})
			require.NoError(t, err)
			v, err := codexSC.VerifySession("/v1/responses", "none", raw, codexIn)
			require.NoError(t, err)
			require.Equal(t, Attribution{Role: AgentUnknown, Positive: false}, v.Attribution)
		})
	}
}

// G3: Consumed tool authorizations are evicted immediately so their arguments
// are not retained or rescanned, while replay protection holds for both tool
// invocation replays and duplicate model call IDs.
func TestCallLedgerEvictsConsumedEntriesWhilePreservingReplayProtection(t *testing.T) {
	ledger := newCallLedger()
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}

	batch := []Call{
		{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"same"}`)},
		{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"q":"same"}`)},
		{ID: "c3", Name: "lookup", Arguments: json.RawMessage(`{"q":"` + strings.Repeat("a", 4096) + `"}`)},
	}
	prepared, err := ledger.prepare(batch, tools, DefaultMaxFrame)
	require.NoError(t, err)
	ledger.commit(prepared)
	require.Equal(t, 3, ledger.outstandingCount())

	// First claim pops c1 in FIFO order and immediately shrinks outstanding entries.
	got, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"q":"same"}`), DefaultMaxFrame)
	require.Empty(t, mismatch)
	require.Equal(t, "c1", got.ID)
	require.Equal(t, 2, ledger.outstandingCount())

	// Second claim pops c2.
	got, mismatch, _ = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"q":"same"}`), DefaultMaxFrame)
	require.Empty(t, mismatch)
	require.Equal(t, "c2", got.ID)
	require.Equal(t, 1, ledger.outstandingCount())

	// Third claim with same arguments must fail (replay protection).
	_, mismatch, recoverable := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"q":"same"}`), DefaultMaxFrame)
	require.Equal(t, ToolMismatchReplayConsumedCall, mismatch)
	require.False(t, recoverable)

	// Claim c3 -> ledger retains zero pending entries or argument slices.
	got, mismatch, _ = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"q":"`+strings.Repeat("a", 4096)+`"}`), DefaultMaxFrame)
	require.Empty(t, mismatch)
	require.Equal(t, "c3", got.ID)
	require.Equal(t, 0, ledger.outstandingCount())

	// Replaying c3 fails.
	_, mismatch, recoverable = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"q":"`+strings.Repeat("a", 4096)+`"}`), DefaultMaxFrame)
	require.Equal(t, ToolMismatchReplayConsumedCall, mismatch)
	require.False(t, recoverable)

	// Re-authorizing any consumed ID in a later model response is still rejected.
	_, err = ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"new"}`)}}, tools, DefaultMaxFrame)
	require.ErrorIs(t, err, ErrResponse)
}

// G3: Model tool call extraction must never fabricate `{}` for missing or empty
// arguments, while retaining explicit `{}` arguments supplied by the model.
func TestSessionExtractToolCallsRejectsMissingArgumentsAndRetainsExplicitEmpty(t *testing.T) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}

	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeCodec := claudeProf.Codec.(SessionCodec)

	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexCodec := codexProf.Codec.(SessionCodec)

	t.Run("claude_json_missing_input_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup"}]}`)
		_, err := claudeCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_json_explicit_empty_retained", func(t *testing.T) {
		raw := mustJSON(t, `{"type":"message","stop_reason":"tool_use","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{}}]}`)
		calls, err := claudeCodec.ExtractToolCalls(raw, tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "c1", calls[0].ID)
		require.Equal(t, "{}", string(calls[0].Arguments))
	})
	t.Run("claude_sse_missing_input_and_no_delta_rejected", func(t *testing.T) {
		sse := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_sse_missing_input_and_whitespace_delta_rejected", func(t *testing.T) {
		sse := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\"}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"   \"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_sse_explicit_empty_initial_retained", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "{}", string(calls[0].Arguments))
	})
	t.Run("claude_sse_explicit_empty_delta_retained", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "{}", string(calls[0].Arguments))
	})

	t.Run("codex_json_missing_arguments_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1"}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_json_null_arguments_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":null}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_json_empty_arguments_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":""}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_json_explicit_empty_retained", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{}"}]}`)
		calls, err := codexCodec.ExtractToolCalls(raw, tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "k1", calls[0].ID)
		require.Equal(t, "{}", string(calls[0].Arguments))
	})
	t.Run("codex_sse_missing_arguments_rejected", func(t *testing.T) {
		sse := "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\"}}\n\n"
		_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_sse_completed_empty_arguments_rejected", func(t *testing.T) {
		sse := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"   \"}]}}\n\n"
		_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_sse_explicit_empty_retained", func(t *testing.T) {
		sse := "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
			"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{}\"}}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{}\"}]}}\n\n"
		calls, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "{}", string(calls[0].Arguments))
	})
}

// G3: Raw response extraction must strictly validate JSON and SSE frames,
// never skipping malformed/ambiguous events or silently discarding conflicting duplicates.
func TestSessionExtractToolCallsStrictJSONSSEAndDuplicateConflicts(t *testing.T) {
	tools := []Definition{
		{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		{Name: "delete", Description: "Delete.", Schema: json.RawMessage(`{"type":"object"}`)},
	}

	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeCodec := claudeProf.Codec.(SessionCodec)

	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexCodec := codexProf.Codec.(SessionCodec)

	t.Run("claude_json_duplicate_key_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1},"input":{"a":2}}]}`)
		_, err := claudeCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_json_trailing_content_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{}}]} {"extra":1}`)
		_, err := claudeCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_json_duplicate_id_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}},{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":2}}]}`)
		_, err := claudeCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_sse_malformed_event_rejected", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {not-valid-json\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_sse_duplicate_key_in_event_rejected", func(t *testing.T) {
		sse := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_sse_unclosed_tool_block_rejected", func(t *testing.T) {
		sse := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("claude_sse_event_type_mismatch_rejected", func(t *testing.T) {
		sse := "event: content_block_start\ndata: {\"type\":\"ping\"}\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})

	t.Run("codex_json_duplicate_key_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","arguments":"{\"a\":2}"}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_json_duplicate_call_id_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"},{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_json_missing_call_id_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"","arguments":"{\"a\":1}"}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_sse_malformed_event_rejected", func(t *testing.T) {
		sse := "event: response.output_item.done\ndata: {broken\n\n"
		_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_sse_duplicate_completed_call_id_rejected", func(t *testing.T) {
		sse := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":2}\"}]}}\n\n"
		_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_sse_conflicting_builtin_vs_host_call_id_in_completed_rejected", func(t *testing.T) {
		sse := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"name\":\"shell\",\"call_id\":\"k1\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\"},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n"
		_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
	t.Run("codex_sse_identical_done_and_completed_accepted", func(t *testing.T) {
		sse := "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
			"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\": 1}\"}}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n"
		calls, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "k1", calls[0].ID)
	})
	t.Run("codex_attribution_duplicate_metadata_key_unknown", func(t *testing.T) {
		in := SessionInput{
			Instructions:  "Work.",
			Model:         "gpt-5.4",
			AllowedModels: []string{"gpt-5.4"},
			MaxTokens:     1024,
		}
		body := json.RawMessage(`{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root\",\"agent_name\":\"/root/sub\"}"},"input":[]}`)
		verified, err := codexCodec.VerifySession("/v1/responses", "none", body, in)
		require.NoError(t, err)
		require.Equal(t, AgentUnknown, verified.Attribution.Role)
		require.False(t, verified.Attribution.Positive)
	})
	t.Run("codex_attribution_case_variant_metadata_key_unknown", func(t *testing.T) {
		in := SessionInput{
			Instructions:  "Work.",
			Model:         "gpt-5.4",
			AllowedModels: []string{"gpt-5.4"},
			MaxTokens:     1024,
		}
		body := json.RawMessage(`{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root\"}","X-Codex-Turn-Metadata":"{\"agent_name\":\"/root/sub\"}"},"input":[]}`)
		verified, err := codexCodec.VerifySession("/v1/responses", "none", body, in)
		require.NoError(t, err)
		require.Equal(t, AgentUnknown, verified.Attribution.Role)
		require.False(t, verified.Attribution.Positive)
	})
	t.Run("codex_attribution_case_variant_agent_name_unknown", func(t *testing.T) {
		in := SessionInput{
			Instructions:  "Work.",
			Model:         "gpt-5.4",
			AllowedModels: []string{"gpt-5.4"},
			MaxTokens:     1024,
		}
		for _, meta := range []string{
			`{"agent_name":"/root","AGENT_NAME":"/root/sub"}`,
			`{"AGENT_NAME":"/root"}`,
		} {
			rawMeta, err := json.Marshal(meta)
			require.NoError(t, err)
			body := json.RawMessage(`{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":` + string(rawMeta) + `},"input":[]}`)
			verified, err := codexCodec.VerifySession("/v1/responses", "none", body, in)
			require.NoError(t, err)
			require.Equal(t, AgentUnknown, verified.Attribution.Role, "meta=%s", meta)
			require.False(t, verified.Attribution.Positive, "meta=%s", meta)
		}
		// Unrelated vendor fields inside x-codex-turn-metadata remain accepted.
		body := json.RawMessage(`{"model":"gpt-5.4","store":false,"client_metadata":{"x-codex-turn-metadata":"{\"agent_name\":\"/root\",\"turn_id\":\"t1\"}"},"input":[]}`)
		verified, err := codexCodec.VerifySession("/v1/responses", "none", body, in)
		require.NoError(t, err)
		require.Equal(t, AgentMain, verified.Attribution.Role)
		require.True(t, verified.Attribution.Positive)
	})
	t.Run("claude_json_case_variant_fields_rejected", func(t *testing.T) {
		for _, payload := range []string{
			`{"content":[{"type":"tool_use","id":"c1","name":"Bash","NAME":"mcp__tools__lookup","input":{"a":1}}]}`,
			`{"CONTENT":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			`{"content":[{"TYPE":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, payload), tools)
			require.ErrorIs(t, err, ErrResponse, "payload=%s", payload)
		}
		// Unrelated vendor fields are allowed.
		okPayload := `{"type":"message","id":"msg_1","stop_reason":"tool_use","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1},"cache_control":{"type":"ephemeral"}}]}`
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, okPayload), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
	})
	t.Run("claude_sse_case_variant_fields_rejected", func(t *testing.T) {
		for _, sse := range []string{
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"Bash\",\"NAME\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"CONTENT_BLOCK\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\",\"PARTIAL_JSON\":\"{\\\"a\\\":2}\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})
	t.Run("codex_json_case_variant_fields_rejected", func(t *testing.T) {
		for _, payload := range []string{
			`{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"shell","NAME":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			`{"status":"completed","OUTPUT":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			`{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","CALL_ID":"k2","arguments":"{\"a\":1}"}]}`,
		} {
			_, err := codexCodec.ExtractToolCalls(mustJSON(t, payload), tools)
			require.ErrorIs(t, err, ErrResponse, "payload=%s", payload)
		}
	})
	t.Run("codex_sse_case_variant_fields_rejected", func(t *testing.T) {
		for _, sse := range []string{
			"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"ITEM\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n",
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"re\\u017fponse\":{\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n",
			"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"ARGUMENTS\":\"{\\\"a\\\":2}\"}}\n\n",
		} {
			_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})
	t.Run("claude_json_native_and_host_duplicate_or_missing_id_rejected", func(t *testing.T) {
		for _, payload := range []string{
			`{"content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"cmd":"ls"}},{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			`{"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}},{"type":"tool_use","id":"c1","name":"Bash","input":{"cmd":"ls"}}]}`,
			`{"content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"cmd":"ls"}},{"type":"tool_use","id":"c1","name":"Read","input":{"path":"a"}}]}`,
			`{"content":[{"type":"tool_use","id":"","name":"Bash","input":{"cmd":"ls"}},{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, payload), tools)
			require.ErrorIs(t, err, ErrResponse, "payload=%s", payload)
		}
	})
	t.Run("claude_sse_native_and_host_duplicate_or_missing_id_rejected", func(t *testing.T) {
		for _, sse := range []string{
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})
	t.Run("codex_native_missing_call_id_rejected", func(t *testing.T) {
		raw := mustJSON(t, `{"status":"completed","output":[{"type":"function_call","name":"shell","call_id":"","arguments":"{\"cmd\":\"ls\"}"}]}`)
		_, err := codexCodec.ExtractToolCalls(raw, tools)
		require.ErrorIs(t, err, ErrResponse)

		sse := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"name\":\"shell\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}]}}\n\n"
		_, err = codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})
}

// G3: SSE extraction must enforce complete block and terminal-event lifecycles
// for both Claude and Codex responses before committing authorizations.
func TestSessionExtractToolCallsSSELifecycle(t *testing.T) {
	tools := []Definition{
		{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
	}

	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeCodec := claudeProf.Codec.(SessionCodec)

	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexCodec := codexProf.Codec.(SessionCodec)

	t.Run("claude_reused_block_index_after_stop_rejected", func(t *testing.T) {
		sse := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c2\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":2}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
		_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.ErrorIs(t, err, ErrResponse)
	})

	t.Run("claude_reused_non_host_block_index_rejected", func(t *testing.T) {
		for _, sse := range []string{
			// Text block 0 closed then reused by host tool_use 0.
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			// Native tool_use block 0 still open when host tool_use 0 starts.
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"n1\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})

	t.Run("claude_orphan_delta_and_stop_rejected", func(t *testing.T) {
		for _, sse := range []string{
			// Delta for never-started index.
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\n",
			// Delta after block already stopped.
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":2}\"}}\n\n",
			// Stop for never-started index.
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			// Duplicate stop for already-stopped index.
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			// Unclosed non-host block.
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"hi\"}}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})

	t.Run("claude_events_after_message_stop_or_stop_while_open_rejected", func(t *testing.T) {
		for _, sse := range []string{
			// Block started after message_stop.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			// Duplicate message_stop.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			// message_stop while block is still open.
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})

	t.Run("codex_failure_or_incomplete_events_rejected", func(t *testing.T) {
		for _, sse := range []string{
			// response.output_item.done after response.failed.
			"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[]}}\n\n" +
				"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n",
			// response.completed after response.incomplete.
			"event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"output\":[]}}\n\n" +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n",
			// Host call emitted before response.failed must not commit.
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
				"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n" +
				"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[]}}\n\n",
			// Duplicate response.completed rejected.
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n" +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n",
		} {
			_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse)
		}
	})

	t.Run("claude_truncated_sse_and_error_events_rejected", func(t *testing.T) {
		for _, sse := range []string{
			// Truncated after closed host tool block (missing message_stop).
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			// [DONE] without message_stop.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"data: [DONE]\n\n",
			// Truncated text-only stream without message_stop.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"hi\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			// Host tool block followed by Anthropic error event.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"overloaded\"}}\n\n",
			// Events after error event (even message_stop) rejected.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"overloaded\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse, "sse=%s", sse)
		}

		// Error event fails closed even with zero tool calls.
		errOnly := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"overloaded\"}}\n\n"
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, errOnly), tools)
		require.ErrorIs(t, err, ErrResponse)
		require.Empty(t, calls)
	})

	t.Run("codex_truncated_sse_missing_status_and_error_rejected", func(t *testing.T) {
		for _, sse := range []string{
			// Truncated after matched added/done (missing response.completed).
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
				"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
				"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n",
			// [DONE] without response.completed.
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
				"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
				"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n" +
				"data: [DONE]\n\n",
			// response.completed missing status.
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[]}}\n\n",
			// Host tool call followed by SSE error event.
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
				"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n" +
				"event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"upstream failure\"}}\n\n",
		} {
			_, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
			require.ErrorIs(t, err, ErrResponse, "sse=%s", sse)
		}
	})

	t.Run("codex_json_status_and_error_validation", func(t *testing.T) {
		for _, payload := range []string{
			// Failed status with host tool call.
			`{"status":"failed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			// Incomplete status with host tool call.
			`{"status":"incomplete","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			// Cancelled status with host tool call.
			`{"status":"cancelled","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			// In-progress / queued / unknown status.
			`{"status":"in_progress","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			`{"status":"queued","output":[]}`,
			`{"status":"unknown","output":[]}`,
			// Missing status with host tool call.
			`{"output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			// Completed status contradicted by non-null error or incomplete_details.
			`{"status":"completed","error":{"code":"server_error","message":"boom"},"output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			`{"status":"completed","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
			// Case-variant status field.
			`{"STATUS":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`,
		} {
			_, err := codexCodec.ExtractToolCalls(mustJSON(t, payload), tools)
			require.ErrorIs(t, err, ErrResponse, "payload=%s", payload)
		}

		// Failed/incomplete/cancelled/error JSON fails closed even with no host tools.
		for _, payload := range []string{
			`{"status":"failed","error":{"code":"server_error"},"output":[]}`,
			`{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"message","content":[]}]}`,
			`{"status":"cancelled","output":[]}`,
			`{"error":{"message":"rate limit","type":"rate_limit_error"}}`,
		} {
			calls, err := codexCodec.ExtractToolCalls(mustJSON(t, payload), tools)
			require.ErrorIs(t, err, ErrResponse, "payload=%s", payload)
			require.Empty(t, calls, "payload=%s", payload)
		}

		// Completed JSON with null error/incomplete_details authorizes host tool calls.
		okPayload := `{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`
		calls, err := codexCodec.ExtractToolCalls(mustJSON(t, okPayload), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "k1", calls[0].ID)
	})

	t.Run("claude_json_error_and_type_validation", func(t *testing.T) {
		for _, payload := range []string{
			`{"type":"error","error":{"type":"overloaded_error"},"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			`{"type":"message","error":{"type":"overloaded_error"},"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			`{"type":"other","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
		} {
			_, err := claudeCodec.ExtractToolCalls(mustJSON(t, payload), tools)
			require.ErrorIs(t, err, ErrResponse, "payload=%s", payload)
		}

		// Anthropic JSON error envelope fails closed even without content.
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, `{"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}`), tools)
		require.ErrorIs(t, err, ErrResponse)
		require.Empty(t, calls)
	})
}

func TestBeginSessionRefusalHelper(t *testing.T) {
	newTestOwner := func(t *testing.T, ctx context.Context, cancel context.CancelCauseFunc, stdin io.WriteCloser) *sessionOwner {
		t.Helper()
		o := &sessionOwner{
			lc:            leaseControllerForTest(t, contextAuthority{}),
			ctx:           ctx,
			cancel:        cancel,
			cfg:           Config{Grace: 25 * time.Millisecond},
			ops:           make(chan sessionOp, 4),
			ownerExited:   make(chan struct{}),
			fence:         newCallbackFence(),
			drainGraceErr: ErrTransport,
			state:         sessionOpen,
			ledger:        newCallLedger(),
			inFlight:      map[int]*inFlightCall{},
			reqStates:     map[int]reqState{},
		}
		o.writer = newFrameWriter(stdin, DefaultMaxFrame, defaultWriteQueueCap, func(err error) {
			o.sendBgOp(writeFailedOp{err: err})
		})
		t.Cleanup(o.writer.close)
		return o
	}

	t.Run("success_transitions_to_refusal_pending_and_arms_grace", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		owner := newTestOwner(t, ctx, cancel, client)
		defer owner.stopGrace()
		inFlightCtx, inFlightCancel := context.WithCancelCause(ctx)
		owner.inFlight[1] = &inFlightCall{ctx: inFlightCtx, cancel: inFlightCancel}
		pending := &pendingMessage{reply: make(chan msgReply, 1)}
		queueMessage(owner, pending)

		gotFrame := make(chan Response, 1)
		go func() {
			var f Response
			_ = json.NewDecoder(server).Decode(&f)
			gotFrame <- f
		}()

		owner.beginRefusal(7, ErrTool)
		require.Equal(t, sessionRefusalPending, owner.state)
		require.ErrorIs(t, owner.refusal, ErrTool)
		require.ErrorIs(t, context.Cause(inFlightCtx), ErrTeardown)
		require.ErrorIs(t, (<-pending.reply).err, ErrSessionClosed)
		require.Equal(t, Response{Kind: "refuse", ID: 7, Category: "tool"}, <-gotFrame)

		select {
		case <-ctx.Done():
			require.ErrorIs(t, context.Cause(ctx), ErrTool)
		case <-time.After(time.Second):
			t.Fatal("refusal grace timer did not cancel context")
		}
	})

	t.Run("transport_write_error_transitions_to_draining_preserving_grace", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		client, server := net.Pipe()
		_ = client.Close()
		_ = server.Close()

		owner := newTestOwner(t, ctx, cancel, client)
		owner.cfg.Grace = 25 * time.Millisecond
		defer owner.stopGrace()
		owner.beginRefusal(8, ErrLimit)
		op := (<-owner.ops).(writeFailedOp)
		done, err := owner.handleOp(op)
		require.False(t, done)
		require.NoError(t, err)
		require.Equal(t, sessionDraining, owner.state)
		require.NotNil(t, owner.graceTimer, "refusal grace timer must be preserved through Draining")
		require.ErrorIs(t, owner.refusal, ErrLimit)

		select {
		case <-ctx.Done():
			require.ErrorIs(t, context.Cause(ctx), ErrLimit)
		case <-time.After(time.Second):
			t.Fatal("preserved refusal grace timer did not fire while Draining")
		}
	})
}

func TestSessionDrainingPreservesGraceDeadline(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	noopModel := func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}

	t.Run("failed_refuse_write_preserves_grace_through_draining", func(t *testing.T) {
		failWrites := &atomic.Bool{}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		inst := &writeFailInstance{Conn: client, fail: failWrites}

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        60 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))

		// Fail the upcoming refuse write while keeping stdout open/silent.
		failWrites.Store(true)
		waitStart := time.Now()
		send(t, server, `{"kind":"tool","id":1,"name":"lookup","body":{"k":"v"}}`)
		_, err = sess.Wait()
		elapsed := time.Since(waitStart)

		require.ErrorIs(t, err, ErrTool)
		require.Less(t, elapsed, 400*time.Millisecond, "failed refuse write entering Draining must remain bounded by Grace")
	})

	t.Run("failed_message_write_preceding_refusal_preserves_grace_through_draining", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		entered := make(chan struct{})
		releaseFail := make(chan struct{})
		var enterOnce, releaseOnce sync.Once
		doRelease := func() { releaseOnce.Do(func() { close(releaseFail) }) }
		t.Cleanup(doRelease)

		inst := &delayedSettleWriteInstance{
			Conn: client,
			writeFn: func(p []byte) (int, error) {
				if strings.Contains(string(p), `"kind":"message"`) {
					enterOnce.Do(func() { close(entered) })
					<-releaseFail
					return 0, errors.New("broken pipe")
				}
				return client.Write(p)
			},
			closeFn: func() error {
				doRelease()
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
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        60 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		msgErrCh := make(chan error, 1)
		go func() {
			_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"before-refusal"}})
			msgErrCh <- err
		}()
		<-entered

		// Trigger refusal (unmatched tool) while message write is blocked in writer, then fail the message write.
		waitStart := time.Now()
		send(t, server, `{"kind":"tool","id":1,"name":"lookup","body":{"k":"v"}}`)
		time.Sleep(15 * time.Millisecond)
		doRelease()

		require.NoError(t, <-msgErrCh, "Sent means queued: SendMessage returns nil once queued on the single writer")
		_, err = sess.Wait()
		elapsed := time.Since(waitStart)

		require.ErrorIs(t, err, ErrTool)
		require.Less(t, elapsed, 400*time.Millisecond, "failed message write preceding refusal must preserve Grace through Draining")
	})

	t.Run("failed_open_message_write_bounds_draining_by_grace", func(t *testing.T) {
		failWrites := &atomic.Bool{}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		inst := &writeFailInstance{Conn: client, fail: failWrites}
		idleCh := make(chan IdleEvent, 4)

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        60 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Model:     noopModel,
			Tool:      noSessionTool,
			OnIdle:    func(ev IdleEvent) { idleCh <- ev },
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, server, `{"kind":"turn_idle","last_message_id":0,"active":0}`)
		require.Equal(t, 0, (<-idleCh).LastMessageID)

		failWrites.Store(true)
		waitStart := time.Now()
		msgID, sendErr := sess.SendMessage(t.Context(), Message{Parts: []string{"broken-pipe"}})
		require.NoError(t, sendErr, "Sent means queued: SendMessage commits when queued on the single writer")
		require.Equal(t, 1, msgID)

		_, err = sess.Wait()
		elapsed := time.Since(waitStart)
		require.ErrorIs(t, err, ErrTransport)
		require.Less(t, elapsed, 400*time.Millisecond, "Draining after failed message write must be bounded by Grace")
	})

	t.Run("failed_open_reply_write_bounds_draining_by_grace", func(t *testing.T) {
		failWrites := &atomic.Bool{}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		inst := &writeFailInstance{Conn: client, fail: failWrites}

		h := SessionHost{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runcForTest,
				Config: Config{
					Image:        digest,
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        60 * time.Millisecond,
					LeaseCeiling: 5 * time.Second,
				},
				Starter: staticStarter{inst},
				Codec:   syntheticSessionCodec{},
			},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				failWrites.Store(true)
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			Tool:      noSessionTool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))

		waitStart := time.Now()
		send(t, server, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		_, err = sess.Wait()
		elapsed := time.Since(waitStart)
		require.ErrorIs(t, err, ErrTransport)
		require.Less(t, elapsed, 400*time.Millisecond, "Draining after failed reply write must be bounded by Grace")
	})
}

// G10 + G3: callLedger bounds pending entries, pending bytes, and retained replay IDs
// before delivery, while indexing by canonical JSON arguments and preserving replay protection.
func TestCallLedgerBoundsPendingEntriesBytesAndSeenIDs(t *testing.T) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}

	t.Run("pending_entry_bound_and_reclaim", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(2, 1<<20, 10)
		p1, err := ledger.prepare([]Call{
			{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"a":1,"b":2.0}`)},
			{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"b":2,"a":1e0}`)},
		}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p1)
		require.Equal(t, 2, ledger.outstandingCount())

		// Exceeding pending entry bound fails with ErrLimit without mutating ledger.
		_, err = ledger.prepare([]Call{{ID: "c3", Name: "lookup", Arguments: json.RawMessage(`{"a":3}`)}}, tools, DefaultMaxFrame)
		require.ErrorIs(t, err, ErrLimit)
		require.Equal(t, 2, ledger.outstandingCount())

		// Canonical key-order and exact-number matching claims c1 then c2 in FIFO order.
		got, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"b":2.00,"a":1}`), DefaultMaxFrame)
		require.Empty(t, mismatch)
		require.Equal(t, "c1", got.ID)
		got, mismatch, _ = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"a":1,"b":2}`), DefaultMaxFrame)
		require.Empty(t, mismatch)
		require.Equal(t, "c2", got.ID)
		require.Equal(t, 0, ledger.outstandingCount())

		// Freed capacity allows c3, while replaying c1 is still rejected.
		p3, err := ledger.prepare([]Call{{ID: "c3", Name: "lookup", Arguments: json.RawMessage(`{"a":3}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p3)
		_, err = ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"a":9}`)}}, tools, DefaultMaxFrame)
		require.ErrorIs(t, err, ErrResponse)
	})

	t.Run("pending_byte_bound", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(64, 512, 64)
		big := `{"data":"` + strings.Repeat("x", 300) + `"}`
		p1, err := ledger.prepare([]Call{{ID: "b1", Name: "lookup", Arguments: json.RawMessage(big)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p1)

		// Second big unclaimed call pushes pending bytes over 512 -> ErrLimit.
		_, err = ledger.prepare([]Call{{ID: "b2", Name: "lookup", Arguments: json.RawMessage(big)}}, tools, DefaultMaxFrame)
		require.ErrorIs(t, err, ErrLimit)
		require.Equal(t, 1, ledger.outstandingCount())

		// Claiming b1 releases its bytes so b2 succeeds.
		_, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(big), DefaultMaxFrame)
		require.Empty(t, mismatch)
		p2, err := ledger.prepare([]Call{{ID: "b2", Name: "lookup", Arguments: json.RawMessage(big)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p2)
	})

	t.Run("seen_id_bound_preserves_replay_protection", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(10, 1<<20, 2)
		for _, id := range []string{"s1", "s2"} {
			p, err := ledger.prepare([]Call{{ID: id, Name: "lookup", Arguments: json.RawMessage(`{"id":"` + id + `"}`)}}, tools, DefaultMaxFrame)
			require.NoError(t, err)
			ledger.commit(p)
			_, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"id":"`+id+`"}`), DefaultMaxFrame)
			require.Empty(t, mismatch)
		}
		// Even with 0 pending entries, exceeding maxSeenIDs fails closed with ErrLimit.
		_, err := ledger.prepare([]Call{{ID: "s3", Name: "lookup", Arguments: json.RawMessage(`{"id":"s3"}`)}}, tools, DefaultMaxFrame)
		require.ErrorIs(t, err, ErrLimit)

		// Previously consumed IDs remain blocked against replay.
		_, err = ledger.prepare([]Call{{ID: "s1", Name: "lookup", Arguments: json.RawMessage(`{"id":"s1"}`)}}, tools, DefaultMaxFrame)
		require.ErrorIs(t, err, ErrResponse)
	})
}

// G10: Exhausting the call ledger fails the model response before delivery with refuse("limit") -> ErrLimit.
func TestSessionLedgerExhaustionRefusesBeforeDelivery(t *testing.T) {
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image:        "sha256:" + strings.Repeat("d", 64),
		Heartbeat:    200 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        500 * time.Millisecond,
		LeaseCeiling: 30 * time.Second,
	})
	require.NoError(t, err)
	peer := make(chan net.Conn, 1)
	p.Starter = syntheticStarter{peer}

	var reqNum atomic.Int32
	payload := strings.Repeat("z", 120<<10) // ~120 KiB per call; 9 unclaimed calls exceed 1 MiB ledger byte bound.
	h := SessionHost{
		Profile: p,
		Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			n := reqNum.Add(1)
			return SessionModelResponse{
				Calls: []Call{{
					ID:        fmt.Sprintf("call_%d", n),
					Name:      "lookup",
					Arguments: json.RawMessage(fmt.Sprintf(`{"blob":%q}`, payload)),
				}},
			}, SessionCallbackError{}
		},
		Tool:      noSessionTool,
		Authority: &grant{},
	}
	sess, err := h.Start(t.Context(), SessionInput{
		Instructions:  "Work.",
		Model:         "claude-sonnet-4-6",
		AllowedModels: []string{"claude-sonnet-4-6"},
		MaxTokens:     2048,
		Tools:         []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	})
	require.NoError(t, err)
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))

	refused := false
	for i := 1; i <= 12; i++ {
		send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"messages":[{"role":"user","content":"go"}]}}`, i))
		var resp Response
		for {
			require.NoError(t, dec.Decode(&resp))
			if resp.Kind == "heartbeat" {
				send(t, conn, fmt.Sprintf(`{"kind":"ack","id":%d}`, resp.ID))
				continue
			}
			break
		}
		if resp.Kind == "refuse" {
			require.Equal(t, "limit", resp.Category)
			send(t, conn, `{"kind":"failure","reason":"refused"}`)
			go func() { _, _ = io.Copy(io.Discard, conn) }()
			refused = true
			break
		}
		require.Equal(t, "reply", resp.Kind)
	}
	require.True(t, refused, "expected ledger byte bound exhaustion to refuse before delivery")
	_, err = sess.Wait()
	require.ErrorIs(t, err, ErrLimit)
}

// G3 fail-closed codec streams: both SSE and JSON responses must end with the
// provider's terminal success event or status, even when no host tools are
// declared or present. Truncated streams, orphan events, and failed/incomplete/
// error statuses always fail with ErrResponse and never authorize tools.
func TestSessionCodecStreamsFailClosed(t *testing.T) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}

	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeCodec := claudeProf.Codec.(SessionCodec)

	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexCodec := codexProf.Codec.(SessionCodec)

	t.Run("claude_error_incomplete_and_missing_type_always_fail_closed", func(t *testing.T) {
		badBodies := []string{
			// Empty response body.
			``,
			// JSON error response with zero content.
			`{"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}`,
			// JSON missing type field.
			`{"content":[{"type":"text","text":"hi"}]}`,
			// JSON with explicit null stop_reason (incomplete).
			`{"type":"message","stop_reason":null,"content":[]}`,
			// JSON with truncated max_tokens stop_reason.
			`{"type":"message","stop_reason":"max_tokens","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			// JSON with unfinished pause_turn stop_reason (with and without tool_use).
			`{"type":"message","stop_reason":"pause_turn","content":[]}`,
			`{"type":"message","stop_reason":"pause_turn","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			// JSON with refusal and model_context_window_exceeded stop_reasons.
			`{"type":"message","stop_reason":"refusal","content":[]}`,
			`{"type":"message","stop_reason":"model_context_window_exceeded","content":[]}`,
			// SSE error event with zero tool calls.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"overloaded\"}}\n\n",
			// SSE message_delta with max_tokens stop_reason.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			// SSE message_delta with unfinished pause_turn stop_reason (without and with closed tool_use).
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			// SSE message_delta with refusal and model_context_window_exceeded stop_reasons.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"model_context_window_exceeded\"}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			// Truncated SSE with no tools declared.
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"hi\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
		}
		for _, toolSet := range [][]Definition{tools, nil} {
			for _, body := range badBodies {
				raw := mustJSON(t, body)
				if body == "" {
					raw = nil
				}
				calls, err := claudeCodec.ExtractToolCalls(raw, toolSet)
				require.ErrorIs(t, err, ErrResponse, "tools=%d body=%q", len(toolSet), body)
				require.Empty(t, calls)
			}
		}
	})

	t.Run("codex_failed_incomplete_cancelled_error_and_truncated_always_fail_closed", func(t *testing.T) {
		badBodies := []string{
			// Empty response body.
			``,
			// Failed / incomplete / cancelled / error JSON even with zero tool calls.
			`{"status":"failed","error":{"code":"server_error"},"output":[]}`,
			`{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"message","content":[]}]}`,
			`{"status":"cancelled","output":[]}`,
			`{"error":{"message":"rate limit","type":"rate_limit_error"}}`,
			// Failed / incomplete / cancelled / error SSE even with zero tool calls.
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
				"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[]}}\n\n",
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
				"event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"output\":[]}}\n\n",
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
				"event: response.cancelled\ndata: {\"type\":\"response.cancelled\",\"response\":{\"status\":\"cancelled\",\"output\":[]}}\n\n",
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n" +
				"event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"upstream failure\"}}\n\n",
			// Truncated SSE with zero tool calls.
			"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\n\n",
		}
		for _, toolSet := range [][]Definition{tools, nil} {
			for _, body := range badBodies {
				raw := mustJSON(t, body)
				if body == "" {
					raw = nil
				}
				calls, err := codexCodec.ExtractToolCalls(raw, toolSet)
				require.ErrorIs(t, err, ErrResponse, "tools=%d body=%q", len(toolSet), body)
				require.Empty(t, calls)
			}
		}
	})

	t.Run("session_fails_turn_when_model_returns_failed_or_truncated_stream_without_tools", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			profileID string
			model     string
			route     string
			query     string
			inferBody string
			rawResp   string
		}{
			{
				name:      "claude_truncated_sse_no_tools",
				profileID: "claude",
				model:     "claude-sonnet-4-6",
				route:     "/v1/messages",
				query:     "beta",
				inferBody: `{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"messages":[{"role":"user","content":"hi"}]}`,
				rawResp: "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
					"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"partial\"}}\n\n" +
					"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
			},
			{
				name:      "claude_pause_turn_sse",
				profileID: "claude",
				model:     "claude-sonnet-4-6",
				route:     "/v1/messages",
				query:     "beta",
				inferBody: `{"model":"claude-sonnet-4-6","max_tokens":512,"stream":true,"messages":[{"role":"user","content":"hi"}]}`,
				rawResp: "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
					"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"paused\"}}\n\n" +
					"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			},
			{
				name:      "claude_pause_turn_json",
				profileID: "claude",
				model:     "claude-sonnet-4-6",
				route:     "/v1/messages",
				query:     "beta",
				inferBody: `{"model":"claude-sonnet-4-6","max_tokens":512,"stream":false,"messages":[{"role":"user","content":"hi"}]}`,
				rawResp:   `{"type":"message","stop_reason":"pause_turn","content":[{"type":"text","text":"paused"}]}`,
			},
			{
				name:      "codex_incomplete_json_no_tools",
				profileID: "codex",
				model:     "gpt-5.4",
				route:     "/v1/responses",
				query:     "none",
				inferBody: `{"model":"gpt-5.4","store":false,"stream":false,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}`,
				rawResp:   `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p, err := Builtin(tc.profileID, runcForTest, tc.model, Config{
					Image:        "sha256:" + strings.Repeat("e", 64),
					Heartbeat:    200 * time.Millisecond,
					Lease:        2 * time.Second,
					Grace:        500 * time.Millisecond,
					LeaseCeiling: 30 * time.Second,
				})
				require.NoError(t, err)
				peer := make(chan net.Conn, 1)
				p.Starter = syntheticStarter{peer}

				h := SessionHost{
					Profile: p,
					Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
						return SessionModelResponse{RawBody: mustJSON(t, tc.rawResp)}, SessionCallbackError{}
					},
					Authority: &grant{},
				}
				sess, err := h.Start(t.Context(), SessionInput{
					Instructions:  "Answer.",
					Model:         tc.model,
					AllowedModels: []string{tc.model},
					MaxTokens:     1024,
				})
				require.NoError(t, err)
				conn := <-peer
				defer conn.Close()
				dec := json.NewDecoder(conn)
				var start Start
				require.NoError(t, dec.Decode(&start))

				send(t, conn, fmt.Sprintf(`{"kind":"infer","id":1,"route":%q,"query":%q,"body":%s}`, tc.route, tc.query, tc.inferBody))
				var ref Response
				require.NoError(t, dec.Decode(&ref))
				require.Equal(t, "refuse", ref.Kind)
				require.Equal(t, 1, ref.ID)
				require.Equal(t, "response", ref.Category)
				send(t, conn, `{"kind":"failure","reason":"refused"}`)
				_, err = sess.Wait()
				require.ErrorIs(t, err, ErrResponse)
			})
		}
	})
}

func TestSessionExtractToolCallsClaudeLifecycleStrict(t *testing.T) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	claudeCodec := claudeProf.Codec.(SessionCodec)

	badPayloads := []struct {
		name string
		body string
	}{
		{"json_missing_stop_reason_with_tool", `{"type":"message","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
		{"json_missing_stop_reason_no_tool", `{"type":"message","content":[{"type":"text","text":"ok"}]}`},
		{"json_pause_turn_stop_reason", `{"type":"message","stop_reason":"pause_turn","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
		{"json_empty_tool_name", `{"type":"message","stop_reason":"tool_use","content":[{"type":"tool_use","id":"c1","name":"","input":{"a":1}}]}`},
		{"sse_orphan_message_stop", "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_message_start_and_stop_without_delta", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_tool_block_without_message_delta", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_message_delta_missing_delta_object", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\"}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_message_delta_missing_stop_reason", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_message_delta_null_stop_reason", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_message_delta_pause_turn_stop_reason", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		{"sse_empty_tool_use_name", "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"\",\"input\":{\"a\":1}}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, tc.body), tools)
			require.ErrorIs(t, err, ErrResponse)
			require.Empty(t, calls)
		})
	}

	t.Run("valid_full_claude_sse_and_json_succeed", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "c1", calls[0].ID)

		jsonBody := `{"type":"message","stop_reason":"tool_use","content":[{"type":"tool_use","id":"c2","name":"mcp__tools__lookup","input":{"a":2}}]}`
		calls, err = claudeCodec.ExtractToolCalls(mustJSON(t, jsonBody), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "c2", calls[0].ID)
	})
}

func TestSessionExtractToolCallsCodexLifecycleStrict(t *testing.T) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	codexCodec := codexProf.Codec.(SessionCodec)

	created := "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\",\"output\":[]}}\n\n"
	badPayloads := []struct {
		name string
		body string
	}{
		{
			"sse_completed_missing_output_array",
			created +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n",
		},
		{
			"json_missing_output_array",
			`{"status":"completed"}`,
		},
		{
			"json_empty_function_call_name",
			`{"status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"","call_id":"k1","arguments":"{\"a\":1}"}]}`,
		},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			calls, err := codexCodec.ExtractToolCalls(mustJSON(t, tc.body), tools)
			require.ErrorIs(t, err, ErrResponse)
			require.Empty(t, calls)
		})
	}

	t.Run("valid_full_codex_sse_with_content_parts_and_tool_call_succeeds", func(t *testing.T) {
		sse := created +
			"event: response.in_progress\ndata: {\"type\":\"response.in_progress\",\"response\":{\"status\":\"in_progress\",\"output\":[]}}\n\n" +
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n" +
			"event: response.content_part.added\ndata: {\"type\":\"response.content_part.added\",\"output_index\":0,\"content_index\":0,\"item_id\":\"msg_1\"}\n\n" +
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"item_id\":\"msg_1\",\"delta\":\"hello\"}\n\n" +
			"event: response.output_text.done\ndata: {\"type\":\"response.output_text.done\",\"output_index\":0,\"content_index\":0,\"item_id\":\"msg_1\",\"text\":\"hello\"}\n\n" +
			"event: response.content_part.done\ndata: {\"type\":\"response.content_part.done\",\"output_index\":0,\"content_index\":0,\"item_id\":\"msg_1\"}\n\n" +
			"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hello\"}]}}\n\n" +
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"\"}}\n\n" +
			"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"item_id\":\"fc_1\",\"delta\":\"{\\\"a\\\":1}\"}\n\n" +
			"event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"output_index\":1,\"item_id\":\"fc_1\",\"arguments\":\"{\\\"a\\\":1}\"}\n\n" +
			"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hello\"}]},{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n"
		calls, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "k1", calls[0].ID)
		require.Equal(t, `{"a":1}`, string(calls[0].Arguments))
	})
}
