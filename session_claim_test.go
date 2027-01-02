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

func nextSessionFrame(t *testing.T, conn net.Conn, dec *json.Decoder) Response {
	t.Helper()
	for {
		var f Response
		require.NoError(t, dec.Decode(&f))
		if f.Kind == "heartbeat" {
			_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
			continue
		}
		return f
	}
}

func startSessionWithTools(t *testing.T, tools []Definition, model SessionModel, tool SessionTool) (*Session, net.Conn, *json.Decoder) {
	t.Helper()
	in := sampleSessionInput()
	in.Tools = tools
	return startTestSessionWithInput(t, in, model, tool, nil, &grant{}, nil, nil)
}

func TestToolClaimErrorMetadataAndCodes(t *testing.T) {
	require.True(t, ValidPublicErrorMessage(toolClaimMismatchPublicMessage))
	require.Contains(t, toolClaimMismatchPublicMessage, "arrays")
	require.Contains(t, toolClaimMismatchPublicMessage, "objects")
	require.Contains(t, toolClaimMismatchPublicMessage, "true/false")
	require.Contains(t, toolClaimMismatchPublicMessage, "numbers")
	require.Contains(t, toolClaimMismatchPublicMessage, "JSON values")
	require.Contains(t, toolClaimMismatchPublicMessage, "text")

	ce := &ToolClaimError{
		Tool:      "lookup",
		Mismatch:  ToolMismatchArgsTypeCoerced,
		RequestID: 7,
		Count:     2,
	}
	require.ErrorIs(t, ce, ErrTool)
	require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(ce))
	require.Equal(t, "tool", refusalCategory(ce))
	require.Contains(t, ce.Error(), "tool=lookup")
	require.Contains(t, ce.Error(), "mismatch=args_type_coerced")
	require.Contains(t, ce.Error(), "req=7")
	require.Contains(t, ce.Error(), "count=2")
}

func TestSessionToolClaimMismatchSurvivesAndRecovers(t *testing.T) {
	var modelTurn atomic.Int32
	var toolMu sync.Mutex
	var executed []Call

	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			if modelTurn.Add(1) == 1 {
				return SessionModelResponse{Calls: []Call{{
					ID:        "secret_call_id_turn1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"secret_key":"[{\"val\":\"secret_val\"}]"}`),
				}}}, SessionCallbackError{}
			}
			return SessionModelResponse{Calls: []Call{{
				ID:        "secret_call_id_turn2",
				Name:      "lookup",
				Arguments: json.RawMessage(`{"secret_key":[{"val":"secret_val"}]}`),
			}}}, SessionCallbackError{}
		},
		func(_ context.Context, c Call) (ToolResult, SessionCallbackError) {
			toolMu.Lock()
			executed = append(executed, c)
			toolMu.Unlock()
			return ToolResult{Text: "ok"}, SessionCallbackError{}
		},
		nil, &grant{}, nil,
	)

	// Turn 1: model authorizes stringified array; CLI sends coerced array.
	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
	r1 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "reply", r1.Kind)
	require.Equal(t, 1, r1.ID)

	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"secret_key":[{"val":"secret_val"}]}}`)
	e2 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "request_error", e2.Kind)
	require.Equal(t, 2, e2.ID)
	require.Equal(t, "tool", e2.Category)
	require.Equal(t, toolClaimMismatchPublicMessage, e2.Message)
	require.NotContains(t, e2.Message, "secret_key")
	require.NotContains(t, e2.Message, "secret_val")
	require.NotContains(t, e2.Message, "secret_call_id")

	// Turn 2: model retries with proper JSON array; tool runs with retained args.
	send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"n":2}}`)
	r3 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "reply", r3.Kind)

	send(t, conn, `{"kind":"tool","id":4,"name":"lookup","body":{"secret_key":[{"val":"secret_val"}]}}`)
	r4 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "reply", r4.Kind)
	require.Equal(t, 4, r4.ID)

	done := make(chan struct {
		res SessionResult
		err error
	}, 1)
	go func() {
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		done <- struct {
			res SessionResult
			err error
		}{res, err}
	}()
	require.Equal(t, "shutdown", nextSessionFrame(t, conn, dec).Kind)
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	out := <-done
	require.NoError(t, out.err)

	toolMu.Lock()
	require.Len(t, executed, 1)
	require.Equal(t, "secret_call_id_turn2", executed[0].ID)
	toolMu.Unlock()

	require.Len(t, out.res.RequestErrors, 1)
	rec := out.res.RequestErrors[0]
	require.Equal(t, 2, rec.RequestID)
	require.Equal(t, "tool", rec.Category)
	require.ErrorIs(t, rec.Cause, ErrTool)
	var ce *ToolClaimError
	require.ErrorAs(t, rec.Cause, &ce)
	require.Equal(t, "lookup", ce.Tool)
	require.Equal(t, ToolMismatchArgsTypeCoerced, ce.Mismatch)
	require.Equal(t, 2, ce.RequestID)
	require.Equal(t, 1, ce.Count)
	require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(rec.Cause))
	require.NotContains(t, rec.Cause.Error(), "secret_key")
	require.NotContains(t, rec.Cause.Error(), "secret_val")
	require.NotContains(t, rec.Cause.Error(), "secret_call_id")
}

func TestSessionToolClaimMismatchFourthIsFatal(t *testing.T) {
	var modelTurn atomic.Int32
	var toolRuns atomic.Int32
	modelCalls := []struct {
		modelArgs string
		wireArgs  string
		wantKind  ToolClaimMismatch
	}{
		{
			modelArgs: `{"arr":"[1,2]"}`,
			wireArgs:  `{"arr":[1,2]}`,
			wantKind:  ToolMismatchArgsTypeCoerced,
		},
		{
			modelArgs: `{"n":9007199254740993}`,
			wireArgs:  `{"n":9007199254740992}`,
			wantKind:  ToolMismatchArgsNumberPrecision,
		},
		{
			modelArgs: `{"flag":"true"}`,
			wireArgs:  `{"flag":true}`,
			wantKind:  ToolMismatchArgsTypeCoerced,
		},
		{
			modelArgs: `{"ratio":1e309}`,
			wireArgs:  `{"ratio":null}`,
			wantKind:  ToolMismatchArgsNumberPrecision,
		},
	}

	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			idx := int(modelTurn.Add(1)) - 1
			return SessionModelResponse{Calls: []Call{{
				ID:        fmt.Sprintf("call_bound_%d", idx+1),
				Name:      "lookup",
				Arguments: json.RawMessage(modelCalls[idx].modelArgs),
			}}}, SessionCallbackError{}
		},
		func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
			toolRuns.Add(1)
			return ToolResult{Text: "never"}, SessionCallbackError{}
		},
		nil, &grant{}, nil,
	)

	reqID := 1
	for i := range 3 {
		send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":%d}}`, reqID, i+1))
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
		reqID++

		send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":%s}`, reqID, modelCalls[i].wireArgs))
		f := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", f.Kind)
		require.Equal(t, reqID, f.ID)
		require.Equal(t, "tool", f.Category)
		require.Equal(t, toolClaimMismatchPublicMessage, f.Message)
		reqID++
	}

	// Fourth mismatch ends the session fatally with refuse(category="tool").
	send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":4}}`, reqID))
	require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
	reqID++

	fourthReqID := reqID
	send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":%s}`, fourthReqID, modelCalls[3].wireArgs))
	ref := nextSessionFrame(t, conn, dec)
	require.Equal(t, "refuse", ref.Kind)
	require.Equal(t, fourthReqID, ref.ID)
	require.Equal(t, "tool", ref.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res, err := sess.Wait()
	require.ErrorIs(t, err, ErrTool)
	require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(err))
	require.Equal(t, "tool", refusalCategory(err))
	require.Zero(t, toolRuns.Load(), "unmatched tool calls must never run")

	var fatalCE *ToolClaimError
	require.ErrorAs(t, err, &fatalCE)
	require.Equal(t, "lookup", fatalCE.Tool)
	require.Equal(t, ToolMismatchArgsNumberPrecision, fatalCE.Mismatch)
	require.Equal(t, fourthReqID, fatalCE.RequestID)
	require.Equal(t, 4, fatalCE.Count)
	require.NotContains(t, err.Error(), "ratio")
	require.NotContains(t, err.Error(), "1e309")
	require.NotContains(t, err.Error(), "call_bound_4")

	require.Len(t, res.RequestErrors, 3)
	for i := range 3 {
		var ce *ToolClaimError
		require.ErrorAs(t, res.RequestErrors[i].Cause, &ce)
		require.Equal(t, "lookup", ce.Tool)
		require.Equal(t, modelCalls[i].wantKind, ce.Mismatch)
		require.Equal(t, i+1, ce.Count)
	}
}

func TestSessionToolClaimFatalCases(t *testing.T) {
	tools := []Definition{
		{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		{Name: "other", Description: "Other.", Schema: json.RawMessage(`{"type":"object"}`)},
	}

	t.Run("undeclared_tool_even_with_pending_declared_call", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"secret_k":"secret_v"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		send(t, conn, `{"kind":"tool","id":2,"name":"secret_undeclared_tool","body":{"secret_k":"secret_v"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, 2, ref.ID)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(err))
		require.Zero(t, toolRuns.Load())
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, UnapprovedToolName, ce.Tool)
		require.Equal(t, ToolMismatchUndeclaredTool, ce.Mismatch)
		require.Equal(t, 2, ce.RequestID)
		require.Equal(t, 1, ce.Count)
		require.NotContains(t, err.Error(), "secret_undeclared_tool")
		require.NotContains(t, err.Error(), "secret_k")
		require.NotContains(t, err.Error(), "secret_v")
	})

	t.Run("no_tools_and_nil_handler_refuses_undeclared_tool", func(t *testing.T) {
		sess, conn, dec := startSessionWithTools(t, nil,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			nil,
		)
		send(t, conn, `{"kind":"tool","id":1,"name":"secret_runner_name","body":{"a":1}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, 1, ref.ID)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, UnapprovedToolName, ce.Tool)
		require.Equal(t, ToolMismatchUndeclaredTool, ce.Mismatch)
		require.Equal(t, 1, ce.RequestID)
		require.Equal(t, 1, ce.Count)
		require.NotContains(t, err.Error(), "secret_runner_name")
	})

	t.Run("no_pending_call_for_declared_tool", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"tool","id":1,"name":"lookup","body":{"k":"v"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Zero(t, toolRuns.Load())
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, "lookup", ce.Tool)
		require.Equal(t, ToolMismatchNoPendingCall, ce.Mismatch)
		require.Equal(t, 1, ce.RequestID)
		require.Equal(t, 1, ce.Count)
	})

	t.Run("no_pending_call_when_only_other_tool_pending", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"k":"v"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		send(t, conn, `{"kind":"tool","id":2,"name":"other","body":{"k":"v"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Zero(t, toolRuns.Load())
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, "other", ce.Tool)
		require.Equal(t, ToolMismatchNoPendingCall, ce.Mismatch)
		require.Equal(t, 2, ce.RequestID)
		require.Equal(t, 1, ce.Count)
	})

	t.Run("replay_of_claimed_call_stays_fatal_even_with_sibling_pending", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{
					{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"first"}`)},
					{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"k":"second"}`)},
				}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Claim c1 cleanly.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"first"}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
		require.Equal(t, int32(1), toolRuns.Load())

		// Replay c1 while c2 is still pending for lookup -> MUST be fatal replay_consumed_call.
		send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"k":"first"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, 3, ref.ID)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Equal(t, int32(1), toolRuns.Load())
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, "lookup", ce.Tool)
		require.Equal(t, ToolMismatchReplayConsumedCall, ce.Mismatch)
		require.Equal(t, 3, ce.RequestID)
		require.Equal(t, 1, ce.Count)
	})

	t.Run("invalid_body_stays_fatal", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		ctx, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(nil) })
		o := &sessionOwner{
			ctx:         ctx,
			cancel:      cancel,
			h:           SessionHost{Tool: noSessionTool},
			in:          SessionInput{Tools: tools},
			cfg:         Config{Grace: 500 * time.Millisecond},
			limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4},
			lc:          leaseControllerForTest(t, &grant{}),
			state:       sessionOpen,
			reqStates:   map[int]reqState{},
			ownerExited: make(chan struct{}),
			ledger:      newCallLedger(),
			inFlight:    map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(client, DefaultMaxFrame, 8, func(error) {})
		t.Cleanup(func() { o.writer.close(); o.stopGrace() })
		dec := json.NewDecoder(server)

		// Invalid body with pending call for declared tool -> fatal invalid_body.
		prep, err := o.ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"a":1}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		o.ledger.commit(prep)
		o.admitRequest(5)
		require.NoError(t, o.commitRequest(&outItem{
			kind:  outRequest,
			event: Event{Kind: "tool", ID: 5, Name: "lookup", Body: json.RawMessage(`{"a":1,"a":2}`)},
		}))
		var ref Response
		require.NoError(t, dec.Decode(&ref))
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, "tool", ref.Category)
		var ce *ToolClaimError
		require.ErrorAs(t, o.refusal, &ce)
		require.Equal(t, "lookup", ce.Tool)
		require.Equal(t, ToolMismatchInvalidBody, ce.Mismatch)
		require.Equal(t, 5, ce.RequestID)
		require.Equal(t, 1, ce.Count)
	})
}

func TestSessionToolClaimRetirementRule(t *testing.T) {
	tools := []Definition{
		{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		{Name: "other", Description: "Other.", Schema: json.RawMessage(`{"type":"object"}`)},
	}

	t.Run("single_pending_call_reports_same_mismatch_kind_and_retires", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			modelArgs string
			wireArgs  string
			wantKind  ToolClaimMismatch
		}{
			{
				name:      "type_coerced",
				modelArgs: `{"items":"[1,2]"}`,
				wireArgs:  `{"items":[1,2]}`,
				wantKind:  ToolMismatchArgsTypeCoerced,
			},
			{
				name:      "number_precision_loss",
				modelArgs: `{"n":9007199254740993}`,
				wireArgs:  `{"n":9007199254740992}`,
				wantKind:  ToolMismatchArgsNumberPrecision,
			},
			{
				name:      "args_changed",
				modelArgs: `{"k":"a"}`,
				wireArgs:  `{"k":"b"}`,
				wantKind:  ToolMismatchArgsChanged,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ledger := newCallLedgerWithLimits(16, 1<<20, 64)
				p, err := ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(tc.modelArgs)}}, tools, DefaultMaxFrame)
				require.NoError(t, err)
				ledger.commit(p)

				_, mismatch, recoverable := claimLedgerRaw(ledger, "lookup", json.RawMessage(tc.wireArgs), DefaultMaxFrame)
				require.True(t, recoverable)
				require.Equal(t, tc.wantKind, mismatch)
				require.Equal(t, 0, ledger.outstandingCount())
				require.Equal(t, 0, ledger.pendingBytes)
			})
		}
	})

	t.Run("retired_single_call_cannot_be_claimed_later", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"items":"[1,2]"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Coerced request misses -> request_error and retires c1.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[1,2]}}`)
		e2 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", e2.Kind)
		require.Equal(t, "tool", e2.Category)

		// Later request trying c1's original approved arguments must NOT run (c1 was retired).
		send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"items":"[1,2]"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, 3, ref.ID)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Zero(t, toolRuns.Load())
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, ToolMismatchNoPendingCall, ce.Mismatch)
	})

	t.Run("parallel_same_tool_unique_coercion_retires_only_mismatched_call", func(t *testing.T) {
		var mu sync.Mutex
		var ran []Call
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{
					{ID: "c_valid", Name: "lookup", Arguments: json.RawMessage(`{"items":[{"id":"item_a"}]}`)},
					{ID: "c_coerced", Name: "lookup", Arguments: json.RawMessage(`{"items":"[{\"id\":\"item_b\"}]"}`)},
				}}, SessionCallbackError{}
			},
			func(_ context.Context, c Call) (ToolResult, SessionCallbackError) {
				mu.Lock()
				ran = append(ran, c)
				mu.Unlock()
				return ToolResult{Text: "ok:" + c.ID}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Coerced call arrives FIRST while valid sibling is still pending for the same tool.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[{"id":"item_b"}]}}`)
		e2 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", e2.Kind)
		require.Equal(t, 2, e2.ID)

		// Valid sibling arrives SECOND and still runs cleanly.
		send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"items":[{"id":"item_a"}]}}`)
		r3 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "reply", r3.Kind)
		require.Equal(t, 3, r3.ID)

		// Attempting to claim c_coerced later with its original arguments fails fatally (it was retired).
		send(t, conn, `{"kind":"tool","id":4,"name":"lookup","body":{"items":"[{\"id\":\"item_b\"}]"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, 4, ref.ID)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		_, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, ToolMismatchNoPendingCall, ce.Mismatch)

		mu.Lock()
		require.Len(t, ran, 1)
		require.Equal(t, "c_valid", ran[0].ID)
		mu.Unlock()
	})

	t.Run("parallel_same_tool_identical_stringified_calls_retire_one_at_a_time", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{
					{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"items":"[1]"}`)},
					{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"items":"[1]"}`)},
				}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "ok"}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// First coerced call retires c1.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[1]}}`)
		e2 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", e2.Kind)
		require.Equal(t, 2, e2.ID)

		// Second coerced call retires c2.
		send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"items":[1]}}`)
		e3 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", e3.Kind)
		require.Equal(t, 3, e3.ID)

		// Third attempt (original args) finds 0 pending calls -> fatal.
		send(t, conn, `{"kind":"tool","id":4,"name":"lookup","body":{"items":"[1]"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Zero(t, toolRuns.Load())
		require.Len(t, res.RequestErrors, 2)
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, ToolMismatchNoPendingCall, ce.Mismatch)
	})

	t.Run("parallel_ambiguous_mismatch_retires_all_pending_for_tool_but_keeps_other_tools", func(t *testing.T) {
		var mu sync.Mutex
		var ran []Call
		sess, conn, dec := startSessionWithTools(t, tools,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{
					{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"k":"a"}`)},
					{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"k":"b"}`)},
					{ID: "c3", Name: "other", Arguments: json.RawMessage(`{"x":1}`)},
				}}, SessionCallbackError{}
			},
			func(_ context.Context, c Call) (ToolResult, SessionCallbackError) {
				mu.Lock()
				ran = append(ran, c)
				mu.Unlock()
				return ToolResult{Text: "ok:" + c.ID}, SessionCallbackError{}
			},
		)
		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Unrelated mismatch for lookup: cannot know whether c1 or c2 -> retires BOTH c1 and c2, keeps c3 (other).
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"zzz"}}`)
		e2 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", e2.Kind)
		require.Equal(t, 2, e2.ID)

		// Other tool c3 still runs cleanly!
		send(t, conn, `{"kind":"tool","id":3,"name":"other","body":{"x":1}}`)
		r3 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "reply", r3.Kind)
		require.Equal(t, 3, r3.ID)

		// Neither c1 nor c2 remains claimable.
		send(t, conn, `{"kind":"tool","id":4,"name":"lookup","body":{"k":"a"}}`)
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.Len(t, res.RequestErrors, 1)
		var ceRec *ToolClaimError
		require.ErrorAs(t, res.RequestErrors[0].Cause, &ceRec)
		require.Equal(t, ToolMismatchArgsChanged, ceRec.Mismatch)

		var ceFatal *ToolClaimError
		require.ErrorAs(t, err, &ceFatal)
		require.Equal(t, ToolMismatchNoPendingCall, ceFatal.Mismatch)

		mu.Lock()
		require.Len(t, ran, 1)
		require.Equal(t, "c3", ran[0].ID)
		mu.Unlock()
	})

	t.Run("ledger_ambiguous_float64_collision_retires_all_pending_for_tool_but_keeps_other_tools", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(16, 1<<20, 64)
		// Reply 1: two distinct lookup calls that both round to 9007199254740992 in float64, plus other.
		p1, err := ledger.prepare([]Call{
			{ID: "r1_a", Name: "lookup", Arguments: json.RawMessage(`{"n":9007199254740993}`)},
			{ID: "r1_b", Name: "lookup", Arguments: json.RawMessage(`{"n":9007199254740992.4}`)},
			{ID: "r1_o", Name: "other", Arguments: json.RawMessage(`{"x":1}`)},
		}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p1)

		// Reply 2: another lookup call.
		p2, err := ledger.prepare([]Call{
			{ID: "r2_a", Name: "lookup", Arguments: json.RawMessage(`{"n":7}`)},
		}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p2)
		require.Equal(t, 4, ledger.outstandingCount())

		// Rounded 9007199254740992 collides on both r1_a and r1_b (not unique):
		// retires every pending lookup call while keeping other (r1_o) untouched.
		_, mismatch, recoverable := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"n":9007199254740992}`), DefaultMaxFrame)
		require.True(t, recoverable)
		require.Equal(t, ToolMismatchArgsNumberPrecision, mismatch)
		require.Equal(t, 1, ledger.outstandingCount())

		_, mismatch, recoverable = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"n":9007199254740993}`), DefaultMaxFrame)
		require.False(t, recoverable)
		require.Equal(t, ToolMismatchNoPendingCall, mismatch, "r1_a must be retired")
		_, mismatch, recoverable = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"n":9007199254740992.4}`), DefaultMaxFrame)
		require.False(t, recoverable)
		require.Equal(t, ToolMismatchNoPendingCall, mismatch, "r1_b must be retired")
		_, mismatch, recoverable = claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"n":7}`), DefaultMaxFrame)
		require.False(t, recoverable)
		require.Equal(t, ToolMismatchNoPendingCall, mismatch, "r2_a must also be retired on ambiguous lookup mismatch")

		gotO, mismatch, _ := claimLedgerRaw(ledger, "other", json.RawMessage(`{"x":1}`), DefaultMaxFrame)
		require.Empty(t, mismatch, "other tool must remain claimable")
		require.Equal(t, "r1_o", gotO.ID)
		require.Equal(t, 0, ledger.outstandingCount())
		require.Equal(t, 0, ledger.pendingBytes)
	})

	t.Run("ledger_multi_reply_unknown_mismatch_retires_all_pending_for_tool", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(16, 1<<20, 64)
		p1, err := ledger.prepare([]Call{{ID: "r1", Name: "lookup", Arguments: json.RawMessage(`{"a":1}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p1)
		p2, err := ledger.prepare([]Call{{ID: "r2", Name: "lookup", Arguments: json.RawMessage(`{"a":2}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p2)

		_, mismatch, recoverable := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"different_key":9}`), DefaultMaxFrame)
		require.True(t, recoverable)
		require.Equal(t, ToolMismatchArgsChanged, mismatch)
		require.Equal(t, 0, ledger.outstandingCount())
		require.Equal(t, 0, ledger.pendingBytes)
	})

	t.Run("ledger_coerced_json_with_nested_float64_loss_still_identifies_call", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(16, 1<<20, 64)
		p1, err := ledger.prepare([]Call{
			{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"items":[{"id":"a","n":1}]}`)},
			{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"items":"[{\"id\":\"b\",\"n\":9007199254740993}]"}`)},
		}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p1)

		_, mismatch, recoverable := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"items":[{"id":"b","n":9007199254740992}]}`), DefaultMaxFrame)
		require.True(t, recoverable)
		require.Equal(t, ToolMismatchArgsTypeCoerced, mismatch)
		require.Equal(t, 1, ledger.outstandingCount())

		got, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"items":[{"id":"a","n":1}]}`), DefaultMaxFrame)
		require.Empty(t, mismatch)
		require.Equal(t, "c1", got.ID)
	})

	t.Run("re_approved_call_with_same_args_and_new_id_succeeds", func(t *testing.T) {
		ledger := newCallLedgerWithLimits(16, 1<<20, 64)
		p1, err := ledger.prepare([]Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"a":1}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p1)
		got1, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"a":1}`), DefaultMaxFrame)
		require.Empty(t, mismatch)
		require.Equal(t, "c1", got1.ID)

		// New model reply authorizes the same arguments under a new call ID.
		p2, err := ledger.prepare([]Call{{ID: "c2", Name: "lookup", Arguments: json.RawMessage(`{"a":1}`)}}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		ledger.commit(p2)
		got2, mismatch, _ := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"a":1}`), DefaultMaxFrame)
		require.Empty(t, mismatch)
		require.Equal(t, "c2", got2.ID)

		// Repeating after c2 is consumed is a replay.
		_, mismatch, recoverable := claimLedgerRaw(ledger, "lookup", json.RawMessage(`{"a":1}`), DefaultMaxFrame)
		require.False(t, recoverable)
		require.Equal(t, ToolMismatchReplayConsumedCall, mismatch)
	})
}

func TestSessionToolClaimErrorNeverLeaksModelData(t *testing.T) {
	ce := &ToolClaimError{
		Tool:      "lookup",
		Mismatch:  ToolMismatchArgsChanged,
		RequestID: 9,
		Count:     1,
	}
	msg := ce.Error()
	require.False(t, strings.ContainsAny(msg, "{}\n\r\t"))
	require.Equal(t, "unapproved agent tool invocation: tool=lookup mismatch=args_changed req=9 count=1", msg)
	require.True(t, errors.Is(ce, ErrTool))
}

func TestSessionToolClaimMismatchDuringTeardown(t *testing.T) {
	t.Run("crossing_shutdown", func(t *testing.T) {
		var toolRuns atomic.Int32
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c_teardown_1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"items":"[1,2]"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "never"}, SessionCallbackError{}
			},
			nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		done := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			done <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		require.Equal(t, "shutdown", nextSessionFrame(t, conn, dec).Kind)

		// Changed tool call crosses shutdown in flight: must be ignored during
		// teardown without writing request_error or refuse or recording errors.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[1,2]}}`)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":1}`)

		out := <-done
		require.NoError(t, out.err)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
		require.Equal(t, uint64(1), out.res.Late)
		require.Zero(t, toolRuns.Load())
		require.Empty(t, out.res.RequestErrors)
	})

	t.Run("abandoned_in_outbox_on_shutdown", func(t *testing.T) {
		authBlocked := make(chan struct{})
		authCancelled := make(chan struct{})
		var blockNext atomic.Bool
		var blockOnce sync.Once
		auth := funcAuthority{
			check: func(ctx context.Context) error {
				if blockNext.CompareAndSwap(true, false) {
					blockOnce.Do(func() { close(authBlocked) })
					<-ctx.Done()
					close(authCancelled)
					return ctx.Err()
				}
				return ctx.Err()
			},
		}
		var toolRuns atomic.Int32
		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c_teardown_2",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"items":"[1,2]"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "never"}, SessionCallbackError{}
			},
			nil, auth, func(cfg *Config) {
				cfg.Lease = 10 * time.Second
				cfg.Heartbeat = 5 * time.Second
			},
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Block the outbox authorization for the changed tool call until Shutdown cancels it.
		blockNext.Store(true)
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[1,2]}}`)
		<-authBlocked

		done := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			done <- struct {
				res SessionResult
				err error
			}{res, err}
		}()

		<-authCancelled
		// Only shutdown is written; no request_error or refuse for the abandoned call.
		shut := nextSessionFrame(t, conn, dec)
		require.Equal(t, "shutdown", shut.Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-done
		require.NoError(t, out.err)
		require.Equal(t, ShutdownCompleted, out.res.ShutdownReason)
		require.Zero(t, toolRuns.Load())
		require.Empty(t, out.res.RequestErrors)
	})
}

func TestSessionToolClaimMismatchDuringPause(t *testing.T) {
	var modelTurn atomic.Int32
	var toolMu sync.Mutex
	var executed []Call

	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			if modelTurn.Add(1) == 1 {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c_pause_1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"items":"[1,2]"}`),
				}}}, SessionCallbackError{}
			}
			return SessionModelResponse{Calls: []Call{{
				ID:        "c_pause_2",
				Name:      "lookup",
				Arguments: json.RawMessage(`{"items":[1,2]}`),
			}}}, SessionCallbackError{}
		},
		func(_ context.Context, c Call) (ToolResult, SessionCallbackError) {
			toolMu.Lock()
			executed = append(executed, c)
			toolMu.Unlock()
			return ToolResult{Text: "ok:" + c.ID}, SessionCallbackError{}
		},
		nil, &grant{}, nil,
	)

	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
	require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

	require.NoError(t, sess.Pause())

	// Queue a changed tool call and a host message while paused.
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[1,2]}}`)
	msgDone := make(chan struct {
		id  int
		err error
	}, 1)
	go func() {
		id, err := sess.SendMessage(t.Context(), Message{Parts: []string{"after-resume"}})
		msgDone <- struct {
			id  int
			err error
		}{id, err}
	}()

	// Verify nothing drains while paused: a heartbeat still arrives while the
	// queued message and changed tool call stay held behind the pause gate.
	for {
		var f Response
		require.NoError(t, dec.Decode(&f))
		if f.Kind == "heartbeat" {
			_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
			break
		}
		t.Fatalf("unexpected non-heartbeat frame while paused: %+v", f)
	}
	select {
	case m := <-msgDone:
		t.Fatalf("message committed while paused: %+v", m)
	default:
	}

	// Resume: kind priority drains the queued request (request_error) before
	// the queued message, retiring the unmatched call without ending the session.
	require.NoError(t, sess.Resume())

	f1 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "request_error", f1.Kind)
	require.Equal(t, 2, f1.ID)
	require.Equal(t, "tool", f1.Category)
	require.Equal(t, toolClaimMismatchPublicMessage, f1.Message)

	f2 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "message", f2.Kind)
	require.Equal(t, 1, f2.ID)
	mres := <-msgDone
	require.NoError(t, mres.err)
	require.Equal(t, 1, mres.id)

	// Session recovers on the next turn with matching arguments.
	send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"n":2}}`)
	require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
	send(t, conn, `{"kind":"tool","id":4,"name":"lookup","body":{"items":[1,2]}}`)
	r4 := nextSessionFrame(t, conn, dec)
	require.Equal(t, "reply", r4.Kind)
	require.Equal(t, 4, r4.ID)

	done := make(chan struct {
		res SessionResult
		err error
	}, 1)
	go func() {
		res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		done <- struct {
			res SessionResult
			err error
		}{res, err}
	}()
	require.Equal(t, "shutdown", nextSessionFrame(t, conn, dec).Kind)
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

	out := <-done
	require.NoError(t, out.err)
	require.Len(t, out.res.RequestErrors, 1)
	var ce *ToolClaimError
	require.ErrorAs(t, out.res.RequestErrors[0].Cause, &ce)
	require.Equal(t, "lookup", ce.Tool)
	require.Equal(t, ToolMismatchArgsTypeCoerced, ce.Mismatch)
	require.Equal(t, 2, ce.RequestID)
	require.Equal(t, 1, ce.Count)

	toolMu.Lock()
	require.Len(t, executed, 1)
	require.Equal(t, "c_pause_2", executed[0].ID)
	toolMu.Unlock()
}

func TestSessionToolClaimMismatchWithParallelCalls(t *testing.T) {
	t.Run("recoverable_mismatch_preserves_inflight_parallel_call", func(t *testing.T) {
		validStarted := make(chan struct{})
		releaseValid := make(chan struct{})
		var validCancelled atomic.Bool
		var toolMu sync.Mutex
		var ran []Call

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{
					{ID: "c_par_valid", Name: "lookup", Arguments: json.RawMessage(`{"items":[{"id":"a"}]}`)},
					{ID: "c_par_bad", Name: "lookup", Arguments: json.RawMessage(`{"items":"[{\"id\":\"b\"}]"}`)},
				}}, SessionCallbackError{}
			},
			func(ctx context.Context, c Call) (ToolResult, SessionCallbackError) {
				toolMu.Lock()
				ran = append(ran, c)
				toolMu.Unlock()
				close(validStarted)
				select {
				case <-releaseValid:
					if ctx.Err() != nil {
						validCancelled.Store(true)
					}
					return ToolResult{Text: "ok:" + c.ID}, SessionCallbackError{}
				case <-ctx.Done():
					validCancelled.Store(true)
					return ToolResult{}, SessionCallbackError{Interrupted: true}
				}
			},
			nil, &grant{}, nil,
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Start the valid tool call and hold it in flight.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[{"id":"a"}]}}`)
		<-validStarted

		// While id=2 is in flight, send the coerced parallel call id=3.
		send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"items":[{"id":"b"}]}}`)
		e3 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "request_error", e3.Kind)
		require.Equal(t, 3, e3.ID)
		require.Equal(t, "tool", e3.Category)
		require.Equal(t, toolClaimMismatchPublicMessage, e3.Message)

		// Release the parallel valid call; it completes uncancelled.
		close(releaseValid)
		r2 := nextSessionFrame(t, conn, dec)
		require.Equal(t, "reply", r2.Kind)
		require.Equal(t, 2, r2.ID)
		require.False(t, validCancelled.Load())

		done := make(chan struct {
			res SessionResult
			err error
		}, 1)
		go func() {
			res, err := sess.Shutdown(t.Context(), ShutdownCompleted)
			done <- struct {
				res SessionResult
				err error
			}{res, err}
		}()
		require.Equal(t, "shutdown", nextSessionFrame(t, conn, dec).Kind)
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		out := <-done
		require.NoError(t, out.err)
		require.Len(t, out.res.RequestErrors, 1)
		var ce *ToolClaimError
		require.ErrorAs(t, out.res.RequestErrors[0].Cause, &ce)
		require.Equal(t, 3, ce.RequestID)
		require.Equal(t, ToolMismatchArgsTypeCoerced, ce.Mismatch)

		toolMu.Lock()
		require.Len(t, ran, 1)
		require.Equal(t, "c_par_valid", ran[0].ID)
		toolMu.Unlock()
	})

	t.Run("fourth_mismatch_cancels_inflight_parallel_call_with_callback_evidence", func(t *testing.T) {
		var modelTurn atomic.Int32
		validStarted := make(chan struct{})
		independentErr := errors.New("parallel-tool-independent-fault")

		sess, conn, dec := startTestSession(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				turn := modelTurn.Add(1)
				if turn <= 3 {
					return SessionModelResponse{Calls: []Call{{
						ID:        fmt.Sprintf("c_m%d", turn),
						Name:      "lookup",
						Arguments: json.RawMessage(`{"items":"[1]"}`),
					}}}, SessionCallbackError{}
				}
				return SessionModelResponse{Calls: []Call{
					{ID: "c_par_4_ok", Name: "lookup", Arguments: json.RawMessage(`{"items":[{"id":"ok"}]}`)},
					{ID: "c_par_4_bad", Name: "lookup", Arguments: json.RawMessage(`{"items":"[{\"id\":\"bad\"}]"}`)},
				}}, SessionCallbackError{}
			},
			func(ctx context.Context, _ Call) (ToolResult, SessionCallbackError) {
				close(validStarted)
				<-ctx.Done()
				return ToolResult{}, SessionCallbackError{Independent: independentErr}
			},
			nil, &grant{}, nil,
		)

		reqID := 1
		for i := range 3 {
			send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":%d}}`, reqID, i+1))
			require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
			reqID++
			send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":{"items":[1]}}`, reqID))
			require.Equal(t, "request_error", nextSessionFrame(t, conn, dec).Kind)
			reqID++
		}

		// Turn 4: authorize one valid and one coerced call; hold the valid call in flight.
		send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":4}}`, reqID))
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
		reqID++

		send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":{"items":[{"id":"ok"}]}}`, reqID))
		reqID++
		<-validStarted

		// 4th mismatch escalates to fatal refuse, cancelling the in-flight valid tool call.
		fourthID := reqID
		send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":{"items":[{"id":"bad"}]}}`, fourthID))
		ref := nextSessionFrame(t, conn, dec)
		require.Equal(t, "refuse", ref.Kind)
		require.Equal(t, fourthID, ref.ID)
		require.Equal(t, "tool", ref.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		// Wait does not wait for the cancelled callback, so Shutdown collects it.
		_, waitErr := sess.Wait()
		require.ErrorIs(t, waitErr, ErrTool)
		res, err := sess.Shutdown(t.Context(), ShutdownNoLongerNeeded)
		require.ErrorIs(t, err, ErrTool)
		require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(err))
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, fourthID, ce.RequestID)
		require.Equal(t, 4, ce.Count)
		// HOST-3: the cancelled parallel callback's independent fault is retained.
		require.ErrorIs(t, err, independentErr)
		require.Len(t, res.RequestErrors, 3)
	})
}

func TestSessionToolClaimMismatchAfterFailedWrite(t *testing.T) {
	startWithWriteHook := func(t *testing.T, model SessionModel, tool SessionTool, writeFn func(net.Conn, []byte) (int, error)) (*Session, net.Conn, *json.Decoder) {
		t.Helper()
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})
		inst := &delayedSettleWriteInstance{
			Conn:    client,
			writeFn: func(p []byte) (int, error) { return writeFn(client, p) },
			closeFn: client.Close,
		}
		digest := "sha256:" + strings.Repeat("a", 64)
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
				Starter: funcStarter{start: func(context.Context, Isolation) (Instance, error) { return inst, nil }},
				Codec:   syntheticSessionCodec{},
			},
			Model:     model,
			Tool:      tool,
			Authority: &grant{},
		}
		sess, err := h.Start(t.Context(), sampleSessionInput())
		require.NoError(t, err)
		dec := json.NewDecoder(server)
		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, "start", start.Kind)
		return sess, server, dec
	}

	t.Run("changed_call_crossing_draining_after_failed_write", func(t *testing.T) {
		writeErr := errors.New("host-write-pipe-broken")
		var failWrites atomic.Bool
		writeFailed := make(chan struct{})
		var failOnce sync.Once
		var toolRuns atomic.Int32

		sess, conn, dec := startWithWriteHook(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				return SessionModelResponse{Calls: []Call{{
					ID:        "c_drain_1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"items":"[1,2]"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "never"}, SessionCallbackError{}
			},
			func(c net.Conn, p []byte) (int, error) {
				if failWrites.Load() {
					failOnce.Do(func() { close(writeFailed) })
					return 0, writeErr
				}
				return c.Write(p)
			},
		)

		send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)

		// Trigger a failed write so the owner moves into sessionDraining and clears the ledger.
		failWrites.Store(true)
		_, err := sess.SendMessage(t.Context(), Message{Parts: []string{"trigger-write-fail"}})
		require.NoError(t, err) // committed when queued before async write fails
		<-writeFailed
		require.Eventually(t, func() bool {
			return errors.Is(sess.Pause(), ErrSessionClosed)
		}, 5*time.Second, time.Millisecond, "the failed write never ended the session")

		// Send a changed tool call while draining, then EOF.
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"items":[1,2]}}`)
		require.NoError(t, conn.Close())

		res, waitErr := sess.Wait()
		require.ErrorIs(t, waitErr, ErrTransport)
		require.ErrorIs(t, waitErr, writeErr)
		require.NotErrorIs(t, waitErr, ErrFrame)
		require.NotErrorIs(t, waitErr, ErrTool)
		require.Zero(t, toolRuns.Load())
		require.Empty(t, res.RequestErrors)
	})

	t.Run("unsent_request_error_on_closed_writer_clears_ledger_and_records_nothing", func(t *testing.T) {
		tools := []Definition{
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "other", Description: "Other.", Schema: json.RawMessage(`{"type":"object"}`)},
		}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		ctx, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(nil) })

		o := &sessionOwner{
			ctx:         ctx,
			cancel:      cancel,
			h:           SessionHost{Tool: noSessionTool},
			in:          SessionInput{Tools: tools},
			cfg:         Config{Grace: 500 * time.Millisecond},
			limits:      Limits{MaxFrame: DefaultMaxFrame, MaxConcurrency: 4},
			lc:          leaseControllerForTest(t, &grant{}),
			state:       sessionOpen,
			reqStates:   map[int]reqState{},
			ownerExited: make(chan struct{}),
			ledger:      newCallLedger(),
			inFlight:    map[int]*inFlightCall{},
		}
		o.writer = newFrameWriter(client, DefaultMaxFrame, 4, func(error) {})
		// Close the writer beforehand so o.send(request_error) returns (!sent, nil)
		// synchronously via errWorkerWrite.
		o.writer.close()
		t.Cleanup(func() { o.stopGrace() })

		prep, err := o.ledger.prepare([]Call{
			{ID: "c_bad", Name: "lookup", Arguments: json.RawMessage(`{"items":"[1,2]"}`)},
			{ID: "c_other", Name: "other", Arguments: json.RawMessage(`{"x":1}`)},
		}, tools, DefaultMaxFrame)
		require.NoError(t, err)
		o.ledger.commit(prep)
		require.Equal(t, 2, o.ledger.outstandingCount())

		o.admitRequest(5)
		require.NoError(t, o.commitRequest(&outItem{
			kind:  outRequest,
			event: Event{Kind: "tool", ID: 5, Name: "lookup", Body: json.RawMessage(`{"items":[1,2]}`)},
		}))
		require.Equal(t, sessionDraining, o.state)
		require.Equal(t, 0, o.ledger.outstandingCount(), "failed request_error write must clear all remaining approvals in ledger")
		require.Empty(t, o.result.RequestErrors, "unsent request_error must not be recorded")
		require.NotNil(t, o.graceTimer, "entering Draining must arm teardown grace")
	})

	t.Run("fourth_mismatch_refuse_survives_failed_write", func(t *testing.T) {
		writeErr := errors.New("refuse-write-broken")
		var modelTurn atomic.Int32
		var toolRuns atomic.Int32
		refuseFailed := make(chan struct{})
		var failOnce sync.Once

		sess, conn, dec := startWithWriteHook(t,
			func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				idx := modelTurn.Add(1)
				return SessionModelResponse{Calls: []Call{{
					ID:        fmt.Sprintf("c_rw_%d", idx),
					Name:      "lookup",
					Arguments: json.RawMessage(`{"items":"[1]"}`),
				}}}, SessionCallbackError{}
			},
			func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
				toolRuns.Add(1)
				return ToolResult{Text: "never"}, SessionCallbackError{}
			},
			func(c net.Conn, p []byte) (int, error) {
				if strings.Contains(string(p), `"kind":"refuse"`) {
					failOnce.Do(func() { close(refuseFailed) })
					return 0, writeErr
				}
				return c.Write(p)
			},
		)

		reqID := 1
		for i := range 3 {
			send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":%d}}`, reqID, i+1))
			require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
			reqID++
			send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":{"items":[1]}}`, reqID))
			require.Equal(t, "request_error", nextSessionFrame(t, conn, dec).Kind)
			reqID++
		}

		// 4th mismatch: refuse frame write fails, runner then closes stdout (EOF).
		send(t, conn, fmt.Sprintf(`{"kind":"infer","id":%d,"route":"inference","query":"none","body":{"n":4}}`, reqID))
		require.Equal(t, "reply", nextSessionFrame(t, conn, dec).Kind)
		reqID++

		fourthID := reqID
		send(t, conn, fmt.Sprintf(`{"kind":"tool","id":%d,"name":"lookup","body":{"items":[1]}}`, fourthID))
		<-refuseFailed
		require.NoError(t, conn.Close())

		res, err := sess.Wait()
		require.ErrorIs(t, err, ErrTool)
		require.ErrorIs(t, err, writeErr)
		require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(err), "failed refuse write must not replace refusal with ErrTransport")
		var ce *ToolClaimError
		require.ErrorAs(t, err, &ce)
		require.Equal(t, fourthID, ce.RequestID)
		require.Equal(t, 4, ce.Count)
		require.Zero(t, toolRuns.Load())
		require.Len(t, res.RequestErrors, 3)
	})
}
