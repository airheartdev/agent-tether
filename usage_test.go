package agenttether

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func intPtr(v int) *int { return &v }

func TestUsageAbsentNotZeroAndTotals(t *testing.T) {
	u1 := Usage{
		Input:     intPtr(100),
		Output:    intPtr(40),
		CacheRead: intPtr(0), // explicit zero must be preserved
		Model:     "claude-sonnet-4-6",
	}
	raw, err := json.Marshal(u1)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	require.Equal(t, float64(100), m["input_tokens"])
	require.Equal(t, float64(40), m["output_tokens"])
	require.Equal(t, float64(0), m["cache_read_tokens"])
	require.Equal(t, "claude-sonnet-4-6", m["model"])
	_, hasCacheWrite := m["cache_write_tokens"]
	_, hasThinking := m["thinking_tokens"]
	require.False(t, hasCacheWrite, "unreported cache_write_tokens must be absent, not zero")
	require.False(t, hasThinking, "unreported thinking_tokens must be absent, not zero")

	u2 := Usage{
		Input:      intPtr(50),
		Output:     intPtr(25),
		CacheRead:  intPtr(80),
		CacheWrite: intPtr(30),
		Model:      "claude-sonnet-4-6",
	}
	var totals UsageTotals
	totals.Add(u1)
	totals.Add(u2)
	require.Equal(t, 150, *totals.Input)
	require.Equal(t, 65, *totals.Output)
	require.Equal(t, 80, *totals.CacheRead)
	require.Equal(t, 30, *totals.CacheWrite)
	require.Nil(t, totals.Thinking, "thinking_tokens unreported by all calls must remain nil")

	totRaw, err := json.Marshal(totals)
	require.NoError(t, err)
	var tm map[string]any
	require.NoError(t, json.Unmarshal(totRaw, &tm))
	require.Equal(t, float64(150), tm["input_tokens"])
	require.Equal(t, float64(65), tm["output_tokens"])
	require.Equal(t, float64(80), tm["cache_read_tokens"])
	require.Equal(t, float64(30), tm["cache_write_tokens"])
	_, hasTotalThinking := tm["thinking_tokens"]
	require.False(t, hasTotalThinking)

	// Negative counts fail validation.
	require.ErrorIs(t, (Usage{CacheRead: intPtr(-1)}).Validate(), ErrResponse)
	require.ErrorIs(t, (Usage{CacheWrite: intPtr(-1)}).Validate(), ErrResponse)
	require.ErrorIs(t, (Usage{Thinking: intPtr(-1)}).Validate(), ErrResponse)
}

func TestUsageExtractProviderUsage(t *testing.T) {
	t.Run("claude_sse_with_cache_tokens", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6-20260201\",\"content\":[],\"usage\":{\"input_tokens\":120,\"output_tokens\":1,\"cache_read_input_tokens\":900,\"cache_creation_input_tokens\":300}}}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":42}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		u, ok := ExtractProviderUsage("claude", mustJSON(t, sse), DefaultMaxFrame)
		require.True(t, ok)
		require.Equal(t, "claude-sonnet-4-6-20260201", u.Model)
		require.Equal(t, 120, *u.Input)
		require.Equal(t, 42, *u.Output)
		require.Equal(t, 900, *u.CacheRead)
		require.Equal(t, 300, *u.CacheWrite)
		require.Nil(t, u.Thinking)
	})

	t.Run("claude_json_without_cache_fields", func(t *testing.T) {
		body := `{"type":"message","model":"claude-sonnet-4-6","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":15,"output_tokens":7}}`
		u, ok := ExtractProviderUsage("claude", mustJSON(t, body), DefaultMaxFrame)
		require.True(t, ok)
		require.Equal(t, "claude-sonnet-4-6", u.Model)
		require.Equal(t, 15, *u.Input)
		require.Equal(t, 7, *u.Output)
		require.Nil(t, u.CacheRead)
		require.Nil(t, u.CacheWrite)
	})

	t.Run("codex_sse_with_cached_and_reasoning_tokens", func(t *testing.T) {
		sse := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.4-2026-01\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":200,\"output_tokens\":80,\"input_tokens_details\":{\"cached_tokens\":150},\"output_tokens_details\":{\"reasoning_tokens\":35}}}}\n\n"
		u, ok := ExtractProviderUsage("codex", mustJSON(t, sse), DefaultMaxFrame)
		require.True(t, ok)
		require.Equal(t, "gpt-5.4-2026-01", u.Model)
		require.Equal(t, 200, *u.Input)
		require.Equal(t, 80, *u.Output)
		require.Equal(t, 150, *u.CacheRead)
		require.Nil(t, u.CacheWrite)
		require.Equal(t, 35, *u.Thinking)
	})

	t.Run("codex_json_without_optional_details", func(t *testing.T) {
		body := `{"id":"resp_2","model":"gpt-4.1","status":"completed","output":[],"usage":{"input_tokens":50,"output_tokens":10}}`
		u, ok := ExtractProviderUsage("codex", mustJSON(t, body), DefaultMaxFrame)
		require.True(t, ok)
		require.Equal(t, "gpt-4.1", u.Model)
		require.Equal(t, 50, *u.Input)
		require.Equal(t, 10, *u.Output)
		require.Nil(t, u.CacheRead)
		require.Nil(t, u.CacheWrite)
		require.Nil(t, u.Thinking)
	})
}

func TestUsageAttemptModeTotalsAndPartialOnFailure(t *testing.T) {
	t.Run("multi_turn_attempt_totals", func(t *testing.T) {
		turn := 0
		conn, dec, done := session(t, func(_ context.Context, c Conversation) (Answer, CallbackError) {
			turn++
			if turn == 1 {
				return Answer{
					Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"a"}`)},
					Usage: Usage{
						Input:      intPtr(100),
						Output:     intPtr(20),
						CacheRead:  intPtr(60),
						CacheWrite: intPtr(40),
						Model:      "claude-sonnet-4-6",
					},
				}, CallbackError{}
			}
			return Answer{
				Text: "final",
				Usage: Usage{
					Input:     intPtr(140),
					Output:    intPtr(35),
					CacheRead: intPtr(100),
					Model:     "claude-sonnet-4-6",
				},
			}, CallbackError{}
		}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok"}, CallbackError{}
		}, &grant{})

		var r Response
		send(t, conn, inferFrame)
		require.NoError(t, dec.Decode(&r))
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"a"}}`)
		require.NoError(t, dec.Decode(&r))
		send(t, conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, dec.Decode(&r))
		send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)

		got := <-done
		require.NoError(t, got.err)
		require.Len(t, got.result.CallUsage, 2)
		require.Equal(t, 100, *got.result.CallUsage[0].Usage.Input)
		require.Equal(t, 40, *got.result.CallUsage[0].Usage.CacheWrite)
		require.Equal(t, 140, *got.result.CallUsage[1].Usage.Input)
		require.Nil(t, got.result.CallUsage[1].Usage.CacheWrite)

		require.Equal(t, 240, *got.result.Usage.Input)
		require.Equal(t, 55, *got.result.Usage.Output)
		require.Equal(t, 160, *got.result.Usage.CacheRead)
		require.Equal(t, 40, *got.result.Usage.CacheWrite)
		require.Nil(t, got.result.Usage.Thinking)
	})

	t.Run("partial_usage_kept_on_revoked_attempt", func(t *testing.T) {
		g := &grant{}
		conn, dec, done := session(t, func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{
				Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"a"}`)},
				Usage: Usage{
					Input:     intPtr(75),
					Output:    intPtr(15),
					CacheRead: intPtr(25),
					Model:     "claude-sonnet-4-6",
				},
			}, CallbackError{}
		}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("tool boom")}
		}, g)

		var r Response
		send(t, conn, inferFrame)
		require.NoError(t, dec.Decode(&r))
		g.lost.Store(true)
		send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"a"}}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrLease)
		require.Len(t, got.result.CallUsage, 1)
		require.Equal(t, 75, *got.result.Usage.Input)
		require.Equal(t, 15, *got.result.Usage.Output)
		require.Equal(t, 25, *got.result.Usage.CacheRead)
		require.Nil(t, got.result.Usage.CacheWrite)
	})
}

func TestUsageSessionModeRawAndStructuredTotals(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var callNum atomic.Int32
	inst := newPipePair(t)
	guestDone := make(chan struct{})
	starter := fakeStarter(func(context.Context, Isolation) (Instance, error) {
		go func() {
			defer close(guestDone)
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			// 1. Token count request (must NOT contribute to usage totals).
			_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages/count_tokens","query":"beta","body":{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}}`+"\n")
			replied := 0
			for scan.Scan() {
				var r Response
				if json.Unmarshal(scan.Bytes(), &r) != nil {
					continue
				}
				switch r.Kind {
				case "heartbeat":
					_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+json.Number(string(rune('0'+r.ID))).String()+"}\n")
				case "reply":
					replied++
					switch replied {
					case 1:
						// 2. First real model call (raw SSE with cache read + cache write).
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":2,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"one"}]}}`+"\n")
					case 2:
						// 3. Second real model call (structured Answer with usage).
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":3,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"two"}]}}`+"\n")
					case 3:
						_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`+"\n")
					}
				case "shutdown":
					_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
					return
				}
			}
		}()
		return inst, nil
	})

	prof, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: 50 * time.Millisecond, Lease: 2 * time.Second, Grace: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	prof.Starter = starter

	idleCh := make(chan IdleEvent, 1)
	sh := SessionHost{
		Profile:   prof,
		Authority: &grant{},
		OnIdle:    func(ev IdleEvent) { idleCh <- ev },
		Model: func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			if req.IsTokenCount {
				return SessionModelResponse{RawBody: json.RawMessage(`{"input_tokens":9999}`)}, SessionCallbackError{}
			}
			if callNum.Add(1) == 1 {
				sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_s1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6-live\",\"content\":[],\"usage\":{\"input_tokens\":100,\"output_tokens\":1,\"cache_read_input_tokens\":500,\"cache_creation_input_tokens\":200}}}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":30}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
				b, _ := json.Marshal(sse)
				return SessionModelResponse{RawBody: b}, SessionCallbackError{}
			}
			return SessionModelResponse{
				Answer: &Answer{
					Text: "second",
					Usage: Usage{
						Input:     intPtr(50),
						Output:    intPtr(12),
						CacheRead: intPtr(250),
						Model:     "claude-sonnet-4-6-live",
					},
				},
			}, SessionCallbackError{}
		},
	}

	sess, err := sh.Start(ctx, SessionInput{
		Instructions:  "Test usage.",
		Parts:         []string{"start"},
		Model:         "claude-sonnet-4-6",
		AllowedModels: []string{"claude-sonnet-4-6"},
		MaxTokens:     1024,
	})
	require.NoError(t, err)

	select {
	case <-idleCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for turn_idle")
	}

	res, err := sess.Shutdown(ctx, ShutdownCompleted)
	require.NoError(t, err)
	<-guestDone

	require.Len(t, res.CallUsage, 2, "token-count call must not be recorded in CallUsage")
	require.Equal(t, 2, res.CallUsage[0].RequestID)
	require.Equal(t, "claude-sonnet-4-6-live", res.CallUsage[0].Usage.Model)
	require.Equal(t, 100, *res.CallUsage[0].Usage.Input)
	require.Equal(t, 30, *res.CallUsage[0].Usage.Output)
	require.Equal(t, 500, *res.CallUsage[0].Usage.CacheRead)
	require.Equal(t, 200, *res.CallUsage[0].Usage.CacheWrite)

	require.Equal(t, 3, res.CallUsage[1].RequestID)
	require.Equal(t, 50, *res.CallUsage[1].Usage.Input)
	require.Equal(t, 12, *res.CallUsage[1].Usage.Output)
	require.Equal(t, 250, *res.CallUsage[1].Usage.CacheRead)
	require.Nil(t, res.CallUsage[1].Usage.CacheWrite)

	require.Equal(t, 150, *res.Usage.Input)
	require.Equal(t, 42, *res.Usage.Output)
	require.Equal(t, 750, *res.Usage.CacheRead)
	require.Equal(t, 200, *res.Usage.CacheWrite)
	require.Nil(t, res.Usage.Thinking)
}

func TestUsageCapturedWhenReplyValidationOrExtractionFails(t *testing.T) {
	// 1. Direct invokeSessionModel: truncated Claude SSE (ExtractToolCalls fails),
	// Codex response.incomplete SSE (ExtractToolCalls fails), oversized RawBody (ErrSize),
	// StrictDecodeWithLimit failure with explicit resp.Usage, encodeFrameWithLimit overflow,
	// invalid structured tool call, and invalid usage rejection.
	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: 50 * time.Millisecond, Lease: 2 * time.Second, Grace: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	claudeSC := claudeProf.Codec.(SessionCodec)

	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: 50 * time.Millisecond, Lease: 2 * time.Second, Grace: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	codexSC := codexProf.Codec.(SessionCodec)

	baseIn := SessionInput{
		Instructions: "Test.",
		Model:        "claude-sonnet-4-6",
		MaxTokens:    1024,
	}
	baseEv := Event{Kind: "infer", ID: 1}
	baseReq := SessionModelRequest{RequestID: 1, Model: "claude-sonnet-4-6"}

	t.Run("claude_truncated_sse_extract_failure_keeps_usage", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_trunc\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":120,\"output_tokens\":1,\"cache_read_input_tokens\":300}}}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":45}}\n\n"
		b, _ := json.Marshal(sse)
		got := invokeSessionModel(t.Context(), claudeSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{RawBody: b}, SessionCallbackError{}
		}, baseIn, DefaultMaxFrame, baseEv, baseReq)
		require.ErrorIs(t, got.fault, ErrResponse)
		require.NotNil(t, got.usage, "usage must be captured even when ExtractToolCalls rejects reply")
		require.Equal(t, 120, *got.usage.Input)
		require.Equal(t, 45, *got.usage.Output)
		require.Equal(t, 300, *got.usage.CacheRead)
	})

	t.Run("codex_incomplete_sse_extract_failure_keeps_usage", func(t *testing.T) {
		sse := "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_inc\",\"model\":\"gpt-5.4\",\"status\":\"incomplete\",\"output\":[],\"usage\":{\"input_tokens\":210,\"output_tokens\":90,\"input_tokens_details\":{\"cached_tokens\":60},\"output_tokens_details\":{\"reasoning_tokens\":25}}}}\n\n"
		b, _ := json.Marshal(sse)
		got := invokeSessionModel(t.Context(), codexSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{RawBody: b}, SessionCallbackError{}
		}, SessionInput{Instructions: "Test.", Model: "gpt-5.4", MaxTokens: 1024}, DefaultMaxFrame, baseEv, SessionModelRequest{RequestID: 1, Model: "gpt-5.4"})
		require.ErrorIs(t, got.fault, ErrResponse)
		require.NotNil(t, got.usage, "codex incomplete SSE usage must be captured on extract failure")
		require.Equal(t, 210, *got.usage.Input)
		require.Equal(t, 90, *got.usage.Output)
		require.Equal(t, 60, *got.usage.CacheRead)
		require.Equal(t, 25, *got.usage.Thinking)
	})

	t.Run("oversized_raw_body_err_size_keeps_usage", func(t *testing.T) {
		bigText := strings.Repeat("a", HardMinFrame+512)
		body := `{"type":"message","model":"claude-sonnet-4-6","stop_reason":"end_turn","content":[{"type":"text","text":"` + bigText + `"}],"usage":{"input_tokens":88,"output_tokens":77}}`
		got := invokeSessionModel(t.Context(), claudeSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{RawBody: json.RawMessage(body)}, SessionCallbackError{}
		}, baseIn, HardMinFrame, baseEv, baseReq)
		require.ErrorIs(t, got.fault, ErrSize)
		require.NotNil(t, got.usage, "usage must be captured even when encoded reply exceeds maxFrame")
		require.Equal(t, 88, *got.usage.Input)
		require.Equal(t, 77, *got.usage.Output)
	})

	t.Run("strict_decode_and_frame_limit_failures_keep_explicit_usage", func(t *testing.T) {
		// Invalid JSON string wire fails StrictDecodeWithLimit, while resp.Usage is valid.
		got := invokeSessionModel(t.Context(), claudeSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				RawBody: json.RawMessage(`"unterminated`),
				Usage:   &Usage{Input: intPtr(33), Output: intPtr(11), Model: "claude-sonnet-4-6"},
			}, SessionCallbackError{}
		}, baseIn, DefaultMaxFrame, baseEv, baseReq)
		require.ErrorIs(t, got.fault, ErrResponse)
		require.NotNil(t, got.usage)
		require.Equal(t, 33, *got.usage.Input)
		require.Equal(t, 11, *got.usage.Output)

		// Wire fits maxFrame by itself, but encodeFrameWithLimit wrapper pushes it over maxFrame.
		justUnder := `"` + strings.Repeat("x", HardMinFrame-10) + `"`
		gotFrame := invokeSessionModel(t.Context(), claudeSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				RawBody: json.RawMessage(justUnder),
				Usage:   &Usage{Input: intPtr(44), Output: intPtr(22), Model: "claude-sonnet-4-6"},
			}, SessionCallbackError{}
		}, baseIn, HardMinFrame, baseEv, baseReq)
		require.ErrorIs(t, gotFrame.fault, ErrSize)
		require.NotNil(t, gotFrame.usage)
		require.Equal(t, 44, *gotFrame.usage.Input)
		require.Equal(t, 22, *gotFrame.usage.Output)
	})

	t.Run("undeclared_structured_tool_call_keeps_usage", func(t *testing.T) {
		got := invokeSessionModel(t.Context(), claudeSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				Calls: []Call{{ID: "c1", Name: "undeclared", Arguments: json.RawMessage(`{}`)}},
				Usage: &Usage{Input: intPtr(55), Output: intPtr(19), Model: "claude-sonnet-4-6"},
			}, SessionCallbackError{}
		}, baseIn, DefaultMaxFrame, baseEv, baseReq)
		require.ErrorIs(t, got.fault, ErrResponse)
		require.NotNil(t, got.usage)
		require.Equal(t, 55, *got.usage.Input)
		require.Equal(t, 19, *got.usage.Output)
	})

	t.Run("invalid_negative_usage_is_never_accounted", func(t *testing.T) {
		got := invokeSessionModel(t.Context(), claudeSC, func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{
				Answer: &Answer{Text: "hi"},
				Usage:  &Usage{Input: intPtr(-1)},
			}, SessionCallbackError{}
		}, baseIn, DefaultMaxFrame, baseEv, baseReq)
		require.ErrorIs(t, got.fault, ErrResponse)
		require.Nil(t, got.usage)
	})

	t.Run("end_to_end_session_failed_extract_accounts_usage_in_result", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		inst := newPipePair(t)
		guestDone := make(chan struct{})
		starter := fakeStarter(func(context.Context, Isolation) (Instance, error) {
			go func() {
				defer close(guestDone)
				scan := bufio.NewScanner(inst.guestR)
				if !scan.Scan() {
					return
				}
				_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"one"}]}}`+"\n")
				for scan.Scan() {
					var r Response
					if json.Unmarshal(scan.Bytes(), &r) != nil {
						continue
					}
					if r.Kind == "refuse" {
						_, _ = io.WriteString(inst.guestW, `{"kind":"failure","reason":"refused"}`+"\n")
						return
					}
				}
			}()
			return inst, nil
		})

		prof, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
			Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: 50 * time.Millisecond, Lease: 2 * time.Second, Grace: 200 * time.Millisecond,
		})
		require.NoError(t, err)
		prof.Starter = starter

		sh := SessionHost{
			Profile:   prof,
			Authority: &grant{},
			Model: func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
				sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fail\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":140,\"output_tokens\":1,\"cache_read_input_tokens\":400}}}\n\n" +
					"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"},\"usage\":{\"output_tokens\":33}}\n\n" +
					"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
				b, _ := json.Marshal(sse)
				return SessionModelResponse{RawBody: b}, SessionCallbackError{}
			},
		}
		sess, err := sh.Start(ctx, SessionInput{
			Instructions:  "Test.",
			Parts:         []string{"go"},
			Model:         "claude-sonnet-4-6",
			AllowedModels: []string{"claude-sonnet-4-6"},
			MaxTokens:     1024,
		})
		require.NoError(t, err)
		res, runErr := sess.Wait()
		<-guestDone
		require.ErrorIs(t, runErr, ErrResponse)
		require.Len(t, res.CallUsage, 1)
		require.Equal(t, 140, *res.Usage.Input)
		require.Equal(t, 33, *res.Usage.Output)
		require.Equal(t, 400, *res.Usage.CacheRead)
	})

	t.Run("attempt_mode_invalid_utf8_text_still_accounts_valid_usage", func(t *testing.T) {
		conn, dec, done := session(t, func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{
				Text:  string([]byte{0xff, 0xfe}), // invalid UTF-8 triggers ErrResponse
				Usage: Usage{Input: intPtr(64), Output: intPtr(16), Model: "claude-sonnet-4-6"},
			}, CallbackError{}
		}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok"}, CallbackError{}
		}, &grant{})

		send(t, conn, inferFrame)
		var r Response
		require.NoError(t, dec.Decode(&r))
		require.Equal(t, "refuse", r.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		got := <-done
		require.ErrorIs(t, got.err, ErrResponse)
		require.Len(t, got.result.CallUsage, 1)
		require.Equal(t, 64, *got.result.Usage.Input)
		require.Equal(t, 16, *got.result.Usage.Output)
	})
}

type usageReportingCodec struct{ syntheticSessionCodec }

func (usageReportingCodec) ExtractUsage(json.RawMessage, int) (Usage, bool) {
	in, out := 7, 3
	return Usage{Input: &in, Output: &out}, true
}

// C5: usage from a raw response body follows the codec, not the profile's
// name, so a host codec under its own profile ID is accounted. See ROADMAP.md.
func TestSessionCallUsageFollowsTheCodec(t *testing.T) {
	raw := SessionModelResponse{RawBody: json.RawMessage(`"anything"`)}

	got, err := extractSessionCallUsage(usageReportingCodec{}, raw, DefaultMaxFrame)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Equal(t, 7, *got.Input)
	require.Equal(t, 3, *got.Output)

	got, err = extractSessionCallUsage(syntheticSessionCodec{}, raw, DefaultMaxFrame)
	require.NoError(t, err)
	require.Nil(t, got, "a codec that reports no usage yields none from a raw body")
}

// C5: each call's counts are validated non-negative, so a count or total can
// only go wrong by being too large. It is recorded as MaxUsageCount, which
// every JSON consumer reads exactly, instead of wrapping negative or being
// rounded by a client. See PROTOCOL.md.
func TestUsageCountsStopAtMaxUsageCount(t *testing.T) {
	require.Equal(t, 1<<53-1, MaxUsageCount)
	huge, big, one := math.MaxInt, MaxUsageCount, 1
	var totals UsageTotals
	totals.Add(Usage{Input: &huge, Output: &one})
	require.Equal(t, MaxUsageCount, *totals.Input, "the first count reported is held to the ceiling too")
	totals.Add(Usage{Input: &one, Output: &one, CacheRead: &big})
	totals.Add(Usage{CacheRead: &one})
	require.Equal(t, MaxUsageCount, *totals.Input)
	require.Equal(t, 2, *totals.Output)
	require.Equal(t, MaxUsageCount, *totals.CacheRead)
	require.Nil(t, totals.Thinking)

	rec := Usage{Input: &huge, Output: &one}.recorded()
	require.Equal(t, MaxUsageCount, *rec.Input)
	require.Equal(t, 1, *rec.Output)
	require.Equal(t, math.MaxInt, huge, "the caller's record is not changed")

	require.Equal(t, MaxUsageCount, addCounts(huge, 1), "the wire total stops instead of wrapping")
	require.Equal(t, 3, addCounts(1, 2))
}

// C5: usage is read in the codec's wire format. A profile registered under
// its own name that uses a built-in codec is accounted like the built-in.
func TestUsageExtractionFollowsTheCodecNotTheProfileName(t *testing.T) {
	body := `{"id":"resp_2","model":"gpt-4.1","status":"completed","output":[],"usage":{"input_tokens":100,"output_tokens":20}}`
	codec := &wireCodec{policy: Policy{ID: "research", Codec: "codex"}}
	u, ok := codec.ExtractUsage(mustJSON(t, body), DefaultMaxFrame)
	require.True(t, ok)
	require.Equal(t, 100, *u.Input)
	require.Equal(t, 20, *u.Output)
}

// PROTOCOL.md, "Usage accounting with cache tokens (C5)": a raw provider body is bounded before it is
// copied and parsed, whether or not it is a JSON string.
func TestWireTextBoundsEveryBody(t *testing.T) {
	for _, body := range []string{`{"a":"bcdef"}`, `"abcdefghijk"`, "event: x\ndata: {}"} {
		_, err := wireText([]byte(body), 10)
		require.ErrorIs(t, err, ErrSize)
	}
}

// docs/usage-and-errors.md, "Token usage": the counts on the wire are the counts the host records.
// A provider's count beyond the exact JSON range is clamped in both.
func TestWireUsageIsClampedLikeTheRecordedUsage(t *testing.T) {
	huge, ten := math.MaxInt, 10
	for _, profile := range []string{"claude", "codex"} {
		u := formatWireUsageRecord(profile, Usage{Input: &huge, Output: &ten})
		require.EqualValues(t, MaxUsageCount, u["input_tokens"], profile)
	}
}
