package agenttether_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// sessionResponseCaptureStarter wraps a real Starter so host->runner
// request_error and refuse frames can be asserted in offline container tests.
type sessionResponseCaptureStarter struct {
	inner     tether.Starter
	mu        sync.Mutex
	reqErrRes []tether.Response
	refuseRes []tether.Response
}

func (s *sessionResponseCaptureStarter) Start(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
	inst, err := s.inner.Start(ctx, iso)
	if err != nil {
		return nil, err
	}
	return &sessionResponseCaptureInstance{inner: inst, parent: s}, nil
}

func (s *sessionResponseCaptureStarter) recordHostFrame(line string) {
	var r tether.Response
	if json.Unmarshal([]byte(line), &r) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Kind {
	case "request_error":
		s.reqErrRes = append(s.reqErrRes, r)
	case "refuse":
		s.refuseRes = append(s.refuseRes, r)
	}
}

func (s *sessionResponseCaptureStarter) requestErrors() []tether.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tether.Response(nil), s.reqErrRes...)
}

func (s *sessionResponseCaptureStarter) refusals() []tether.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tether.Response(nil), s.refuseRes...)
}

type sessionResponseCaptureInstance struct {
	inner  tether.Instance
	parent *sessionResponseCaptureStarter
	wbuf   bytes.Buffer
}

func (ci *sessionResponseCaptureInstance) Read(p []byte) (int, error) {
	return ci.inner.Read(p)
}

func (ci *sessionResponseCaptureInstance) Write(p []byte) (int, error) {
	n, err := ci.inner.Write(p)
	if n > 0 {
		ci.wbuf.Write(p[:n])
		for {
			b := ci.wbuf.Bytes()
			idx := bytes.IndexByte(b, '\n')
			if idx < 0 {
				break
			}
			line := string(b[:idx])
			ci.wbuf.Next(idx + 1)
			ci.parent.recordHostFrame(line)
		}
	}
	return n, err
}

func (ci *sessionResponseCaptureInstance) Close() error { return ci.inner.Close() }
func (ci *sessionResponseCaptureInstance) Name() string { return ci.inner.Name() }
func (ci *sessionResponseCaptureInstance) OOMKilled(ctx context.Context) (bool, int, error) {
	return ci.inner.OOMKilled(ctx)
}

const (
	checkItemsSchema = `{"additionalProperties":false,"properties":{"items":{"items":{"additionalProperties":false,"properties":{"count":{"maximum":1000,"minimum":1,"type":"integer"},"id":{"maxLength":64,"minLength":1,"type":"string"},"slot":{"maximum":365,"minimum":1,"type":"integer"}},"required":["id","slot","count"],"type":"object"},"maxItems":64,"minItems":1,"type":"array"}},"required":["items"],"type":"object"}`

	submitResultSchema = `{"oneOf":[{"additionalProperties":false,"properties":{"items":{"items":{"additionalProperties":false,"properties":{"count":{"maximum":1000,"minimum":1,"type":"integer"},"id":{"maxLength":64,"minLength":1,"type":"string"},"slot":{"maximum":365,"minimum":1,"type":"integer"}},"required":["id","slot","count"],"type":"object"},"maxItems":64,"minItems":1,"type":"array"},"request_id":{"maxLength":128,"minLength":1,"type":"string"},"status":{"enum":["ok"],"type":"string"}},"required":["request_id","status","items"],"type":"object"},{"additionalProperties":false,"properties":{"missing_fields":{"items":{"maxLength":64,"minLength":1,"type":"string"},"maxItems":8,"minItems":1,"type":"array","uniqueItems":true},"reason":{"maxLength":320,"minLength":1,"type":"string"},"request_id":{"maxLength":128,"minLength":1,"type":"string"},"status":{"enum":["error"],"type":"string"}},"required":["request_id","status","reason"],"type":"object"}],"type":"object"}`

	typedExtrasSchema = `{"additionalProperties":false,"properties":{"cfg":{"additionalProperties":false,"properties":{"a":{"type":"integer"},"b":{"type":"string"}},"type":"object"},"count":{"type":"integer"},"flag":{"type":"boolean"},"note":{"type":"string"},"ratio":{"type":"number"},"tags":{"items":{"type":"string"},"type":"array"}},"type":"object"}`
)

func sessionClaimTestTools() []tether.Definition {
	return []tether.Definition{
		{Name: "check_items", Description: "Check a list of items.", Schema: json.RawMessage(checkItemsSchema)},
		{Name: "submit_result", Description: "Submit a structured result.", Schema: json.RawMessage(submitResultSchema)},
		{Name: "typed_extras", Description: "Typed arguments.", Schema: json.RawMessage(typedExtrasSchema)},
	}
}

type claudeToolUseFixture struct {
	ID           string
	Name         string
	RawInputJSON string
}

func buildClaudeToolUseSSE(model string, calls []claudeToolUseFixture) json.RawMessage {
	var b strings.Builder
	fmt.Fprintf(&b, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_claim_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":%q,\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":100,\"output_tokens\":50}}}\n\n", model)
	for idx, c := range calls {
		fmt.Fprintf(&b, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,\"content_block\":{\"type\":\"tool_use\",\"id\":%q,\"name\":\"mcp__tools__%s\",\"input\":{}}}\n\n", idx, c.ID, c.Name)
		pj, _ := json.Marshal(c.RawInputJSON)
		fmt.Fprintf(&b, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%s}}\n\n", idx, string(pj))
		fmt.Fprintf(&b, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", idx)
	}
	fmt.Fprintf(&b, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"input_tokens\":100,\"output_tokens\":50}}\n\n")
	fmt.Fprintf(&b, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	raw, _ := json.Marshal(b.String())
	return raw
}

func claudeClaimContainerConfig(t *testing.T) (string, string, string) {
	t.Helper()
	rt := os.Getenv("TETHER_RUNTIME")
	image := os.Getenv("TETHER_IMAGE_claude")
	if rt == "" || image == "" {
		t.Skip("Set TETHER_RUNTIME and TETHER_IMAGE_claude to run offline Claude Code container claim-mismatch tests.")
	}
	model := profileTestModel("claude")
	return image, rt, model
}

// TestClaudeSessionClaimMismatchSurvivesAndRecovers reproduces the real Claude
// Code top-level schema coercion bug (stringified JSON array inside a oneOf
// tool schema) and verifies that session mode refuses only that request with a
// bounded request_error, never runs the coerced call, feeds the guidance back
// to the model, and succeeds when the model retries with native JSON values.
func TestClaudeSessionClaimMismatchSurvivesAndRecovers(t *testing.T) {
	image, rt, model := claudeClaimContainerConfig(t)
	t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	cfg := tether.Config{
		Image:        image,
		Heartbeat:    time.Second,
		Lease:        15 * time.Second,
		Grace:        2 * time.Second,
		LeaseCeiling: 2 * time.Minute,
		Limits: tether.Limits{
			MaxFrame:       512 << 10,
			MaxConcurrency: 4,
			MaxModelCalls:  8,
		},
	}
	p, err := tether.Builtin("claude", admitTestRuntime(t, rt), model, cfg)
	require.NoError(t, err)
	capture := &sessionResponseCaptureStarter{inner: p.Starter}
	p.Starter = capture

	idles := make(chan tether.IdleEvent, 8)
	var callSeq atomic.Int32
	var mu sync.Mutex
	var toolInvocations []tether.Call
	var reqBodies []string

	h := tether.SessionHost{
		Profile:   p,
		Authority: realTestAuthority{},
		OnIdle:    func(ev tether.IdleEvent) { idles <- ev },
		Model: func(_ context.Context, req tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
			if req.IsTokenCount {
				return tether.SessionModelResponse{RawBody: json.RawMessage(`{"input_tokens":10}`)}, tether.SessionCallbackError{}
			}
			mu.Lock()
			reqBodies = append(reqBodies, string(req.Body))
			mu.Unlock()
			switch callSeq.Add(1) {
			case 1:
				// Model emits stringified JSON array for items on oneOf tool;
				// Claude Code coerces items to a JSON array before calling MCP.
				return tether.SessionModelResponse{
					RawBody: buildClaudeToolUseSSE(model, []claudeToolUseFixture{{
						ID:           "toolu_coerced_1",
						Name:         "submit_result",
						RawInputJSON: `{"request_id":"req_1","status":"ok","items":"[{\"id\":\"item_a\",\"slot\":1,\"count\":2}]"}`,
					}}),
				}, tether.SessionCallbackError{}
			case 2:
				// Model sees request_error guidance and retries with a real JSON array.
				return tether.SessionModelResponse{
					RawBody: buildClaudeToolUseSSE(model, []claudeToolUseFixture{{
						ID:           "toolu_fixed_2",
						Name:         "submit_result",
						RawInputJSON: `{"request_id":"req_1","status":"ok","items":[{"id":"item_a","slot":1,"count":2}]}`,
					}}),
				}, tether.SessionCallbackError{}
			default:
				return tether.SessionModelResponse{Answer: &tether.Answer{Text: "done"}}, tether.SessionCallbackError{}
			}
		},
		Tool: func(_ context.Context, call tether.Call) (tether.ToolResult, tether.SessionCallbackError) {
			mu.Lock()
			toolInvocations = append(toolInvocations, call)
			mu.Unlock()
			return tether.ToolResult{Text: `{"status":"ok"}`}, tether.SessionCallbackError{}
		},
	}

	sess, err := h.Start(ctx, tether.SessionInput{
		Instructions:  "Use the provided tools.",
		Parts:         []string{"Submit the result."},
		Model:         model,
		AllowedModels: []string{model},
		MaxTokens:     4096,
		Tools:         sessionClaimTestTools(),
	})
	require.NoError(t, err)

	waitCh := make(chan struct {
		res tether.SessionResult
		err error
	}, 1)
	go func() {
		res, werr := sess.Wait()
		waitCh <- struct {
			res tether.SessionResult
			err error
		}{res, werr}
	}()

	select {
	case <-idles:
		res, serr := sess.Shutdown(ctx, tether.ShutdownCompleted)
		require.NoError(t, serr)

		mu.Lock()
		invoked := append([]tether.Call(nil), toolInvocations...)
		bodies := append([]string(nil), reqBodies...)
		mu.Unlock()

		require.Len(t, invoked, 1, "coerced call must never run; only the corrected retry must run")
		require.Equal(t, "toolu_fixed_2", invoked[0].ID)
		require.Equal(t, "submit_result", invoked[0].Name)

		require.Len(t, res.RequestErrors, 1)
		rec := res.RequestErrors[0]
		require.Equal(t, "tool", rec.Category)
		require.ErrorIs(t, rec.Cause, tether.ErrTool)
		var ce *tether.ToolClaimError
		require.ErrorAs(t, rec.Cause, &ce)
		require.Equal(t, "submit_result", ce.Tool)
		require.Equal(t, tether.ToolMismatchArgsTypeCoerced, ce.Mismatch)
		require.Equal(t, 1, ce.Count)
		require.Positive(t, ce.RequestID)

		require.GreaterOrEqual(t, len(bodies), 2)
		require.Contains(t, bodies[1], `"tool_result"`)
		require.Contains(t, bodies[1], "pass arrays, objects, true/false, and numbers as JSON values and not as text")

		reqErrs := capture.requestErrors()
		refuses := capture.refusals()
		require.Len(t, reqErrs, 1)
		require.Empty(t, refuses)
		require.Equal(t, "tool", reqErrs[0].Category)
	case w := <-waitCh:
		t.Fatalf("session ended prematurely with err=%v res=%+v", w.err, w.res)
	case <-ctx.Done():
		_, _ = sess.Terminate(context.Background())
		t.Fatalf("timed out waiting for Claude session recovery")
	}
}

// TestClaudeSessionClaimMismatchParallelSameTool verifies that when one reply
// emits two parallel calls to the same tool—one valid and one stringified—the
// valid call runs, only the mismatched call gets request_error and is retired,
// and the model can retry the failed call in the next turn.
func TestClaudeSessionClaimMismatchParallelSameTool(t *testing.T) {
	image, rt, model := claudeClaimContainerConfig(t)
	t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	cfg := tether.Config{
		Image:        image,
		Heartbeat:    time.Second,
		Lease:        15 * time.Second,
		Grace:        2 * time.Second,
		LeaseCeiling: 2 * time.Minute,
		Limits: tether.Limits{
			MaxFrame:       512 << 10,
			MaxConcurrency: 4,
			MaxModelCalls:  8,
		},
	}
	p, err := tether.Builtin("claude", admitTestRuntime(t, rt), model, cfg)
	require.NoError(t, err)
	capture := &sessionResponseCaptureStarter{inner: p.Starter}
	p.Starter = capture

	idles := make(chan tether.IdleEvent, 8)
	var callSeq atomic.Int32
	var mu sync.Mutex
	var toolInvocations []tether.Call

	h := tether.SessionHost{
		Profile:   p,
		Authority: realTestAuthority{},
		OnIdle:    func(ev tether.IdleEvent) { idles <- ev },
		Model: func(_ context.Context, req tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
			if req.IsTokenCount {
				return tether.SessionModelResponse{RawBody: json.RawMessage(`{"input_tokens":10}`)}, tether.SessionCallbackError{}
			}
			switch callSeq.Add(1) {
			case 1:
				return tether.SessionModelResponse{
					RawBody: buildClaudeToolUseSSE(model, []claudeToolUseFixture{
						{
							ID:           "toolu_par_bad",
							Name:         "check_items",
							RawInputJSON: `{"items":"[{\"id\":\"item_b\",\"slot\":2,\"count\":3}]"}`,
						},
						{
							ID:           "toolu_par_ok",
							Name:         "check_items",
							RawInputJSON: `{"items":[{"id":"item_a","slot":1,"count":2}]}`,
						},
					}),
				}, tether.SessionCallbackError{}
			case 2:
				return tether.SessionModelResponse{
					RawBody: buildClaudeToolUseSSE(model, []claudeToolUseFixture{{
						ID:           "toolu_par_retry",
						Name:         "check_items",
						RawInputJSON: `{"items":[{"id":"item_b","slot":2,"count":3}]}`,
					}}),
				}, tether.SessionCallbackError{}
			default:
				return tether.SessionModelResponse{Answer: &tether.Answer{Text: "done"}}, tether.SessionCallbackError{}
			}
		},
		Tool: func(_ context.Context, call tether.Call) (tether.ToolResult, tether.SessionCallbackError) {
			mu.Lock()
			toolInvocations = append(toolInvocations, call)
			mu.Unlock()
			return tether.ToolResult{Text: `{"status":"ok"}`}, tether.SessionCallbackError{}
		},
	}

	sess, err := h.Start(ctx, tether.SessionInput{
		Instructions:  "Use the provided tools.",
		Parts:         []string{"Check both item lists."},
		Model:         model,
		AllowedModels: []string{model},
		MaxTokens:     4096,
		Tools:         sessionClaimTestTools(),
	})
	require.NoError(t, err)

	waitCh := make(chan struct {
		res tether.SessionResult
		err error
	}, 1)
	go func() {
		res, werr := sess.Wait()
		waitCh <- struct {
			res tether.SessionResult
			err error
		}{res, werr}
	}()

	select {
	case <-idles:
		res, serr := sess.Shutdown(ctx, tether.ShutdownCompleted)
		require.NoError(t, serr)

		mu.Lock()
		invoked := append([]tether.Call(nil), toolInvocations...)
		mu.Unlock()

		require.Len(t, invoked, 2)
		require.Equal(t, "toolu_par_ok", invoked[0].ID)
		require.Equal(t, "toolu_par_retry", invoked[1].ID)

		require.Len(t, res.RequestErrors, 1)
		var ce *tether.ToolClaimError
		require.ErrorAs(t, res.RequestErrors[0].Cause, &ce)
		require.Equal(t, "check_items", ce.Tool)
		require.Equal(t, tether.ToolMismatchArgsTypeCoerced, ce.Mismatch)
		require.Equal(t, 1, ce.Count)

		reqErrs := capture.requestErrors()
		require.Len(t, reqErrs, 1)
		require.Empty(t, capture.refusals())
		require.Equal(t, "tool", reqErrs[0].Category)
	case w := <-waitCh:
		t.Fatalf("session ended prematurely with err=%v res=%+v", w.err, w.res)
	case <-ctx.Done():
		_, _ = sess.Terminate(context.Background())
		t.Fatalf("timed out waiting for parallel Claude session recovery")
	}
}

// TestClaudeSessionClaimMismatchFourthEndsSession proves on the real Claude
// Code container that 3 claim mismatches are answered with request_error and
// the 4th mismatch escalates to a fatal refusal with a typed ToolClaimError
// unwrapping to ErrTool.
func TestClaudeSessionClaimMismatchFourthEndsSession(t *testing.T) {
	image, rt, model := claudeClaimContainerConfig(t)
	t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	cfg := tether.Config{
		Image:        image,
		Heartbeat:    time.Second,
		Lease:        15 * time.Second,
		Grace:        2 * time.Second,
		LeaseCeiling: 2 * time.Minute,
		Limits: tether.Limits{
			MaxFrame:       512 << 10,
			MaxConcurrency: 4,
			MaxModelCalls:  8,
		},
	}
	p, err := tether.Builtin("claude", admitTestRuntime(t, rt), model, cfg)
	require.NoError(t, err)
	capture := &sessionResponseCaptureStarter{inner: p.Starter}
	p.Starter = capture

	turns := []claudeToolUseFixture{
		{
			ID:           "toolu_m1",
			Name:         "check_items",
			RawInputJSON: `{"items":"[{\"id\":\"item_a\",\"slot\":1,\"count\":2}]"}`,
		},
		{
			ID:           "toolu_m2",
			Name:         "typed_extras",
			RawInputJSON: `{"flag":"true"}`,
		},
		{
			ID:           "toolu_m3",
			Name:         "typed_extras",
			RawInputJSON: `{"count":9007199254740993}`,
		},
		{
			ID:           "toolu_m4",
			Name:         "typed_extras",
			RawInputJSON: `{"cfg":"{\"a\":1,\"b\":\"x\"}"}`,
		},
	}

	var callSeq atomic.Int32
	var toolRuns atomic.Int32

	h := tether.SessionHost{
		Profile:   p,
		Authority: realTestAuthority{},
		Model: func(_ context.Context, req tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
			if req.IsTokenCount {
				return tether.SessionModelResponse{RawBody: json.RawMessage(`{"input_tokens":10}`)}, tether.SessionCallbackError{}
			}
			idx := int(callSeq.Add(1)) - 1
			if idx < len(turns) {
				return tether.SessionModelResponse{
					RawBody: buildClaudeToolUseSSE(model, []claudeToolUseFixture{turns[idx]}),
				}, tether.SessionCallbackError{}
			}
			return tether.SessionModelResponse{Answer: &tether.Answer{Text: "unexpected"}}, tether.SessionCallbackError{}
		},
		Tool: func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.SessionCallbackError) {
			toolRuns.Add(1)
			return tether.ToolResult{Text: `{"status":"ok"}`}, tether.SessionCallbackError{}
		},
	}

	sess, err := h.Start(ctx, tether.SessionInput{
		Instructions:  "Use the provided tools.",
		Parts:         []string{"Run the tool test."},
		Model:         model,
		AllowedModels: []string{model},
		MaxTokens:     4096,
		Tools:         sessionClaimTestTools(),
	})
	require.NoError(t, err)

	res, waitErr := sess.Wait()
	require.ErrorIs(t, waitErr, tether.ErrTool)
	require.Equal(t, tether.ErrorCodeToolRefused, tether.ErrorCodeOf(waitErr))
	require.Zero(t, toolRuns.Load(), "unmatched tool calls must never execute")

	var fatalCE *tether.ToolClaimError
	require.ErrorAs(t, waitErr, &fatalCE)
	require.Equal(t, "typed_extras", fatalCE.Tool)
	require.Equal(t, tether.ToolMismatchArgsTypeCoerced, fatalCE.Mismatch)
	require.Equal(t, 4, fatalCE.Count)
	require.Positive(t, fatalCE.RequestID)

	require.Len(t, res.RequestErrors, 3)
	wantTools := []string{"check_items", "typed_extras", "typed_extras"}
	wantKinds := []tether.ToolClaimMismatch{
		tether.ToolMismatchArgsTypeCoerced,
		tether.ToolMismatchArgsTypeCoerced,
		tether.ToolMismatchArgsNumberPrecision,
	}
	for i := range 3 {
		var ce *tether.ToolClaimError
		require.ErrorAs(t, res.RequestErrors[i].Cause, &ce)
		require.Equal(t, wantTools[i], ce.Tool)
		require.Equal(t, wantKinds[i], ce.Mismatch)
		require.Equal(t, i+1, ce.Count)
	}

	reqErrs := capture.requestErrors()
	refuses := capture.refusals()
	require.Len(t, reqErrs, 3)
	require.Len(t, refuses, 1)
	require.Equal(t, "tool", refuses[0].Category)
}
