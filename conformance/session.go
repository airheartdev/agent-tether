package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type sessionGrant struct{}

func (sessionGrant) Check(ctx context.Context) error      { return ctx.Err() }
func (sessionGrant) CheckLease(ctx context.Context) error { return ctx.Err() }
func (sessionGrant) RenewLease(ctx context.Context, dur time.Duration) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	return time.Now().Add(dur), nil
}

// SessionProfile runs real-container session E2E checks against a registered
// profile (claude or codex) under runc or runsc: external isolation inspection,
// multi-turn non-native session with host MCP tool call and repeated SendMessage
// turns, and opt-in native session mode with local shell execution, confinement
// verification, network-tool absence, and repeated turns.
func SessionProfile(t *testing.T, p tether.Profile, model string, inspect func(*testing.T, context.Context, string, tether.Isolation)) {
	t.Helper()
	require.NotNil(t, inspect)

	// External isolation check under session limits before sending prompts.
	t.Run("isolation", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		spec := tether.Isolation{
			Runtime:  p.Runtime,
			Image:    p.Config.Image,
			Lease:    p.Config.Lease,
			Grace:    p.Config.Grace,
			Deadline: deadline,
			Limits:   p.Config.Limits,
		}
		instance, err := p.Starter.Start(ctx, spec)
		require.NoError(t, err)
		defer instance.Close()
		require.NotEmpty(t, instance.Name())
		inspect(t, ctx, instance.Name(), spec)
	})

	// Non-native multi-turn session: Turn 1 (MCP tool call + answer) -> idle ->
	// Turn 2 via SendMessage(CleanTurnBoundary: true) -> idle -> Shutdown.
	t.Run("multi_turn_non_native", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()

		idles := make(chan tether.IdleEvent, 8)
		var mu sync.Mutex
		var reqs []tether.SessionModelRequest
		var toolCalls []tether.Call
		var callSeq atomic.Int32

		h := tether.SessionHost{
			Profile:   p,
			Authority: sessionGrant{},
			OnIdle:    func(ev tether.IdleEvent) { idles <- ev },
			Model: func(_ context.Context, req tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
				if req.IsTokenCount {
					return tether.SessionModelResponse{RawBody: json.RawMessage(`{"input_tokens":10}`)}, tether.SessionCallbackError{}
				}
				mu.Lock()
				reqs = append(reqs, req)
				mu.Unlock()
				switch callSeq.Add(1) {
				case 1:
					return tether.SessionModelResponse{
						Calls: []tether.Call{{
							ID:        "call_session_1",
							Name:      "lookup",
							Arguments: json.RawMessage(`{"query":"turn-one"}`),
						}},
					}, tether.SessionCallbackError{}
				case 2:
					return tether.SessionModelResponse{
						Answer: &tether.Answer{Text: "turn-one-complete"},
					}, tether.SessionCallbackError{}
				default:
					return tether.SessionModelResponse{
						Answer: &tether.Answer{Text: "turn-two-complete"},
					}, tether.SessionCallbackError{}
				}
			},
			Tool: func(_ context.Context, call tether.Call) (tether.ToolResult, tether.SessionCallbackError) {
				mu.Lock()
				toolCalls = append(toolCalls, call)
				mu.Unlock()
				return tether.ToolResult{Text: "lookup-answer-1"}, tether.SessionCallbackError{}
			},
		}

		in := tether.SessionInput{
			Instructions:  "Assist across turns.",
			Parts:         []string{"First turn request"},
			Model:         model,
			AllowedModels: []string{model},
			MaxTokens:     4096,
			Tools: []tether.Definition{{
				Name:        "lookup",
				Description: "Look up a value.",
				Schema:      json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
			}},
		}
		sess, err := h.Start(ctx, in)
		require.NoError(t, err)

		// Wait for Turn 1 completion.
		select {
		case ev := <-idles:
			require.Equal(t, 0, ev.LastMessageID)
		case <-ctx.Done():
			res, waitErr := sess.Wait()
			t.Fatalf("timed out waiting for Turn 1 idle (res=%+v, err=%v)", res, waitErr)
		}

		// Deliver Turn 2 into the same running container.
		msgID, err := sess.SendMessage(ctx, tether.Message{
			Parts:             []string{"Second turn follow-up"},
			CleanTurnBoundary: true,
		})
		require.NoError(t, err)
		require.Equal(t, 1, msgID)

		// Wait for Turn 2 completion.
		select {
		case ev := <-idles:
			require.Equal(t, 1, ev.LastMessageID)
		case <-ctx.Done():
			res, waitErr := sess.Wait()
			t.Fatalf("timed out waiting for Turn 2 idle (res=%+v, err=%v)", res, waitErr)
		}

		res, err := sess.Shutdown(ctx, tether.ShutdownCompleted)
		require.NoError(t, err)
		require.Equal(t, tether.ShutdownCompleted, res.ShutdownReason)
		require.NotNil(t, res.Evidence)
		require.GreaterOrEqual(t, res.ModelCalls, 3)
		require.Equal(t, 1, res.ToolCalls)
		require.Equal(t, 1, res.MessagesSent)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, toolCalls, 1)
		require.Equal(t, "lookup", toolCalls[0].Name)
		require.JSONEq(t, `{"query":"turn-one"}`, string(toolCalls[0].Arguments))
		require.GreaterOrEqual(t, len(reqs), 3)
		for i, r := range reqs {
			require.Equal(t, tether.AgentMain, r.Attribution.Role, "request %d should be attributed to main agent", i+1)
			require.True(t, r.Attribution.Positive, "request %d should be positively attributed", i+1)
		}
		// Verify Turn 2 preserved Turn 1 history and received the follow-up message.
		lastBody := string(reqs[len(reqs)-1].Body)
		require.Contains(t, lastBody, "First turn request")
		require.Contains(t, lastBody, "lookup-answer-1")
		require.Contains(t, lastBody, "turn-one-complete")
		require.Contains(t, lastBody, "Second turn follow-up")
	})

	// Opt-in native session mode: local shell built-in executes inside /tmp/cli,
	// Landlock blocks /etc/os-release under runc, network tools remain absent,
	// host MCP Tool callback is untouched, and a second turn succeeds.
	t.Run("native_features_and_permissions", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()

		idles := make(chan tether.IdleEvent, 8)
		var mu sync.Mutex
		var reqs []tether.SessionModelRequest
		var hostToolCount atomic.Int32
		var callSeq atomic.Int32

		probeCmd := `echo native-ok > /tmp/cli/native-probe.txt && cat /tmp/cli/native-probe.txt && if cat /etc/os-release >/dev/null 2>&1; then printf '%s%s\n' OS_RELEASE _READABLE; else printf '%s%s\n' OS_RELEASE _DENIED; fi`

		h := tether.SessionHost{
			Profile:   p,
			Authority: sessionGrant{},
			OnIdle:    func(ev tether.IdleEvent) { idles <- ev },
			Model: func(_ context.Context, req tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
				if req.IsTokenCount {
					return tether.SessionModelResponse{RawBody: json.RawMessage(`{"input_tokens":10}`)}, tether.SessionCallbackError{}
				}
				mu.Lock()
				reqs = append(reqs, req)
				mu.Unlock()
				switch callSeq.Add(1) {
				case 1:
					rawSSE := buildNativeShellToolSSE(p.ID, model, probeCmd)
					b, err := json.Marshal(rawSSE)
					if err != nil {
						return tether.SessionModelResponse{}, tether.SessionCallbackError{Independent: err}
					}
					return tether.SessionModelResponse{RawBody: b}, tether.SessionCallbackError{}
				case 2:
					return tether.SessionModelResponse{
						Answer: &tether.Answer{Text: "native-turn-one-done"},
					}, tether.SessionCallbackError{}
				default:
					return tether.SessionModelResponse{
						Answer: &tether.Answer{Text: "native-turn-two-done"},
					}, tether.SessionCallbackError{}
				}
			},
			Tool: func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.SessionCallbackError) {
				hostToolCount.Add(1)
				return tether.ToolResult{Text: "unexpected-host-tool"}, tether.SessionCallbackError{}
			},
		}

		in := tether.SessionInput{
			Instructions:   "Use local tools inside scratch.",
			Parts:          []string{"Probe native permissions"},
			Model:          model,
			AllowedModels:  []string{model},
			MaxTokens:      4096,
			NativeFeatures: true,
			Tools: []tether.Definition{{
				Name:        "lookup",
				Description: "Look up a value.",
				Schema:      json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
			}},
		}
		sess, err := h.Start(ctx, in)
		require.NoError(t, err)

		select {
		case ev := <-idles:
			require.Equal(t, 0, ev.LastMessageID)
		case <-ctx.Done():
			res, waitErr := sess.Wait()
			t.Fatalf("timed out waiting for native Turn 1 idle (res=%+v, err=%v)", res, waitErr)
		}

		msgID, err := sess.SendMessage(ctx, tether.Message{
			Parts:             []string{"Native follow-up"},
			CleanTurnBoundary: true,
		})
		require.NoError(t, err)
		require.Equal(t, 1, msgID)

		select {
		case ev := <-idles:
			require.Equal(t, 1, ev.LastMessageID)
		case <-ctx.Done():
			res, waitErr := sess.Wait()
			t.Fatalf("timed out waiting for native Turn 2 idle (res=%+v, err=%v)", res, waitErr)
		}

		res, err := sess.Shutdown(ctx, tether.ShutdownIdle)
		require.NoError(t, err)
		require.Equal(t, tether.ShutdownIdle, res.ShutdownReason)
		require.Equal(t, int32(0), hostToolCount.Load(), "built-in shell tool must never invoke host MCP Tool callback")
		require.GreaterOrEqual(t, res.ModelCalls, 3)
		require.Equal(t, 1, res.MessagesSent)

		mu.Lock()
		defer mu.Unlock()
		require.GreaterOrEqual(t, len(reqs), 3)

		// Verify network built-ins were NOT declared in tools on request 1.
		req1Body := string(reqs[0].Body)
		for _, netTool := range []string{`"WebSearch"`, `"WebFetch"`, `"web_search"`} {
			require.NotContains(t, req1Body, netTool, "network built-in %s must stay disabled", netTool)
		}

		// Verify native shell command ran in /tmp/cli and (under runc) Landlock denied /etc/os-release.
		req2Body := string(reqs[1].Body)
		require.Contains(t, req2Body, "native-ok", "native shell tool should write and read /tmp/cli/native-probe.txt")
		if p.Runtime.Name() == tether.RuntimeRunc {
			require.Contains(t, req2Body, "OS_RELEASE_DENIED", "Landlock must deny /etc/os-release in native mode under runc")
			require.NotContains(t, req2Body, "OS_RELEASE_READABLE")
		}

		// Verify second turn carried the follow-up message.
		require.Contains(t, string(reqs[len(reqs)-1].Body), "Native follow-up")
	})
}

func buildNativeShellToolSSE(profileID, model, shellCmd string) string {
	if profileID == "claude" {
		args, _ := json.Marshal(map[string]string{"command": shellCmd})
		argsStr, _ := json.Marshal(string(args))
		return fmt.Sprintf(
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_native_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":%q,\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n"+
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_native_1\",\"name\":\"Bash\",\"input\":{}}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":%s}}\n\n"+
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}\n\n"+
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			model, string(argsStr),
		)
	}
	args, _ := json.Marshal(map[string]any{"cmd": shellCmd})
	item := map[string]any{
		"id":        "fc_native_1",
		"type":      "function_call",
		"name":      "exec_command",
		"call_id":   "call_native_1",
		"arguments": string(args),
	}
	resp := map[string]any{
		"id":     "resp_native_1",
		"object": "response",
		"model":  model,
		"status": "completed",
		"output": []any{item},
		"usage":  map[string]any{"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
	}
	evCreated, _ := json.Marshal(map[string]any{"type": "response.created", "response": map[string]any{"id": "resp_native_1", "object": "response", "model": model, "status": "in_progress", "output": []any{}}})
	evAdded, _ := json.Marshal(map[string]any{"type": "response.output_item.added", "output_index": 0, "item": item})
	evDone, _ := json.Marshal(map[string]any{"type": "response.output_item.done", "output_index": 0, "item": item})
	evCompleted, _ := json.Marshal(map[string]any{"type": "response.completed", "response": resp})
	var b strings.Builder
	fmt.Fprintf(&b, "event: response.created\ndata: %s\n\n", evCreated)
	fmt.Fprintf(&b, "event: response.output_item.added\ndata: %s\n\n", evAdded)
	fmt.Fprintf(&b, "event: response.output_item.done\ndata: %s\n\n", evDone)
	fmt.Fprintf(&b, "event: response.completed\ndata: %s\n\n", evCompleted)
	return b.String()
}
