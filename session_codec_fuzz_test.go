package agenttether

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSessionCodecTrustedVendorFramingCompletionOnly(t *testing.T) {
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

	t.Run("claude_accepts_trusted_vendor_framing_variations_on_completed_turn", func(t *testing.T) {
		sse := "event: future_vendor_event\ndata: {\"type\":\"future_vendor_event\",\"meta\":true}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"s1\",\"name\":\"web_search\"}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"future_delta\",\"val\":\"x\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\n" +
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\n" +
			"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n" +
			"data: [DONE]\n\n"
		calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "c1", calls[0].ID)

		jsonBody := `{"type":"message","stop_reason":"tool_use","content":[{"type":"server_tool_use","id":"s1","name":"web_search","input":{}},{"type":"tool_use","id":"c2","name":"mcp__tools__lookup","input":{"a":2}}]}`
		calls, err = claudeCodec.ExtractToolCalls(mustJSON(t, jsonBody), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "c2", calls[0].ID)
	})

	t.Run("codex_accepts_trusted_vendor_framing_variations_on_completed_turn", func(t *testing.T) {
		sse := "event: response.future_event\ndata: {\"type\":\"response.future_event\",\"v\":1}\n\n" +
			"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"content\":[]},{\"id\":\"rs_1\",\"type\":\"reasoning\",\"status\":\"completed\"},{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n" +
			"data: [DONE]\n\n"
		calls, err := codexCodec.ExtractToolCalls(mustJSON(t, sse), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "k1", calls[0].ID)

		jsonBody := `{"id":"resp_1","status":"completed","output":[{"id":"msg_1","type":"message","content":[]},{"id":"rs_1","type":"reasoning","status":"completed"},{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k2","arguments":"{\"a\":2}","status":"completed"}]}`
		calls, err = codexCodec.ExtractToolCalls(mustJSON(t, jsonBody), tools)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		require.Equal(t, "k2", calls[0].ID)
	})

	t.Run("claude_rejects_incomplete_failed_or_malformed_tool_turns", func(t *testing.T) {
		badCases := []struct {
			name string
			body string
		}{
			{"json_missing_stop_reason", `{"type":"message","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
			{"json_max_tokens_stop_reason", `{"type":"message","stop_reason":"max_tokens","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
			{"json_pause_turn_stop_reason", `{"type":"message","stop_reason":"pause_turn","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
			{"json_pause_turn_stop_reason_no_tools", `{"type":"message","stop_reason":"pause_turn","content":[]}`},
			{"json_refusal_stop_reason", `{"type":"message","stop_reason":"refusal","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
			{"json_context_window_exceeded_stop_reason", `{"type":"message","stop_reason":"model_context_window_exceeded","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
			{"json_error_field", `{"type":"message","stop_reason":"tool_use","error":{"type":"overloaded_error"},"content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`},
			{"json_error_type", `{"type":"error","error":{"type":"overloaded_error"}}`},
			{"sse_missing_message_stop", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n"},
			{"sse_missing_message_delta", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
			{"sse_pause_turn_stop_reason", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
			{"sse_pause_turn_stop_reason_no_tools", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
			{"sse_refusal_stop_reason", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
			{"sse_context_window_exceeded_stop_reason", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"model_context_window_exceeded\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
			{"sse_unclosed_tool_use", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
			{"sse_error_event", "event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n"},
			{"sse_duplicate_call_id", "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				calls, err := claudeCodec.ExtractToolCalls(mustJSON(t, tc.body), tools)
				require.ErrorIs(t, err, ErrResponse)
				require.Empty(t, calls)
			})
		}
	})

	t.Run("codex_rejects_incomplete_failed_or_malformed_tool_turns", func(t *testing.T) {
		badCases := []struct {
			name string
			body string
		}{
			{"json_failed_status", `{"id":"resp_1","status":"failed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`},
			{"json_incomplete_status", `{"id":"resp_1","status":"incomplete","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`},
			{"json_incomplete_function_call_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"incomplete"}]}`},
			{"json_incomplete_message_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"id":"msg_1","type":"message","status":"incomplete","content":[]},{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"json_in_progress_reasoning_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"id":"rs_1","type":"reasoning","status":"in_progress"},{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"json_failed_non_function_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"},{"id":"sh_1","type":"local_shell_call","status":"failed"}]}`},
			{"json_null_status_non_function_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"id":"msg_1","type":"message","status":null,"content":[]},{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"json_non_string_status_non_function_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"id":"msg_1","type":"message","status":123,"content":[]},{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"json_null_output_item_with_completed_call", `{"id":"resp_1","status":"completed","output":[null,{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"json_error_with_completed", `{"id":"resp_1","status":"completed","error":{"code":"server_error"},"output":[]}`},
			{"json_missing_output", `{"id":"resp_1","status":"completed"}`},
			{"sse_missing_completed", "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"status\":\"in_progress\"}}\n\nevent: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n"},
			{"sse_response_failed", "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[]}}\n\n"},
			{"sse_response_incomplete_then_completed", "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"output\":[]}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n"},
			{"sse_completed_with_incomplete_call_item", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"incomplete\"}]}}\n\n"},
			{"sse_incomplete_message_sibling_with_completed_call", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"incomplete\",\"content\":[]},{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n"},
			{"sse_in_progress_reasoning_sibling_with_completed_call", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"id\":\"rs_1\",\"type\":\"reasoning\",\"status\":\"in_progress\"},{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n"},
			{"sse_failed_non_function_sibling_with_completed_call", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"},{\"id\":\"sh_1\",\"type\":\"local_shell_call\",\"status\":\"failed\"}]}}\n\n"},
			{"sse_null_status_non_function_sibling_with_completed_call", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"status\":null,\"content\":[]},{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n"},
			{"sse_null_output_item_with_completed_call", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[null,{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n"},
			{"sse_duplicate_call_id", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\"}]}}\n\n"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				calls, err := codexCodec.ExtractToolCalls(mustJSON(t, tc.body), tools)
				require.ErrorIs(t, err, ErrResponse)
				require.Empty(t, calls)
			})
		}
	})

	t.Run("encode_multi_roundtrips_for_both_codecs", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			codec SessionCodec
		}{
			{"claude", claudeCodec},
			{"codex", codexCodec},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wire, err := tc.codec.EncodeSession(SessionModelResponse{
					Calls: []Call{
						{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"q":"alpha"}`)},
						{ID: "call_2", Name: "lookup", Arguments: json.RawMessage(`{"q":"beta"}`)},
					},
				})
				require.NoError(t, err)
				calls, err := tc.codec.ExtractToolCalls(wire, tools)
				require.NoError(t, err)
				require.Len(t, calls, 2)
				require.Equal(t, "call_1", calls[0].ID)
				require.Equal(t, "call_2", calls[1].ID)
			})
		}
	})
}

type oracleSSEEvent struct {
	event string
	data  string
}

func oracleSplitSSE(text string) []oracleSSEEvent {
	lines := strings.Split(text, "\n")
	var events []oracleSSEEvent
	var curEvent string
	var dataLines []string
	hasEvent := false
	hasData := false

	flush := func() {
		if !hasData && !hasEvent {
			return
		}
		events = append(events, oracleSSEEvent{
			event: curEvent,
			data:  strings.Join(dataLines, "\n"),
		})
		curEvent = ""
		dataLines = nil
		hasEvent = false
		hasData = false
	}

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			curEvent = strings.TrimSpace(val)
			hasEvent = true
		case "data":
			dataLines = append(dataLines, val)
			hasData = true
		}
	}
	flush()
	return events
}

func oracleDecodeSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON token")
	}
	return nil
}

func oracleIsNonNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func oracleIsValidJSONObject(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("expected JSON object")
	}
	var obj map[string]json.RawMessage
	if err := oracleDecodeSingleJSON(trimmed, &obj); err != nil {
		return err
	}
	if obj == nil {
		return fmt.Errorf("null JSON object")
	}
	return nil
}

func oracleDecodeStrictString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", fmt.Errorf("expected JSON string, got %q", string(trimmed))
	}
	var s string
	if err := oracleDecodeSingleJSON(trimmed, &s); err != nil {
		return "", err
	}
	return s, nil
}

func oracleCheckClaudeStopReason(raw json.RawMessage) error {
	reason, err := oracleDecodeStrictString(raw)
	if err != nil {
		return fmt.Errorf("invalid claude stop_reason: %w", err)
	}
	switch reason {
	case "end_turn", "tool_use", "stop_sequence":
		return nil
	default:
		return fmt.Errorf("non-terminal claude stop_reason %q", reason)
	}
}

func oracleCheckClaudeJSONCompletion(text string) error {
	var obj struct {
		Type       json.RawMessage `json:"type"`
		Error      json.RawMessage `json:"error"`
		StopReason json.RawMessage `json:"stop_reason"`
		Content    []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"content"`
	}
	if err := oracleDecodeSingleJSON([]byte(text), &obj); err != nil {
		return err
	}
	typ, err := oracleDecodeStrictString(obj.Type)
	if err != nil || typ != "message" {
		return fmt.Errorf("non-message claude json type %q", string(obj.Type))
	}
	if oracleIsNonNull(obj.Error) {
		return fmt.Errorf("error payload in claude json")
	}
	if err := oracleCheckClaudeStopReason(obj.StopReason); err != nil {
		return err
	}
	seenIDs := map[string]bool{}
	for _, blk := range obj.Content {
		if blk.Type != "tool_use" {
			continue
		}
		if blk.ID == "" || blk.Name == "" {
			return fmt.Errorf("incomplete tool_use block in claude json")
		}
		if seenIDs[blk.ID] {
			return fmt.Errorf("duplicate tool_use id %q in claude json", blk.ID)
		}
		seenIDs[blk.ID] = true
	}
	return nil
}

func oracleCheckClaudeCompletion(text string) error {
	sawStopReason := false
	sawStop := false
	openToolBlocks := 0
	toolBlocks := map[int]bool{}
	for _, ev := range oracleSplitSSE(text) {
		if ev.event == "error" {
			return fmt.Errorf("error event")
		}
		data := strings.TrimSpace(ev.data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var obj struct {
			Type         string          `json:"type"`
			Error        json.RawMessage `json:"error"`
			Index        *int            `json:"index"`
			ContentBlock *struct {
				Type string `json:"type"`
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"content_block"`
			Delta *struct {
				Error      json.RawMessage `json:"error"`
				StopReason json.RawMessage `json:"stop_reason"`
			} `json:"delta"`
		}
		if err := oracleDecodeSingleJSON([]byte(data), &obj); err != nil {
			return err
		}
		if obj.Type == "error" || oracleIsNonNull(obj.Error) {
			return fmt.Errorf("error payload")
		}
		switch obj.Type {
		case "content_block_start":
			if obj.ContentBlock != nil && obj.ContentBlock.Type == "tool_use" {
				if obj.Index == nil || *obj.Index < 0 {
					return fmt.Errorf("invalid tool_use block index")
				}
				if obj.ContentBlock.ID == "" || obj.ContentBlock.Name == "" {
					return fmt.Errorf("missing tool_use id or name")
				}
				if _, exists := toolBlocks[*obj.Index]; exists {
					return fmt.Errorf("duplicate tool_use block index %d", *obj.Index)
				}
				toolBlocks[*obj.Index] = false
				openToolBlocks++
			}
		case "content_block_stop":
			if obj.Index != nil {
				if closed, exists := toolBlocks[*obj.Index]; exists && !closed {
					toolBlocks[*obj.Index] = true
					openToolBlocks--
				}
			}
		case "message_delta":
			if obj.Delta == nil || oracleIsNonNull(obj.Delta.Error) {
				return fmt.Errorf("invalid message_delta")
			}
			if err := oracleCheckClaudeStopReason(obj.Delta.StopReason); err != nil {
				return err
			}
			sawStopReason = true
		case "message_stop":
			if openToolBlocks != 0 {
				return fmt.Errorf("message_stop with %d open tool_use blocks", openToolBlocks)
			}
			sawStop = true
		}
	}
	if !sawStopReason || !sawStop || openToolBlocks != 0 {
		return fmt.Errorf("incomplete claude turn")
	}
	return nil
}

func oracleCheckCodexOutputItems(output []json.RawMessage) error {
	seenCallIDs := map[string]bool{}
	for idx, rawItem := range output {
		if err := oracleIsValidJSONObject(rawItem); err != nil {
			return fmt.Errorf("non-object output item %d: %w", idx, err)
		}
		var item struct {
			Type   string          `json:"type"`
			Status json.RawMessage `json:"status"`
			CallID string          `json:"call_id"`
			Name   string          `json:"name"`
		}
		if err := oracleDecodeSingleJSON(rawItem, &item); err != nil {
			return fmt.Errorf("invalid output item %d: %w", idx, err)
		}
		if len(bytes.TrimSpace(item.Status)) > 0 {
			status, err := oracleDecodeStrictString(item.Status)
			if err != nil {
				return fmt.Errorf("invalid output item status at index %d: %w", idx, err)
			}
			if status != "completed" {
				return fmt.Errorf("non-completed output item status %q at index %d", status, idx)
			}
		}
		if item.Type != "function_call" {
			continue
		}
		if item.CallID == "" || item.Name == "" {
			return fmt.Errorf("missing function_call call_id or name at index %d", idx)
		}
		if seenCallIDs[item.CallID] {
			return fmt.Errorf("duplicate function_call call_id %q", item.CallID)
		}
		seenCallIDs[item.CallID] = true
	}
	return nil
}

func oracleCheckCodexResponseFields(statusRaw, errRaw, incompleteRaw json.RawMessage, output []json.RawMessage) error {
	status, err := oracleDecodeStrictString(statusRaw)
	if err != nil {
		return fmt.Errorf("invalid codex status: %w", err)
	}
	if status != "completed" {
		return fmt.Errorf("non-completed codex status %q", status)
	}
	if oracleIsNonNull(errRaw) || oracleIsNonNull(incompleteRaw) {
		return fmt.Errorf("error or incomplete_details present")
	}
	if output == nil {
		return fmt.Errorf("missing output array")
	}
	return oracleCheckCodexOutputItems(output)
}

func oracleCheckCodexJSONCompletion(text string) error {
	var obj struct {
		Status            json.RawMessage   `json:"status"`
		Error             json.RawMessage   `json:"error"`
		IncompleteDetails json.RawMessage   `json:"incomplete_details"`
		Output            []json.RawMessage `json:"output"`
	}
	if err := oracleDecodeSingleJSON([]byte(text), &obj); err != nil {
		return err
	}
	return oracleCheckCodexResponseFields(obj.Status, obj.Error, obj.IncompleteDetails, obj.Output)
}

func oracleCheckCodexCompletion(text string) error {
	completedCount := 0
	for _, ev := range oracleSplitSSE(text) {
		switch ev.event {
		case "error", "response.failed", "response.incomplete", "response.cancelled":
			return fmt.Errorf("failure event %s", ev.event)
		}
		data := strings.TrimSpace(ev.data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var obj struct {
			Type     string          `json:"type"`
			Error    json.RawMessage `json:"error"`
			Response *struct {
				Status            json.RawMessage   `json:"status"`
				Error             json.RawMessage   `json:"error"`
				IncompleteDetails json.RawMessage   `json:"incomplete_details"`
				Output            []json.RawMessage `json:"output"`
			} `json:"response"`
		}
		if err := oracleDecodeSingleJSON([]byte(data), &obj); err != nil {
			return err
		}
		if obj.Type == "error" || obj.Type == "response.failed" || obj.Type == "response.incomplete" || obj.Type == "response.cancelled" || oracleIsNonNull(obj.Error) {
			return fmt.Errorf("failure payload %s", obj.Type)
		}
		if obj.Type == "response.completed" {
			if obj.Response == nil {
				return fmt.Errorf("missing completed response")
			}
			if err := oracleCheckCodexResponseFields(obj.Response.Status, obj.Response.Error, obj.Response.IncompleteDetails, obj.Response.Output); err != nil {
				return err
			}
			completedCount++
		}
	}
	if completedCount != 1 {
		return fmt.Errorf("expected 1 response.completed, got %d", completedCount)
	}
	return nil
}

func TestSessionCodecFuzzOracleRejectsInvalidCompletionAndItemStatus(t *testing.T) {
	t.Run("codex_sse_oracle_rejects_non_completed_function_call_status", func(t *testing.T) {
		badStreams := []struct {
			name string
			sse  string
		}{
			{
				"incomplete_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"incomplete\"}]}}\n\n",
			},
			{
				"in_progress_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"in_progress\"}]}}\n\n",
			},
			{
				"failed_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"failed\"}]}}\n\n",
			},
			{
				"null_status_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":null}]}}\n\n",
			},
			{
				"empty_status_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"\"}]}}\n\n",
			},
			{
				"non_host_incomplete_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"name\":\"shell\",\"call_id\":\"s1\",\"arguments\":\"{\\\"cmd\\\":\\\"ls\\\"}\",\"status\":\"incomplete\"}]}}\n\n",
			},
			{
				"non_string_status_item",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":123}]}}\n\n",
			},
			{
				"incomplete_message_sibling_with_completed_call",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"status\":\"incomplete\",\"content\":[]},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n",
			},
			{
				"in_progress_reasoning_sibling_with_completed_call",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"reasoning\",\"status\":\"in_progress\"},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n",
			},
			{
				"null_status_message_sibling_with_completed_call",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"status\":null,\"content\":[]},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n",
			},
			{
				"null_output_item_with_completed_call",
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[null,{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n",
			},
		}
		for _, tc := range badStreams {
			t.Run(tc.name, func(t *testing.T) {
				require.Error(t, oracleCheckCodexCompletion(tc.sse))
			})
		}
		okSSE := "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"content\":[]},{\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n"
		require.NoError(t, oracleCheckCodexCompletion(okSSE))
	})

	t.Run("codex_json_oracle_rejects_non_completed_function_call_status", func(t *testing.T) {
		badBodies := []struct {
			name string
			body string
		}{
			{"incomplete_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"incomplete"}]}`},
			{"in_progress_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"in_progress"}]}`},
			{"failed_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"failed"}]}`},
			{"null_status_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":null}]}`},
			{"empty_status_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":""}]}`},
			{"non_host_incomplete_item", `{"id":"resp_1","status":"completed","output":[{"type":"function_call","name":"shell","call_id":"s1","arguments":"{\"cmd\":\"ls\"}","status":"incomplete"}]}`},
			{"incomplete_message_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"type":"message","status":"incomplete","content":[]},{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"in_progress_reasoning_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"type":"reasoning","status":"in_progress"},{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"null_status_message_sibling_with_completed_call", `{"id":"resp_1","status":"completed","output":[{"type":"message","status":null,"content":[]},{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"null_output_item_with_completed_call", `{"id":"resp_1","status":"completed","output":[null,{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`},
			{"missing_output", `{"id":"resp_1","status":"completed"}`},
			{"null_status_response", `{"id":"resp_1","status":null,"output":[]}`},
			{"incomplete_details", `{"id":"resp_1","status":"completed","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`},
		}
		for _, tc := range badBodies {
			t.Run(tc.name, func(t *testing.T) {
				require.Error(t, oracleCheckCodexJSONCompletion(tc.body))
			})
		}
		require.NoError(t, oracleCheckCodexJSONCompletion(`{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`))
		require.NoError(t, oracleCheckCodexJSONCompletion(`{"id":"resp_1","status":"completed","output":[{"type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}"}]}`))
	})

	t.Run("claude_oracles_reject_invalid_stop_reason_and_unclosed_tool_use", func(t *testing.T) {
		sse := "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\n" +
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n" +
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		require.Error(t, oracleCheckClaudeCompletion(sse))

		badJSON := []string{
			`{"type":"message","stop_reason":"max_tokens","content":[]}`,
			`{"type":"message","stop_reason":"pause_turn","content":[]}`,
			`{"type":"message","stop_reason":"pause_turn","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
			`{"type":"message","stop_reason":"refusal","content":[]}`,
			`{"type":"message","stop_reason":"model_context_window_exceeded","content":[]}`,
			`{"type":"message","stop_reason":null,"content":[]}`,
			`{"type":"message","stop_reason":123,"content":[]}`,
			`{"type":"message","content":[]}`,
			`{"type":"message","stop_reason":"tool_use","error":{"type":"overloaded_error"},"content":[]}`,
		}
		for _, body := range badJSON {
			require.Error(t, oracleCheckClaudeJSONCompletion(body), "body=%s", body)
		}
		for _, reason := range []string{"end_turn", "tool_use", "stop_sequence"} {
			require.NoError(t, oracleCheckClaudeJSONCompletion(fmt.Sprintf(`{"type":"message","stop_reason":%q,"content":[]}`, reason)))
		}

		badSSE := []string{
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{\"a\":1}}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"model_context_window_exceeded\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		}
		for _, stream := range badSSE {
			require.Error(t, oracleCheckClaudeCompletion(stream), "stream=%q", stream)
		}
		for _, reason := range []string{"end_turn", "tool_use", "stop_sequence"} {
			okStream := fmt.Sprintf("event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":%q}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", reason)
			require.NoError(t, oracleCheckClaudeCompletion(okStream), "reason=%q", reason)
		}
	})
}

func FuzzSessionCodecExtractToolCalls(f *testing.F) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}

	claudeProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	if err != nil {
		f.Fatal(err)
	}
	claudeCodec := claudeProf.Codec.(SessionCodec)

	codexProf, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	if err != nil {
		f.Fatal(err)
	}
	codexCodec := codexProf.Codec.(SessionCodec)

	seeds := []string{
		`{"type":"message","stop_reason":"tool_use","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
		`{"type":"message","stop_reason":"max_tokens","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
		`{"type":"message","stop_reason":"pause_turn","content":[{"type":"tool_use","id":"c1","name":"mcp__tools__lookup","input":{"a":1}}]}`,
		`{"id":"resp_1","status":"completed","output":[{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`,
		`{"id":"resp_1","status":"completed","output":[{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"incomplete"}]}`,
		`{"id":"resp_1","status":"completed","output":[{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":null}]}`,
		`{"id":"resp_1","status":"completed","output":[{"id":"msg_1","type":"message","status":"incomplete","content":[]},{"id":"fc_1","type":"function_call","namespace":"mcp__tools","name":"lookup","call_id":"k1","arguments":"{\"a\":1}","status":"completed"}]}`,
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\ndata: [DONE]\n\n",
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__tools__lookup\",\"input\":{}}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\nevent: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\ndata: [DONE]\n\n",
		"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n",
		"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"incomplete\"}]}}\n\n",
		"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"incomplete\",\"content\":[]},{\"id\":\"fc_1\",\"type\":\"function_call\",\"namespace\":\"mcp__tools\",\"name\":\"lookup\",\"call_id\":\"k1\",\"arguments\":\"{\\\"a\\\":1}\",\"status\":\"completed\"}]}}\n\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	assertAuthorizedCallsValid := func(t *testing.T, calls []Call) {
		t.Helper()
		seenIDs := map[string]bool{}
		for _, c := range calls {
			if c.ID == "" {
				t.Fatalf("authorized call with empty ID: %+v", c)
			}
			if seenIDs[c.ID] {
				t.Fatalf("duplicate authorized call ID %q", c.ID)
			}
			seenIDs[c.ID] = true
			if c.Name != "lookup" {
				t.Fatalf("authorized undeclared tool %q", c.Name)
			}
			if err := oracleIsValidJSONObject(c.Arguments); err != nil {
				t.Fatalf("authorized call %q with invalid arguments %q: %v", c.ID, string(c.Arguments), err)
			}
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > DefaultMaxFrame {
			return
		}
		body, err := json.Marshal(string(raw))
		if err != nil {
			return
		}
		var decoded string
		if err := json.Unmarshal(body, &decoded); err != nil {
			return
		}
		text := strings.TrimSpace(decoded)

		assertRejected := func(t *testing.T, codec SessionCodec, label, mutated string) {
			t.Helper()
			encoded, mErr := json.Marshal(mutated)
			if mErr != nil || len(encoded) > DefaultMaxFrame {
				return
			}
			if calls, err := codec.ExtractToolCalls(encoded, tools); err == nil || len(calls) > 0 {
				t.Fatalf("%s accepted or authorized %d calls on invalid turn %q", label, len(calls), mutated)
			}
		}

		// 1. Claude codec invariant: errors never authorize calls; accepted turns must satisfy the independent completion oracle.
		if calls, err := claudeCodec.ExtractToolCalls(body, tools); err != nil {
			if len(calls) != 0 {
				t.Fatalf("claude error %v returned %d calls", err, len(calls))
			}
		} else {
			assertAuthorizedCallsValid(t, calls)
			if strings.HasPrefix(text, "{") {
				if err := oracleCheckClaudeJSONCompletion(text); err != nil {
					t.Fatalf("claude accepted invalid JSON completion: %v\nbody=%s", err, text)
				}
			} else {
				if err := oracleCheckClaudeCompletion(decoded); err != nil {
					t.Fatalf("claude accepted incomplete/failed SSE: %v\nstream=%q", err, decoded)
				}
				assertRejected(t, claudeCodec, "claude_appended_error", decoded+"\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n")
			}
		}

		// 2. Codex codec invariant: errors never authorize calls; accepted turns must satisfy the independent completion and item-status oracle.
		if calls, err := codexCodec.ExtractToolCalls(body, tools); err != nil {
			if len(calls) != 0 {
				t.Fatalf("codex error %v returned %d calls", err, len(calls))
			}
		} else {
			assertAuthorizedCallsValid(t, calls)
			if strings.HasPrefix(text, "{") {
				if err := oracleCheckCodexJSONCompletion(text); err != nil {
					t.Fatalf("codex accepted invalid JSON completion: %v\nbody=%s", err, text)
				}
			} else {
				if err := oracleCheckCodexCompletion(decoded); err != nil {
					t.Fatalf("codex accepted incomplete/failed SSE: %v\nstream=%q", err, decoded)
				}
				assertRejected(t, codexCodec, "codex_appended_failed", decoded+"\n\nevent: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[]}}\n\n")
				assertRejected(t, codexCodec, "codex_duplicate_completed", decoded+"\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n")
			}
		}

		// 3. Raw unquoted JSON bytes must satisfy the same independent completion and item-status oracles.
		if trimmedRaw := bytes.TrimSpace(raw); len(trimmedRaw) > 0 && trimmedRaw[0] == '{' {
			if calls, err := claudeCodec.ExtractToolCalls(raw, tools); err != nil {
				if len(calls) != 0 {
					t.Fatalf("claude raw error %v returned %d calls", err, len(calls))
				}
			} else {
				assertAuthorizedCallsValid(t, calls)
				if err := oracleCheckClaudeJSONCompletion(string(trimmedRaw)); err != nil {
					t.Fatalf("claude accepted invalid raw JSON completion: %v\nbody=%s", err, string(trimmedRaw))
				}
			}
			if calls, err := codexCodec.ExtractToolCalls(raw, tools); err != nil {
				if len(calls) != 0 {
					t.Fatalf("codex raw error %v returned %d calls", err, len(calls))
				}
			} else {
				assertAuthorizedCallsValid(t, calls)
				if err := oracleCheckCodexJSONCompletion(string(trimmedRaw)); err != nil {
					t.Fatalf("codex accepted invalid raw JSON completion: %v\nbody=%s", err, string(trimmedRaw))
				}
			}
		}
	})
}
