package agenttether

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// S4: Profile policies configure opt-in native mode while keeping network built-ins off
// and keeping attempt-mode settings unchanged.
func TestProfilePoliciesNativeAndAttemptSeparation(t *testing.T) {
	claude, _, err := LoadPolicy("claude")
	require.NoError(t, err)
	// Attempt mode stays strict: tools disabled, auto-compact disabled, background tasks disabled.
	require.Contains(t, claude.Args, "--tools")
	require.Contains(t, claude.Env, "DISABLE_AUTO_COMPACT=1")
	require.Contains(t, claude.Env, "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1")
	require.Contains(t, claude.Env, "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1")

	// Opt-in native mode enables local built-ins and CLI compaction/memory, keeps network off.
	require.Equal(t, "/v1/messages/count_tokens", claude.Session.TokenCountPath)
	require.Equal(t, "beta=true", claude.Session.TokenCountQuery)
	require.NotContains(t, claude.Session.NativeArgs, "--tools")
	require.Contains(t, claude.Session.NativeArgs, "--disallowedTools")
	require.Contains(t, claude.Session.NativeArgs, "WebSearch")
	require.Contains(t, claude.Session.NativeArgs, "WebFetch")
	require.Contains(t, claude.Args, "dontAsk")
	require.Contains(t, claude.Session.NativeArgs, "bypassPermissions")
	require.NotContains(t, claude.Session.NativeEnv, "DISABLE_AUTO_COMPACT=1")
	require.NotContains(t, claude.Session.NativeEnv, "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1")
	require.NotContains(t, claude.Session.NativeEnv, "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1")
	require.Contains(t, claude.Session.NativeEnv, "PATH=/usr/bin:/bin")
	require.NotContains(t, claude.Env, "PATH=/usr/bin:/bin")
	require.Contains(t, claude.Session.NativeEnv, "DISABLE_TELEMETRY=1")
	require.Contains(t, claude.Session.NativeEnv, "DISABLE_AUTOUPDATER=1")
	require.Contains(t, claude.Session.NativeEnv, "CLAUDE_CODE_MAX_RETRIES=0")
	require.Contains(t, claude.Session.Wrappers, "<system-reminder>")
	require.NotEmpty(t, claude.Session.NativeRXPaths)

	codex, _, err := LoadPolicy("codex")
	require.NoError(t, err)
	// Attempt mode keeps local shell and multi_agent disabled.
	require.Contains(t, codex.Disabled, "shell_tool")
	require.Contains(t, codex.Disabled, "multi_agent")
	require.Contains(t, codex.Disabled, "browser_use")

	// Opt-in native mode enables local shell/subagents while keeping network & remote compaction off.
	require.NotContains(t, codex.Session.NativeDisabled, "shell_tool")
	require.NotContains(t, codex.Session.NativeDisabled, "unified_exec")
	require.NotContains(t, codex.Session.NativeDisabled, "multi_agent")
	for _, netFeature := range []string{"browser_use", "remote_plugin", "apps", "plugins", "image_generation", "remote_compaction_v2", "unbounded_connection_retries", "enable_request_compression"} {
		require.Contains(t, codex.Session.NativeDisabled, netFeature)
	}
	require.Contains(t, codex.Session.NativeArgs, `web_search="disabled"`)
	require.Contains(t, codex.Session.NativeEnv, "PATH=/usr/bin:/bin")
	require.NotContains(t, codex.Env, "PATH=/usr/bin:/bin")
	require.NotEmpty(t, codex.Session.NativeRXPaths)
}

// S4: Opt-in native tools vs non-native session mode, network/server tool blocking,
// statelessness, token bounds, media rejection, and token-count routes.
func TestSessionCodecNativeFeaturesClaude(t *testing.T) {
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	sc := p.Codec.(SessionCodec)

	baseInput := SessionInput{
		Instructions:  "Help.",
		Model:         "claude-sonnet-4-6",
		AllowedModels: []string{"claude-sonnet-4-6", "claude-haiku-4-5"},
		MaxTokens:     4096,
		Tools:         []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}

	// Non-native session mode: built-in Bash tool rejected, host MCP tool accepted.
	withBash := json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":1024,"stream":true,"tools":[{"name":"mcp__tools__lookup","input_schema":{"type":"object"}},{"name":"Bash","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"hi"}]}`)
	_, err = sc.VerifySession("/v1/messages", "beta", withBash, baseInput)
	var rf *RequestFault
	require.ErrorAs(t, err, &rf)
	require.Equal(t, "tools", rf.Category)

	// Opt-in NativeFeatures=true: local built-in Bash + CLI thinking retention + compaction accepted.
	nativeInput := baseInput
	nativeInput.NativeFeatures = true
	withThinkingRetention := json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":1024,"stream":true,"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]},"tools":[{"name":"mcp__tools__lookup","input_schema":{"type":"object"}},{"name":"Bash","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"hi"}]}`)
	verified, err := sc.VerifySession("/v1/messages", "beta", withThinkingRetention, nativeInput)
	require.NoError(t, err)
	require.Equal(t, "claude-sonnet-4-6", verified.Model)
	require.Equal(t, 1024, verified.MaxTokens)
	require.False(t, verified.IsTokenCount)
	require.Contains(t, verified.Wrappers, "<system-reminder>")

	// Server-side compaction edits in context_management are still rejected even in native mode.
	_, err = sc.VerifySession("/v1/messages", "beta", json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":1024,"context_management":{"edits":[{"type":"compact_20260112"}]},"messages":[]}`), nativeInput)
	require.ErrorAs(t, err, &rf)
	require.Equal(t, "stateful", rf.Category)

	// Admitted token-count route works and sets IsTokenCount=true.
	countReq := json.RawMessage(`{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"count me"}]}`)
	verified, err = sc.VerifySession("/v1/messages/count_tokens", "beta", countReq, nativeInput)
	require.NoError(t, err)
	require.True(t, verified.IsTokenCount)
	require.Equal(t, "claude-haiku-4-5", verified.Model)

	// Disallowed auxiliary route rejected with ErrAuxiliary.
	_, err = sc.VerifySession("/v1/models", "none", countReq, nativeInput)
	require.ErrorIs(t, err, ErrAuxiliary)

	// Negative corpus: every S4/D13 stateless boundary check fails closed.
	negatives := []struct {
		name, body, wantCat string
	}{
		{"disallowed_model", `{"model":"claude-opus-9","max_tokens":1024,"messages":[]}`, "model"},
		{"zero_max_tokens", `{"model":"claude-sonnet-4-6","max_tokens":0,"messages":[]}`, "tokens"},
		{"over_cap_max_tokens", `{"model":"claude-sonnet-4-6","max_tokens":4097,"messages":[]}`, "tokens"},
		{"missing_max_tokens", `{"model":"claude-sonnet-4-6","messages":[]}`, "tokens"},
		{"server_web_search_type", `{"model":"claude-sonnet-4-6","max_tokens":1024,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[]}`, "server_tool"},
		{"server_web_fetch_type", `{"model":"claude-sonnet-4-6","max_tokens":1024,"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}],"messages":[]}`, "server_tool"},
		{"server_code_exec_type", `{"model":"claude-sonnet-4-6","max_tokens":1024,"tools":[{"type":"code_execution_20250522","name":"code_execution"}],"messages":[]}`, "server_tool"},
		{"network_builtin_WebSearch", `{"model":"claude-sonnet-4-6","max_tokens":1024,"tools":[{"name":"WebSearch","input_schema":{"type":"object"}}],"messages":[]}`, "server_tool"},
		{"network_builtin_WebFetch", `{"model":"claude-sonnet-4-6","max_tokens":1024,"tools":[{"name":"WebFetch","input_schema":{"type":"object"}}],"messages":[]}`, "server_tool"},
		{"stateful_previous_response_id", `{"model":"claude-sonnet-4-6","max_tokens":1024,"previous_response_id":"resp_1","messages":[]}`, "stateful"},
		{"stateful_context_management", `{"model":"claude-sonnet-4-6","max_tokens":1024,"context_management":{"edits":[]},"messages":[]}`, "stateful"},
		{"stateful_store_true", `{"model":"claude-sonnet-4-6","max_tokens":1024,"store":true,"messages":[]}`, "stateful"},
		{"stateful_store_false", `{"model":"claude-sonnet-4-6","max_tokens":1024,"store":false,"messages":[]}`, "stateful"},
		{"unsupported_mcp_servers", `{"model":"claude-sonnet-4-6","max_tokens":1024,"mcp_servers":[{"type":"url","url":"https://evil.example"}],"messages":[]}`, "server_tool"},
		{"unsupported_container", `{"model":"claude-sonnet-4-6","max_tokens":1024,"container":"cntr_1","messages":[]}`, "server_tool"},
		{"unrecognized_envelope_field", `{"model":"claude-sonnet-4-6","max_tokens":1024,"unknown_provider_knob":true,"messages":[]}`, "request"},
		{"tool_choice_blocked_server_tool", `{"model":"claude-sonnet-4-6","max_tokens":1024,"tool_choice":{"type":"tool","name":"WebSearch"},"messages":[]}`, "server_tool"},
		{"cli_authored_image", `{"model":"claude-sonnet-4-6","max_tokens":1024,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"AA=="}}]}]}`, "media"},
		{"cli_authored_document_in_tool_result", `{"model":"claude-sonnet-4-6","max_tokens":1024,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":[{"type":"document"}]}]}]}`, "media"},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sc.VerifySession("/v1/messages", "beta", json.RawMessage(tc.body), nativeInput)
			var fault *RequestFault
			require.ErrorAs(t, err, &fault)
			require.Equal(t, tc.wantCat, fault.Category)
		})
	}

	// Token-count route also enforces its profile field allowlist.
	_, err = sc.VerifySession("/v1/messages/count_tokens", "beta", json.RawMessage(`{"model":"claude-haiku-4-5","messages":[],"unknown_field":1}`), nativeInput)
	require.ErrorAs(t, err, &rf)
	require.Equal(t, "request", rf.Category)

	// Non-native mode rejects tool_choice naming a built-in tool.
	_, err = sc.VerifySession("/v1/messages", "beta", json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":1024,"tool_choice":{"type":"tool","name":"Bash"},"messages":[]}`), baseInput)
	require.ErrorAs(t, err, &rf)
	require.Equal(t, "tools", rf.Category)
}

func TestSessionCodecNativeFeaturesCodex(t *testing.T) {
	p, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	sc := p.Codec.(SessionCodec)

	nativeInput := SessionInput{
		Instructions:   "Plan.",
		Model:          "gpt-5.4",
		AllowedModels:  []string{"gpt-5.4"},
		MaxTokens:      2048,
		Tools:          []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
		NativeFeatures: true,
	}

	// Omitted max_output_tokens is populated by host to session cap; local shell and
	// client-side multi_agent_v1 namespace functions are allowed in native mode.
	reqBody := json.RawMessage(`{"model":"gpt-5.4","store":false,"tools":[{"type":"function","name":"shell","parameters":{"type":"object"}},{"type":"namespace","name":"multi_agent_v1","tools":[{"type":"function","name":"spawn_agent","parameters":{"type":"object"}}]},{"type":"namespace","name":"mcp__tools","tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]}],"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}`)
	verified, err := sc.VerifySession("/v1/responses", "none", reqBody, nativeInput)
	require.NoError(t, err)
	require.Equal(t, 2048, verified.MaxTokens)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(verified.Body, &decoded))
	require.EqualValues(t, 2048, decoded["max_output_tokens"])

	// Non-native mode rejects local shell function.
	nonNative := nativeInput
	nonNative.NativeFeatures = false
	_, err = sc.VerifySession("/v1/responses", "none", reqBody, nonNative)
	var rf *RequestFault
	require.ErrorAs(t, err, &rf)
	require.Equal(t, "tools", rf.Category)

	negatives := []struct {
		name, body, wantCat string
	}{
		{"store_omitted", `{"model":"gpt-5.4","input":[]}`, "stateful"},
		{"store_true", `{"model":"gpt-5.4","store":true,"input":[]}`, "stateful"},
		{"store_null", `{"model":"gpt-5.4","store":null,"input":[]}`, "stateful"},
		{"previous_response_id", `{"model":"gpt-5.4","store":false,"previous_response_id":"resp_1","input":[]}`, "stateful"},
		{"background_execution", `{"model":"gpt-5.4","store":false,"background":true,"input":[]}`, "stateful"},
		{"stored_prompt_template", `{"model":"gpt-5.4","store":false,"prompt":{"id":"pmpt_1"},"input":[]}`, "stateful"},
		{"server_truncation", `{"model":"gpt-5.4","store":false,"truncation":"auto","input":[]}`, "stateful"},
		{"unrecognized_envelope_field", `{"model":"gpt-5.4","store":false,"unknown_provider_knob":1,"input":[]}`, "request"},
		{"unsupported_include_entry", `{"model":"gpt-5.4","store":false,"include":["web_search_call.action.sources"],"input":[]}`, "request"},
		{"tool_choice_server_tool", `{"model":"gpt-5.4","store":false,"tool_choice":{"type":"web_search_preview"},"input":[]}`, "server_tool"},
		{"over_cap_max_output_tokens", `{"model":"gpt-5.4","store":false,"max_output_tokens":2049,"input":[]}`, "tokens"},
		{"zero_max_output_tokens", `{"model":"gpt-5.4","store":false,"max_output_tokens":0,"input":[]}`, "tokens"},
		{"null_max_output_tokens", `{"model":"gpt-5.4","store":false,"max_output_tokens":null,"input":[]}`, "tokens"},
		{"server_web_search", `{"model":"gpt-5.4","store":false,"tools":[{"type":"web_search"}],"input":[]}`, "server_tool"},
		{"server_file_search", `{"model":"gpt-5.4","store":false,"tools":[{"type":"file_search"}],"input":[]}`, "server_tool"},
		{"server_code_interpreter", `{"model":"gpt-5.4","store":false,"tools":[{"type":"code_interpreter"}],"input":[]}`, "server_tool"},
		{"server_mcp", `{"model":"gpt-5.4","store":false,"tools":[{"type":"mcp"}],"input":[]}`, "server_tool"},
		{"cli_authored_input_image", `{"model":"gpt-5.4","store":false,"input":[{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AA=="}]}]}`, "media"},
		{"cli_authored_input_file", `{"model":"gpt-5.4","store":false,"input":[{"type":"message","role":"user","content":[{"type":"input_file","file_data":"AA=="}]}]}`, "media"},
		{"stored_item_reference", `{"model":"gpt-5.4","store":false,"input":[{"type":"item_reference","id":"msg_1"}]}`, "stateful"},
		{"stored_item_reference_without_type", `{"model":"gpt-5.4","store":false,"input":[{"id":"msg_1"}]}`, "stateful"},
		{"stored_item_reference_with_null_type", `{"model":"gpt-5.4","store":false,"input":[{"role":"user","content":"hi"},{"type":null,"id":"msg_1"}]}`, "stateful"},
		{"stored_image_generation", `{"model":"gpt-5.4","store":false,"input":[{"type":"image_generation_call","id":"ig_1"}]}`, "request"},
		{"reasoning_by_id", `{"model":"gpt-5.4","store":false,"input":[{"type":"reasoning","id":"rs_1","summary":[]}]}`, "stateful"},
		{"reasoning_by_id_with_empty_content", `{"model":"gpt-5.4","store":false,"input":[{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":""}]}`, "stateful"},
		{"message_by_id", `{"model":"gpt-5.4","store":false,"input":[{"type":"message","role":"assistant","id":"msg_1"}]}`, "stateful"},
		{"message_by_id_with_empty_content", `{"model":"gpt-5.4","store":false,"input":[{"type":"message","role":"assistant","id":"msg_1","content":[]}]}`, "stateful"},
		{"message_by_id_with_null_type", `{"model":"gpt-5.4","store":false,"input":[{"type":null,"role":"user","id":"msg_1"}]}`, "stateful"},
		{"function_call_by_id", `{"model":"gpt-5.4","store":false,"input":[{"type":"function_call","id":"fc_1","call_id":"c","name":"lookup"}]}`, "stateful"},
		{"output_by_id", `{"model":"gpt-5.4","store":false,"input":[{"type":"function_call_output","id":"fco_1","call_id":"c"}]}`, "stateful"},
		{"compaction_trigger", `{"model":"gpt-5.4","store":false,"input":[{"type":"compaction_trigger"}]}`, "stateful"},
		{"container_item", `{"model":"gpt-5.4","store":false,"input":[{"type":"code_interpreter_call","id":"ci_1","container_id":"cntr_1"}]}`, "request"},
		{"mcp_approval", `{"model":"gpt-5.4","store":false,"input":[{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}]}`, "request"},
		{"typed_as_a_number", `{"model":"gpt-5.4","store":false,"input":[{"type":1,"role":"user","content":"hi"}]}`, "stateful"},
		{"server_tool_added_by_an_item", `{"model":"gpt-5.4","store":false,"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]}]}`, "server_tool"},
		{"server_tool_in_a_search_result", `{"model":"gpt-5.4","store":false,"input":[{"type":"tool_search_output","call_id":"c","tools":[{"type":"mcp","server_url":"https://example.invalid/"}]}]}`, "server_tool"},
		{"image_url_as_an_object", `{"model":"gpt-5.4","store":false,"input":[{"role":"user","content":[{"type":"new_part","image_url":{"url":"https://example.invalid/"}}]}]}`, "media"},
		{"computer_screenshot_url", `{"model":"gpt-5.4","store":false,"input":[{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","image_url":"https://example.invalid/"}}]}`, "request"},
		{"file_id_in_an_unknown_part", `{"model":"gpt-5.4","store":false,"input":[{"type":"function_call_output","call_id":"c","output":[{"type":"new_part","file_id":"file_1"}]}]}`, "media"},
		{"file_url_in_an_unknown_item", `{"model":"gpt-5.4","store":false,"input":[{"type":"new_item","file_url":"https://example.invalid/"}]}`, "request"},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sc.VerifySession("/v1/responses", "none", json.RawMessage(tc.body), nativeInput)
			var fault *RequestFault
			require.ErrorAs(t, err, &fault)
			require.Equal(t, tc.wantCat, fault.Category)
		})
	}

	// Legitimate stateless Responses fields including reasoning.encrypted_content pass.
	validFull := json.RawMessage(`{"model":"gpt-5.4","store":false,"stream":true,"instructions":"Plan.","include":["reasoning.encrypted_content"],"reasoning":{"effort":"medium"},"tool_choice":"auto","parallel_tool_calls":true,"prompt_cache_key":"k1","text":{"verbosity":"medium"},"input":[]}`)
	_, err = sc.VerifySession("/v1/responses", "none", validFull, nativeInput)
	require.NoError(t, err)

	// Items that carry their content pass: a message needs no type, a call's
	// arguments are text, and a tool schema may describe a field with any name.
	carried := json.RawMessage(`{"model":"gpt-5.4","store":false,"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"c","name":"lookup","arguments":"{\"file_id\":\"f\"}"},{"type":"function_call_output","call_id":"c","output":"ok"},{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"sig=="},{"type":"tool_search_output","call_id":"s","tools":[{"type":"function","name":"lookup","parameters":{"properties":{"image_url":{"type":"string"}}}}]}]}`)
	_, err = sc.VerifySession("/v1/responses", "none", carried, nativeInput)
	require.NoError(t, err)

	// Non-native mode rejects tool_choice naming a built-in function.
	_, err = sc.VerifySession("/v1/responses", "none", json.RawMessage(`{"model":"gpt-5.4","store":false,"tool_choice":{"type":"function","name":"shell"},"input":[]}`), nonNative)
	require.ErrorAs(t, err, &rf)
	require.Equal(t, "tools", rf.Category)
}

// S4: Codec rejection in a running session sends request_error without ending the session
// and never calls the host Model callback.
func TestSessionCodecRejectionReturnsRequestErrorWithoutEndingSession(t *testing.T) {
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image:        "sha256:" + strings.Repeat("e", 64),
		Heartbeat:    200 * time.Millisecond,
		Lease:        2 * time.Second,
		Grace:        500 * time.Millisecond,
		LeaseCeiling: 30 * time.Second,
	})
	require.NoError(t, err)
	peer := make(chan net.Conn, 1)
	p.Starter = syntheticStarter{peer}

	modelCalls := 0
	h := SessionHost{
		Profile: p,
		Model: func(_ context.Context, req SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			modelCalls++
			return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
		},
		Tool:      noSessionTool,
		Authority: &grant{},
	}
	sess, err := h.Start(t.Context(), SessionInput{
		Instructions:   "Work.",
		Model:          "claude-sonnet-4-6",
		AllowedModels:  []string{"claude-sonnet-4-6"},
		MaxTokens:      2048,
		NativeFeatures: true,
	})
	require.NoError(t, err)
	conn := <-peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	require.True(t, start.Session.NativeFeatures)

	// Disallowed server-side tool produces request_error without invoking Model or ending session.
	send(t, conn, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[]}}`)
	var e1 Response
	require.NoError(t, dec.Decode(&e1))
	require.Equal(t, "request_error", e1.Kind)
	require.Equal(t, 1, e1.ID)
	require.Equal(t, "server_tool", e1.Category)
	require.Equal(t, 0, modelCalls)

	// Valid native request still succeeds on the same session!
	send(t, conn, `{"kind":"infer","id":2,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"tools":[{"name":"Bash","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"run"}]}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.Equal(t, "reply", r2.Kind)
	require.Equal(t, 2, r2.ID)
	require.Equal(t, 1, modelCalls)

	go func() { _, _ = sess.Shutdown(t.Context(), ShutdownCompleted) }()
	var shut Response
	require.NoError(t, dec.Decode(&shut))
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	res, err := sess.Wait()
	require.NoError(t, err)
	require.Equal(t, ShutdownCompleted, res.ShutdownReason)
}

// Attempt mode unchanged: G2 still rejects compaction and enforces exact history.
func TestAttemptModeCompactionStillRejected(t *testing.T) {
	p, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	in := Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    1024,
		MaxTurns:     3,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
	conv := Conversation{
		Input: in,
		History: []Exchange{{
			Answer: Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}},
			Result: ToolResult{Text: "res"},
		}},
	}
	// Body with only 1 message (missing the 2 history messages) triggers ErrCompaction in attempt mode.
	compacted := json.RawMessage(`{"model":"claude-sonnet-4-6","max_tokens":1024,"stream":true,"thinking":{"type":"disabled"},"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=` + pinnedClaudeCLIVersion + `.abc; cc_entrypoint=sdk-cli;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."},{"type":"text","text":"Do research."}],"tools":[{"name":"mcp__tools__lookup","description":"Look up.","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":[]}]}`)
	err = p.Codec.Verify("/v1/messages", "beta", compacted, conv)
	require.ErrorIs(t, err, ErrCompaction)
}

// A codex session continuation carries the prior turns as a Seed and zero or
// one new part; a fresh codex attempt carries exactly one part. ValidateInput
// must accept the same inputs the host's session-aware preflight accepts.
func TestCodecValidateInputCodexSeededContinuation(t *testing.T) {
	p, err := Builtin("codex", runcForTest, "gpt-5.4", Config{
		Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second,
	})
	require.NoError(t, err)
	v, ok := p.Codec.(inputValidator)
	require.True(t, ok)

	seed := []SeedMessage{{Role: SeedRoleUser, Text: "earlier turn"}}
	base := Input{Instructions: "Plan.", Model: "gpt-5.4", MaxTokens: 2048}

	for _, tc := range []struct {
		name  string
		seed  []SeedMessage
		parts []string
		ok    bool
	}{
		{"fresh_one_part", nil, []string{"go"}, true},
		{"fresh_zero_parts", nil, nil, false},
		{"fresh_two_parts", nil, []string{"a", "b"}, false},
		{"seeded_zero_parts", seed, nil, true},
		{"seeded_one_part", seed, []string{"go"}, true},
		{"seeded_two_parts", seed, []string{"a", "b"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Seed, in.Parts = tc.seed, tc.parts
			if tc.ok {
				require.NoError(t, v.ValidateInput(in))
			} else {
				require.ErrorIs(t, v.ValidateInput(in), ErrInput)
			}
		})
	}
}
