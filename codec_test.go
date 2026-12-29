package agenttether

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func claudeTurn1Body(t *testing.T, model, envText, reminder, billing, instructions string, userParts []string, tools []record) raw {
	t.Helper()
	content := []record{
		{"type": "text", "text": envText},
		{"type": "text", "text": reminder},
		{"type": "text", "text": "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"},
		{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
	}
	for _, p := range userParts {
		content = append(content, record{"type": "text", "text": p})
	}
	b, err := json.Marshal(record{
		"model":      model,
		"max_tokens": 8192,
		"stream":     true,
		"thinking":   record{"type": "disabled"},
		"system": []record{
			{"type": "text", "text": billing},
			{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
			{"type": "text", "text": instructions},
		},
		"tools":    tools,
		"messages": []record{{"role": "user", "content": content}},
	})
	require.NoError(t, err)
	return b
}

func codexTurn1Body(t *testing.T, wireModel, instructions, skillsText, permsText, envText, userText string, tools []record) raw {
	t.Helper()
	b, err := json.Marshal(record{
		"model":        wireModel,
		"instructions": instructions,
		"store":        false,
		"stream":       true,
		"tools":        tools,
		"input": []record{
			{
				"type": "message",
				"role": "developer",
				"content": []record{
					{"type": "input_text", "text": skillsText},
					{"type": "input_text", "text": permsText},
				},
			},
			{
				"type": "message",
				"role": "user",
				"content": []record{
					{"type": "input_text", "text": envText},
				},
			},
			{
				"type": "message",
				"role": "user",
				"content": []record{
					{"type": "input_text", "text": userText + "\n"},
				},
			},
		},
	})
	require.NoError(t, err)
	return b
}

// Golden byte-for-byte SSE encoding tests for both built-in codecs via registry and Codec interface dispatch.
func TestBuiltinCodecsEncodeGolden(t *testing.T) {
	inTokens, outTokens := 120, 45
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	reg := NewRegistry()
	require.Equal(t, []string{"claude", "codex"}, reg.CodecNames())

	t.Run("claude_text_and_tool_golden", func(t *testing.T) {
		prof, err := reg.Profile("claude", runcForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		var codec Codec = prof.Codec
		require.Equal(t, "mcp__tools__lookup", codec.ToolName("lookup"))

		rawWire, err := codec.Encode(Answer{
			Text:  "Checking now.",
			Call:  &Call{ID: "toolu_1", Name: "lookup", Arguments: raw(`{"query":"test"}`)},
			Usage: Usage{Input: &inTokens, Output: &outTokens},
		})
		require.NoError(t, err)
		var sse string
		require.NoError(t, json.Unmarshal(rawWire, &sse))

		idMatch := regexp.MustCompile(`"id":"msg_([0-9a-f]{32})"`).FindStringSubmatch(sse)
		require.Len(t, idMatch, 2)
		id := idMatch[1]

		want := strings.Join([]string{
			`event: message_start`,
			`data: {"message":{"content":[],"id":"msg_` + id + `","model":"claude-sonnet-4-6","role":"assistant","stop_reason":null,"stop_sequence":null,"type":"message","usage":{"input_tokens":120,"output_tokens":45}},"type":"message_start"}`,
			``,
			`event: content_block_start`,
			`data: {"content_block":{"text":"","type":"text"},"index":0,"type":"content_block_start"}`,
			``,
			`event: content_block_delta`,
			`data: {"delta":{"text":"Checking now.","type":"text_delta"},"index":0,"type":"content_block_delta"}`,
			``,
			`event: content_block_stop`,
			`data: {"index":0,"type":"content_block_stop"}`,
			``,
			`event: content_block_start`,
			`data: {"content_block":{"id":"toolu_1","input":{},"name":"mcp__tools__lookup","type":"tool_use"},"index":1,"type":"content_block_start"}`,
			``,
			`event: content_block_delta`,
			`data: {"delta":{"partial_json":"{\"query\":\"test\"}","type":"input_json_delta"},"index":1,"type":"content_block_delta"}`,
			``,
			`event: content_block_stop`,
			`data: {"index":1,"type":"content_block_stop"}`,
			``,
			`event: message_delta`,
			`data: {"delta":{"stop_reason":"tool_use","stop_sequence":null},"type":"message_delta","usage":{"input_tokens":120,"output_tokens":45}}`,
			``,
			`event: message_stop`,
			`data: {"type":"message_stop"}`,
			``,
			``,
		}, "\n")
		require.Equal(t, want, sse)
	})

	t.Run("codex_text_and_tool_golden", func(t *testing.T) {
		prof, err := reg.Profile("codex", runcForTest, "gpt-4.1", cfg)
		require.NoError(t, err)
		var codec Codec = prof.Codec
		require.Equal(t, "lookup", codec.ToolName("lookup"))

		rawWire, err := codec.Encode(Answer{
			Text:  "Checking now.",
			Call:  &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"query":"test"}`)},
			Usage: Usage{Input: &inTokens, Output: &outTokens},
		})
		require.NoError(t, err)
		var sse string
		require.NoError(t, json.Unmarshal(rawWire, &sse))

		idMatch := regexp.MustCompile(`"id":"resp_([0-9a-f]{32})"`).FindStringSubmatch(sse)
		require.Len(t, idMatch, 2)
		id := idMatch[1]

		want := strings.Join([]string{
			`event: response.created`,
			`data: {"response":{"id":"resp_` + id + `","model":"gpt-4.1","object":"response","output":[],"status":"in_progress"},"sequence_number":0,"type":"response.created"}`,
			``,
			`event: response.output_item.added`,
			`data: {"item":{"content":[],"id":"msg_` + id + `","role":"assistant","type":"message"},"output_index":0,"sequence_number":1,"type":"response.output_item.added"}`,
			``,
			`event: response.output_text.delta`,
			`data: {"content_index":0,"delta":"Checking now.","item_id":"msg_` + id + `","output_index":0,"sequence_number":2,"type":"response.output_text.delta"}`,
			``,
			`event: response.output_item.done`,
			`data: {"item":{"content":[{"annotations":[],"text":"Checking now.","type":"output_text"}],"id":"msg_` + id + `","role":"assistant","type":"message"},"output_index":0,"sequence_number":3,"type":"response.output_item.done"}`,
			``,
			`event: response.output_item.added`,
			`data: {"item":{"arguments":"{\"query\":\"test\"}","call_id":"call_1","id":"fc_` + id + `","name":"lookup","namespace":"mcp__tools","type":"function_call"},"output_index":1,"sequence_number":4,"type":"response.output_item.added"}`,
			``,
			`event: response.output_item.done`,
			`data: {"item":{"arguments":"{\"query\":\"test\"}","call_id":"call_1","id":"fc_` + id + `","name":"lookup","namespace":"mcp__tools","type":"function_call"},"output_index":1,"sequence_number":5,"type":"response.output_item.done"}`,
			``,
			`event: response.completed`,
			`data: {"response":{"id":"resp_` + id + `","model":"gpt-4.1","object":"response","output":[{"content":[{"annotations":[],"text":"Checking now.","type":"output_text"}],"id":"msg_` + id + `","role":"assistant","type":"message"},{"arguments":"{\"query\":\"test\"}","call_id":"call_1","id":"fc_` + id + `","name":"lookup","namespace":"mcp__tools","type":"function_call"}],"status":"completed","usage":{"input_tokens":120,"output_tokens":45,"total_tokens":165}},"sequence_number":6,"type":"response.completed"}`,
			``,
			``,
		}, "\n")
		require.Equal(t, want, sse)
	})
}

// Verify both built-in codecs load all fingerprints from versioned fixture data.
func TestBuiltinCodecsVerifyFromFixtures(t *testing.T) {
	t.Run("claude_fixture_driven_verification", func(t *testing.T) {
		envText := "OS Version: Linux 6.12.0-test\nEnv: fixture"
		envHash := fingerprint("OS Version: Linux KERNEL\nEnv: fixture")
		reminder := "<system-reminder>\nModel fixture reminder.\n</system-reminder>"
		fix := Fixture{
			Profile:           "claude-custom",
			Version:           "2.9.0",
			Codec:             "claude",
			BillingPattern:    `^x-anthropic-billing-header: cc_version=2\.9\.0\.[a-zA-Z0-9]+; cc_entrypoint=sdk-cli;$`,
			SDKIdentity:       "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
			KernelPattern:     `OS Version: Linux [A-Za-z0-9._+-]+`,
			KernelReplacement: "OS Version: Linux KERNEL",
			EnvironmentHash:   envHash,
			CounterPattern:    `^<system-reminder>\n<total_tokens>[0-9]+ tokens left</total_tokens>\n</system-reminder>$`,
			DatePattern:       `^<system-reminder>\nToday's date is [0-9]{4}-[0-9]{2}-[0-9]{2}\.\n</system-reminder>\n$`,
			Models: map[string]ModelFixture{
				"claude-test-1": {Reminder: reminder},
			},
		}
		p := Policy{
			ID:           "claude-custom",
			Version:      "2.9.0",
			Codec:        "claude",
			SHA256:       strings.Repeat("1", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("1", 64)},
			Executable:   "/opt/claude",
			Path:         "/v1/messages",
			Query:        "beta=true",
			Credential:   "X-Api-Key",
			Value:        "placeholder",
			Prefix:       "mcp__tools__",
		}
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(p))
		require.NoError(t, reg.RegisterFixture(fix))
		cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 10 * time.Second, Grace: time.Second}
		prof, err := reg.Profile("claude-custom", runcForTest, "claude-test-1", cfg)
		require.NoError(t, err)

		conv := Conversation{
			Input: Input{
				Instructions: "Do research.",
				Parts:        []string{"Hello"},
				Model:        "claude-test-1",
				MaxTokens:    8192,
				MaxTurns:     2,
				Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
			},
		}
		tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
		body := claudeTurn1Body(t, "claude-test-1", envText, reminder, "x-anthropic-billing-header: cc_version=2.9.0.abc123; cc_entrypoint=sdk-cli;", "Do research.", []string{"Hello"}, tools)
		require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", body, conv))

		// Wrong billing version fails instructions check.
		badBilling := claudeTurn1Body(t, "claude-test-1", envText, reminder, "x-anthropic-billing-header: cc_version=2.8.0.abc123; cc_entrypoint=sdk-cli;", "Do research.", []string{"Hello"}, tools)
		var fault *RequestFault
		require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", badBilling, conv), &fault)
		require.Equal(t, "instructions", fault.Category)
	})

	t.Run("codex_fixture_driven_verification", func(t *testing.T) {
		skills := "skills-fixture"
		perms := "permissions-fixture"
		env := "Today is 2026-12-20 in container."
		fix := Fixture{
			Profile:         "codex-custom",
			Version:         "0.200.0",
			Codec:           "codex",
			WireModel:       "gpt-4.1",
			SkillsHash:      fingerprint(skills),
			PermissionsHash: fingerprint(perms),
			EnvironmentHash: fingerprint("Today is DATE in container."),
			DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
			DateReplacement: "DATE",
			WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
			Namespace:       "mcp__tools",
		}
		p := Policy{
			ID:           "codex-custom",
			Version:      "0.200.0",
			Codec:        "codex",
			SHA256:       strings.Repeat("2", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("2", 64)},
			Executable:   "/opt/codex",
			Path:         "/v1/responses",
			Credential:   "Authorization",
			Value:        "Bearer placeholder",
			Discard:      []string{"request_user_input"},
		}
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(p))
		require.NoError(t, reg.RegisterFixture(fix))
		cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 10 * time.Second, Grace: time.Second}
		prof, err := reg.Profile("codex-custom", runcForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)

		conv := Conversation{
			Input: Input{
				Instructions: "Do research.",
				Parts:        []string{"Hello"},
				Model:        "claude-sonnet-4-6",
				MaxTokens:    8192,
				MaxTurns:     2,
				Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
			},
		}
		tools := []record{
			{
				"type": "namespace",
				"name": "mcp__tools",
				"tools": []record{
					{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
				},
			},
			{"type": "function", "name": "request_user_input", "description": "discarded", "parameters": record{"type": "object"}},
		}
		body := codexTurn1Body(t, "gpt-4.1", "Do research.", skills, perms, env, "Hello", tools)
		require.NoError(t, prof.Codec.Verify("/v1/responses", "none", body, conv))

		// Tampered permissions fail permissions check.
		badPerms := codexTurn1Body(t, "gpt-4.1", "Do research.", skills, "tampered", env, "Hello", tools)
		var fault *RequestFault
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", badPerms, conv), &fault)
		require.Equal(t, "permissions", fault.Category)

		// Tool-result output entries reject unexpected fields on both wall-time and result items.
		convWithHistory := conv
		convWithHistory.History = []Exchange{{
			Answer: Answer{Call: &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)}},
			Result: ToolResult{Text: "ok"},
		}}
		makeTurn2 := func(out ...record) raw {
			b, e := json.Marshal(record{
				"model":        "gpt-4.1",
				"instructions": "Do research.",
				"store":        false,
				"stream":       true,
				"tools":        tools,
				"input": []record{
					{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
					{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
					{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Hello\n"}}},
					{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"q":"test"}`},
					{"type": "function_call_output", "call_id": "call_1", "output": out},
				},
			})
			require.NoError(t, e)
			return b
		}
		goodOut0 := record{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:"}
		goodOut1 := record{"type": "input_text", "text": "ok"}
		require.NoError(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(goodOut0, goodOut1), convWithHistory))

		// Codex sends only the wall time for an empty result, and only for that.
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(goodOut0), convWithHistory), &fault)
		require.Equal(t, "result text", fault.Category)
		emptyResult := convWithHistory
		emptyResult.History = []Exchange{{Answer: convWithHistory.History[0].Answer}}
		require.NoError(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(goodOut0), emptyResult))
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(goodOut0, goodOut1), emptyResult), &fault)
		require.Equal(t, "result text", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(), emptyResult), &fault)
		require.Equal(t, "result text", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(record{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:", "extra": 1}, goodOut1), convWithHistory), &fault)
		require.Equal(t, "result text", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(goodOut0, record{"type": "input_text", "text": "ok", "extra": 1}), convWithHistory), &fault)
		require.Equal(t, "result text", fault.Category)
	})
}

func TestBuiltinCodecsRejectMalformedHistoryWithoutPanicking(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 10 * time.Second, Grace: time.Second}
	reg := NewRegistry()

	malformedHistories := []struct {
		name    string
		history []Exchange
	}{
		{"nil_call_no_text", []Exchange{{Answer: Answer{}, Result: ToolResult{Text: "ok"}}}},
		{"nil_call_with_text", []Exchange{{Answer: Answer{Text: "no call"}, Result: ToolResult{Text: "ok"}}}},
		{"empty_call_id", []Exchange{{Answer: Answer{Call: &Call{ID: "", Name: "lookup", Arguments: raw(`{"q":"test"}`)}}, Result: ToolResult{Text: "ok"}}}},
		{"empty_call_name", []Exchange{{Answer: Answer{Call: &Call{ID: "call_1", Name: "", Arguments: raw(`{"q":"test"}`)}}, Result: ToolResult{Text: "ok"}}}},
		{"non_object_arguments", []Exchange{{Answer: Answer{Call: &Call{ID: "call_1", Name: "lookup", Arguments: raw(`null`)}}, Result: ToolResult{Text: "ok"}}}},
	}

	t.Run("claude", func(t *testing.T) {
		p := Policy{
			ID:           "claude-malformed",
			Version:      "2.9.0",
			Codec:        "claude",
			SHA256:       strings.Repeat("1", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("1", 64)},
			Executable:   "/opt/claude",
			Path:         "/v1/messages",
			Query:        "beta=true",
			Credential:   "X-Api-Key",
			Value:        "placeholder",
			Prefix:       "mcp__tools__",
		}
		envText := "OS Version: Linux 6.12.0-test\nEnv: fixture"
		reminder := "<system-reminder>\nModel fixture reminder.\n</system-reminder>"
		fix := Fixture{
			Profile:           p.ID,
			Version:           p.Version,
			Codec:             "claude",
			BillingPattern:    `^x-anthropic-billing-header: cc_version=2\.9\.0\.[a-zA-Z0-9]+; cc_entrypoint=sdk-cli;$`,
			SDKIdentity:       "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
			KernelPattern:     `OS Version: Linux [A-Za-z0-9._+-]+`,
			KernelReplacement: "OS Version: Linux KERNEL",
			EnvironmentHash:   fingerprint("OS Version: Linux KERNEL\nEnv: fixture"),
			CounterPattern:    `^<system-reminder>\n<total_tokens>[0-9]+ tokens left</total_tokens>\n</system-reminder>$`,
			DatePattern:       `^<system-reminder>\nToday's date is [0-9]{4}-[0-9]{2}-[0-9]{2}\.\n</system-reminder>\n$`,
			Models:            map[string]ModelFixture{"claude-test-1": {Reminder: reminder}},
		}
		require.NoError(t, reg.RegisterPolicy(p))
		require.NoError(t, reg.RegisterFixture(fix))
		prof, err := reg.Profile(p.ID, runcForTest, "claude-test-1", cfg)
		require.NoError(t, err)

		tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
		body, err := json.Marshal(record{
			"model":      "claude-test-1",
			"max_tokens": 8192,
			"stream":     true,
			"thinking":   record{"type": "disabled"},
			"system": []record{
				{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.9.0.abc123; cc_entrypoint=sdk-cli;"},
				{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
				{"type": "text", "text": "Do research."},
			},
			"tools": tools,
			"messages": []record{
				{"role": "user", "content": []record{
					{"type": "text", "text": envText},
					{"type": "text", "text": reminder},
					{"type": "text", "text": "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"},
					{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
					{"type": "text", "text": "Hello"},
				}},
				{"role": "assistant", "content": []record{{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"q": "test"}}}},
				{"role": "user", "content": []record{{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
					{"type": "text", "text": "ok\n"},
					{"type": "text", "text": "<system-reminder>\n<total_tokens>180000 tokens left</total_tokens>\n</system-reminder>"},
				}}}},
			},
		})
		require.NoError(t, err)

		for _, tc := range malformedHistories {
			t.Run(tc.name, func(t *testing.T) {
				conv := Conversation{
					Input: Input{
						Instructions: "Do research.",
						Parts:        []string{"Hello"},
						Model:        "claude-test-1",
						MaxTokens:    8192,
						MaxTurns:     2,
						Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
					},
					History: tc.history,
				}
				require.NotPanics(t, func() {
					err := prof.Codec.Verify("/v1/messages", "beta", body, conv)
					require.ErrorIs(t, err, ErrInput)
				})
			})
		}
	})

	t.Run("codex", func(t *testing.T) {
		p := Policy{
			ID:           "codex-malformed",
			Version:      "0.200.0",
			Codec:        "codex",
			SHA256:       strings.Repeat("2", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("2", 64)},
			Executable:   "/opt/codex",
			Path:         "/v1/responses",
			Credential:   "Authorization",
			Value:        "Bearer placeholder",
		}
		skills, perms, env := "skills-fixture", "permissions-fixture", "Today is 2026-12-20."
		fix := Fixture{
			Profile:         p.ID,
			Version:         p.Version,
			Codec:           "codex",
			WireModel:       "gpt-4.1",
			SkillsHash:      fingerprint(skills),
			PermissionsHash: fingerprint(perms),
			EnvironmentHash: fingerprint("Today is DATE."),
			DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
			DateReplacement: "DATE",
			WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
			Namespace:       "mcp__tools",
		}
		require.NoError(t, reg.RegisterPolicy(p))
		require.NoError(t, reg.RegisterFixture(fix))
		prof, err := reg.Profile(p.ID, runcForTest, "gpt-4.1", cfg)
		require.NoError(t, err)

		tools := []record{{
			"type": "namespace",
			"name": "mcp__tools",
			"tools": []record{
				{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
			},
		}}
		body, err := json.Marshal(record{
			"model":        "gpt-4.1",
			"instructions": "Do research.",
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input": []record{
				{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Hello\n"}}},
				{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"q":"test"}`},
				{"type": "function_call_output", "call_id": "call_1", "output": []record{
					{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:"},
					{"type": "input_text", "text": "ok"},
				}},
			},
		})
		require.NoError(t, err)

		for _, tc := range malformedHistories {
			t.Run(tc.name, func(t *testing.T) {
				conv := Conversation{
					Input: Input{
						Instructions: "Do research.",
						Parts:        []string{"Hello"},
						Model:        "gpt-4.1",
						MaxTokens:    8192,
						MaxTurns:     2,
						Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
					},
					History: tc.history,
				}
				require.NotPanics(t, func() {
					err := prof.Codec.Verify("/v1/responses", "none", body, conv)
					require.ErrorIs(t, err, ErrInput)
				})
			})
		}
	})
}
