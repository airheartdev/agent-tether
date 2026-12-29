package agenttether

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// B5: Thinking stays off by default; opting in carries and verifies thinking blocks
// and passes provider signatures through untouched.
func TestThinkingOffByDefault(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	// Default Builtin profile rejects Input.Thinking.Enabled.
	prof, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	v := prof.Codec.(inputValidator)
	in := Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    4096,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true, BudgetTokens: 1024},
	}
	require.ErrorIs(t, v.ValidateInput(in), ErrInput)

	// Input without Thinking enabled rejects a model Answer carrying ThinkingBlock.
	inOff := sample()
	loop, err := newLoop(inOff, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{
			Thinking: []ThinkingBlock{{Text: "secret reasoning", Signature: "sig_123"}},
			Text:     "done",
		}, CallbackError{}
	}, noTool, syntheticCodec{})
	require.NoError(t, err)
	_, err = loop.inferWithHook(t.Context(), "inference", "none", raw(`{"valid":true}`), nil)
	require.ErrorIs(t, err, ErrResponse)

	// Invalid ThinkingConfig (budget set while disabled, or budget > max_tokens).
	bad1 := sample()
	bad1.Thinking = &ThinkingConfig{Enabled: false, BudgetTokens: 512}
	require.ErrorIs(t, bad1.Validate(), ErrInput)
	bad2 := sample()
	bad2.MaxTokens = 512
	bad2.Thinking = &ThinkingConfig{Enabled: true, BudgetTokens: 1024}
	require.ErrorIs(t, bad2.Validate(), ErrInput)
}

func TestThinkingClaudeRoundTripAndSignatureIntegrity(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	envText := "OS Version: Linux 6.12.0\nEnv: think"
	envHash := fingerprint("OS Version: Linux KERNEL\nEnv: think")
	reminder := "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"
	billing := "x-anthropic-billing-header: cc_version=2.9.0.beef; cc_entrypoint=sdk-cli;"

	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "claude-thinking",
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
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:           "claude-thinking",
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
			"claude-sonnet-4-6": {Reminder: reminder},
		},
	}))

	prof, err := reg.ProfileWithOptions("claude-thinking", runcForTest, "claude-sonnet-4-6", cfg, WithThinking())
	require.NoError(t, err)
	wc := prof.Codec.(*wireCodec)
	wc.idGen = func() string { return "11111111111111111111111111111111" }

	in := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    8192,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true, BudgetTokens: 2048},
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	require.NoError(t, wc.ValidateInput(in))

	sig := "ErUBCkYIBBgCIkBsignature+verbatim/=="
	redactedBlob := "opaque-encrypted-redacted-bytes=="
	thinkingBlocks := []ThinkingBlock{
		{Text: "Step 1: call lookup.", Signature: sig},
		{Redacted: true, Data: redactedBlob},
	}

	var seenTurns []Conversation
	loop, err := newLoop(in, func(_ context.Context, c Conversation) (Answer, CallbackError) {
		seenTurns = append(seenTurns, c)
		if len(c.History) == 0 {
			return Answer{
				Thinking: thinkingBlocks,
				Text:     "Calling lookup.",
				Call:     &Call{ID: "toolu_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
			}, CallbackError{}
		}
		return Answer{
			Thinking: []ThinkingBlock{{Text: "Step 2: summarize.", Signature: "sig_final"}},
			Text:     "done",
		}, CallbackError{}
	}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
		return ToolResult{Text: "lookup-result"}, CallbackError{}
	}, prof.Codec)
	require.NoError(t, err)

	tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
	userContent := []record{
		{"type": "text", "text": envText},
		{"type": "text", "text": reminder},
		{"type": "text", "text": "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"},
		{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
		{"type": "text", "text": "Research"},
	}
	sysBlocks := []record{
		{"type": "text", "text": billing},
		{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
		{"type": "text", "text": "Do research."},
	}

	// Turn 1 request with thinking enabled within budget.
	turn1Body, err := json.Marshal(record{
		"model":      "claude-sonnet-4-6",
		"max_tokens": 8192,
		"stream":     true,
		"thinking":   record{"type": "enabled", "budget_tokens": 2048},
		"system":     sysBlocks,
		"tools":      tools,
		"messages":   []record{{"role": "user", "content": userContent}},
	})
	require.NoError(t, err)

	wire1, err := loop.inferWithHook(t.Context(), "/v1/messages", "beta", turn1Body, nil)
	require.NoError(t, err)
	var sse1 string
	require.NoError(t, json.Unmarshal(wire1, &sse1))
	require.Contains(t, sse1, `"thinking":"Step 1: call lookup.","type":"thinking_delta"`)
	require.Contains(t, sse1, `"signature":"`+sig+`","type":"signature_delta"`)
	require.Contains(t, sse1, `"data":"`+redactedBlob+`","type":"redacted_thinking"`)

	// Invoke tool.
	_, err = loop.invokeWithHook(t.Context(), "lookup", raw(`{"q":"test"}`), nil)
	require.NoError(t, err)

	// Turn 2 replays exact thinking blocks + untouched signature + redacted blob.
	makeTurn2 := func(replayedThinking []record) raw {
		assistantContent := append(replayedThinking,
			record{"type": "text", "text": "Calling lookup."},
			record{"type": "tool_use", "id": "toolu_1", "name": "mcp__tools__lookup", "input": record{"q": "test"}},
		)
		b, e := json.Marshal(record{
			"model":      "claude-sonnet-4-6",
			"max_tokens": 8192,
			"stream":     true,
			"thinking":   record{"type": "enabled", "budget_tokens": 2048},
			"system":     sysBlocks,
			"tools":      tools,
			"messages": []record{
				{"role": "user", "content": userContent},
				{"role": "assistant", "content": assistantContent},
				{"role": "user", "content": []record{{
					"type":        "tool_result",
					"tool_use_id": "toolu_1",
					"content": []record{
						{"type": "text", "text": "lookup-result\n"},
						{"type": "text", "text": "<system-reminder>\n<total_tokens>180000 tokens left</total_tokens>\n</system-reminder>"},
					},
				}}},
			},
		})
		require.NoError(t, e)
		return b
	}

	// Tampered signature must be rejected.
	tamperedSig := makeTurn2([]record{
		{"type": "thinking", "thinking": "Step 1: call lookup.", "signature": "TAMPERED"},
		{"type": "redacted_thinking", "data": redactedBlob},
	})
	var fault *RequestFault
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", tamperedSig, loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Tampered redacted_thinking data must be rejected.
	tamperedRedacted := makeTurn2([]record{
		{"type": "thinking", "thinking": "Step 1: call lookup.", "signature": sig},
		{"type": "redacted_thinking", "data": "TAMPERED"},
	})
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", tamperedRedacted, loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Exceeding thinking budget must be rejected.
	overBudget, err := json.Marshal(record{
		"model":      "claude-sonnet-4-6",
		"max_tokens": 8192,
		"stream":     true,
		"thinking":   record{"type": "enabled", "budget_tokens": 4096},
		"system":     sysBlocks,
		"tools":      tools,
		"messages":   []record{{"role": "user", "content": userContent}},
	})
	require.NoError(t, err)
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", overBudget, Conversation{Input: in}), &fault)
	require.Equal(t, "settings", fault.Category)

	// Valid turn 2 passes and carries thinking blocks in Conversation.History.
	validTurn2 := makeTurn2([]record{
		{"type": "thinking", "thinking": "Step 1: call lookup.", "signature": sig},
		{"type": "redacted_thinking", "data": redactedBlob},
	})
	_, err = loop.inferWithHook(t.Context(), "/v1/messages", "beta", validTurn2, nil)
	require.NoError(t, err)
	require.Equal(t, "done", loop.final.Text)
	require.Len(t, seenTurns, 2)
	require.Equal(t, thinkingBlocks, seenTurns[1].History[0].Answer.Thinking)
}

func TestThinkingClaudeDefaultBudgetAndRequestLimit(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	envText := "OS Version: Linux 6.12.0\nEnv: budget"
	envHash := fingerprint("OS Version: Linux KERNEL\nEnv: budget")
	reminder := "<system-reminder>\nModel budget reminder.\n</system-reminder>"
	billing := "x-anthropic-billing-header: cc_version=2.9.0.beef; cc_entrypoint=sdk-cli;"

	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "claude-budget",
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
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:           "claude-budget",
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
			"claude-sonnet-4-6": {Reminder: reminder},
		},
	}))

	prof, err := reg.ProfileWithOptions("claude-budget", runcForTest, "claude-sonnet-4-6", cfg, WithThinking())
	require.NoError(t, err)

	tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
	userContent := []record{
		{"type": "text", "text": envText},
		{"type": "text", "text": reminder},
		{"type": "text", "text": "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"},
		{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
		{"type": "text", "text": "Research"},
	}
	sysBlocks := []record{
		{"type": "text", "text": billing},
		{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
		{"type": "text", "text": "Do research."},
	}
	makeReqWith := func(reqMaxTokens int, thinking, extra record) raw {
		req := record{
			"model":      "claude-sonnet-4-6",
			"max_tokens": reqMaxTokens,
			"stream":     true,
			"thinking":   thinking,
			"system":     sysBlocks,
			"tools":      tools,
			"messages":   []record{{"role": "user", "content": userContent}},
		}
		for k, v := range extra {
			req[k] = v
		}
		b, e := json.Marshal(req)
		require.NoError(t, e)
		return b
	}
	makeReq := func(reqMaxTokens int, thinking record) raw {
		return makeReqWith(reqMaxTokens, thinking, nil)
	}

	// Default budget (BudgetTokens == 0) is capped at 1024 even when MaxTokens is 8192.
	inDefault := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    8192,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true},
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(8192, record{"type": "enabled", "budget_tokens": 1024}), Conversation{Input: inDefault}))

	var fault *RequestFault
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(8192, record{"type": "enabled", "budget_tokens": 1025}), Conversation{Input: inDefault}), &fault)
	require.Equal(t, "settings", fault.Category)

	// Unbounded adaptive thinking must not bypass the default 1024 budget.
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(8192, record{"type": "adaptive"}), Conversation{Input: inDefault}), &fault)
	require.Equal(t, "settings", fault.Category)

	// The request the pinned CLI sends with thinking on, and nothing beside it.
	cliThinking := record{"type": "enabled", "budget_tokens": 1024, "display": "updates"}
	keepAll := record{"context_management": record{"edits": []record{{"type": "clear_thinking_20251015", "keep": "all"}}}}
	require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", makeReqWith(8192, cliThinking, keepAll), Conversation{Input: inDefault}))
	inOff := inDefault
	inOff.Thinking = nil
	for name, tc := range map[string]struct {
		in       Input
		thinking record
		extra    record
	}{
		"adaptive as the CLI sends it": {inDefault, record{"type": "adaptive", "display": "updates"}, keepAll},
		"another display":              {inDefault, record{"type": "enabled", "budget_tokens": 1024, "display": "omitted"}, keepAll},
		"dropped thinking":             {inDefault, cliThinking, record{"context_management": record{"edits": []record{{"type": "clear_thinking_20251015", "keep": record{"type": "thinking_turns", "value": 1}}}}}},
		"dropped tool results":         {inDefault, cliThinking, record{"context_management": record{"edits": []record{{"type": "clear_tool_uses_20250919"}}}}},
		"context edit, thinking off":   {inOff, record{"type": "disabled"}, keepAll},
	} {
		require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", makeReqWith(8192, tc.thinking, tc.extra), Conversation{Input: tc.in}), &fault, name)
		require.Equal(t, "settings", fault.Category, name)
	}
	require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(8192, record{"type": "disabled"}), Conversation{Input: inOff}))

	// Default budget is further bounded by smaller MaxTokens.
	inSmall := inDefault
	inSmall.MaxTokens = 512
	require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(512, record{"type": "enabled", "budget_tokens": 512}), Conversation{Input: inSmall}))
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(512, record{"type": "enabled", "budget_tokens": 513}), Conversation{Input: inSmall}), &fault)
	require.Equal(t, "settings", fault.Category)

	// Explicit budget is bounded by the actual request's max_tokens when lower than Input.MaxTokens.
	inExplicit := inDefault
	inExplicit.Thinking = &ThinkingConfig{Enabled: true, BudgetTokens: 2048}
	require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(1024, record{"type": "enabled", "budget_tokens": 1024}), Conversation{Input: inExplicit}))
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(1024, record{"type": "enabled", "budget_tokens": 1025}), Conversation{Input: inExplicit}), &fault)
	require.Equal(t, "settings", fault.Category)
	require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta", makeReq(1024, record{"type": "enabled", "budget_tokens": 2048}), Conversation{Input: inExplicit}), &fault)
	require.Equal(t, "settings", fault.Category)
}

func TestThinkingCodexRoundTripAndEncryptedContent(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	skills := "skills-think"
	perms := "perms-think"
	env := "Today is 2026-12-20."
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "codex-thinking",
		Version:      "0.200.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("2", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("2", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:         "codex-thinking",
		Version:         "0.200.0",
		Codec:           "codex",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(perms),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
	}))

	prof, err := reg.ProfileWithOptions("codex-thinking", runcForTest, "", cfg, WithThinking())
	require.NoError(t, err)

	in := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "gpt-4.1",
		MaxTokens:    8192,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true},
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	encBlob := "encrypted-reasoning-blob-verbatim=="
	tb := ThinkingBlock{ID: "rs_1", Text: "Planning lookup.", Signature: encBlob}

	loop, err := newLoop(in, func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{
				Thinking: []ThinkingBlock{tb},
				Call:     &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
			}, CallbackError{}
		}
		return Answer{Text: "done"}, CallbackError{}
	}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
		return ToolResult{Text: "lookup-result"}, CallbackError{}
	}, prof.Codec)
	require.NoError(t, err)

	tools := []record{
		{
			"type": "namespace",
			"name": "mcp__tools",
			"tools": []record{
				{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
			},
		},
	}
	body1 := codexTurn1Body(t, "gpt-4.1", "Do research.", skills, perms, env, "Research", tools)
	wire1, err := loop.inferWithHook(t.Context(), "/v1/responses", "none", body1, nil)
	require.NoError(t, err)
	var sse1 string
	require.NoError(t, json.Unmarshal(wire1, &sse1))
	require.Contains(t, sse1, `"type":"reasoning"`)
	require.Contains(t, sse1, `"encrypted_content":"`+encBlob+`"`)
	require.Contains(t, sse1, `"text":"Planning lookup."`)

	_, err = loop.invokeWithHook(t.Context(), "lookup", raw(`{"q":"test"}`), nil)
	require.NoError(t, err)

	makeTurn2 := func(reasoningItem record) raw {
		b, e := json.Marshal(record{
			"model":        "gpt-4.1",
			"instructions": "Do research.",
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input": []record{
				{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Research\n"}}},
				reasoningItem,
				{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"q":"test"}`},
				{"type": "function_call_output", "call_id": "call_1", "output": []record{
					{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:"},
					{"type": "input_text", "text": "lookup-result"},
				}},
			},
		})
		require.NoError(t, e)
		return b
	}

	// Tampered encrypted_content fails verification.
	badBody2 := makeTurn2(record{
		"type":              "reasoning",
		"id":                "rs_1",
		"summary":           []record{{"type": "summary_text", "text": "Planning lookup."}},
		"encrypted_content": "TAMPERED",
	})
	var fault *RequestFault
	require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", badBody2, loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Valid replay passes.
	goodBody2 := makeTurn2(record{
		"type":              "reasoning",
		"id":                "rs_1",
		"summary":           []record{{"type": "summary_text", "text": "Planning lookup."}},
		"encrypted_content": encBlob,
	})
	_, err = loop.inferWithHook(t.Context(), "/v1/responses", "none", goodBody2, nil)
	require.NoError(t, err)
	require.Equal(t, "done", loop.final.Text)
}

func TestThinkingCodexRejectsUnexpectedContentAndArbitraryIDs(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	skills := "skills-g2"
	perms := "perms-g2"
	env := "Today is 2026-12-20."
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "codex-g2",
		Version:      "0.200.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("4", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("4", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:         "codex-g2",
		Version:         "0.200.0",
		Codec:           "codex",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(perms),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
	}))

	prof, err := reg.ProfileWithOptions("codex-g2", runcForTest, "", cfg, WithThinking())
	require.NoError(t, err)
	wc := prof.Codec.(*wireCodec)
	wc.idGen = func() string { return "22222222222222222222222222222222" }

	in := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "gpt-5",
		MaxTokens:    8192,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true},
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	encBlob := "encrypted-reasoning-g2=="
	redactedBlob := "redacted-reasoning-g2=="
	// Host omits ID on both thinking blocks.
	wantThinking := []ThinkingBlock{
		{Text: "Step 1.", Signature: encBlob},
		{Redacted: true, Data: redactedBlob},
	}

	var seenTurns []Conversation
	loop, err := newLoop(in, func(_ context.Context, c Conversation) (Answer, CallbackError) {
		seenTurns = append(seenTurns, c)
		if len(c.History) == 0 {
			return Answer{
				Thinking: wantThinking,
				Call:     &Call{ID: "call_g2_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
			}, CallbackError{}
		}
		return Answer{Text: "done"}, CallbackError{}
	}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
		return ToolResult{Text: "lookup-result"}, CallbackError{}
	}, prof.Codec)
	require.NoError(t, err)

	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{
			{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
		},
	}}
	body1 := codexTurn1Body(t, "gpt-5", "Do research.", skills, perms, env, "Research", tools)
	wire1, err := loop.inferWithHook(t.Context(), "/v1/responses", "none", body1, nil)
	require.NoError(t, err)
	var sse1 string
	require.NoError(t, json.Unmarshal(wire1, &sse1))
	require.Contains(t, sse1, `"id":"rs_22222222222222222222222222222222_0"`)
	require.Contains(t, sse1, `"id":"rs_22222222222222222222222222222222_1"`)

	_, err = loop.invokeWithHook(t.Context(), "lookup", raw(`{"q":"test"}`), nil)
	require.NoError(t, err)

	makeTurn2 := func(reasoningItems ...record) raw {
		input := []record{
			{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
			{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
			{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Research\n"}}},
		}
		input = append(input, reasoningItems...)
		input = append(input,
			record{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_g2_1", "arguments": `{"q":"test"}`},
			record{"type": "function_call_output", "call_id": "call_g2_1", "output": []record{
				{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:"},
				{"type": "input_text", "text": "lookup-result"},
			}},
		)
		b, e := json.Marshal(record{
			"model":        "gpt-5",
			"instructions": "Do research.",
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input":        input,
		})
		require.NoError(t, e)
		return b
	}

	genID0 := "rs_22222222222222222222222222222222_0"
	genID1 := "rs_22222222222222222222222222222222_1"
	validItem0 := record{
		"type":              "reasoning",
		"id":                genID0,
		"summary":           []record{{"type": "summary_text", "text": "Step 1."}},
		"encrypted_content": encBlob,
	}
	validItem1 := record{
		"type":              "reasoning",
		"id":                genID1,
		"summary":           []any{},
		"encrypted_content": redactedBlob,
	}

	var fault *RequestFault

	// Unexpected reasoning content must be rejected (non-empty and empty).
	withInjectedContent := record{
		"type":              "reasoning",
		"id":                genID0,
		"summary":           []record{{"type": "summary_text", "text": "Step 1."}},
		"content":           []record{{"type": "reasoning_text", "text": "injected"}},
		"encrypted_content": encBlob,
	}
	require.ErrorAs(t, loop.codec.Verify("/v1/responses", "none", makeTurn2(withInjectedContent, validItem1), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	withEmptyContent := record{
		"type":              "reasoning",
		"id":                genID0,
		"summary":           []record{{"type": "summary_text", "text": "Step 1."}},
		"content":           []any{},
		"encrypted_content": encBlob,
	}
	require.ErrorAs(t, loop.codec.Verify("/v1/responses", "none", makeTurn2(withEmptyContent, validItem1), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Arbitrary ID when host omitted ID must be rejected.
	withArbitraryID := record{
		"type":              "reasoning",
		"id":                "rs_arbitrary_attacker_id",
		"summary":           []record{{"type": "summary_text", "text": "Step 1."}},
		"encrypted_content": encBlob,
	}
	require.ErrorAs(t, loop.codec.Verify("/v1/responses", "none", makeTurn2(withArbitraryID, validItem1), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Omitted ID must be rejected.
	withMissingID := record{
		"type":              "reasoning",
		"summary":           []record{{"type": "summary_text", "text": "Step 1."}},
		"encrypted_content": encBlob,
	}
	require.ErrorAs(t, loop.codec.Verify("/v1/responses", "none", makeTurn2(withMissingID, validItem1), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Arbitrary ID on redacted block with omitted host ID must be rejected.
	withBadRedactedID := record{
		"type":              "reasoning",
		"id":                "rs_wrong_redacted",
		"summary":           []any{},
		"encrypted_content": redactedBlob,
	}
	require.ErrorAs(t, loop.codec.Verify("/v1/responses", "none", makeTurn2(validItem0, withBadRedactedID), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// The shared Profile codec and any fresh codec that did not encode this attempt must reject generated IDs.
	require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(validItem0, validItem1), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)
	freshProf, err := reg.ProfileWithOptions("codex-g2", runcForTest, "", cfg, WithThinking())
	require.NoError(t, err)
	require.ErrorAs(t, freshProf.Codec.Verify("/v1/responses", "none", makeTurn2(validItem0, validItem1), loop.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Exact replay of retained generated IDs passes, and host conversation keeps omitted IDs (HOST-1).
	_, err = loop.inferWithHook(t.Context(), "/v1/responses", "none", makeTurn2(validItem0, validItem1), nil)
	require.NoError(t, err)
	require.Equal(t, "done", loop.final.Text)
	require.Len(t, seenTurns, 2)
	require.Equal(t, wantThinking, seenTurns[1].History[0].Answer.Thinking)
}

func TestThinkingCodexReasoningSettingsEnforcement(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	skills := "skills-reasoning"
	perms := "perms-reasoning"
	env := "Today is 2026-12-20."
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "codex-reasoning",
		Version:      "0.200.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("5", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("5", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:         "codex-reasoning",
		Version:         "0.200.0",
		Codec:           "codex",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(perms),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
	}))

	offProf, err := reg.Profile("codex-reasoning", runcForTest, "", cfg)
	require.NoError(t, err)
	onProf, err := reg.ProfileWithOptions("codex-reasoning", runcForTest, "", cfg, WithThinking())
	require.NoError(t, err)

	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{
			{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
		},
	}}
	makeReq := func(reasoning any, includeReasoning bool) raw {
		payload := record{
			"model":        "gpt-5",
			"instructions": "Do research.",
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input": []record{
				{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Research\n"}}},
			},
		}
		if includeReasoning {
			payload["reasoning"] = reasoning
		}
		b, e := json.Marshal(payload)
		require.NoError(t, e)
		return b
	}

	inDisabled := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "gpt-5",
		MaxTokens:    8192,
		MaxTurns:     2,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}

	// Thinking disabled allows omitted, null, or explicit effort="none" (with absent/null/none summary).
	require.NoError(t, offProf.Codec.Verify("/v1/responses", "none", makeReq(nil, false), Conversation{Input: inDisabled}))
	require.NoError(t, offProf.Codec.Verify("/v1/responses", "none", makeReq(nil, true), Conversation{Input: inDisabled}))
	require.NoError(t, offProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "none"}, true), Conversation{Input: inDisabled}))
	require.NoError(t, offProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "none", "summary": "none"}, true), Conversation{Input: inDisabled}))

	// Thinking disabled rejects any active effort, summary, empty object, or extra keys.
	var fault *RequestFault
	for _, bad := range []any{
		record{"effort": "minimal"},
		record{"effort": "low"},
		record{"effort": "high", "summary": "detailed"},
		record{"effort": "none", "summary": "auto"},
		record{},
		record{"effort": "none", "extra": true},
		"high",
	} {
		require.ErrorAs(t, offProf.Codec.Verify("/v1/responses", "none", makeReq(bad, true), Conversation{Input: inDisabled}), &fault)
		require.Equal(t, "settings", fault.Category)
	}

	// Profile without WithThinking() rejects thinking-enabled requests even when Verify is called directly.
	inDefault := inDisabled
	inDefault.Thinking = &ThinkingConfig{Enabled: true}
	require.ErrorAs(t, offProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "low"}, true), Conversation{Input: inDefault}), &fault)
	require.Equal(t, "settings", fault.Category)

	// Opted-in profile with default budget (1024 -> low ceiling) allows none/minimal/low and rejects medium/high/xhigh.
	require.NoError(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(nil, false), Conversation{Input: inDefault}))
	require.NoError(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "none"}, true), Conversation{Input: inDefault}))
	require.NoError(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "minimal"}, true), Conversation{Input: inDefault}))
	require.NoError(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "low", "summary": "auto"}, true), Conversation{Input: inDefault}))
	for _, bad := range []any{
		record{"effort": "medium"},
		record{"effort": "high"},
		record{"effort": "xhigh"},
		record{"summary": "auto"},
		record{"effort": "low", "summary": "bogus"},
		record{"effort": "none", "summary": "auto"},
		record{"effort": "low", "extra": 1},
	} {
		require.ErrorAs(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(bad, true), Conversation{Input: inDefault}), &fault)
		require.Equal(t, "settings", fault.Category)
	}

	// BudgetTokens 2048 raises ceiling to medium; high remains rejected.
	inMedium := inDisabled
	inMedium.Thinking = &ThinkingConfig{Enabled: true, BudgetTokens: 2048}
	require.NoError(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "medium", "summary": "concise"}, true), Conversation{Input: inMedium}))
	require.ErrorAs(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "high"}, true), Conversation{Input: inMedium}), &fault)
	require.Equal(t, "settings", fault.Category)

	// BudgetTokens 8192 raises ceiling to high; xhigh remains rejected.
	inHigh := inDisabled
	inHigh.Thinking = &ThinkingConfig{Enabled: true, BudgetTokens: 8192}
	require.NoError(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "high", "summary": "detailed"}, true), Conversation{Input: inHigh}))
	require.ErrorAs(t, onProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "xhigh"}, true), Conversation{Input: inHigh}), &fault)
	require.Equal(t, "settings", fault.Category)
}

func TestThinkingCodexReasoningIDsScopedPerAttempt(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	skills := "skills-scope"
	perms := "perms-scope"
	env := "Today is 2026-12-20."
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "codex-scope",
		Version:      "0.200.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("6", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("6", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:         "codex-scope",
		Version:         "0.200.0",
		Codec:           "codex",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(perms),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
	}))

	prof, err := reg.ProfileWithOptions("codex-scope", runcForTest, "", cfg, WithThinking())
	require.NoError(t, err)
	wc := prof.Codec.(*wireCodec)

	nextID := 0
	wc.idGen = func() string {
		nextID++
		return strings.Repeat(string(rune('a'+(nextID%26))), 24) + strings.Repeat("0", 8-len(string(rune('0'+nextID%10)))) + string(rune('0'+nextID%10))
	}

	in := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "gpt-5",
		MaxTokens:    8192,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true},
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{
			{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
		},
	}}
	body1 := codexTurn1Body(t, "gpt-5", "Do research.", skills, perms, env, "Research", tools)
	makeTurn2 := func(reasoningID string) raw {
		b, e := json.Marshal(record{
			"model":        "gpt-5",
			"instructions": "Do research.",
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input": []record{
				{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Research\n"}}},
				{"type": "reasoning", "id": reasoningID, "summary": []record{{"type": "summary_text", "text": "Same thought."}}, "encrypted_content": "same-sig=="},
				{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_same", "arguments": `{"q":"test"}`},
				{"type": "function_call_output", "call_id": "call_same", "output": []record{
					{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:"},
					{"type": "input_text", "text": "lookup-result"},
				}},
			},
		})
		require.NoError(t, e)
		return b
	}

	sharedBlock := ThinkingBlock{Text: "Same thought.", Signature: "same-sig=="}
	newIdenticalLoop := func() *exchangeLoop {
		l, lerr := newLoop(in, func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{
					Thinking: []ThinkingBlock{sharedBlock},
					Call:     &Call{ID: "call_same", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}, func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "lookup-result"}, CallbackError{}
		}, prof.Codec)
		require.NoError(t, lerr)
		return l
	}

	extractReasoningID := func(wire raw) string {
		var sse string
		require.NoError(t, json.Unmarshal(wire, &sse))
		idx := strings.Index(sse, `"id":"rs_`)
		require.NotEqual(t, -1, idx)
		rest := sse[idx+len(`"id":"`):]
		end := strings.IndexByte(rest, '"')
		require.NotEqual(t, -1, end)
		return rest[:end]
	}

	// Start two overlapping attempts with identical call_id and thinking content.
	loopA := newIdenticalLoop()
	loopB := newIdenticalLoop()

	wireA, err := loopA.inferWithHook(t.Context(), "/v1/responses", "none", body1, nil)
	require.NoError(t, err)
	idA := extractReasoningID(wireA)
	_, err = loopA.invokeWithHook(t.Context(), "lookup", raw(`{"q":"test"}`), nil)
	require.NoError(t, err)

	wireB, err := loopB.inferWithHook(t.Context(), "/v1/responses", "none", body1, nil)
	require.NoError(t, err)
	idB := extractReasoningID(wireB)
	require.NotEqual(t, idA, idB)
	_, err = loopB.invokeWithHook(t.Context(), "lookup", raw(`{"q":"test"}`), nil)
	require.NoError(t, err)

	// Flood more than 1024 distinct reasoning items in another attempt to verify
	// active attempt histories cannot be evicted.
	loopFlood, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Text: "done"}, CallbackError{}
	}, noTool, prof.Codec)
	require.NoError(t, err)
	floodBlocks := make([]ThinkingBlock, 1100)
	for i := range floodBlocks {
		floodBlocks[i] = ThinkingBlock{Text: "flood", Signature: strings.Repeat("x", 4) + string(rune('a'+(i%26)))}
	}
	_, err = loopFlood.codec.Encode(Answer{
		Thinking: floodBlocks,
		Call:     &Call{ID: "call_flood", Name: "lookup", Arguments: raw(`{"q":"flood"}`)},
	})
	require.NoError(t, err)

	// Shared Profile.Codec must not retain any per-attempt reasoning state.
	require.Empty(t, wc.reasoningIDs)
	var fault *RequestFault
	require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", makeTurn2(idA), loopA.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Cross-attempt replay of B's ID in A (and A's ID in B) must be rejected.
	require.ErrorAs(t, loopA.codec.Verify("/v1/responses", "none", makeTurn2(idB), loopA.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)
	require.ErrorAs(t, loopB.codec.Verify("/v1/responses", "none", makeTurn2(idA), loopB.conversation.clone()), &fault)
	require.Equal(t, "thinking", fault.Category)

	// Both active attempts still verify their own generated IDs cleanly without overwrite or eviction.
	_, err = loopA.inferWithHook(t.Context(), "/v1/responses", "none", makeTurn2(idA), nil)
	require.NoError(t, err)
	require.Equal(t, "done", loopA.final.Text)

	_, err = loopB.inferWithHook(t.Context(), "/v1/responses", "none", makeTurn2(idB), nil)
	require.NoError(t, err)
	require.Equal(t, "done", loopB.final.Text)

	// Shared codec still has zero retained replay state after all attempts complete.
	require.Empty(t, wc.reasoningIDs)
}

func TestThinkingFaultClassificationEveryPosition(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	t.Run("claude_every_position", func(t *testing.T) {
		envText := "OS Version: Linux 6.12.0\nEnv: cls"
		envHash := fingerprint("OS Version: Linux KERNEL\nEnv: cls")
		reminder := "<system-reminder>\nModel cls reminder.\n</system-reminder>"
		billing := "x-anthropic-billing-header: cc_version=2.9.0.beef; cc_entrypoint=sdk-cli;"

		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(Policy{
			ID:           "claude-cls",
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
		}))
		require.NoError(t, reg.RegisterFixture(Fixture{
			Profile:           "claude-cls",
			Version:           "2.9.0",
			Codec:             "claude",
			BillingPattern:    `^x-anthropic-billing-header: cc_version=2\.9\.0\.[a-zA-Z0-9]+; cc_entrypoint=sdk-cli;$`,
			SDKIdentity:       "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
			KernelPattern:     `OS Version: Linux [A-Za-z0-9._+-]+`,
			KernelReplacement: "OS Version: Linux KERNEL",
			EnvironmentHash:   envHash,
			CounterPattern:    `^<system-reminder>\n<total_tokens>[0-9]+ tokens left</total_tokens>\n</system-reminder>$`,
			DatePattern:       `^<system-reminder>\nToday's date is [0-9]{4}-[0-9]{2}-[0-9]{2}\.\n</system-reminder>\n$`,
			Models:            map[string]ModelFixture{"claude-sonnet-4-6": {Reminder: reminder}},
		}))
		prof, err := reg.ProfileWithOptions("claude-cls", runcForTest, "claude-sonnet-4-6", cfg, WithThinking())
		require.NoError(t, err)

		tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
		sysBlocks := []record{
			{"type": "text", "text": billing},
			{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
			{"type": "text", "text": "Do research."},
		}
		userContent := []record{
			{"type": "text", "text": envText},
			{"type": "text", "text": reminder},
			{"type": "text", "text": "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"},
			{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
			{"type": "text", "text": "Research"},
		}
		toolResultMsg := record{
			"role": "user",
			"content": []record{{
				"type":        "tool_result",
				"tool_use_id": "toolu_1",
				"content": []record{
					{"type": "text", "text": "lookup-result\n"},
					{"type": "text", "text": "<system-reminder>\n<total_tokens>180000 tokens left</total_tokens>\n</system-reminder>"},
				},
			}},
		}
		validThinking := record{"type": "thinking", "thinking": "Step 1.", "signature": "sig_1"}
		injectedThinking := record{"type": "thinking", "thinking": "Injected.", "signature": "sig_inj"}
		injectedRedacted := record{"type": "redacted_thinking", "data": "opaque_inj"}
		textBlk := record{"type": "text", "text": "Calling lookup."}
		toolBlk := record{"type": "tool_use", "id": "toolu_1", "name": "mcp__tools__lookup", "input": record{"q": "test"}}

		marshalReq := func(thinkingSetting record, sys []record, msgs []record) raw {
			b, e := json.Marshal(record{
				"model":      "claude-sonnet-4-6",
				"max_tokens": 8192,
				"stream":     true,
				"thinking":   thinkingSetting,
				"system":     sys,
				"tools":      tools,
				"messages":   msgs,
			})
			require.NoError(t, e)
			return b
		}
		enabledSetting := record{"type": "enabled", "budget_tokens": 1024}
		disabledSetting := record{"type": "disabled"}

		baseIn := Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    8192,
			MaxTurns:     2,
			Thinking:     &ThinkingConfig{Enabled: true, BudgetTokens: 1024},
			Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
		}
		convWithThinkingAndText := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Thinking: []ThinkingBlock{{Text: "Step 1.", Signature: "sig_1"}},
					Text:     "Calling lookup.",
					Call:     &Call{ID: "toolu_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		convNoThinkingWithText := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Text: "Calling lookup.",
					Call: &Call{ID: "toolu_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		convNoThinkingNoText := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Call: &Call{ID: "toolu_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		inDisabled := baseIn
		inDisabled.Thinking = nil
		convDisabled := Conversation{
			Input:   inDisabled,
			History: convNoThinkingWithText.History,
		}

		assertThinkingFault := func(name string, body raw, conv Conversation) {
			t.Helper()
			var fault *RequestFault
			err := prof.Codec.Verify("/v1/messages", "beta", body, conv)
			require.ErrorAs(t, err, &fault, "%s: expected RequestFault, got %v", name, err)
			require.Equal(t, "thinking", fault.Category, "%s: expected thinking fault", name)
		}

		// Omitted expected thinking.
		assertThinkingFault("omitted_before_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{textBlk, toolBlk}}, toolResultMsg}),
			convWithThinkingAndText)
		assertThinkingFault("omitted_empty_assistant",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{}}, toolResultMsg}),
			convWithThinkingAndText)

		// Injected thinking in every assistant position (both thinking and redacted_thinking).
		assertThinkingFault("injected_thinking_before_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{injectedThinking, textBlk, toolBlk}}, toolResultMsg}),
			convNoThinkingWithText)
		assertThinkingFault("injected_redacted_before_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{injectedRedacted, textBlk, toolBlk}}, toolResultMsg}),
			convNoThinkingWithText)
		assertThinkingFault("injected_extra_after_expected_before_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{validThinking, injectedThinking, textBlk, toolBlk}}, toolResultMsg}),
			convWithThinkingAndText)
		assertThinkingFault("injected_between_text_and_call",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{textBlk, injectedThinking, toolBlk}}, toolResultMsg}),
			convNoThinkingWithText)
		assertThinkingFault("injected_before_call_no_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{injectedThinking, toolBlk}}, toolResultMsg}),
			convNoThinkingNoText)
		assertThinkingFault("injected_after_call_with_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{textBlk, toolBlk, injectedThinking}}, toolResultMsg}),
			convNoThinkingWithText)
		assertThinkingFault("injected_after_call_no_text",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{toolBlk, injectedRedacted}}, toolResultMsg}),
			convNoThinkingNoText)
		assertThinkingFault("injected_when_thinking_disabled",
			marshalReq(disabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{injectedThinking, textBlk, toolBlk}}, toolResultMsg}),
			convDisabled)

		// Injected thinking in system, initial user message, tool_result, and trailing extra message.
		assertThinkingFault("injected_in_system",
			marshalReq(enabledSetting, append(append([]record{}, sysBlocks...), injectedThinking), []record{{"role": "user", "content": userContent}}),
			Conversation{Input: baseIn})
		assertThinkingFault("injected_in_initial_user",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": append(append([]record{}, userContent...), injectedThinking)}}),
			Conversation{Input: baseIn})
		assertThinkingFault("injected_in_tool_result_msg",
			marshalReq(enabledSetting, sysBlocks, []record{
				{"role": "user", "content": userContent},
				{"role": "assistant", "content": []record{toolBlk}},
				{"role": "user", "content": []record{injectedThinking, toolResultMsg["content"].([]record)[0]}},
			}),
			convNoThinkingNoText)
		assertThinkingFault("injected_in_tool_result_content",
			marshalReq(enabledSetting, sysBlocks, []record{
				{"role": "user", "content": userContent},
				{"role": "assistant", "content": []record{toolBlk}},
				{"role": "user", "content": []record{{
					"type":        "tool_result",
					"tool_use_id": "toolu_1",
					"content": []record{
						injectedThinking,
						{"type": "text", "text": "lookup-result\n"},
						{"type": "text", "text": "<system-reminder>\n<total_tokens>180000 tokens left</total_tokens>\n</system-reminder>"},
					},
				}}},
			}),
			convNoThinkingNoText)
		assertThinkingFault("injected_in_trailing_extra_message",
			marshalReq(enabledSetting, sysBlocks, []record{
				{"role": "user", "content": userContent},
				{"role": "assistant", "content": []record{toolBlk}},
				toolResultMsg,
				{"role": "assistant", "content": []record{injectedThinking}},
			}),
			convNoThinkingNoText)

		// Non-thinking faults preserve their existing categories.
		var fault *RequestFault
		require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{record{"type": "text", "text": "wrong"}, toolBlk}}, toolResultMsg}),
			convNoThinkingWithText), &fault)
		require.Equal(t, "assistant", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{toolBlk, record{"type": "text", "text": "extra"}}}, toolResultMsg}),
			convNoThinkingNoText), &fault)
		require.Equal(t, "call", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/messages", "beta",
			marshalReq(enabledSetting, sysBlocks, []record{{"role": "user", "content": userContent}, {"role": "assistant", "content": []record{toolBlk}}, toolResultMsg, {"role": "assistant", "content": []record{textBlk}}}),
			convNoThinkingNoText), &fault)
		require.Equal(t, "history", fault.Category)
	})

	t.Run("codex_every_position", func(t *testing.T) {
		skills := "skills-cls"
		perms := "perms-cls"
		env := "Today is 2026-12-20."
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(Policy{
			ID:           "codex-cls",
			Version:      "0.200.0",
			Codec:        "codex",
			SHA256:       strings.Repeat("7", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("7", 64)},
			Executable:   "/opt/codex",
			Path:         "/v1/responses",
			Credential:   "Authorization",
			Value:        "Bearer placeholder",
		}))
		require.NoError(t, reg.RegisterFixture(Fixture{
			Profile:         "codex-cls",
			Version:         "0.200.0",
			Codec:           "codex",
			SkillsHash:      fingerprint(skills),
			PermissionsHash: fingerprint(perms),
			EnvironmentHash: fingerprint("Today is DATE."),
			DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
			DateReplacement: "DATE",
			WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
			Namespace:       "mcp__tools",
		}))
		prof, err := reg.ProfileWithOptions("codex-cls", runcForTest, "", cfg, WithThinking())
		require.NoError(t, err)

		tools := []record{{
			"type": "namespace",
			"name": "mcp__tools",
			"tools": []record{
				{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
			},
		}}
		preamble := []record{
			{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
			{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
			{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Research\n"}}},
		}
		validReasoning0 := record{"type": "reasoning", "id": "rs_0", "summary": []record{{"type": "summary_text", "text": "Step 0."}}, "encrypted_content": "enc_0"}
		injectedReasoning := record{"type": "reasoning", "id": "rs_inj", "summary": []record{{"type": "summary_text", "text": "Injected."}}, "encrypted_content": "enc_inj"}
		assistantItem := record{"type": "message", "role": "assistant", "content": []record{{"type": "output_text", "text": "Calling lookup."}}}
		callItem := record{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"q":"test"}`}
		resultItem := record{"type": "function_call_output", "call_id": "call_1", "output": []record{
			{"type": "input_text", "text": "Wall time: 0.1 seconds\nOutput:"},
			{"type": "input_text", "text": "lookup-result"},
		}}

		marshalReq := func(input []record) raw {
			b, e := json.Marshal(record{
				"model":        "gpt-5",
				"instructions": "Do research.",
				"store":        false,
				"stream":       true,
				"tools":        tools,
				"input":        input,
			})
			require.NoError(t, e)
			return b
		}
		withPreamble := func(rest ...record) raw {
			items := append([]record{}, preamble...)
			items = append(items, rest...)
			return marshalReq(items)
		}

		baseIn := Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        "gpt-5",
			MaxTokens:    8192,
			MaxTurns:     2,
			Thinking:     &ThinkingConfig{Enabled: true},
			Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
		}
		convWithOneThinking := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Thinking: []ThinkingBlock{{ID: "rs_0", Text: "Step 0.", Signature: "enc_0"}},
					Text:     "Calling lookup.",
					Call:     &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		convWithTwoThinking := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Thinking: []ThinkingBlock{
						{ID: "rs_0", Text: "Step 0.", Signature: "enc_0"},
						{ID: "rs_1", Text: "Step 1.", Signature: "enc_1"},
					},
					Call: &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		convNoThinkingWithText := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Text: "Calling lookup.",
					Call: &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		convNoThinkingNoText := Conversation{
			Input: baseIn,
			History: []Exchange{{
				Answer: Answer{
					Call: &Call{ID: "call_1", Name: "lookup", Arguments: raw(`{"q":"test"}`)},
				},
				Result: ToolResult{Text: "lookup-result"},
			}},
		}
		inDisabled := baseIn
		inDisabled.Thinking = nil
		convDisabled := Conversation{
			Input:   inDisabled,
			History: convNoThinkingNoText.History,
		}

		assertThinkingFault := func(name string, body raw, conv Conversation) {
			t.Helper()
			var fault *RequestFault
			err := prof.Codec.Verify("/v1/responses", "none", body, conv)
			require.ErrorAs(t, err, &fault, "%s: expected RequestFault, got %v", name, err)
			require.Equal(t, "thinking", fault.Category, "%s: expected thinking fault", name)
		}

		// Missing expected thinking blocks (including empty tail that previously returned ErrCompaction).
		assertThinkingFault("missing_expected_empty_history", withPreamble(), convWithOneThinking)
		assertThinkingFault("missing_second_expected_empty_tail", withPreamble(validReasoning0), convWithTwoThinking)
		assertThinkingFault("missing_expected_before_assistant", withPreamble(assistantItem, callItem, resultItem), convWithOneThinking)
		assertThinkingFault("missing_expected_before_call", withPreamble(callItem, resultItem), convWithTwoThinking)

		// Injected reasoning in every possible input position.
		assertThinkingFault("injected_before_preamble",
			marshalReq([]record{injectedReasoning, preamble[0], preamble[1], preamble[2]}),
			Conversation{Input: baseIn})
		assertThinkingFault("injected_replacing_preamble_1",
			marshalReq([]record{preamble[0], injectedReasoning, preamble[2]}),
			Conversation{Input: baseIn})
		assertThinkingFault("injected_replacing_preamble_2",
			marshalReq([]record{preamble[0], preamble[1], injectedReasoning}),
			Conversation{Input: baseIn})
		assertThinkingFault("injected_in_short_preamble",
			marshalReq([]record{injectedReasoning}),
			Conversation{Input: baseIn})
		assertThinkingFault("injected_before_assistant_when_none_expected",
			withPreamble(injectedReasoning, assistantItem, callItem, resultItem),
			convNoThinkingWithText)
		assertThinkingFault("injected_extra_after_expected_before_assistant",
			withPreamble(validReasoning0, injectedReasoning, assistantItem, callItem, resultItem),
			convWithOneThinking)
		assertThinkingFault("injected_between_assistant_and_call",
			withPreamble(assistantItem, injectedReasoning, callItem, resultItem),
			convNoThinkingWithText)
		assertThinkingFault("injected_before_call_no_text",
			withPreamble(injectedReasoning, callItem, resultItem),
			convNoThinkingNoText)
		assertThinkingFault("injected_alone_after_preamble",
			withPreamble(injectedReasoning),
			convNoThinkingNoText)
		assertThinkingFault("injected_between_call_and_result",
			withPreamble(callItem, injectedReasoning, resultItem),
			convNoThinkingNoText)
		assertThinkingFault("injected_trailing_after_result",
			withPreamble(callItem, resultItem, injectedReasoning),
			convNoThinkingNoText)
		assertThinkingFault("injected_trailing_after_extra_item",
			withPreamble(callItem, resultItem, assistantItem, injectedReasoning),
			convNoThinkingNoText)
		assertThinkingFault("injected_when_thinking_disabled",
			withPreamble(callItem, resultItem, injectedReasoning),
			convDisabled)

		// Non-reasoning faults preserve their existing categories and ErrCompaction.
		require.ErrorIs(t, prof.Codec.Verify("/v1/responses", "none", withPreamble(), convNoThinkingNoText), ErrCompaction)
		require.ErrorIs(t, prof.Codec.Verify("/v1/responses", "none", withPreamble(), convNoThinkingWithText), ErrCompaction)
		var fault *RequestFault
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", withPreamble(record{"type": "message", "role": "assistant", "content": []record{{"type": "output_text", "text": "wrong"}}}, callItem, resultItem), convNoThinkingWithText), &fault)
		require.Equal(t, "assistant", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", withPreamble(resultItem, resultItem), convNoThinkingNoText), &fault)
		require.Equal(t, "call", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", withPreamble(callItem, callItem), convNoThinkingNoText), &fault)
		require.Equal(t, "result", fault.Category)
		require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", withPreamble(callItem, resultItem, assistantItem), convNoThinkingNoText), &fault)
		require.Equal(t, "history", fault.Category)
	})
}

func TestRequireActiveThinkingCodexQualification(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}
	skills := "skills-active"
	perms := "perms-active"
	env := "Today is 2026-12-20."
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "codex-active-thinking",
		Version:      "0.200.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("9", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("9", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
		Args:         []string{"exec", "-m", "gpt-4.1", "--json"},
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:         "codex-active-thinking",
		Version:         "0.200.0",
		Codec:           "codex",
		WireModel:       "gpt-4.1",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(perms),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
	}))

	baseProf, err := reg.ProfileWithOptions("codex-active-thinking", runcForTest, "o4-mini", cfg, WithThinking(), WithNeutralModelLaunch())
	require.NoError(t, err)
	strictProf, err := RequireActiveThinking(baseProf)
	require.NoError(t, err)

	// RequireActiveThinking must not mutate the original profile codec and must preserve neutral launch behavior.
	require.True(t, strictProf.Codec.(neutralLaunchCodec).neutralModelLaunch())
	require.False(t, baseProf.Codec.(*wireCodec).requireActiveThinking)
	require.True(t, strictProf.Codec.(*wireCodec).requireActiveThinking)

	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{
			{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
		},
	}}
	makeReq := func(reasoning any, includeReasoning bool) raw {
		payload := record{
			"model":        "o4-mini",
			"instructions": "Do research.",
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input": []record{
				{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": "Research\n"}}},
			},
		}
		if includeReasoning {
			payload["reasoning"] = reasoning
		}
		b, e := json.Marshal(payload)
		require.NoError(t, e)
		return b
	}

	inEnabled := Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "o4-mini",
		MaxTokens:    8192,
		MaxTurns:     2,
		Thinking:     &ThinkingConfig{Enabled: true, BudgetTokens: 1024},
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}

	// Absent, null, effort=none, or omitted/null/none summary reasoning settings must be rejected during active thinking qualification.
	var fault *RequestFault
	for _, tc := range []struct {
		name      string
		reasoning any
		include   bool
	}{
		{"absent", nil, false},
		{"null", nil, true},
		{"effort_none", record{"effort": "none"}, true},
		{"effort_none_summary_none", record{"effort": "none", "summary": "none"}, true},
		{"summary_omitted", record{"effort": "low"}, true},
		{"summary_null", record{"effort": "low", "summary": nil}, true},
		{"summary_none", record{"effort": "low", "summary": "none"}, true},
		{"minimal_summary_omitted", record{"effort": "minimal"}, true},
		{"over_budget_medium", record{"effort": "medium", "summary": "auto"}, true},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			require.ErrorAs(t, strictProf.Codec.Verify("/v1/responses", "none", makeReq(tc.reasoning, tc.include), Conversation{Input: inEnabled}), &fault)
			require.Equal(t, "settings", fault.Category)
		})
	}

	// Non-qualification profile still allows omitted/null/none summary with active effort when thinking is enabled.
	require.NoError(t, baseProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "low"}, true), Conversation{Input: inEnabled}))
	require.NoError(t, baseProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "low", "summary": nil}, true), Conversation{Input: inEnabled}))

	// Active reasoning settings (active effort and active summary) within the authorized tier pass, including through per-attempt clones.
	attempt := strictProf.Codec.(attemptCodec).forAttempt("o4-mini")
	require.ErrorAs(t, attempt.Verify("/v1/responses", "none", makeReq(nil, false), Conversation{Input: inEnabled}), &fault)
	require.Equal(t, "settings", fault.Category)
	require.ErrorAs(t, attempt.Verify("/v1/responses", "none", makeReq(record{"effort": "low"}, true), Conversation{Input: inEnabled}), &fault)
	require.Equal(t, "settings", fault.Category)
	require.ErrorAs(t, attempt.Verify("/v1/responses", "none", makeReq(record{"effort": "low", "summary": nil}, true), Conversation{Input: inEnabled}), &fault)
	require.Equal(t, "settings", fault.Category)
	require.NoError(t, attempt.Verify("/v1/responses", "none", makeReq(record{"effort": "low", "summary": "auto"}, true), Conversation{Input: inEnabled}))
	require.NoError(t, attempt.Verify("/v1/responses", "none", makeReq(record{"effort": "minimal", "summary": "concise"}, true), Conversation{Input: inEnabled}))
	require.NoError(t, attempt.Verify("/v1/responses", "none", makeReq(record{"effort": "low", "summary": "detailed"}, true), Conversation{Input: inEnabled}))

	// When thinking is disabled, RequireActiveThinking continues to allow absent/none reasoning and reject active reasoning.
	inDisabled := inEnabled
	inDisabled.Thinking = nil
	require.NoError(t, strictProf.Codec.Verify("/v1/responses", "none", makeReq(nil, false), Conversation{Input: inDisabled}))
	require.ErrorAs(t, strictProf.Codec.Verify("/v1/responses", "none", makeReq(record{"effort": "low"}, true), Conversation{Input: inDisabled}), &fault)
	require.Equal(t, "settings", fault.Category)
}

type unsupportedThinkingStubCodec struct{}

func (unsupportedThinkingStubCodec) ToolName(name string) string { return name }
func (unsupportedThinkingStubCodec) Verify(string, string, json.RawMessage, Conversation) error {
	return nil
}
func (unsupportedThinkingStubCodec) Encode(Answer) (json.RawMessage, error) {
	return json.RawMessage(`"ok"`), nil
}

type activeThinkingStubCodec struct {
	requireActive bool
	returnNil     bool
	returnErr     error
}

func (c *activeThinkingStubCodec) ToolName(name string) string { return name }
func (c *activeThinkingStubCodec) Verify(string, string, json.RawMessage, Conversation) error {
	return nil
}
func (c *activeThinkingStubCodec) Encode(Answer) (json.RawMessage, error) {
	return json.RawMessage(`"ok"`), nil
}
func (c *activeThinkingStubCodec) WithActiveThinkingRequired() (Codec, error) {
	if c == nil {
		return nil, ErrConfig
	}
	if c.returnErr != nil {
		return nil, c.returnErr
	}
	if c.returnNil {
		return nil, nil
	}
	cp := *c
	cp.requireActive = true
	return &cp, nil
}

func TestRequireActiveThinkingRequiresExplicitCapabilityAndFailsClosed(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	// Unsupported third-party codec must fail closed with ErrConfig.
	_, err := RequireActiveThinking(Profile{
		ID:            "third-party-unsupported",
		Policy:        "sha256:" + strings.Repeat("a", 64),
		Runtime:       runcForTest,
		Config:        cfg,
		Codec:         unsupportedThinkingStubCodec{},
		AllowThinking: true,
	})
	require.ErrorIs(t, err, ErrConfig)

	// Nil codec and typed-nil codecs must fail closed with ErrConfig.
	_, err = RequireActiveThinking(Profile{ID: "nil-codec", AllowThinking: true})
	require.ErrorIs(t, err, ErrConfig)
	var nilWire *wireCodec
	_, err = RequireActiveThinking(Profile{ID: "typed-nil-wire", Codec: nilWire, AllowThinking: true})
	require.ErrorIs(t, err, ErrConfig)
	var nilCustom *activeThinkingStubCodec
	_, err = RequireActiveThinking(Profile{ID: "typed-nil-custom", Codec: nilCustom, AllowThinking: true})
	require.ErrorIs(t, err, ErrConfig)

	// Third-party codec returning (nil, nil) or error from WithActiveThinkingRequired must fail closed.
	_, err = RequireActiveThinking(Profile{
		ID:            "nil-return",
		Codec:         &activeThinkingStubCodec{returnNil: true},
		AllowThinking: true,
	})
	require.ErrorIs(t, err, ErrConfig)

	// Profile without AllowThinking must fail closed even for capable codecs.
	_, err = RequireActiveThinking(Profile{
		ID:            "not-opted-in",
		Codec:         &activeThinkingStubCodec{},
		AllowThinking: false,
	})
	require.ErrorIs(t, err, ErrConfig)

	// Built-in profile without WithThinking fails closed even if AllowThinking is flipped directly.
	builtinOff, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	_, err = RequireActiveThinking(builtinOff)
	require.ErrorIs(t, err, ErrConfig)
	builtinOff.AllowThinking = true
	_, err = RequireActiveThinking(builtinOff)
	require.ErrorIs(t, err, ErrConfig)

	// Built-in Claude profile opted into thinking succeeds and does not mutate the original codec.
	claudeOn, err := BuiltinWithOptions("claude", runcForTest, "claude-sonnet-4-6", cfg, WithThinking())
	require.NoError(t, err)
	claudeStrict, err := RequireActiveThinking(claudeOn)
	require.NoError(t, err)
	require.False(t, claudeOn.Codec.(*wireCodec).requireActiveThinking)
	require.True(t, claudeStrict.Codec.(*wireCodec).requireActiveThinking)

	// Capable third-party codec succeeds without mutating the original codec.
	baseCustom := &activeThinkingStubCodec{}
	customStrict, err := RequireActiveThinking(Profile{
		ID:            "capable-custom",
		Codec:         baseCustom,
		AllowThinking: true,
	})
	require.NoError(t, err)
	require.False(t, baseCustom.requireActive)
	require.True(t, customStrict.Codec.(*activeThinkingStubCodec).requireActive)

	// CodecRegistry.Build enforces active-thinking capability when CodecSpec.RequireActiveThinking is true.
	cr := NewCodecRegistry()
	require.NoError(t, cr.Register("unsupported", func(CodecSpec) (Codec, error) {
		return unsupportedThinkingStubCodec{}, nil
	}))
	require.NoError(t, cr.Register("capable", func(CodecSpec) (Codec, error) {
		return &activeThinkingStubCodec{}, nil
	}))
	_, err = cr.Build(CodecSpec{
		Policy:                Policy{ID: "p1", Codec: "unsupported"},
		Thinking:              true,
		RequireActiveThinking: true,
	})
	require.ErrorIs(t, err, ErrConfig)
	_, err = cr.Build(CodecSpec{
		Policy:                Policy{ID: "p2", Codec: "capable"},
		Thinking:              false,
		RequireActiveThinking: true,
	})
	require.ErrorIs(t, err, ErrConfig)
	built, err := cr.Build(CodecSpec{
		Policy:                Policy{ID: "p3", Codec: "capable"},
		Thinking:              true,
		RequireActiveThinking: true,
	})
	require.NoError(t, err)
	require.True(t, built.(*activeThinkingStubCodec).requireActive)
}

// A reasoning item the pinned Codex CLI replays carries an explicit null
// content. Only that null is accepted; content with a value is not authorized
// thinking and fails verification. See SECURITY.md, "Thinking blocks and
// provider signatures".
func TestCodexReasoningItemAcceptsOnlyNullContent(t *testing.T) {
	want := ThinkingBlock{ID: "rs_1", Text: "Plan.", Signature: "sig=="}
	item := func(content string) fields {
		raw := `{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"Plan."}],"encrypted_content":"sig=="`
		if content != "" {
			raw += `,"content":` + content
		}
		var f fields
		require.NoError(t, json.Unmarshal([]byte(raw+"}"), &f))
		return f
	}
	require.True(t, verifyCodexReasoningItem(item(""), want, "rs_1", MaxFrame))
	require.True(t, verifyCodexReasoningItem(item("null"), want, "rs_1", MaxFrame))
	for _, content := range []string{`[]`, `""`, `"hidden"`, `[{"type":"reasoning_text","text":"hidden"}]`, `0`, `false`} {
		require.False(t, verifyCodexReasoningItem(item(content), want, "rs_1", MaxFrame), "content %s", content)
	}
}
