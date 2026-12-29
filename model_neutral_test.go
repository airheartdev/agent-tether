package agenttether

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A4: Model-neutral checking allows changing the host's model with fixture data only.
func TestModelNeutralClaude(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	// Model-neutral built-in profile accepts empty label.
	prof, err := Builtin("claude", runcForTest, "", cfg)
	require.NoError(t, err)
	require.NotNil(t, prof.Codec)

	// Bind synthetic model-neutral verification tests to an independent policy and fixture
	// so built-in CLI version upgrades never break unit tests.
	envText := "OS Version: Linux 6.12.0\nEnv: neutral"
	envHash := fingerprint("OS Version: Linux KERNEL\nEnv: neutral")
	sonnetReminder := "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"
	opusReminder := "<system-reminder>\nYou are powered by the model named Opus 4.6. The exact model ID is claude-opus-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"
	billing := "x-anthropic-billing-header: cc_version=2.9.0.deadbeef; cc_entrypoint=sdk-cli;"

	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "claude-neutral",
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
		Profile:           "claude-neutral",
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
			"claude-sonnet-4-6": {Reminder: sonnetReminder},
		},
	}))

	// Register a second model's reminder via fixture data only (no Go code changes).
	require.NoError(t, reg.RegisterModelFixture("claude-neutral", "2.9.0", "claude-opus-4-6", ModelFixture{
		Reminder: opusReminder,
	}))

	neutralProf, err := reg.Profile("claude-neutral", runcForTest, "", cfg)
	require.NoError(t, err)
	wc := neutralProf.Codec.(*wireCodec)
	wc.idGen = func() string { return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }

	// ValidateInput allows any model on a model-neutral profile.
	inOpus := Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "claude-opus-4-6",
		MaxTokens:    8192,
		MaxTurns:     2,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	require.NoError(t, wc.ValidateInput(inOpus))

	tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}

	// Turn with claude-opus-4-6 succeeds and SSE echoes claude-opus-4-6 even if callback supplies another Answer.Model.
	loop, err := newLoop(inOpus, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Model: "rogue-callback-model", Text: "done"}, CallbackError{}
	}, noTool, neutralProf.Codec)
	require.NoError(t, err)
	bodyOpus := claudeTurn1Body(t, "claude-opus-4-6", envText, opusReminder, billing, "Do research.", []string{"Hello"}, tools)
	wire, err := loop.inferWithHook(t.Context(), "/v1/messages", "beta", bodyOpus, nil)
	require.NoError(t, err)
	var sse string
	require.NoError(t, json.Unmarshal(wire, &sse))
	require.Contains(t, sse, `"model":"claude-opus-4-6"`)
	require.NotContains(t, sse, "rogue-callback-model")

	// Same profile handles claude-sonnet-4-6 without rebuilding the profile.
	inSonnet := inOpus
	inSonnet.Model = "claude-sonnet-4-6"
	loop2, err := newLoop(inSonnet, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Text: "done"}, CallbackError{}
	}, noTool, neutralProf.Codec)
	require.NoError(t, err)
	bodySonnet := claudeTurn1Body(t, "claude-sonnet-4-6", envText, sonnetReminder, billing, "Do research.", []string{"Hello"}, tools)
	wire2, err := loop2.inferWithHook(t.Context(), "/v1/messages", "beta", bodySonnet, nil)
	require.NoError(t, err)
	var sse2 string
	require.NoError(t, json.Unmarshal(wire2, &sse2))
	require.Contains(t, sse2, `"model":"claude-sonnet-4-6"`)

	// Unlisted model without a fixture entry fails closed on reminders.
	inUnknown := inOpus
	inUnknown.Model = "claude-unlisted-9"
	bodyUnknown := claudeTurn1Body(t, "claude-unlisted-9", envText, "<system-reminder>unknown</system-reminder>", billing, "Do research.", []string{"Hello"}, tools)
	var fault *RequestFault
	require.ErrorAs(t, neutralProf.Codec.Verify("/v1/messages", "beta", bodyUnknown, Conversation{Input: inUnknown}), &fault)
	require.Equal(t, "reminders", fault.Category)
}

func TestModelNeutralCodexPassThrough(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	// Pass-through codex profile (no fixed wire_model) passes the host's model name through.
	skills := "skills-default"
	perms := "perms-default"
	permsAlt := "perms-o4-mini"
	env := "Today is 2026-12-20."
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(Policy{
		ID:           "codex-passthrough",
		Version:      "0.155.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("3", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("3", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}))
	require.NoError(t, reg.RegisterFixture(Fixture{
		Profile:         "codex-passthrough",
		Version:         "0.155.0",
		Codec:           "codex",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(perms),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
		Models: map[string]ModelFixture{
			"o4-mini": {PermissionsHash: fingerprint(permsAlt)},
		},
	}))

	prof, err := reg.Profile("codex-passthrough", runcForTest, "", cfg)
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

	// Model using default fixture hashes (no model entry needed when CLI output does not differ).
	// Callback Answer.Model must not override the authorized attempt model.
	inGPT5 := Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "gpt-5",
		MaxTokens:    8192,
		MaxTurns:     2,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: raw(`{"type":"object"}`)}},
	}
	loop, err := newLoop(inGPT5, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Model: "rogue-callback-model", Text: "done"}, CallbackError{}
	}, noTool, prof.Codec)
	require.NoError(t, err)
	bodyGPT5 := codexTurn1Body(t, "gpt-5", "Do research.", skills, perms, env, "Hello", tools)
	wire, err := loop.inferWithHook(t.Context(), "/v1/responses", "none", bodyGPT5, nil)
	require.NoError(t, err)
	var sse string
	require.NoError(t, json.Unmarshal(wire, &sse))
	require.Contains(t, sse, `"model":"gpt-5"`)
	require.NotContains(t, sse, "rogue-callback-model")

	// Model with model-specific permissions override in fixture data.
	inO4 := inGPT5
	inO4.Model = "o4-mini"
	loop2, err := newLoop(inO4, func(context.Context, Conversation) (Answer, CallbackError) {
		return Answer{Text: "done"}, CallbackError{}
	}, noTool, prof.Codec)
	require.NoError(t, err)
	bodyO4 := codexTurn1Body(t, "o4-mini", "Do research.", skills, permsAlt, env, "Hello", tools)
	wire2, err := loop2.inferWithHook(t.Context(), "/v1/responses", "none", bodyO4, nil)
	require.NoError(t, err)
	var sse2 string
	require.NoError(t, json.Unmarshal(wire2, &sse2))
	require.Contains(t, sse2, `"model":"o4-mini"`)

	// Using default permissions for o4-mini fails because the model fixture requires permsAlt.
	bodyO4Wrong := codexTurn1Body(t, "o4-mini", "Do research.", skills, perms, env, "Hello", tools)
	var fault *RequestFault
	require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", bodyO4Wrong, Conversation{Input: inO4}), &fault)
	require.Equal(t, "permissions", fault.Category)
}

func TestBuiltinCodexPinnedDefaultPreservesDigestAndWireModel(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	// Built-in codex policy preserves its pinned -m gpt-4.1 wire model and policy digest.
	p, digest, err := LoadPolicy("codex")
	require.NoError(t, err)
	_, archDigest, err := LoadPolicyForArch("codex", runtime.GOARCH)
	require.NoError(t, err)
	require.Equal(t, archDigest, digest)
	require.Equal(t, "gpt-4.1", policyPinnedModel(p.Args))
	fix, err := LoadFixture("codex", p.Version)
	require.NoError(t, err)
	require.Equal(t, "gpt-4.1", fix.WireModel)

	// Existing pinned attempt behavior: host model label claude-sonnet-4-6 still uses local wire model gpt-4.1.
	pinnedProf, err := Builtin("codex", runcForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	require.Equal(t, digest, pinnedProf.Policy)
	wc := pinnedProf.Codec.(*wireCodec)
	wc.idGen = func() string { return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
	require.False(t, wc.neutralModelLaunch())
	wire, err := wc.Encode(Answer{Model: "claude-sonnet-4-6", Text: "done"})
	require.NoError(t, err)
	var sse string
	require.NoError(t, json.Unmarshal(wire, &sse))
	require.Contains(t, sse, `"model":"gpt-4.1"`)
	require.NotContains(t, sse, `"model":"claude-sonnet-4-6"`)

	// Empty-label built-in codex without explicit neutral launch still preserves pinned wire model gpt-4.1.
	emptyLabelProf, err := Builtin("codex", runcForTest, "", cfg)
	require.NoError(t, err)
	emptyWC := emptyLabelProf.Codec.(*wireCodec)
	emptyWC.idGen = func() string { return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
	require.False(t, emptyWC.neutralModelLaunch())
	wireEmpty, err := emptyWC.Encode(Answer{Model: "o4-mini", Text: "done"})
	require.NoError(t, err)
	var sseEmpty string
	require.NoError(t, json.Unmarshal(wireEmpty, &sseEmpty))
	require.Contains(t, sseEmpty, `"model":"gpt-4.1"`)
}

func TestBuiltinCodexModelNeutralAndPinned(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: time.Second,
		Lease:     10 * time.Second,
		Grace:     time.Second,
	}

	p, _, err := LoadPolicy("codex")
	require.NoError(t, err)

	// Explicitly opting into neutral launch passes Input.Model through for Encode, Verify and forAttempt,
	// ignoring any callback-supplied Answer.Model.
	neutralProf, err := BuiltinWithOptions("codex", runcForTest, "", cfg, WithNeutralModelLaunch())
	require.NoError(t, err)
	wc := neutralProf.Codec.(*wireCodec)
	wc.idGen = func() string { return "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
	require.True(t, wc.neutralModelLaunch())
	// Direct Encode on an unbound neutral codec fails closed rather than trusting Answer.Model.
	_, err = wc.Encode(Answer{Model: "rogue-model", Text: "done"})
	require.ErrorIs(t, err, ErrResponse)

	attemptO4 := wc.forAttempt("o4-mini").(*wireCodec)
	require.True(t, attemptO4.neutralModelLaunch())
	wireO4, err := attemptO4.Encode(Answer{Model: "rogue-model", Text: "done"})
	require.NoError(t, err)
	var sseO4 string
	require.NoError(t, json.Unmarshal(wireO4, &sseO4))
	require.Contains(t, sseO4, `"model":"o4-mini"`)
	require.NotContains(t, sseO4, `"model":"gpt-4.1"`)
	require.NotContains(t, sseO4, "rogue-model")

	attemptGPT5 := wc.forAttempt("gpt-5").(*wireCodec)
	wireGPT5, err := attemptGPT5.Encode(Answer{Model: "rogue-model", Text: "done"})
	require.NoError(t, err)
	var sseGPT5 string
	require.NoError(t, json.Unmarshal(wireGPT5, &sseGPT5))
	require.Contains(t, sseGPT5, `"model":"gpt-5"`)
	require.NotContains(t, sseGPT5, "rogue-model")

	// Direct Encode on a pinned Claude codec ignores callback Answer.Model.
	pinnedClaude, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	wireClaude, err := pinnedClaude.Codec.Encode(Answer{Model: "rogue-model", Text: "done"})
	require.NoError(t, err)
	var sseClaude string
	require.NoError(t, json.Unmarshal(wireClaude, &sseClaude))
	require.Contains(t, sseClaude, `"model":"claude-sonnet-4-6"`)
	require.NotContains(t, sseClaude, "rogue-model")

	// Pinned built-in codex preserves pinned attempt label checking.
	pinnedProf, err := Builtin("codex", runcForTest, "gpt-4.1", cfg)
	require.NoError(t, err)
	validator := pinnedProf.Codec.(inputValidator)
	inMatch := Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "gpt-4.1",
		MaxTokens:    8192,
		MaxTurns:     2,
	}
	inMismatch := inMatch
	inMismatch.Model = "o4-mini"
	require.NoError(t, validator.ValidateInput(inMatch))
	require.ErrorIs(t, validator.ValidateInput(inMismatch), ErrInput)

	// Recording a neutral launch of codex does not pin WireModel to the recorded model.
	skills := "skills-rec"
	perms := "perms-rec"
	env := "Today is 2026-12-20."
	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{
			{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}},
		},
	}}
	turn1 := codexTurn1Body(t, "o4-mini", "Do research.", skills, perms, env, "Hello", tools)
	extracted, err := ExtractFixture(p, "o4-mini", []RecordedRequest{{Turn: 1, Route: "/v1/responses", Query: "none", Body: turn1}}, nil)
	require.NoError(t, err)
	require.Empty(t, extracted.WireModel, "recording a pass-through codex run must leave wire_model empty")

	// Host.Run omits model_neutral on Start by default and sets it only with WithNeutralModelLaunch().
	captureStartFrame := func(opts ...ProfileOption) (Start, raw) {
		var capturedStart Start
		var capturedRaw raw
		prof, perr := BuiltinWithOptions("codex", runcForTest, "", cfg, opts...)
		require.NoError(t, perr)
		prof.Starter = simulatedCLIStarter(t,
			func(s Start) (string, string, raw) {
				capturedStart = s
				b, _ := json.Marshal(s)
				capturedRaw = b
				return "/v1/responses", "none", codexTurn1Body(t, "gpt-4.1", s.Input.Instructions, skills, perms, env, s.Input.Parts[0], tools)
			},
			func(s Start) (string, string, raw) {
				return "/v1/responses", "none", codexTurn1Body(t, "gpt-4.1", s.Input.Instructions, skills, perms, env, s.Input.Parts[0], tools)
			},
		)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		h := Host{
			Profile:   prof,
			Authority: contextAuthority{},
			Model: func(context.Context, Conversation) (Answer, CallbackError) {
				return Answer{Text: "done"}, CallbackError{}
			},
			Tool: noTool,
		}
		_, _ = h.Run(ctx, Input{Instructions: "Do research.", Parts: []string{"Hello"}, Model: "o4-mini", MaxTokens: 8192, MaxTurns: 2})
		return capturedStart, capturedRaw
	}
	defaultStart, defaultRaw := captureStartFrame()
	require.False(t, defaultStart.ModelNeutral)
	require.NotContains(t, string(defaultRaw), "model_neutral")

	neutralStart, neutralRaw := captureStartFrame(WithNeutralModelLaunch())
	require.True(t, neutralStart.ModelNeutral)
	require.Contains(t, string(neutralRaw), `"model_neutral":true`)
}

func TestCodexPinnedAndNeutralSelectionAgainstSameRegistry(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}

	p := Policy{
		ID:           "codex-dual",
		Version:      "0.250.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("4", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("4", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
		Args:         []string{"exec", "-m", "gpt-4.1", "--json"},
	}

	skills := "skills-dual"
	permsPinned := "perms-pinned-gpt41"
	permsNeutral := "perms-neutral-o4mini"
	env := "Today is 2026-12-20."
	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{{
			"type":        "function",
			"name":        "lookup",
			"description": "Look up a value.",
			"parameters":  raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
		}},
	}}

	pinnedBase := Fixture{
		Profile:         p.ID,
		Version:         p.Version,
		Codec:           "codex",
		WireModel:       "gpt-4.1",
		SkillsHash:      fingerprint(skills),
		PermissionsHash: fingerprint(permsPinned),
		EnvironmentHash: fingerprint("Today is DATE."),
		DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
		DateReplacement: "DATE",
		WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
		Namespace:       "mcp__tools",
	}

	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(p))
	require.NoError(t, reg.RegisterFixture(pinnedBase))

	// Record a neutral o4-mini run merged into the pinned base fixture.
	makeTurn1 := func(start Start) (string, string, raw) {
		require.True(t, start.ModelNeutral)
		return "/v1/responses", "none", codexTurn1Body(t, "o4-mini", start.Input.Instructions, skills, permsNeutral, env, start.Input.Parts[0], tools)
	}
	makeTurn2 := func(start Start) (string, string, raw) {
		b, err := json.Marshal(record{
			"model":        "o4-mini",
			"instructions": start.Input.Instructions,
			"store":        false,
			"stream":       true,
			"tools":        tools,
			"input": []record{
				{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": permsNeutral}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
				{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
				{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
				{"type": "function_call_output", "call_id": "call_1", "output": []record{
					{"type": "input_text", "text": "Wall time: 0.25 seconds\nOutput:"},
					{"type": "input_text", "text": "synthetic-result"},
				}},
			},
		})
		require.NoError(t, err)
		return "/v1/responses", "none", b
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	merged, _, err := RecordFixture(ctx, RecordOptions{
		Profile:      p.ID,
		Runtime:      runcForTest,
		Model:        "o4-mini",
		ModelNeutral: true,
		Config:       cfg,
		Registry:     reg,
		Base:         &pinnedBase,
		Starter:      simulatedCLIStarter(t, makeTurn1, makeTurn2),
	})
	require.NoError(t, err)
	require.Equal(t, "gpt-4.1", merged.WireModel)
	require.Equal(t, fingerprint(permsPinned), merged.PermissionsHash)
	require.Empty(t, merged.Models["o4-mini"].WireModel, "neutral recording must not store redundant wire_model override")
	require.Equal(t, fingerprint(permsNeutral), merged.Models["o4-mini"].PermissionsHash)

	// Install the merged fixture (and also test with an explicit Models["o4-mini"].WireModel)
	// in the same registry, then verify BOTH pinned and neutral profiles against it.
	for _, tc := range []struct {
		name string
		fix  Fixture
	}{
		{name: "merged_from_neutral_record", fix: merged},
		{name: "with_explicit_model_wire_override", fix: func() Fixture {
			f := merged.clone()
			mf := f.Models["o4-mini"]
			mf.WireModel = "o4-mini"
			f.Models["o4-mini"] = mf
			return f
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, reg.SetFixture(tc.fix))

			in := Input{
				Instructions: "Do research.",
				Parts:        []string{"Research"},
				Model:        "o4-mini",
				MaxTokens:    8192,
				MaxTurns:     2,
				Tools: []Definition{{
					Name:        "lookup",
					Description: "Look up a value.",
					Schema:      raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
				}},
			}
			conv := Conversation{Input: in}
			bodyPinned := codexTurn1Body(t, "gpt-4.1", in.Instructions, skills, permsPinned, env, in.Parts[0], tools)
			bodyNeutral := codexTurn1Body(t, "o4-mini", in.Instructions, skills, permsNeutral, env, in.Parts[0], tools)

			// 1. Pinned profile against the same registry must verify gpt-4.1 + pinned hashes and reject o4-mini.
			pinnedProf, err := reg.Profile(p.ID, runcForTest, "o4-mini", cfg)
			require.NoError(t, err)
			require.NoError(t, pinnedProf.Codec.Verify("/v1/responses", "none", bodyPinned, conv))
			var fault *RequestFault
			require.ErrorAs(t, pinnedProf.Codec.Verify("/v1/responses", "none", bodyNeutral, conv), &fault)
			require.Equal(t, "settings", fault.Category)
			wirePinned, err := pinnedProf.Codec.Encode(Answer{Text: "done"})
			require.NoError(t, err)
			require.Contains(t, string(wirePinned), `\"model\":\"gpt-4.1\"`)

			// 2. Neutral profile against the same registry must verify o4-mini + neutral hashes and reject gpt-4.1.
			neutralProf, err := reg.ProfileWithOptions(p.ID, runcForTest, "o4-mini", cfg, WithNeutralModelLaunch())
			require.NoError(t, err)
			require.NoError(t, neutralProf.Codec.Verify("/v1/responses", "none", bodyNeutral, conv))
			require.ErrorAs(t, neutralProf.Codec.Verify("/v1/responses", "none", bodyPinned, conv), &fault)
			require.Equal(t, "settings", fault.Category)
			wireNeutral, err := neutralProf.Codec.Encode(Answer{Text: "done"})
			require.NoError(t, err)
			require.Contains(t, string(wireNeutral), `\"model\":\"o4-mini\"`)
		})
	}
}

// TestFixtureOnlyWireModelOverridesEndToEnd verifies that fixture-only wire_model overrides
// follow one consistent resolution contract across launch (Start), recording, verification,
// and SSE encoding in a full Host.Run attempt.
func TestFixtureOnlyWireModelOverridesEndToEnd(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}

	// Simulate runner launch model resolution directly from raw Start JSON + Policy:
	// wire_model (if present) overrides launch; otherwise Codex uses policy pin unless model_neutral=true.
	runnerLaunchModel := func(t *testing.T, p Policy, startRaw []byte) (string, string) {
		t.Helper()
		var s struct {
			Input        Input  `json:"input"`
			ModelNeutral bool   `json:"model_neutral"`
			WireModel    string `json:"wire_model"`
		}
		require.NoError(t, json.Unmarshal(startRaw, &s))
		if s.WireModel != "" {
			return s.WireModel, s.WireModel
		}
		if p.CodecName() == "codex" && !s.ModelNeutral {
			if pinned := policyPinnedModel(p.Args); pinned != "" {
				return pinned, ""
			}
		}
		return s.Input.Model, ""
	}

	// Full two-turn simulated CLI starter that reads the raw Start frame, launches with the
	// resolved wire model, checks that turn-1 SSE echoes the same wire model, executes tool + turn 2.
	newCodexAttemptStarter := func(t *testing.T, p Policy, skills, perms, env string, wantWireModel string, sawStartWire *string) Starter {
		t.Helper()
		tools := []record{{
			"type": "namespace",
			"name": "mcp__tools",
			"tools": []record{{
				"type":        "function",
				"name":        "lookup",
				"description": "Look up a value.",
				"parameters":  raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
			}},
		}}
		return &instanceStarter{
			start: func() Instance {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					dec := json.NewDecoder(b)
					var rawStart json.RawMessage
					if err := dec.Decode(&rawStart); err != nil {
						return
					}
					var start Start
					if err := json.Unmarshal(rawStart, &start); err != nil {
						return
					}
					launched, startWire := runnerLaunchModel(t, p, rawStart)
					if sawStartWire != nil {
						*sawStartWire = startWire
					}
					b1 := codexTurn1Body(t, launched, start.Input.Instructions, skills, perms, env, start.Input.Parts[0], tools)
					frame1, _ := json.Marshal(Event{Kind: "infer", ID: 1, Route: "/v1/responses", Query: "none", Body: b1})
					_, _ = fmt.Fprintln(b, string(frame1))
					var resp1 Response
					if err := dec.Decode(&resp1); err != nil || resp1.Kind != "reply" {
						return
					}
					var sse1 string
					if err := json.Unmarshal(resp1.Body, &sse1); err != nil || !strings.Contains(sse1, `"model":"`+wantWireModel+`"`) {
						return
					}
					toolFrame, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: "lookup", Body: raw(`{"query":"test"}`)})
					_, _ = fmt.Fprintln(b, string(toolFrame))
					var resp2 Response
					if err := dec.Decode(&resp2); err != nil || resp2.Kind != "reply" {
						return
					}
					b2, _ := json.Marshal(record{
						"model":        launched,
						"instructions": start.Input.Instructions,
						"store":        false,
						"stream":       true,
						"tools":        tools,
						"input": []record{
							{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
							{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
							{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
							{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
							{"type": "function_call_output", "call_id": "call_1", "output": []record{
								{"type": "input_text", "text": "Wall time: 0.25 seconds\nOutput:"},
								{"type": "input_text", "text": "synthetic-result"},
							}},
						},
					})
					frame2, _ := json.Marshal(Event{Kind: "infer", ID: 3, Route: "/v1/responses", Query: "none", Body: b2})
					_, _ = fmt.Fprintln(b, string(frame2))
					var resp3 Response
					if err := dec.Decode(&resp3); err != nil || resp3.Kind != "reply" {
						return
					}
					var sse2 string
					if err := json.Unmarshal(resp3.Body, &sse2); err != nil || !strings.Contains(sse2, `"model":"`+wantWireModel+`"`) {
						return
					}
					code := 0
					sent := false
					exitF, _ := json.Marshal(Event{Kind: "exited", Reason: "cli_exit", Evidence: &ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
					_, _ = fmt.Fprintln(b, string(exitF))
				}()
				return syntheticInstance{a}
			},
		}
	}

	skills := "skills-wire"
	perms := "perms-wire"
	env := "Today is 2026-12-20."

	cases := []struct {
		name          string
		policyArgs    []string
		fixture       Fixture
		inputModel    string
		modelNeutral  bool
		wantWireModel string
	}{
		{
			name:       "codex_passthrough_policy_with_top_level_fixture_wire_model",
			policyArgs: []string{"exec", "--json"},
			fixture: Fixture{
				Profile:         "codex-wire-test",
				Version:         "0.260.0",
				Codec:           "codex",
				WireModel:       "gpt-4.1-fixture-pin",
				SkillsHash:      fingerprint(skills),
				PermissionsHash: fingerprint(perms),
				EnvironmentHash: fingerprint("Today is DATE."),
				DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
				DateReplacement: "DATE",
				WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
				Namespace:       "mcp__tools",
			},
			inputModel:    "o4-mini",
			modelNeutral:  false,
			wantWireModel: "gpt-4.1-fixture-pin",
		},
		{
			name:       "codex_pinned_policy_overridden_by_top_level_fixture_wire_model",
			policyArgs: []string{"exec", "-m", "gpt-4.1", "--json"},
			fixture: Fixture{
				Profile:         "codex-wire-test",
				Version:         "0.260.0",
				Codec:           "codex",
				WireModel:       "gpt-4.1-override",
				SkillsHash:      fingerprint(skills),
				PermissionsHash: fingerprint(perms),
				EnvironmentHash: fingerprint("Today is DATE."),
				DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
				DateReplacement: "DATE",
				WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
				Namespace:       "mcp__tools",
			},
			inputModel:    "o4-mini",
			modelNeutral:  false,
			wantWireModel: "gpt-4.1-override",
		},
		{
			name:       "codex_passthrough_policy_with_per_model_fixture_wire_model",
			policyArgs: []string{"exec", "--json"},
			fixture: Fixture{
				Profile:         "codex-wire-test",
				Version:         "0.260.0",
				Codec:           "codex",
				SkillsHash:      fingerprint(skills),
				PermissionsHash: fingerprint(perms),
				EnvironmentHash: fingerprint("Today is DATE."),
				DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
				DateReplacement: "DATE",
				WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
				Namespace:       "mcp__tools",
				Models: map[string]ModelFixture{
					"o4-mini": {WireModel: "gpt-5-mini-wire"},
				},
			},
			inputModel:    "o4-mini",
			modelNeutral:  false,
			wantWireModel: "gpt-5-mini-wire",
		},
		{
			name:       "codex_pinned_policy_neutral_launch_with_per_model_fixture_wire_model",
			policyArgs: []string{"exec", "-m", "gpt-4.1", "--json"},
			fixture: Fixture{
				Profile:         "codex-wire-test",
				Version:         "0.260.0",
				Codec:           "codex",
				WireModel:       "gpt-4.1",
				SkillsHash:      fingerprint(skills),
				PermissionsHash: fingerprint(perms),
				EnvironmentHash: fingerprint("Today is DATE."),
				DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
				DateReplacement: "DATE",
				WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
				Namespace:       "mcp__tools",
				Models: map[string]ModelFixture{
					"o4-mini": {WireModel: "gpt-5-mini-wire"},
				},
			},
			inputModel:    "o4-mini",
			modelNeutral:  true,
			wantWireModel: "gpt-5-mini-wire",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{
				ID:           "codex-wire-test",
				Version:      "0.260.0",
				Codec:        "codex",
				SHA256:       strings.Repeat("5", 64),
				SHA256ByArch: map[string]string{"amd64": strings.Repeat("5", 64)},
				Executable:   "/opt/codex",
				Path:         "/v1/responses",
				Credential:   "Authorization",
				Value:        "Bearer placeholder",
				Args:         tc.policyArgs,
			}
			reg := NewRegistry()
			require.NoError(t, reg.RegisterPolicy(p))
			require.NoError(t, reg.RegisterFixture(tc.fixture))

			var opts []ProfileOption
			if tc.modelNeutral {
				opts = append(opts, WithNeutralModelLaunch())
			}
			prof, err := reg.ProfileWithOptions(p.ID, runcForTest, "", cfg, opts...)
			require.NoError(t, err)

			// 1. Real Host.Run attempt must propagate the fixture override to Start, verify, and SSE.
			var sawAttemptWire string
			prof.Starter = newCodexAttemptStarter(t, p, skills, perms, env, tc.wantWireModel, &sawAttemptWire)
			scenario := NewSyntheticScenario(tc.inputModel, nil, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			res, err := (Host{
				Profile:   prof,
				Authority: contextAuthority{},
				Model:     scenario.ModelCallback(nil),
				Tool:      scenario.ToolCallback(nil),
			}).Run(ctx, scenario.Input)
			require.NoError(t, err)
			require.Equal(t, scenario.FinalText, res.Text)
			require.Equal(t, tc.wantWireModel, sawAttemptWire)

			// 2. RecordFixture with the same Base fixture must propagate the fixture override identically.
			var sawRecordWire string
			baseCopy := tc.fixture.clone()
			recFix, _, err := RecordFixture(ctx, RecordOptions{
				Profile:      p.ID,
				Runtime:      runcForTest,
				Model:        tc.inputModel,
				ModelNeutral: tc.modelNeutral,
				Config:       cfg,
				Registry:     reg,
				Base:         &baseCopy,
				Starter:      newCodexAttemptStarter(t, p, skills, perms, env, tc.wantWireModel, &sawRecordWire),
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantWireModel, sawRecordWire)
			if !tc.modelNeutral && tc.fixture.WireModel != "" {
				require.Equal(t, tc.wantWireModel, recFix.WireModel)
			} else {
				require.Equal(t, tc.wantWireModel, recFix.Models[tc.inputModel].WireModel)
			}
		})
	}

	t.Run("claude_per_model_fixture_wire_model", func(t *testing.T) {
		envText := "OS Version: Linux 6.12.0\nEnv: wire"
		reminder := "<system-reminder>\nYou are powered by Sonnet 4.6.\n</system-reminder>"
		billing := "x-anthropic-billing-header: cc_version=2.9.0.abc123; cc_entrypoint=sdk-cli;"
		p := Policy{
			ID:           "claude-wire-test",
			Version:      "2.9.0",
			Codec:        "claude",
			SHA256:       strings.Repeat("6", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("6", 64)},
			Executable:   "/opt/claude",
			Path:         "/v1/messages",
			Query:        "beta=true",
			Credential:   "X-Api-Key",
			Value:        "placeholder",
			Prefix:       "mcp__tools__",
		}
		fix := Fixture{
			Profile:           p.ID,
			Version:           p.Version,
			Codec:             "claude",
			BillingPattern:    `^x-anthropic-billing-header: cc_version=2\.9\.0\.[a-zA-Z0-9]+; cc_entrypoint=sdk-cli;$`,
			SDKIdentity:       "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
			KernelPattern:     `OS Version: Linux [A-Za-z0-9._+-]+`,
			KernelReplacement: "OS Version: Linux KERNEL",
			EnvironmentHash:   fingerprint("OS Version: Linux KERNEL\nEnv: wire"),
			CounterPattern:    `^<system-reminder>\n<total_tokens>[0-9]+ tokens left</total_tokens>\n</system-reminder>$`,
			DatePattern:       `^<system-reminder>\nToday's date is [0-9]{4}-[0-9]{2}-[0-9]{2}\.\n</system-reminder>\n$`,
			Models: map[string]ModelFixture{
				"claude-alias": {WireModel: "claude-sonnet-4-6", Reminder: reminder},
			},
		}
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(p))
		require.NoError(t, reg.RegisterFixture(fix))

		newClaudeAttemptStarter := func(wantWire string, sawStartWire *string) Starter {
			return &instanceStarter{
				start: func() Instance {
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						dec := json.NewDecoder(b)
						var rawStart json.RawMessage
						if err := dec.Decode(&rawStart); err != nil {
							return
						}
						var start Start
						if err := json.Unmarshal(rawStart, &start); err != nil {
							return
						}
						launched, startWire := runnerLaunchModel(t, p, rawStart)
						if sawStartWire != nil {
							*sawStartWire = startWire
						}
						tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
						b1 := claudeTurn1Body(t, launched, envText, reminder, billing, start.Input.Instructions, start.Input.Parts, tools)
						frame1, _ := json.Marshal(Event{Kind: "infer", ID: 1, Route: "/v1/messages", Query: "beta", Body: b1})
						_, _ = fmt.Fprintln(b, string(frame1))
						var resp1 Response
						if err := dec.Decode(&resp1); err != nil || resp1.Kind != "reply" {
							return
						}
						var sse1 string
						if err := json.Unmarshal(resp1.Body, &sse1); err != nil || !strings.Contains(sse1, `"model":"`+wantWire+`"`) {
							return
						}
						toolFrame, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: "lookup", Body: raw(`{"query":"test"}`)})
						_, _ = fmt.Fprintln(b, string(toolFrame))
						var resp2 Response
						if err := dec.Decode(&resp2); err != nil || resp2.Kind != "reply" {
							return
						}
						b2, _ := json.Marshal(record{
							"model":      launched,
							"max_tokens": 8192,
							"stream":     true,
							"thinking":   record{"type": "disabled"},
							"system": []record{
								{"type": "text", "text": billing},
								{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
								{"type": "text", "text": start.Input.Instructions},
							},
							"tools": tools,
							"messages": []record{
								{"role": "user", "content": []record{
									{"type": "text", "text": envText},
									{"type": "text", "text": reminder},
									{"type": "text", "text": "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"},
									{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
									{"type": "text", "text": start.Input.Parts[0]},
								}},
								{"role": "assistant", "content": []record{
									{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"query": "test"}},
								}},
								{"role": "user", "content": []record{
									{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
										{"type": "text", "text": "synthetic-result\n"},
										{"type": "text", "text": "<system-reminder>\n<total_tokens>180000 tokens left</total_tokens>\n</system-reminder>"},
									}},
								}},
							},
						})
						frame2, _ := json.Marshal(Event{Kind: "infer", ID: 3, Route: "/v1/messages", Query: "beta", Body: b2})
						_, _ = fmt.Fprintln(b, string(frame2))
						var resp3 Response
						if err := dec.Decode(&resp3); err != nil || resp3.Kind != "reply" {
							return
						}
						var sse2 string
						if err := json.Unmarshal(resp3.Body, &sse2); err != nil || !strings.Contains(sse2, `"model":"`+wantWire+`"`) {
							return
						}
						code := 0
						sent := false
						exitF, _ := json.Marshal(Event{Kind: "exited", Reason: "cli_exit", Evidence: &ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
						_, _ = fmt.Fprintln(b, string(exitF))
					}()
					return syntheticInstance{a}
				},
			}
		}

		prof, err := reg.Profile(p.ID, runcForTest, "", cfg)
		require.NoError(t, err)
		var sawAttemptWire string
		prof.Starter = newClaudeAttemptStarter("claude-sonnet-4-6", &sawAttemptWire)
		scenario := NewSyntheticScenario("claude-alias", nil, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		res, err := (Host{
			Profile:   prof,
			Authority: contextAuthority{},
			Model:     scenario.ModelCallback(nil),
			Tool:      scenario.ToolCallback(nil),
		}).Run(ctx, scenario.Input)
		require.NoError(t, err)
		require.Equal(t, scenario.FinalText, res.Text)
		require.Equal(t, "claude-sonnet-4-6", sawAttemptWire)

		var sawRecordWire string
		baseCopy := fix.clone()
		recFix, _, err := RecordFixture(ctx, RecordOptions{
			Profile:  p.ID,
			Runtime:  runcForTest,
			Model:    "claude-alias",
			Config:   cfg,
			Registry: reg,
			Base:     &baseCopy,
			Starter:  newClaudeAttemptStarter("claude-sonnet-4-6", &sawRecordWire),
		})
		require.NoError(t, err)
		require.Equal(t, "claude-sonnet-4-6", sawRecordWire)
		require.Equal(t, "claude-sonnet-4-6", recFix.Models["claude-alias"].WireModel)
	})
}

func TestCodexPinnedAndNeutralSameModelBothRecordingOrders(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}

	p := Policy{
		ID:           "codex-same-model",
		Version:      "0.270.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("7", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("7", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
		Args:         []string{"exec", "-m", "gpt-4.1", "--json"},
	}

	skillsPinned := "skills-pinned-gpt41"
	permsPinned := "perms-pinned-gpt41"
	envPinned := "Today is 2026-12-20. Mode=pinned"

	skillsNeutral := "skills-neutral-gpt41"
	permsNeutral := "perms-neutral-gpt41"
	envNeutral := "Today is 2026-12-20. Mode=neutral"

	skillsO4 := "skills-neutral-o4mini"
	permsO4 := "perms-neutral-o4mini"
	envO4 := "Today is 2026-12-20. Mode=o4"

	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{{
			"type":        "function",
			"name":        "lookup",
			"description": "Look up a value.",
			"parameters":  raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
		}},
	}}

	makeStarter := func(wantNeutral bool, wireModel, skills, perms, env string) Starter {
		makeTurn1 := func(start Start) (string, string, raw) {
			require.Equal(t, wantNeutral, start.ModelNeutral)
			return "/v1/responses", "none", codexTurn1Body(t, wireModel, start.Input.Instructions, skills, perms, env, start.Input.Parts[0], tools)
		}
		makeTurn2 := func(start Start) (string, string, raw) {
			b, err := json.Marshal(record{
				"model":        wireModel,
				"instructions": start.Input.Instructions,
				"store":        false,
				"stream":       true,
				"tools":        tools,
				"input": []record{
					{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
					{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
					{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
					{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
					{"type": "function_call_output", "call_id": "call_1", "output": []record{
						{"type": "input_text", "text": "Wall time: 0.25 seconds\nOutput:"},
						{"type": "input_text", "text": "synthetic-result"},
					}},
				},
			})
			require.NoError(t, err)
			return "/v1/responses", "none", b
		}
		return simulatedCLIStarter(t, makeTurn1, makeTurn2)
	}

	assertBothModesVerify := func(t *testing.T, reg *Registry, fix Fixture) {
		t.Helper()
		// Round-trip through FormatFixture + StrictDecode to confirm JSON schema integrity.
		rawFix, err := FormatFixture(fix)
		require.NoError(t, err)
		var decoded Fixture
		require.NoError(t, StrictDecode(rawFix, &decoded))
		require.NoError(t, reg.SetFixture(decoded))

		in := Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        "gpt-4.1",
			MaxTokens:    8192,
			MaxTurns:     2,
			Tools: []Definition{{
				Name:        "lookup",
				Description: "Look up a value.",
				Schema:      raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
			}},
		}
		conv := Conversation{Input: in}
		bodyPinned := codexTurn1Body(t, "gpt-4.1", in.Instructions, skillsPinned, permsPinned, envPinned, in.Parts[0], tools)
		bodyNeutral := codexTurn1Body(t, "gpt-4.1", in.Instructions, skillsNeutral, permsNeutral, envNeutral, in.Parts[0], tools)

		// Pinned profile must accept pinned fingerprints and reject neutral fingerprints.
		pinnedProf, err := reg.Profile(p.ID, runcForTest, "gpt-4.1", cfg)
		require.NoError(t, err)
		require.NoError(t, pinnedProf.Codec.Verify("/v1/responses", "none", bodyPinned, conv))
		var fault *RequestFault
		require.ErrorAs(t, pinnedProf.Codec.Verify("/v1/responses", "none", bodyNeutral, conv), &fault)

		// Pinned profile with a different host label (e.g. o4-mini) must still verify pinned fingerprints.
		inAlt := in
		inAlt.Model = "o4-mini"
		pinnedAlt, err := reg.Profile(p.ID, runcForTest, "o4-mini", cfg)
		require.NoError(t, err)
		require.NoError(t, pinnedAlt.Codec.Verify("/v1/responses", "none", bodyPinned, Conversation{Input: inAlt}))
		require.ErrorAs(t, pinnedAlt.Codec.Verify("/v1/responses", "none", bodyNeutral, Conversation{Input: inAlt}), &fault)

		// Neutral profile requesting gpt-4.1 must accept neutral fingerprints and reject pinned fingerprints.
		neutralProf, err := reg.ProfileWithOptions(p.ID, runcForTest, "gpt-4.1", cfg, WithNeutralModelLaunch())
		require.NoError(t, err)
		require.NoError(t, neutralProf.Codec.Verify("/v1/responses", "none", bodyNeutral, conv))
		require.ErrorAs(t, neutralProf.Codec.Verify("/v1/responses", "none", bodyPinned, conv), &fault)
	}

	t.Run("pinned_then_neutral_for_same_model", func(t *testing.T) {
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(p))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		fix1, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: false,
			Config:       cfg,
			Registry:     reg,
			Starter:      makeStarter(false, "gpt-4.1", skillsPinned, permsPinned, envPinned),
		})
		require.NoError(t, err)

		fix2, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: true,
			Config:       cfg,
			Registry:     reg,
			Base:         &fix1,
			Starter:      makeStarter(true, "gpt-4.1", skillsNeutral, permsNeutral, envNeutral),
		})
		require.NoError(t, err)
		assertBothModesVerify(t, reg, fix2)
	})

	t.Run("neutral_then_pinned_for_same_model_and_neutral_rerecord_preserves_pinned", func(t *testing.T) {
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(p))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		// 1. Neutral gpt-4.1 recorded first (becomes top-level base).
		fix1, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: true,
			Config:       cfg,
			Registry:     reg,
			Starter:      makeStarter(true, "gpt-4.1", skillsNeutral, permsNeutral, envNeutral),
		})
		require.NoError(t, err)

		// 2. Pinned gpt-4.1 recorded second (must not overwrite neutral base or share key).
		fix2, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: false,
			Config:       cfg,
			Registry:     reg,
			Base:         &fix1,
			Starter:      makeStarter(false, "gpt-4.1", skillsPinned, permsPinned, envPinned),
		})
		require.NoError(t, err)
		assertBothModesVerify(t, reg, fix2)

		// 3. Re-recording neutral gpt-4.1 matching the base must NOT delete pinned fingerprints.
		fix3, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: true,
			Config:       cfg,
			Registry:     reg,
			Base:         &fix2,
			Starter:      makeStarter(true, "gpt-4.1", skillsNeutral, permsNeutral, envNeutral),
		})
		require.NoError(t, err)
		assertBothModesVerify(t, reg, fix3)
	})

	t.Run("neutral_other_model_then_pinned_then_neutral_same_model_cleanup", func(t *testing.T) {
		reg := NewRegistry()
		require.NoError(t, reg.RegisterPolicy(p))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		// 1. Neutral o4-mini recorded first (base has o4-mini hashes).
		fix1, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "o4-mini",
			ModelNeutral: true,
			Config:       cfg,
			Registry:     reg,
			Starter:      makeStarter(true, "o4-mini", skillsO4, permsO4, envO4),
		})
		require.NoError(t, err)

		// 2. Pinned gpt-4.1 recorded second.
		fix2, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: false,
			Config:       cfg,
			Registry:     reg,
			Base:         &fix1,
			Starter:      makeStarter(false, "gpt-4.1", skillsPinned, permsPinned, envPinned),
		})
		require.NoError(t, err)

		// 3. Neutral gpt-4.1 recorded third with its own fingerprints.
		fix3, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: true,
			Config:       cfg,
			Registry:     reg,
			Base:         &fix2,
			Starter:      makeStarter(true, "gpt-4.1", skillsNeutral, permsNeutral, envNeutral),
		})
		require.NoError(t, err)
		assertBothModesVerify(t, reg, fix3)

		// 4. Neutral gpt-4.1 re-recorded matching o4-mini base deletes its neutral override
		// while preserving pinned gpt-4.1 fingerprints intact.
		fix4, _, err := RecordFixture(ctx, RecordOptions{
			Profile:      p.ID,
			Runtime:      runcForTest,
			Model:        "gpt-4.1",
			ModelNeutral: true,
			Config:       cfg,
			Registry:     reg,
			Base:         &fix3,
			Starter:      makeStarter(true, "gpt-4.1", skillsO4, permsO4, envO4),
		})
		require.NoError(t, err)
		require.NoError(t, reg.SetFixture(fix4))
		in := Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        "gpt-4.1",
			MaxTokens:    8192,
			MaxTurns:     2,
			Tools: []Definition{{
				Name:        "lookup",
				Description: "Look up a value.",
				Schema:      raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
			}},
		}
		pinnedProf, err := reg.Profile(p.ID, runcForTest, "gpt-4.1", cfg)
		require.NoError(t, err)
		bodyPinned := codexTurn1Body(t, "gpt-4.1", in.Instructions, skillsPinned, permsPinned, envPinned, in.Parts[0], tools)
		require.NoError(t, pinnedProf.Codec.Verify("/v1/responses", "none", bodyPinned, Conversation{Input: in}))
	})
}

// A4: Partial model templates such as openai/{{MODEL}} resolve identically across
// launch, recording, verification, and SSE encoding without redundant fixture overrides.
func TestCodexPartialModelTemplateSharedResolution(t *testing.T) {
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("a", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}

	skills := "skills-partial"
	perms := "perms-partial"
	permsAlt := "perms-partial-o4"
	env := "Today is 2026-12-20."
	tools := []record{{
		"type": "namespace",
		"name": "mcp__tools",
		"tools": []record{{
			"type":        "function",
			"name":        "lookup",
			"description": "Look up a value.",
			"parameters":  raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
		}},
	}}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"split_short", []string{"exec", "-m", "openai/{{MODEL}}", "--json"}},
		{"split_long", []string{"exec", "--model", "openai/{{MODEL}}", "--json"}},
		{"inline_long", []string{"exec", "--model=openai/{{MODEL}}", "--json"}},
		{"inline_short", []string{"exec", "-m=openai/{{MODEL}}", "--json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{
				ID:           "codex-partial",
				Version:      "0.280.0",
				Codec:        "codex",
				SHA256:       strings.Repeat("8", 64),
				SHA256ByArch: map[string]string{"amd64": strings.Repeat("8", 64)},
				Executable:   "/opt/codex",
				Path:         "/v1/responses",
				Credential:   "Authorization",
				Value:        "Bearer placeholder",
				Args:         tc.args,
			}
			fix := Fixture{
				Profile:         p.ID,
				Version:         p.Version,
				Codec:           "codex",
				SkillsHash:      fingerprint(skills),
				PermissionsHash: fingerprint(perms),
				EnvironmentHash: fingerprint("Today is DATE."),
				DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
				DateReplacement: "DATE",
				WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
				Namespace:       "mcp__tools",
			}

			reg := NewRegistry()
			require.NoError(t, reg.RegisterPolicy(p))
			require.NoError(t, reg.RegisterFixture(fix))

			// Verify shared resolver expands the template cleanly in both default and neutral modes.
			resolvedArgs, resolvedModel := ResolveCodexModelArgs(p.Args, "gpt-5", false, false)
			require.Equal(t, "openai/gpt-5", resolvedModel)
			require.NotContains(t, strings.Join(resolvedArgs, " "), "{{MODEL}}")
			require.Contains(t, strings.Join(resolvedArgs, " "), "openai/gpt-5")

			// Exact wire model override replaces the entire partial template value.
			exactArgs, exactModel := ResolveCodexModelArgs(p.Args, "custom-wire", true, true)
			require.Equal(t, "custom-wire", exactModel)
			require.Contains(t, strings.Join(exactArgs, " "), "custom-wire")
			require.NotContains(t, strings.Join(exactArgs, " "), "openai/custom-wire")

			// Unbound codec with empty model must fail closed on Encode instead of emitting "openai/".
			prof, err := reg.Profile(p.ID, runcForTest, "", cfg)
			require.NoError(t, err)
			_, err = prof.Codec.Encode(Answer{Model: "rogue", Text: "done"})
			require.ErrorIs(t, err, ErrResponse)

			// Verify rejects bare "gpt-5" and accepts expanded "openai/gpt-5" without fixture wire_model.
			in := Input{
				Instructions: "Do research.",
				Parts:        []string{"Research"},
				Model:        "gpt-5",
				MaxTokens:    8192,
				MaxTurns:     2,
				Tools: []Definition{{
					Name:        "lookup",
					Description: "Look up a value.",
					Schema:      raw(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
				}},
			}
			bodyExpanded := codexTurn1Body(t, "openai/gpt-5", in.Instructions, skills, perms, env, in.Parts[0], tools)
			bodyBare := codexTurn1Body(t, "gpt-5", in.Instructions, skills, perms, env, in.Parts[0], tools)
			require.NoError(t, prof.Codec.Verify("/v1/responses", "none", bodyExpanded, Conversation{Input: in}))
			var fault *RequestFault
			require.ErrorAs(t, prof.Codec.Verify("/v1/responses", "none", bodyBare, Conversation{Input: in}), &fault)
			require.Equal(t, "settings", fault.Category)

			// Full Host.Run attempt uses Start.WireModel == "" and verifies + encodes "openai/gpt-5".
			makeAttemptStarter := func(wantWire string, curPerms string, sawStartWire *string) Starter {
				return &instanceStarter{
					start: func() Instance {
						a, b := net.Pipe()
						go func() {
							defer b.Close()
							dec := json.NewDecoder(b)
							var start Start
							if err := dec.Decode(&start); err != nil {
								return
							}
							if sawStartWire != nil {
								*sawStartWire = start.WireModel
							}
							launchModel := start.Input.Model
							exact := false
							if start.WireModel != "" {
								launchModel = start.WireModel
								exact = true
							}
							_, launched := ResolveCodexModelArgs(p.Args, launchModel, start.ModelNeutral || exact, exact)
							b1 := codexTurn1Body(t, launched, start.Input.Instructions, skills, curPerms, env, start.Input.Parts[0], tools)
							f1, _ := json.Marshal(Event{Kind: "infer", ID: 1, Route: "/v1/responses", Query: "none", Body: b1})
							_, _ = fmt.Fprintln(b, string(f1))
							var resp1 Response
							if err := dec.Decode(&resp1); err != nil || resp1.Kind != "reply" {
								return
							}
							var sse1 string
							if err := json.Unmarshal(resp1.Body, &sse1); err != nil || !strings.Contains(sse1, `"model":"`+wantWire+`"`) {
								return
							}
							tf, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: "lookup", Body: raw(`{"query":"test"}`)})
							_, _ = fmt.Fprintln(b, string(tf))
							var resp2 Response
							if err := dec.Decode(&resp2); err != nil || resp2.Kind != "reply" {
								return
							}
							b2, _ := json.Marshal(record{
								"model":        launched,
								"instructions": start.Input.Instructions,
								"store":        false,
								"stream":       true,
								"tools":        tools,
								"input": []record{
									{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": curPerms}}},
									{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
									{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
									{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
									{"type": "function_call_output", "call_id": "call_1", "output": []record{
										{"type": "input_text", "text": "Wall time: 0.25 seconds\nOutput:"},
										{"type": "input_text", "text": "synthetic-result"},
									}},
								},
							})
							f2, _ := json.Marshal(Event{Kind: "infer", ID: 3, Route: "/v1/responses", Query: "none", Body: b2})
							_, _ = fmt.Fprintln(b, string(f2))
							var resp3 Response
							if err := dec.Decode(&resp3); err != nil || resp3.Kind != "reply" {
								return
							}
							var sse2 string
							if err := json.Unmarshal(resp3.Body, &sse2); err != nil || !strings.Contains(sse2, `"model":"`+wantWire+`"`) {
								return
							}
							code := 0
							sent := false
							exitF, _ := json.Marshal(Event{Kind: "exited", Reason: "cli_exit", Evidence: &ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
							_, _ = fmt.Fprintln(b, string(exitF))
						}()
						return syntheticInstance{a}
					},
				}
			}

			var sawStartWire string
			prof.Starter = makeAttemptStarter("openai/gpt-5", perms, &sawStartWire)
			scenario := NewSyntheticScenario("gpt-5", nil, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			res, err := (Host{
				Profile:   prof,
				Authority: contextAuthority{},
				Model:     scenario.ModelCallback(nil),
				Tool:      scenario.ToolCallback(nil),
			}).Run(ctx, scenario.Input)
			require.NoError(t, err)
			require.Equal(t, scenario.FinalText, res.Text)
			require.Empty(t, sawStartWire, "policy partial template should not require a Start.WireModel override")

			// Recording fresh and merging a second model must NOT store redundant wire_model overrides.
			rec1, _, err := RecordFixture(ctx, RecordOptions{
				Profile:  p.ID,
				Runtime:  runcForTest,
				Model:    "gpt-5",
				Config:   cfg,
				Registry: reg,
				Starter:  makeAttemptStarter("openai/gpt-5", perms, nil),
			})
			require.NoError(t, err)
			require.Empty(t, rec1.WireModel)
			require.Nil(t, rec1.Models)

			rec2, _, err := RecordFixture(ctx, RecordOptions{
				Profile:  p.ID,
				Runtime:  runcForTest,
				Model:    "o4-mini",
				Config:   cfg,
				Registry: reg,
				Base:     &rec1,
				Starter:  makeAttemptStarter("openai/o4-mini", permsAlt, nil),
			})
			require.NoError(t, err)
			require.Empty(t, rec2.WireModel)
			require.Empty(t, rec2.Models["o4-mini"].WireModel)
			require.Equal(t, fingerprint(permsAlt), rec2.Models["o4-mini"].PermissionsHash)

			// An explicit per-model fixture wire_model override still overrides the partial template via Start.WireModel.
			overrideFix := fix.clone()
			overrideFix.Models = map[string]ModelFixture{"gpt-5": {WireModel: "custom-wire-5"}}
			require.NoError(t, reg.SetFixture(overrideFix))
			overrideProf, err := reg.Profile(p.ID, runcForTest, "", cfg)
			require.NoError(t, err)
			var sawOverrideWire string
			overrideProf.Starter = makeAttemptStarter("custom-wire-5", perms, &sawOverrideWire)
			resOverride, err := (Host{
				Profile:   overrideProf,
				Authority: contextAuthority{},
				Model:     scenario.ModelCallback(nil),
				Tool:      scenario.ToolCallback(nil),
			}).Run(ctx, scenario.Input)
			require.NoError(t, err)
			require.Equal(t, scenario.FinalText, resOverride.Text)
			require.Equal(t, "custom-wire-5", sawOverrideWire)
		})
	}
}

// A4: Substituting {{MODEL}} in an unrelated argument must not suppress inserting
// a missing model flag or break wire-model resolution.
func TestCodexUnrelatedPlaceholderAndModelFlagDetection(t *testing.T) {
	// Unrelated placeholder without a model flag substitutes the placeholder AND appends -m <model>.
	args, resolved := ResolveCodexModelArgs([]string{"exec", "-c", `profile_tag="{{MODEL}}"`, "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "-c", `profile_tag="gpt-5"`, "--json", "-m", "gpt-5"}, args)
	require.Equal(t, "gpt-5", resolved)

	// Unrelated placeholder with exactWireModel=true also appends -m <wireModel>.
	argsExact, resolvedExact := ResolveCodexModelArgs([]string{"exec", "--tag={{MODEL}}", "--json"}, "wire-override", true, true)
	require.Equal(t, []string{"exec", "--tag=wire-override", "--json", "-m", "wire-override"}, argsExact)
	require.Equal(t, "wire-override", resolvedExact)

	// Unrelated placeholder alongside a partial model template substitutes both without appending a duplicate -m.
	argsBoth, resolvedBoth := ResolveCodexModelArgs([]string{"exec", "--tag={{MODEL}}", "-m", "openai/{{MODEL}}", "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--tag=gpt-5", "-m", "openai/gpt-5", "--json"}, argsBoth)
	require.Equal(t, "openai/gpt-5", resolvedBoth)

	// Unrelated placeholder alongside a pinned model flag substitutes the placeholder and preserves/overrides the pin without duplicating -m.
	argsPinned, resolvedPinned := ResolveCodexModelArgs([]string{"exec", "--tag={{MODEL}}", "-m", "gpt-4.1", "--json"}, "gpt-5", false, false)
	require.Equal(t, []string{"exec", "--tag=gpt-5", "-m", "gpt-4.1", "--json"}, argsPinned)
	require.Equal(t, "gpt-4.1", resolvedPinned)

	argsNeutral, resolvedNeutral := ResolveCodexModelArgs([]string{"exec", "--tag={{MODEL}}", "-m", "gpt-4.1", "--json"}, "gpt-5", true, false)
	require.Equal(t, []string{"exec", "--tag=gpt-5", "-m", "gpt-5", "--json"}, argsNeutral)
	require.Equal(t, "gpt-5", resolvedNeutral)

	// Verify codec wire-model resolution agrees when a policy has an unrelated placeholder and no model flag.
	p := Policy{
		ID:           "codex-unrelated-placeholder",
		Version:      "0.281.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("9", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("9", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
		Args:         []string{"exec", "-c", `profile_tag="{{MODEL}}"`, "--json"},
	}
	require.Equal(t, "gpt-5", defaultPolicyLaunchModel(p, "gpt-5", false))
	wireModel, pinned := resolveWireModel(p, Fixture{}, "gpt-5", false)
	require.Equal(t, "gpt-5", wireModel)
	require.False(t, pinned)
	require.Empty(t, defaultPolicyLaunchModel(p, "", false))
}

func TestResolveWireModelPrecedenceAndPinStatus(t *testing.T) {
	codexPinnedPolicy := Policy{
		ID:           "codex-pinned",
		Version:      "0.281.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("a", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
		Args:         []string{"exec", "-m", "policy-pinned", "--json"},
	}
	codexTemplatePolicy := codexPinnedPolicy
	codexTemplatePolicy.Args = []string{"exec", "-m", "openai/{{MODEL}}", "--json"}

	claudePolicy := Policy{
		ID:           "claude-test",
		Version:      "1.0.0",
		Codec:        "claude",
		SHA256:       strings.Repeat("b", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("b", 64)},
		Executable:   "/opt/claude",
		Path:         "/v1/messages",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Args:         []string{"-p"},
	}

	fullCodexFixture := Fixture{
		WireModel: "top-pinned",
		Pinned:    &ModelFixture{WireModel: "struct-pinned", PermissionsHash: "pinned-perms"},
		Models: map[string]ModelFixture{
			"gpt-5": {WireModel: "model-wire", PermissionsHash: "model-perms"},
		},
	}

	for _, tc := range []struct {
		name         string
		policy       Policy
		fixture      Fixture
		model        string
		modelNeutral bool
		wantModel    string
		wantPinned   bool
	}{
		{
			name:       "codex_pinned_struct_wins_over_top_and_policy",
			policy:     codexPinnedPolicy,
			fixture:    fullCodexFixture,
			model:      "gpt-5",
			wantModel:  "struct-pinned",
			wantPinned: true,
		},
		{
			name:       "codex_top_wire_model_wins_over_policy",
			policy:     codexPinnedPolicy,
			fixture:    Fixture{WireModel: "top-pinned", Models: fullCodexFixture.Models},
			model:      "gpt-5",
			wantModel:  "top-pinned",
			wantPinned: true,
		},
		{
			name:       "codex_policy_pin_used_when_no_fixture_pin",
			policy:     codexPinnedPolicy,
			fixture:    Fixture{Models: fullCodexFixture.Models},
			model:      "gpt-5",
			wantModel:  "policy-pinned",
			wantPinned: true,
		},
		{
			name:         "codex_neutral_ignores_all_pins_and_uses_model_fixture",
			policy:       codexPinnedPolicy,
			fixture:      fullCodexFixture,
			model:        "gpt-5",
			modelNeutral: true,
			wantModel:    "model-wire",
			wantPinned:   false,
		},
		{
			name:         "codex_neutral_falls_back_to_policy_launch_model",
			policy:       codexPinnedPolicy,
			fixture:      Fixture{},
			model:        "gpt-5",
			modelNeutral: true,
			wantModel:    "gpt-5",
			wantPinned:   false,
		},
		{
			name:       "codex_template_uses_model_override_not_pinned",
			policy:     codexTemplatePolicy,
			fixture:    Fixture{Models: fullCodexFixture.Models},
			model:      "gpt-5",
			wantModel:  "model-wire",
			wantPinned: false,
		},
		{
			name:       "codex_template_expands_placeholder_not_pinned",
			policy:     codexTemplatePolicy,
			fixture:    Fixture{},
			model:      "gpt-5",
			wantModel:  "openai/gpt-5",
			wantPinned: false,
		},
		{
			name:       "claude_model_override_not_pinned",
			policy:     claudePolicy,
			fixture:    Fixture{Models: map[string]ModelFixture{"sonnet": {WireModel: "claude-sonnet-wire"}}},
			model:      "sonnet",
			wantModel:  "claude-sonnet-wire",
			wantPinned: false,
		},
		{
			name:       "claude_passthrough_not_pinned",
			policy:     claudePolicy,
			fixture:    Fixture{},
			model:      "sonnet",
			wantModel:  "sonnet",
			wantPinned: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotModel, gotPinned := resolveWireModel(tc.policy, tc.fixture, tc.model, tc.modelNeutral)
			require.Equal(t, tc.wantModel, gotModel)
			require.Equal(t, tc.wantPinned, gotPinned)
		})
	}

	// Verify wireCodec consolidates label fallback across resolveWireModel, launchWireModel and codexModelFixture.
	pinnedCodec := &wireCodec{
		policy:  codexPinnedPolicy,
		fixture: fullCodexFixture,
		label:   "gpt-5",
	}
	gotWire, gotPinned := pinnedCodec.resolveWireModel("")
	require.Equal(t, "struct-pinned", gotWire)
	require.True(t, gotPinned)
	require.Equal(t, "struct-pinned", pinnedCodec.launchWireModel(""))
	mf, ok := pinnedCodec.codexModelFixture("")
	require.True(t, ok)
	require.Equal(t, "pinned-perms", mf.PermissionsHash)

	neutralCodec := &wireCodec{
		policy:       codexPinnedPolicy,
		fixture:      fullCodexFixture,
		label:        "gpt-5",
		modelNeutral: true,
	}
	gotWire, gotPinned = neutralCodec.resolveWireModel("")
	require.Equal(t, "model-wire", gotWire)
	require.False(t, gotPinned)
	require.Equal(t, "model-wire", neutralCodec.launchWireModel(""))
	mf, ok = neutralCodec.codexModelFixture("")
	require.True(t, ok)
	require.Equal(t, "model-perms", mf.PermissionsHash)

	claudeCodec := &wireCodec{
		policy:  claudePolicy,
		fixture: Fixture{Models: map[string]ModelFixture{"sonnet": {WireModel: "claude-sonnet-wire"}}},
		label:   "sonnet",
	}
	gotWire, gotPinned = claudeCodec.resolveWireModel("")
	require.Equal(t, "claude-sonnet-wire", gotWire)
	require.False(t, gotPinned)
	require.Equal(t, "claude-sonnet-wire", claudeCodec.launchWireModel(""))
}

// A4: Launch argument resolution and pinned-model detection share one Codex
// model-flag parser so all four flag forms and boundary edge cases stay in lockstep.
func TestCodexModelFlagSharedParserParity(t *testing.T) {
	// Directly verify the shared parser recognizes all four forms and boundary cases.
	for _, tc := range []struct {
		name     string
		args     []string
		idx      int
		wantOK   bool
		wantPref string
		wantVal  string
		wantHasV bool
		wantValI int
		wantNext int
	}{
		{"inline_long", []string{"exec", "--model=gpt-4.1"}, 1, true, "--model=", "gpt-4.1", true, 1, 2},
		{"inline_short", []string{"exec", "-m=gpt-4.1"}, 1, true, "-m=", "gpt-4.1", true, 1, 2},
		{"split_long", []string{"exec", "--model", "gpt-4.1"}, 1, true, "", "gpt-4.1", true, 2, 3},
		{"split_short", []string{"exec", "-m", "gpt-4.1"}, 1, true, "", "gpt-4.1", true, 2, 3},
		{"inline_empty", []string{"exec", "--model="}, 1, true, "--model=", "", true, 1, 2},
		{"trailing_split_short", []string{"exec", "-m"}, 1, true, "", "", false, -1, 2},
		{"trailing_split_long", []string{"exec", "--model"}, 1, true, "", "", false, -1, 2},
		{"non_model_flag", []string{"exec", "--json"}, 1, false, "", "", false, 0, 0},
	} {
		t.Run("parse_"+tc.name, func(t *testing.T) {
			m, ok := parseCodexModelFlag(tc.args, tc.idx)
			require.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				require.Equal(t, tc.wantPref, m.prefix)
				require.Equal(t, tc.wantVal, m.value)
				require.Equal(t, tc.wantHasV, m.hasValue)
				require.Equal(t, tc.wantValI, m.valIdx)
				require.Equal(t, tc.wantNext, m.next)
			}
		})
	}

	// Verify ResolveCodexModelArgs, policyCodexModelFlag, and policyPinnedModel agree across all forms and edge cases.
	for _, tc := range []struct {
		name        string
		args        []string
		wantFlagVal string
		wantFound   bool
		wantPinned  string
		wantDefault string
		wantNeutral string
	}{
		{"split_short_pinned", []string{"exec", "-m", "gpt-4.1", "--json"}, "gpt-4.1", true, "gpt-4.1", "gpt-4.1", "gpt-5"},
		{"split_long_pinned", []string{"exec", "--model", "gpt-4.1", "--json"}, "gpt-4.1", true, "gpt-4.1", "gpt-4.1", "gpt-5"},
		{"inline_short_pinned", []string{"exec", "-m=gpt-4.1", "--json"}, "gpt-4.1", true, "gpt-4.1", "gpt-4.1", "gpt-5"},
		{"inline_long_pinned", []string{"exec", "--model=gpt-4.1", "--json"}, "gpt-4.1", true, "gpt-4.1", "gpt-4.1", "gpt-5"},
		{"pinned_then_template", []string{"exec", "-m", "gpt-4.1", "--model=openai/{{MODEL}}"}, "openai/{{MODEL}}", true, "", "openai/gpt-5", "openai/gpt-5"},
		{"template_then_pinned", []string{"exec", "--model={{MODEL}}", "-m=gpt-4.1"}, "gpt-4.1", true, "gpt-4.1", "gpt-4.1", "gpt-5"},
		{"value_resembles_flag", []string{"exec", "-m", "-m=literal"}, "-m=literal", true, "-m=literal", "-m=literal", "gpt-5"},
		{"pinned_then_empty_inline", []string{"exec", "-m", "gpt-4.1", "--model="}, "", true, "", "", "gpt-5"},
		{"pinned_then_trailing_bare", []string{"exec", "-m", "gpt-4.1", "--model"}, "gpt-4.1", true, "gpt-4.1", "gpt-4.1", "gpt-5"},
		{"only_trailing_bare", []string{"exec", "--model"}, "", false, "", "", ""},
		{"no_flag", []string{"exec", "--json"}, "", false, "", "gpt-5", "gpt-5"},
	} {
		t.Run("parity_"+tc.name, func(t *testing.T) {
			gotVal, gotFound := policyCodexModelFlag(tc.args)
			require.Equal(t, tc.wantFlagVal, gotVal)
			require.Equal(t, tc.wantFound, gotFound)
			require.Equal(t, tc.wantPinned, policyPinnedModel(tc.args))

			_, gotDefault := ResolveCodexModelArgs(tc.args, "gpt-5", false, false)
			require.Equal(t, tc.wantDefault, gotDefault)

			_, gotNeutral := ResolveCodexModelArgs(tc.args, "gpt-5", true, false)
			require.Equal(t, tc.wantNeutral, gotNeutral)
		})
	}
}
