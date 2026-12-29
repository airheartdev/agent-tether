package agenttether

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type instanceStarter struct {
	start func() Instance
}

func (f *instanceStarter) Start(_ context.Context, _ Isolation) (Instance, error) {
	return f.start(), nil
}

// simulatedCLIStarter runs an in-memory scripted CLI peer over net.Pipe with zero network or Docker.
func simulatedCLIStarter(t *testing.T, turn1, turn2 func(Start) (route, query string, body raw)) Starter {
	t.Helper()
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
				r1, q1, b1 := turn1(start)
				frame1, _ := json.Marshal(Event{Kind: "infer", ID: 1, Route: r1, Query: q1, Body: b1})
				_, _ = fmt.Fprintln(b, string(frame1))
				var resp1 Response
				if err := dec.Decode(&resp1); err != nil {
					return
				}
				toolFrame, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: "lookup", Body: raw(`{"query":"test"}`)})
				_, _ = fmt.Fprintln(b, string(toolFrame))
				var resp2 Response
				if err := dec.Decode(&resp2); err != nil {
					return
				}
				r2, q2, b2 := turn2(start)
				frame2, _ := json.Marshal(Event{Kind: "infer", ID: 3, Route: r2, Query: q2, Body: b2})
				_, _ = fmt.Fprintln(b, string(frame2))
				var resp3 Response
				if err := dec.Decode(&resp3); err != nil {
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

// A3: Recording a new Claude CLI version produces a reviewable fixture that verifies the new CLI without editing Go code.
func TestRecordFixtureClaudeUpgrade(t *testing.T) {
	reg := NewRegistry()
	p := Policy{
		ID:           "claude-next",
		Version:      "2.2.0",
		Codec:        "claude",
		SHA256:       strings.Repeat("5", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("5", 64)},
		Executable:   "/opt/claude",
		Path:         "/v1/messages",
		Query:        "beta=true",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "mcp__tools__",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	envText := "OS Version: Linux 6.14.2-new\nNew CLI environment text"
	reminder := "<system-reminder>\nYou are powered by the model named Opus 4.6. The exact model ID is claude-opus-4-6. Assistant knowledge cutoff is January 2026.\n</system-reminder>"
	billing := "x-anthropic-billing-header: cc_version=2.2.0.abc987; cc_entrypoint=sdk-cli;"

	makeTurn1 := func(start Start) (string, string, raw) {
		tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
		return "/v1/messages", "beta", claudeTurn1Body(t, start.Input.Model, envText, reminder, billing, start.Input.Instructions, start.Input.Parts, tools)
	}
	makeTurn2 := func(start Start) (string, string, raw) {
		tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
		b, err := json.Marshal(record{
			"model":      start.Input.Model,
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
		require.NoError(t, err)
		return "/v1/messages", "beta", b
	}

	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	fix, captures, err := RecordFixture(ctx, RecordOptions{
		Profile:  "claude-next",
		Runtime:  runcForTest,
		Model:    "claude-opus-4-6",
		Config:   cfg,
		Registry: reg,
		Starter:  simulatedCLIStarter(t, makeTurn1, makeTurn2),
	})
	require.NoError(t, err)
	require.Len(t, captures, 2)
	require.Equal(t, "claude-next", fix.Profile)
	require.Equal(t, "2.2.0", fix.Version)
	require.Equal(t, fingerprint("OS Version: Linux KERNEL\nNew CLI environment text"), fix.EnvironmentHash)
	require.Equal(t, reminder, fix.Models["claude-opus-4-6"].Reminder)
	require.Contains(t, fix.BillingPattern, `2\.2\.0\.`)

	// Formatted fixture round-trips through StrictDecode cleanly.
	formatted, err := FormatFixture(fix)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(string(formatted), "\n"))
	var decoded Fixture
	require.NoError(t, StrictDecode(formatted, &decoded))
	require.Equal(t, fix, decoded)

	// Registering the recorded fixture lets the real codec verify the new CLI version with no Go edits.
	require.NoError(t, reg.RegisterFixture(decoded))
	prof, err := reg.Profile("claude-next", runcForTest, "", cfg)
	require.NoError(t, err)
	for _, cap := range captures {
		require.NoError(t, prof.Codec.Verify(cap.Route, cap.Query, cap.Body, cap.Expected))
	}
}

// A3: Recording a new Codex CLI version captures permissions, skills and environment hashes.
func TestRecordFixtureCodexUpgrade(t *testing.T) {
	reg := NewRegistry()
	p := Policy{
		ID:           "codex-next",
		Version:      "0.160.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("6", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("6", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	skills := "codex-0.160-skills"
	perms := "codex-0.160-permissions"
	env := "Current date: 2026-12-20\nSandbox: read-only"

	makeTools := func(start Start) []record {
		return []record{{
			"type": "namespace",
			"name": "mcp__tools",
			"tools": []record{{
				"type":        "function",
				"name":        "lookup",
				"description": start.Input.Tools[0].Description,
				"parameters":  json.RawMessage(start.Input.Tools[0].Schema),
			}},
		}}
	}
	makeTurn1 := func(start Start) (string, string, raw) {
		return "/v1/responses", "none", codexTurn1Body(t, "gpt-4.1", start.Input.Instructions, skills, perms, env, start.Input.Parts[0], makeTools(start))
	}
	makeTurn2 := func(start Start) (string, string, raw) {
		b, err := json.Marshal(record{
			"model":        "gpt-4.1",
			"instructions": start.Input.Instructions,
			"store":        false,
			"stream":       true,
			"tools":        makeTools(start),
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

	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	fix, captures, err := RecordFixture(ctx, RecordOptions{
		Profile:  "codex-next",
		Runtime:  runcForTest,
		Model:    "gpt-4.1",
		Config:   cfg,
		Registry: reg,
		Starter:  simulatedCLIStarter(t, makeTurn1, makeTurn2),
	})
	require.NoError(t, err)
	require.Len(t, captures, 2)
	require.Empty(t, fix.WireModel)
	require.Equal(t, fingerprint(skills), fix.SkillsHash)
	require.Equal(t, fingerprint(perms), fix.PermissionsHash)
	require.Equal(t, fingerprint("Current date: DATE\nSandbox: read-only"), fix.EnvironmentHash)

	require.NoError(t, reg.RegisterFixture(fix))
	prof, err := reg.Profile("codex-next", runcForTest, "", cfg)
	require.NoError(t, err)
	for _, cap := range captures {
		require.NoError(t, prof.Codec.Verify(cap.Route, cap.Query, cap.Body, cap.Expected))
	}
}

func TestExtractFixtureReplacesAndRemovesObsoleteModelOverrides(t *testing.T) {
	t.Run("claude_replaces_obsolete_model_fields", func(t *testing.T) {
		p := Policy{ID: "claude-merge", Version: "2.9.0", Codec: "claude", Prefix: "mcp__tools__"}
		envText := "OS Version: Linux 6.14.0\nEnv: base"
		envHash := fingerprint("OS Version: Linux KERNEL\nEnv: base")
		newReminder := "<system-reminder>\nOpus new reminder.\n</system-reminder>"
		sonnetReminder := "<system-reminder>\nSonnet preserved.\n</system-reminder>"
		billing := "x-anthropic-billing-header: cc_version=2.9.0.abc123; cc_entrypoint=sdk-cli;"

		base := &Fixture{
			Profile:         "claude-merge",
			Version:         "2.9.0",
			Codec:           "claude",
			EnvironmentHash: envHash,
			Models: map[string]ModelFixture{
				"claude-sonnet-4-6": {Reminder: sonnetReminder},
				"claude-opus-4-6": {
					Reminder:        "stale reminder",
					ReminderPattern: "^stale pattern$",
					WireModel:       "stale-wire-model",
					EnvironmentHash: "stale-env-hash",
				},
			},
		}
		tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
		body := claudeTurn1Body(t, "claude-opus-4-6", envText, newReminder, billing, "Do research.", []string{"Research"}, tools)

		fix, err := ExtractFixture(p, "claude-opus-4-6", []RecordedRequest{{Turn: 1, Route: "/v1/messages", Query: "beta", Body: body}}, base)
		require.NoError(t, err)
		require.Equal(t, ModelFixture{Reminder: newReminder}, fix.Models["claude-opus-4-6"])
		require.Equal(t, ModelFixture{Reminder: sonnetReminder}, fix.Models["claude-sonnet-4-6"])
	})

	t.Run("codex_replaces_and_removes_obsolete_model_overrides", func(t *testing.T) {
		p := Policy{ID: "codex-merge", Version: "0.200.0", Codec: "codex"}
		skills := "skills-base"
		skillsAlt := "skills-alt"
		perms := "perms-base"
		env := "Today is 2026-12-20."
		tools := []record{{
			"type":  "namespace",
			"name":  "mcp__tools",
			"tools": []record{{"type": "function", "name": "lookup", "description": "Look up.", "parameters": record{"type": "object"}}},
		}}
		base := &Fixture{
			Profile:         "codex-merge",
			Version:         "0.200.0",
			Codec:           "codex",
			SkillsHash:      fingerprint(skills),
			PermissionsHash: fingerprint(perms),
			EnvironmentHash: fingerprint("Today is DATE."),
			DatePattern:     `[0-9]{4}-[0-9]{2}-[0-9]{2}`,
			DateReplacement: "DATE",
			WallPattern:     `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`,
			Namespace:       "mcp__tools",
			Models: map[string]ModelFixture{
				"o4-mini": {PermissionsHash: "stale-perms", WireModel: "stale-wire"},
				"gpt-5":   {SkillsHash: "gpt5-skills"},
			},
		}

		// Re-record o4-mini with only a skills diff: stale perms and wire_model must be gone.
		bodyAlt := codexTurn1Body(t, "o4-mini", "Do research.", skillsAlt, perms, env, "Research", tools)
		fix1, err := ExtractFixture(p, "o4-mini", []RecordedRequest{{Turn: 1, Route: "/v1/responses", Query: "none", Body: bodyAlt}}, base)
		require.NoError(t, err)
		require.Equal(t, ModelFixture{SkillsHash: fingerprint(skillsAlt)}, fix1.Models["o4-mini"])
		require.Equal(t, ModelFixture{SkillsHash: "gpt5-skills"}, fix1.Models["gpt-5"])

		// Re-record o4-mini matching the base identically: its entry must be removed.
		bodyBase := codexTurn1Body(t, "o4-mini", "Do research.", skills, perms, env, "Research", tools)
		fix2, err := ExtractFixture(p, "o4-mini", []RecordedRequest{{Turn: 1, Route: "/v1/responses", Query: "none", Body: bodyBase}}, &fix1)
		require.NoError(t, err)
		_, stillPresent := fix2.Models["o4-mini"]
		require.False(t, stillPresent, "obsolete codex model override must be removed")
		require.Equal(t, ModelFixture{SkillsHash: "gpt5-skills"}, fix2.Models["gpt-5"])

		// Re-record the last remaining model matching base: Models map becomes nil.
		bodyGPT5 := codexTurn1Body(t, "gpt-5", "Do research.", skills, perms, env, "Research", tools)
		fix3, err := ExtractFixture(p, "gpt-5", []RecordedRequest{{Turn: 1, Route: "/v1/responses", Query: "none", Body: bodyGPT5}}, &fix2)
		require.NoError(t, err)
		require.Nil(t, fix3.Models)
	})
}

func TestRecordFixtureDerivesPatternsFromChangedCLIShapes(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}

	t.Run("claude_changed_kernel_counter_and_date_shapes", func(t *testing.T) {
		reg := NewRegistry()
		p := Policy{
			ID:           "claude-reshaped",
			Version:      "3.0.0",
			Codec:        "claude",
			SHA256:       strings.Repeat("7", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("7", 64)},
			Executable:   "/opt/claude",
			Path:         "/v1/messages",
			Query:        "beta=true",
			Credential:   "X-Api-Key",
			Value:        "placeholder",
			Prefix:       "mcp__tools__",
		}
		require.NoError(t, reg.RegisterPolicy(p))

		envText := "Kernel release: Linux 7.1.0-custom\nHost: sandbox"
		reminder := "<system-reminder>Reshaped Claude model.</system-reminder>"
		billing := "x-anthropic-billing-header: cc_version=3.0.0.xyz; cc_entrypoint=sdk-cli;"
		counter1 := "<budget>190000 remaining</budget>"
		counter2 := "<budget>180000 remaining</budget>"
		dateBlock := "<clock>Current date: 2026-12-20</clock>"

		makeBody := func(start Start, env, counter, date string, withHistory bool) raw {
			tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
			msgs := []record{{"role": "user", "content": []record{
				{"type": "text", "text": env},
				{"type": "text", "text": reminder},
				{"type": "text", "text": counter},
				{"type": "text", "text": date},
				{"type": "text", "text": start.Input.Parts[0]},
			}}}
			if withHistory {
				msgs = append(msgs,
					record{"role": "assistant", "content": []record{
						{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"query": "test"}},
					}},
					record{"role": "user", "content": []record{
						{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
							{"type": "text", "text": "synthetic-result\n"},
							{"type": "text", "text": counter2},
						}},
					}},
				)
			}
			b, err := json.Marshal(record{
				"model":      start.Input.Model,
				"max_tokens": 8192,
				"stream":     true,
				"thinking":   record{"type": "disabled"},
				"system": []record{
					{"type": "text", "text": billing},
					{"type": "text", "text": "Claude SDK v3."},
					{"type": "text", "text": start.Input.Instructions},
				},
				"tools":    tools,
				"messages": msgs,
			})
			require.NoError(t, err)
			return b
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		fix, captures, err := RecordFixture(ctx, RecordOptions{
			Profile:  "claude-reshaped",
			Runtime:  runcForTest,
			Model:    "claude-v3",
			Config:   cfg,
			Registry: reg,
			Starter: simulatedCLIStarter(t,
				func(start Start) (string, string, raw) {
					return "/v1/messages", "beta", makeBody(start, envText, counter1, dateBlock, false)
				},
				func(start Start) (string, string, raw) {
					return "/v1/messages", "beta", makeBody(start, envText, counter1, dateBlock, true)
				},
			),
		})
		require.NoError(t, err)
		require.Len(t, captures, 2)
		require.Equal(t, `Kernel release: Linux [A-Za-z0-9._+-]+`, fix.KernelPattern)
		require.Equal(t, "Kernel release: Linux KERNEL", fix.KernelReplacement)
		require.Equal(t, `^<budget>[0-9]+ remaining</budget>$`, fix.CounterPattern)
		require.Equal(t, `^<clock>Current date: [0-9]{4}-[0-9]{2}-[0-9]{2}</clock>$`, fix.DatePattern)

		// Derived patterns accept a different kernel, token count and date on a future run via registered codec dispatch.
		require.NoError(t, reg.SetFixture(fix))
		prof, err := reg.Profile(p.ID, runcForTest, "", cfg)
		require.NoError(t, err)
		futureStart := Start{Input: captures[0].Expected.Input}
		futureBody := makeBody(futureStart, "Kernel release: Linux 7.9.9-other\nHost: sandbox", "<budget>42000 remaining</budget>", "<clock>Current date: 2027-01-15</clock>", false)
		require.NoError(t, prof.Codec.Verify("/v1/messages", "beta", futureBody, captures[0].Expected))
	})

	t.Run("codex_changed_wall_shape_and_base_date_normalization", func(t *testing.T) {
		reg := NewRegistry()
		p := Policy{
			ID:           "codex-reshaped",
			Version:      "0.300.0",
			Codec:        "codex",
			SHA256:       strings.Repeat("8", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("8", 64)},
			Executable:   "/opt/codex",
			Path:         "/v1/responses",
			Credential:   "Authorization",
			Value:        "Bearer placeholder",
		}
		require.NoError(t, reg.RegisterPolicy(p))

		skills := "codex-v3-skills"
		perms := "codex-v3-perms"
		env := "STAMP=1700000000\nSandbox: read-only"
		makeTools := func(start Start) []record {
			return []record{{
				"type": "namespace",
				"name": "mcp__tools",
				"tools": []record{{
					"type":        "function",
					"name":        "lookup",
					"description": start.Input.Tools[0].Description,
					"parameters":  json.RawMessage(start.Input.Tools[0].Schema),
				}},
			}}
		}
		makeTurn1 := func(start Start) (string, string, raw) {
			return "/v1/responses", "none", codexTurn1Body(t, start.Input.Model, start.Input.Instructions, skills, perms, env, start.Input.Parts[0], makeTools(start))
		}
		makeTurn2 := func(start Start, wallLine string) (string, string, raw) {
			b, err := json.Marshal(record{
				"model":        start.Input.Model,
				"instructions": start.Input.Instructions,
				"store":        false,
				"stream":       true,
				"tools":        makeTools(start),
				"input": []record{
					{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
					{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
					{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
					{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
					{"type": "function_call_output", "call_id": "call_1", "output": []record{
						{"type": "input_text", "text": wallLine},
						{"type": "input_text", "text": "synthetic-result"},
					}},
				},
			})
			require.NoError(t, err)
			return "/v1/responses", "none", b
		}

		// Supply a base fixture with a custom DatePattern to prove recording shares fixture-driven normalization.
		base := &Fixture{
			Profile:         "codex-reshaped",
			Version:         "0.300.0",
			Codec:           "codex",
			DatePattern:     `STAMP=[0-9]+`,
			DateReplacement: "STAMP=TS",
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		fix, captures, err := RecordFixture(ctx, RecordOptions{
			Profile:  "codex-reshaped",
			Runtime:  runcForTest,
			Model:    "gpt-5",
			Config:   cfg,
			Registry: reg,
			Base:     base,
			Starter: simulatedCLIStarter(t, makeTurn1, func(start Start) (string, string, raw) {
				return makeTurn2(start, "Elapsed: 0.42s\nResult:")
			}),
		})
		require.NoError(t, err)
		require.Len(t, captures, 2)
		require.Equal(t, `STAMP=[0-9]+`, fix.DatePattern)
		require.Equal(t, "STAMP=TS", fix.DateReplacement)
		require.Equal(t, fingerprint("STAMP=TS\nSandbox: read-only"), fix.EnvironmentHash)
		require.Equal(t, `^Elapsed: [0-9]+(?:\.[0-9]+)?s\nResult:$`, fix.WallPattern)

		// Derived wall pattern accepts a different duration on a future turn 2 via registered codec dispatch.
		require.NoError(t, reg.SetFixture(fix))
		prof, err := reg.Profile(p.ID, runcForTest, "", cfg)
		require.NoError(t, err)
		_, _, futureTurn2 := makeTurn2(Start{Input: captures[1].Expected.Input}, "Elapsed: 12.75s\nResult:")
		require.NoError(t, prof.Codec.Verify("/v1/responses", "none", futureTurn2, captures[1].Expected))
	})
}

func TestSyntheticScenarioBuilder(t *testing.T) {
	base := NewSyntheticScenario("test-model", nil, nil)
	require.Equal(t, "Do research.", base.Input.Instructions)
	require.Equal(t, []string{"Research"}, base.Input.Parts)
	require.Equal(t, "test-model", base.Input.Model)
	require.Equal(t, 8192, base.Input.MaxTokens)
	require.Equal(t, 2, base.Input.MaxTurns)
	require.Nil(t, base.Input.Thinking)
	require.Len(t, base.Input.Tools, 1)
	require.Equal(t, "lookup", base.Input.Tools[0].Name)
	require.Equal(t, "Look up a value.", base.Input.Tools[0].Description)
	require.Equal(t, "call_1", base.ExpectedCall.ID)
	require.Equal(t, "lookup", base.ExpectedCall.Name)
	require.JSONEq(t, `{"query":"test"}`, string(base.ExpectedCall.Arguments))
	require.Equal(t, "synthetic-result", base.ToolOutput)
	require.Equal(t, "done", base.FinalText)

	var seenTurns int
	modelCB := base.ModelCallback(func(Conversation) { seenTurns++ })
	ans1, err1 := modelCB(t.Context(), Conversation{Input: base.Input})
	require.Zero(t, err1)
	require.NotNil(t, ans1.Call)
	require.Equal(t, base.ExpectedCall, *ans1.Call)
	require.Empty(t, ans1.Thinking)

	var seenCalls []Call
	toolCB := base.ToolCallback(func(k Call) { seenCalls = append(seenCalls, k) })
	res, errTool := toolCB(t.Context(), *ans1.Call)
	require.Zero(t, errTool)
	require.Equal(t, "synthetic-result", res.Text)
	require.Len(t, seenCalls, 1)

	ans2, err2 := modelCB(t.Context(), Conversation{Input: base.Input, History: []Exchange{{Answer: ans1, Result: res}}})
	require.Zero(t, err2)
	require.Nil(t, ans2.Call)
	require.Equal(t, "done", ans2.Text)
	require.Equal(t, 2, seenTurns)

	// Thinking scenario clones ThinkingConfig and FirstThinking so caller mutations do not alias.
	cfg := ThinkingConfig{Enabled: true, BudgetTokens: 1024}
	blocks := []ThinkingBlock{{ID: "rs_1", Text: "Plan.", Signature: "sig"}}
	think := NewSyntheticScenario("test-model", &cfg, blocks)
	cfg.BudgetTokens = 9999
	blocks[0].Text = "mutated"
	require.Equal(t, 1024, think.Input.Thinking.BudgetTokens)
	ansT1, errT1 := think.ModelCallback(nil)(t.Context(), Conversation{Input: think.Input})
	require.Zero(t, errT1)
	require.Equal(t, []ThinkingBlock{{ID: "rs_1", Text: "Plan.", Signature: "sig"}}, ansT1.Thinking)
}

func makeTestUnixSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "at-sock-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	resolved, err := filepath.EvalSymlinks(sockPath)
	require.NoError(t, err)
	return resolved
}

// useFakeDockerSocket gives a test whose docker command is a fake a local
// daemon socket to resolve, so that it does not need a real one on the machine.
// Docker on native Windows has no local Unix socket, so nothing changes there.
func useFakeDockerSocket(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Setenv("DOCKER_HOST", "unix://"+makeTestUnixSocket(t))
	}
}

func writeDockerContextMeta(t *testing.T, configDir, ctxName, host string) {
	t.Helper()
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(ctxName)))
	metaDir := filepath.Join(configDir, "contexts", "meta", sum)
	require.NoError(t, os.MkdirAll(metaDir, 0755))
	meta, err := json.Marshal(map[string]any{
		"Name": ctxName,
		"Endpoints": map[string]any{
			"docker": map[string]any{
				"Host": host,
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(metaDir, "meta.json"), meta, 0600))
}

func TestRecordFixtureRequiresVerifiedLocalDockerUnixSocket(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	reg := NewRegistry()

	// Create a regular file (not a Unix socket) to ensure non-socket paths are rejected.
	regularFile := filepath.Join(t.TempDir(), "not-a-socket")
	require.NoError(t, os.WriteFile(regularFile, []byte("nope"), 0600))

	// Create a real local Unix socket for positive and context tests.
	localSock := makeTestUnixSocket(t)

	// Helper invoking RecordFixture with both nil Starter and explicit Docker{}.
	assertRejected := func(t *testing.T) {
		t.Helper()
		for _, starter := range []Starter{nil, Docker{}, &Docker{}} {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			_, _, err := RecordFixture(ctx, RecordOptions{
				Profile:  "claude",
				Runtime:  runcForTest,
				Config:   cfg,
				Registry: reg,
				Starter:  starter,
			})
			cancel()
			require.ErrorIs(t, err, ErrConfig)
		}
	}

	t.Run("rejects_remote_and_invalid_DOCKER_HOST", func(t *testing.T) {
		for _, badHost := range []string{
			"tcp://10.0.0.5:2376",
			"http://127.0.0.1:2375",
			"https://docker.example.com:2376",
			"ssh://builder@remote-host",
			"fd://0",
			"unix://remote-host" + localSock,
			"unix://relative/docker.sock",
			"unix://" + filepath.Join(t.TempDir(), "missing.sock"),
			"unix://" + regularFile,
		} {
			t.Run(badHost, func(t *testing.T) {
				t.Setenv("DOCKER_HOST", badHost)
				t.Setenv("DOCKER_CONTEXT", "")
				t.Setenv("DOCKER_CONFIG", t.TempDir())
				assertRejected(t)
			})
		}
	})

	t.Run("rejects_remote_or_unknown_DOCKER_CONTEXT", func(t *testing.T) {
		confDir := t.TempDir()
		writeDockerContextMeta(t, confDir, "remote-ssh", "ssh://builder@example.com")
		writeDockerContextMeta(t, confDir, "remote-tcp", "tcp://10.0.0.9:2376")

		for _, ctxName := range []string{"unknown-ctx", "remote-ssh", "remote-tcp"} {
			t.Run(ctxName, func(t *testing.T) {
				t.Setenv("DOCKER_HOST", "")
				t.Setenv("DOCKER_CONTEXT", ctxName)
				t.Setenv("DOCKER_CONFIG", confDir)
				assertRejected(t)
			})
		}
	})

	t.Run("rejects_remote_or_invalid_currentContext_in_config_json", func(t *testing.T) {
		confDir := t.TempDir()
		writeDockerContextMeta(t, confDir, "remote-prod", "tcp://192.0.2.10:2376")
		require.NoError(t, os.WriteFile(filepath.Join(confDir, "config.json"), []byte(`{"currentContext":"remote-prod"}`), 0600))
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("DOCKER_CONTEXT", "")
		t.Setenv("DOCKER_CONFIG", confDir)
		assertRejected(t)

		badConfDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(badConfDir, "config.json"), []byte(`{not-json`), 0600))
		t.Setenv("DOCKER_CONFIG", badConfDir)
		assertRejected(t)
	})

	t.Run("resolves_verified_local_unix_socket_from_host_context_and_default", func(t *testing.T) {
		// 1. Direct DOCKER_HOST=unix://...
		t.Setenv("DOCKER_HOST", "unix://"+localSock)
		t.Setenv("DOCKER_CONTEXT", "remote-ignored-when-host-set")
		t.Setenv("DOCKER_CONFIG", t.TempDir())
		got, err := resolveLocalDockerSocket()
		require.NoError(t, err)
		require.Equal(t, localSock, got)

		// 2. Local DOCKER_CONTEXT pointing to verified Unix socket.
		confDir := t.TempDir()
		writeDockerContextMeta(t, confDir, "local-dev", "unix://"+localSock)
		t.Setenv("DOCKER_HOST", "")
		t.Setenv("DOCKER_CONTEXT", "local-dev")
		t.Setenv("DOCKER_CONFIG", confDir)
		got, err = resolveLocalDockerSocket()
		require.NoError(t, err)
		require.Equal(t, localSock, got)

		// 3. config.json currentContext pointing to verified Unix socket.
		require.NoError(t, os.WriteFile(filepath.Join(confDir, "config.json"), []byte(`{"currentContext":"local-dev"}`), 0600))
		t.Setenv("DOCKER_CONTEXT", "")
		got, err = resolveLocalDockerSocket()
		require.NoError(t, err)
		require.Equal(t, localSock, got)

		// 4. Default socket fallback when no host/context is configured.
		prevDefault := defaultDockerSocket
		defaultDockerSocket = localSock
		t.Cleanup(func() { defaultDockerSocket = prevDefault })
		t.Setenv("DOCKER_CONFIG", t.TempDir())
		got, err = resolveLocalDockerSocket()
		require.NoError(t, err)
		require.Equal(t, localSock, got)
	})

	t.Run("pins_local_unix_socket_and_sanitizes_env_for_run_inspect_rm_and_events", func(t *testing.T) {
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "docker-invocations.log")
		fakeDocker := fmt.Sprintf(`#!/bin/sh
printf 'ARGS=%%s | DOCKER_HOST=%%s | DOCKER_CONTEXT=%%s | DOCKER_TLS_VERIFY=%%s | DOCKER_CERT_PATH=%%s\n' \
  "$*" "${DOCKER_HOST:-}" "${DOCKER_CONTEXT:-}" "${DOCKER_TLS_VERIFY:-}" "${DOCKER_CERT_PATH:-}" >> %q
sub=""
for a in "$@"; do
  case "$a" in
    --host=*|--config=*) continue ;;
    run|inspect|rm|events|version|image|info) sub="$a"; break ;;
  esac
done
until_seen=""
cname=""
for a in "$@"; do
  case "$a" in
    --until) until_seen=1 ;;
    container=*) cname="${a#container=}" ;;
  esac
done
case "$sub" in
  version|image)
    echo "linux/%s"
    exit 0
    ;;
  run)
    # Keep stdin open until host closes it, then exit non-zero so Close() invokes docker rm --force.
    cat >/dev/null
    exit 1
    ;;
  inspect)
    echo "true runc %s"
    exit 0
    ;;
  events)
    # The bounded termination query (--until) reports the container's die
    # event; the startup subscription reports its start.
    if [ -n "$until_seen" ]; then echo "$cname die 1"; else echo start; fi
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
exit 0
`, logFile, runtime.GOARCH, cfg.Image)
		require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(fakeDocker), 0755))

		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("DOCKER_HOST", "unix://"+localSock)
		t.Setenv("DOCKER_CONTEXT", "remote-should-be-stripped")
		t.Setenv("DOCKER_TLS_VERIFY", "1")
		t.Setenv("DOCKER_CERT_PATH", "/tmp/fake-certs")

		localDocker, err := (Docker{RequireRuntime: RuntimeRunc}).resolveLocal()
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		inst, err := localDocker.Start(ctx, Isolation{
			Runtime:  runcForTest,
			Image:    cfg.Image,
			Lease:    2 * time.Second,
			Grace:    500 * time.Millisecond,
			Deadline: time.Now().Add(5 * time.Second),
		})
		require.NoError(t, err)

		_, _, err = inst.OOMKilled(ctx)
		require.NoError(t, err)
		_ = inst.Close()

		logged, err := os.ReadFile(logFile)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
		seen := map[string]bool{}
		wantHostArg := "--host=unix://" + localSock
		wantHostEnv := "DOCKER_HOST=unix://" + localSock
		for _, line := range lines {
			require.Contains(t, line, "ARGS="+wantHostArg+" ", "docker command must pin --host: %s", line)
			require.Contains(t, line, wantHostEnv, "docker env must pin DOCKER_HOST: %s", line)
			require.Contains(t, line, "DOCKER_CONTEXT= |", "docker env must strip DOCKER_CONTEXT: %s", line)
			require.Contains(t, line, "DOCKER_TLS_VERIFY= |", "docker env must strip DOCKER_TLS_VERIFY: %s", line)
			require.Contains(t, line, "DOCKER_CERT_PATH=", "docker env must strip DOCKER_CERT_PATH: %s", line)
			require.False(t, strings.Contains(line, "/tmp/fake-certs"), "DOCKER_CERT_PATH leaked: %s", line)
			for _, op := range []string{" run ", " inspect ", " rm ", " events "} {
				if strings.Contains(line, op) {
					seen[strings.TrimSpace(op)] = true
				}
			}
		}
		for _, op := range []string{"run", "inspect", "rm", "events"} {
			require.True(t, seen[op], "expected docker %s invocation to be logged; got:\n%s", op, string(logged))
		}
	})

	t.Run("redacts_rejected_docker_endpoint_uris_and_credentials", func(t *testing.T) {
		cases := []struct {
			name     string
			uri      string
			redacted []string
		}{
			{
				name:     "https_with_userinfo_and_query",
				uri:      "https://admin:supersecret99@docker.internal.example:2376/v1?token=toksecret77",
				redacted: []string{"admin", "supersecret99", "docker.internal.example", "toksecret77"},
			},
			{
				name:     "ssh_with_userinfo",
				uri:      "ssh://deploy:hunter2@remote-builder.example",
				redacted: []string{"deploy", "hunter2", "remote-builder.example"},
			},
			{
				name:     "unix_with_userinfo_and_query",
				uri:      "unix://user:unixsecret42@/var/run/docker.sock?auth=qsecret88",
				redacted: []string{"user", "unixsecret42", "qsecret88"},
			},
			{
				name:     "unix_with_malformed_escape_and_secret",
				uri:      "unix://%zz:escapesecret55/docker.sock",
				redacted: []string{"%zz", "escapesecret55"},
			},
			{
				name:     "unix_with_empty_query",
				uri:      "unix://" + localSock + "?",
				redacted: []string{localSock, "?"},
			},
			{
				name:     "unix_with_fragment",
				uri:      "unix://" + localSock + "#fragsecret66",
				redacted: []string{localSock, "fragsecret66"},
			},
			{
				name:     "unix_regular_file",
				uri:      "unix://" + regularFile,
				redacted: []string{regularFile},
			},
		}

		for _, tc := range cases {
			t.Run("env_"+tc.name, func(t *testing.T) {
				t.Setenv("DOCKER_HOST", tc.uri)
				t.Setenv("DOCKER_CONTEXT", "")
				t.Setenv("DOCKER_CONFIG", t.TempDir())
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				_, _, err := RecordFixture(ctx, RecordOptions{
					Profile:  "claude",
					Runtime:  runcForTest,
					Config:   cfg,
					Registry: reg,
				})
				require.ErrorIs(t, err, ErrConfig)
				msg := err.Error()
				require.NotContains(t, msg, tc.uri)
				for _, secret := range tc.redacted {
					require.NotContains(t, msg, secret, "rejected docker endpoint error leaked %q: %s", secret, msg)
				}
			})

			t.Run("context_"+tc.name, func(t *testing.T) {
				confDir := t.TempDir()
				writeDockerContextMeta(t, confDir, "ctx-cred", tc.uri)
				t.Setenv("DOCKER_HOST", "")
				t.Setenv("DOCKER_CONTEXT", "ctx-cred")
				t.Setenv("DOCKER_CONFIG", confDir)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				_, _, err := RecordFixture(ctx, RecordOptions{
					Profile:  "claude",
					Runtime:  runcForTest,
					Config:   cfg,
					Registry: reg,
				})
				require.ErrorIs(t, err, ErrConfig)
				msg := err.Error()
				require.NotContains(t, msg, tc.uri)
				for _, secret := range tc.redacted {
					require.NotContains(t, msg, secret, "rejected docker context error leaked %q: %s", secret, msg)
				}
			})
		}
	})

	t.Run("normalizes_all_docker_starter_variants_consistently", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "unix://"+localSock)
		t.Setenv("DOCKER_CONTEXT", "")
		t.Setenv("DOCKER_CONFIG", t.TempDir())

		want := Docker{RequireRuntime: RuntimeRunc, localSocket: localSock, localOnly: true}
		var nilDockerPtr *Docker
		for _, in := range []Starter{
			nil,
			Docker{},
			&Docker{},
			nilDockerPtr,
			Docker{localSocket: localSock},
			&Docker{localSocket: localSock},
		} {
			got, err := normalizeRecordStarter(in, RuntimeRunc)
			require.NoError(t, err)
			require.Equal(t, want, got)
		}

		for _, bad := range []Starter{
			Docker{localSocket: regularFile},
			&Docker{localSocket: regularFile},
		} {
			_, err := normalizeRecordStarter(bad, RuntimeRunc)
			require.ErrorIs(t, err, ErrConfig)
		}

		custom := &instanceStarter{}
		gotCustom, err := normalizeRecordStarter(custom, RuntimeRunc)
		require.NoError(t, err)
		require.Same(t, custom, gotCustom)
	})
}

func TestRecordFixtureCodexDiscoversChangedNamespaceBeforeEncoding(t *testing.T) {
	reg := NewRegistry()
	p := Policy{
		ID:           "codex-ns-upgrade",
		Version:      "0.310.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("9", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("9", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	skills := "codex-ns-skills"
	perms := "codex-ns-perms"
	env := "Current date: 2026-12-20\nSandbox: read-only"
	wantNS := "mcp__agent_tools_v2"

	makeTools := func(start Start) []record {
		return []record{
			{
				"type":  "namespace",
				"name":  "unrelated_ns",
				"tools": []record{{"type": "function", "name": "other", "description": "Other.", "parameters": record{"type": "object"}}},
			},
			{
				"type": "namespace",
				"name": wantNS,
				"tools": []record{{
					"type":        "function",
					"name":        "lookup",
					"description": start.Input.Tools[0].Description,
					"parameters":  json.RawMessage(start.Input.Tools[0].Schema),
				}},
			},
		}
	}
	makeRealTools := func(start Start) []record {
		return []record{{
			"type": "namespace",
			"name": wantNS,
			"tools": []record{{
				"type":        "function",
				"name":        "lookup",
				"description": start.Input.Tools[0].Description,
				"parameters":  json.RawMessage(start.Input.Tools[0].Schema),
			}},
		}}
	}

	// Simulated CLI fails immediately if the encoded turn 1 function_call uses a hardcoded
	// namespace (such as mcp__tools) instead of the namespace advertised in turn 1.
	starter := &instanceStarter{
		start: func() Instance {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				dec := json.NewDecoder(b)
				var start Start
				if err := dec.Decode(&start); err != nil {
					return
				}
				b1 := codexTurn1Body(t, "gpt-4.1", start.Input.Instructions, skills, perms, env, start.Input.Parts[0], makeRealTools(start))
				f1, _ := json.Marshal(Event{Kind: "infer", ID: 1, Route: "/v1/responses", Query: "none", Body: b1})
				_, _ = fmt.Fprintln(b, string(f1))
				var resp1 Response
				if err := dec.Decode(&resp1); err != nil || resp1.Kind != "reply" {
					return
				}
				var sse1 string
				if err := json.Unmarshal(resp1.Body, &sse1); err != nil || !strings.Contains(sse1, `"namespace":"`+wantNS+`"`) {
					code := 1
					sent := false
					failF, _ := json.Marshal(Event{Kind: "failure", Reason: "cli_exit", Evidence: &ExitEvidence{Code: &code, Sent: &sent}})
					_, _ = fmt.Fprintln(b, string(failF))
					return
				}
				tf, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: "lookup", Body: raw(`{"query":"test"}`)})
				_, _ = fmt.Fprintln(b, string(tf))
				var resp2 Response
				if err := dec.Decode(&resp2); err != nil || resp2.Kind != "reply" {
					return
				}
				b2, _ := json.Marshal(record{
					"model":        "gpt-4.1",
					"instructions": start.Input.Instructions,
					"store":        false,
					"stream":       true,
					"tools":        makeRealTools(start),
					"input": []record{
						{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
						{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
						{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
						{"type": "function_call", "namespace": wantNS, "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
						{"type": "function_call_output", "call_id": "call_1", "output": []record{
							{"type": "input_text", "text": "Wall time: 0.25 seconds\nOutput:"},
							{"type": "input_text", "text": "synthetic-result"},
						}},
					},
				})
				f2, _ := json.Marshal(Event{Kind: "infer", ID: 3, Route: "/v1/responses", Query: "none", Body: b2})
				_, _ = fmt.Fprintln(b, string(f2))
				var resp3 Response
				if err := dec.Decode(&resp3); err != nil {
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

	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	fix, captures, err := RecordFixture(ctx, RecordOptions{
		Profile:  p.ID,
		Runtime:  runcForTest,
		Model:    "gpt-4.1",
		Config:   cfg,
		Registry: reg,
		Starter:  starter,
	})
	require.NoError(t, err)
	require.Len(t, captures, 2)
	require.Equal(t, wantNS, fix.Namespace)

	// Namespace extraction prefers the namespace containing the expected tool(s) over unrelated namespaces.
	scenario := NewSyntheticScenario("gpt-4.1", nil, nil)
	multiBody := codexTurn1Body(t, "gpt-4.1", scenario.Input.Instructions, skills, perms, env, scenario.Input.Parts[0], makeTools(Start{Input: scenario.Input}))
	var parsed fields
	require.NoError(t, StrictDecode(multiBody, &parsed))
	require.Equal(t, wantNS, extractCodexNamespace(p, parsed, scenario.Input.Tools))

	// Registering the recorded fixture verifies both captured turns against the real codec.
	require.NoError(t, reg.RegisterFixture(fix))
	prof, err := reg.Profile(p.ID, runcForTest, "", cfg)
	require.NoError(t, err)
	for _, cap := range captures {
		require.NoError(t, prof.Codec.Verify(cap.Route, cap.Query, cap.Body, cap.Expected))
	}
}

func TestRecordFixturePreservesSharedInvariantsAndReverifiesBothRecordings(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}

	t.Run("claude_preserves_shared_invariants_and_rejects_conflicts", func(t *testing.T) {
		reg := NewRegistry()
		p := Policy{
			ID:           "claude-shared",
			Version:      "2.5.0",
			Codec:        "claude",
			SHA256:       strings.Repeat("a", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
			Executable:   "/opt/claude",
			Path:         "/v1/messages",
			Query:        "beta=true",
			Credential:   "X-Api-Key",
			Value:        "placeholder",
			Prefix:       "mcp__tools__",
		}
		require.NoError(t, reg.RegisterPolicy(p))

		makeClaudeStarter := func(billing, sdk, env, reminder, counter, date string) Starter {
			makeTurn := func(start Start, withHistory bool) (string, string, raw) {
				tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
				msgs := []record{{"role": "user", "content": []record{
					{"type": "text", "text": env},
					{"type": "text", "text": reminder},
					{"type": "text", "text": counter},
					{"type": "text", "text": date},
					{"type": "text", "text": start.Input.Parts[0]},
				}}}
				if withHistory {
					msgs = append(msgs,
						record{"role": "assistant", "content": []record{
							{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"query": "test"}},
						}},
						record{"role": "user", "content": []record{
							{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
								{"type": "text", "text": "synthetic-result\n"},
								{"type": "text", "text": counter},
							}},
						}},
					)
				}
				b, err := json.Marshal(record{
					"model":      start.Input.Model,
					"max_tokens": 8192,
					"stream":     true,
					"thinking":   record{"type": "disabled"},
					"system": []record{
						{"type": "text", "text": billing},
						{"type": "text", "text": sdk},
						{"type": "text", "text": start.Input.Instructions},
					},
					"tools":    tools,
					"messages": msgs,
				})
				require.NoError(t, err)
				return "/v1/messages", "beta", b
			}
			return simulatedCLIStarter(t,
				func(start Start) (string, string, raw) { return makeTurn(start, false) },
				func(start Start) (string, string, raw) { return makeTurn(start, true) },
			)
		}

		billing1 := "x-anthropic-billing-header: cc_version=2.5.0.aaa111; cc_entrypoint=sdk-cli;"
		billing2Compatible := "x-anthropic-billing-header: cc_version=2.5.0.bbb222; cc_entrypoint=sdk-cli;"
		sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
		env1 := "OS Version: Linux 6.14.0\nEnv: shared"
		env2 := "OS Version: Linux 6.15.1\nEnv: opus-specific"
		rem1 := "<system-reminder>Sonnet 4.6.</system-reminder>"
		rem2 := "<system-reminder>Opus 4.6.</system-reminder>"
		counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
		date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		fix1, caps1, err := RecordFixture(ctx, RecordOptions{
			Profile:  p.ID,
			Runtime:  runcForTest,
			Model:    "claude-sonnet-4-6",
			Config:   cfg,
			Registry: reg,
			Starter:  makeClaudeStarter(billing1, sdk, env1, rem1, counter, date),
		})
		require.NoError(t, err)

		// Merging a compatible alternate model preserves shared invariants and reverifies BOTH recordings.
		fix2, caps2, err := RecordFixture(ctx, RecordOptions{
			Profile:        p.ID,
			Runtime:        runcForTest,
			Model:          "claude-opus-4-6",
			Config:         cfg,
			Registry:       reg,
			Base:           &fix1,
			VerifySessions: []RecordedSession{{Model: "claude-sonnet-4-6", ModelNeutral: false, Captures: caps1}},
			Starter:        makeClaudeStarter(billing2Compatible, sdk, env2, rem2, counter, date),
		})
		require.NoError(t, err)
		require.Equal(t, fix1.BillingPattern, fix2.BillingPattern)
		require.Equal(t, fix1.SDKIdentity, fix2.SDKIdentity)
		require.Equal(t, fix1.KernelPattern, fix2.KernelPattern)
		require.Equal(t, fix1.CounterPattern, fix2.CounterPattern)
		require.Equal(t, fix1.DatePattern, fix2.DatePattern)
		require.Equal(t, fix1.EnvironmentHash, fix2.EnvironmentHash)
		require.Equal(t, rem1, fix2.Models["claude-sonnet-4-6"].Reminder)
		require.Equal(t, rem2, fix2.Models["claude-opus-4-6"].Reminder)

		require.NoError(t, reg.SetFixture(fix2))
		prof, err := reg.Profile(p.ID, runcForTest, "", cfg)
		require.NoError(t, err)
		for _, cap := range append(caps1, caps2...) {
			require.NoError(t, prof.Codec.Verify(cap.Route, cap.Query, cap.Body, cap.Expected))
		}

		// Conflicting shared invariants must fail closed rather than overwriting fix1's shared patterns.
		conflicts := []struct {
			name    string
			billing string
			sdk     string
			env     string
			counter string
			date    string
		}{
			{"billing_drift", "x-anthropic-billing-header: cc_version=2.6.0.zzz; cc_entrypoint=sdk-cli;", sdk, env1, counter, date},
			{"sdk_identity_drift", billing2Compatible, "Different SDK identity.", env1, counter, date},
			{"kernel_shape_drift", billing2Compatible, sdk, "Kernel: Linux 6.14.0\nEnv: shared", counter, date},
			{"counter_shape_drift", billing2Compatible, sdk, env1, "<budget>190000 remaining</budget>", date},
			{"date_shape_drift", billing2Compatible, sdk, env1, counter, "<clock>2026-12-20</clock>"},
		}
		for _, tc := range conflicts {
			t.Run(tc.name, func(t *testing.T) {
				baseSnapshot := fix1.clone()
				_, _, err := RecordFixture(ctx, RecordOptions{
					Profile:  p.ID,
					Runtime:  runcForTest,
					Model:    "claude-opus-4-6",
					Config:   cfg,
					Registry: reg,
					Base:     &baseSnapshot,
					Starter:  makeClaudeStarter(tc.billing, tc.sdk, tc.env, rem2, tc.counter, tc.date),
				})
				require.ErrorIs(t, err, ErrRequest)
				require.Equal(t, fix1, baseSnapshot, "failed merge must not mutate base fixture")
			})
		}
	})

	t.Run("codex_preserves_shared_invariants_and_rejects_conflicts", func(t *testing.T) {
		reg := NewRegistry()
		p := Policy{
			ID:           "codex-shared",
			Version:      "0.320.0",
			Codec:        "codex",
			SHA256:       strings.Repeat("b", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("b", 64)},
			Executable:   "/opt/codex",
			Path:         "/v1/responses",
			Credential:   "Authorization",
			Value:        "Bearer placeholder",
			Args:         []string{"exec", "-m", "gpt-4.1", "--json"},
		}
		require.NoError(t, reg.RegisterPolicy(p))

		makeCodexStarter := func(wireModel, ns, skills, perms, env, wall string) Starter {
			makeTools := func(start Start) []record {
				return []record{{
					"type": "namespace",
					"name": ns,
					"tools": []record{{
						"type":        "function",
						"name":        "lookup",
						"description": start.Input.Tools[0].Description,
						"parameters":  json.RawMessage(start.Input.Tools[0].Schema),
					}},
				}}
			}
			makeTurn1 := func(start Start) (string, string, raw) {
				return "/v1/responses", "none", codexTurn1Body(t, wireModel, start.Input.Instructions, skills, perms, env, start.Input.Parts[0], makeTools(start))
			}
			makeTurn2 := func(start Start) (string, string, raw) {
				b, err := json.Marshal(record{
					"model":        wireModel,
					"instructions": start.Input.Instructions,
					"store":        false,
					"stream":       true,
					"tools":        makeTools(start),
					"input": []record{
						{"type": "message", "role": "developer", "content": []record{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
						{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": env}}},
						{"type": "message", "role": "user", "content": []record{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
						{"type": "function_call", "namespace": ns, "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
						{"type": "function_call_output", "call_id": "call_1", "output": []record{
							{"type": "input_text", "text": wall},
							{"type": "input_text", "text": "synthetic-result"},
						}},
					},
				})
				require.NoError(t, err)
				return "/v1/responses", "none", b
			}
			return simulatedCLIStarter(t, makeTurn1, makeTurn2)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		fix1, caps1, err := RecordFixture(ctx, RecordOptions{
			Profile:  p.ID,
			Runtime:  runcForTest,
			Model:    "gpt-4.1",
			Config:   cfg,
			Registry: reg,
			Starter:  makeCodexStarter("gpt-4.1", "mcp__tools", "skills-1", "perms-1", "Current date: 2026-12-20\nSandbox: read-only", "Wall time: 0.25 seconds\nOutput:"),
		})
		require.NoError(t, err)

		// Merging a compatible neutral alternate model preserves shared invariants and reverifies BOTH recordings.
		fix2, caps2, err := RecordFixture(ctx, RecordOptions{
			Profile:        p.ID,
			Runtime:        runcForTest,
			Model:          "o4-mini",
			ModelNeutral:   true,
			Config:         cfg,
			Registry:       reg,
			Base:           &fix1,
			VerifySessions: []RecordedSession{{Model: "gpt-4.1", ModelNeutral: false, Captures: caps1}},
			Starter:        makeCodexStarter("o4-mini", "mcp__tools", "skills-o4", "perms-1", "Current date: 2026-12-21\nSandbox: read-only", "Wall time: 1.5 seconds\nOutput:"),
		})
		require.NoError(t, err)
		require.Equal(t, fix1.DatePattern, fix2.DatePattern)
		require.Equal(t, fix1.WallPattern, fix2.WallPattern)
		require.Equal(t, fix1.Namespace, fix2.Namespace)

		require.NoError(t, reg.SetFixture(fix2))
		pinnedProf, err := reg.Profile(p.ID, runcForTest, "gpt-4.1", cfg)
		require.NoError(t, err)
		for _, cap := range caps1 {
			require.NoError(t, pinnedProf.Codec.Verify(cap.Route, cap.Query, cap.Body, cap.Expected))
		}
		neutralProf, err := reg.ProfileWithOptions(p.ID, runcForTest, "o4-mini", cfg, WithNeutralModelLaunch())
		require.NoError(t, err)
		for _, cap := range caps2 {
			require.NoError(t, neutralProf.Codec.Verify(cap.Route, cap.Query, cap.Body, cap.Expected))
		}

		// Conflicting shared Codex invariants must fail closed rather than overwriting fix1's shared fields.
		conflicts := []struct {
			name         string
			model        string
			modelNeutral bool
			wireModel    string
			ns           string
			env          string
			wall         string
		}{
			{"date_shape_drift", "o4-mini", true, "o4-mini", "mcp__tools", "No ISO date here\nSandbox: read-only", "Wall time: 0.25 seconds\nOutput:"},
			{"wall_shape_drift", "o4-mini", true, "o4-mini", "mcp__tools", "Current date: 2026-12-20\nSandbox: read-only", "Elapsed: 0.25s\nResult:"},
			{"namespace_drift", "o4-mini", true, "o4-mini", "mcp__other", "Current date: 2026-12-20\nSandbox: read-only", "Wall time: 0.25 seconds\nOutput:"},
			{"pinned_wire_model_drift", "gpt-4.1", false, "gpt-4.1-alt", "mcp__tools", "Current date: 2026-12-20\nSandbox: read-only", "Wall time: 0.25 seconds\nOutput:"},
		}
		for _, tc := range conflicts {
			t.Run(tc.name, func(t *testing.T) {
				baseSnapshot := fix1.clone()
				_, _, err := RecordFixture(ctx, RecordOptions{
					Profile:      p.ID,
					Runtime:      runcForTest,
					Model:        tc.model,
					ModelNeutral: tc.modelNeutral,
					Config:       cfg,
					Registry:     reg,
					Base:         &baseSnapshot,
					Starter:      makeCodexStarter(tc.wireModel, tc.ns, "skills-alt", "perms-1", tc.env, tc.wall),
				})
				require.ErrorIs(t, err, ErrRequest)
				require.Equal(t, fix1, baseSnapshot, "failed merge must not mutate base fixture")
			})
		}
	})
}

func TestRecordAndExtractFixtureRejectMismatchedBaseIdentity(t *testing.T) {
	p := Policy{
		ID:           "a",
		Version:      "b-c",
		Codec:        "claude",
		SHA256:       strings.Repeat("a", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		Executable:   "/opt/claude",
		Path:         "/v1/messages",
		Query:        "beta=true",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "mcp__tools__",
	}
	reg := NewRegistry()
	require.NoError(t, reg.RegisterPolicy(p))

	tools := []record{{"name": "mcp__tools__lookup", "description": "Look up.", "input_schema": record{"type": "object"}}}
	body := claudeTurn1Body(t, "claude-sonnet-4-6", "OS Version: Linux 6.14.0\nEnv: base", "<system-reminder>ok</system-reminder>", "x-anthropic-billing-header: cc_version=2.9.0.abc123; cc_entrypoint=sdk-cli;", "Do research.", []string{"Research"}, tools)
	caps := []RecordedRequest{{Turn: 1, Route: "/v1/messages", Query: "beta", Body: body}}

	for _, tc := range []struct {
		name string
		base Fixture
	}{
		{"colliding_profile_version", Fixture{Profile: "a-b", Version: "c", Codec: "claude"}},
		{"mismatched_version", Fixture{Profile: "a", Version: "other", Codec: "claude"}},
		{"mismatched_codec", Fixture{Profile: "a", Version: "b-c", Codec: "codex"}},
	} {
		t.Run("extract_"+tc.name, func(t *testing.T) {
			_, err := ExtractFixture(p, "claude-sonnet-4-6", caps, &tc.base)
			require.ErrorIs(t, err, ErrConfig)
		})
		t.Run("record_"+tc.name, func(t *testing.T) {
			called := false
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, _, err := RecordFixture(ctx, RecordOptions{
				Profile:  p.ID,
				Runtime:  runcForTest,
				Model:    "claude-sonnet-4-6",
				Config:   Config{Image: "sha256:" + strings.Repeat("b", 64), Heartbeat: time.Second, Lease: 5 * time.Second, Grace: time.Second},
				Registry: reg,
				Base:     &tc.base,
				Starter: &instanceStarter{start: func() Instance {
					called = true
					return nil
				}},
			})
			require.ErrorIs(t, err, ErrConfig)
			require.False(t, called, "RecordFixture must reject mismatched base fixture before launching sandbox")
		})
	}
}

func TestRecordedSessionRoundTripAndValidation(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	reg := NewRegistry()
	p := Policy{
		ID:           "claude-sess",
		Version:      "2.7.0",
		Codec:        "claude",
		SHA256:       strings.Repeat("a", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		Executable:   "/opt/claude",
		Path:         "/v1/messages",
		Query:        "beta=true",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "mcp__tools__",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	billing := "x-anthropic-billing-header: cc_version=2.7.0.abc123; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env := "OS Version: Linux 6.14.0\nEnv: session-test"
	rem := "<system-reminder>Sonnet 4.6.</system-reminder>"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"
	makeTurn := func(start Start, withHistory bool) (string, string, raw) {
		tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
		msgs := []record{{"role": "user", "content": []record{
			{"type": "text", "text": env},
			{"type": "text", "text": rem},
			{"type": "text", "text": counter},
			{"type": "text", "text": date},
			{"type": "text", "text": start.Input.Parts[0]},
		}}}
		if withHistory {
			msgs = append(msgs,
				record{"role": "assistant", "content": []record{
					{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"query": "test"}},
				}},
				record{"role": "user", "content": []record{
					{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
						{"type": "text", "text": "synthetic-result\n"},
						{"type": "text", "text": counter},
					}},
				}},
			)
		}
		b, err := json.Marshal(record{
			"model":      start.Input.Model,
			"max_tokens": 8192,
			"stream":     true,
			"thinking":   record{"type": "disabled"},
			"system": []record{
				{"type": "text", "text": billing},
				{"type": "text", "text": sdk},
				{"type": "text", "text": start.Input.Instructions},
			},
			"tools":    tools,
			"messages": msgs,
		})
		require.NoError(t, err)
		return "/v1/messages", "beta", b
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fix, caps, err := RecordFixture(ctx, RecordOptions{
		Profile:  p.ID,
		Runtime:  runcForTest,
		Model:    "claude-sonnet-4-6",
		Config:   cfg,
		Registry: reg,
		Starter: simulatedCLIStarter(t,
			func(s Start) (string, string, raw) { return makeTurn(s, false) },
			func(s Start) (string, string, raw) { return makeTurn(s, true) },
		),
	})
	require.NoError(t, err)

	sess := RecordedSession{
		Profile:      p.ID,
		Version:      p.Version,
		Model:        "claude-sonnet-4-6",
		ModelNeutral: false,
		Captures:     caps,
	}
	formatted, err := FormatRecordedSession(sess)
	require.NoError(t, err)
	sessPath := filepath.Join(t.TempDir(), "session.json")
	require.NoError(t, os.WriteFile(sessPath, formatted, 0600))

	loaded, err := LoadRecordedSessionFile(sessPath)
	require.NoError(t, err)
	require.Equal(t, p.ID, loaded.Profile)
	require.Equal(t, p.Version, loaded.Version)
	require.Equal(t, "claude-sonnet-4-6", loaded.Model)
	require.Len(t, loaded.Captures, 2)
	require.NoError(t, VerifyFixtureSessions(p, fix, []RecordedSession{loaded}))

	// Multi-turn session exceeding MaxFrame in total file size (while each turn body stays <= MaxFrame) must still load cleanly.
	pad := strings.Repeat("x", 150000)
	largeBody, err := json.Marshal(map[string]string{"pad": pad})
	require.NoError(t, err)
	largeSess := RecordedSession{
		Profile: p.ID,
		Version: p.Version,
		Model:   "claude-sonnet-4-6",
		Captures: []RecordedRequest{
			{Turn: 1, Route: "/v1/messages", Query: "beta", Body: largeBody, Expected: caps[0].Expected.clone()},
			{Turn: 2, Route: "/v1/messages", Query: "beta", Body: largeBody, Expected: caps[1].Expected.clone()},
		},
	}
	largeFormatted, err := FormatRecordedSession(largeSess)
	require.NoError(t, err)
	require.Greater(t, len(largeFormatted), MaxFrame)
	largePath := filepath.Join(t.TempDir(), "large-session.json")
	require.NoError(t, os.WriteFile(largePath, largeFormatted, 0600))
	loadedLarge, err := LoadRecordedSessionFile(largePath)
	require.NoError(t, err)
	require.Len(t, loadedLarge.Captures, 2)

	// Invalid session files must fail closed.
	badCases := map[string]string{
		"empty_captures":  `{"profile":"claude-sess","version":"2.7.0","captures":[]}`,
		"unknown_field":   `{"profile":"claude-sess","version":"2.7.0","extra":1,"captures":[{"turn":1,"route":"/v1/messages","query":"beta","body":{},"expected":{}}]}`,
		"duplicate_key":   `{"profile":"claude-sess","profile":"claude-sess","version":"2.7.0","captures":[{"turn":1,"route":"/v1/messages","query":"beta","body":{},"expected":{}}]}`,
		"missing_profile": `{"version":"2.7.0","captures":[{"turn":1,"route":"/v1/messages","query":"beta","body":{},"expected":{}}]}`,
	}
	for name, content := range badCases {
		t.Run("reject_"+name, func(t *testing.T) {
			badPath := filepath.Join(t.TempDir(), name+".json")
			require.NoError(t, os.WriteFile(badPath, []byte(content), 0600))
			_, err := LoadRecordedSessionFile(badPath)
			require.Error(t, err)
		})
	}

	// RecordFixture must reject empty or mismatched VerifySessions before starting the sandbox.
	for _, tc := range []struct {
		name string
		sess RecordedSession
	}{
		{"empty_captures", RecordedSession{Profile: p.ID, Version: p.Version}},
		{"mismatched_profile", RecordedSession{Profile: "other", Version: p.Version, Captures: caps}},
		{"mismatched_version", RecordedSession{Profile: p.ID, Version: "9.9.9", Captures: caps}},
	} {
		t.Run("record_reject_"+tc.name, func(t *testing.T) {
			called := false
			_, _, err := RecordFixture(ctx, RecordOptions{
				Profile:        p.ID,
				Runtime:        runcForTest,
				Model:          "claude-sonnet-4-6",
				Config:         cfg,
				Registry:       reg,
				VerifySessions: []RecordedSession{tc.sess},
				Starter: &instanceStarter{start: func() Instance {
					called = true
					return nil
				}},
			})
			require.ErrorIs(t, err, ErrConfig)
			require.False(t, called, "RecordFixture must reject invalid VerifySessions before launching sandbox")
		})
	}
}

func TestRecordedSessionRejectsMalformedExpectedHistory(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	reg := NewRegistry()
	p := Policy{
		ID:           "claude-malformed-sess",
		Version:      "2.7.0",
		Codec:        "claude",
		SHA256:       strings.Repeat("a", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		Executable:   "/opt/claude",
		Path:         "/v1/messages",
		Query:        "beta=true",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "mcp__tools__",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	billing := "x-anthropic-billing-header: cc_version=2.7.0.abc123; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env := "OS Version: Linux 6.14.0\nEnv: malformed-sess"
	rem := "<system-reminder>Sonnet 4.6.</system-reminder>"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"
	makeTurn := func(start Start, withHistory bool) (string, string, raw) {
		tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
		msgs := []record{{"role": "user", "content": []record{
			{"type": "text", "text": env},
			{"type": "text", "text": rem},
			{"type": "text", "text": counter},
			{"type": "text", "text": date},
			{"type": "text", "text": start.Input.Parts[0]},
		}}}
		if withHistory {
			msgs = append(msgs,
				record{"role": "assistant", "content": []record{
					{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"query": "test"}},
				}},
				record{"role": "user", "content": []record{
					{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
						{"type": "text", "text": "synthetic-result\n"},
						{"type": "text", "text": counter},
					}},
				}},
			)
		}
		b, err := json.Marshal(record{
			"model":      start.Input.Model,
			"max_tokens": 8192,
			"stream":     true,
			"thinking":   record{"type": "disabled"},
			"system": []record{
				{"type": "text", "text": billing},
				{"type": "text", "text": sdk},
				{"type": "text", "text": start.Input.Instructions},
			},
			"tools":    tools,
			"messages": msgs,
		})
		require.NoError(t, err)
		return "/v1/messages", "beta", b
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fix, caps, err := RecordFixture(ctx, RecordOptions{
		Profile:  p.ID,
		Runtime:  runcForTest,
		Model:    "claude-sonnet-4-6",
		Config:   cfg,
		Registry: reg,
		Starter: simulatedCLIStarter(t,
			func(s Start) (string, string, raw) { return makeTurn(s, false) },
			func(s Start) (string, string, raw) { return makeTurn(s, true) },
		),
	})
	require.NoError(t, err)
	require.Len(t, caps, 2)

	cloneCaps := func() []RecordedRequest {
		out := make([]RecordedRequest, len(caps))
		for i, c := range caps {
			out[i] = RecordedRequest{
				Turn:     c.Turn,
				Route:    c.Route,
				Query:    c.Query,
				Body:     append([]byte(nil), c.Body...),
				Expected: c.Expected.clone(),
			}
		}
		return out
	}

	cases := []struct {
		name   string
		mutate func([]RecordedRequest)
	}{
		{
			name: "nil_call_in_history",
			mutate: func(c []RecordedRequest) {
				c[1].Expected.History[0].Answer.Call = nil
			},
		},
		{
			name: "empty_call_id",
			mutate: func(c []RecordedRequest) {
				c[1].Expected.History[0].Answer.Call.ID = ""
			},
		},
		{
			name: "unknown_tool_name",
			mutate: func(c []RecordedRequest) {
				c[1].Expected.History[0].Answer.Call.Name = "unregistered_tool"
			},
		},
		{
			name: "non_object_call_arguments",
			mutate: func(c []RecordedRequest) {
				c[1].Expected.History[0].Answer.Call.Arguments = raw(`"not-an-object"`)
			},
		},
		{
			name: "stopped_exchange_in_history",
			mutate: func(c []RecordedRequest) {
				c[1].Expected.History[0].Result.Stop = true
			},
		},
		{
			name: "invalid_expected_input",
			mutate: func(c []RecordedRequest) {
				c[0].Expected.Input.Parts = nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			badCaps := cloneCaps()
			tc.mutate(badCaps)
			badSess := RecordedSession{
				Profile:  p.ID,
				Version:  p.Version,
				Model:    "claude-sonnet-4-6",
				Captures: badCaps,
			}

			// FormatRecordedSession must reject malformed expected exchanges.
			_, err := FormatRecordedSession(badSess)
			require.ErrorIs(t, err, ErrConfig)

			// LoadRecordedSessionFile must reject malformed expected exchanges from disk.
			rawBytes, err := json.MarshalIndent(badSess, "", "  ")
			require.NoError(t, err)
			badPath := filepath.Join(t.TempDir(), tc.name+".json")
			require.NoError(t, os.WriteFile(badPath, rawBytes, 0600))
			_, err = LoadRecordedSessionFile(badPath)
			require.ErrorIs(t, err, ErrConfig)

			// VerifyFixtureSessions must reject without panicking.
			require.NotPanics(t, func() {
				err := VerifyFixtureSessions(p, fix, []RecordedSession{badSess})
				require.ErrorIs(t, err, ErrConfig)
			})

			// RecordFixture must reject malformed VerifySessions before launching sandbox.
			called := false
			_, _, err = RecordFixture(ctx, RecordOptions{
				Profile:        p.ID,
				Runtime:        runcForTest,
				Model:          "claude-sonnet-4-6",
				Config:         cfg,
				Registry:       reg,
				VerifySessions: []RecordedSession{badSess},
				Starter: &instanceStarter{start: func() Instance {
					called = true
					return nil
				}},
			})
			require.ErrorIs(t, err, ErrConfig)
			require.False(t, called)
		})
	}
}

func TestRecordedSessionEnforcesTwoTurnSequenceModelAndCanonicalExpected(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	reg := NewRegistry()
	p := Policy{
		ID:           "claude-seq",
		Version:      "2.7.0",
		Codec:        "claude",
		SHA256:       strings.Repeat("a", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		Executable:   "/opt/claude",
		Path:         "/v1/messages",
		Query:        "beta=true",
		Credential:   "X-Api-Key",
		Value:        "placeholder",
		Prefix:       "mcp__tools__",
	}
	require.NoError(t, reg.RegisterPolicy(p))

	billing := "x-anthropic-billing-header: cc_version=2.7.0.abc123; cc_entrypoint=sdk-cli;"
	sdk := "You are a Claude agent, built on Anthropic's Claude Agent SDK."
	env := "OS Version: Linux 6.14.0\nEnv: seq-test"
	rem := "<system-reminder>Sonnet 4.6.</system-reminder>"
	counter := "<system-reminder>\n<total_tokens>190000 tokens left</total_tokens>\n</system-reminder>"
	date := "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"
	makeTurn := func(start Start, withHistory bool) (string, string, raw) {
		tools := []record{{"name": "mcp__tools__lookup", "description": start.Input.Tools[0].Description, "input_schema": json.RawMessage(start.Input.Tools[0].Schema)}}
		msgs := []record{{"role": "user", "content": []record{
			{"type": "text", "text": env},
			{"type": "text", "text": rem},
			{"type": "text", "text": counter},
			{"type": "text", "text": date},
			{"type": "text", "text": start.Input.Parts[0]},
		}}}
		if withHistory {
			msgs = append(msgs,
				record{"role": "assistant", "content": []record{
					{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": record{"query": "test"}},
				}},
				record{"role": "user", "content": []record{
					{"type": "tool_result", "tool_use_id": "call_1", "content": []record{
						{"type": "text", "text": "synthetic-result\n"},
						{"type": "text", "text": counter},
					}},
				}},
			)
		}
		b, err := json.Marshal(record{
			"model":      start.Input.Model,
			"max_tokens": 8192,
			"stream":     true,
			"thinking":   record{"type": "disabled"},
			"system": []record{
				{"type": "text", "text": billing},
				{"type": "text", "text": sdk},
				{"type": "text", "text": start.Input.Instructions},
			},
			"tools":    tools,
			"messages": msgs,
		})
		require.NoError(t, err)
		return "/v1/messages", "beta", b
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fix, caps, err := RecordFixture(ctx, RecordOptions{
		Profile:  p.ID,
		Runtime:  runcForTest,
		Model:    "claude-sonnet-4-6",
		Config:   cfg,
		Registry: reg,
		Starter: simulatedCLIStarter(t,
			func(s Start) (string, string, raw) { return makeTurn(s, false) },
			func(s Start) (string, string, raw) { return makeTurn(s, true) },
		),
	})
	require.NoError(t, err)
	require.Len(t, caps, 2)

	cloneCap := func(c RecordedRequest) RecordedRequest {
		return RecordedRequest{
			Turn:     c.Turn,
			Route:    c.Route,
			Query:    c.Query,
			Body:     append([]byte(nil), c.Body...),
			Expected: c.Expected.clone(),
		}
	}
	baseSess := func() RecordedSession {
		return RecordedSession{
			Profile:  p.ID,
			Version:  p.Version,
			Model:    "claude-sonnet-4-6",
			Captures: []RecordedRequest{cloneCap(caps[0]), cloneCap(caps[1])},
		}
	}

	cases := []struct {
		name   string
		mutate func(*RecordedSession)
	}{
		{
			name:   "truncated_only_turn_1",
			mutate: func(s *RecordedSession) { s.Captures = []RecordedRequest{s.Captures[0]} },
		},
		{
			name:   "truncated_only_turn_2",
			mutate: func(s *RecordedSession) { s.Captures = []RecordedRequest{s.Captures[1]} },
		},
		{
			name:   "extra_third_capture",
			mutate: func(s *RecordedSession) { s.Captures = append(s.Captures, cloneCap(s.Captures[1])) },
		},
		{
			name: "duplicated_turn_1_same_turn_number",
			mutate: func(s *RecordedSession) {
				s.Captures = []RecordedRequest{cloneCap(s.Captures[0]), cloneCap(s.Captures[0])}
			},
		},
		{
			name: "duplicated_turn_1_relabeled_as_turn_2",
			mutate: func(s *RecordedSession) {
				dup := cloneCap(s.Captures[0])
				dup.Turn = 2
				s.Captures = []RecordedRequest{cloneCap(s.Captures[0]), dup}
			},
		},
		{
			name:   "reordered_turn_2_then_turn_1",
			mutate: func(s *RecordedSession) { s.Captures = []RecordedRequest{s.Captures[1], s.Captures[0]} },
		},
		{
			name: "reordered_with_swapped_turn_numbers",
			mutate: func(s *RecordedSession) {
				c0 := cloneCap(s.Captures[1])
				c1 := cloneCap(s.Captures[0])
				c0.Turn = 1
				c1.Turn = 2
				s.Captures = []RecordedRequest{c0, c1}
			},
		},
		{
			name:   "non_sequential_turn_number",
			mutate: func(s *RecordedSession) { s.Captures[1].Turn = 3 },
		},
		{
			name:   "missing_session_model",
			mutate: func(s *RecordedSession) { s.Model = "" },
		},
		{
			name:   "whitespace_session_model",
			mutate: func(s *RecordedSession) { s.Model = "   " },
		},
		{
			name:   "declared_session_model_mismatch",
			mutate: func(s *RecordedSession) { s.Model = "claude-opus-4-6" },
		},
		{
			name:   "tampered_expected_instructions",
			mutate: func(s *RecordedSession) { s.Captures[0].Expected.Input.Instructions = "Tampered." },
		},
		{
			name:   "tampered_expected_tool_output",
			mutate: func(s *RecordedSession) { s.Captures[1].Expected.History[0].Result.Text = "tampered-output" },
		},
		{
			name: "tampered_expected_call_args",
			mutate: func(s *RecordedSession) {
				s.Captures[1].Expected.History[0].Answer.Call.Arguments = raw(`{"query":"other"}`)
			},
		},
		{
			name:   "tampered_expected_answer_text",
			mutate: func(s *RecordedSession) { s.Captures[1].Expected.History[0].Answer.Text = "unexpected" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := baseSess()
			tc.mutate(&bad)

			_, err := FormatRecordedSession(bad)
			require.ErrorIs(t, err, ErrConfig, "FormatRecordedSession must reject %s", tc.name)

			rawBytes, err := json.MarshalIndent(bad, "", "  ")
			require.NoError(t, err)
			badPath := filepath.Join(t.TempDir(), tc.name+".json")
			require.NoError(t, os.WriteFile(badPath, rawBytes, 0600))
			_, err = LoadRecordedSessionFile(badPath)
			require.ErrorIs(t, err, ErrConfig, "LoadRecordedSessionFile must reject %s", tc.name)

			err = VerifyFixtureSessions(p, fix, []RecordedSession{bad})
			require.ErrorIs(t, err, ErrConfig, "VerifyFixtureSessions must reject %s", tc.name)

			called := false
			_, _, err = RecordFixture(ctx, RecordOptions{
				Profile:        p.ID,
				Runtime:        runcForTest,
				Model:          "claude-sonnet-4-6",
				Config:         cfg,
				Registry:       reg,
				VerifySessions: []RecordedSession{bad},
				Starter: &instanceStarter{start: func() Instance {
					called = true
					return nil
				}},
			})
			require.ErrorIs(t, err, ErrConfig, "RecordFixture must reject %s", tc.name)
			require.False(t, called)
		})
	}

	// Route or query mismatch against the profile policy must also fail before replay.
	t.Run("route_and_query_mismatch_against_policy", func(t *testing.T) {
		for _, mutate := range []func(*RecordedSession){
			func(s *RecordedSession) { s.Captures[0].Route = "/v1/wrong" },
			func(s *RecordedSession) { s.Captures[1].Query = "none" },
		} {
			bad := baseSess()
			mutate(&bad)
			require.ErrorIs(t, VerifyFixtureSessions(p, fix, []RecordedSession{bad}), ErrConfig)
		}
	})
}

func TestSerializersValidateAgainstCorrespondingLoaders(t *testing.T) {
	t.Run("format_fixture_rejects_oversized_and_invalid_identity", func(t *testing.T) {
		// Oversized fixture exceeding MaxFrame must fail with ErrSize.
		oversized := Fixture{
			Profile:     "claude-big",
			Version:     "2.9.0",
			Codec:       "claude",
			SDKIdentity: strings.Repeat("a", MaxFrame),
		}
		_, err := FormatFixture(oversized)
		require.ErrorIs(t, err, ErrSize)

		// Fixture whose compact JSON fits in MaxFrame but indented JSON exceeds MaxFrame must fail with ErrSize.
		models := make(map[string]ModelFixture, 7000)
		for i := 0; i < 7000; i++ {
			models[fmt.Sprintf("model-%04d", i)] = ModelFixture{Reminder: "r"}
		}
		indentedOverflow := Fixture{
			Profile: "claude-indent",
			Version: "2.9.0",
			Codec:   "claude",
			Models:  models,
		}
		compact, err := json.Marshal(indentedOverflow)
		require.NoError(t, err)
		require.LessOrEqual(t, len(compact), MaxFrame)
		_, err = FormatFixture(indentedOverflow)
		require.ErrorIs(t, err, ErrSize)

		// Fixture with invalid profile/version identity must fail with ErrConfig.
		_, err = FormatFixture(Fixture{Profile: "../bad", Version: "1.0.0", Codec: "claude"})
		require.ErrorIs(t, err, ErrConfig)
		_, err = FormatFixture(Fixture{Profile: "ok", Version: "", Codec: "claude"})
		require.ErrorIs(t, err, ErrConfig)

		// LoadFixtureFile rejects oversized files with ErrSize.
		bigPath := filepath.Join(t.TempDir(), "oversized.json")
		require.NoError(t, os.WriteFile(bigPath, []byte(`{"profile":"ok","version":"1.0.0","sdk_identity":"`+strings.Repeat("x", MaxFrame)+`"}`), 0600))
		_, err = LoadFixtureFile(bigPath)
		require.ErrorIs(t, err, ErrSize)
	})

	t.Run("format_recorded_session_rejects_indentation_expanded_capture_body", func(t *testing.T) {
		// Build a compact JSON object <= MaxFrame that expands past MaxFrame once MarshalIndent indents it.
		var sb strings.Builder
		sb.WriteString(`{"items":[`)
		for i := 0; i < 45000; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteByte('1')
		}
		sb.WriteString(`]}`)
		compactBody := raw(sb.String())
		require.LessOrEqual(t, len(compactBody), MaxFrame, "compact body must fit in MaxFrame")

		canonical := canonicalRecordedConversations("claude-sonnet-4-6")
		sess := RecordedSession{
			Profile: "claude-indent",
			Version: "2.9.0",
			Model:   "claude-sonnet-4-6",
			Captures: []RecordedRequest{
				{Turn: 1, Route: "/v1/messages", Query: "beta", Body: compactBody, Expected: canonical[0]},
				{Turn: 2, Route: "/v1/messages", Query: "beta", Body: raw(`{"ok":true}`), Expected: canonical[1]},
			},
		}
		_, err := FormatRecordedSession(sess)
		require.ErrorIs(t, err, ErrSize, "FormatRecordedSession must reject captures expanded beyond MaxFrame by indentation")
	})

	t.Run("load_recorded_session_rejects_oversized_file", func(t *testing.T) {
		bigPath := filepath.Join(t.TempDir(), "oversized-session.json")
		require.NoError(t, os.WriteFile(bigPath, bytes.Repeat([]byte(" "), maxRecordedSessionBytes+16), 0600))
		_, err := LoadRecordedSessionFile(bigPath)
		require.ErrorIs(t, err, ErrSize)
	})
}
