package conformance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/conformance"
	"github.com/stretchr/testify/require"
)

type pipeInstance struct{ net.Conn }

func (pipeInstance) Name() string                                 { return "synthetic-conformance" }
func (pipeInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type thinkingTestCodec struct {
	requireActive bool
}

func (c thinkingTestCodec) ToolName(name string) string { return name }
func (c thinkingTestCodec) WithActiveThinkingRequired() (tether.Codec, error) {
	c.requireActive = true
	return c, nil
}
func (c thinkingTestCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	if route != "/v1/synthetic" || query != "none" {
		return tether.ErrAuxiliary
	}
	var payload struct {
		Turn            int                    `json:"turn"`
		ThinkingSetting *tether.ThinkingConfig `json:"thinking_setting,omitempty"`
		Signature       string                 `json:"signature,omitempty"`
		Thinking        []tether.ThinkingBlock `json:"thinking,omitempty"`
	}
	if err := tether.StrictDecode(body, &payload); err != nil {
		return tether.ErrRequest
	}
	if expected.Input.Thinking != nil && expected.Input.Thinking.Enabled {
		if c.requireActive {
			if payload.ThinkingSetting == nil || !payload.ThinkingSetting.Enabled || payload.ThinkingSetting.BudgetTokens < 1 || payload.ThinkingSetting.BudgetTokens > expected.Input.EffectiveThinkingBudget() {
				return &tether.RequestFault{Category: "settings"}
			}
		}
	} else if payload.ThinkingSetting != nil && payload.ThinkingSetting.Enabled {
		return &tether.RequestFault{Category: "settings"}
	}
	if len(expected.History) > 0 {
		if len(payload.Thinking) != len(expected.History[0].Answer.Thinking) {
			return &tether.RequestFault{Category: "thinking"}
		}
		for i := range payload.Thinking {
			if payload.Thinking[i] != expected.History[0].Answer.Thinking[i] {
				return &tether.RequestFault{Category: "thinking"}
			}
		}
	}
	return nil
}
func (thinkingTestCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}

type unsupportedTestCodec struct{}

func (unsupportedTestCodec) ToolName(name string) string { return name }
func (unsupportedTestCodec) Verify(route, query string, _ json.RawMessage, _ tether.Conversation) error {
	if route != "/v1/synthetic" || query != "none" {
		return tether.ErrAuxiliary
	}
	return nil
}
func (unsupportedTestCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}

type syntheticStarter struct {
	omitThinkingSetting bool
	omitThinkingReplay  bool
}

func (s syntheticStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		dec := json.NewDecoder(b)
		var start tether.Start
		if err := dec.Decode(&start); err != nil {
			return
		}
		turn1 := map[string]any{"turn": 1}
		if start.Input.Thinking != nil && start.Input.Thinking.Enabled && !s.omitThinkingSetting {
			turn1["thinking_setting"] = map[string]any{
				"enabled":       true,
				"budget_tokens": start.Input.EffectiveThinkingBudget(),
			}
		}
		turn1Body, _ := json.Marshal(turn1)
		f1, _ := json.Marshal(tether.Event{Kind: "infer", ID: 1, Route: "/v1/synthetic", Query: "none", Body: turn1Body})
		_, _ = fmt.Fprintln(b, string(f1))
		var resp1 tether.Response
		if err := dec.Decode(&resp1); err != nil {
			return
		}
		if resp1.Kind == "refuse" {
			rf, _ := json.Marshal(tether.Event{Kind: "failure", Reason: "refused"})
			_, _ = fmt.Fprintln(b, string(rf))
			return
		}
		var encodedAnswer string
		if err := json.Unmarshal(resp1.Body, &encodedAnswer); err != nil {
			return
		}
		var ans tether.Answer
		if err := json.Unmarshal([]byte(encodedAnswer), &ans); err != nil {
			return
		}
		f2, _ := json.Marshal(tether.Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"query":"test"}`)})
		_, _ = fmt.Fprintln(b, string(f2))
		var resp2 tether.Response
		if err := dec.Decode(&resp2); err != nil {
			return
		}
		turn2 := map[string]any{"turn": 2}
		if start.Input.Thinking != nil && start.Input.Thinking.Enabled && !s.omitThinkingSetting {
			turn2["thinking_setting"] = map[string]any{
				"enabled":       true,
				"budget_tokens": start.Input.EffectiveThinkingBudget(),
			}
		}
		if !s.omitThinkingReplay {
			turn2["thinking"] = ans.Thinking
		}
		turn2Body, _ := json.Marshal(turn2)
		f3, _ := json.Marshal(tether.Event{Kind: "infer", ID: 3, Route: "/v1/synthetic", Query: "none", Body: turn2Body})
		_, _ = fmt.Fprintln(b, string(f3))
		var resp3 tether.Response
		if err := dec.Decode(&resp3); err != nil {
			return
		}
		if resp3.Kind == "refuse" {
			rf, _ := json.Marshal(tether.Event{Kind: "failure", Reason: "refused"})
			_, _ = fmt.Fprintln(b, string(rf))
			return
		}
		code := 0
		sent := false
		exitFrame, _ := json.Marshal(tether.Event{Kind: "exited", Reason: "cli_exit", Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
		_, _ = fmt.Fprintln(b, string(exitFrame))
	}()
	return pipeInstance{a}, nil
}

func TestProfileSuite(t *testing.T) {
	prof := tether.Profile{
		ID:      "synthetic-basic",
		Policy:  "sha256:" + strings.Repeat("a", 64),
		Runtime: runcForTest,
		Config: tether.Config{
			Image:     "sha256:" + strings.Repeat("b", 64),
			Heartbeat: 500 * time.Millisecond,
			Lease:     5 * time.Second,
			Grace:     time.Second,
		},
		Codec:   thinkingTestCodec{},
		Starter: syntheticStarter{},
	}
	inspected := false
	turns := conformance.Profile(t, prof, "synthetic-model", func(t *testing.T, _ context.Context, name string, _ tether.Isolation) {
		inspected = true
		require.Equal(t, "synthetic-conformance", name)
	})
	require.True(t, inspected)
	require.Len(t, turns, 2)
	require.Empty(t, turns[1].History[0].Answer.Thinking)
}

func TestProfileThinkingSuite(t *testing.T) {
	prof := tether.Profile{
		ID:      "synthetic-thinking",
		Policy:  "sha256:" + strings.Repeat("a", 64),
		Runtime: runcForTest,
		Config: tether.Config{
			Image:     "sha256:" + strings.Repeat("b", 64),
			Heartbeat: 500 * time.Millisecond,
			Lease:     5 * time.Second,
			Grace:     time.Second,
		},
		Codec:         thinkingTestCodec{},
		Starter:       syntheticStarter{},
		AllowThinking: true,
	}
	inspected := false
	turns := conformance.ProfileThinking(t, prof, "synthetic-model", func(t *testing.T, _ context.Context, name string, _ tether.Isolation) {
		inspected = true
		require.Equal(t, "synthetic-conformance", name)
	})
	require.True(t, inspected)
	require.Len(t, turns, 2)
	require.Equal(t, "conformance-signature-verbatim==", turns[1].History[0].Answer.Thinking[0].Signature)

	// Unsupported third-party codec without ActiveThinkingCodec must fail closed before launching.
	unsupportedProf := prof
	unsupportedProf.Codec = unsupportedTestCodec{}
	_, err := tether.RequireActiveThinking(unsupportedProf)
	require.ErrorIs(t, err, tether.ErrConfig)

	// Capable third-party codec under RequireActiveThinking must fail when active reasoning or replay is omitted.
	for _, tc := range []struct {
		name     string
		starter  syntheticStarter
		category string
	}{
		{"omit_active_setting", syntheticStarter{omitThinkingSetting: true}, "settings"},
		{"omit_thinking_replay", syntheticStarter{omitThinkingReplay: true}, "thinking"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			strictProf, err := tether.RequireActiveThinking(prof)
			require.NoError(t, err)
			strictProf.Starter = tc.starter
			scenario := tether.NewSyntheticScenario("synthetic-model", &tether.ThinkingConfig{Enabled: true, BudgetTokens: 1024}, []tether.ThinkingBlock{{ID: "rs_conformance_1", Text: "Plan the lookup.", Signature: "conformance-signature-verbatim=="}})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, err = (tether.Host{
				Profile:   strictProf,
				Authority: testGrant{},
				Model:     scenario.ModelCallback(nil),
				Tool:      scenario.ToolCallback(nil),
			}).Run(ctx, scenario.Input)
			var fault *tether.RequestFault
			require.ErrorAs(t, err, &fault)
			require.Equal(t, tc.category, fault.Category)
		})
	}
}

func TestProfileThinkingCodexAssertsActiveReasoningSettings(t *testing.T) {
	const (
		skills = "codex-conf-skills"
		perms  = "codex-conf-perms"
		env    = "Today is 2026-12-20."
	)
	reg := tether.NewRegistry()
	require.NoError(t, reg.RegisterPolicy(tether.Policy{
		ID:           "codex-conf-thinking",
		Version:      "0.200.0",
		Codec:        "codex",
		SHA256:       strings.Repeat("5", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("5", 64)},
		Executable:   "/opt/codex",
		Path:         "/v1/responses",
		Credential:   "Authorization",
		Value:        "Bearer placeholder",
		Args:         []string{"exec", "-m", "gpt-4.1", "--json"},
	}))
	// Compute hashes matching the real codec's SHA-256 fingerprints.
	fix, err := tether.ExtractFixture(
		tether.Policy{ID: "codex-conf-thinking", Version: "0.200.0", Codec: "codex"},
		"o4-mini",
		[]tether.RecordedRequest{{
			Turn:  1,
			Route: "/v1/responses",
			Query: "none",
			Body: json.RawMessage(fmt.Sprintf(
				`{"model":"o4-mini","instructions":"Do research.","store":false,"stream":true,"tools":[{"type":"namespace","name":"mcp__tools","tools":[{"type":"function","name":"lookup","description":"Look up a value.","parameters":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}}]}],"input":[{"type":"message","role":"developer","content":[{"type":"input_text","text":%q},{"type":"input_text","text":%q}]},{"type":"message","role":"user","content":[{"type":"input_text","text":%q}]},{"type":"message","role":"user","content":[{"type":"input_text","text":"Research\n"}]}]}`,
				skills, perms, env,
			)),
		}},
		nil,
	)
	require.NoError(t, err)
	fix.WallPattern = `^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`
	require.NoError(t, reg.RegisterFixture(fix))

	makeCodexStarter := func(turn1Reasoning, turn2Reasoning map[string]any) tether.Starter {
		return starterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				dec := json.NewDecoder(b)
				var start tether.Start
				if err := dec.Decode(&start); err != nil {
					return
				}
				tools := []map[string]any{{
					"type": "namespace",
					"name": "mcp__tools",
					"tools": []map[string]any{{
						"type":        "function",
						"name":        "lookup",
						"description": start.Input.Tools[0].Description,
						"parameters":  json.RawMessage(start.Input.Tools[0].Schema),
					}},
				}}
				body1Map := map[string]any{
					"model":        start.Input.Model,
					"instructions": start.Input.Instructions,
					"store":        false,
					"stream":       true,
					"tools":        tools,
					"input": []map[string]any{
						{"type": "message", "role": "developer", "content": []map[string]any{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
						{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": env}}},
						{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
					},
				}
				if turn1Reasoning != nil {
					body1Map["reasoning"] = turn1Reasoning
				}
				b1, _ := json.Marshal(body1Map)
				f1, _ := json.Marshal(tether.Event{Kind: "infer", ID: 1, Route: "/v1/responses", Query: "none", Body: b1})
				_, _ = fmt.Fprintln(b, string(f1))
				var resp1 tether.Response
				if err := dec.Decode(&resp1); err != nil {
					return
				}
				if resp1.Kind == "refuse" {
					rf, _ := json.Marshal(tether.Event{Kind: "failure", Reason: "refused"})
					_, _ = fmt.Fprintln(b, string(rf))
					return
				}
				f2, _ := json.Marshal(tether.Event{Kind: "tool", ID: 2, Name: "lookup", Body: json.RawMessage(`{"query":"test"}`)})
				_, _ = fmt.Fprintln(b, string(f2))
				var resp2 tether.Response
				if err := dec.Decode(&resp2); err != nil || resp2.Kind != "reply" {
					return
				}
				body2Map := map[string]any{
					"model":        start.Input.Model,
					"instructions": start.Input.Instructions,
					"store":        false,
					"stream":       true,
					"tools":        tools,
					"input": []map[string]any{
						{"type": "message", "role": "developer", "content": []map[string]any{{"type": "input_text", "text": skills}, {"type": "input_text", "text": perms}}},
						{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": env}}},
						{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": start.Input.Parts[0] + "\n"}}},
						{"type": "reasoning", "id": "rs_conformance_1", "summary": []map[string]any{{"type": "summary_text", "text": "Plan the lookup."}}, "encrypted_content": "conformance-signature-verbatim=="},
						{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"query":"test"}`},
						{"type": "function_call_output", "call_id": "call_1", "output": []map[string]any{
							{"type": "input_text", "text": "Wall time: 0.25 seconds\nOutput:"},
							{"type": "input_text", "text": "synthetic-result"},
						}},
					},
				}
				if turn2Reasoning != nil {
					body2Map["reasoning"] = turn2Reasoning
				}
				b2, _ := json.Marshal(body2Map)
				f3, _ := json.Marshal(tether.Event{Kind: "infer", ID: 3, Route: "/v1/responses", Query: "none", Body: b2})
				_, _ = fmt.Fprintln(b, string(f3))
				var resp3 tether.Response
				if err := dec.Decode(&resp3); err != nil {
					return
				}
				if resp3.Kind == "refuse" {
					rf, _ := json.Marshal(tether.Event{Kind: "failure", Reason: "refused"})
					_, _ = fmt.Fprintln(b, string(rf))
					return
				}
				code := 0
				sent := false
				exitFrame, _ := json.Marshal(tether.Event{Kind: "exited", Reason: "cli_exit", Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
				_, _ = fmt.Fprintln(b, string(exitFrame))
			}()
			return pipeInstance{a}, nil
		})
	}

	cfg := tether.Config{
		Image:     "sha256:" + strings.Repeat("b", 64),
		Heartbeat: 500 * time.Millisecond,
		Lease:     5 * time.Second,
		Grace:     time.Second,
	}

	// Active reasoning settings on both turns pass conformance.ProfileThinking.
	activeProf, err := reg.ProfileWithOptions("codex-conf-thinking", runcForTest, "o4-mini", cfg, tether.WithThinking(), tether.WithNeutralModelLaunch())
	require.NoError(t, err)
	activeProf.Starter = makeCodexStarter(
		map[string]any{"effort": "low", "summary": "auto"},
		map[string]any{"effort": "low", "summary": "auto"},
	)
	turns := conformance.ProfileThinking(t, activeProf, "o4-mini", func(t *testing.T, _ context.Context, name string, _ tether.Isolation) {
		require.Equal(t, "synthetic-conformance", name)
	})
	require.Len(t, turns, 2)
	require.Equal(t, "conformance-signature-verbatim==", turns[1].History[0].Answer.Thinking[0].Signature)

	// Absent or inactive reasoning settings must fail when thinking qualification enforces active settings.
	for _, tc := range []struct {
		name string
		r1   map[string]any
		r2   map[string]any
	}{
		{"absent_turn1", nil, map[string]any{"effort": "low", "summary": "auto"}},
		{"effort_none_turn1", map[string]any{"effort": "none"}, map[string]any{"effort": "low", "summary": "auto"}},
		{"summary_omitted_turn1", map[string]any{"effort": "low"}, map[string]any{"effort": "low", "summary": "auto"}},
		{"summary_null_turn1", map[string]any{"effort": "low", "summary": nil}, map[string]any{"effort": "low", "summary": "auto"}},
		{"summary_none_turn1", map[string]any{"effort": "low", "summary": "none"}, map[string]any{"effort": "low", "summary": "auto"}},
		{"absent_turn2", map[string]any{"effort": "low", "summary": "auto"}, nil},
		{"summary_omitted_turn2", map[string]any{"effort": "low", "summary": "auto"}, map[string]any{"effort": "low"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prof, err := reg.ProfileWithOptions("codex-conf-thinking", runcForTest, "o4-mini", cfg, tether.WithThinking(), tether.WithNeutralModelLaunch())
			require.NoError(t, err)
			prof.Starter = makeCodexStarter(tc.r1, tc.r2)
			prof, err = tether.RequireActiveThinking(prof)
			require.NoError(t, err)
			scenario := tether.NewSyntheticScenario("o4-mini", &tether.ThinkingConfig{Enabled: true, BudgetTokens: 1024}, []tether.ThinkingBlock{{ID: "rs_conformance_1", Text: "Plan the lookup.", Signature: "conformance-signature-verbatim=="}})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, err = (tether.Host{
				Profile:   prof,
				Authority: testGrant{},
				Model:     scenario.ModelCallback(nil),
				Tool:      scenario.ToolCallback(nil),
			}).Run(ctx, scenario.Input)
			var fault *tether.RequestFault
			require.ErrorAs(t, err, &fault)
			require.Equal(t, "settings", fault.Category)
		})
	}
}

type starterFunc func(context.Context, tether.Isolation) (tether.Instance, error)

func (f starterFunc) Start(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
	return f(ctx, iso)
}

type testGrant struct{}

func (testGrant) Check(ctx context.Context) error      { return ctx.Err() }
func (testGrant) CheckLease(ctx context.Context) error { return ctx.Err() }
