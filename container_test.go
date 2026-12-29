package agenttether_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/conformance"

	"github.com/stretchr/testify/require"
)

func profileTestModel(profile string) string {
	if m := os.Getenv("TETHER_MODEL_" + profile); m != "" {
		return m
	}
	if m := os.Getenv("TETHER_MODEL"); m != "" {
		return m
	}
	return tether.DefaultRecordModel(profile)
}

// admitTestRuntime admits the runtime the container tests were asked to use
// (TETHER_RUNTIME) the way a host does, with the runc opt-out.
func admitTestRuntime(t testing.TB, name string) tether.AdmittedRuntime {
	t.Helper()
	rt, err := tether.RuntimePolicy{AllowRunc: true}.Admit(name)
	require.NoError(t, err)
	return rt
}

func profileTestModelNeutral(profile string) bool {
	if v, ok := os.LookupEnv("TETHER_MODEL_NEUTRAL_" + profile); ok && v != "" {
		b, err := strconv.ParseBool(v)
		return err == nil && b
	}
	if v, ok := os.LookupEnv("TETHER_MODEL_NEUTRAL"); ok && v != "" {
		b, err := strconv.ParseBool(v)
		return err == nil && b
	}
	return false
}

func profileTestOptions(profile string, extra ...tether.ProfileOption) []tether.ProfileOption {
	var opts []tether.ProfileOption
	if profileTestModelNeutral(profile) {
		opts = append(opts, tether.WithNeutralModelLaunch())
	}
	opts = append(opts, extra...)
	return opts
}

func marshalTurnsForParity(t *testing.T, turns []tether.Conversation) []byte {
	t.Helper()
	normalized := make([]tether.Conversation, len(turns))
	for i, turn := range turns {
		turn.Input.Model = ""
		normalized[i] = turn
	}
	data, err := json.Marshal(normalized)
	require.NoError(t, err)
	return data
}

func TestProfileTestModelSelection(t *testing.T) {
	t.Setenv("TETHER_MODEL", "")
	t.Setenv("TETHER_MODEL_claude", "")
	t.Setenv("TETHER_MODEL_codex", "")
	require.Equal(t, "claude-sonnet-4-6", profileTestModel("claude"))
	require.Equal(t, "gpt-4.1", profileTestModel("codex"))

	t.Setenv("TETHER_MODEL", "claude-opus-4-6")
	require.Equal(t, "claude-opus-4-6", profileTestModel("claude"))
	require.Equal(t, "claude-opus-4-6", profileTestModel("codex"))

	t.Setenv("TETHER_MODEL_codex", "o4-mini")
	require.Equal(t, "claude-opus-4-6", profileTestModel("claude"))
	require.Equal(t, "o4-mini", profileTestModel("codex"))
}

func TestProfileTestModelNeutralSelection(t *testing.T) {
	cfg := tether.Config{
		Image:     "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Heartbeat: time.Second,
		Lease:     15 * time.Second,
		Grace:     2 * time.Second,
	}

	t.Setenv("TETHER_MODEL_NEUTRAL", "")
	t.Setenv("TETHER_MODEL_NEUTRAL_claude", "")
	t.Setenv("TETHER_MODEL_NEUTRAL_codex", "")
	require.False(t, profileTestModelNeutral("claude"))
	require.False(t, profileTestModelNeutral("codex"))

	// Default options preserve pinned codex wire model gpt-4.1 in both standard and thinking modes.
	pinnedTurns, err := tether.BuiltinWithOptions("codex", tether.RuncForTest, "o4-mini", cfg, profileTestOptions("codex")...)
	require.NoError(t, err)
	wirePinned, err := pinnedTurns.Codec.Encode(tether.Answer{Model: "o4-mini", Text: "done"})
	require.NoError(t, err)
	require.Contains(t, string(wirePinned), `\"model\":\"gpt-4.1\"`)

	// Explicit TETHER_MODEL_NEUTRAL=1 enables neutral launch across both conformance option sets.
	t.Setenv("TETHER_MODEL_NEUTRAL", "1")
	require.True(t, profileTestModelNeutral("claude"))
	require.True(t, profileTestModelNeutral("codex"))

	neutralTurns, err := tether.BuiltinWithOptions("codex", tether.RuncForTest, "o4-mini", cfg, profileTestOptions("codex")...)
	require.NoError(t, err)
	wireNeutral, err := neutralTurns.Codec.Encode(tether.Answer{Model: "o4-mini", Text: "done"})
	require.NoError(t, err)
	require.Contains(t, string(wireNeutral), `\"model\":\"o4-mini\"`)

	neutralThinking, err := tether.BuiltinWithOptions("codex", tether.RuncForTest, "o4-mini", cfg, profileTestOptions("codex", tether.WithThinking())...)
	require.NoError(t, err)
	wireThinking, err := neutralThinking.Codec.Encode(tether.Answer{Model: "o4-mini", Text: "done"})
	require.NoError(t, err)
	require.Contains(t, string(wireThinking), `\"model\":\"o4-mini\"`)

	// Per-profile TETHER_MODEL_NEUTRAL_<profile> overrides the global setting.
	t.Setenv("TETHER_MODEL_NEUTRAL_codex", "0")
	require.True(t, profileTestModelNeutral("claude"))
	require.False(t, profileTestModelNeutral("codex"))

	t.Setenv("TETHER_MODEL_NEUTRAL", "0")
	t.Setenv("TETHER_MODEL_NEUTRAL_codex", "true")
	require.False(t, profileTestModelNeutral("claude"))
	require.True(t, profileTestModelNeutral("codex"))
}

// HOST-1 and HOST-2 are tested using real CLI binaries and a synthetic provider.
func TestProfileTurns(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME and both local image IDs to run offline container tests.")
	}
	var baseline []byte
	for _, profile := range []string{"claude", "codex"} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")
			model := profileTestModel(profile)
			cfg := tether.Config{Image: os.Getenv("TETHER_IMAGE_" + profile), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
			p, err := tether.BuiltinWithOptions(profile, admitTestRuntime(t, runtime), model, cfg, profileTestOptions(profile)...)
			require.NoError(t, err)
			turns := conformance.Profile(t, p, model, conformance.Docker)
			data := marshalTurnsForParity(t, turns)
			if baseline == nil {
				baseline = data
			} else {
				require.Equal(t, baseline, data)
			}
		})
	}
}

// HOST-1/E6. Each CLI words a failed, blank or very long tool result its own way
// in the next model request, and verification must accept that wording. The host
// keeps the result as the tool returned it.
func TestToolResultShapesReachTheNextTurn(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME and both local image IDs to run offline container tests.")
	}
	results := []tether.ToolResult{
		{Text: "ok"},
		{Text: ""},
		{Text: " \n"},
		{Text: "line\n"},
		{Text: "write failed", IsError: true},
		{Text: "  padded \n\n", IsError: true},
		{Text: "", IsError: true},
		{Text: "\n", IsError: true},
		{Text: "<error>a</error> é\u2028\r\nz", IsError: true},
		{Text: strings.Repeat("a", 5500) + strings.Repeat("b", 5524), IsError: true},
		{Text: strings.Repeat("a", 5500) + strings.Repeat("b", 5525), IsError: true},
	}
	for _, profile := range []string{"claude", "codex"} {
		t.Run(profile, func(t *testing.T) {
			results := results
			if profile == "claude" {
				// Codex cuts any result this long, which verification refuses.
				results = append(slices.Clone(results), tether.ToolResult{Text: strings.Repeat("\U0001f600", 6000), IsError: true})
			}
			model := profileTestModel(profile)
			cfg := tether.Config{Image: os.Getenv("TETHER_IMAGE_" + profile), Heartbeat: time.Second, Lease: 30 * time.Second, Grace: 2 * time.Second}
			p, err := tether.BuiltinWithOptions(profile, admitTestRuntime(t, runtime), model, cfg, profileTestOptions(profile)...)
			require.NoError(t, err)
			var history []tether.Exchange
			h := tether.Host{
				Profile:   p,
				Authority: containerGrant{},
				Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
					history = c.History
					n := len(c.History)
					if n == len(results) {
						return tether.Answer{Text: "done"}, tether.CallbackError{}
					}
					return tether.Answer{Call: &tether.Call{ID: "call_" + strconv.Itoa(n), Name: "lookup", Arguments: json.RawMessage(`{"n":` + strconv.Itoa(n) + `}`)}}, tether.CallbackError{}
				},
				Tool: func(_ context.Context, call tether.Call) (tether.ToolResult, tether.CallbackError) {
					var args struct{ N int }
					if json.Unmarshal(call.Arguments, &args) != nil || args.N < 0 || args.N >= len(results) {
						return tether.ToolResult{}, tether.CallbackError{Independent: errors.New("unexpected arguments")}
					}
					return results[args.N], tether.CallbackError{}
				},
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			res, err := h.Run(ctx, tether.Input{
				Instructions: "Look things up.", Parts: []string{"Begin."}, Model: model, MaxTokens: 8192, MaxTurns: len(results) + 1,
				Tools: []tether.Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object","properties":{"n":{"type":"integer"}},"required":["n"]}`)}},
			})
			require.NoError(t, err, "after %d results", len(history))
			require.Equal(t, "done", res.Text)
			require.Len(t, history, len(results))
			for i, want := range results {
				require.Equal(t, want, history[i].Result)
			}
		})
	}
}

// B5: Real CLI signature replay and thinking verification under isolated container execution.
func TestProfileThinking(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME and both local image IDs to run offline container tests.")
	}
	var baseline []byte
	for _, profile := range []string{"claude", "codex"} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")
			model := profileTestModel(profile)
			cfg := tether.Config{Image: os.Getenv("TETHER_IMAGE_" + profile), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
			p, err := tether.BuiltinWithOptions(profile, admitTestRuntime(t, runtime), model, cfg, profileTestOptions(profile, tether.WithThinking())...)
			require.NoError(t, err)
			turns := conformance.ProfileThinking(t, p, model, conformance.Docker)
			data := marshalTurnsForParity(t, turns)
			if baseline == nil {
				baseline = data
			} else {
				require.Equal(t, baseline, data)
			}
		})
	}
}

// S1, S3, S4, D2, G1, G3, G7-G10: Real-container session E2E verification of
// both pinned CLIs (claude and codex) under runc (Docker) and runsc (gVisor).
func TestSessionProfileE2E(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME (runc or runsc) and both local image IDs to run offline container session tests.")
	}
	models := map[string]string{
		"claude": "claude-sonnet-4-6",
		"codex":  "gpt-4.1",
	}
	for _, profile := range []string{"claude", "codex"} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")
			t.Setenv("OPENAI_API_KEY", "fixture-canary")
			cfg := tether.Config{
				Image:        os.Getenv("TETHER_IMAGE_" + profile),
				Heartbeat:    time.Second,
				Lease:        15 * time.Second,
				Grace:        2 * time.Second,
				LeaseCeiling: 2 * time.Minute,
				Limits: tether.Limits{
					MaxFrame:       512 << 10,
					MaxConcurrency: 4,
					MaxModelCalls:  16,
				},
			}
			p, err := tether.Builtin(profile, admitTestRuntime(t, runtime), models[profile], cfg)
			require.NoError(t, err)
			conformance.SessionProfile(t, p, models[profile], conformance.Docker)
		})
	}
}

// TestWarmPoolRealConformance exercises WarmPool over real containers (Docker),
// verifying warm hits, single-use confinement, and near-expiry lease reset on real boxes.
func TestWarmPoolRealConformance(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	image := os.Getenv("TETHER_IMAGE_claude")
	if runtime == "" || image == "" {
		t.Skip("Set TETHER_RUNTIME and TETHER_IMAGE_claude to run real WarmPool conformance.")
	}

	var mu sync.Mutex
	var warmHits []string
	docker := tether.Docker{RequireRuntime: runtime}
	pool, err := tether.NewWarmPool(tether.WarmPoolConfig{
		Starter:            docker,
		Runtime:            admitTestRuntime(t, runtime),
		Image:              image,
		Lease:              15 * time.Second,
		Grace:              2 * time.Second,
		Size:               2,
		MaxAge:             12 * time.Second,
		MaxAttemptDuration: 2 * time.Minute,
		OnEvent: func(ev tether.PoolEvent) {
			if ev.Kind == tether.PoolEventWarmHit {
				mu.Lock()
				warmHits = append(warmHits, ev.Instance)
				mu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	defer pool.Close()

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancelWait()
	require.NoError(t, pool.WaitReady(waitCtx))

	cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
	p, err := tether.Builtin("claude", admitTestRuntime(t, runtime), "claude-sonnet-4-6", cfg)
	require.NoError(t, err)
	p.Starter = pool
	conformance.Profile(t, p, "claude-sonnet-4-6", conformance.Docker)

	mu.Lock()
	require.GreaterOrEqual(t, len(warmHits), 1, "expected at least one warm-pool hit on real containers")
	if len(warmHits) >= 2 {
		require.NotEqual(t, warmHits[0], warmHits[1], "warm pool must never reuse a container")
	}
	mu.Unlock()

	// Near-expiry warm checkout on a real container: idle past half of a short lease,
	// then delay the first model reply past the original idle+lease window.
	shortLease := 4 * time.Second
	nearPool, err := tether.NewWarmPool(tether.WarmPoolConfig{
		Starter:            docker,
		Runtime:            admitTestRuntime(t, runtime),
		Image:              image,
		Lease:              shortLease,
		Grace:              time.Second,
		Size:               1,
		MaxAge:             3 * time.Second,
		MaxAttemptDuration: time.Minute,
	})
	require.NoError(t, err)
	defer nearPool.Close()

	waitCtx2, cancelWait2 := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancelWait2()
	require.NoError(t, nearPool.WaitReady(waitCtx2))

	time.Sleep(2200 * time.Millisecond)
	nearCfg := tether.Config{Image: image, Heartbeat: 3 * time.Second, Lease: shortLease, Grace: time.Second}
	nearProf, err := tether.Builtin("claude", admitTestRuntime(t, runtime), "claude-sonnet-4-6", nearCfg)
	require.NoError(t, err)
	nearProf.Starter = nearPool

	in := tether.Input{
		Instructions: "Do research.",
		Parts:        []string{"Research"},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    8192,
		MaxTurns:     2,
		Tools:        []tether.Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)}},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h := tether.Host{
		Profile:   nearProf,
		Authority: realTestAuthority{},
		Model: func(ctx context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			select {
			case <-time.After(2500 * time.Millisecond):
				return tether.Answer{Text: "warm-lease-reset-ok"}, tether.CallbackError{}
			case <-ctx.Done():
				return tether.Answer{}, tether.CallbackError{Interrupted: true}
			}
		},
		Tool: func(context.Context, tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{}, tether.CallbackError{}
		},
	}
	res, err := h.Run(ctx, in)
	require.NoError(t, err)
	require.Equal(t, "warm-lease-reset-ok", res.Text)
}

type realTestAuthority struct{}

func (realTestAuthority) Check(ctx context.Context) error      { return ctx.Err() }
func (realTestAuthority) CheckLease(ctx context.Context) error { return ctx.Err() }
func (realTestAuthority) RenewLease(ctx context.Context, d time.Duration) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	return time.Now().Add(d), nil
}

// B7: non-text inputs round-trip by hash reference under --network=none while
// keeping every wire frame within MaxFrame.
func TestProfileAttachments(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME and both local image IDs to run offline container tests.")
	}
	for _, profile := range []string{"claude", "codex"} {
		t.Run(profile, func(t *testing.T) {
			cfg := tether.Config{Image: os.Getenv("TETHER_IMAGE_" + profile), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(profile, admitTestRuntime(t, runtime), "claude-sonnet-4-6", cfg)
			require.NoError(t, err)
			conformance.ProfileWithAttachment(t, p, "claude-sonnet-4-6")
		})
	}
}
