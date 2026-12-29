// Package conformance exercises a registered profile against real isolated processes.
package conformance

import (
	"context"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type grant struct{}

func (grant) Check(ctx context.Context) error      { return ctx.Err() }
func (grant) CheckLease(ctx context.Context) error { return ctx.Err() }

func runProfileScenario(t *testing.T, p tether.Profile, scenario tether.SyntheticScenario, inspect func(*testing.T, context.Context, string, tether.Isolation)) []tether.Conversation {
	t.Helper()
	require.NotNil(t, inspect)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	spec := tether.Isolation{Runtime: p.Runtime, Image: p.Config.Image, Lease: p.Config.Lease, Grace: p.Config.Grace, Deadline: deadline}
	instance, err := p.Starter.Start(ctx, spec)
	require.NoError(t, err)
	func() {
		defer instance.Close()
		require.NotEmpty(t, instance.Name())
		inspect(t, ctx, instance.Name(), spec)
	}()
	var turns []tether.Conversation
	var calls []tether.Call
	h := tether.Host{
		Profile:   p,
		Authority: grant{},
		Model: scenario.ModelCallback(func(c tether.Conversation) {
			turns = append(turns, c)
		}),
		Tool: scenario.ToolCallback(func(k tether.Call) {
			calls = append(calls, k)
		}),
	}
	result, err := h.Run(ctx, scenario.Input)
	require.NoError(t, err)
	require.Equal(t, p.Policy, result.Policy)
	require.Equal(t, scenario.FinalText, result.Text)
	require.Equal(t, 2, result.ModelCalls)
	require.Equal(t, 3, result.Calls)
	require.Len(t, calls, 1)
	require.Equal(t, scenario.ExpectedCall.Name, calls[0].Name)
	require.JSONEq(t, string(scenario.ExpectedCall.Arguments), string(calls[0].Arguments))
	require.Len(t, turns, 2)
	require.Equal(t, scenario.Input, turns[0].Input)
	require.Len(t, turns[1].History, 1)
	require.Equal(t, scenario.ToolOutput, turns[1].History[0].Result.Text)
	if len(scenario.FirstThinking) > 0 {
		require.Equal(t, scenario.FirstThinking, turns[1].History[0].Answer.Thinking)
	}
	return turns
}

// Profile runs a full attempt. The caller supplies an externally observed
// isolation check for its launcher. The runner independently checks the guest.
func Profile(t *testing.T, p tether.Profile, model string, inspect func(*testing.T, context.Context, string, tether.Isolation)) []tether.Conversation {
	t.Helper()
	return runProfileScenario(t, p, tether.NewSyntheticScenario(model, nil, nil), inspect)
}

// ProfileThinking exercises a profile opted into extended thinking, verifying
// that the CLI requests active thinking/reasoning settings and that thinking
// blocks and provider signatures survive the tool exchange untouched.
func ProfileThinking(t *testing.T, p tether.Profile, model string, inspect func(*testing.T, context.Context, string, tether.Isolation)) []tether.Conversation {
	t.Helper()
	var err error
	p, err = tether.RequireActiveThinking(p)
	require.NoError(t, err)
	wantThinking := []tether.ThinkingBlock{{ID: "rs_conformance_1", Text: "Plan the lookup.", Signature: "conformance-signature-verbatim=="}}
	scenario := tether.NewSyntheticScenario(model, &tether.ThinkingConfig{Enabled: true, BudgetTokens: 1024}, wantThinking)
	return runProfileScenario(t, p, scenario, inspect)
}
