// Package conformance exercises a registered profile against real isolated processes.
package conformance

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type grant struct{}

func (grant) Check(ctx context.Context) error      { return ctx.Err() }
func (grant) CheckLease(ctx context.Context) error { return ctx.Err() }

// Profile runs a full attempt. The caller supplies an externally observed
// isolation check for its launcher. The runner independently checks the guest.
func Profile(t *testing.T, p tether.Profile, model string, inspect func(*testing.T, context.Context, string, tether.Isolation)) []tether.Conversation {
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
	in := tether.Input{Instructions: "Do research.", Parts: []string{"Research"}, Model: model, MaxTokens: 8192, MaxTurns: 2, Tools: []tether.Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)}}}
	var turns []tether.Conversation
	var calls []tether.Call
	h := tether.Host{Profile: p, Authority: grant{}, Model: func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
		turns = append(turns, c)
		if len(c.History) == 0 {
			return tether.Answer{Call: &tether.Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"query":"test"}`)}}, tether.CallbackError{}
		}
		return tether.Answer{Text: "done"}, tether.CallbackError{}
	}, Tool: func(_ context.Context, k tether.Call) (tether.ToolResult, tether.CallbackError) {
		calls = append(calls, k)
		return tether.ToolResult{Text: "synthetic-result"}, tether.CallbackError{}
	}}
	result, err := h.Run(ctx, in)
	require.NoError(t, err)
	require.Equal(t, "done", result.Text)
	require.Equal(t, 2, result.ModelCalls)
	require.Equal(t, 3, result.Calls)
	require.Len(t, calls, 1)
	require.Equal(t, "lookup", calls[0].Name)
	require.JSONEq(t, `{"query":"test"}`, string(calls[0].Arguments))
	require.Len(t, turns, 2)
	require.Equal(t, in, turns[0].Input)
	require.Len(t, turns[1].History, 1)
	require.Equal(t, "synthetic-result", turns[1].History[0].Result.Text)
	return turns
}
