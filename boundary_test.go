package agenttether

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// HOST-1. Dropped constraints are tolerated only in the CLI's declaration.
func TestSchemaProjection(t *testing.T) {
	policy, _, err := LoadPolicy("codex")
	require.NoError(t, err)
	c := wireCodec{policy: policy}
	canonical := json.RawMessage(`{"type":"object","properties":{"maxItems":{"type":"string","maxLength":12}},"required":["maxItems"]}`)
	require.True(t, c.matchesSchema(json.RawMessage(`{"type":"object","properties":{"maxItems":{"type":"string"}},"required":["maxItems"]}`), canonical))
	require.False(t, c.matchesSchema(json.RawMessage(`{"type":"object","properties":{},"required":["maxItems"]}`), canonical))
	require.False(t, c.matchesSchema(json.RawMessage(`{"type":"object","properties":{"maxItems":{"type":"string"}}}`), canonical))
	bounds := raw(`{"type":"integer","minimum":1,"maximum":365}`)
	require.True(t, c.matchesSchema(raw(`{"type":"integer"}`), bounds))
	require.False(t, c.matchesSchema(raw(`{"type":"number"}`), bounds))
	require.False(t, c.matchesSchema(raw(`{"type":"integer","minimum":0}`), bounds))
	require.False(t, c.tools(nil, nil))
}

// FRAME-1. Callbacks inherit the attempt deadline and the cause of a lease loss.
func TestRevokeCallback(t *testing.T) {
	g := &grant{}
	observed := make(chan error, 1)
	conn, _, done := session(t, func(ctx context.Context, _ Conversation) (Answer, CallbackError) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("The callback lost its deadline.")
		}
		g.lost.Store(true)
		<-ctx.Done()
		observed <- context.Cause(ctx)
		return Answer{}, CallbackError{Interrupted: true}
	}, noTool, g)
	send(t, conn, inferFrame)
	require.ErrorIs(t, (<-done).err, ErrLease)
	require.ErrorIs(t, <-observed, ErrLease)
}

// JSON-1. Include the envelope and JSON escaping before admitting a reply.
func TestEnvelopeBound(t *testing.T) {
	payload := strings.Repeat("x", MaxFrame-2)
	body, err := json.Marshal(payload)
	require.NoError(t, err)
	_, err = encodeFrame(Response{Kind: "reply", ID: 1, Body: body})
	require.ErrorIs(t, err, ErrSize)
}
