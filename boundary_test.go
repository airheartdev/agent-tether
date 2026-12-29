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

// HOST-1. Codex rewrites every schema inside a tool's schema, not only
// those under "properties" and "items" (codex-rs/tools/src/json_schema.rs).
func TestSchemaProjectionMatchesCodexRewrites(t *testing.T) {
	policy, _, err := LoadPolicy("codex")
	require.NoError(t, err)
	c := wireCodec{policy: policy}
	for name, tc := range map[string]struct{ declared, sent string }{
		"object without properties": {`{"type":"object"}`, `{"type":"object","properties":{}}`},
		"nested in properties":      {`{"type":"object","properties":{"a":{"type":"object"}}}`, `{"type":"object","properties":{"a":{"type":"object","properties":{}}}}`},
		"nullable object":           {`{"type":["object","null"]}`, `{"type":["object","null"],"properties":{}}`},
		"items":                     {`{"type":"array","maxItems":2,"items":{"type":"object"}}`, `{"type":"array","items":{"type":"object","properties":{}}}`},
		"additional properties":     {`{"type":"object","properties":{},"additionalProperties":{"type":"string","maxLength":4}}`, `{"type":"object","properties":{},"additionalProperties":{"type":"string"}}`},
		"const":                     {`{"type":"string","const":"a"}`, `{"type":"string","enum":["a"]}`},
		"oneOf":                     {`{"type":"object","oneOf":[{"type":"object","properties":{"n":{"type":"integer","minimum":1}}},{"type":"object"}]}`, `{"type":"object","properties":{},"oneOf":[{"type":"object","properties":{"n":{"type":"integer"}}},{"type":"object","properties":{}}]}`},
		// As captured from the pinned CLI.
		"captured from Codex":        {`{"type":"object","oneOf":[{"type":"object","description":"A.","properties":{"kind":{"type":"string","const":"a"},"items":{"type":"array","minItems":1,"maxItems":5,"uniqueItems":true,"items":{"type":"object","properties":{"name":{"type":"string","minLength":1,"maxLength":20},"bare":{"type":"object"}},"required":["name"],"additionalProperties":false}}},"required":["kind"],"additionalProperties":false},{"type":"object","properties":{"kind":{"type":"string","enum":["b"]},"n":{"type":"integer","minimum":1,"maximum":9},"u":{"anyOf":[{"type":"string","maxLength":3},{"type":"null"}]},"v":{"allOf":[{"type":"string","minLength":2}]},"m":{"type":"object","additionalProperties":{"type":"string","maxLength":4}}},"required":["kind"]}]}`, `{"type":"object","properties":{},"oneOf":[{"type":"object","description":"A.","properties":{"items":{"type":"array","items":{"type":"object","properties":{"bare":{"type":"object","properties":{}},"name":{"type":"string"}},"required":["name"],"additionalProperties":false},"minItems":1},"kind":{"type":"string","enum":["a"]}},"required":["kind"],"additionalProperties":false},{"type":"object","properties":{"kind":{"type":"string","enum":["b"]},"m":{"type":"object","properties":{},"additionalProperties":{"type":"string"}},"n":{"type":"integer"},"u":{"anyOf":[{"type":"string"},{"type":"null"}]},"v":{"allOf":[{"type":"string"}]}},"required":["kind"]}]}`},
		"anyOf":                      {`{"anyOf":[{"type":"string","maxLength":3},{"type":"null"}]}`, `{"anyOf":[{"type":"string"},{"type":"null"}]}`},
		"allOf":                      {`{"allOf":[{"type":"string","minLength":3}]}`, `{"allOf":[{"type":"string"}]}`},
		"$defs":                      {`{"$ref":"#/$defs/a","$defs":{"a":{"type":"object"}}}`, `{"$ref":"#/$defs/a","$defs":{"a":{"type":"object","properties":{}}}}`},
		"property named like a type": {`{"type":"object","properties":{"properties":{"type":"object"},"const":{"type":"string"}}}`, `{"type":"object","properties":{"properties":{"type":"object","properties":{}},"const":{"type":"string"}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, c.matchesSchema(raw(tc.sent), raw(tc.declared)))
		})
	}
	for name, tc := range map[string]struct{ declared, sent string }{
		"added property":            {`{"type":"object"}`, `{"type":"object","properties":{"added":{"type":"string"}}}`},
		"only some objects filled":  {`{"type":"object","properties":{"a":{"type":"object"},"b":{"type":"object"}}}`, `{"type":"object","properties":{"a":{"type":"object","properties":{}},"b":{"type":"object"}}}`},
		"different const":           {`{"type":"string","const":"a"}`, `{"type":"string","enum":["b"]}`},
		"wider const":               {`{"type":"string","const":"a"}`, `{"type":"string","enum":["a","b"]}`},
		"missing branch":            {`{"oneOf":[{"type":"string"},{"type":"null"}]}`, `{"oneOf":[{"type":"string"}]}`},
		"changed branch":            {`{"oneOf":[{"type":"string"},{"type":"null"}]}`, `{"oneOf":[{"type":"string"},{"type":"object","properties":{}}]}`},
		"extra properties allowed":  {`{"type":"object","additionalProperties":false}`, `{"type":"object","properties":{}}`},
		"required argument dropped": {`{"type":"object","required":["a"]}`, `{"type":"object","properties":{}}`},
		"properties on a string":    {`{"type":"string"}`, `{"type":"string","properties":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			require.False(t, c.matchesSchema(raw(tc.sent), raw(tc.declared)))
		})
	}
}
