package agenttether

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, G3 atomic session authorization: authorized host tool calls are
// derived from the encoded wire response. Session mode encodes and reads Codex
// function calls under the registered fixture's tool namespace, as attempt
// mode does, and not under a fixed one.
func TestSessionCodecUsesTheFixtureToolNamespace(t *testing.T) {
	codec := *fuzzCodec(t, "codex")
	builtin := codec.namespace()
	codec.fixture.Namespace = "mcp__other"
	call := Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"k":"v"}`)}
	hostTools := map[string]bool{"lookup": true}

	wire, err := codec.encodeMulti("", []Call{call}, Usage{})
	require.NoError(t, err)
	text, err := wireText(wire, MaxFrame)
	require.NoError(t, err)
	require.Contains(t, text, `"namespace":"mcp__other"`)
	require.NotContains(t, text, `"namespace":"`+builtin+`"`)

	got, err := codec.extractResponseToolCalls(text, hostTools, MaxFrame)
	require.NoError(t, err)
	require.Len(t, got, 1, "a call under the fixture's namespace is a host tool call")
	require.Equal(t, "lookup", got[0].Name)

	// The same response read by a codec whose fixture names another namespace
	// carries no host tool call: the namespace is part of the match.
	other := *fuzzCodec(t, "codex")
	got, err = other.extractResponseToolCalls(text, hostTools, MaxFrame)
	require.NoError(t, err)
	require.Empty(t, got)
}
