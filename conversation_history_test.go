package agenttether

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md HOST-2: the model is shown the history the host committed, so
// a completed exchange must not change after it is committed. A tool callback that reuses one buffer for the structured part
// of successive results must not rewrite an earlier exchange.
func TestToolResultStructuredIsOwnedByHistory(t *testing.T) {
	in := sample()
	in.MaxTurns = 4
	buffer := []byte(`{"n":1}`)
	turn := 0
	loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
		turn++
		return Answer{Call: &Call{fmt.Sprintf("call-%d", turn), "lookup", json.RawMessage("{}")}}, CallbackError{}
	}, func(context.Context, Call) (ToolResult, CallbackError) {
		return ToolResult{Text: "ok", Structured: buffer}, CallbackError{}
	}, syntheticCodec{})
	require.NoError(t, err)

	_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
	require.NoError(t, err)
	first, err := loop.invokeWithHook(t.Context(), "lookup", json.RawMessage("{}"), nil)
	require.NoError(t, err)

	// The callback reuses its buffer for the next result.
	copy(buffer, `{"n":2}`)
	require.JSONEq(t, `{"n":1}`, string(loop.conversation.History[0].Result.Structured))
	require.JSONEq(t, `{"n":1}`, string(first.Structured))

	_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
	require.NoError(t, err)
	_, err = loop.invokeWithHook(t.Context(), "lookup", json.RawMessage("{}"), nil)
	require.NoError(t, err)
	copy(buffer, `{"n":3}`)
	require.JSONEq(t, `{"n":1}`, string(loop.conversation.History[0].Result.Structured))
	require.JSONEq(t, `{"n":2}`, string(loop.conversation.History[1].Result.Structured))
}

// PROTOCOL.md HOST-2: history holds only what the model can be shown. A
// structured part that is not JSON is refused as bad tool output instead of
// being committed, on the callback path and on the local-tool path alike.
func TestToolResultStructuredMustBeJSON(t *testing.T) {
	newPending := func(t *testing.T, tool Tool) *exchangeLoop {
		t.Helper()
		loop, err := newLoop(sample(), func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{"id", "lookup", json.RawMessage("{}")}}, CallbackError{}
		}, tool, syntheticCodec{})
		require.NoError(t, err)
		_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
		require.NoError(t, err)
		return loop
	}
	t.Run("callback_result", func(t *testing.T) {
		loop := newPending(t, func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok", Structured: json.RawMessage(`{"n":`)}, CallbackError{}
		})
		_, err := loop.invokeWithHook(t.Context(), "lookup", json.RawMessage("{}"), nil)
		require.ErrorIs(t, err, ErrOutput)
		require.Empty(t, loop.conversation.History)
		require.True(t, loop.failed)
	})
	t.Run("local_result", func(t *testing.T) {
		loop := newPending(t, noTool)
		_, err := loop.completeLocal(2, ToolResult{Text: "ok", Structured: json.RawMessage(`{"n":`)})
		require.ErrorIs(t, err, ErrOutput)
		require.Empty(t, loop.conversation.History)
		require.True(t, loop.failed)
	})
	t.Run("local_result_is_copied", func(t *testing.T) {
		loop := newPending(t, noTool)
		buffer := []byte(`{"n":1}`)
		_, err := loop.completeLocal(2, ToolResult{Text: "ok", Structured: buffer})
		require.NoError(t, err)
		copy(buffer, `{"n":2}`)
		require.JSONEq(t, `{"n":1}`, string(loop.conversation.History[0].Result.Structured))
	})
}

// PROTOCOL.md, "JSON-1": the structured part of a tool result is held to the
// module's JSON rules before every later model callback is shown it.
func TestCommitExchangeRefusesAmbiguousStructuredJSON(t *testing.T) {
	for name, raw := range map[string]string{
		"invalid UTF-8":      "\"\xff\"",
		"unpaired surrogate": `"\ud800"`,
		"duplicate key":      `{"a":1,"a":2}`,
		"too deep":           strings.Repeat("[", 200) + strings.Repeat("]", 200),
	} {
		l := &exchangeLoop{pending: &Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage("{}")}}}
		_, err := l.commitExchange(ToolResult{Text: "ok", Structured: json.RawMessage(raw)})
		require.ErrorIs(t, err, ErrOutput, name)
		require.Empty(t, l.conversation.History, name)
	}
}
