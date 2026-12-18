package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type syntheticCodec struct{ prefix string }

func (c syntheticCodec) ToolName(name string) string            { return c.prefix + name }
func (syntheticCodec) Encode(a Answer) (json.RawMessage, error) { return json.Marshal(a) }
func (syntheticCodec) Verify(route, query string, body json.RawMessage, want Conversation) error {
	if route != "inference" || query != "none" || !Equivalent(body, json.RawMessage(`{"valid":true}`)) {
		return ErrAuxiliary
	}
	want.Input.Tools[0].Schema[0] = '!'
	return nil
}

func sample() Input {
	return Input{Instructions: "Do research.", Parts: []string{"a", "b"}, Model: "host-selected", MaxTokens: 32, MaxTurns: 2, Tools: []Definition{{"lookup", "Look up a value.", json.RawMessage(`{"type":"object"}`)}}}
}

// HOST-1 and HOST-2 require equal provider input regardless of the CLI namespace.
func TestCanonicalTurns(t *testing.T) {
	var baseline []byte
	for _, prefix := range []string{"mcp__tools__", ""} {
		var calls []Conversation
		var args json.RawMessage
		in := sample()
		model := func(ctx context.Context, c Conversation) (Answer, CallbackError) {
			calls = append(calls, c.clone())
			c.Input.Parts[0] = "changed"
			if len(c.History) > 0 {
				return Answer{Text: "done"}, CallbackError{}
			}
			return Answer{Call: &Call{"id", "lookup", json.RawMessage(`{"n":9007199254740993.0}`)}}, CallbackError{}
		}
		tool := func(ctx context.Context, c Call) (ToolResult, CallbackError) {
			args = append(args, c.Arguments...)
			c.Arguments[0] = '!'
			return ToolResult{Text: "ok"}, CallbackError{}
		}
		loop, err := newLoop(in, model, tool, syntheticCodec{prefix})
		require.NoError(t, err)
		in.Tools[0].Schema[0] = '!'
		in.Parts[0] = "edited"
		wire := json.RawMessage(`{"valid":true}`)
		invalid := *loop
		_, err = invalid.infer(t.Context(), "extra", "", wire)
		require.ErrorIs(t, err, ErrAuxiliary)
		require.Empty(t, calls)
		_, err = loop.infer(t.Context(), "inference", "none", wire)
		require.NoError(t, err)
		invalid = *loop
		_, err = invalid.invoke(t.Context(), "lookup", json.RawMessage(`{"n":9007199254740992}`))
		require.ErrorIs(t, err, ErrTool)
		_, err = invalid.invoke(t.Context(), "lookup", json.RawMessage(`{"n":9007199254740993}`))
		require.ErrorIs(t, err, ErrFrame)
		require.Empty(t, args)
		_, err = loop.invoke(t.Context(), "lookup", json.RawMessage(`{"n":9007199254740993}`))
		require.NoError(t, err)
		require.Equal(t, `{"n":9007199254740993.0}`, string(args))
		_, err = loop.infer(t.Context(), "inference", "none", wire)
		require.NoError(t, err)
		require.Equal(t, "done", loop.final.Text)
		require.Equal(t, sample(), calls[1].Input)
		require.Equal(t, args, calls[1].History[0].Answer.Call.Arguments)
		raw, err := json.Marshal(calls)
		require.NoError(t, err)
		if baseline == nil {
			baseline = raw
		} else {
			require.Equal(t, baseline, raw)
		}
	}
}

// HOST-2 counts model turns independently of the final tool call.
func TestLastToolAndStop(t *testing.T) {
	for _, stop := range []bool{true, false} {
		in := sample()
		in.MaxTurns = 1
		loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{"id", "lookup", json.RawMessage("{}")}}, CallbackError{}
		}, func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{Stop: stop}, CallbackError{}
		}, syntheticCodec{})
		require.NoError(t, err)
		_, err = loop.infer(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`))
		require.NoError(t, err)
		result, err := loop.invoke(t.Context(), "lookup", json.RawMessage("{}"))
		require.NoError(t, err)
		require.Equal(t, stop, result.Stop)
		_, err = loop.infer(t.Context(), "inference", "none", nil)
		if stop {
			require.ErrorIs(t, err, ErrFrame)
		} else {
			require.ErrorIs(t, err, ErrLimit)
		}
	}
}

// HOST-3 preserves the independent accounting failure even during interruption.
func TestIndependentFailure(t *testing.T) {
	cause := errors.New("synthetic accounting failure")
	err := callbackFault(ErrProvider, CallbackError{Independent: cause, Interrupted: true, NotSent: true})
	require.ErrorIs(t, err, ErrProvider)
	require.ErrorIs(t, err, cause)
	require.NotErrorIs(t, err, ErrTeardown)
	var failure *AttemptError
	require.ErrorAs(t, err, &failure)
	require.True(t, failure.NotSent)
}
