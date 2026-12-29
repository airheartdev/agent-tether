package agenttether

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// fixedBodySessionCodec encodes every session reply as one fixed body and
// counts how often tool calls are extracted from it.
type fixedBodySessionCodec struct {
	syntheticSessionCodec
	body     json.RawMessage
	extracts *int
}

func (c fixedBodySessionCodec) EncodeSession(SessionModelResponse) (json.RawMessage, error) {
	return c.body, nil
}

func (c fixedBodySessionCodec) ExtractToolCalls(json.RawMessage, []Definition) ([]Call, error) {
	*c.extracts++
	return []Call{{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, nil
}

// PROTOCOL.md, frame table: a reply supplies "a JSON string body", and the
// runner rejects any other body. A session codec whose output is not a
// non-null JSON string is refused with ErrResponse before tool calls are
// extracted from it, so the owner never commits the reply or its tool
// authorizations. Token-count replies are held to the same rule.
func TestSessionCodecOutputMustBeANonNullJSONString(t *testing.T) {
	model := func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	in := sampleSessionInput()
	ev := Event{Kind: "infer", ID: 1}
	for name, body := range map[string]string{
		"object": `{"text":"ok"}`,
		"null":   `null`,
		"number": `7`,
		"array":  `["ok"]`,
		"bool":   `true`,
	} {
		for _, tokenCount := range []bool{false, true} {
			caseName := name + "_model_reply"
			if tokenCount {
				caseName = name + "_token_count_reply"
			}
			t.Run(caseName, func(t *testing.T) {
				extracts := 0
				sc := fixedBodySessionCodec{body: json.RawMessage(body), extracts: &extracts}
				res := invokeSessionModel(t.Context(), sc, model, in, DefaultMaxFrame, ev, SessionModelRequest{RequestID: 1, IsTokenCount: tokenCount})
				require.ErrorIs(t, res.fault, ErrResponse)
				require.ErrorIs(t, res.fault, errSessionReplyBody)
				require.Empty(t, res.body, "a refused body is never offered to the owner")
				require.Empty(t, res.authCalls)
				require.Zero(t, extracts, "tool calls are not extracted from a refused body")
			})
		}
	}

	t.Run("json_string_is_accepted", func(t *testing.T) {
		for _, tokenCount := range []bool{false, true} {
			extracts := 0
			sc := fixedBodySessionCodec{body: json.RawMessage(`"ok"`), extracts: &extracts}
			res := invokeSessionModel(t.Context(), sc, model, in, DefaultMaxFrame, ev, SessionModelRequest{RequestID: 1, IsTokenCount: tokenCount})
			require.NoError(t, res.fault)
			require.JSONEq(t, `"ok"`, string(res.body))
		}
	})
}

// A refused codec output ends the session with a refusal for the request, and
// neither the reply nor a tool authorization is committed.
func TestSessionOwnerCommitsNothingForARefusedCodecOutput(t *testing.T) {
	extracts := 0
	sc := fixedBodySessionCodec{body: json.RawMessage(`{"text":"ok"}`), extracts: &extracts}
	model := func(context.Context, SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
		return SessionModelResponse{Answer: &Answer{Text: "ok"}}, SessionCallbackError{}
	}
	o := newPhaseOwner(t, sessionOpen)
	o.in = sampleSessionInput()
	o.admitRequest(1)
	res := invokeSessionModel(t.Context(), sc, model, o.in, DefaultMaxFrame, Event{Kind: "infer", ID: 1}, SessionModelRequest{RequestID: 1})
	require.NoError(t, o.commitReply(res))
	require.Equal(t, sessionRefusalPending, o.state)
	require.ErrorIs(t, o.refusal, ErrResponse)
	require.Equal(t, reqErrored, o.reqStates[1])
	require.Zero(t, o.ledger.outstandingCount())
}

// PROTOCOL.md, "Session-mode protocol clarifications": a reply carries the model's answer as it
// is. Encoding would silently replace invalid UTF-8, so it is refused.
func TestSessionReplyRefusesInvalidUTF8(t *testing.T) {
	for _, id := range []string{"claude-code", "codex"} {
		policy, _, err := LoadPolicyForArch(id, "arm64")
		require.NoError(t, err)
		codec := &wireCodec{policy: policy}
		for name, resp := range map[string]SessionModelResponse{
			"raw body":       {RawBody: json.RawMessage("data: \xff\n\n")},
			"quoted body":    {RawBody: json.RawMessage("\"\xff\"")},
			"answer text":    {Answer: &Answer{Text: "caf\xe9"}},
			"answer's model": {Answer: &Answer{Text: "ok", Model: "m\xff"}},
			"usage's model":  {Answer: &Answer{Text: "ok"}, Usage: &Usage{Model: "m\xff"}},
			"answer's usage": {Answer: &Answer{Text: "ok", Usage: Usage{Model: "m\xff"}}},
			"call id":        {Calls: []Call{{ID: "c\xff", Name: "lookup", Arguments: json.RawMessage(`{}`)}}},
			"call arguments": {Calls: []Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage("{\"q\":\"\xff\"}")}}},
		} {
			_, err := codec.EncodeSession(resp)
			require.ErrorIs(t, err, ErrResponse, "%s: %s", id, name)
		}
	}
}
