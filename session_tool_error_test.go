package agenttether

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// A session tool that reports failure reaches the CLI as a tool error, as it
// does in attempt mode: the reply frame carries is_error, and a successful
// result does not.
func TestSessionToolErrorFlagReachesTheWire(t *testing.T) {
	results := map[string]ToolResult{
		"call-1": {Text: "write failed", IsError: true},
		"call-2": {Text: "written"},
	}
	sess, conn, dec := startTestSession(t,
		func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
			return SessionModelResponse{Calls: []Call{
				{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"a"}`)},
				{ID: "call-2", Name: "lookup", Arguments: json.RawMessage(`{"k":"b"}`)},
			}}, SessionCallbackError{}
		},
		func(_ context.Context, c Call) (ToolResult, SessionCallbackError) {
			return results[c.ID], SessionCallbackError{}
		},
		nil, &grant{}, nil,
	)
	next := func() Response {
		t.Helper()
		for {
			var f Response
			require.NoError(t, dec.Decode(&f))
			if f.Kind == "heartbeat" {
				_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
				continue
			}
			return f
		}
	}

	send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
	require.Equal(t, "reply", next().Kind)

	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"k":"a"}}`)
	failed := next()
	require.Equal(t, "reply", failed.Kind)
	require.Equal(t, 2, failed.ID)
	require.JSONEq(t, `"write failed"`, string(failed.Body))
	require.True(t, failed.IsError, "a failed tool must not be delivered as a successful result")

	send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{"k":"b"}}`)
	ok := next()
	require.Equal(t, 3, ok.ID)
	require.JSONEq(t, `"written"`, string(ok.Body))
	require.False(t, ok.IsError)

	done := make(chan error, 1)
	go func() {
		_, err := sess.Shutdown(t.Context(), ShutdownCompleted)
		done <- err
	}()
	require.Equal(t, "shutdown", next().Kind)
	send(t, conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	require.NoError(t, <-done)
}

// A plain tool result keeps the two-field JSON shape model callbacks have
// always received in Conversation.History; the newer fields appear only when
// set.
func TestToolResultJSONShapeUnchangedWhenPlain(t *testing.T) {
	plain, err := json.Marshal(ToolResult{Text: "ok"})
	require.NoError(t, err)
	require.JSONEq(t, `{"Text":"ok","Stop":false}`, string(plain))
	failed, err := json.Marshal(ToolResult{Text: "no", IsError: true, Structured: json.RawMessage(`{"reason":"timeout"}`)})
	require.NoError(t, err)
	require.JSONEq(t, `{"Text":"no","Stop":false,"IsError":true,"Structured":{"reason":"timeout"}}`, string(failed))
	var back ToolResult
	require.NoError(t, json.Unmarshal(failed, &back))
	require.True(t, back.IsError)
}

// A session model response that could be read two ways is refused whole: a
// raw body next to structured content, or tool calls named both in Answer.Call
// and in Calls. Nothing from such a response is dispatched or authorized.
func TestSessionRefusesAmbiguousModelResponses(t *testing.T) {
	lookup := Call{ID: "call-1", Name: "lookup", Arguments: json.RawMessage(`{"k":"a"}`)}
	other := Call{ID: "call-2", Name: "lookup", Arguments: json.RawMessage(`{"k":"b"}`)}
	for name, resp := range map[string]SessionModelResponse{
		"raw body with answer":      {RawBody: json.RawMessage(`{"id":"m"}`), Answer: &Answer{Text: "hi"}},
		"raw body with calls":       {RawBody: json.RawMessage(`{"id":"m"}`), Calls: []Call{lookup}},
		"answer call and calls":     {Answer: &Answer{Call: &lookup}, Calls: []Call{other}},
		"same call in both places":  {Answer: &Answer{Call: &lookup}, Calls: []Call{lookup}},
		"answer text call and call": {Answer: &Answer{Text: "x", Call: &other}, Calls: []Call{lookup}},
	} {
		t.Run(name, func(t *testing.T) {
			toolRuns := 0
			sess, conn, dec := startTestSession(t,
				func(_ context.Context, _ SessionModelRequest) (SessionModelResponse, SessionCallbackError) {
					return resp, SessionCallbackError{}
				},
				func(_ context.Context, _ Call) (ToolResult, SessionCallbackError) {
					toolRuns++
					return ToolResult{Text: "ran"}, SessionCallbackError{}
				},
				nil, &grant{}, nil,
			)
			send(t, conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"n":1}}`)
			for {
				var f Response
				if dec.Decode(&f) != nil {
					break
				}
				if f.Kind == "heartbeat" {
					_, _ = fmt.Fprintf(conn, "{\"kind\":\"ack\",\"id\":%d}\n", f.ID)
					continue
				}
				require.NotEqual(t, "reply", f.Kind, "an ambiguous response must not be delivered: %s", f.Body)
				break
			}
			_, err := sess.Wait()
			require.ErrorIs(t, err, ErrResponse)
			require.Zero(t, toolRuns)
		})
	}
}
