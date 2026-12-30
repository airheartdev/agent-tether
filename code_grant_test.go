package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// E4. Calls outside the granted tool names are refused before invoking Host.Tool.
func TestProgramGrantUnlistedToolRefused(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "delete_item", Description: "Delete.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	called := false
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  time.Second,
		},
	}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		called = true
		return ToolResult{Text: "nope"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	// Attempt to call delete_item, which is declared on the attempt but NOT in the program grant.
	frame, _ := json.Marshal(Event{
		Kind:       "tool",
		ID:         3,
		Name:       "delete_item",
		Body:       json.RawMessage(`{}`),
		Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
	})
	send(t, conn, string(frame))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "refuse", r3.Kind)
	require.Equal(t, "tool", r3.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)
	require.ErrorIs(t, res.err, ErrTool)
	require.False(t, called)
}

// E4. Exceeding MaxCalls on a program grant refuses the excess call.
func TestProgramGrantMaxCallsEnforced(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	calls := 0
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 1,
			Timeout:  time.Second,
		},
	}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		calls++
		return ToolResult{Text: "ok"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	// First call succeeds.
	f1, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(f1))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)
	require.Equal(t, 1, calls)

	// Second call exceeds MaxCalls=1 and is refused.
	f2, _ := json.Marshal(Event{Kind: "tool", ID: 4, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(f2))
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.Equal(t, "refuse", r4.Kind)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)
	require.Equal(t, 1, calls)
}

// E4. Calls after the grant's time limit expires are refused.
func TestProgramGrantTimeoutEnforced(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	called := false
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  25 * time.Millisecond,
		},
	}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		called = true
		return ToolResult{Text: "ok"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	time.Sleep(50 * time.Millisecond)

	f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(f))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "refuse", r3.Kind)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)
	require.False(t, called)
}

// E4. Optional argument schema on a program grant restricts allowed arguments.
func TestProgramGrantArgumentSchemaEnforced(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"required": ["topic", "limit"],
		"additionalProperties": false,
		"properties": {
			"topic": {"type": "string", "minLength": 2, "maxLength": 10},
			"limit": {"type": "integer", "minimum": 1, "maximum": 5}
		}
	}`)
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	calls := 0
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": schema},
			MaxCalls: 3,
			Timeout:  time.Second,
		},
	}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		calls++
		return ToolResult{Text: "ok"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	// Valid arguments pass schema check.
	fOK, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{"topic":"Paris","limit":3}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(fOK))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)
	require.Equal(t, 1, calls)

	// Invalid arguments (limit=10 > maximum 5) are refused before invoking Host.Tool.
	fBad, _ := json.Marshal(Event{Kind: "tool", ID: 4, Name: "lookup", Body: json.RawMessage(`{"topic":"Paris","limit":10}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(fBad))
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.Equal(t, "refuse", r4.Kind)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)
	require.Equal(t, 1, calls)
}

// E4. The grant ends immediately when the program ends (local_audit); any
// subsequent call reusing the old program grant is rejected.
func TestProgramGrantEndsWhenProgramEnds(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	calls := 0
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 5,
			Timeout:  time.Second,
		},
	}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		calls++
		return ToolResult{Text: "ok"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	// Program ends via local_audit -> grant closes immediately.
	auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "done", DurationMS: 2})
	auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
	send(t, conn, string(auditFrame))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)

	// Late call attempting to reuse the finished program's grant is rejected.
	late, _ := json.Marshal(Event{Kind: "tool", ID: 4, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(late))
	res := <-done
	require.ErrorIs(t, res.err, ErrFrame)
	require.Zero(t, calls)
}

// E4. Default (nil Grant and nil GrantFor) permits zero program host-tool calls.
func TestProgramGrantDefaultDeniesAllHostCalls(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	called := false
	cm := &CodeMode{LocalTools: []string{LocalToolExecPython}}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		called = true
		return ToolResult{Text: "nope"}, CallbackError{}
	}
	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(f))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "refuse", r3.Kind)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)
	require.False(t, called)
}

// E4. Unsupported and malformed JSON Schema constraints must be rejected recursively
// before authorization rather than silently ignored.
func TestProgramGrantRejectsUnsupportedAndMalformedSchemas(t *testing.T) {
	declared := []Definition{
		{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
	}

	badSchemas := map[string]string{
		"oneOf":                        `{"type":"object","oneOf":[{"required":["a"]},{"required":["b"]}]}`,
		"anyOf":                        `{"type":"object","anyOf":[{"required":["a"]}]}`,
		"allOf":                        `{"type":"object","allOf":[{"required":["a"]}]}`,
		"not":                          `{"type":"object","not":{"required":["admin"]}}`,
		"ref":                          `{"$ref":"#/$defs/foo"}`,
		"patternProperties":            `{"type":"object","patternProperties":{"^x-":{"type":"string"}}}`,
		"exclusiveMinimum":             `{"type":"object","properties":{"n":{"type":"number","exclusiveMinimum":0}}}`,
		"exclusiveMaximum":             `{"type":"object","properties":{"n":{"type":"number","exclusiveMaximum":10}}}`,
		"multipleOf":                   `{"type":"object","properties":{"n":{"type":"integer","multipleOf":2}}}`,
		"uniqueItems":                  `{"type":"object","properties":{"a":{"type":"array","uniqueItems":true}}}`,
		"format":                       `{"type":"object","properties":{"s":{"type":"string","format":"email"}}}`,
		"nested_in_items":              `{"type":"object","properties":{"a":{"type":"array","items":{"not":{"const":"bad"}}}}}`,
		"nested_in_additionalProps":    `{"type":"object","additionalProperties":{"oneOf":[{"type":"string"}]}}`,
		"malformed_type_array":         `{"type":["object","null"]}`,
		"malformed_type_unknown":       `{"type":"float"}`,
		"malformed_enum_not_array":     `{"enum":"only"}`,
		"malformed_enum_empty":         `{"enum":[]}`,
		"malformed_required_not_array": `{"type":"object","required":"topic"}`,
		"malformed_required_nonstring": `{"type":"object","required":["topic",123]}`,
		"malformed_properties_nonobj":  `{"type":"object","properties":{"topic":false}}`,
		"malformed_items_bool":         `{"type":"object","properties":{"a":{"type":"array","items":false}}}`,
		"malformed_additionalProps":    `{"type":"object","additionalProperties":"false"}`,
		"malformed_minLength_neg":      `{"type":"object","properties":{"s":{"type":"string","minLength":-1}}}`,
		"malformed_minLength_float":    `{"type":"object","properties":{"s":{"type":"string","minLength":1.5}}}`,
		"malformed_minLength_gt_max":   `{"type":"object","properties":{"s":{"type":"string","minLength":5,"maxLength":2}}}`,
		"malformed_minItems_gt_max":    `{"type":"object","properties":{"a":{"type":"array","minItems":3,"maxItems":1}}}`,
		"malformed_min_gt_max":         `{"type":"object","properties":{"n":{"type":"number","minimum":10,"maximum":5}}}`,
		"malformed_minimum_string":     `{"type":"object","properties":{"n":{"type":"number","minimum":"5"}}}`,
		"malformed_pattern_nonstring":  `{"type":"object","properties":{"s":{"type":"string","pattern":123}}}`,
		"malformed_description":        `{"type":"object","description":123}`,
		"whitespace_single_space":      ` `,
		"whitespace_tabs_newlines":     " \t\r\n ",
		"null_literal":                 `null`,
		"whitespace_padded_null":       `  null  `,
	}

	for name, raw := range badSchemas {
		t.Run(name, func(t *testing.T) {
			g := ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": json.RawMessage(raw)},
				MaxCalls: 1,
				Timeout:  time.Second,
			}
			err := ValidateGrant(g, declared, nil, 5*time.Second)
			require.ErrorIs(t, err, ErrConfig, "ValidateGrant must reject %s", name)

			// Defense in depth: even direct Authorize/validateGrantSchema must reject it.
			ag := newActiveGrant("c1", "p1", g, time.Now())
			authErr := ag.Authorize("lookup", json.RawMessage(`{}`), time.Now())
			require.ErrorIs(t, authErr, ErrGrant, "Authorize must fail closed on %s", name)
		})
	}

	// Absent schemas (nil or empty byte slice) permit any valid JSON object,
	// whereas whitespace-padded valid schemas remain enforced.
	for name, schema := range map[string]json.RawMessage{
		"nil_absent":   nil,
		"empty_absent": json.RawMessage{},
	} {
		t.Run(name, func(t *testing.T) {
			g := ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": schema},
				MaxCalls: 2,
				Timeout:  time.Second,
			}
			require.NoError(t, ValidateGrant(g, declared, nil, 5*time.Second))
			ag := newActiveGrant("c1", "p1", g, time.Now())
			require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"any":1}`), time.Now()))
			require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`"not-an-object"`), time.Now()), ErrGrant)
		})
	}

	t.Run("whitespace_padded_valid_schema_enforced", func(t *testing.T) {
		g := ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": json.RawMessage("  {\"type\":\"object\",\"required\":[\"topic\"]}  ")},
			MaxCalls: 2,
			Timeout:  time.Second,
		}
		require.NoError(t, ValidateGrant(g, declared, nil, 5*time.Second))
		ag := newActiveGrant("c1", "p1", g, time.Now())
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{}`), time.Now()), ErrGrant)
		require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"topic":"ok"}`), time.Now()))
	})
}

// E4. When a program grant's timeout expires while a host tool callback is in flight,
// the host cancels the callback immediately with ErrGrant and refuses the call.
func TestProgramGrantTimeoutCancelsInFlightHostToolCallback(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	started := make(chan struct{})
	causeCh := make(chan error, 1)
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  400 * time.Millisecond,
		},
	}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
		close(started)
		<-ctx.Done()
		causeCh <- context.Cause(ctx)
		return ToolResult{}, CallbackError{Interrupted: true}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	readReply := func() Response {
		for {
			var r Response
			require.NoError(t, dec.Decode(&r))
			if r.Kind == "heartbeat" {
				ack, _ := json.Marshal(Event{Kind: "ack", ID: r.ID})
				send(t, conn, string(ack))
				continue
			}
			return r
		}
	}
	send(t, conn, inferFrame)
	_ = readReply()
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	r2 := readReply()
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
	send(t, conn, string(f))

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("host tool callback did not start before grant timeout")
	}

	select {
	case cause := <-causeCh:
		require.ErrorIs(t, cause, ErrGrant)
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight host tool callback was not cancelled on grant timeout")
	}

	r3 := readReply()
	require.Equal(t, "refuse", r3.Kind)
	require.Equal(t, "tool", r3.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)
}

// E4. A slow synchronous start-event hook that outlives grant expiry or
// cancellation must NOT invoke Host.Tool.
func TestSlowStartEventHookRechecksGrantAndCancellationBeforeDispatch(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	t.Run("grant_expires_during_start_event_hook", func(t *testing.T) {
		called := false
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  30 * time.Millisecond,
			},
			OnEvent: func(e CodeEvent) {
				if e.Kind == CodeEventProgramToolStarted {
					time.Sleep(60 * time.Millisecond)
				}
			},
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			called = true
			return ToolResult{Text: "should-not-run"}, CallbackError{}
		}

		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
		send(t, conn, string(f))

		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		require.Equal(t, "tool", r3.Category)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrGrant)
		require.False(t, called, "Host.Tool must not be invoked after grant expired during start-event hook")
	})

	t.Run("cancelled_during_start_event_hook_by_local_audit", func(t *testing.T) {
		inHook := make(chan struct{})
		releaseHook := make(chan struct{})
		called := false
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
			OnEvent: func(e CodeEvent) {
				if e.Kind == CodeEventProgramToolStarted {
					close(inHook)
					<-releaseHook
				}
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "recovered"}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			called = true
			return ToolResult{Text: "should-not-run"}, CallbackError{}
		}

		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
		send(t, conn, string(f))
		<-inHook

		// Program finishes while start-event hook is blocked; host cancels dispatch and waits for hook to finish.
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "done", DurationMS: 3})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		time.Sleep(25 * time.Millisecond)
		close(releaseHook)

		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		require.Equal(t, "reply", r4.Kind)
		require.Equal(t, 4, r4.ID)

		send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
		var r5 Response
		require.NoError(t, dec.Decode(&r5))
		require.True(t, r5.Final)
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, "recovered", res.result.Text)
		require.False(t, called, "Host.Tool must not be invoked after cancellation during start-event hook")
	})
}

func TestCodeModeTerminalAuditAndEventsNeverBypassed(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	t.Run("grant_for_error_emits_refusal_audit_and_event", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		// A time limit of the host's own policy lookup does not cancel the call.
		policyErr := fmt.Errorf("grant policy rejected: %w", context.DeadlineExceeded)
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			GrantFor: func(Call) (ProgramGrant, error) {
				return ProgramGrant{}, policyErr
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "refuse", r2.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrGrant)
		require.ErrorIs(t, res.err, policyErr, "the host can tell its own failure from a refused grant")
		require.Equal(t, ErrorCodeToolRefused, ErrorCodeOf(res.err))
		require.Len(t, audits, 1)
		require.Equal(t, "c1", audits[0].CallID)
		require.Equal(t, LocalToolExecPython, audits[0].Tool)
		require.Equal(t, "refused", audits[0].Status)
		require.False(t, audits[0].Approved)
		require.Len(t, events, 1)
		require.Equal(t, CodeEventLocalToolRefused, events[0].Kind)
		require.Equal(t, "c1", events[0].CallID)
	})

	t.Run("grant_for_invalid_grant_emits_refusal_audit_and_event", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			GrantFor: func(Call) (ProgramGrant, error) {
				return ProgramGrant{
					Tools:    map[string]json.RawMessage{"undeclared_tool": nil},
					MaxCalls: 1,
					Timeout:  time.Second,
				}, nil
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "refuse", r2.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrGrant)
		require.Len(t, audits, 1)
		require.Equal(t, "c1", audits[0].CallID)
		require.Equal(t, "refused", audits[0].Status)
		require.Len(t, events, 1)
		require.Equal(t, CodeEventLocalToolRefused, events[0].Kind)
	})

	t.Run("cancelled_during_start_event_hook_emits_terminal_audit_and_event", func(t *testing.T) {
		inHook := make(chan struct{})
		releaseHook := make(chan struct{})
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) {
				events = append(events, e)
				if e.Kind == CodeEventProgramToolStarted {
					close(inHook)
					<-releaseHook
				}
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
		send(t, conn, string(f))
		<-inHook

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "done", DurationMS: 3})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		time.Sleep(25 * time.Millisecond)
		close(releaseHook)

		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
		var r5 Response
		require.NoError(t, dec.Decode(&r5))
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)

		var lookupAudits []LocalToolAudit
		for _, a := range audits {
			if a.Tool == "lookup" {
				lookupAudits = append(lookupAudits, a)
			}
		}
		require.Len(t, lookupAudits, 1, "cancelled program tool call must emit exactly one audit")
		require.NotEmpty(t, lookupAudits[0].CallID)
		require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, lookupAudits[0].Provenance)
		require.Equal(t, "canceled", lookupAudits[0].Status)

		var lookupTerminal []CodeEvent
		for _, e := range events {
			if e.Tool == "lookup" && (e.Kind == CodeEventProgramToolFinished || e.Kind == CodeEventProgramToolRefused) {
				lookupTerminal = append(lookupTerminal, e)
			}
		}
		require.Len(t, lookupTerminal, 1, "cancelled program tool call must emit exactly one terminal event")
		require.Equal(t, lookupAudits[0].CallID, lookupTerminal[0].CallID)
		require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, lookupTerminal[0].Provenance)
	})

	t.Run("callback_fault_emits_terminal_audit_and_event", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("backend down")}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
		send(t, conn, string(f))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)
		require.Len(t, audits, 2)
		require.Equal(t, "lookup", audits[0].Tool)
		require.NotEmpty(t, audits[0].CallID)
		require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, audits[0].Provenance)
		require.Equal(t, "error", audits[0].Status)
		require.Contains(t, audits[0].Error, "backend down")
		require.Equal(t, LocalToolExecPython, audits[1].Tool)
		require.Equal(t, "c1", audits[1].CallID)
		require.Equal(t, "error", audits[1].Status)

		var lookupTerminal []CodeEvent
		for _, e := range events {
			if e.Tool == "lookup" && (e.Kind == CodeEventProgramToolFinished || e.Kind == CodeEventProgramToolRefused) {
				lookupTerminal = append(lookupTerminal, e)
			}
		}
		require.Len(t, lookupTerminal, 1)
		require.Equal(t, audits[0].CallID, lookupTerminal[0].CallID)
		require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, lookupTerminal[0].Provenance)
	})

	t.Run("grant_timeout_with_independent_fault_emits_terminal_audit_and_event", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  40 * time.Millisecond,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
			<-ctx.Done()
			return ToolResult{}, CallbackError{Independent: errors.New("partial io")}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`), Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
		send(t, conn, string(f))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrGrant)
		require.Len(t, audits, 2)
		require.Equal(t, "lookup", audits[0].Tool)
		require.NotEmpty(t, audits[0].CallID)
		require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, audits[0].Provenance)
		require.True(t, audits[0].Approved, "already-dispatched host tool must remain approved on grant timeout")
		require.Equal(t, "error", audits[0].Status)
		require.Contains(t, audits[0].Error, "partial io")
		require.True(t, audits[0].DeliveryRefused)
		require.Contains(t, audits[0].DeliveryError, ErrGrant.Error())
		require.Equal(t, LocalToolExecPython, audits[1].Tool)
		require.Equal(t, "c1", audits[1].CallID)
		require.Equal(t, "error", audits[1].Status)

		var lookupTerminal []CodeEvent
		for _, e := range events {
			if e.Tool == "lookup" && (e.Kind == CodeEventProgramToolFinished || e.Kind == CodeEventProgramToolRefused) {
				lookupTerminal = append(lookupTerminal, e)
			}
		}
		require.Len(t, lookupTerminal, 1)
		require.Equal(t, CodeEventProgramToolFinished, lookupTerminal[0].Kind)
		require.Equal(t, "error", lookupTerminal[0].Status)
		require.Contains(t, lookupTerminal[0].Error, "partial io")
		require.True(t, lookupTerminal[0].DeliveryRefused)
		require.Contains(t, lookupTerminal[0].DeliveryError, ErrGrant.Error())
		require.Equal(t, audits[0].CallID, lookupTerminal[0].CallID)
		require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, lookupTerminal[0].Provenance)
	})
}

// E4/E5. Host authorization grants and model output caps remain host-owned and
// must not be serialized onto the LocalExecSpec wire payload sent to the runner.
func TestLocalExecSpecOmitsUnusedGrantAndMaxModelBytes(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Output: OutputConfig{
			MaxModelBytes: 512,
			MaxAuditBytes: 1 << 20,
		},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": json.RawMessage(`{"type":"object"}`)},
			MaxCalls: 2,
			Timeout:  time.Second,
		},
	}
	var firstResultText string
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		firstResultText = c.History[0].Result.Text
		return Answer{Text: "done"}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		return ToolResult{Text: "ok"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	var rawMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(r2.Body, &rawMap))
	_, hasGrant := rawMap["grant"]
	_, hasMaxModel := rawMap["max_model_bytes"]
	require.False(t, hasGrant, "LocalExecSpec wire payload must not include grant")
	require.False(t, hasMaxModel, "LocalExecSpec wire payload must not include max_model_bytes")

	// Unknown wire fields must be rejected by StrictDecode.
	var spec LocalExecSpec
	require.Error(t, StrictDecode([]byte(`{"call_id":"c1","tool":"exec_python","grant":{"max_calls":1}}`), &spec))
	require.Error(t, StrictDecode([]byte(`{"call_id":"c1","tool":"exec_python","max_model_bytes":512}`), &spec))

	// Host-side grant enforcement and MaxModelBytes truncation still hold.
	require.NoError(t, StrictDecode(r2.Body, &spec))
	progCall, _ := json.Marshal(Event{
		Kind:       "tool",
		ID:         3,
		Name:       "lookup",
		Body:       json.RawMessage(`{}`),
		Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
	})
	send(t, conn, string(progCall))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)

	chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: strings.Repeat("A", 2048)})
	send(t, conn, string(chunk))
	auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 2048, DurationMS: 2})
	auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
	send(t, conn, string(auditFrame))
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.Equal(t, "reply", r4.Kind)

	send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
	var r5 Response
	require.NoError(t, dec.Decode(&r5))
	require.True(t, r5.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "done", res.result.Text)
	require.LessOrEqual(t, len(firstResultText), 512)
}

// E4. Interpreter exit (local_exit) separates program termination from output
// draining: it must immediately invalidate host program authority (closing the
// grant and cancelling queued or in-flight nested dispatches) while still
// allowing correlated drained local_output frames and final local_audit.
func TestLocalExitImmediatelyInvalidatesHostAuthorityBeforeOutputDrain(t *testing.T) {
	in := Input{
		Instructions: "Run python with lookup.",
		Parts:        []string{"Compute"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Lookup.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	t.Run("local_exit_closes_grant_while_allowing_drained_output_and_audit", func(t *testing.T) {
		var toolCalls atomic.Int32
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
		}
		var firstResultText string
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			firstResultText = c.History[0].Result.Text
			return Answer{Text: "done"}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			toolCalls.Add(1)
			return ToolResult{Text: "val"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		// One valid call before exit.
		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "reply", r3.Kind)

		// Interpreter exits immediately (local_exit), BEFORE output drains.
		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))

		// Drained output arrives after local_exit, followed by local_audit.
		ch, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "drained after exit"})
		send(t, conn, string(ch))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: int64(len("drained after exit")), DurationMS: 5})
		auditEv, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditEv))
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		require.Equal(t, "reply", r4.Kind)

		send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
		var r5 Response
		require.NoError(t, dec.Decode(&r5))
		require.True(t, r5.Final)
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, "done", res.result.Text)
		require.Equal(t, "drained after exit", firstResultText)
		require.EqualValues(t, 1, toolCalls.Load())
	})

	t.Run("prog_tool_after_local_exit_is_rejected_without_invoking_tool", func(t *testing.T) {
		var toolCalls atomic.Int32
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			toolCalls.Add(1)
			return ToolResult{Text: "val"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))

		// Attempt to dispatch a program tool call during output drain after local_exit.
		lateCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(lateCall))

		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
		require.EqualValues(t, 0, toolCalls.Load(), "Host.Tool must never run after local_exit")
	})

	t.Run("queued_prog_tool_cancelled_by_local_exit_before_tool_invocation", func(t *testing.T) {
		inStartHook := make(chan struct{})
		releaseStartHook := make(chan struct{})
		var toolCalls atomic.Int32
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
			OnEvent: func(e CodeEvent) {
				if e.Kind == CodeEventProgramToolStarted {
					close(inStartHook)
					<-releaseStartHook
				}
			},
		}
		var firstResultText string
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			firstResultText = c.History[0].Result.Text
			return Answer{Text: "clean"}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			toolCalls.Add(1)
			return ToolResult{Text: "should-not-run"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		<-inStartHook

		// Interpreter exits while the nested dispatch is queued before Host.Tool.
		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		time.Sleep(25 * time.Millisecond)
		close(releaseStartHook)

		// Drained output and audit arrive afterward; attempt recovers cleanly.
		ch, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "post-exit output"})
		send(t, conn, string(ch))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: int64(len("post-exit output")), DurationMS: 4})
		auditEv, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditEv))
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		require.Equal(t, "reply", r4.Kind)
		require.Equal(t, 4, r4.ID)

		send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
		var r5 Response
		require.NoError(t, dec.Decode(&r5))
		require.True(t, r5.Final)
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, "clean", res.result.Text)
		require.Equal(t, "post-exit output", firstResultText)
		require.EqualValues(t, 0, toolCalls.Load(), "queued Host.Tool must not execute after local_exit")
	})

	t.Run("in_flight_prog_tool_cancelled_immediately_by_local_exit_before_audit", func(t *testing.T) {
		entered := make(chan struct{})
		canceled := make(chan struct{})
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "recovered"}, CallbackError{}
		}
		tool := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
			close(entered)
			<-ctx.Done()
			close(canceled)
			return ToolResult{}, CallbackError{Interrupted: true}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		<-entered

		// Send ONLY local_exit (no local_audit yet!) and assert callback cancels immediately.
		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("in-flight Host.Tool was not cancelled immediately on local_exit before local_audit")
		}

		// Now drain output and deliver local_audit.
		ch, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stderr", Data: "killed"})
		send(t, conn, string(ch))
		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureTimeout),
			Error:       "program exceeded timeout",
			TotalBytes:  int64(len("killed")),
			DurationMS:  10,
		})
		auditEv, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditEv))
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		require.Equal(t, "reply", r4.Kind)
		require.True(t, r4.IsError)

		send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
		var r5 Response
		require.NoError(t, dec.Decode(&r5))
		require.True(t, r5.Final)
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, "recovered", res.result.Text)
	})

	t.Run("duplicate_local_exit_fails_with_ErrFrame", func(t *testing.T) {
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		send(t, conn, string(exitEv))

		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})

	t.Run("crossing_local_exit_and_duplicate_crossing_local_exit", func(t *testing.T) {
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("boom")}
		}

		// Valid crossing local_exit + drained output + crossing local_audit preserves refusal.
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))
		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)

		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		ch, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "tail"})
		send(t, conn, string(ch))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 4, DurationMS: 2})
		auditEv, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditEv))
		send(t, conn, `{"kind":"failure","reason":"refused"}`)
		res := <-done
		require.ErrorIs(t, res.err, ErrTool)
		require.NotErrorIs(t, res.err, ErrFrame)

		// Duplicate crossing local_exit fails with ErrFrame.
		conn2, dec2, done2 := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn2, inferFrame)
		require.NoError(t, dec2.Decode(&r1))
		send(t, conn2, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		require.NoError(t, dec2.Decode(&r2))
		require.NoError(t, StrictDecode(r2.Body, &spec))
		progCall, _ = json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn2, string(progCall))
		require.NoError(t, dec2.Decode(&r3))
		send(t, conn2, string(exitEv))
		send(t, conn2, string(exitEv))
		res2 := <-done2
		require.ErrorIs(t, res2.err, ErrFrame)
	})

	t.Run("local_exit_on_non_program_scratch_tool_fails_with_ErrFrame", func(t *testing.T) {
		scratchIn := Input{
			Instructions: "Read scratch.",
			Parts:        []string{"Read"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     2,
			Tools: []Definition{
				{Name: LocalToolReadScratch, Description: "Read scratch.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		cm := &CodeMode{LocalTools: []string{LocalToolReadScratch}}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolReadScratch, Arguments: json.RawMessage(`{"path":"a.txt"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, scratchIn, []string{LocalToolReadScratch}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"read_scratch","body":{"path":"a.txt"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})
}

// E3/E4. Already-dispatched host tool calls must be audited as approved
// executions (Approved=true, CodeEventProgramToolFinished) with rejected
// delivery recorded separately (DeliveryRefused=true, DeliveryError) whenever
// grant expiry or invalid/oversized results reject the reply, distinct from
// unapproved pre-dispatch refusals (Approved=false, CodeEventProgramToolRefused).
func TestProgramToolAuditSeparatesApprovedExecutionFromRejectedDelivery(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Go"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "forbidden", Description: "Forbidden.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	type progDeliveryCase struct {
		name               string
		grantTimeout       time.Duration
		tool               func(ctx context.Context, call Call) (ToolResult, CallbackError)
		wantErr            error
		wantStatus         string
		wantOutput         string
		wantExecErrSubstr  string
		wantDeliverySubstr string
	}

	cases := []progDeliveryCase{
		{
			name:         "grant_expired_during_tool_interrupted",
			grantTimeout: 40 * time.Millisecond,
			tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				<-ctx.Done()
				return ToolResult{}, CallbackError{Interrupted: true}
			},
			wantErr:            ErrGrant,
			wantStatus:         "canceled",
			wantExecErrSubstr:  ErrGrant.Error(),
			wantDeliverySubstr: ErrGrant.Error(),
		},
		{
			name:         "grant_expired_during_tool_completed_ok",
			grantTimeout: 40 * time.Millisecond,
			tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				<-ctx.Done()
				return ToolResult{Text: "mutated-state"}, CallbackError{}
			},
			wantErr:            ErrGrant,
			wantStatus:         "ok",
			wantOutput:         "mutated-state",
			wantDeliverySubstr: ErrGrant.Error(),
		},
		{
			name:         "grant_expired_during_tool_completed_is_error",
			grantTimeout: 40 * time.Millisecond,
			tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				<-ctx.Done()
				return ToolResult{Text: "domain-err", IsError: true}, CallbackError{}
			},
			wantErr:            ErrGrant,
			wantStatus:         "error",
			wantOutput:         "domain-err",
			wantDeliverySubstr: ErrGrant.Error(),
		},
		{
			name:         "grant_expired_during_tool_not_sent_contract_fault",
			grantTimeout: 40 * time.Millisecond,
			tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				<-ctx.Done()
				return ToolResult{}, CallbackError{NotSent: true}
			},
			wantErr:            ErrGrant,
			wantStatus:         "error",
			wantExecErrSubstr:  ErrCallback.Error(),
			wantDeliverySubstr: ErrGrant.Error(),
		},
		{
			name:         "stop_oversized_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				return ToolResult{Stop: true, Text: strings.Repeat("x", MaxFrame+1)}, CallbackError{}
			},
			wantErr:            ErrSize,
			wantStatus:         "ok",
			wantDeliverySubstr: ErrSize.Error(),
		},
		{
			name:         "stop_invalid_utf8_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				return ToolResult{Stop: true, Text: string([]byte{0xff, 0xfe})}, CallbackError{}
			},
			wantErr:            ErrOutput,
			wantStatus:         "ok",
			wantDeliverySubstr: ErrOutput.Error(),
		},
		{
			name:         "reply_oversized_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				return ToolResult{Text: strings.Repeat("x", MaxFrame+1)}, CallbackError{}
			},
			wantErr:            ErrSize,
			wantStatus:         "ok",
			wantDeliverySubstr: ErrSize.Error(),
		},
		{
			name:         "reply_is_error_oversized_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				return ToolResult{Text: strings.Repeat("x", MaxFrame+1), IsError: true}, CallbackError{}
			},
			wantErr:            ErrSize,
			wantStatus:         "error",
			wantDeliverySubstr: ErrSize.Error(),
		},
		{
			name:         "reply_invalid_utf8_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				return ToolResult{Text: string([]byte{0xff, 0xfe})}, CallbackError{}
			},
			wantErr:            ErrOutput,
			wantStatus:         "ok",
			wantDeliverySubstr: ErrOutput.Error(),
		},
		{
			name:         "reply_escaped_encodeFrame_oversized_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				// Valid UTF-8 <= MaxFrame, but JSON escaping (\u0000) pushes encodeFrame past MaxFrame.
				return ToolResult{Text: strings.Repeat("\x00", MaxFrame/4)}, CallbackError{}
			},
			wantErr:            ErrSize,
			wantStatus:         "ok",
			wantOutput:         strings.Repeat("\x00", MaxFrame/4),
			wantDeliverySubstr: ErrSize.Error(),
		},
		{
			name:         "reply_margin_oversized_result",
			grantTimeout: time.Second,
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				// Valid UTF-8 <= MaxFrame that encodes within MaxFrame but exceeds MaxFrame-256 margin.
				return ToolResult{Text: strings.Repeat("a", MaxFrame-128)}, CallbackError{}
			},
			wantErr:            ErrSize,
			wantStatus:         "ok",
			wantOutput:         strings.Repeat("a", MaxFrame-128),
			wantDeliverySubstr: ErrSize.Error(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var audits []LocalToolAudit
			var events []CodeEvent
			var dispatched atomic.Int32
			cm := &CodeMode{
				LocalTools: []string{LocalToolExecPython},
				Grant: &ProgramGrant{
					Tools:    map[string]json.RawMessage{"lookup": nil},
					MaxCalls: 2,
					Timeout:  tc.grantTimeout,
				},
				OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
				OnEvent: func(e CodeEvent) { events = append(events, e) },
			}
			model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			tool := func(ctx context.Context, call Call) (ToolResult, CallbackError) {
				dispatched.Add(1)
				return tc.tool(ctx, call)
			}

			conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
			var r2 Response
			require.NoError(t, dec.Decode(&r2))
			var spec LocalExecSpec
			require.NoError(t, StrictDecode(r2.Body, &spec))

			f, _ := json.Marshal(Event{
				Kind:       "tool",
				ID:         3,
				Name:       "lookup",
				Body:       json.RawMessage(`{}`),
				Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
			})
			send(t, conn, string(f))
			var r3 Response
			require.NoError(t, dec.Decode(&r3))
			require.Equal(t, "refuse", r3.Kind)
			send(t, conn, `{"kind":"failure","reason":"refused"}`)

			res := <-done
			require.ErrorIs(t, res.err, tc.wantErr)
			require.EqualValues(t, 1, dispatched.Load())

			var lookupAudits []LocalToolAudit
			for _, a := range audits {
				if a.Tool == "lookup" {
					lookupAudits = append(lookupAudits, a)
				}
			}
			require.Len(t, lookupAudits, 1)
			a := lookupAudits[0]
			require.True(t, a.Approved, "dispatched host tool must be recorded as approved")
			require.Equal(t, tc.wantStatus, a.Status)
			require.Equal(t, tc.wantOutput, a.Output)
			require.True(t, a.DeliveryRefused, "rejected reply delivery must be recorded separately")
			require.Contains(t, a.DeliveryError, tc.wantDeliverySubstr)
			if tc.wantExecErrSubstr != "" {
				require.Contains(t, a.Error, tc.wantExecErrSubstr)
			} else {
				require.Empty(t, a.Error)
			}
			require.Equal(t, &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}, a.Provenance)

			var lookupTerminal []CodeEvent
			for _, e := range events {
				if e.Tool == "lookup" && (e.Kind == CodeEventProgramToolFinished || e.Kind == CodeEventProgramToolRefused) {
					lookupTerminal = append(lookupTerminal, e)
				}
			}
			require.Len(t, lookupTerminal, 1)
			require.Equal(t, CodeEventProgramToolFinished, lookupTerminal[0].Kind)
			require.Equal(t, tc.wantStatus, lookupTerminal[0].Status)
			require.Equal(t, tc.wantOutput, lookupTerminal[0].Output)
			require.True(t, lookupTerminal[0].DeliveryRefused)
			require.Contains(t, lookupTerminal[0].DeliveryError, tc.wantDeliverySubstr)
		})
	}

	t.Run("post_return_grant_closed_records_approved_execution_with_rejected_delivery", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cmCfg := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		state, err := newCodeModeState(cmCfg, []string{LocalToolExecPython}, in.Tools, time.Minute)
		require.NoError(t, err)

		ag := newActiveGrant("c1", "prog_1", *cmCfg.Grant, time.Now().UTC())
		state.active = &localExecution{
			requestID: 2,
			call:      Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)},
			programID: "prog_1",
			grant:     ag,
			startedAt: time.Now().UTC(),
		}
		loop := &exchangeLoop{
			conversation: Conversation{Input: in},
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				// Simulate grant expiring/closing right after tool execution returns.
				ag.Close()
				return ToolResult{Text: "done"}, CallbackError{}
			},
		}

		resp, _, err := state.invokeProgramTool(t.Context(), dispatchAuthorityForTest(t, contextAuthority{}), loop, Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"},
		})
		require.ErrorIs(t, err, ErrGrant)
		require.Equal(t, "refuse", resp.Kind)
		require.Len(t, audits, 1)
		require.True(t, audits[0].Approved)
		require.Equal(t, "ok", audits[0].Status)
		require.Equal(t, "done", audits[0].Output)
		require.Empty(t, audits[0].Error)
		require.True(t, audits[0].DeliveryRefused)
		require.Contains(t, audits[0].DeliveryError, ErrGrant.Error())

		require.Len(t, events, 2)
		require.Equal(t, CodeEventProgramToolStarted, events[0].Kind)
		require.Equal(t, CodeEventProgramToolFinished, events[1].Kind)
		require.True(t, events[1].DeliveryRefused)
		require.Contains(t, events[1].DeliveryError, ErrGrant.Error())
	})

	t.Run("unapproved_pre_dispatch_refusal_stays_unapproved_without_delivery_refused", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		var dispatched atomic.Int32
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 2,
				Timeout:  time.Second,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent: func(e CodeEvent) { events = append(events, e) },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			dispatched.Add(1)
			return ToolResult{Text: "unreachable"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		f, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "forbidden",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(f))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrGrant)
		require.EqualValues(t, 0, dispatched.Load())

		var forbiddenAudits []LocalToolAudit
		for _, a := range audits {
			if a.Tool == "forbidden" {
				forbiddenAudits = append(forbiddenAudits, a)
			}
		}
		require.Len(t, forbiddenAudits, 1)
		require.False(t, forbiddenAudits[0].Approved)
		require.Equal(t, "refused", forbiddenAudits[0].Status)
		require.False(t, forbiddenAudits[0].DeliveryRefused)
		require.Empty(t, forbiddenAudits[0].DeliveryError)

		var forbiddenEvents []CodeEvent
		for _, e := range events {
			if e.Tool == "forbidden" {
				forbiddenEvents = append(forbiddenEvents, e)
			}
		}
		require.Len(t, forbiddenEvents, 1)
		require.Equal(t, CodeEventProgramToolRefused, forbiddenEvents[0].Kind)
		require.False(t, forbiddenEvents[0].DeliveryRefused)
	})

	t.Run("finishLocal_delivery_rejection_preserves_approved_execution_status", func(t *testing.T) {
		var audits []LocalToolAudit
		var events []CodeEvent
		cmCfg := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			OnEvent:    func(e CodeEvent) { events = append(events, e) },
		}
		state, err := newCodeModeState(cmCfg, []string{LocalToolExecPython}, in.Tools, time.Minute)
		require.NoError(t, err)
		state.active = &localExecution{
			requestID: 2,
			call:      Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"print('hi')"}`)},
			programID: "prog_1",
			grant:     newActiveGrant("c1", "prog_1", ProgramGrant{}, time.Now().UTC()),
			output:    newOutputAccumulator("c1", "prog_1", state.outputCfg),
			startedAt: time.Now().UTC(),
		}
		// Marked failed so loop.completeLocal rejects delivery while payload itself was "ok".
		loop := &exchangeLoop{
			conversation: Conversation{Input: in},
			failed:       true,
		}
		body, err := json.Marshal(LocalAuditPayload{Status: "ok", Output: "hi", TotalBytes: 2, DurationMS: 5})
		require.NoError(t, err)

		resp, _, err := state.finishLocal(loop, Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: body})
		require.ErrorIs(t, err, ErrFrame)
		require.Equal(t, "refuse", resp.Kind)
		require.Len(t, audits, 1)
		require.True(t, audits[0].Approved)
		require.Equal(t, "ok", audits[0].Status)
		require.Empty(t, audits[0].Error)
		require.True(t, audits[0].DeliveryRefused)
		require.Contains(t, audits[0].DeliveryError, ErrFrame.Error())

		require.Len(t, events, 1)
		require.Equal(t, CodeEventLocalToolFinished, events[0].Kind)
		require.Equal(t, "ok", events[0].Status)
		require.True(t, events[0].DeliveryRefused)
		require.Contains(t, events[0].DeliveryError, ErrFrame.Error())
	})
}

// E4. Grant schema validation must precompile schemas (including regexes
// and exact decimal bounds), validate cancellably outside g.mu so exit
// revocation never blocks, and atomically recheck authority before debiting.
func TestProgramGrantSchemaValidationDoesNotRecompileRegexOrBlockExitRevocation(t *testing.T) {
	// Moderately complex RE2 pattern: fast to match once compiled, but very
	// expensive if recompiled per array element.
	const pattern = `^(?:[a-z0-9]{1,8}-){1,6}[a-z0-9]{1,8}$`
	schema := json.RawMessage(`{"type":"object","required":["tags"],"properties":{"tags":{"type":"array","items":{"type":"string","pattern":"` + pattern + `"}}}}`)

	// Build a valid payload with 4000 strings (~92 KiB, well within MaxFrame).
	const count = 4000
	var b strings.Builder
	b.Grow(count * 24)
	b.WriteString(`{"tags":[`)
	for i := 0; i < count; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"ab12-cd34-ef56-gh78"`)
	}
	b.WriteString(`]}`)
	payload := json.RawMessage(b.String())
	require.Less(t, len(payload), MaxFrame)

	t.Run("precompiled_regex_across_many_values_stays_fast", func(t *testing.T) {
		g := ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": schema},
			MaxCalls: 4,
			Timeout:  30 * time.Second,
		}
		now := time.Now().UTC()
		ag := newActiveGrant("c1", "prog_1", g, now)

		compiled := ag.tools["lookup"].schema.properties["tags"].items.pattern
		require.NotNil(t, compiled, "schema regex must be precompiled when creating the active grant")

		// Warm up once, then compare Authorize across count elements against the
		// measured cost of compiling pattern count times on this same machine.
		const sample = 100
		require.NoError(t, ag.Authorize("lookup", payload, now))
		_, err := regexp.Compile(pattern)
		require.NoError(t, err)

		var minAuth, minCompile time.Duration
		for i := range 3 {
			start := time.Now()
			require.NoError(t, ag.Authorize("lookup", payload, now))
			authDur := time.Since(start)

			start = time.Now()
			for range sample {
				_, err := regexp.Compile(pattern)
				require.NoError(t, err)
			}
			compileDur := time.Since(start)

			if i == 0 || authDur < minAuth {
				minAuth = authDur
			}
			if i == 0 || compileDur < minCompile {
				minCompile = compileDur
			}
		}
		require.Same(t, compiled, ag.tools["lookup"].schema.properties["tags"].items.pattern)
		projectedRecompile := minCompile * (count / sample)
		// Recompiling per value would add the whole projected cost to the walk.
		require.Less(t, minAuth, projectedRecompile,
			"schema validation with precompiled regex must stay below per-value regex compilation cost (authorize=%v, projected %d compiles=%v)",
			minAuth, count, projectedRecompile)
	})

	t.Run("exit_revocation_not_blocked_by_in_flight_validation", func(t *testing.T) {
		g := ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": schema},
			MaxCalls: 2,
			Timeout:  10 * time.Second,
		}
		now := time.Now().UTC()
		ag := newActiveGrant("c1", "prog_1", g, now)

		authDone := make(chan error, 1)
		go func() {
			authDone <- ag.Authorize("lookup", payload, now)
		}()

		// Give the goroutine a brief moment to enter validation, then revoke.
		time.Sleep(2 * time.Millisecond)
		closeStart := time.Now()
		ag.CloseForProgramExit()
		closeDur := time.Since(closeStart)
		require.Less(t, closeDur, 50*time.Millisecond, "CloseForProgramExit blocked on validation mutex for %v", closeDur)

		<-authDone
		require.True(t, ag.IsProgramExited())
	})

	t.Run("extreme_exponent_decimals_stay_O_len", func(t *testing.T) {
		declared := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
		// Huge exponent on minLength must be rejected immediately without big.Rat exponent expansion.
		start := time.Now()
		err := ValidateGrant(ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": json.RawMessage(`{"type":"object","properties":{"s":{"type":"string","minLength":1e999999}}}`)},
			MaxCalls: 1,
			Timeout:  time.Second,
		}, declared, nil, 5*time.Second)
		require.ErrorIs(t, err, ErrConfig)
		require.Less(t, time.Since(start), 200*time.Millisecond)

		// Huge exponent numbers in minimum/maximum and runtime arguments must be compared in O(len).
		numGrant := ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": json.RawMessage(`{"type":"object","required":["n"],"properties":{"n":{"type":"integer","minimum":0,"maximum":1e1000000}}}`)},
			MaxCalls: 4,
			Timeout:  5 * time.Second,
		}
		start = time.Now()
		require.NoError(t, ValidateGrant(numGrant, declared, nil, 5*time.Second))
		now := time.Now().UTC()
		ag := newActiveGrant("c1", "prog_1", numGrant, now)
		require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"n":1e999999}`), now))
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"n":1e-999999}`), now), ErrGrant)
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"n":1e1000001}`), now), ErrGrant)
		require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"n":-0.0}`), now))
		require.Less(t, time.Since(start), 200*time.Millisecond)
	})

	t.Run("concurrent_authorize_atomically_enforces_max_calls", func(t *testing.T) {
		g := ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": json.RawMessage(`{"type":"object","required":["topic"],"properties":{"topic":{"type":"string","pattern":"^[a-z]+$"}}}`)},
			MaxCalls: 3,
			Timeout:  5 * time.Second,
		}
		now := time.Now().UTC()
		ag := newActiveGrant("c1", "prog_1", g, now)

		const workers = 16
		var okCount, errCount atomic.Int32
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := 0; i < workers; i++ {
			go func() {
				defer wg.Done()
				err := ag.Authorize("lookup", json.RawMessage(`{"topic":"alpha"}`), now)
				if err == nil {
					okCount.Add(1)
				} else {
					errCount.Add(1)
				}
			}()
		}
		wg.Wait()
		require.EqualValues(t, 3, okCount.Load())
		require.EqualValues(t, workers-3, errCount.Load())
	})

	t.Run("deterministic_exit_revocation_cancels_validation_without_blocking_or_debiting", func(t *testing.T) {
		g := ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": schema},
			MaxCalls: 2,
			Timeout:  10 * time.Second,
		}
		now := time.Now().UTC()
		ag := newActiveGrant("c1", "prog_1", g, now)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		ag.testOnValidateStep = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}

		authDone := make(chan error, 1)
		go func() {
			authDone <- ag.AuthorizeContext(context.Background(), "lookup", payload, now)
		}()

		<-entered
		closeDone := make(chan struct{})
		go func() {
			ag.CloseForProgramExit()
			close(closeDone)
		}()
		select {
		case <-closeDone:
		case <-time.After(200 * time.Millisecond):
			close(release)
			t.Fatal("CloseForProgramExit blocked on in-flight schema validation")
		}
		close(release)

		err := <-authDone
		require.ErrorIs(t, err, ErrGrant)
		require.True(t, ag.IsProgramExited())
		ag.mu.Lock()
		used := ag.usedCalls
		ag.mu.Unlock()
		require.Equal(t, 0, used)
	})

	t.Run("deterministic_context_cancel_and_deadline_expiry_abort_validation_without_debiting", func(t *testing.T) {
		t.Run("context_canceled", func(t *testing.T) {
			g := ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": schema},
				MaxCalls: 2,
				Timeout:  10 * time.Second,
			}
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", g, now)
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)

			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			ag.testOnValidateStep = func() {
				once.Do(func() {
					close(entered)
					<-release
				})
			}

			authDone := make(chan error, 1)
			go func() {
				authDone <- ag.AuthorizeContext(ctx, "lookup", payload, now)
			}()

			<-entered
			cancel(ErrTeardown)
			close(release)

			err := <-authDone
			require.ErrorIs(t, err, ErrTeardown)
			ag.mu.Lock()
			used := ag.usedCalls
			ag.mu.Unlock()
			require.Equal(t, 0, used)
		})

		t.Run("deadline_expired_mid_validation", func(t *testing.T) {
			g := ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": schema},
				MaxCalls: 2,
				Timeout:  30 * time.Millisecond,
			}
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", g, now)

			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			ag.testOnValidateStep = func() {
				once.Do(func() {
					close(entered)
					<-release
				})
			}

			authDone := make(chan error, 1)
			go func() {
				authDone <- ag.AuthorizeContext(context.Background(), "lookup", payload, now)
			}()

			<-entered
			time.Sleep(50 * time.Millisecond)
			close(release)

			err := <-authDone
			require.ErrorIs(t, err, ErrGrant)
			ag.mu.Lock()
			used := ag.usedCalls
			ag.mu.Unlock()
			require.Equal(t, 0, used)
		})
	})

	t.Run("deterministic_atomic_post_validation_recheck", func(t *testing.T) {
		simpleSchema := json.RawMessage(`{"type":"object","required":["topic"],"properties":{"topic":{"type":"string","pattern":"^[a-z]+$"}}}`)
		validArgs := json.RawMessage(`{"topic":"alpha"}`)

		t.Run("closed_before_commit", func(t *testing.T) {
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": simpleSchema},
				MaxCalls: 1,
				Timeout:  5 * time.Second,
			}, now)
			ag.testBeforeCommit = func() { ag.Close() }
			require.ErrorIs(t, ag.AuthorizeContext(context.Background(), "lookup", validArgs, now), ErrGrant)
			ag.mu.Lock()
			require.Equal(t, 0, ag.usedCalls)
			ag.mu.Unlock()
		})

		t.Run("program_exited_before_commit", func(t *testing.T) {
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": simpleSchema},
				MaxCalls: 1,
				Timeout:  5 * time.Second,
			}, now)
			ag.testBeforeCommit = func() { ag.CloseForProgramExit() }
			require.ErrorIs(t, ag.AuthorizeContext(context.Background(), "lookup", validArgs, now), ErrGrant)
			require.True(t, ag.IsProgramExited())
			ag.mu.Lock()
			require.Equal(t, 0, ag.usedCalls)
			ag.mu.Unlock()
		})

		t.Run("context_canceled_before_commit", func(t *testing.T) {
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": simpleSchema},
				MaxCalls: 1,
				Timeout:  5 * time.Second,
			}, now)
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			ag.testBeforeCommit = func() { cancel(ErrTeardown) }
			require.ErrorIs(t, ag.AuthorizeContext(ctx, "lookup", validArgs, now), ErrTeardown)
			ag.mu.Lock()
			require.Equal(t, 0, ag.usedCalls)
			ag.mu.Unlock()
		})

		t.Run("budget_exhausted_before_commit", func(t *testing.T) {
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": simpleSchema},
				MaxCalls: 1,
				Timeout:  5 * time.Second,
			}, now)
			var once sync.Once
			ag.testBeforeCommit = func() {
				once.Do(func() {
					ag.mu.Lock()
					ag.testBeforeCommit = nil
					ag.mu.Unlock()
					require.NoError(t, ag.AuthorizeContext(context.Background(), "lookup", validArgs, now))
				})
			}
			require.ErrorIs(t, ag.AuthorizeContext(context.Background(), "lookup", validArgs, now), ErrGrant)
			ag.mu.Lock()
			require.Equal(t, 1, ag.usedCalls)
			ag.mu.Unlock()
		})

		t.Run("deadline_expired_before_commit", func(t *testing.T) {
			now := time.Now().UTC()
			ag := newActiveGrant("c1", "prog_1", ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": simpleSchema},
				MaxCalls: 1,
				Timeout:  30 * time.Millisecond,
			}, now)
			ag.testBeforeCommit = func() { time.Sleep(50 * time.Millisecond) }
			require.ErrorIs(t, ag.AuthorizeContext(context.Background(), "lookup", validArgs, now), ErrGrant)
			ag.mu.Lock()
			require.Equal(t, 0, ag.usedCalls)
			ag.mu.Unlock()
		})
	})

	t.Run("const_enum_exact_decimal_deep_nesting_and_malformed_args", func(t *testing.T) {
		declared := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
		g := ProgramGrant{
			Tools: map[string]json.RawMessage{
				"lookup": json.RawMessage(`{
					"type": "object",
					"required": ["c", "e"],
					"additionalProperties": false,
					"properties": {
						"c": {"const": 1e99999},
						"e": {"enum": [-0.0, 9007199254740992, {"k": [1.50e1]}]}
					}
				}`),
			},
			MaxCalls: 10,
			Timeout:  5 * time.Second,
		}
		require.NoError(t, ValidateGrant(g, declared, nil, 10*time.Second))
		now := time.Now().UTC()
		ag := newActiveGrant("c1", "prog_1", g, now)

		require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"c":10e99998,"e":0}`), now))
		require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"e":9007199254740992}`), now))
		require.NoError(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"e":{"k":[15]}}`), now))
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99998,"e":0}`), now), ErrGrant)
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"e":9007199254740993}`), now), ErrGrant)
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"e":{"k":[15.1]}}`), now), ErrGrant)
		// Duplicate keys, trailing JSON, non-object args, unpaired surrogates, excess depth must fail closed.
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"c":1e99999,"e":0}`), now), ErrGrant)
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"e":0}{}`), now), ErrGrant)
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`[1,2,3]`), now), ErrGrant)
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(`{"c":1e99999,"e":"\ud800"}`), now), ErrGrant)
		deepBad := `{"c":1e99999,"e":` + strings.Repeat(`[`, 129) + `1` + strings.Repeat(`]`, 129) + `}`
		require.ErrorIs(t, ag.Authorize("lookup", json.RawMessage(deepBad), now), ErrGrant)
	})

	t.Run("wire_local_exit_during_in_flight_validation_cancels_invokeProgramTool_without_blocking", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     2,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
				{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var toolCalled atomic.Bool
		var audits []LocalToolAudit
		var auditMu sync.Mutex
		cmCfg := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": schema},
				MaxCalls: 2,
				Timeout:  10 * time.Second,
			},
			OnAudit: func(a LocalToolAudit) {
				auditMu.Lock()
				audits = append(audits, a)
				auditMu.Unlock()
			},
		}
		state, err := newCodeModeState(cmCfg, []string{LocalToolExecPython}, in.Tools, time.Minute)
		require.NoError(t, err)
		require.NotNil(t, state.staticGrant)

		now := time.Now().UTC()
		ag := newActiveGrantCompiled("c1", "prog_1", state.staticGrant, now)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		ag.testOnValidateStep = func() {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
		state.active = &localExecution{
			requestID: 2,
			call:      Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)},
			programID: "prog_1",
			grant:     ag,
			output:    newOutputAccumulator("c1", "prog_1", state.outputCfg),
			startedAt: now,
		}
		loop := &exchangeLoop{
			conversation: Conversation{Input: in},
			tool: func(context.Context, Call) (ToolResult, CallbackError) {
				toolCalled.Store(true)
				return ToolResult{Text: "should not run"}, CallbackError{}
			},
		}

		callCtx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		state.setActiveDispatchCancel(cancel)

		type invokeRes struct {
			resp Response
			err  error
		}
		done := make(chan invokeRes, 1)
		auth := dispatchAuthorityForTest(t, contextAuthority{})
		go func() {
			resp, _, err := state.invokeProgramTool(callCtx, auth, loop, Event{
				Kind:       "tool",
				ID:         3,
				Name:       "lookup",
				Body:       payload,
				Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"},
			})
			done <- invokeRes{resp: resp, err: err}
		}()

		<-entered
		exitDone := make(chan struct{})
		go func() {
			state.onWireLocalExit(2)
			close(exitDone)
		}()
		select {
		case <-exitDone:
		case <-time.After(200 * time.Millisecond):
			close(release)
			t.Fatal("onWireLocalExit blocked on schema validation mutex")
		}
		require.True(t, ag.IsProgramExited())
		require.ErrorIs(t, context.Cause(callCtx), ErrTeardown)
		close(release)

		res := <-done
		require.ErrorIs(t, res.err, ErrTeardown)
		require.Equal(t, "refuse", res.resp.Kind)
		require.False(t, toolCalled.Load())
		ag.mu.Lock()
		require.Equal(t, 0, ag.usedCalls)
		ag.mu.Unlock()
		auditMu.Lock()
		require.Len(t, audits, 1)
		require.False(t, audits[0].Approved)
		require.Equal(t, "canceled", audits[0].Status)
		auditMu.Unlock()
	})
}
