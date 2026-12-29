package agenttether

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, "Separate approved execution from rejected delivery in E3/local
// audit records": every lifecycle record of a program's host tool call names
// the program that made it. A hook that changes the provenance it was handed
// must not change the callback's context or any later record.
func TestProgramToolRecordsDoNotShareProvenanceWithHooks(t *testing.T) {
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
	want := ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"}
	var audits []LocalToolAudit
	var events []CodeEvent
	var seen []*ToolProvenance
	var seenValues []ToolProvenance
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  10 * time.Second,
		},
		OnAudit: func(a LocalToolAudit) {
			audits = append(audits, a)
			seen = append(seen, a.Provenance)
			seenValues = append(seenValues, *a.Provenance)
			a.Provenance.ProgramID = "forged-by-audit-hook"
		},
		OnEvent: func(e CodeEvent) {
			events = append(events, e)
			seen = append(seen, e.Provenance)
			seenValues = append(seenValues, *e.Provenance)
			e.Provenance.ProgramID = "forged-by-event-hook"
		},
	}
	state, err := newCodeModeState(cm, []string{LocalToolExecPython}, in.Tools, time.Minute)
	require.NoError(t, err)
	state.active = &localExecution{
		requestID: 2,
		call:      Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)},
		programID: "prog_1",
		grant:     newActiveGrant("c1", "prog_1", *cm.Grant, time.Now().UTC()),
		startedAt: time.Now().UTC(),
	}
	var inCallback ToolProvenance
	loop := &exchangeLoop{
		conversation: Conversation{Input: in},
		tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
			inCallback, _ = ToolProvenanceFromContext(ctx)
			return ToolResult{Text: "found"}, CallbackError{}
		},
	}
	wire := want
	_, delivery, err := state.invokeProgramTool(t.Context(), dispatchAuthorityForTest(t, contextAuthority{}), loop, Event{
		Kind:       "tool",
		ID:         3,
		Name:       "lookup",
		Body:       json.RawMessage(`{}`),
		Provenance: &wire,
	})
	require.NoError(t, err)
	require.NotNil(t, delivery)
	delivery.settle(nil)

	require.Equal(t, want, inCallback, "the callback context names the program that called")
	require.Equal(t, want, wire, "the request's own provenance is not handed to hooks")
	require.Len(t, events, 2)
	require.Len(t, audits, 1)
	// Each record was captured before its own hook changed it, so any
	// difference from want came from an earlier hook.
	require.Len(t, seen, 3)
	require.Equal(t, []ToolProvenance{want, want, want}, seenValues)
	for i, p := range seen {
		for _, other := range seen[i+1:] {
			require.NotSame(t, p, other, "two records share one provenance")
		}
	}
	require.Equal(t, CodeEventProgramToolFinished, events[1].Kind)
}
