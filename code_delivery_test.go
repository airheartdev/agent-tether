package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, "Separate approved execution from rejected delivery in E3/local
// audit records": a program's tool result is not delivered once its grant has
// ended, and the audit record says what happened to the delivery. The grant
// here ends while the host is asked for the permit that would send the result,
// after the tool returned inside the grant.
func TestProgramToolResultIsNotDeliveredAfterItsGrantEndsAtTheGate(t *testing.T) {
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
	const grantTimeout = 400 * time.Millisecond
	var audits []LocalToolAudit
	var events []CodeEvent
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  grantTimeout,
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		OnEvent: func(e CodeEvent) { events = append(events, e) },
	}
	auth := &grant{}
	model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
		return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
	}
	tool := func(context.Context, Call) (ToolResult, CallbackError) {
		// The tool returns at once, well inside the grant. The host's next
		// answer, for the permit that sends the result, outlasts the grant.
		auth.slow.Store(int64(2 * grantTimeout))
		return ToolResult{Text: "found"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, auth)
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
	require.Equal(t, "refuse", r3.Kind, "the result must not reach the box after the grant ended")
	require.Empty(t, r3.Body)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrGrant)

	var lookups []LocalToolAudit
	for _, a := range audits {
		if a.Tool == "lookup" {
			lookups = append(lookups, a)
		}
	}
	require.Len(t, lookups, 1, "one terminal record, written from the gate's decision")
	require.True(t, lookups[0].Approved)
	require.Equal(t, "ok", lookups[0].Status)
	require.True(t, lookups[0].DeliveryRefused)
	require.Contains(t, lookups[0].DeliveryError, ErrGrant.Error())

	var terminal []CodeEvent
	for _, e := range events {
		if e.Tool == "lookup" && (e.Kind == CodeEventProgramToolFinished || e.Kind == CodeEventProgramToolRefused) {
			terminal = append(terminal, e)
		}
	}
	require.Len(t, terminal, 1)
	require.Equal(t, CodeEventProgramToolFinished, terminal[0].Kind)
	require.True(t, terminal[0].DeliveryRefused)
}

// The gate settles a tool result's audit record from its own decision, once,
// whatever that decision is. See PROTOCOL.md, "One emit gate for attempt mode".
func TestAttemptGateSettlesADeliveryFromItsOwnDecision(t *testing.T) {
	reply := Response{Kind: "reply", ID: 7, Body: json.RawMessage(`"x"`)}
	newDelivery := func(lost error) (*toolDelivery, *[]error) {
		var recorded []error
		d := &toolDelivery{record: func(e error) { recorded = append(recorded, e) }}
		if lost != nil {
			d.grantLost = func(time.Time) error { return lost }
		}
		return d, &recorded
	}
	t.Run("delivered", func(t *testing.T) {
		gate, box, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
		d, recorded := newDelivery(nil)
		p, err := gate.permit(false)
		require.NoError(t, err)
		refused, err := gate.deliver(p, reply, d)
		require.NoError(t, refused)
		require.NoError(t, err)
		require.Equal(t, []error{nil}, *recorded)
		d.settle(ErrTeardown)
		require.Len(t, *recorded, 1, "a delivery is settled once")
		require.Contains(t, requireFrames(t, box, 1)[0], `"reply"`)
	})
	t.Run("grant_ended", func(t *testing.T) {
		gate, box, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
		d, recorded := newDelivery(ErrGrant)
		p, err := gate.permit(false)
		require.NoError(t, err)
		refused, err := gate.deliver(p, reply, d)
		require.ErrorIs(t, refused, ErrGrant)
		require.NoError(t, err)
		require.Len(t, *recorded, 1)
		require.ErrorIs(t, (*recorded)[0], ErrGrant)
		frames := requireFrames(t, box, 1)
		require.Contains(t, frames[0], `"refuse"`)
		require.NotContains(t, frames[0], `"body"`)
	})
	t.Run("program_exited", func(t *testing.T) {
		gate, box, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
		d, recorded := newDelivery(ErrTeardown)
		p, err := gate.permit(false)
		require.NoError(t, err)
		refused, err := gate.deliver(p, reply, d)
		require.ErrorIs(t, refused, ErrTeardown)
		require.NoError(t, err)
		require.Len(t, *recorded, 1)
		requireFrames(t, box, 0)
	})
	t.Run("no_permit", func(t *testing.T) {
		gate, box, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
		d, recorded := newDelivery(nil)
		p, err := gate.permit(false)
		require.NoError(t, err)
		require.NoError(t, gate.accept(false)) // spends the gate
		_, err = gate.deliver(p, reply, d)
		require.ErrorIs(t, err, errPermit)
		require.Len(t, *recorded, 1)
		require.True(t, errors.Is((*recorded)[0], errPermit), "the record carries why the result was not delivered")
		requireFrames(t, box, 0)
	})
}

// PROTOCOL.md, "Separate approved execution from rejected delivery in E3/local
// audit records": a program's host tool that is cancelled while it runs is
// recorded as an approved, cancelled execution, and the cancellation that kept
// any result from the program is recorded separately as the refused delivery.
func TestProgramToolCancelledWhileRunningRecordsTheRefusedDelivery(t *testing.T) {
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
	independent := errors.New("backend unavailable")
	cases := []struct {
		name       string
		fault      CallbackError
		wantStatus string
		wantErr    error
	}{
		{name: "interrupted", fault: CallbackError{Interrupted: true}, wantStatus: "canceled", wantErr: ErrTeardown},
		{name: "independent_fault_during_cancellation", fault: CallbackError{Independent: independent}, wantStatus: "error", wantErr: independent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var audits []LocalToolAudit
			var events []CodeEvent
			cm := &CodeMode{
				LocalTools: []string{LocalToolExecPython},
				Grant: &ProgramGrant{
					Tools:    map[string]json.RawMessage{"lookup": nil},
					MaxCalls: 2,
					Timeout:  10 * time.Second,
				},
				OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
				OnEvent: func(e CodeEvent) { events = append(events, e) },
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
			callCtx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			state.setActiveDispatchCancel(cancel)
			loop := &exchangeLoop{
				conversation: Conversation{Input: in},
				tool: func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
					// The program exits while its host tool is running.
					state.onWireLocalExit(2)
					<-ctx.Done()
					return ToolResult{}, tc.fault
				},
			}

			resp, delivery, err := state.invokeProgramTool(callCtx, dispatchAuthorityForTest(t, contextAuthority{}), loop, Event{
				Kind:       "tool",
				ID:         3,
				Name:       "lookup",
				Body:       json.RawMessage(`{}`),
				Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"},
			})
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, "refuse", resp.Kind)
			require.Nil(t, delivery)

			require.Len(t, audits, 1)
			require.True(t, audits[0].Approved)
			require.Equal(t, tc.wantStatus, audits[0].Status)
			require.Contains(t, audits[0].Error, tc.wantErr.Error())
			require.True(t, audits[0].DeliveryRefused)
			require.Contains(t, audits[0].DeliveryError, ErrTeardown.Error())

			require.Len(t, events, 2)
			require.Equal(t, CodeEventProgramToolStarted, events[0].Kind)
			require.Equal(t, CodeEventProgramToolFinished, events[1].Kind)
			require.Equal(t, tc.wantStatus, events[1].Status)
			require.True(t, events[1].DeliveryRefused)
			require.Contains(t, events[1].DeliveryError, ErrTeardown.Error())
		})
	}
}

// PROTOCOL.md, "Separate approved execution from rejected delivery in E3/local
// audit records": a tool that fails on its own, with nothing cancelled, has no
// refused delivery to record; the failure is the execution's own error.
func TestProgramToolFaultWithoutCancellationRecordsNoRefusedDelivery(t *testing.T) {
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
	independent := errors.New("backend unavailable")
	var audits []LocalToolAudit
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  10 * time.Second,
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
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
	loop := &exchangeLoop{
		conversation: Conversation{Input: in},
		tool: func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: independent}
		},
	}
	_, _, err = state.invokeProgramTool(t.Context(), dispatchAuthorityForTest(t, contextAuthority{}), loop, Event{
		Kind:       "tool",
		ID:         3,
		Name:       "lookup",
		Body:       json.RawMessage(`{}`),
		Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"},
	})
	require.ErrorIs(t, err, independent)
	require.Len(t, audits, 1)
	require.True(t, audits[0].Approved)
	require.Equal(t, "error", audits[0].Status)
	require.False(t, audits[0].DeliveryRefused)
	require.Empty(t, audits[0].DeliveryError)
}

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": a local_audit whose duration_ms
// cannot be held in a time.Duration is refused at validation, so no terminal
// event carries a wrapped, negative duration.
func TestLocalAuditRejectsADurationThatOverflowsWhenConverted(t *testing.T) {
	const maxDurationMS = math.MaxInt64 / int64(time.Millisecond)
	if _, err := validateLocalAuditPayload(LocalAuditPayload{Status: "ok", DurationMS: maxDurationMS}, 0, 0); err != nil {
		t.Fatalf("the largest convertible duration must be accepted: %v", err)
	}
	for _, ms := range []int64{maxDurationMS + 1, math.MaxInt64} {
		_, err := validateLocalAuditPayload(LocalAuditPayload{Status: "ok", DurationMS: ms}, 0, 0)
		if !errors.Is(err, errLocalAuditDuration) {
			t.Fatalf("duration_ms %d: got %v, want errLocalAuditDuration", ms, err)
		}
		if d := time.Duration(ms) * time.Millisecond; d >= 0 {
			t.Fatalf("duration_ms %d was expected to overflow, converted to %v", ms, d)
		}
	}
}

// PROTOCOL.md, "Code mode headroom, storage exhaustion recovery, and stream
// accounting": program limits are validated strictly under the attempt's. A
// wire timeout_ms too large for a time.Duration must reach that validation as
// an out-of-range timeout instead of wrapping into one that passes.
func TestProgramLimitsSpecTimeoutDoesNotWrapWhenConverted(t *testing.T) {
	// This timeout_ms multiplied by a millisecond wraps to exactly one second.
	wrapsToOneSecond := int64(1)<<58 + 1000
	if d := time.Duration(wrapsToOneSecond) * time.Millisecond; d != time.Second {
		t.Fatalf("the chosen timeout_ms was expected to wrap to one second, got %v", d)
	}
	for _, ms := range []int64{wrapsToOneSecond, math.MaxInt64, math.MinInt64} {
		limits := ProgramLimitsSpec{TimeoutMS: ms}.ToProgramLimits()
		if (ms > 0) != (limits.Timeout > 0) {
			t.Fatalf("timeout_ms %d converted to %v, which changed sign", ms, limits.Timeout)
		}
		if _, err := limits.NormalizeAndValidate(0, 0, time.Minute); !errors.Is(err, ErrConfig) {
			t.Fatalf("timeout_ms %d: got %v, want ErrConfig", ms, err)
		}
	}
}

// docs/code-mode-internals.md, "Terminal audit guarantees": every started execution gets exactly
// one terminal record, whichever way the attempt ends. Here the attempt fails
// while a program's host tool is still running, and the tool then returns a
// result nobody will deliver.
func TestProgramToolResultAbandonedAtTeardownIsStillRecorded(t *testing.T) {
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
	for name, result := range map[string]ToolResult{
		"reply": {Text: "found"},
		"stop":  {Text: "question", Stop: true},
	} {
		t.Run(name, func(t *testing.T) {
			var audits []LocalToolAudit
			cm := &CodeMode{
				LocalTools: []string{LocalToolExecPython},
				Grant:      &ProgramGrant{Tools: map[string]json.RawMessage{"lookup": nil}, MaxCalls: 2, Timeout: time.Second},
				OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			}
			model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			running := make(chan struct{})
			tool := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
				close(running)
				<-ctx.Done()
				return result, CallbackError{}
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
			f, _ := json.Marshal(Event{Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`),
				Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID}})
			send(t, conn, string(f))
			<-running
			send(t, conn, `{"kind":"failure","reason":"cli_exit","evidence":{"code":1,"sent":false}}`)

			res := <-done
			require.Error(t, res.err)
			var lookups []LocalToolAudit
			for _, a := range audits {
				if a.Tool == "lookup" {
					lookups = append(lookups, a)
				}
			}
			require.Len(t, lookups, 1, "the abandoned result has its one terminal record")
			require.True(t, lookups[0].Approved)
			require.True(t, lookups[0].DeliveryRefused)
			require.NotEmpty(t, lookups[0].DeliveryError)
		})
	}
}

// PROTOCOL.md, HOST-3: the reader closes a program's grant as soon as it reads
// local_exit. A tool call the program sent before it exited is still in order
// then: it is admitted, cancelled at once and never reaches the host's tool.
func TestProgramCallAheadOfItsExitIsInOrder(t *testing.T) {
	state, err := newCodeModeState(&CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Grant:      &ProgramGrant{Tools: map[string]json.RawMessage{"lookup": nil}, MaxCalls: 1, Timeout: time.Second},
	}, []string{LocalToolExecPython}, []Definition{{Name: LocalToolExecPython, Schema: json.RawMessage(`{"type":"object"}`)}, {Name: "lookup", Schema: json.RawMessage(`{"type":"object"}`)}}, time.Minute)
	require.NoError(t, err)
	state.active = &localExecution{
		requestID: 2,
		call:      Call{ID: "c1", Name: LocalToolExecPython},
		programID: "prog_1",
		grant:     newActiveGrant("c1", "prog_1", ProgramGrant{Tools: map[string]json.RawMessage{"lookup": nil}, MaxCalls: 1, Timeout: time.Second}, time.Now().UTC()),
	}
	state.onWireLocalExit(2)
	require.True(t, state.hasActiveProgram())
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	state.setActiveDispatchCancel(cancel)
	require.ErrorIs(t, context.Cause(ctx), ErrTeardown)
	defs := []Definition{{Name: LocalToolExecPython}, {Name: "lookup"}}
	for name, tc := range map[string]struct {
		tool, call string
		want       error
	}{
		"granted":          {"lookup", "c1", ErrTeardown},
		"other_provenance": {"lookup", "c9", ErrTool},
		"local_tool":       {LocalToolExecPython, "c1", ErrGrant},
	} {
		t.Run(name, func(t *testing.T) {
			var audits []LocalToolAudit
			state.cfg.OnAudit = func(a LocalToolAudit) { audits = append(audits, a) }
			loop := &exchangeLoop{
				conversation: Conversation{Input: Input{Tools: defs}},
				tool: func(context.Context, Call) (ToolResult, CallbackError) {
					t.Error("the host's tool ran")
					return ToolResult{}, CallbackError{}
				},
			}
			gate, _, _ := newTestGate(t, &gateHost{}, time.Minute, nil)
			permit, err := gate.permit(false)
			require.NoError(t, err)
			out := <-gate.dispatch(permit, ctx, loop, state, Event{
				Kind: "tool", ID: 3, Name: tc.tool, Body: json.RawMessage(`{}`),
				Provenance: &ToolProvenance{ModelCallID: tc.call, ProgramID: "prog_1"},
			}, nil)
			require.ErrorIs(t, out.fault, tc.want)
			require.Len(t, audits, 1)
			require.False(t, audits[0].Approved)
		})
	}
	state.active.programExited = true
	require.False(t, state.hasActiveProgram(), "a call after local_exit is out of order")
}

// SECURITY.md, code-mode grants: the host's answer to an authority check may
// take a while. A grant that ended during it no longer covers the call, and a
// program that exited during it gets a cancellation.
func TestProgramToolGrantIsTestedAgainAfterTheAuthorityAnswer(t *testing.T) {
	defs := []Definition{{Name: LocalToolExecPython, Schema: json.RawMessage(`{"type":"object"}`)}, {Name: "lookup", Schema: json.RawMessage(`{"type":"object"}`)}}
	grant := ProgramGrant{Tools: map[string]json.RawMessage{"lookup": nil}, MaxCalls: 1, Timeout: 10 * time.Second}
	for name, tc := range map[string]struct {
		end  func(*activeGrant)
		want error
	}{
		"grant_closed":   {func(g *activeGrant) { g.Close() }, ErrGrant},
		"program_exited": {func(g *activeGrant) { g.CloseForProgramExit() }, ErrTeardown},
	} {
		t.Run(name, func(t *testing.T) {
			state, err := newCodeModeState(&CodeMode{LocalTools: []string{LocalToolExecPython}, Grant: &grant}, []string{LocalToolExecPython}, defs, time.Minute)
			require.NoError(t, err)
			g := newActiveGrant("c1", "prog_1", grant, time.Now().UTC())
			state.active = &localExecution{requestID: 2, call: Call{ID: "c1", Name: LocalToolExecPython}, programID: "prog_1", grant: g, startedAt: time.Now().UTC()}
			ran := false
			loop := &exchangeLoop{
				conversation: Conversation{Input: Input{Tools: defs}},
				tool: func(context.Context, Call) (ToolResult, CallbackError) {
					ran = true
					return ToolResult{Text: "ok"}, CallbackError{}
				},
			}
			host := &blockingAuthority{checkFn: func(context.Context) error { tc.end(g); return nil }}
			_, _, err = state.invokeProgramTool(t.Context(), dispatchAuthorityForTest(t, host), loop, Event{
				Kind: "tool", ID: 3, Name: "lookup", Body: json.RawMessage(`{}`),
				Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: "prog_1"},
			})
			require.ErrorIs(t, err, tc.want)
			require.False(t, ran)
		})
	}
}
