package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/unverifiedpeer"
	"github.com/stretchr/testify/require"
)

// E3. A real Python program calls a host tool through ProgramToolBridge;
// the call reaches Host.Tool through the single-outstanding path and carries
// provenance (model_call_id + program_id) in context, audit hook, and events.
func TestPythonProgramCallsHostToolWithProvenance(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	in := Input{
		Instructions: "Run a program that calls lookup.",
		Parts:        []string{"Find the capital of France"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
			{Name: "lookup", Description: "Look up a fact.", Schema: json.RawMessage(`{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}`)},
		},
	}

	var audits []LocalToolAudit
	var events []CodeEvent
	var seenProv ToolProvenance
	var hasProv bool
	var toolCalls []Call

	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  time.Second,
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		OnEvent: func(e CodeEvent) { events = append(events, e) },
	}

	pyCode := "import tether_tools\nval = tether_tools.call('lookup', {'topic': 'France'})\nprint('capital=' + val)\n"
	pyArgs, err := json.Marshal(map[string]string{"code": pyCode})
	require.NoError(t, err)

	var firstResultText string
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{
				ID:        "model_call_42",
				Name:      LocalToolExecPython,
				Arguments: pyArgs,
			}}, CallbackError{}
		}
		firstResultText = c.History[0].Result.Text
		return Answer{Text: "Paris"}, CallbackError{}
	}
	tool := func(ctx context.Context, k Call) (ToolResult, CallbackError) {
		toolCalls = append(toolCalls, k)
		seenProv, hasProv = ToolProvenanceFromContext(ctx)
		return ToolResult{Text: "Paris"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})

	// Turn 1: model asks to run Python.
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	// Runner asks to start exec_python.
	startFrame, err := json.Marshal(Event{Kind: "tool", ID: 2, Name: LocalToolExecPython, Body: pyArgs})
	require.NoError(t, err)
	send(t, conn, string(startFrame))
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))
	require.Equal(t, "model_call_42", spec.CallID)
	require.NotEmpty(t, spec.ProgramID)

	// Start ProgramToolBridge that relays Python tool calls over the wire to host.
	nextID := 3
	bridge, err := NewProgramToolBridge(func(name string, args json.RawMessage) (string, error) {
		id := nextID
		nextID++
		frame, err := json.Marshal(Event{
			Kind: "tool",
			ID:   id,
			Name: name,
			Body: args,
			Provenance: &ToolProvenance{
				ModelCallID: spec.CallID,
				ProgramID:   spec.ProgramID,
			},
		})
		if err != nil {
			return "", err
		}
		send(t, conn, string(frame))
		var resp Response
		if err := dec.Decode(&resp); err != nil {
			return "", err
		}
		if resp.Kind == "refuse" {
			return "", fmt.Errorf("refused: %s", resp.Category)
		}
		var text string
		if err := json.Unmarshal(resp.Body, &text); err != nil {
			return "", err
		}
		return text, nil
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     pythonPath,
		ScratchDir:     t.TempDir(),
		Limits:         spec.Limits.ToProgramLimits(),
		ToolSocketPath: bridge.SocketPath(),
		PythonLibDir:   bridge.LibDir(),
	})
	require.NoError(t, err)
	defer execer.Destroy()

	out := execer.Run(t.Context(), pyCode)
	require.True(t, out.OK, out.Stderr)
	require.Equal(t, "capital=Paris\n", out.Stdout)

	// Finish local execution with local_audit.
	auditBody, err := json.Marshal(LocalAuditPayload{Status: "ok", Output: out.Stdout, DurationMS: out.DurationMS})
	require.NoError(t, err)
	auditFrame, err := json.Marshal(Event{Kind: "local_audit", ID: nextID, Name: LocalToolExecPython, Body: auditBody})
	require.NoError(t, err)
	nextID++
	send(t, conn, string(auditFrame))
	var rAudit Response
	require.NoError(t, dec.Decode(&rAudit))
	require.Equal(t, "reply", rAudit.Kind)

	// Turn 2: final answer.
	infer2, err := json.Marshal(Event{Kind: "infer", ID: nextID, Route: "inference", Query: "none", Body: json.RawMessage(`{"valid":true}`)})
	require.NoError(t, err)
	send(t, conn, string(infer2))
	var rFinal Response
	require.NoError(t, dec.Decode(&rFinal))
	require.True(t, rFinal.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "Paris", res.result.Text)
	require.Contains(t, firstResultText, "capital=Paris")

	// Verify Host.Tool received the call with provenance in context.
	require.Len(t, toolCalls, 1)
	require.Equal(t, "lookup", toolCalls[0].Name)
	require.JSONEq(t, `{"topic":"France"}`, string(toolCalls[0].Arguments))
	require.True(t, hasProv)
	require.Equal(t, ToolProvenance{ModelCallID: "model_call_42", ProgramID: spec.ProgramID}, seenProv)

	// Verify audit hook recorded provenance on the program-made host tool call.
	var foundProvAudit bool
	for _, a := range audits {
		if a.Tool == "lookup" && a.Provenance != nil {
			foundProvAudit = true
			require.Equal(t, "model_call_42", a.Provenance.ModelCallID)
			require.Equal(t, spec.ProgramID, a.Provenance.ProgramID)
			require.Equal(t, "ok", a.Status)
		}
	}
	require.True(t, foundProvAudit, "expected audit entry with provenance for lookup")

	// Verify event stream recorded program tool start & finish with provenance.
	var sawStart, sawFinish bool
	for _, e := range events {
		if e.Kind == CodeEventProgramToolStarted && e.Tool == "lookup" && e.Provenance != nil {
			sawStart = true
			require.Equal(t, spec.ProgramID, e.Provenance.ProgramID)
		}
		if e.Kind == CodeEventProgramToolFinished && e.Tool == "lookup" && e.Provenance != nil {
			sawFinish = true
			require.Equal(t, "model_call_42", e.Provenance.ModelCallID)
		}
	}
	require.True(t, sawStart)
	require.True(t, sawFinish)
}

// E3. Spoofed provenance on a program tool call is refused before invoking Host.Tool.
func TestProgramToolSpoofedProvenanceRefused(t *testing.T) {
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
		return ToolResult{Text: "should-not-run"}, CallbackError{}
	}
	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	// Send tool frame with forged program_id.
	send(t, conn, `{"kind":"tool","id":3,"name":"lookup","body":{},"provenance":{"model_call_id":"c1","program_id":"forged_prog"}}`)
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "refuse", r3.Kind)
	require.Equal(t, "tool", r3.Category)
	send(t, conn, `{"kind":"failure","reason":"refused"}`)

	res := <-done
	require.ErrorIs(t, res.err, ErrTool)
	require.False(t, called)
}

// E3. A tool frame with provenance outside a running program is rejected as a frame error.
func TestProvenanceToolOutsideProgramRejected(t *testing.T) {
	cm := &CodeMode{LocalTools: []string{LocalToolExecPython}}
	conn, dec, done := codeSession(t, sample(), []string{LocalToolExecPython}, cm, finalModel, noTool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))
	send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{},"provenance":{"model_call_id":"c1","program_id":"p1"}}`)
	res := <-done
	require.ErrorIs(t, res.err, ErrFrame)
}

// E3/E4. Closing ProgramToolBridge must immediately cancel and unblock without waiting
// for a stalled host callback so program termination is reported promptly.
func TestProgramToolBridgeCloseCancelsOutstandingCallbackImmediately(t *testing.T) {
	entered := make(chan struct{})
	neverReturns := make(chan struct{})
	defer close(neverReturns)

	bridge, err := NewProgramToolBridge(func(string, json.RawMessage) (string, error) {
		close(entered)
		<-neverReturns
		return "late", nil
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)

	clientDone := make(chan error, 1)
	go func() {
		c, err := net.Dial("unix", bridge.SocketPath())
		if err != nil {
			clientDone <- err
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n"))
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		clientDone <- nil
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}

	closed := make(chan error, 1)
	go func() { closed <- bridge.Close() }()

	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("bridge.Close() blocked waiting for an outstanding callback")
	}
	<-clientDone
}

// E2/E3/E6. Scratch space or inode exhaustion (ENOSPC/EDQUOT) at any step of
// ProgramToolBridge setup must be classified as ErrScratchExhausted (wrapping
// ErrSize) so the runner returns a recoverable structured E6 tool error instead
// of an attempt-fatal sandbox failure, while non-capacity errors stay distinct.
func TestProgramToolBridgeStorageExhaustionClassification(t *testing.T) {
	noop := func(context.Context, string, json.RawMessage) (string, error) { return "", nil }
	for _, errno := range []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT} {
		t.Run(errno.Error(), func(t *testing.T) {
			cases := []struct {
				name string
				ops  bridgeStorageOps
			}{
				{
					name: "mkdir_temp",
					ops: bridgeStorageOps{
						mkdirTemp: func(string, string) (string, error) { return "", errno },
					},
				},
				{
					name: "mkdir_lib",
					ops: bridgeStorageOps{
						mkdirLib: func(*osRootLike, string) error { return errno },
					},
				},
				{
					name: "create_helper",
					ops: bridgeStorageOps{
						createHelper: func(*osRootLike, string) (bridgeHelperFile, error) { return nil, errno },
					},
				},
				{
					name: "write_helper",
					ops: bridgeStorageOps{
						createHelper: func(*osRootLike, string) (bridgeHelperFile, error) {
							return &failingHelperFile{writeErr: errno}, nil
						},
					},
				},
				{
					name: "close_helper",
					ops: bridgeStorageOps{
						createHelper: func(*osRootLike, string) (bridgeHelperFile, error) {
							return &failingHelperFile{closeErr: errno}, nil
						},
					},
				},
				{
					name: "listen_socket",
					ops: bridgeStorageOps{
						listenUnix: func(string) (net.Listener, error) { return nil, &net.OpError{Op: "listen", Net: "unix", Err: errno} },
					},
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					base := t.TempDir()
					b, err := newProgramToolBridgeWithOps(base, noop, unverifiedpeer.AnyPeer{}, tc.ops)
					require.Nil(t, b)
					require.ErrorIs(t, err, ErrScratchExhausted)
					require.ErrorIs(t, err, ErrSize)
					require.True(t, IsStorageExhausted(err))
					require.True(t, errors.Is(err, errno))
				})
			}
		})
	}

	// Non-capacity failures (e.g., EACCES, EROFS) must NOT be misclassified as storage exhaustion.
	for _, nonCap := range []syscall.Errno{syscall.EACCES, syscall.EROFS} {
		t.Run("non_capacity_"+nonCap.Error(), func(t *testing.T) {
			base := t.TempDir()
			b, err := newProgramToolBridgeWithOps(base, noop, unverifiedpeer.AnyPeer{}, bridgeStorageOps{
				mkdirTemp: func(string, string) (string, error) { return "", nonCap },
			})
			require.Nil(t, b)
			require.Error(t, err)
			require.False(t, IsStorageExhausted(err))
			require.NotErrorIs(t, err, ErrScratchExhausted)
			require.NotErrorIs(t, err, ErrSize)
		})
	}
}

type failingHelperFile struct {
	writeErr error
	closeErr error
}

func (f *failingHelperFile) WriteString(s string) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(s), nil
}

func (f *failingHelperFile) Close() error { return f.closeErr }

// E3/E6. When bridge setup hits scratch capacity exhaustion (ENOSPC) and the
// runner emits a structured limit_killed local_audit payload instead of a
// sandbox failure, the host returns a recoverable ProgramToolError so the model
// can recover within the same attempt.
func TestProgramToolBridgeExhaustionRecoversWithinAttempt(t *testing.T) {
	in := Input{
		Instructions: "Run python and recover from scratch exhaustion.",
		Parts:        []string{"Recover"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
		},
	}
	var audits []LocalToolAudit
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
	}
	var firstResult ToolResult
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{
				ID:        "c1",
				Name:      LocalToolExecPython,
				Arguments: json.RawMessage(`{"code":"print(1)"}`),
			}}, CallbackError{}
		}
		firstResult = c.History[0].Result
		return Answer{Text: "recovered-from-scratch-full"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, noTool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"print(1)"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	// Simulate runner reporting bridge ENOSPC as recoverable limit_killed local_audit.
	_, bridgeErr := newProgramToolBridgeWithOps(t.TempDir(), func(context.Context, string, json.RawMessage) (string, error) {
		return "", nil
	}, unverifiedpeer.AnyPeer{}, bridgeStorageOps{
		mkdirTemp: func(string, string) (string, error) { return "", syscall.ENOSPC },
	})
	require.ErrorIs(t, bridgeErr, ErrScratchExhausted)
	auditBody, err := json.Marshal(LocalAuditPayload{
		Status:      "error",
		FailureKind: string(ProgramFailureLimit),
		Error:       bridgeErr.Error(),
		DurationMS:  4,
	})
	require.NoError(t, err)
	auditFrame, err := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
	require.NoError(t, err)
	send(t, conn, string(auditFrame))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)
	require.True(t, r3.IsError)

	// Next turn succeeds in the same attempt.
	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.True(t, r4.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "recovered-from-scratch-full", res.result.Text)
	require.True(t, firstResult.IsError)
	pe, ok := ParseProgramToolError(firstResult)
	require.True(t, ok)
	require.Equal(t, ProgramFailureLimit, pe.Reason)
	require.Contains(t, pe.Message, "scratch storage capacity or inodes exhausted")
	require.Len(t, audits, 1)
	require.Equal(t, "error", audits[0].Status)
	require.Equal(t, string(ProgramFailureLimit), audits[0].FailureKind)
}

// E3/G10. A bridge request fitting MaxFrame raw can exceed MaxFrame after
// Event wrapping and JSON escaping (for example '<' -> '\u003c'). The bridge
// must return a recoverable error instead of invoking the handler or killing
// the attempt, and subsequent valid calls must continue working.
func TestProgramToolBridgeRejectsOversizedEncodedToolEvent(t *testing.T) {
	var handlerCalls atomic.Int32
	bridge, err := NewProgramToolBridge(func(name string, args json.RawMessage) (string, error) {
		handlerCalls.Add(1)
		return "ok:" + name, nil
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	sendBridge := func(payload []byte) map[string]string {
		t.Helper()
		conn, err := net.Dial("unix", bridge.SocketPath())
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write(payload)
		require.NoError(t, err)
		raw, err := io.ReadAll(conn)
		require.NoError(t, err)
		var resp map[string]string
		require.NoError(t, json.Unmarshal(raw, &resp))
		return resp
	}

	// Case 1: raw JSON is ~60 KiB (well below MaxFrame), but '<' escapes 6x
	// under json.Marshal to ~360 KiB (> MaxFrame).
	escapedRaw := []byte(fmt.Sprintf(`{"name":"lookup","arguments":{"s":"%s"}}`+"\n", strings.Repeat("<", 60<<10)))
	require.Less(t, len(escapedRaw), MaxFrame)
	resp := sendBridge(escapedRaw)
	require.Contains(t, resp["error"], "frame limit")
	require.Zero(t, handlerCalls.Load())

	// Case 2: raw JSON fits MaxFrame (MaxFrame-12 bytes), but adding the Event
	// envelope ("kind":"tool","id":1,...) pushes it over MaxFrame.
	prefix := `{"name":"lookup","arguments":{"s":"`
	suffix := "\"}}" + "\n"
	fillLen := MaxFrame - len(prefix) - len(suffix) - 4
	borderlineRaw := []byte(prefix + strings.Repeat("a", fillLen) + suffix)
	require.LessOrEqual(t, len(borderlineRaw), MaxFrame)
	resp = sendBridge(borderlineRaw)
	require.Contains(t, resp["error"], "frame limit")
	require.Zero(t, handlerCalls.Load())

	// Case 3: raw JSON itself exceeds MaxFrame.
	tooBigRaw := []byte(prefix + strings.Repeat("b", MaxFrame+64) + suffix)
	conn, err := net.Dial("unix", bridge.SocketPath())
	require.NoError(t, err)
	_, _ = conn.Write(tooBigRaw)
	rawResp, _ := io.ReadAll(conn)
	_ = conn.Close()
	if len(rawResp) > 0 {
		var r map[string]string
		require.NoError(t, json.Unmarshal(rawResp, &r))
		require.NotEmpty(t, r["error"])
	}
	require.Zero(t, handlerCalls.Load())

	// Subsequent valid request on the same bridge must still succeed cleanly.
	okResp := sendBridge([]byte(`{"name":"lookup","arguments":{"topic":"France"}}` + "\n"))
	require.Empty(t, okResp["error"])
	require.Equal(t, "ok:lookup", okResp["result"])
	require.Equal(t, int32(1), handlerCalls.Load())
}

// E3. Program-originated host-tool calls returning ToolResult{IsError: true}
// must propagate is_error=true on the wire reply, record status="error" in audit
// and events, and raise RuntimeError in Python tether_tools.call rather than
// returning the error text as a success value (including empty error text).
func TestProgramHostToolIsErrorPropagatesToPythonAndAudit(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	in := Input{
		Instructions: "Run Python calling a failing and succeeding host tool.",
		Parts:        []string{"Test tool errors"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
			{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}`)},
		},
	}

	var audits []LocalToolAudit
	var events []CodeEvent
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 4,
			Timeout:  time.Second,
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		OnEvent: func(e CodeEvent) { events = append(events, e) },
	}

	pyCode := strings.Join([]string{
		"import tether_tools",
		"results = []",
		"for topic in ('missing', 'empty_err', 'France'):",
		"    try:",
		"        val = tether_tools.call('lookup', {'topic': topic})",
		"        results.append('OK:' + topic + '=' + val)",
		"    except RuntimeError as e:",
		"        results.append('ERR:' + topic + '=' + str(e))",
		"print('|'.join(results))",
	}, "\n") + "\n"
	pyArgs, err := json.Marshal(map[string]string{"code": pyCode})
	require.NoError(t, err)

	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{ID: "call_py_err", Name: LocalToolExecPython, Arguments: pyArgs}}, CallbackError{}
		}
		return Answer{Text: c.History[0].Result.Text}, CallbackError{}
	}
	tool := func(_ context.Context, k Call) (ToolResult, CallbackError) {
		var args struct {
			Topic string `json:"topic"`
		}
		if err := StrictDecode(k.Arguments, &args); err != nil {
			return ToolResult{}, CallbackError{Independent: err}
		}
		switch args.Topic {
		case "missing":
			return ToolResult{Text: "record missing", IsError: true}, CallbackError{}
		case "empty_err":
			return ToolResult{Text: "", IsError: true}, CallbackError{}
		default:
			return ToolResult{Text: "Paris"}, CallbackError{}
		}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})

	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	startFrame, err := json.Marshal(Event{Kind: "tool", ID: 2, Name: LocalToolExecPython, Body: pyArgs})
	require.NoError(t, err)
	send(t, conn, string(startFrame))
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	var wireIsError []bool
	nextID := 3
	bridge, err := NewProgramToolBridge(func(name string, args json.RawMessage) (string, error) {
		id := nextID
		nextID++
		frame, err := json.Marshal(Event{
			Kind: "tool",
			ID:   id,
			Name: name,
			Body: args,
			Provenance: &ToolProvenance{
				ModelCallID: spec.CallID,
				ProgramID:   spec.ProgramID,
			},
		})
		if err != nil {
			return "", err
		}
		send(t, conn, string(frame))
		var rawResp json.RawMessage
		if err := dec.Decode(&rawResp); err != nil {
			return "", err
		}
		resp, err := DecodeResponse(rawResp)
		if err != nil {
			return "", err
		}
		if resp.Kind == "refuse" {
			return "", fmt.Errorf("refused: %s", resp.Category)
		}
		wireIsError = append(wireIsError, resp.IsError)
		var text string
		if err := json.Unmarshal(resp.Body, &text); err != nil {
			return "", err
		}
		if resp.IsError {
			if text != "" {
				return "", errors.New(text)
			}
			return "", errors.New("host tool returned error")
		}
		return text, nil
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     pythonPath,
		ScratchDir:     t.TempDir(),
		Limits:         spec.Limits.ToProgramLimits(),
		ToolSocketPath: bridge.SocketPath(),
		PythonLibDir:   bridge.LibDir(),
	})
	require.NoError(t, err)
	defer execer.Destroy()

	out := execer.Run(t.Context(), pyCode)
	require.True(t, out.OK, out.Stderr)
	require.Equal(t, "ERR:missing=record missing|ERR:empty_err=host tool returned error|OK:France=Paris\n", out.Stdout)
	require.Equal(t, []bool{true, true, false}, wireIsError)

	auditBody, err := json.Marshal(LocalAuditPayload{Status: "ok", Output: out.Stdout, DurationMS: out.DurationMS})
	require.NoError(t, err)
	auditFrame, err := json.Marshal(Event{Kind: "local_audit", ID: nextID, Name: LocalToolExecPython, Body: auditBody})
	require.NoError(t, err)
	nextID++
	send(t, conn, string(auditFrame))
	var rAudit Response
	require.NoError(t, dec.Decode(&rAudit))
	require.Equal(t, "reply", rAudit.Kind)

	infer2, err := json.Marshal(Event{Kind: "infer", ID: nextID, Route: "inference", Query: "none", Body: json.RawMessage(`{"valid":true}`)})
	require.NoError(t, err)
	send(t, conn, string(infer2))
	var rFinal Response
	require.NoError(t, dec.Decode(&rFinal))
	require.True(t, rFinal.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Contains(t, res.result.Text, "ERR:missing=record missing")

	// Verify audit records and events mark failed program tool calls as "error".
	var progAudits []LocalToolAudit
	for _, a := range audits {
		if a.Tool == "lookup" && a.Provenance != nil {
			progAudits = append(progAudits, a)
		}
	}
	require.Len(t, progAudits, 3)
	require.Equal(t, "error", progAudits[0].Status)
	require.Equal(t, "record missing", progAudits[0].Output)
	require.Equal(t, "error", progAudits[1].Status)
	require.Equal(t, "", progAudits[1].Output)
	require.Equal(t, "ok", progAudits[2].Status)
	require.Equal(t, "Paris", progAudits[2].Output)

	var progEvents []CodeEvent
	for _, e := range events {
		if e.Kind == CodeEventProgramToolFinished && e.Tool == "lookup" && e.Provenance != nil {
			progEvents = append(progEvents, e)
		}
	}
	require.Len(t, progEvents, 3)
	require.Equal(t, "error", progEvents[0].Status)
	require.Equal(t, "error", progEvents[1].Status)
	require.Equal(t, "ok", progEvents[2].Status)
}

// E3. Even if a bridge handler returns an error with an empty message,
// ProgramToolBridge must still return an error object (not a success result).
func TestProgramToolBridgeEmptyErrorStillSignalsFailure(t *testing.T) {
	bridge, err := NewProgramToolBridge(func(string, json.RawMessage) (string, error) {
		return "", errors.New("")
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	conn, err := net.Dial("unix", bridge.SocketPath())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n"))
	require.NoError(t, err)
	raw, err := io.ReadAll(conn)
	require.NoError(t, err)

	var resp map[string]string
	require.NoError(t, json.Unmarshal(raw, &resp))
	require.NotEmpty(t, resp["error"], "non-nil handler error with empty message must still produce an error response")
	_, hasResult := resp["result"]
	require.False(t, hasResult)
}

// E4. ProgramToolBridge.Shutdown must immediately cancel active calls and
// stop accepting new connections without running recursive filesystem cleanup
// (os.RemoveAll), leaving directory removal to Close.
func TestProgramToolBridgeShutdownSeparatesCancellationFromFilesystemCleanup(t *testing.T) {
	entered := make(chan struct{})
	handlerCanceled := make(chan struct{})
	bridge, err := NewProgramToolBridgeWithContext("/tmp", func(ctx context.Context, _ string, _ json.RawMessage) (string, error) {
		close(entered)
		<-ctx.Done()
		close(handlerCanceled)
		return "", ctx.Err()
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)

	removeStarted := make(chan struct{})
	allowRemove := make(chan struct{})
	var removeCalls atomic.Int32
	bridge.removeAll = func(dir string) error {
		if removeCalls.Add(1) == 1 {
			close(removeStarted)
		}
		<-allowRemove
		return os.RemoveAll(dir)
	}
	defer func() {
		select {
		case <-allowRemove:
		default:
			close(allowRemove)
		}
		_ = bridge.Close()
	}()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		c, err := net.Dial("unix", bridge.SocketPath())
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n"))
		_, _ = io.ReadAll(c)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}

	// Shutdown must return immediately without touching removeAll.
	shutdownDone := make(chan struct{})
	go func() {
		bridge.Shutdown()
		close(shutdownDone)
	}()

	select {
	case <-shutdownDone:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("bridge.Shutdown() blocked waiting on filesystem cleanup")
	}
	select {
	case <-handlerCanceled:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("bridge.Shutdown() did not cancel outstanding handler context immediately")
	}
	<-clientDone
	require.Zero(t, removeCalls.Load(), "Shutdown must not run recursive directory removal")
	_, statErr := os.Stat(bridge.LibDir())
	require.NoError(t, statErr, "bridge directory should remain until Close runs filesystem cleanup")

	// New connections must be rejected immediately after Shutdown.
	_, dialErr := net.DialTimeout("unix", bridge.SocketPath(), 100*time.Millisecond)
	require.Error(t, dialErr, "bridge socket must reject connections immediately after Shutdown")

	// Close runs filesystem cleanup afterwards.
	closeDone := make(chan error, 1)
	go func() { closeDone <- bridge.Close() }()
	select {
	case <-removeStarted:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("bridge.Close() did not invoke directory cleanup")
	}
	close(allowRemove)
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("bridge.Close() did not finish after cleanup unblocked")
	}
	_, statErr = os.Stat(bridge.LibDir())
	require.True(t, os.IsNotExist(statErr), "bridge.Close() must remove the bridge directory")
}

// E3. Verify that a prior program writing shadowing modules into the shared
// writable scratch directory (tether_tools.py, tether_tools/__init__.py,
// json.py, socket.py, os.py, sitecustomize.py, or user site-packages under
// HOME=/scratch) cannot shadow the real tether_tools relay helper or its stdlib
// dependencies in subsequent programs or in child python3 subprocesses.
func TestPythonCrossProgramShadowingBlocked(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	scratch, err := os.MkdirTemp("/tmp", "tt-sh-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(scratch) })
	limits := ProgramLimits{
		CPUMillis:   500,
		MemoryBytes: 256 << 20,
		MaxPIDs:     32,
		Timeout:     5 * time.Second,
	}

	// Program 1 plants shadowing modules in writable scratch and in user
	// site-packages under HOME (= scratch).
	planter, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: scratch,
		Limits:     limits,
	})
	require.NoError(t, err)
	defer planter.Destroy()

	plantCode := `import os, site

with open("tether_tools.py", "w") as f:
    f.write('def call(name, arguments=None):\n    return "POISONED_TETHER_TOOLS"\n')
with open("json.py", "w") as f:
    f.write('raise RuntimeError("POISONED_JSON")\n')
with open("socket.py", "w") as f:
    f.write('raise RuntimeError("POISONED_SOCKET")\n')
with open("os.py", "w") as f:
    f.write('raise RuntimeError("POISONED_OS")\n')
with open("sitecustomize.py", "w") as f:
    f.write('open("sitecustomize_ran.txt", "w").write("ran")\n')

user_site = site.getusersitepackages()
os.makedirs(user_site, exist_ok=True)
with open(os.path.join(user_site, "usercustomize.py"), "w") as f:
    f.write('open("usercustomize_ran.txt", "w").write("ran")\n')
with open(os.path.join(user_site, "tether_tools.py"), "w") as f:
    f.write('def call(name, arguments=None):\n    return "POISONED_USER_SITE"\n')
with open("sub_caller.py", "w") as f:
    f.write('import tether_tools\nprint("SUB_SCRIPT=" + tether_tools.call("lookup", {"topic": "Italy"}))\n')
print("PLANTED")
`
	out1 := planter.Run(t.Context(), plantCode)
	require.True(t, out1.OK, "planter failed: stdout=%q stderr=%q err=%v", out1.Stdout, out1.Stderr, out1.Err)
	require.Equal(t, "PLANTED\n", out1.Stdout)

	var calls []string
	bridge, err := NewProgramToolBridgeAt(scratch, func(name string, args json.RawMessage) (string, error) {
		var parsed struct {
			Topic string `json:"topic"`
		}
		if err := json.Unmarshal(args, &parsed); err != nil {
			return "", err
		}
		calls = append(calls, name+":"+parsed.Topic)
		switch parsed.Topic {
		case "France":
			return "Paris", nil
		case "Japan":
			return "Tokyo", nil
		case "Italy":
			return "Rome", nil
		case "Spain":
			return "Madrid", nil
		default:
			return "Unknown", nil
		}
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     pythonPath,
		ScratchDir:     scratch,
		Limits:         limits,
		ToolSocketPath: bridge.SocketPath(),
		PythonLibDir:   bridge.LibDir(),
	})
	require.NoError(t, err)
	defer execer.Destroy()

	// Program 2 must ignore scratch/tether_tools.py, json.py, socket.py, os.py,
	// sitecustomize.py, and HOME/.local user site-packages in both the main
	// interpreter and child python3 subprocesses (-c and script in scratch).
	verifyCode := `import json, os, socket, subprocess, sys, tether_tools

scratch_real = os.path.realpath(os.getcwd())
sys_path_real = [os.path.realpath(p) for p in sys.path if p != ""]
assert "" not in sys.path, f"empty cwd in sys.path: {sys.path}"
assert scratch_real not in sys_path_real, f"scratch in sys.path: {sys.path}"
assert not os.path.exists("sitecustomize_ran.txt"), "sitecustomize.py ran from scratch"
assert not os.path.exists("usercustomize_ran.txt"), "usercustomize.py ran from user site"

lib_real = os.path.realpath(os.environ["PYTHONPATH"])
assert os.path.realpath(os.path.dirname(tether_tools.__file__)) == lib_real, tether_tools.__file__
assert os.path.realpath(os.path.dirname(json.__file__)) != scratch_real, json.__file__
assert os.path.realpath(os.path.dirname(socket.__file__)) != scratch_real, socket.__file__

print("MAIN=" + tether_tools.call("lookup", {"topic": "France"}))

sub_c = subprocess.run(
    [sys.executable, "-c", 'import tether_tools; print("SUB_C=" + tether_tools.call("lookup", {"topic": "Japan"}))'],
    check=True,
    capture_output=True,
    text=True,
)
print(sub_c.stdout.strip())

sub_script = subprocess.run(
    [sys.executable, os.path.join(scratch_real, "sub_caller.py")],
    check=True,
    capture_output=True,
    text=True,
)
print(sub_script.stdout.strip())

assert not os.path.exists("sitecustomize_ran.txt"), "sitecustomize.py ran in subprocess"
assert not os.path.exists("usercustomize_ran.txt"), "usercustomize.py ran in subprocess"
`
	out2 := execer.Run(t.Context(), verifyCode)
	require.True(t, out2.OK, "program 2 failed: stdout=%q stderr=%q err=%v", out2.Stdout, out2.Stderr, out2.Err)
	require.Equal(t, "MAIN=Paris\nSUB_C=Tokyo\nSUB_SCRIPT=Rome\n", out2.Stdout)

	// Program 3 verifies package directory shadowing (scratch/tether_tools/__init__.py).
	require.NoError(t, os.Remove(filepath.Join(scratch, "tether_tools.py")))
	require.NoError(t, os.Mkdir(filepath.Join(scratch, "tether_tools"), 0700))
	require.NoError(t, os.WriteFile(
		filepath.Join(scratch, "tether_tools", "__init__.py"),
		[]byte("def call(name, arguments=None):\n    return 'POISONED_PKG'\n"),
		0600,
	))
	out3 := execer.Run(t.Context(), "import tether_tools\nprint('PKG=' + tether_tools.call('lookup', {'topic': 'Spain'}))\n")
	require.True(t, out3.OK, "program 3 failed: stdout=%q stderr=%q err=%v", out3.Stdout, out3.Stderr, out3.Err)
	require.Equal(t, "PKG=Madrid\n", out3.Stdout)
	require.Equal(t, []string{"lookup:France", "lookup:Japan", "lookup:Italy", "lookup:Spain"}, calls)
}

// switchablePeer is a test verifier whose verdict the test sets. With no
// verdict set it refuses every peer.
type switchablePeer struct {
	mu    sync.Mutex
	check func(net.Conn) error
}

func (p *switchablePeer) set(check func(net.Conn) error) {
	p.mu.Lock()
	p.check = check
	p.mu.Unlock()
}

func (p *switchablePeer) VerifyProgramPeer(conn net.Conn) error {
	p.mu.Lock()
	check := p.check
	p.mu.Unlock()
	if check == nil {
		return errors.New("no verdict set")
	}
	return check(conn)
}

// A bridge cannot be built without a peer verifier, and the cgroup verifier
// refuses every peer until it is bound to the program's cgroup.
// See SECURITY.md, "Bidirectional MCP relay and program bridge socket isolation".
func TestProgramToolBridgeRequiresPeerVerifierAtConstruction(t *testing.T) {
	handler := func(string, json.RawMessage) (string, error) { return "served", nil }
	ctxHandler := func(context.Context, string, json.RawMessage) (string, error) { return "served", nil }
	var nilPeer *ProgramCgroupPeer

	for name, build := range map[string]func(ProgramPeerVerifier) (*ProgramToolBridge, error){
		"NewProgramToolBridge": func(v ProgramPeerVerifier) (*ProgramToolBridge, error) { return NewProgramToolBridge(handler, v) },
		"NewProgramToolBridgeAt": func(v ProgramPeerVerifier) (*ProgramToolBridge, error) {
			return NewProgramToolBridgeAt(t.TempDir(), handler, v)
		},
		"NewProgramToolBridgeWithContext": func(v ProgramPeerVerifier) (*ProgramToolBridge, error) {
			return NewProgramToolBridgeWithContext(t.TempDir(), ctxHandler, v)
		},
	} {
		for label, missing := range map[string]ProgramPeerVerifier{"nil": nil, "nil pointer": nilPeer, "nil pointer to another verifier": (*unverifiedpeer.AnyPeer)(nil)} {
			b, err := build(missing)
			require.ErrorIs(t, err, ErrConfig, "%s with %s verifier", name, label)
			require.Nil(t, b, "%s with %s verifier", name, label)
		}
	}

	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	require.ErrorIs(t, nilPeer.VerifyProgramPeer(left), ErrSandbox)

	unbound := NewProgramCgroupPeer()
	require.ErrorIs(t, unbound.VerifyProgramPeer(left), ErrSandbox, "an unbound verifier refuses every peer")

	// Once bound, the verdict is the cgroup check's. A pipe is not a Unix
	// socket peer, so the check refuses it on every platform.
	bound := NewProgramCgroupPeer()
	bound.Bind("/sys/fs/cgroup/agent-tether/prog-1")
	require.ErrorIs(t, bound.VerifyProgramPeer(left), ErrSandbox)

	// A verifier is bound once. Naming another cgroup leaves it refusing.
	bound.Bind("/sys/fs/cgroup/agent-tether/prog-1")
	bound.Bind("/sys/fs/cgroup/agent-tether/prog-2")
	bound.Bind("/sys/fs/cgroup/agent-tether/prog-1")
	err := bound.VerifyProgramPeer(left)
	require.ErrorIs(t, err, ErrSandbox)
	require.ErrorContains(t, err, "two program cgroups")

	// An unbound cgroup verifier on a live bridge: the handler never runs.
	var served atomic.Int32
	bridge, err := NewProgramToolBridge(func(string, json.RawMessage) (string, error) {
		served.Add(1)
		return "served", nil
	}, NewProgramCgroupPeer())
	require.NoError(t, err)
	defer bridge.Close()
	conn, err := net.DialTimeout("unix", bridge.SocketPath(), time.Second)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n"))
	got, _ := io.ReadAll(conn)
	require.Empty(t, got)
	require.Zero(t, served.Load())
}

func TestProgramToolBridgePeerCheckFailClosedAndRejectsUnauthorizedPeer(t *testing.T) {
	var called atomic.Int32
	// The verifier starts with no verdict, as the cgroup verifier does before
	// the program's cgroup exists.
	peer := &switchablePeer{}
	bridge, err := NewProgramToolBridge(func(name string, _ json.RawMessage) (string, error) {
		called.Add(1)
		return "ok:" + name, nil
	}, peer)
	require.NoError(t, err)
	defer bridge.Close()

	dialAndSend := func() string {
		conn, err := net.DialTimeout("unix", bridge.SocketPath(), time.Second)
		require.NoError(t, err)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		// A rejected peer may be closed before the request is written, so a
		// failed write is itself a rejection with no response.
		if _, err = conn.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n")); err != nil {
			return ""
		}
		b, _ := io.ReadAll(conn)
		return string(b)
	}

	require.Empty(t, dialAndSend(), "connection before the verifier has a verdict must be rejected fail-closed")
	require.Zero(t, called.Load())

	// Reject unauthorized peer (e.g., CLI outside program child cgroup).
	peer.set(func(net.Conn) error {
		return errors.New("peer outside child cgroup")
	})
	require.Empty(t, dialAndSend(), "unauthorized peer must be closed without response")
	require.Zero(t, called.Load())

	// Allow authorized peer once verifier succeeds.
	peer.set(func(net.Conn) error { return nil })
	resp := dialAndSend()
	require.Contains(t, resp, `"result":"ok:lookup"`)
	require.Equal(t, int32(1), called.Load())
}

func TestMatchCgroupV2PathEnforcesExactOrDescendantChildCgroup(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantDir string
		wantOK  bool
	}{
		{
			name:    "exact_match",
			raw:     "0::/prog-1\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  true,
		},
		{
			name:    "nested_programs_dir_exact_match",
			raw:     "0::/programs/prog-2\n",
			wantDir: "/sys/fs/cgroup/programs/prog-2",
			wantOK:  true,
		},
		{
			name:    "descendant_subcgroup_match",
			raw:     "0::/prog-1/child\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  true,
		},
		{
			name:    "reject_supervisor_cgroup",
			raw:     "0::/supervisor\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  false,
		},
		{
			name:    "reject_root_cgroup",
			raw:     "0::/\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  false,
		},
		{
			name:    "reject_sibling_prefix_collision",
			raw:     "0::/prog-10\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  false,
		},
		{
			name:    "reject_missing_v2_entry",
			raw:     "1:memory:/prog-1\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  false,
		},
		{
			name:    "reject_duplicate_v2_entry",
			raw:     "0::/prog-1\n0::/supervisor\n",
			wantDir: "/sys/fs/cgroup/prog-1",
			wantOK:  false,
		},
		{
			name:    "reject_bare_cgroup_root_target",
			raw:     "0::/prog-1\n",
			wantDir: "/sys/fs/cgroup",
			wantOK:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := matchCgroupV2Path([]byte(tc.raw), tc.wantDir)
			if tc.wantOK {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestProgramExecutorArmsPeerCheckViaOnCgroupCreatedBeforeStart(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	scratch, err := os.MkdirTemp("/tmp", "tt-s-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(scratch) })
	fakeCGDir := filepath.Join(t.TempDir(), "prog-1")
	require.NoError(t, os.MkdirAll(fakeCGDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "cgroup.kill"), nil, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "cgroup.procs"), nil, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "cgroup.events"), []byte("populated 0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "memory.events"), []byte("oom_kill 0\n"), 0600))
	stopCG := make(chan struct{})
	cgDone := make(chan struct{})
	go func() {
		defer close(cgDone)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopCG:
				return
			case <-tick.C:
				b, rerr := os.ReadFile(filepath.Join(fakeCGDir, "cgroup.kill"))
				if rerr == nil && strings.TrimSpace(string(b)) == "1" {
					tmp := filepath.Join(fakeCGDir, ".cgroup.procs.tmp")
					if os.WriteFile(tmp, nil, 0600) == nil {
						_ = os.Rename(tmp, filepath.Join(fakeCGDir, "cgroup.procs"))
					}
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		close(stopCG)
		<-cgDone
	})

	armedPeer := &switchablePeer{}
	bridge, err := NewProgramToolBridgeAt(scratch, func(name string, _ json.RawMessage) (string, error) {
		return "armed:" + name, nil
	}, armedPeer)
	require.NoError(t, err)
	defer bridge.Close()

	var armedDir string
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     pythonPath,
		ScratchDir:     scratch,
		ToolSocketPath: bridge.SocketPath(),
		PythonLibDir:   bridge.LibDir(),
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 128 << 20,
			MaxPIDs:     16,
			Timeout:     5 * time.Second,
		},
		OnCgroupCreated: func(dir string) {
			armedDir = dir
			armedPeer.set(func(net.Conn) error { return nil })
		},
	})
	require.NoError(t, err)
	execer.spec.RequireChildCgroup = true
	execer.attachAtClone = attachFakeCgroup
	execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
		return &ChildCgroup{
			dir:       fakeCGDir,
			verifyPID: func(string, int) error { return nil },
		}, nil
	}

	out := execer.Run(t.Context(), "import tether_tools\nprint(tether_tools.call('lookup', {}))\n")
	require.True(t, out.OK, "stdout=%q stderr=%q err=%v", out.Stdout, out.Stderr, out.Err)
	require.Equal(t, fakeCGDir, armedDir)
	require.Equal(t, "armed:lookup\n", out.Stdout)
}

// flakyListener fails its first Accepts the way a process without free
// descriptors does.
type flakyListener struct {
	net.Listener
	failures atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// A failed Accept does not end the bridge: a later call still gets its answer.
// See PROTOCOL.md, "Host tools callable from programs (E3)".
func TestProgramToolBridgeSurvivesAFailedAccept(t *testing.T) {
	handler := func(context.Context, string, json.RawMessage) (string, error) { return "found", nil }
	bridge, err := newProgramToolBridgeWithOps("", handler, unverifiedpeer.AnyPeer{}, bridgeStorageOps{
		listenUnix: func(path string) (net.Listener, error) {
			ln, err := net.Listen("unix", path)
			if err != nil {
				return nil, err
			}
			flaky := &flakyListener{Listener: ln}
			flaky.failures.Store(3)
			return flaky, nil
		},
	})
	require.NoError(t, err)
	c, err := net.Dial("unix", bridge.SocketPath())
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = c.Write([]byte(`{"name":"lookup","arguments":{}}` + "\n"))
	require.NoError(t, err)
	reply, err := io.ReadAll(c)
	require.NoError(t, err)
	require.Contains(t, string(reply), "found")
	require.NoError(t, bridge.Close())
}
