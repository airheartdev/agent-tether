package agenttether

import (
	"bytes"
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
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// E5. A real Python program printing far more than MaxFrame (e.g. 512 KiB)
// streams bounded local_output frames (each <= MaxFrame), caps model-facing
// output to MaxModelBytes, and delivers the complete full log to the host
// audit hook and OutputSink.
func TestBoundedModelOutputAndFullAuditLog(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	in := Input{
		Instructions: "Run noisy python.",
		Parts:        []string{"Print a lot"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
		},
	}

	const totalLines = 16000 // ~512 KiB (> 2 * MaxFrame)
	pyCode := "for i in range(16000):\n    print(f'line-{i:05d}-0123456789abcdef012345')\n"
	pyArgs, err := json.Marshal(map[string]string{"code": pyCode})
	require.NoError(t, err)

	var audits []LocalToolAudit
	var streamedStdout bytes.Buffer
	var maxModelSeen string

	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Output: OutputConfig{
			MaxModelBytes: 1024,
			MaxAuditBytes: 4 << 20,
			OutputSink: func(ch OutputChunk) {
				if ch.Stream == "stdout" {
					streamedStdout.WriteString(ch.Data)
				}
			},
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
	}

	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{
				ID:        "c_big",
				Name:      LocalToolExecPython,
				Arguments: pyArgs,
			}}, CallbackError{}
		}
		maxModelSeen = c.History[0].Result.Text
		return Answer{Text: "finished"}, CallbackError{}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	startFrame, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: LocalToolExecPython, Body: pyArgs})
	send(t, conn, string(startFrame))
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))
	require.EqualValues(t, 4<<20, spec.MaxAuditBytes)

	// Run real Python program streaming through OutputChunkWriter -> local_output frames.
	var emitMu sync.Mutex
	seq := 0
	var maxWireFrame int
	emitChunk := func(stream, encoding, data string) error {
		emitMu.Lock()
		defer emitMu.Unlock()
		seq++
		raw, err := encodeFrame(Event{
			Kind:     "local_output",
			ID:       2,
			Seq:      seq,
			Stream:   stream,
			Encoding: encoding,
			Data:     data,
		})
		if err != nil {
			return err
		}
		if len(raw) > maxWireFrame {
			maxWireFrame = len(raw)
		}
		send(t, conn, string(raw))
		return nil
	}

	stdoutW := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 4<<20, emitChunk)
	stderrW := NewOutputChunkWriter("stderr", DefaultOutputChunkBytes, 4<<20, emitChunk)

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: t.TempDir(),
		Limits:     spec.Limits.ToProgramLimits(),
	})
	require.NoError(t, err)
	defer execer.Destroy()

	out := execer.RunWithStreams(t.Context(), pyCode, stdoutW, stderrW)
	require.NoError(t, stdoutW.Flush())
	require.NoError(t, stderrW.Flush())
	require.True(t, out.OK, out.Message)

	// Verify we actually exceeded MaxFrame in total output, while every single wire frame stayed <= MaxFrame.
	require.Greater(t, stdoutW.TotalBytes(), int64(MaxFrame))
	require.LessOrEqual(t, maxWireFrame, MaxFrame)
	require.Greater(t, seq, 2)

	auditBody, _ := json.Marshal(LocalAuditPayload{
		Status:     "ok",
		DurationMS: out.DurationMS,
		TotalBytes: stdoutW.TotalBytes() + stderrW.TotalBytes(),
	})
	auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
	send(t, conn, string(auditFrame))
	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)

	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.True(t, r4.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "finished", res.result.Text)

	// Model output must be capped strictly within MaxModelBytes (including truncation notice).
	require.LessOrEqual(t, len(maxModelSeen), 1024)
	require.Contains(t, maxModelSeen, "truncated")
	require.Contains(t, maxModelSeen, "line-00000-")
	require.NotContains(t, maxModelSeen, "line-15999-")

	// Full log (all 16,000 lines, > 512 KiB) must be intact in BOTH the audit hook and OutputSink.
	require.Equal(t, totalLines, strings.Count(streamedStdout.String(), "\n"))
	require.Contains(t, streamedStdout.String(), "line-00000-")
	require.Contains(t, streamedStdout.String(), "line-15999-")

	require.Len(t, audits, 1)
	require.True(t, audits[0].Truncated)
	require.Equal(t, stdoutW.TotalBytes(), audits[0].TotalBytes)
	require.LessOrEqual(t, audits[0].ReturnedBytes, 1024)
	require.Equal(t, streamedStdout.String(), audits[0].Stdout)
}

// E5. Out-of-order seq or unsolicited local_output outside localPending is rejected with ErrFrame.
func TestLocalOutputFramingErrors(t *testing.T) {
	t.Run("outside_local_pending", func(t *testing.T) {
		cm := &CodeMode{LocalTools: []string{LocalToolExecPython}}
		conn, dec, done := codeSession(t, sample(), []string{LocalToolExecPython}, cm, finalModel, noTool, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"local_output","id":2,"seq":1,"stream":"stdout","data":"hi"}`)
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})

	t.Run("seq_gap", func(t *testing.T) {
		in := Input{
			Instructions: "Run.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     2,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		cm := &CodeMode{LocalTools: []string{LocalToolExecPython}}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		// Jump straight to seq=2 (missing seq=1).
		send(t, conn, `{"kind":"local_output","id":2,"seq":2,"stream":"stdout","data":"gap"}`)
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})
}

// E5. OutputChunkWriter caps runaway gigabyte streams without buffering or exceeding MaxFrame.
func TestOutputChunkWriterStopsAtBudgetWithoutOOM(t *testing.T) {
	var chunks int
	var maxFrameLen int
	w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 128<<10, func(stream, encoding, data string) error {
		chunks++
		raw, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: chunks, Stream: stream, Encoding: encoding, Data: data})
		require.NoError(t, err)
		if len(raw) > maxFrameLen {
			maxFrameLen = len(raw)
		}
		return nil
	})
	block := bytes.Repeat([]byte("A"), 64<<10)
	// Write 10 MiB (simulating runaway output well past the 128 KiB cap).
	var gotErr error
	for i := 0; i < 160; i++ {
		if _, err := w.Write(block); err != nil {
			gotErr = err
			break
		}
	}
	require.ErrorIs(t, gotErr, ErrSize)
	require.True(t, w.LimitExceeded())
	require.LessOrEqual(t, maxFrameLen, MaxFrame)
	require.LessOrEqual(t, w.TotalBytes(), int64(128<<10))
}

// E3/E5. Correlated local_output arriving while a nested host tool callback is in
// flight must be accepted in order, while uncorrelated output still fails with ErrFrame.
func TestLocalOutputAcceptedDuringNestedHostToolDispatch(t *testing.T) {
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

	entered := make(chan struct{})
	release := make(chan struct{})
	var streamed strings.Builder
	var audits []LocalToolAudit

	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  time.Second,
		},
		Output: OutputConfig{
			OutputSink: func(ch OutputChunk) {
				streamed.WriteString(ch.Data)
			},
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
	}

	var firstResultText string
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		firstResultText = c.History[0].Result.Text
		return Answer{Text: "done"}, CallbackError{}
	}
	tool := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
		close(entered)
		select {
		case <-release:
			return ToolResult{Text: "Paris"}, CallbackError{}
		case <-ctx.Done():
			return ToolResult{}, CallbackError{Interrupted: true}
		}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)
	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))

	// Output chunk before nested tool call.
	send(t, conn, `{"kind":"local_output","id":2,"seq":1,"stream":"stdout","data":"before-"}`)

	// Start nested program tool call.
	progCall, _ := json.Marshal(Event{
		Kind:       "tool",
		ID:         3,
		Name:       "lookup",
		Body:       json.RawMessage(`{}`),
		Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
	})
	send(t, conn, string(progCall))
	<-entered

	// Output chunk arriving WHILE Host.Tool is still executing (state=dispatching, returnToLocal=true).
	send(t, conn, `{"kind":"local_output","id":2,"seq":2,"stream":"stdout","data":"during-"}`)
	time.Sleep(25 * time.Millisecond)
	close(release)

	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)
	require.Equal(t, 3, r3.ID)

	// Output chunk after nested tool call returns, then local_audit.
	send(t, conn, `{"kind":"local_output","id":2,"seq":3,"stream":"stdout","data":"after"}`)
	auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", DurationMS: 5})
	auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
	send(t, conn, string(auditFrame))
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
	require.Equal(t, "done", res.result.Text)
	require.Equal(t, "before-during-after", firstResultText)
	require.Equal(t, "before-during-after", streamed.String())
}

// E3/E4/E6. Program termination (local_audit) arriving while a nested host tool
// callback is still in flight cancels the callback, invalidates the grant, and
// completes the local tool cleanly so the model can recover.
func TestLocalAuditDuringNestedHostToolDispatch(t *testing.T) {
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

	entered := make(chan struct{})
	cancelled := make(chan struct{})
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Grant: &ProgramGrant{
			Tools:    map[string]json.RawMessage{"lookup": nil},
			MaxCalls: 2,
			Timeout:  time.Second,
		},
	}

	var firstResult ToolResult
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		firstResult = c.History[0].Result
		return Answer{Text: "recovered-after-cancel"}, CallbackError{}
	}
	tool := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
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

	// Start nested program tool call that blocks indefinitely.
	progCall, _ := json.Marshal(Event{
		Kind:       "tool",
		ID:         3,
		Name:       "lookup",
		Body:       json.RawMessage(`{}`),
		Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
	})
	send(t, conn, string(progCall))
	<-entered

	// Program times out while lookup is still in flight; runner reports local_audit immediately.
	auditBody, _ := json.Marshal(LocalAuditPayload{
		Status:      "error",
		FailureKind: string(ProgramFailureTimeout),
		Error:       "program exceeded timeout",
		DurationMS:  50,
	})
	auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
	send(t, conn, string(auditFrame))

	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("nested host tool callback was not cancelled when program terminated")
	}

	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.Equal(t, "reply", r4.Kind)
	require.Equal(t, 4, r4.ID)
	require.True(t, r4.IsError)

	send(t, conn, `{"kind":"infer","id":5,"route":"inference","query":"none","body":{"valid":true}}`)
	var r5 Response
	require.NoError(t, dec.Decode(&r5))
	require.True(t, r5.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "recovered-after-cancel", res.result.Text)
	require.True(t, firstResult.IsError)
	pe, ok := ParseProgramToolError(firstResult)
	require.True(t, ok)
	require.Equal(t, ProgramFailureTimeout, pe.Reason)

	t.Run("uncorrelated_output_during_dispatch_rejected", func(t *testing.T) {
		entered2 := make(chan struct{})
		tool2 := func(ctx context.Context, _ Call) (ToolResult, CallbackError) {
			close(entered2)
			<-ctx.Done()
			return ToolResult{}, CallbackError{Interrupted: true}
		}
		conn2, dec2, done2 := codeSession(t, in, []string{LocalToolExecPython}, cm, model, tool2, &grant{})
		send(t, conn2, inferFrame)
		var rr1 Response
		require.NoError(t, dec2.Decode(&rr1))
		send(t, conn2, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var rr2 Response
		require.NoError(t, dec2.Decode(&rr2))
		var sp LocalExecSpec
		require.NoError(t, StrictDecode(rr2.Body, &sp))
		pc, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: sp.ProgramID},
		})
		send(t, conn2, string(pc))
		<-entered2
		// Wrong request ID (99 instead of 2) must fail with ErrFrame.
		send(t, conn2, `{"kind":"local_output","id":99,"seq":1,"stream":"stdout","data":"bad"}`)
		r := <-done2
		require.ErrorIs(t, r.err, ErrFrame)
	})
}

// E5/E6. Complete model results (including truncation notices, structured error
// JSON overhead, and outer JSON string escaping) must stay strictly within both
// MaxModelBytes and MaxFrame (including MCP relay margin) before committing history.
func TestCompleteModelResultBudgetIncludesNoticeAndEscaping(t *testing.T) {
	runCase := func(t *testing.T, maxModel int, chunks []Event, payload LocalAuditPayload) (ToolResult, Response) {
		t.Helper()
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var seen ToolResult
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: maxModel,
				MaxAuditBytes: 4 << 20,
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			seen = c.History[0].Result
			return Answer{Text: "ok"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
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
		_ = readReply()
		for _, ch := range chunks {
			raw, err := encodeFrame(ch)
			require.NoError(t, err)
			send(t, conn, string(raw))
		}
		auditBody, err := json.Marshal(payload)
		require.NoError(t, err)
		auditFrame, err := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		require.NoError(t, err)
		send(t, conn, string(auditFrame))
		r3 := readReply()
		require.Equal(t, "reply", r3.Kind)
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		r4 := readReply()
		require.True(t, r4.Final)
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)
		return seen, r3
	}

	t.Run("streamed_truncation_notice_within_MaxModelBytes", func(t *testing.T) {
		seen, _ := runCase(t, 256, []Event{
			{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: strings.Repeat("A", 2048)},
		}, LocalAuditPayload{Status: "ok", DurationMS: 1})
		require.LessOrEqual(t, len(seen.Text), 256)
		require.Contains(t, seen.Text, "truncated")
	})

	t.Run("inline_truncation_notice_within_MaxModelBytes", func(t *testing.T) {
		seen, _ := runCase(t, 256, nil, LocalAuditPayload{
			Status:     "ok",
			Output:     strings.Repeat("B", 2048),
			DurationMS: 1,
		})
		require.LessOrEqual(t, len(seen.Text), 256)
		require.Contains(t, seen.Text, "truncated")
	})

	t.Run("heavy_json_escaping_fits_MaxFrame", func(t *testing.T) {
		// Control characters (\x00) expand 6x in JSON (\u0000); 60 KiB raw becomes
		// 360 KiB JSON-encoded and blows past MaxFrame without encoded budgeting.
		var chunks []Event
		for i := 1; i <= 3; i++ {
			chunks = append(chunks, Event{Kind: "local_output", ID: 2, Seq: i, Stream: "stdout", Data: strings.Repeat("\x00", 20<<10)})
		}
		seen, reply := runCase(t, MaxAllowedModelOutput, chunks, LocalAuditPayload{Status: "ok", DurationMS: 1})
		require.LessOrEqual(t, len(seen.Text), MaxAllowedModelOutput)
		raw, err := encodeFrame(reply)
		require.NoError(t, err)
		require.LessOrEqual(t, len(raw), MaxFrame)
		require.LessOrEqual(t, len(reply.Body)+256, MaxFrame)
	})

	t.Run("structured_error_respects_MaxModelBytes", func(t *testing.T) {
		seen, reply := runCase(t, 256, []Event{
			{Kind: "local_output", ID: 2, Seq: 1, Stream: "stderr", Data: strings.Repeat(`"err"`, 500)},
		}, LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureExit),
			Error:       strings.Repeat("failure detail ", 40),
			DurationMS:  7,
		})
		require.True(t, seen.IsError)
		require.LessOrEqual(t, len(seen.Text), 256)
		pe, ok := ParseProgramToolError(seen)
		require.True(t, ok)
		require.True(t, pe.Truncated)
		raw, err := encodeFrame(reply)
		require.NoError(t, err)
		require.LessOrEqual(t, len(raw), MaxFrame)
	})

	t.Run("structured_error_heavy_escaping_fits_MaxFrame", func(t *testing.T) {
		var chunks []Event
		for i := 1; i <= 3; i++ {
			chunks = append(chunks, Event{Kind: "local_output", ID: 2, Seq: i, Stream: "stderr", Data: strings.Repeat("\x00", 20<<10)})
		}
		seen, reply := runCase(t, MaxAllowedModelOutput, chunks, LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureExit),
			Error:       "escaped failure",
			DurationMS:  9,
		})
		require.True(t, seen.IsError)
		_, ok := ParseProgramToolError(seen)
		require.True(t, ok)
		raw, err := encodeFrame(reply)
		require.NoError(t, err)
		require.LessOrEqual(t, len(raw), MaxFrame)
		require.LessOrEqual(t, len(reply.Body)+256, MaxFrame)
	})
}

// E5. Audit config enforces hard ceilings on MaxAuditBytes and host in-memory retention,
// and requires OutputSink whenever MaxAuditBytes exceeds in-memory retention so E5 never
// silently loses log content.
func TestOutputConfigAuditCeilings(t *testing.T) {
	// Default config without OutputSink retains 100% of the accepted budget in memory.
	defCfg, err := (OutputConfig{}).normalizeAndValidate()
	require.NoError(t, err)
	require.EqualValues(t, DefaultMaxAuditMemoryBytes, defCfg.MaxAuditMemoryBytes)
	require.EqualValues(t, defCfg.MaxAuditMemoryBytes, defCfg.MaxAuditBytes)

	// Explicit MaxAuditBytes within MaxAllowedAuditMemory without OutputSink expands
	// MaxAuditMemoryBytes to retain the entire accepted budget.
	fullMemCfg, err := (OutputConfig{MaxAuditBytes: MaxAllowedAuditMemory}).normalizeAndValidate()
	require.NoError(t, err)
	require.EqualValues(t, MaxAllowedAuditMemory, fullMemCfg.MaxAuditBytes)
	require.Equal(t, MaxAllowedAuditMemory, fullMemCfg.MaxAuditMemoryBytes)

	// Explicit MaxAuditMemoryBytes without MaxAuditBytes or OutputSink matches MaxAuditBytes
	// to the retention limit so nothing accepted can be silently dropped.
	matchedCfg, err := (OutputConfig{MaxModelBytes: MinAllowedModelOutput, MaxAuditMemoryBytes: 4096}).normalizeAndValidate()
	require.NoError(t, err)
	require.EqualValues(t, 4096, matchedCfg.MaxAuditBytes)
	require.Equal(t, 4096, matchedCfg.MaxAuditMemoryBytes)

	// Accepting more than MaxAllowedAuditMemory (e.g. 16 MiB) without OutputSink must fail.
	_, err = (OutputConfig{MaxAuditBytes: 16 << 20}).normalizeAndValidate()
	require.ErrorIs(t, err, ErrConfig)

	_, err = (OutputConfig{MaxAuditBytes: MaxAllowedAuditOutput + 1}).normalizeAndValidate()
	require.ErrorIs(t, err, ErrConfig)

	// Accepting more than explicit MaxAuditMemoryBytes without OutputSink must fail.
	_, err = (OutputConfig{
		MaxModelBytes:       MinAllowedModelOutput,
		MaxAuditBytes:       4096,
		MaxAuditMemoryBytes: 512,
	}).normalizeAndValidate()
	require.ErrorIs(t, err, ErrConfig)

	// MaxAuditMemoryBytes below MaxModelBytes without OutputSink must fail.
	_, err = (OutputConfig{
		MaxModelBytes:       1024,
		MaxAuditMemoryBytes: 512,
	}).normalizeAndValidate()
	require.ErrorIs(t, err, ErrConfig)

	_, err = (OutputConfig{MaxAuditMemoryBytes: MaxAllowedAuditMemory + 1}).normalizeAndValidate()
	require.ErrorIs(t, err, ErrConfig)

	_, err = (OutputConfig{MaxAuditMemoryBytes: -1}).normalizeAndValidate()
	require.ErrorIs(t, err, ErrConfig)
}

// E5. Host audit streaming caps in-memory retention while streaming full logs to
// OutputSink and explicitly accounting for dropped/unretained bytes.
func TestAuditBoundedMemoryAndDroppedBytesAccounting(t *testing.T) {
	t.Run("bounded_host_memory_with_sink", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var sinkBytes int
		var audits []LocalToolAudit
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes:       MinAllowedModelOutput,
				MaxAuditBytes:       1 << 20,
				MaxAuditMemoryBytes: 512,
				OutputSink: func(ch OutputChunk) {
					sinkBytes += len(ch.Data)
				},
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: strings.Repeat("Z", 4096)})
		send(t, conn, string(chunk))

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 4096, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)

		require.Equal(t, 4096, sinkBytes)
		require.Len(t, audits, 1)
		require.LessOrEqual(t, len(audits[0].Stdout), 512)
		require.True(t, audits[0].AuditTruncated)
		require.EqualValues(t, 4096, audits[0].TotalBytes)
		require.EqualValues(t, 0, audits[0].DroppedBytes)
	})

	t.Run("without_sink_retains_full_accepted_budget_and_reports_runner_overflow", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}

		// Under-retained config without OutputSink must be rejected before launch.
		badCM := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes:       256,
				MaxAuditBytes:       4096,
				MaxAuditMemoryBytes: 512,
			},
		}
		_, err := newCodeModeState(badCM, []string{LocalToolExecPython}, in.Tools, time.Minute)
		require.ErrorIs(t, err, ErrConfig)

		var audits []LocalToolAudit
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 4096,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		var firstResult ToolResult
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			firstResult = c.History[0].Result
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: strings.Repeat("Q", 2048)})
		send(t, conn, string(chunk))

		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:       "error",
			FailureKind:  string(ProgramFailureLimit),
			Error:        "program output exceeded audit limit",
			TotalBytes:   12048,
			DroppedBytes: 10000,
			DurationMS:   4,
		})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)
		pe, ok := ParseProgramToolError(firstResult)
		require.True(t, ok)
		require.EqualValues(t, 10000, pe.DroppedBytes)

		require.Len(t, audits, 1)
		require.Len(t, audits[0].Stdout, 2048, "without OutputSink, every accepted byte must be retained in LocalToolAudit")
		require.True(t, audits[0].AuditTruncated)
		require.EqualValues(t, 12048, audits[0].TotalBytes)
		require.EqualValues(t, 10000, audits[0].DroppedBytes)
	})

	t.Run("without_sink_retains_above_default_1MiB_when_configured_up_to_4MiB", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var audits []LocalToolAudit
		const budget = int64(2 << 20)
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: MinAllowedModelOutput,
				MaxAuditBytes: budget,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}
		digest := "sha256:" + strings.Repeat("a", 64)
		h := Host{
			Profile: Profile{
				ID:         "fixture",
				Policy:     digest,
				Runtime:    runcForTest,
				LocalTools: []string{LocalToolExecPython},
				Config:     Config{Image: digest, Heartbeat: 5 * time.Second, Lease: 10 * time.Second, Grace: time.Second},
				Codec:      syntheticCodec{},
			},
			CodeMode:  cm,
			Model:     model,
			Authority: &grant{},
		}
		conn, dec, done := sessionWithHost(t, h, in)
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		const totalOut = (1 << 20) + (512 << 10) // 1.5 MiB > DefaultMaxAuditMemoryBytes (1 MiB)
		const chunkSize = 128 << 10
		seq := 0
		for sent := 0; sent < totalOut; sent += chunkSize {
			seq++
			ch, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: seq, Stream: "stdout", Data: strings.Repeat("M", chunkSize)})
			require.NoError(t, err)
			send(t, conn, string(ch))
		}
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: totalOut, DurationMS: 5})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)

		require.Len(t, audits, 1)
		require.Len(t, audits[0].Stdout, totalOut, "entire accepted 1.5 MiB budget must be retained without silent loss")
		require.False(t, audits[0].AuditTruncated)
		require.EqualValues(t, totalOut, audits[0].TotalBytes)
		require.EqualValues(t, 0, audits[0].DroppedBytes)
	})

	t.Run("chunk_writer_accounts_every_dropped_byte", func(t *testing.T) {
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 64<<10, func(_, _, _ string) error { return nil })
		block := bytes.Repeat([]byte("A"), 32<<10)
		for i := 0; i < 5; i++ {
			_, _ = w.Write(block)
		}
		_ = w.Flush()
		require.True(t, w.LimitExceeded())
		require.EqualValues(t, 5*(32<<10), w.ObservedBytes())
		require.Equal(t, w.ObservedBytes(), w.TotalBytes()+w.DroppedBytes())
		require.Greater(t, w.DroppedBytes(), int64(0))
	})

	t.Run("inline_output_exceeding_retention_delivered_to_sink", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var chunks []OutputChunk
		var audits []LocalToolAudit
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes:       MinAllowedModelOutput,
				MaxAuditBytes:       1 << 20,
				MaxAuditMemoryBytes: 512,
				OutputSink: func(ch OutputChunk) {
					chunks = append(chunks, ch)
				},
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		inline := strings.Repeat("I", 4096)
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: inline, TotalBytes: 4096, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)

		require.Len(t, chunks, 1, "inline audit output must be delivered to OutputSink when configured")
		require.Equal(t, OutputChunk{
			CallID:    "c1",
			ProgramID: spec.ProgramID,
			Seq:       1,
			Stream:    "stdout",
			Data:      inline,
		}, chunks[0])
		require.Len(t, audits, 1)
		require.Len(t, audits[0].Output, 512)
		require.True(t, audits[0].AuditTruncated)
		require.EqualValues(t, 4096, audits[0].TotalBytes)
		require.EqualValues(t, 0, audits[0].DroppedBytes)
	})

	t.Run("inline_output_within_retention_and_empty_with_sink", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			inline     string
			wantChunks int
		}{
			{"non_empty", "hello inline", 1},
			{"empty", "", 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := Input{
					Instructions: "Read scratch.",
					Parts:        []string{"Go"},
					Model:        "host-selected",
					MaxTokens:    64,
					MaxTurns:     3,
					Tools: []Definition{
						{Name: LocalToolReadScratch, Description: "Read.", Schema: json.RawMessage(`{"type":"object"}`)},
					},
				}
				var chunks []OutputChunk
				var audits []LocalToolAudit
				cm := &CodeMode{
					LocalTools: []string{LocalToolReadScratch},
					Output: OutputConfig{
						MaxModelBytes:       MinAllowedModelOutput,
						MaxAuditBytes:       1 << 20,
						MaxAuditMemoryBytes: 512,
						OutputSink: func(ch OutputChunk) {
							chunks = append(chunks, ch)
						},
					},
					OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
				}
				model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
					if len(c.History) == 0 {
						return Answer{Call: &Call{ID: "c1", Name: LocalToolReadScratch, Arguments: json.RawMessage(`{"path":"a.txt"}`)}}, CallbackError{}
					}
					return Answer{Text: "done"}, CallbackError{}
				}
				conn, dec, done := codeSession(t, in, []string{LocalToolReadScratch}, cm, model, nil, &grant{})
				send(t, conn, inferFrame)
				var r1 Response
				require.NoError(t, dec.Decode(&r1))
				send(t, conn, `{"kind":"tool","id":2,"name":"read_scratch","body":{"path":"a.txt"}}`)
				var r2 Response
				require.NoError(t, dec.Decode(&r2))

				auditBody, _ := json.Marshal(LocalAuditPayload{
					Status:     "ok",
					Output:     tc.inline,
					TotalBytes: int64(len(tc.inline)),
					DurationMS: 1,
				})
				auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolReadScratch, Body: auditBody})
				send(t, conn, string(auditFrame))
				var r3 Response
				require.NoError(t, dec.Decode(&r3))
				send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
				var r4 Response
				require.NoError(t, dec.Decode(&r4))
				send(t, conn, exitFrame)
				res := <-done
				require.NoError(t, res.err)

				require.Len(t, chunks, tc.wantChunks)
				if tc.wantChunks == 1 {
					require.Equal(t, OutputChunk{CallID: "c1", Seq: 1, Stream: "stdout", Data: tc.inline}, chunks[0])
				}
				require.Len(t, audits, 1)
				require.Equal(t, tc.inline, audits[0].Output)
				require.False(t, audits[0].AuditTruncated)
				require.EqualValues(t, len(tc.inline), audits[0].TotalBytes)
				require.EqualValues(t, 0, audits[0].DroppedBytes)
			})
		}
	})

	t.Run("inline_output_without_sink_retains_full_budget_and_rejects_underretained", func(t *testing.T) {
		in := Input{
			Instructions: "Read scratch.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolReadScratch, Description: "Read.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		badCM := &CodeMode{
			LocalTools: []string{LocalToolReadScratch},
			Output: OutputConfig{
				MaxModelBytes:       MinAllowedModelOutput,
				MaxAuditBytes:       4096,
				MaxAuditMemoryBytes: 512,
			},
		}
		_, err := newCodeModeState(badCM, []string{LocalToolReadScratch}, in.Tools, time.Minute)
		require.ErrorIs(t, err, ErrConfig)

		var audits []LocalToolAudit
		cm := &CodeMode{
			LocalTools: []string{LocalToolReadScratch},
			Output: OutputConfig{
				MaxModelBytes: MinAllowedModelOutput,
				MaxAuditBytes: 4096,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolReadScratch, Arguments: json.RawMessage(`{"path":"a.txt"}`)}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolReadScratch}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"read_scratch","body":{"path":"a.txt"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		inline := strings.Repeat("J", 2048)
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: inline, TotalBytes: 2048, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolReadScratch, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)

		require.Len(t, audits, 1)
		require.Equal(t, inline, audits[0].Output)
		require.False(t, audits[0].AuditTruncated)
		require.EqualValues(t, 2048, audits[0].TotalBytes)
		require.EqualValues(t, 0, audits[0].DroppedBytes)
	})
}

// E5. Streaming audit throughput must be separated from host retained-memory
// limits so a program printing gigabytes can stream its full log to OutputSink
// without stopping at the 64 MiB non-streaming cap or blowing host RAM.
func TestStreamingAuditThroughputSeparatedFromRetainedMemory(t *testing.T) {
	noopSink := func(OutputChunk) {}

	t.Run("streaming_sink_defaults_and_gigabyte_ceiling", func(t *testing.T) {
		cfg, err := (OutputConfig{OutputSink: noopSink}).normalizeAndValidate()
		require.NoError(t, err)
		require.Equal(t, DefaultMaxStreamAuditOutput, cfg.MaxAuditBytes)
		require.GreaterOrEqual(t, cfg.MaxAuditBytes, int64(1<<30))
		require.Equal(t, DefaultMaxAuditMemoryBytes, cfg.MaxAuditMemoryBytes)

		cfg2GiB, err := (OutputConfig{
			MaxModelBytes:       1024,
			MaxAuditBytes:       2 << 30,
			MaxAuditMemoryBytes: 64 << 10,
			OutputSink:          noopSink,
		}).normalizeAndValidate()
		require.NoError(t, err)
		require.EqualValues(t, 2<<30, cfg2GiB.MaxAuditBytes)
		require.Equal(t, 64<<10, cfg2GiB.MaxAuditMemoryBytes)

		_, err = (OutputConfig{
			MaxAuditBytes: MaxAllowedStreamAuditOutput + 1,
			OutputSink:    noopSink,
		}).normalizeAndValidate()
		require.ErrorIs(t, err, ErrConfig)

		// Retained memory ceiling remains strictly enforced even with a streaming sink.
		_, err = (OutputConfig{
			MaxAuditBytes:       2 << 30,
			MaxAuditMemoryBytes: MaxAllowedAuditMemory + 1,
			OutputSink:          noopSink,
		}).normalizeAndValidate()
		require.ErrorIs(t, err, ErrConfig)

		// Without a streaming sink, the tighter in-memory 4 MiB cap still applies.
		_, err = (OutputConfig{MaxAuditBytes: MaxAllowedAuditOutput + 1}).normalizeAndValidate()
		require.ErrorIs(t, err, ErrConfig)
	})

	t.Run("streams_past_64MiB_with_bounded_memory", func(t *testing.T) {
		var sinkBytes int64
		cfg, err := (OutputConfig{
			MaxModelBytes:       1024,
			MaxAuditBytes:       2 << 30,
			MaxAuditMemoryBytes: 64 << 10,
			OutputSink: func(ch OutputChunk) {
				sinkBytes += int64(len(ch.Data))
			},
		}).normalizeAndValidate()
		require.NoError(t, err)

		acc := newOutputAccumulator("c_gb", "prog_1", cfg)
		seq := 0
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, cfg.MaxAuditBytes, func(stream, encoding, data string) error {
			seq++
			return acc.addChunk(seq, stream, encoding, data)
		})

		const targetBytes = int64(72 << 20) // > old 64 MiB hard ceiling
		block := bytes.Repeat([]byte("G"), DefaultOutputChunkBytes)
		for written := int64(0); written < targetBytes; written += int64(len(block)) {
			n, err := w.Write(block)
			require.NoError(t, err)
			require.Equal(t, len(block), n)
		}
		require.NoError(t, w.Flush())
		require.False(t, w.LimitExceeded())
		require.Zero(t, w.DroppedBytes())
		require.Equal(t, targetBytes, w.TotalBytes())
		require.Equal(t, targetBytes, sinkBytes)
		require.Equal(t, targetBytes, acc.totalBytes)
		require.LessOrEqual(t, acc.auditStdout.Len(), 64<<10)
		require.LessOrEqual(t, acc.modelStdout.Len(), 1024)
		require.True(t, acc.truncated)
	})

	t.Run("host_propagates_gigabyte_stream_budget_in_local_exec_spec", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Stream"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var sinkBytes int
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes:       256,
				MaxAuditBytes:       2 << 30,
				MaxAuditMemoryBytes: 512,
				OutputSink: func(ch OutputChunk) {
					sinkBytes += len(ch.Data)
				},
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))
		require.EqualValues(t, 2<<30, spec.MaxAuditBytes)

		chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: strings.Repeat("S", 2048)})
		send(t, conn, string(chunk))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 2048, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, 2048, sinkBytes)
	})
}

func TestUTF8SafeCutAndChunkWriterBoundaries(t *testing.T) {
	t.Run("cut_shorter_than_first_rune_returns_empty_valid_prefix", func(t *testing.T) {
		for _, tc := range []struct {
			s     string
			limit int
		}{
			{"🎉", 1},
			{"🎉", 2},
			{"🎉", 3},
			{"€", 1},
			{"€", 2},
			{"é", 1},
		} {
			cut := utf8SafeCut([]byte(tc.s), tc.limit)
			require.Equal(t, 0, cut, "s=%q limit=%d", tc.s, tc.limit)
			got, trunc := truncateUTF8(tc.s, tc.limit)
			require.True(t, trunc)
			require.Equal(t, "", got)
			require.True(t, utf8.ValidString(got))
		}
	})

	t.Run("exact_size_chunks_preserve_incomplete_runes_across_writes", func(t *testing.T) {
		var chunks []string
		w := NewOutputChunkWriter("stdout", 4, 1024, func(_, encoding, data string) error {
			require.Empty(t, encoding)
			require.True(t, utf8.ValidString(data))
			chunks = append(chunks, data)
			return nil
		})
		// Exact 4-byte write ending with first 2 bytes of 4-byte emoji 🎉.
		n1, err := w.Write([]byte{'a', 'b', 0xF0, 0x9F})
		require.NoError(t, err)
		require.Equal(t, 4, n1)
		n2, err := w.Write([]byte{0x8E, 0x89, 'c', 'd'})
		require.NoError(t, err)
		require.Equal(t, 4, n2)
		require.NoError(t, w.Flush())

		joined := strings.Join(chunks, "")
		require.Equal(t, "ab🎉cd", joined)
		require.NotContains(t, joined, "\uFFFD")
	})

	t.Run("exact_default_chunk_size_preserves_multibyte_rune", func(t *testing.T) {
		var chunks []string
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 1<<20, func(_, encoding, data string) error {
			require.Empty(t, encoding)
			require.True(t, utf8.ValidString(data))
			chunks = append(chunks, data)
			return nil
		})
		emoji := []byte("🎉")
		part1 := append(bytes.Repeat([]byte("A"), DefaultOutputChunkBytes-2), emoji[:2]...)
		part2 := append(append([]byte(nil), emoji[2:]...), bytes.Repeat([]byte("B"), 10)...)
		require.Len(t, part1, DefaultOutputChunkBytes)

		_, err := w.Write(part1)
		require.NoError(t, err)
		_, err = w.Write(part2)
		require.NoError(t, err)
		require.NoError(t, w.Flush())

		want := strings.Repeat("A", DefaultOutputChunkBytes-2) + "🎉" + strings.Repeat("B", 10)
		require.Equal(t, want, strings.Join(chunks, ""))
	})

	t.Run("budget_cutoff_in_multibyte_rune_stays_valid_utf8", func(t *testing.T) {
		var out strings.Builder
		w := NewOutputChunkWriter("stdout", 4, 5, func(_, encoding, data string) error {
			require.Empty(t, encoding)
			require.True(t, utf8.ValidString(data))
			out.WriteString(data)
			return nil
		})
		_, err := w.Write([]byte("ab🎉"))
		require.ErrorIs(t, err, ErrSize)
		require.Equal(t, "ab", out.String())
		require.EqualValues(t, 2, w.TotalBytes())
		require.EqualValues(t, 4, w.DroppedBytes())
		require.True(t, w.LimitExceeded())
	})

	t.Run("scratch_read_stream_cut_shorter_than_first_rune_returns_empty_valid_prefix", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "emoji.txt"), []byte("🎉"), 0600))

		var out strings.Builder
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 2, func(_, encoding, data string) error {
			require.Empty(t, encoding)
			require.True(t, utf8.ValidString(data))
			out.WriteString(data)
			return nil
		})
		store := NewScratchStore(dir, 1024)
		total, dropped, err := store.ExecuteStream(LocalToolReadScratch, json.RawMessage(`{"path":"emoji.txt"}`), 2, w)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.Equal(t, "", out.String())
		require.EqualValues(t, 4, total)
		require.EqualValues(t, 4, dropped)
	})
}

// E5. Single-stream and combined-stream output-limit overflows must immediately
// cancel and terminate the Python process and its child cgroup instead of
// letting Python catch BrokenPipeError and continue running until timeout.
func TestOutputLimitBreachCancelsAndTerminatesChildCgroup(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	makeSimulatedCgroup := func(t *testing.T, name string) (string, *bool, func()) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), name)
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.kill"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill 0\n"), 0600))

		killed := false
		done := make(chan struct{})
		stop := make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(5 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					b, rerr := os.ReadFile(filepath.Join(dir, "cgroup.kill"))
					if rerr == nil && strings.TrimSpace(string(b)) == "1" {
						killed = true
						// Clear cgroup.procs in one step, and leave cgroup.events,
						// which already says "populated 0": the code under test
						// must not read a file that is being rewritten.
						tmp := filepath.Join(dir, ".cgroup.procs.tmp")
						if os.WriteFile(tmp, nil, 0600) == nil {
							_ = os.Rename(tmp, filepath.Join(dir, "cgroup.procs"))
						}
						return
					}
				}
			}
		}()
		var stopOnce sync.Once
		return dir, &killed, func() {
			stopOnce.Do(func() {
				close(stop)
			})
			<-done
		}
	}

	t.Run("single_stream_stdout_overflow_cancels_and_kills_cgroup", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, cgKilled, stopWatcher := makeSimulatedCgroup(t, "prog-stdout-limit")
		defer stopWatcher()

		var revoked bool
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			OnProcessExit: func() {
				revoked = true
			},
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     4 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:         fakeCGDir,
				killTimeout: 500 * time.Millisecond,
				verifyPID:   func(string, int) error { return nil },
			}, nil
		}

		// Single-stream OutputChunkWriter with an 8 KiB budget. Emit itself never
		// fails because OutputChunkWriter enforces maxTotal directly.
		stdoutW := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 8<<10, func(_, _, _ string) error {
			return nil
		})
		stderrW := NewOutputChunkWriter("stderr", DefaultOutputChunkBytes, 8<<10, func(_, _, _ string) error {
			return nil
		})

		code := `import sys, time
try:
    sys.stdout.write("X" * (64 * 1024))
    sys.stdout.flush()
except Exception:
    pass
time.sleep(0.4)
with open("survived.txt", "w") as f:
    f.write("still-running")
time.sleep(3.5)
`
		started := time.Now()
		out := execer.RunWithStreams(t.Context(), code, stdoutW, stderrW)
		elapsed := time.Since(started)
		stopWatcher()

		require.False(t, out.OK)
		require.False(t, out.ConfinementFailed, "unexpected confinement failure: %v (%s)", out.Err, out.Message)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind, "got kind=%q msg=%q", out.FailureKind, out.Message)
		require.True(t, stdoutW.LimitExceeded())
		require.True(t, revoked, "program authority must be revoked on output limit breach")
		require.True(t, *cgKilled, "child cgroup.kill must be invoked on output limit breach")
		require.Less(t, elapsed, 2*time.Second, "program must be killed immediately rather than running to timeout")

		_, statErr := os.Stat(filepath.Join(scratchDir, "survived.txt"))
		require.ErrorIs(t, statErr, os.ErrNotExist, "Python continued executing after stdout limit breach")
	})

	t.Run("single_stream_stderr_overflow_cancels_immediately", func(t *testing.T) {
		scratchDir := t.TempDir()
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     4 * time.Second,
			},
		})
		require.NoError(t, err)

		stdoutW := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 8<<10, func(_, _, _ string) error { return nil })
		stderrW := NewOutputChunkWriter("stderr", DefaultOutputChunkBytes, 8<<10, func(_, _, _ string) error { return nil })

		code := `import sys, time
try:
    sys.stderr.write("E" * (64 * 1024))
    sys.stderr.flush()
except Exception:
    pass
time.sleep(0.4)
with open("survived_stderr.txt", "w") as f:
    f.write("still-running")
time.sleep(3.5)
`
		started := time.Now()
		out := execer.RunWithStreams(t.Context(), code, stdoutW, stderrW)
		elapsed := time.Since(started)

		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind)
		require.True(t, stderrW.LimitExceeded())
		require.Less(t, elapsed, 2*time.Second)
		_, statErr := os.Stat(filepath.Join(scratchDir, "survived_stderr.txt"))
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("combined_streams_shared_budget_cancels_before_chunk_size", func(t *testing.T) {
		scratchDir := t.TempDir()
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     4 * time.Second,
			},
		})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var callbackCalls int
		var stdoutW, stderrW *OutputChunkWriter
		budget := NewOutputBudget(40<<10, func() {
			callbackCalls++
			// Verify calling LimitExceeded inside onLimit never deadlocks.
			_ = stdoutW.LimitExceeded()
			_ = stderrW.LimitExceeded()
			cancel()
		})
		stdoutW = NewOutputChunkWriterWithBudget("stdout", DefaultOutputChunkBytes, budget, func(_, _, _ string) error { return nil })
		stderrW = NewOutputChunkWriterWithBudget("stderr", DefaultOutputChunkBytes, budget, func(_, _, _ string) error { return nil })

		// Each stream writes 28 KiB (< 32 KiB chunkSize), but combined 56 KiB > 40 KiB budget.
		code := `import sys, time
try:
    sys.stdout.write("A" * (28 * 1024))
    sys.stdout.flush()
    sys.stderr.write("B" * (28 * 1024))
    sys.stderr.flush()
except Exception:
    pass
time.sleep(0.4)
with open("survived_combined.txt", "w") as f:
    f.write("still-running")
time.sleep(3.5)
`
		started := time.Now()
		out := execer.RunWithStreams(ctx, code, stdoutW, stderrW)
		elapsed := time.Since(started)

		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind)
		require.True(t, budget.Exceeded())
		require.Equal(t, 1, callbackCalls)
		require.Less(t, elapsed, 2*time.Second)
		_, statErr := os.Stat(filepath.Join(scratchDir, "survived_combined.txt"))
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})
}

// E5. Binary/non-UTF-8 output is preserved losslessly in base64-encoded chunks
// budgeted by exact raw byte length (never expanded by U+FFFD replacement),
// while UTF-8 sanitization applies only to model-facing text.
func TestOutputChunkWriterPreservesRawBytesAndEnforcesRawBudget(t *testing.T) {
	t.Run("binary_within_raw_budget_succeeds_losslessly", func(t *testing.T) {
		var totalEmitted int64
		var emitted []byte
		const maxBudget = int64(16)
		const chunkSize = 8
		w := NewOutputChunkWriter("stdout", chunkSize, maxBudget, func(_, encoding, data string) error {
			raw, err := DecodeOutputChunk(encoding, data)
			require.NoError(t, err)
			require.LessOrEqual(t, len(raw), chunkSize)
			require.LessOrEqual(t, totalEmitted+int64(len(raw)), maxBudget, "emit must never observe budget overflow")
			totalEmitted += int64(len(raw))
			emitted = append(emitted, raw...)
			return nil
		})

		raw := []byte{0xFF, 'a', 0xFF, 'b', 0xFF, 'c'} // 6 raw bytes preserved losslessly
		n, err := w.Write(raw)
		require.NoError(t, err)
		require.Equal(t, len(raw), n)
		require.NoError(t, w.Flush())

		require.False(t, w.LimitExceeded())
		require.Equal(t, raw, emitted)
		require.EqualValues(t, 6, totalEmitted)
		require.EqualValues(t, 6, w.TotalBytes())
		require.EqualValues(t, 0, w.DroppedBytes())
		require.EqualValues(t, 6, w.ObservedBytes())
	})

	t.Run("binary_overflow_past_raw_budget_caps_exact_raw_bytes", func(t *testing.T) {
		var totalEmitted int64
		var emitted []byte
		const maxBudget = int64(8)
		const chunkSize = 8
		w := NewOutputChunkWriter("stdout", chunkSize, maxBudget, func(_, encoding, data string) error {
			raw, err := DecodeOutputChunk(encoding, data)
			require.NoError(t, err)
			require.LessOrEqual(t, len(raw), chunkSize)
			require.LessOrEqual(t, totalEmitted+int64(len(raw)), maxBudget, "emit must never observe budget overflow")
			totalEmitted += int64(len(raw))
			emitted = append(emitted, raw...)
			return nil
		})

		// 12 raw binary bytes > 8 raw budget -> emits exact first 8 bytes, drops 4.
		raw := bytes.Repeat([]byte{0xFF, 'a'}, 6)
		_, err := w.Write(raw)
		require.ErrorIs(t, err, ErrSize)
		require.True(t, w.LimitExceeded())
		require.Equal(t, raw[:8], emitted)
		require.EqualValues(t, 8, totalEmitted)
		require.EqualValues(t, 8, w.TotalBytes())
		require.EqualValues(t, 4, w.DroppedBytes())
		require.EqualValues(t, 12, w.ObservedBytes())

		// Subsequent write after limit exceeded still accounts exact raw observed/dropped bytes.
		_, err = w.Write([]byte{0xFF, 'z'})
		require.ErrorIs(t, err, ErrSize)
		require.EqualValues(t, 8, totalEmitted)
		require.EqualValues(t, 8, w.TotalBytes())
		require.EqualValues(t, 6, w.DroppedBytes())
		require.EqualValues(t, 14, w.ObservedBytes())
	})

	t.Run("flush_of_trailing_incomplete_utf8_respects_raw_budget", func(t *testing.T) {
		var totalEmitted int64
		var emitted []byte
		const maxBudget = int64(5)
		w := NewOutputChunkWriter("stdout", 8, maxBudget, func(_, encoding, data string) error {
			raw, err := DecodeOutputChunk(encoding, data)
			require.NoError(t, err)
			require.LessOrEqual(t, totalEmitted+int64(len(raw)), maxBudget, "flush must never exceed raw budget")
			totalEmitted += int64(len(raw))
			emitted = append(emitted, raw...)
			return nil
		})

		_, err := w.Write([]byte("1234"))
		require.NoError(t, err)
		_, err = w.Write([]byte{0xF0, 0x9F}) // 2 trailing incomplete bytes -> 6 total > 5 budget
		require.NoError(t, err)

		err = w.Flush()
		require.ErrorIs(t, err, ErrSize)
		require.True(t, w.LimitExceeded())
		require.Equal(t, []byte{'1', '2', '3', '4', 0xF0}, emitted)
		require.EqualValues(t, 5, totalEmitted)
		require.EqualValues(t, 5, w.TotalBytes())
		require.EqualValues(t, 1, w.DroppedBytes())
		require.EqualValues(t, 6, w.ObservedBytes())
	})

	t.Run("large_binary_write_never_exceeds_chunk_size_or_MaxFrame", func(t *testing.T) {
		var maxChunk int
		var maxFrame int
		var totalEmitted int64
		seq := 0
		w := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, 1<<20, func(stream, encoding, data string) error {
			seq++
			raw, err := DecodeOutputChunk(encoding, data)
			require.NoError(t, err)
			require.LessOrEqual(t, len(raw), DefaultOutputChunkBytes)
			frame, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: seq, Stream: stream, Encoding: encoding, Data: data})
			require.NoError(t, err)
			if len(raw) > maxChunk {
				maxChunk = len(raw)
			}
			if len(frame) > maxFrame {
				maxFrame = len(frame)
			}
			totalEmitted += int64(len(raw))
			return nil
		})
		raw := bytes.Repeat([]byte{0xFF, 'a'}, DefaultOutputChunkBytes)
		_, err := w.Write(raw)
		require.NoError(t, err)
		require.NoError(t, w.Flush())
		require.LessOrEqual(t, maxChunk, DefaultOutputChunkBytes)
		require.LessOrEqual(t, maxFrame, MaxFrame)
		require.EqualValues(t, len(raw), totalEmitted)
		require.EqualValues(t, len(raw), w.TotalBytes())
		require.EqualValues(t, len(raw), w.ObservedBytes())
		require.EqualValues(t, 0, w.DroppedBytes())
	})

	t.Run("host_audit_rejects_mismatched_observed_bytes", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: MinAllowedModelOutput,
				MaxAuditBytes: 1 << 20,
			},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			return Answer{Text: "ok"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		enc, data := EncodeOutputChunk([]byte{0xFF, 'a', 0xFF, 'b', 0xFF, 'c'})
		chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Encoding: enc, Data: data})
		send(t, conn, string(chunk))
		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:        "ok",
			TotalBytes:    6,
			ObservedBytes: 12,
			DurationMS:    2,
		})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})
}

// E5. ScratchStore.ExecuteStream must propagate short writes instead of
// silently losing streamed output, and OutputChunkWriter must propagate
// non-ErrSize emit/flush failures without misclassifying them as ErrSize.
func TestOutputStreamShortWriteAndFlushErrorPropagation(t *testing.T) {
	t.Run("scratch_stream_short_write_returns_ErrShortWrite", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello world"), 0600))
		store := NewScratchStore(dir, DefaultScratchBytes)

		total, dropped, err := store.ExecuteStream(LocalToolReadScratch, json.RawMessage(`{"path":"a.txt"}`), 1024, &shortOutputWriter{})
		require.ErrorIs(t, err, io.ErrShortWrite)
		require.EqualValues(t, len("hello world"), total)
		require.EqualValues(t, len("hello world")-len("hello world")/2, dropped)

		_, _, err = store.ExecuteStream(LocalToolListScratch, json.RawMessage(`{}`), 1024, &shortOutputWriter{})
		require.ErrorIs(t, err, io.ErrShortWrite)

		total, dropped, err = store.ExecuteStream(LocalToolWriteScratch, json.RawMessage(`{"path":"b.txt","content":"hi"}`), 1024, &shortOutputWriter{})
		require.ErrorIs(t, err, io.ErrShortWrite)
		require.Greater(t, total, dropped)
		require.Greater(t, dropped, int64(0))
	})

	t.Run("chunk_writer_flush_non_size_error_not_misclassified_as_limit_exceeded", func(t *testing.T) {
		emitErr := errors.New("broken stream sink")
		budget := NewOutputBudget(1024, nil)
		w := NewOutputChunkWriterWithBudget("stdout", 64, budget, func(_, _, _ string) error {
			return emitErr
		})
		n, err := w.Write([]byte("buffered"))
		require.NoError(t, err)
		require.Equal(t, len("buffered"), n)

		err = w.Flush()
		require.ErrorIs(t, err, emitErr)
		require.False(t, w.LimitExceeded(), "non-ErrSize flush failure must not masquerade as audit limit exceeded")
		require.False(t, budget.Exceeded(), "non-ErrSize flush failure must not mark shared budget exceeded")
		require.EqualValues(t, len("buffered"), w.DroppedBytes())
	})
}

// Crossing local_output and local_audit frames during teardown (refusalPending,
// stopPending, draining) must still enforce sequence numbering, byte budgets,
// request ID correlation, and terminal payload validation.
func TestCrossingLocalOutputAndAuditValidationThroughTeardown(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Run"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Lookup.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	setupRefusalPending := func(t *testing.T, maxAudit int64) (net.Conn, *json.Decoder, <-chan completion) {
		t.Helper()
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{MaxModelBytes: 256, MaxAuditBytes: maxAudit},
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("tool fault")}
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

		// Emit chunk seq=1 while active (4 bytes).
		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "abcd"})
		send(t, conn, string(ch1))

		// Trigger nested tool fault so host transitions to refusalPending with crossing local state.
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
		return conn, dec, done
	}

	t.Run("valid_crossing_sequence_and_audit_preserves_refusal", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 1024)
		ch2, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: "efgh"})
		send(t, conn, string(ch2))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 8, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)
		require.NotErrorIs(t, res.err, ErrFrame)
	})

	t.Run("duplicate_crossing_output_seq_fails_with_ErrFrame", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 1024)
		dup, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "dupe"})
		send(t, conn, string(dup))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})

	t.Run("out_of_order_crossing_output_seq_fails_with_ErrFrame", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 1024)
		gap, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 3, Stream: "stdout", Data: "skip"})
		send(t, conn, string(gap))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})

	t.Run("crossing_output_exceeding_MaxAuditBytes_fails_with_ErrSize", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 256)
		big, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: strings.Repeat("X", 253)})
		send(t, conn, string(big))
		res := <-done
		require.ErrorIs(t, res.err, ErrSize)
	})

	t.Run("crossing_audit_wrong_id_fails_with_ErrFrame", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 1024)
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 4, DurationMS: 2})
		badAudit, _ := json.Marshal(Event{Kind: "local_audit", ID: 99, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(badAudit))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})

	t.Run("crossing_audit_contradictory_payload_fails_with_ErrFrame", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 1024)
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 999, DurationMS: 2})
		badAudit, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(badAudit))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})

	t.Run("output_or_second_audit_after_crossing_audit_consumed_fails_with_ErrFrame", func(t *testing.T) {
		conn, _, done := setupRefusalPending(t, 1024)
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 4, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		lateChunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: "late"})
		send(t, conn, string(lateChunk))
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})
}

// E5. Once UTF-8 truncation occurs in outputAccumulator (for audit memory or
// model output), the accumulator must seal immediately so later chunks cannot
// fill the leftover 1..3 bytes and produce a discontinuous prefix.
func TestOutputAccumulatorSealsOnUTF8TruncationAcrossChunks(t *testing.T) {
	cases := []struct {
		name         string
		limit        int
		chunk1       string
		chunk2       string
		chunk3Stream string
		chunk3       string
		wantPrefix   string
	}{
		{
			name:         "4_byte_emoji_boundary_leaves_3_bytes_sealed",
			limit:        5,
			chunk1:       "ab😀", // 2 + 4 = 6 > 5 -> keeps "ab" (2 bytes, 3 unused)
			chunk2:       "XYZ", // would fit in 3 unused bytes if unsealed
			chunk3Stream: "stderr",
			chunk3:       "!",
			wantPrefix:   "ab",
		},
		{
			name:         "3_byte_cjk_boundary_leaves_2_bytes_sealed",
			limit:        4,
			chunk1:       "ab中", // 2 + 3 = 5 > 4 -> keeps "ab" (2 bytes, 2 unused)
			chunk2:       "CD",
			chunk3Stream: "stderr",
			chunk3:       "e",
			wantPrefix:   "ab",
		},
		{
			name:         "2_byte_latin_boundary_leaves_1_byte_sealed",
			limit:        3,
			chunk1:       "abé", // 2 + 2 = 4 > 3 -> keeps "ab" (2 bytes, 1 unused)
			chunk2:       "Z",
			chunk3Stream: "stderr",
			chunk3:       "q",
			wantPrefix:   "ab",
		},
		{
			name:         "first_rune_wider_than_limit_seals_at_empty_prefix",
			limit:        3,
			chunk1:       "😀", // 4 > 3 -> keeps "" (0 bytes, 3 unused)
			chunk2:       "abc",
			chunk3Stream: "stderr",
			chunk3:       "d",
			wantPrefix:   "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sinkAll strings.Builder
			acc := newOutputAccumulator("c1", "p1", OutputConfig{
				MaxModelBytes:       tc.limit,
				MaxAuditMemoryBytes: tc.limit,
				MaxAuditBytes:       1024,
				OutputSink: func(ch OutputChunk) {
					sinkAll.WriteString(ch.Data)
				},
			})

			require.NoError(t, acc.addChunk(1, "stdout", "", tc.chunk1))
			require.NoError(t, acc.addChunk(2, "stdout", "", tc.chunk2))
			require.NoError(t, acc.addChunk(3, tc.chunk3Stream, "", tc.chunk3))

			expectedTotal := int64(len(tc.chunk1) + len(tc.chunk2) + len(tc.chunk3))
			require.Equal(t, expectedTotal, acc.totalBytes)
			require.Equal(t, tc.chunk1+tc.chunk2+tc.chunk3, sinkAll.String(), "OutputSink must receive every chunk continuously")

			// Model accumulator must stay sealed at the continuous prefix.
			require.True(t, acc.truncated)
			require.Equal(t, tc.wantPrefix, acc.modelStdout.String())
			require.Empty(t, acc.modelStderr.String())
			require.Equal(t, len(tc.wantPrefix), acc.modelUsed)

			// Audit memory accumulator must stay sealed at the continuous prefix with exact drop count.
			require.Equal(t, tc.wantPrefix, acc.auditStdout.String())
			require.Empty(t, acc.auditStderr.String())
			require.Equal(t, len(tc.wantPrefix), acc.auditMemUsed)
			require.Equal(t, expectedTotal-int64(len(tc.wantPrefix)), acc.auditMemDropped)
		})
	}

	t.Run("model_and_audit_seal_independently_when_budgets_differ", func(t *testing.T) {
		acc := newOutputAccumulator("c2", "p2", OutputConfig{
			MaxModelBytes:       5,
			MaxAuditMemoryBytes: 12,
			MaxAuditBytes:       1024,
			OutputSink:          func(OutputChunk) {},
		})
		// Chunk 1 ("ab😀", 6 bytes): truncates model to "ab" (sealing model), fits in audit memory (6/12).
		require.NoError(t, acc.addChunk(1, "stdout", "", "ab😀"))
		// Chunk 2 ("XYZ😀", 7 bytes): model stays sealed at "ab"; audit has 6 remaining -> keeps "XYZ" (3 bytes, 3 unused) and seals audit.
		require.NoError(t, acc.addChunk(2, "stdout", "", "XYZ😀"))
		// Chunk 3 ("99", 2 bytes): both sealed; neither may append "99".
		require.NoError(t, acc.addChunk(3, "stdout", "", "99"))

		require.True(t, acc.truncated)
		require.Equal(t, "ab", acc.modelStdout.String())
		require.Equal(t, "ab😀XYZ", acc.auditStdout.String())
		require.EqualValues(t, len("ab😀XYZ"), acc.auditMemUsed)
		require.EqualValues(t, len("😀")+len("99"), acc.auditMemDropped)
	})
}

// E5. Binary stdout/stderr bytes must be preserved bit-for-bit across
// OutputChunkWriter, base64-encoded local_output frames, OutputSink, and
// LocalToolAudit (including across JSON marshaling), while UTF-8 sanitization
// happens only on model-facing text.
func TestLosslessBinaryStdoutStderrAuditAndModelSanitization(t *testing.T) {
	t.Run("binary_bytes_preserved_in_chunk_writer_without_utf8_expansion", func(t *testing.T) {
		var reconstructed []byte
		var sawBase64 bool
		const maxBudget = int64(16)
		w := NewOutputChunkWriter("stdout", 8, maxBudget, func(stream, encoding, data string) error {
			if encoding == OutputEncodingBase64 {
				sawBase64 = true
			}
			raw, err := DecodeOutputChunk(encoding, data)
			if err != nil {
				return err
			}
			reconstructed = append(reconstructed, raw...)
			return nil
		})
		// 16 raw binary bytes: must fit a 16-byte budget losslessly without 3x U+FFFD expansion.
		input := []byte{0xFF, 0x00, 0xFE, 'a', 0x80, 0x81, 0xC0, 0xC1, 0xF5, 0xFA, 'b', 'c', 0xED, 0xA0, 0x80, 0x7F}
		n, err := w.Write(input)
		require.NoError(t, err)
		require.Equal(t, len(input), n)
		require.NoError(t, w.Flush())

		require.True(t, sawBase64)
		require.False(t, w.LimitExceeded())
		require.Equal(t, input, reconstructed)
		require.EqualValues(t, len(input), w.TotalBytes())
		require.EqualValues(t, len(input), w.ObservedBytes())
		require.EqualValues(t, 0, w.DroppedBytes())
	})

	t.Run("trailing_incomplete_utf8_at_eof_preserved_as_original_bytes", func(t *testing.T) {
		var reconstructed []byte
		w := NewOutputChunkWriter("stdout", 8, 64, func(_, encoding, data string) error {
			raw, err := DecodeOutputChunk(encoding, data)
			if err != nil {
				return err
			}
			reconstructed = append(reconstructed, raw...)
			return nil
		})
		want := []byte{'a', 'b', 'c', 0xF0, 0x9F}
		_, err := w.Write(want[:3])
		require.NoError(t, err)
		_, err = w.Write(want[3:])
		require.NoError(t, err)
		require.NoError(t, w.Flush())

		require.Equal(t, want, reconstructed)
		require.EqualValues(t, len(want), w.TotalBytes())
		require.EqualValues(t, len(want), w.ObservedBytes())
		require.EqualValues(t, 0, w.DroppedBytes())
	})

	t.Run("end_to_end_binary_python_stdout_stderr_lossless_audit_and_sanitized_model", func(t *testing.T) {
		pythonPath, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("python3 not installed on host")
		}
		in := Input{
			Instructions: "Run binary python.",
			Parts:        []string{"Emit binary"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
			},
		}
		pyCode := "import sys\nsys.stdout.buffer.write(bytes(range(256)) + b'\\xf0\\x9f')\nsys.stdout.buffer.flush()\nsys.stderr.buffer.write(b'\\xff\\x00\\xfeerr')\nsys.stderr.buffer.flush()\n"
		pyArgs, err := json.Marshal(map[string]string{"code": pyCode})
		require.NoError(t, err)

		wantStdout := make([]byte, 258)
		for i := 0; i < 256; i++ {
			wantStdout[i] = byte(i)
		}
		wantStdout[256] = 0xF0
		wantStdout[257] = 0x9F
		wantStderr := []byte{0xFF, 0x00, 0xFE, 'e', 'r', 'r'}

		var sinkMu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var modelMu sync.Mutex
		var modelResult ToolResult

		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: 1024,
				MaxAuditBytes: 1 << 20,
				OutputSink: func(ch OutputChunk) {
					sinkMu.Lock()
					sinkChunks = append(sinkChunks, ch)
					sinkMu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c_bin", Name: LocalToolExecPython, Arguments: pyArgs}}, CallbackError{}
			}
			modelMu.Lock()
			modelResult = c.History[0].Result
			modelMu.Unlock()
			return Answer{Text: "binary-done"}, CallbackError{}
		}

		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		startFrame, _ := json.Marshal(Event{Kind: "tool", ID: 2, Name: LocalToolExecPython, Body: pyArgs})
		send(t, conn, string(startFrame))
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		var emitMu sync.Mutex
		seq := 0
		emitChunk := func(stream, encoding, data string) error {
			emitMu.Lock()
			defer emitMu.Unlock()
			seq++
			raw, err := encodeFrame(Event{
				Kind:     "local_output",
				ID:       2,
				Seq:      seq,
				Stream:   stream,
				Encoding: encoding,
				Data:     data,
			})
			if err != nil {
				return err
			}
			send(t, conn, string(raw))
			return nil
		}
		stdoutW := NewOutputChunkWriter("stdout", 64, 1<<20, emitChunk)
		stderrW := NewOutputChunkWriter("stderr", 64, 1<<20, emitChunk)
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits:     spec.Limits.ToProgramLimits(),
		})
		require.NoError(t, err)
		defer execer.Destroy()

		out := execer.RunWithStreams(t.Context(), pyCode, stdoutW, stderrW)
		require.NoError(t, stdoutW.Flush())
		require.NoError(t, stderrW.Flush())
		require.True(t, out.OK, out.Message)

		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:        "ok",
			TotalBytes:    stdoutW.TotalBytes() + stderrW.TotalBytes(),
			ObservedBytes: stdoutW.ObservedBytes() + stderrW.ObservedBytes(),
			DurationMS:    out.DurationMS,
		})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Equal(t, "binary-done", res.result.Text)

		// Verify OutputSink chunks survive JSON round-trip with exact original bytes.
		var gotSinkStdout, gotSinkStderr []byte
		for _, ch := range sinkChunks {
			wire, err := json.Marshal(ch)
			require.NoError(t, err)
			var roundTripped OutputChunk
			require.NoError(t, json.Unmarshal(wire, &roundTripped))
			raw, err := roundTripped.Bytes()
			require.NoError(t, err)
			if roundTripped.Stream == "stdout" {
				gotSinkStdout = append(gotSinkStdout, raw...)
			} else {
				gotSinkStderr = append(gotSinkStderr, raw...)
			}
		}
		require.Equal(t, wantStdout, gotSinkStdout)
		require.Equal(t, wantStderr, gotSinkStderr)

		// Verify LocalToolAudit survives JSON round-trip with exact original bytes.
		require.Len(t, audits, 1)
		auditWire, err := json.Marshal(audits[0])
		require.NoError(t, err)
		var roundTrippedAudit LocalToolAudit
		require.NoError(t, json.Unmarshal(auditWire, &roundTrippedAudit))
		gotAuditStdout, err := roundTrippedAudit.StdoutBytes()
		require.NoError(t, err)
		gotAuditStderr, err := roundTrippedAudit.StderrBytes()
		require.NoError(t, err)
		require.Equal(t, wantStdout, gotAuditStdout)
		require.Equal(t, wantStderr, gotAuditStderr)
		require.Equal(t, OutputEncodingBase64, roundTrippedAudit.StdoutEncoding)
		require.Equal(t, OutputEncodingBase64, roundTrippedAudit.StderrEncoding)
		require.EqualValues(t, len(wantStdout)+len(wantStderr), audits[0].TotalBytes)
		require.EqualValues(t, len(wantStdout)+len(wantStderr), audits[0].ObservedBytes)
		require.EqualValues(t, 0, audits[0].DroppedBytes)

		// Verify model-facing text is valid UTF-8 and sanitized (contains U+FFFD).
		require.False(t, modelResult.IsError)
		require.True(t, utf8.ValidString(modelResult.Text))
		require.Contains(t, modelResult.Text, "\uFFFD")
		require.Contains(t, modelResult.Text, "err")
		require.LessOrEqual(t, len(modelResult.Text), 1024)
	})

	t.Run("malformed_base64_and_unknown_encoding_rejected", func(t *testing.T) {
		badFrames := []string{
			`{"kind":"local_output","id":2,"seq":1,"stream":"stdout","encoding":"hex","data":"ff"}`,
			`{"kind":"local_output","id":2,"seq":1,"stream":"stdout","encoding":"base64","data":"!!!"}`,
			`{"kind":"local_output","id":2,"seq":1,"stream":"stdout","encoding":"base64","data":"YWJj\n"}`,
			`{"kind":"local_output","id":2,"seq":1,"stream":"stdout","encoding":"base64","data":"YWJ"}`,
			`{"kind":"local_output","id":2,"seq":1,"stream":"stdout","encoding":"","data":"hi"}`,
		}
		for _, frame := range badFrames {
			in := Input{
				Instructions: "Run.",
				Parts:        []string{"Go"},
				Model:        "host-selected",
				MaxTokens:    64,
				MaxTurns:     2,
				Tools: []Definition{
					{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
				},
			}
			cm := &CodeMode{LocalTools: []string{LocalToolExecPython}}
			model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
			var r2 Response
			require.NoError(t, dec.Decode(&r2))
			send(t, conn, frame)
			res := <-done
			require.ErrorIs(t, res.err, ErrFrame, "frame=%s", frame)
		}
	})

	t.Run("binary_error_output_preserves_audit_and_sanitizes_program_tool_error", func(t *testing.T) {
		in := Input{
			Instructions: "Run failing binary python.",
			Parts:        []string{"Fail"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var modelMu sync.Mutex
		var seenErrRes ToolResult
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: 512,
				MaxAuditBytes: 1 << 20,
				OutputSink:    func(ch OutputChunk) { sinkChunks = append(sinkChunks, ch) },
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c_bin_err", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			modelMu.Lock()
			seenErrRes = c.History[0].Result
			modelMu.Unlock()
			return Answer{Text: "recovered-binary-error"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		wantErr := []byte{0xFF, 0xFE, 'b', 'o', 'o', 'm'}
		enc, data := EncodeOutputChunk(wantErr)
		chunk, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stderr", Encoding: enc, Data: data})
		require.NoError(t, err)
		send(t, conn, string(chunk))

		code := 2
		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:        "error",
			FailureKind:   string(ProgramFailureExit),
			ExitCode:      &code,
			Error:         "exit status 2",
			TotalBytes:    int64(len(wantErr)),
			ObservedBytes: int64(len(wantErr)),
			DurationMS:    3,
		})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.IsError)
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)

		res := <-done
		require.NoError(t, res.err)
		require.Len(t, sinkChunks, 1)
		gotSink, err := sinkChunks[0].Bytes()
		require.NoError(t, err)
		require.Equal(t, wantErr, gotSink)

		require.Len(t, audits, 1)
		gotAuditStderr, err := audits[0].StderrBytes()
		require.NoError(t, err)
		require.Equal(t, wantErr, gotAuditStderr)

		require.True(t, seenErrRes.IsError)
		require.True(t, utf8.ValidString(seenErrRes.Text))
		pe, ok := ParseProgramToolError(seenErrRes)
		require.True(t, ok)
		require.Equal(t, ProgramFailureExit, pe.Reason)
		require.Contains(t, pe.Stderr, "\uFFFDboom")
	})

	t.Run("crossing_base64_output_budgets_decoded_raw_bytes", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Run"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
				{Name: "lookup", Description: "Lookup.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{MaxModelBytes: 256, MaxAuditBytes: 260},
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("tool fault")}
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

		// Trigger refusalPending with crossing local state.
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

		// 240 raw binary bytes -> 320 base64 chars (> 260 if budgeted as base64, <= 260 as raw bytes!).
		enc, data := EncodeOutputChunk(bytes.Repeat([]byte{0xFF}, 240))
		require.Equal(t, OutputEncodingBase64, enc)
		require.Greater(t, len(data), 260)
		ch, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Encoding: enc, Data: data})
		require.NoError(t, err)
		send(t, conn, string(ch))

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 240, ObservedBytes: 240, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)
		require.NotErrorIs(t, res.err, ErrSize)
		require.NotErrorIs(t, res.err, ErrFrame)
	})
}

// E5. ReturnedBytes must count raw output bytes (never inflated by UTF-8
// replacement or synthetic stream separators) while RenderedBytes tracks the
// rendered UTF-8 output byte length consistently across both ok and error paths.
func TestModelReturnedAndRenderedBytesTracking(t *testing.T) {
	runLocalCase := func(t *testing.T, maxModel int, chunks []struct {
		stream string
		raw    []byte
	}, payload LocalAuditPayload) (ToolResult, LocalToolAudit) {
		t.Helper()
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Go"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		var audits []LocalToolAudit
		var seenRes ToolResult
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Runtime:    RuntimePython,
			Output: OutputConfig{
				MaxModelBytes: maxModel,
				MaxAuditBytes: 1 << 20,
			},
			OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
			}
			seenRes = c.History[0].Result
			return Answer{Text: "done"}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))

		for i, c := range chunks {
			enc, data := EncodeOutputChunk(c.raw)
			ch, err := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: i + 1, Stream: c.stream, Encoding: enc, Data: data})
			require.NoError(t, err)
			send(t, conn, string(ch))
		}
		auditBody, err := json.Marshal(payload)
		require.NoError(t, err)
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)
		require.Len(t, audits, 1)
		return seenRes, audits[0]
	}

	t.Run("ok_binary_untruncated_does_not_inflate_returned_bytes", func(t *testing.T) {
		raw := []byte{0xFF, 'a', 0xFE, 'b'} // 4 raw bytes -> "\uFFFDa\uFFFDb" (8 rendered bytes)
		res, audit := runLocalCase(t, 256, []struct {
			stream string
			raw    []byte
		}{{"stdout", raw}}, LocalAuditPayload{Status: "ok", TotalBytes: 4, DurationMS: 1})

		require.False(t, res.IsError)
		require.Equal(t, "\uFFFDa\uFFFDb", res.Text)
		require.EqualValues(t, 4, audit.TotalBytes)
		require.Equal(t, 4, audit.ReturnedBytes)
		require.Equal(t, 8, audit.RenderedBytes)
	})

	t.Run("ok_binary_shrinking_run_tracks_exact_raw_and_rendered", func(t *testing.T) {
		raw := []byte{0xFF, 0xFE, 0xFD, 0xFC, 0xFB} // 5 raw bytes -> single "\uFFFD" (3 rendered bytes)
		res, audit := runLocalCase(t, 256, []struct {
			stream string
			raw    []byte
		}{{"stdout", raw}}, LocalAuditPayload{Status: "ok", TotalBytes: 5, DurationMS: 1})

		require.False(t, res.IsError)
		require.Equal(t, "\uFFFD", res.Text)
		require.EqualValues(t, 5, audit.TotalBytes)
		require.Equal(t, 5, audit.ReturnedBytes)
		require.Equal(t, 3, audit.RenderedBytes)
	})

	t.Run("ok_binary_truncated_notice_uses_raw_returned_bytes", func(t *testing.T) {
		raw := bytes.Repeat([]byte{0xFF, 'a'}, 80) // 160 raw -> 320 rendered > 256
		res, audit := runLocalCase(t, 256, []struct {
			stream string
			raw    []byte
		}{{"stdout", raw}}, LocalAuditPayload{Status: "ok", TotalBytes: 160, DurationMS: 1})

		require.False(t, res.IsError)
		require.True(t, audit.Truncated)
		require.EqualValues(t, 160, audit.TotalBytes)
		require.Greater(t, audit.ReturnedBytes, 0)
		require.Less(t, audit.ReturnedBytes, 160)
		require.Greater(t, audit.RenderedBytes, audit.ReturnedBytes)
		require.Contains(t, res.Text, fmt.Sprintf("[output truncated: returned %d of 160 bytes]", audit.ReturnedBytes))
		require.LessOrEqual(t, len(res.Text), 256)
	})

	t.Run("ok_synthetic_separator_does_not_inflate_returned_bytes", func(t *testing.T) {
		res, audit := runLocalCase(t, 256, []struct {
			stream string
			raw    []byte
		}{
			{"stdout", []byte("abc")},
			{"stderr", []byte("def")},
		}, LocalAuditPayload{Status: "ok", TotalBytes: 6, DurationMS: 1})

		require.Equal(t, "abc\ndef", res.Text)
		require.EqualValues(t, 6, audit.TotalBytes)
		require.Equal(t, 6, audit.ReturnedBytes)
		require.Equal(t, 7, audit.RenderedBytes)
	})

	t.Run("ok_truncated_with_synthetic_separator_uses_raw_count_in_notice", func(t *testing.T) {
		res, audit := runLocalCase(t, 256, []struct {
			stream string
			raw    []byte
		}{
			{"stdout", []byte("abc")},
			{"stderr", []byte("def")},
		}, LocalAuditPayload{Status: "ok", TotalBytes: 10, DroppedBytes: 4, DurationMS: 1})

		require.True(t, audit.Truncated)
		require.EqualValues(t, 10, audit.TotalBytes)
		require.Equal(t, 6, audit.ReturnedBytes)
		require.Equal(t, 7, audit.RenderedBytes)
		require.Equal(t, "abc\ndef\n[output truncated: returned 6 of 10 bytes]", res.Text)
	})

	t.Run("error_untruncated_with_both_streams_plain_utf8_has_no_separator_inflation", func(t *testing.T) {
		exit1 := 1
		res, audit := runLocalCase(t, 512, []struct {
			stream string
			raw    []byte
		}{
			{"stdout", []byte("abc")},
			{"stderr", []byte("def")},
		}, LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureExit),
			ExitCode:    &exit1,
			Error:       "exit status 1",
			TotalBytes:  6,
			DurationMS:  2,
		})

		pe, ok := ParseProgramToolError(res)
		require.True(t, ok)
		require.False(t, pe.Truncated)
		require.Equal(t, "abc", pe.Stdout)
		require.Equal(t, "def", pe.Stderr)
		require.EqualValues(t, 6, pe.TotalBytes)
		require.Equal(t, 6, pe.ReturnedBytes)
		require.Equal(t, 6, pe.RenderedBytes)
		require.Equal(t, 6, audit.ReturnedBytes)
		require.Equal(t, 6, audit.RenderedBytes)
	})

	t.Run("error_untruncated_with_both_streams_and_binary_counts_raw_bytes", func(t *testing.T) {
		exit1 := 1
		res, audit := runLocalCase(t, 512, []struct {
			stream string
			raw    []byte
		}{
			{"stdout", []byte{0xFF, 'a'}},
			{"stderr", []byte{0xFE, 'b'}},
		}, LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureExit),
			ExitCode:    &exit1,
			Error:       "exit status 1",
			TotalBytes:  4,
			DurationMS:  2,
		})

		pe, ok := ParseProgramToolError(res)
		require.True(t, ok)
		require.Equal(t, "\uFFFDa", pe.Stdout)
		require.Equal(t, "\uFFFDb", pe.Stderr)
		require.EqualValues(t, 4, pe.TotalBytes)
		require.Equal(t, 4, pe.ReturnedBytes)
		require.Equal(t, 8, pe.RenderedBytes)
		require.Equal(t, 4, audit.ReturnedBytes)
		require.Equal(t, 8, audit.RenderedBytes)
	})

	t.Run("error_truncated_binary_counts_raw_bytes_not_rendered", func(t *testing.T) {
		exit2 := 2
		rawOut := bytes.Repeat([]byte{0xFF, 'a'}, 80) // 160 raw -> 320 rendered
		rawErr := bytes.Repeat([]byte{0xFE, 'b'}, 80) // 160 raw -> 320 rendered
		res, audit := runLocalCase(t, 384, []struct {
			stream string
			raw    []byte
		}{
			{"stdout", rawOut},
			{"stderr", rawErr},
		}, LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureExit),
			ExitCode:    &exit2,
			Error:       "exit status 2",
			TotalBytes:  320,
			DurationMS:  2,
		})

		pe, ok := ParseProgramToolError(res)
		require.True(t, ok)
		require.True(t, pe.Truncated)
		renderedTotal := len(pe.Stdout) + len(pe.Stderr)
		require.Greater(t, renderedTotal, 0)
		require.Equal(t, renderedTotal, pe.RenderedBytes)
		require.Greater(t, pe.ReturnedBytes, 0)
		require.Less(t, pe.ReturnedBytes, renderedTotal, "raw ReturnedBytes must be smaller than UTF-8-expanded rendered length")
		require.Equal(t, pe.ReturnedBytes, audit.ReturnedBytes)
		require.Equal(t, pe.RenderedBytes, audit.RenderedBytes)
	})
}

// E5. Crossing and racing local_output / local_audit frames during stop,
// refusal, write-failure draining, and teardown races must preserve the
// accumulator, deliver accepted streamed and inline bytes to OutputSink, and
// finalize LocalToolAudit / CodeEventLocalToolFinished exactly once afterward.
func TestCrossingAndRacingLocalAuditPreservesOutputAndFinalizesOnce(t *testing.T) {
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Run"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			{Name: "lookup", Description: "Lookup.", Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}

	collectLocalTerminal := func(t *testing.T, audits []LocalToolAudit, events []CodeEvent, wantStatus string) LocalToolAudit {
		t.Helper()
		var localAudits []LocalToolAudit
		for _, a := range audits {
			if a.Tool == LocalToolExecPython && a.Provenance == nil {
				localAudits = append(localAudits, a)
			}
		}
		require.Len(t, localAudits, 1, "expected exactly one terminal LocalToolAudit for exec_python")
		require.Equal(t, "c1", localAudits[0].CallID)
		require.True(t, localAudits[0].Approved)
		require.Equal(t, wantStatus, localAudits[0].Status)

		var finished []CodeEvent
		for _, e := range events {
			if e.Tool == LocalToolExecPython && e.Provenance == nil && e.Kind == CodeEventLocalToolFinished {
				finished = append(finished, e)
			}
		}
		require.Len(t, finished, 1, "expected exactly one CodeEventLocalToolFinished for exec_python")
		require.Equal(t, "c1", finished[0].CallID)
		require.Equal(t, wantStatus, finished[0].Status)
		return localAudits[0]
	}

	t.Run("refusal_crossing_streamed_output_and_audit", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("tool fault")}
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

		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "abcd"})
		send(t, conn, string(ch1))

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

		// Stream additional UTF-8 stdout, stderr, and binary base64 stderr while in refusalPending.
		ch2, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: "efgh"})
		send(t, conn, string(ch2))
		ch3, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 3, Stream: "stderr", Data: "err!"})
		send(t, conn, string(ch3))
		binRaw := []byte{0xff, 0x00, 0xfe}
		binEnc, binData := EncodeOutputChunk(binRaw)
		ch4, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 4, Stream: "stderr", Encoding: binEnc, Data: binData})
		send(t, conn, string(ch4))

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 15, DurationMS: 7})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)
		require.NotErrorIs(t, res.err, ErrFrame)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 4, "OutputSink must receive both active and crossing chunks")
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 1, Stream: "stdout", Data: "abcd"}, sinkChunks[0])
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 2, Stream: "stdout", Data: "efgh"}, sinkChunks[1])
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 3, Stream: "stderr", Data: "err!"}, sinkChunks[2])
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 4, Stream: "stderr", Encoding: binEnc, Data: binData}, sinkChunks[3])

		a := collectLocalTerminal(t, audits, events, "error")
		require.EqualValues(t, 15, a.TotalBytes)
		require.EqualValues(t, 15, a.ObservedBytes)
		require.EqualValues(t, 7, a.DurationMS)
		gotOut, err := a.StdoutBytes()
		require.NoError(t, err)
		require.Equal(t, []byte("abcdefgh"), gotOut)
		gotErr, err := a.StderrBytes()
		require.NoError(t, err)
		require.Equal(t, append([]byte("err!"), binRaw...), gotErr)
		gotAll, err := a.OutputBytes()
		require.NoError(t, err)
		require.Equal(t, append([]byte("abcdefgh\nerr!"), binRaw...), gotAll)
	})

	t.Run("stop_crossing_streamed_output_without_audit_finalizes_on_teardown", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Stop: true}, CallbackError{}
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

		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "part1-"})
		send(t, conn, string(ch1))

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
		require.True(t, r3.Stop)

		ch2, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: "part2"})
		send(t, conn, string(ch2))
		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		send(t, conn, `{"kind":"stopped"}`)

		res := <-done
		require.NoError(t, res.err)
		require.True(t, res.result.Stopped)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 2)
		require.Equal(t, "part1-", sinkChunks[0].Data)
		require.Equal(t, "part2", sinkChunks[1].Data)

		a := collectLocalTerminal(t, audits, events, "stopped")
		require.Equal(t, "part1-part2", a.Stdout)
		require.Equal(t, "part1-part2", a.Output)
		require.EqualValues(t, 11, a.TotalBytes)
		require.EqualValues(t, 11, a.ObservedBytes)
	})

	t.Run("stop_crossing_inline_local_audit_delivers_to_sink_and_audit", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Stop: true}, CallbackError{}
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
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.Stop)

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "inline-during-stop", TotalBytes: 18, DurationMS: 5})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		send(t, conn, `{"kind":"stopped"}`)

		res := <-done
		require.NoError(t, res.err)
		require.True(t, res.result.Stopped)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 1, Stream: "stdout", Data: "inline-during-stop"}, sinkChunks[0])

		a := collectLocalTerminal(t, audits, events, "stopped")
		require.Equal(t, "inline-during-stop", a.Output)
		require.EqualValues(t, 18, a.TotalBytes)
		require.EqualValues(t, 18, a.ObservedBytes)
		require.EqualValues(t, 5, a.DurationMS)
	})

	t.Run("draining_after_write_failure_preserves_crossing_output_and_audit", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok"}, CallbackError{}
		}
		aConn, bConn := net.Pipe()
		t.Cleanup(func() { _ = bConn.Close() })
		// Fail on write 4: start (1), infer reply (2), local reply (3), nested tool reply (4 -> fails -> draining).
		wrapped := &failWriteInstance{Conn: aConn, failAtWrite: 3}
		digest := "sha256:" + strings.Repeat("a", 64)
		h := Host{
			Profile: Profile{
				ID:         "fixture",
				Policy:     digest,
				Runtime:    runcForTest,
				LocalTools: []string{LocalToolExecPython},
				Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter:    fixedStarter{inst: wrapped},
				Codec:      syntheticCodec{},
			},
			CodeMode:  cm,
			Model:     model,
			Tool:      tool,
			Authority: &grant{},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, in); done <- completion{r, e} }()

		dec := json.NewDecoder(bConn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, bConn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, bConn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))

		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "before-drain-"})
		send(t, bConn, string(ch1))

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, bConn, string(progCall))
		time.Sleep(25 * time.Millisecond) // allow write failure -> draining

		ch2, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: "during-drain"})
		send(t, bConn, string(ch2))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 35, ObservedBytes: 35, DroppedBytes: 10, DurationMS: 9})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, bConn, string(auditFrame))
		_ = bConn.Close()

		res := <-done
		require.Error(t, res.err)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 2)
		require.Equal(t, "before-drain-", sinkChunks[0].Data)
		require.Equal(t, "during-drain", sinkChunks[1].Data)

		a := collectLocalTerminal(t, audits, events, "error")
		require.Equal(t, "before-drain-during-drain", a.Stdout)
		require.EqualValues(t, 35, a.TotalBytes)
		require.EqualValues(t, 35, a.ObservedBytes)
		require.EqualValues(t, 10, a.DroppedBytes)
		require.True(t, a.AuditTruncated)
		require.EqualValues(t, 9, a.DurationMS)
	})

	t.Run("draining_after_stop_write_failure_with_crossing_audit_records_error_status", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{Stop: true}, CallbackError{}
		}
		aConn, bConn := net.Pipe()
		t.Cleanup(func() { _ = bConn.Close() })
		wrapped := &failWriteInstance{Conn: aConn, failAtWrite: 3}
		digest := "sha256:" + strings.Repeat("a", 64)
		h := Host{
			Profile: Profile{
				ID:         "fixture",
				Policy:     digest,
				Runtime:    runcForTest,
				LocalTools: []string{LocalToolExecPython},
				Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Starter:    fixedStarter{inst: wrapped},
				Codec:      syntheticCodec{},
			},
			CodeMode:  cm,
			Model:     model,
			Tool:      tool,
			Authority: &grant{},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		done := make(chan completion, 1)
		go func() { r, e := h.Run(ctx, in); done <- completion{r, e} }()

		dec := json.NewDecoder(bConn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		send(t, bConn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, bConn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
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
		send(t, bConn, string(progCall))
		time.Sleep(25 * time.Millisecond)

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "stop-write-failed", TotalBytes: 17, DurationMS: 3})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, bConn, string(auditFrame))
		_ = bConn.Close()

		res := <-done
		require.Error(t, res.err)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, "stop-write-failed", sinkChunks[0].Data)

		a := collectLocalTerminal(t, audits, events, "error")
		require.Equal(t, "stop-write-failed", a.Output)
		require.EqualValues(t, 17, a.TotalBytes)
		require.NotEmpty(t, a.Error)
	})

	t.Run("crossing_streamed_output_exceeding_memory_cap_with_sink", func(t *testing.T) {
		var mu sync.Mutex
		var sinkAll strings.Builder
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes:       256,
				MaxAuditBytes:       1 << 20,
				MaxAuditMemoryBytes: 512,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkAll.WriteString(ch.Data)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("tool fault")}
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

		partA := strings.Repeat("A", 300)
		partB := strings.Repeat("B", 400)
		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: partA})
		send(t, conn, string(ch1))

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

		ch2, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: partB})
		send(t, conn, string(ch2))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 700, DurationMS: 4})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)

		mu.Lock()
		defer mu.Unlock()
		require.Equal(t, partA+partB, sinkAll.String())

		a := collectLocalTerminal(t, audits, events, "error")
		require.Len(t, a.Stdout, 512)
		require.True(t, a.AuditTruncated)
		require.EqualValues(t, 700, a.TotalBytes)
		require.EqualValues(t, 0, a.DroppedBytes)
	})

	t.Run("invalid_crossing_audit_still_finalizes_accepted_crossing_output_once", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
			return ToolResult{}, CallbackError{Independent: errors.New("tool fault")}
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

		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "good1-"})
		send(t, conn, string(ch1))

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

		ch2, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 2, Stream: "stdout", Data: "good2"})
		send(t, conn, string(ch2))
		badBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 999, DurationMS: 2})
		badAudit, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: badBody})
		send(t, conn, string(badAudit))

		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 2)
		require.Equal(t, "good1-", sinkChunks[0].Data)
		require.Equal(t, "good2", sinkChunks[1].Data)

		a := collectLocalTerminal(t, audits, events, "error")
		require.Equal(t, "good1-good2", a.Stdout)
		require.EqualValues(t, 11, a.TotalBytes)
	})

	t.Run("racing_local_audit_with_nested_stop_preserves_inline_output_and_sink", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			close(entered)
			<-release
			return ToolResult{Stop: true}, CallbackError{}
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

		exit2 := 2
		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:      "error",
			FailureKind: string(ProgramFailureExit),
			ExitCode:    &exit2,
			Error:       "exit 2",
			Output:      "race-stop-inline",
			TotalBytes:  16,
			DurationMS:  6,
		})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		time.Sleep(20 * time.Millisecond)
		close(release)

		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.Stop)
		send(t, conn, `{"kind":"stopped"}`)

		res := <-done
		require.NoError(t, res.err)
		require.True(t, res.result.Stopped)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 1, Stream: "stdout", Data: "race-stop-inline"}, sinkChunks[0])

		a := collectLocalTerminal(t, audits, events, "stopped")
		require.Equal(t, "race-stop-inline", a.Output)
		require.EqualValues(t, 16, a.TotalBytes)
		require.EqualValues(t, 16, a.ObservedBytes)
		require.Equal(t, string(ProgramFailureExit), a.FailureKind)
		require.NotNil(t, a.ExitCode)
		require.Equal(t, 2, *a.ExitCode)
		require.Equal(t, "exit 2", a.Error)
		require.EqualValues(t, 6, a.DurationMS)
	})

	t.Run("racing_local_audit_with_nested_fault_preserves_inline_output_and_sink", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			close(entered)
			<-release
			return ToolResult{}, CallbackError{Independent: errors.New("db down")}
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

		auditBody, _ := json.Marshal(LocalAuditPayload{
			Status:       "ok",
			Output:       "race-fault-inline",
			TotalBytes:   22,
			DroppedBytes: 5,
			DurationMS:   4,
		})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		time.Sleep(20 * time.Millisecond)
		close(release)

		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.Equal(t, "refuse", r3.Kind)
		send(t, conn, `{"kind":"failure","reason":"refused"}`)

		res := <-done
		require.ErrorIs(t, res.err, ErrTool)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, OutputChunk{CallID: "c1", ProgramID: spec.ProgramID, Seq: 1, Stream: "stdout", Data: "race-fault-inline"}, sinkChunks[0])

		a := collectLocalTerminal(t, audits, events, "error")
		require.Equal(t, "race-fault-inline", a.Output)
		require.EqualValues(t, 22, a.TotalBytes)
		require.EqualValues(t, 22, a.ObservedBytes)
		require.EqualValues(t, 5, a.DroppedBytes)
		require.True(t, a.AuditTruncated)
		require.EqualValues(t, 4, a.DurationMS)
	})

	t.Run("racing_local_audit_with_terminal_frame_preserves_inline_output", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			close(entered)
			<-release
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

		progCall, _ := json.Marshal(Event{
			Kind:       "tool",
			ID:         3,
			Name:       "lookup",
			Body:       json.RawMessage(`{}`),
			Provenance: &ToolProvenance{ModelCallID: "c1", ProgramID: spec.ProgramID},
		})
		send(t, conn, string(progCall))
		<-entered

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "race-oom-inline", TotalBytes: 15, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		// Immediately send terminal failure so readWorker marks terminal=true before <-active completes.
		send(t, conn, `{"kind":"failure","reason":"oom","evidence":{"signal":9,"sent":false,"before":1,"after":2}}`)
		time.Sleep(20 * time.Millisecond)
		close(release)

		res := <-done
		require.ErrorIs(t, res.err, ErrOOM)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, "race-oom-inline", sinkChunks[0].Data)

		a := collectLocalTerminal(t, audits, events, "error")
		require.Equal(t, "race-oom-inline", a.Output)
		require.EqualValues(t, 15, a.TotalBytes)
	})

	t.Run("local_pending_authority_revoke_preserves_inline_local_audit", func(t *testing.T) {
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		g := &grant{}
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, noTool, g)
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.True(t, r2.Local)

		g.lost.Store(true)
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "revoke-inline", TotalBytes: 13, DurationMS: 2})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))

		res := <-done
		require.ErrorIs(t, res.err, ErrLease)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, "revoke-inline", sinkChunks[0].Data)

		a := collectLocalTerminal(t, audits, events, "canceled")
		require.Equal(t, "revoke-inline", a.Output)
		require.EqualValues(t, 13, a.TotalBytes)
	})

	t.Run("local_exit_during_nested_stop_then_crossing_output_and_audit", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		var mu sync.Mutex
		var sinkChunks []OutputChunk
		var audits []LocalToolAudit
		var events []CodeEvent
		cm := &CodeMode{
			LocalTools: []string{LocalToolExecPython},
			Grant: &ProgramGrant{
				Tools:    map[string]json.RawMessage{"lookup": nil},
				MaxCalls: 1,
				Timeout:  time.Second,
			},
			Output: OutputConfig{
				MaxModelBytes: 256,
				MaxAuditBytes: 1024,
				OutputSink: func(ch OutputChunk) {
					mu.Lock()
					sinkChunks = append(sinkChunks, ch)
					mu.Unlock()
				},
			},
			OnAudit: func(a LocalToolAudit) { mu.Lock(); audits = append(audits, a); mu.Unlock() },
			OnEvent: func(e CodeEvent) { mu.Lock(); events = append(events, e); mu.Unlock() },
		}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
		}
		tool := func(context.Context, Call) (ToolResult, CallbackError) {
			close(entered)
			<-release
			return ToolResult{Stop: true}, CallbackError{}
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

		exitEv, _ := encodeFrame(Event{Kind: "local_exit", ID: 2})
		send(t, conn, string(exitEv))
		time.Sleep(20 * time.Millisecond)
		close(release)

		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.Stop)

		ch1, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: "drained-after-exit"})
		send(t, conn, string(ch1))
		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", TotalBytes: 18, DurationMS: 3})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 4, Name: LocalToolExecPython, Body: auditBody})
		send(t, conn, string(auditFrame))
		send(t, conn, `{"kind":"stopped"}`)

		res := <-done
		require.NoError(t, res.err)
		require.True(t, res.result.Stopped)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, sinkChunks, 1)
		require.Equal(t, "drained-after-exit", sinkChunks[0].Data)

		a := collectLocalTerminal(t, audits, events, "stopped")
		require.Equal(t, "drained-after-exit", a.Stdout)
		require.EqualValues(t, 18, a.TotalBytes)
		require.EqualValues(t, 3, a.DurationMS)
	})
}
