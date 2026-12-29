package agenttether

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// E6. Every program failure kind (exit_error, timeout, oom, limit_killed)
// comes back to the model as a structured tool error with IsError=true and
// Reason set, does NOT fail the attempt, and lets the model retry and succeed
// within the same attempt.
func TestProgramFailuresReturnedAsStructuredToolErrors(t *testing.T) {
	exit42 := 42
	sig9 := 9
	sig24 := 24
	cases := []struct {
		name     string
		kind     ProgramFailureKind
		exitCode *int
		signal   *int
		msg      string
		stderr   string
	}{
		{"non_zero_exit", ProgramFailureExit, &exit42, nil, "program exited with status 42", "ZeroDivisionError"},
		{"timeout", ProgramFailureTimeout, nil, nil, "program exceeded 250ms timeout", ""},
		{"oom", ProgramFailureOOM, nil, &sig9, "program terminated by child cgroup memory limit (OOM)", ""},
		{"limit_killed", ProgramFailureLimit, nil, &sig24, "program killed by resource limit (SIGXCPU)", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{
				Instructions: "Run python and recover from failures.",
				Parts:        []string{"Compute"},
				Model:        "host-selected",
				MaxTokens:    64,
				MaxTurns:     3,
				Tools: []Definition{
					{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
				},
			}

			var audits []LocalToolAudit
			var firstResult, secondResult ToolResult
			var observedErr ProgramToolError
			var sawStructured bool

			cm := &CodeMode{
				LocalTools: []string{LocalToolExecPython},
				Runtime:    RuntimePython,
				OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			}

			model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
				switch len(c.History) {
				case 0:
					return Answer{Call: &Call{ID: "try_1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"bad()"}`)}}, CallbackError{}
				case 1:
					// Model inspects structured tool error and retries.
					firstResult = c.History[0].Result
					observedErr, sawStructured = ParseProgramToolError(firstResult)
					return Answer{Call: &Call{ID: "try_2", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"print('ok')"}`)}}, CallbackError{}
				default:
					secondResult = c.History[1].Result
					return Answer{Text: "recovered from " + string(tc.kind)}, CallbackError{}
				}
			}

			conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})

			// Turn 1: model issues failing program.
			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))

			send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"bad()"}}`)
			var r2 Response
			require.NoError(t, dec.Decode(&r2))
			require.True(t, r2.Local)

			if tc.stderr != "" {
				outFrame, _ := json.Marshal(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stderr", Data: tc.stderr})
				send(t, conn, string(outFrame))
			}

			auditBody, err := json.Marshal(LocalAuditPayload{
				Status:      "error",
				FailureKind: string(tc.kind),
				ExitCode:    tc.exitCode,
				Signal:      tc.signal,
				Error:       tc.msg,
				DurationMS:  12,
			})
			require.NoError(t, err)
			auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
			send(t, conn, string(auditFrame))

			var r3 Response
			require.NoError(t, dec.Decode(&r3))
			require.Equal(t, "reply", r3.Kind)
			require.True(t, r3.IsError, "expected reply frame to carry is_error=true")

			// Turn 2: model sees error and retries with working program.
			send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
			var r4 Response
			require.NoError(t, dec.Decode(&r4))
			require.False(t, r4.Final)

			send(t, conn, `{"kind":"tool","id":5,"name":"exec_python","body":{"code":"print('ok')"}}`)
			var r5 Response
			require.NoError(t, dec.Decode(&r5))
			require.True(t, r5.Local)

			okBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "ok\n", DurationMS: 3})
			okFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 6, Name: LocalToolExecPython, Body: okBody})
			send(t, conn, string(okFrame))
			var r6 Response
			require.NoError(t, dec.Decode(&r6))
			require.Equal(t, "reply", r6.Kind)
			require.False(t, r6.IsError)

			// Turn 3: final answer.
			send(t, conn, `{"kind":"infer","id":7,"route":"inference","query":"none","body":{"valid":true}}`)
			var r7 Response
			require.NoError(t, dec.Decode(&r7))
			require.True(t, r7.Final)
			send(t, conn, exitFrame)

			res := <-done
			require.NoError(t, res.err)
			require.Equal(t, "recovered from "+string(tc.kind), res.result.Text)
			require.True(t, firstResult.IsError)
			require.NotEmpty(t, firstResult.Structured)
			require.False(t, secondResult.IsError)
			require.Equal(t, "ok\n", secondResult.Text)
			require.True(t, sawStructured)
			require.True(t, observedErr.IsError)
			require.Equal(t, tc.kind, observedErr.Reason)
			require.Equal(t, tc.msg, observedErr.Message)
			if tc.exitCode != nil {
				require.NotNil(t, observedErr.ExitCode)
				require.Equal(t, *tc.exitCode, *observedErr.ExitCode)
			}
			if tc.signal != nil {
				require.NotNil(t, observedErr.Signal)
				require.Equal(t, *tc.signal, *observedErr.Signal)
			}
			if tc.stderr != "" {
				require.Equal(t, tc.stderr, observedErr.Stderr)
			}
			require.Len(t, audits, 2)
			require.Equal(t, string(tc.kind), audits[0].FailureKind)
			require.Equal(t, "ok", audits[1].Status)
		})
	}
}

// E6. Real Python non-zero exit (sys.exit(7)) returns exit_error with exit_code=7
// and allows the model to fix its code and succeed in the same attempt.
func TestRealPythonNonZeroExitRecovery(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: t.TempDir(),
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     2 * time.Second,
		},
	})
	require.NoError(t, err)
	defer execer.Destroy()

	bad := execer.Run(t.Context(), "import sys\nprint('oops', file=sys.stderr)\nsys.exit(7)\n")
	require.False(t, bad.OK)
	require.Equal(t, string(ProgramFailureExit), bad.FailureKind)
	require.NotNil(t, bad.ExitCode)
	require.Equal(t, 7, *bad.ExitCode)
	require.Contains(t, bad.Stderr, "oops")

	good := execer.Run(t.Context(), "print(2 + 2)\n")
	require.True(t, good.OK)
	require.Equal(t, "4\n", good.Stdout)
}

// E6. DecodeResponse accepts is_error on reply frames and rejects invalid combinations.
func TestDecodeResponseIsError(t *testing.T) {
	r, err := DecodeResponse([]byte(`{"kind":"reply","id":3,"body":"{\"is_error\":true}","is_error":true}`))
	require.NoError(t, err)
	require.True(t, r.IsError)

	// is_error=false must not be sent as an explicit key.
	_, err = DecodeResponse([]byte(`{"kind":"reply","id":3,"body":"ok","is_error":false}`))
	require.ErrorIs(t, err, ErrFrame)

	// is_error combined with final is rejected.
	_, err = DecodeResponse([]byte(`{"kind":"reply","id":3,"body":"ok","is_error":true,"final":true}`))
	require.ErrorIs(t, err, ErrFrame)
}

const claudeCounterText = "<system-reminder>\n<total_tokens>1000 tokens left</total_tokens>\n</system-reminder>"

// claudeWireContent builds a tool result's content as Claude Code sends
// it: a string for a failed or blank result, two text blocks for any other.
func claudeWireContent(text string, isError bool, tool string) any {
	trimmed := strings.TrimSpace(text)
	switch {
	case isError && trimmed == "":
		return "Command failed with no output\n\n" + claudeCounterText
	case isError:
		return trimmed + "\n\n" + claudeCounterText
	case trimmed == "":
		return "(" + tool + " completed with no output)\n\n" + claudeCounterText
	}
	return []map[string]any{{"type": "text", "text": text + "\n"}, {"type": "text", "text": claudeCounterText}}
}

// G2. The texts Claude Code writes itself, following those captured from
// the pinned image. TestToolResultShapesReachTheNextTurn checks them against the real CLI.
func TestClaudeResultString(t *testing.T) {
	long := strings.Repeat("a", 9000) + strings.Repeat("b", 9000)
	cut := strings.Repeat("a", 5000) + "\n\n... [8000 characters truncated] ...\n\n" + strings.Repeat("b", 5000)
	for name, tc := range map[string]struct {
		result ToolResult
		want   string
		single bool
	}{
		"text":                  {ToolResult{Text: "x"}, "", false},
		"empty":                 {ToolResult{}, "(mcp__tools__lookup completed with no output)", true},
		"blank":                 {ToolResult{Text: " \n\ufeff"}, "(mcp__tools__lookup completed with no output)", true},
		"error":                 {ToolResult{Text: "  x \n\n", IsError: true}, "x", true},
		"empty error":           {ToolResult{IsError: true}, "Command failed with no output", true},
		"next line is not trim": {ToolResult{Text: "x\u0085", IsError: true}, "x\u0085", true},
		"longest whole error":   {ToolResult{Text: long[:11024], IsError: true}, long[:11024], true},
		"shortest cut error":    {ToolResult{Text: long[:11025], IsError: true}, long[:5000] + "\n\n... [1025 characters truncated] ...\n\n" + long[6025:11025], true},
		"long error":            {ToolResult{Text: long, IsError: true}, cut, true},
		"counted in UTF-16":     {ToolResult{Text: strings.Repeat("\U0001f600", 5513), IsError: true}, strings.Repeat("\U0001f600", 2500) + "\n\n... [1026 characters truncated] ...\n\n" + strings.Repeat("\U0001f600", 2500), true},
	} {
		t.Run(name, func(t *testing.T) {
			got, single := claudeResultString(tc.result, "mcp__tools__lookup")
			require.Equal(t, tc.single, single)
			require.Equal(t, tc.want, got)
		})
	}
}

// G2/E6. Claude history verification must require is_error=true when the host
// recorded a failed tool result (rejecting omission, false, or null), and
// reject any is_error key when the host recorded a non-error tool result.
func TestClaudeHistoryVerificationRequiresRecordedIsErrorFlag(t *testing.T) {
	policy, _, err := LoadPolicyForArch("claude-code", "arm64")
	require.NoError(t, err)
	codec := &wireCodec{policy: policy, label: "claude-sonnet-4-6"}

	buildMessages := func(resultBlock map[string]any) []fields {
		raw, err := json.Marshal([]map[string]any{
			{"role": "user", "content": []map[string]any{}},
			{
				"role": "assistant",
				"content": []map[string]any{
					{
						"type":  "tool_use",
						"id":    "call_1",
						"name":  codec.ToolName(LocalToolExecPython),
						"input": map[string]any{"code": "bad()"},
					},
				},
			},
			{
				"role":    "user",
				"content": []map[string]any{resultBlock},
			},
		})
		require.NoError(t, err)
		var msgs []fields
		require.NoError(t, json.Unmarshal(raw, &msgs))
		return msgs
	}

	makeResultBlock := func(text string, hasIsError bool, isErrorVal any) map[string]any {
		blk := map[string]any{
			"type":        "tool_result",
			"tool_use_id": "call_1",
			"content":     claudeWireContent(text, isErrorVal == true, codec.ToolName(LocalToolExecPython)),
		}
		if hasIsError {
			blk["is_error"] = isErrorVal
		}
		return blk
	}

	makeHistory := func(isErr bool, text string) []Exchange {
		return []Exchange{{
			Answer: Answer{Call: &Call{
				ID:        "call_1",
				Name:      LocalToolExecPython,
				Arguments: json.RawMessage(`{"code":"bad()"}`),
			}},
			Result: ToolResult{Text: text, IsError: isErr},
		}}
	}

	errText := `{"is_error":true,"reason":"exit_error"}`
	errHist := makeHistory(true, errText)

	t.Run("failed_result_with_is_error_true_accepted", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock(errText, true, true))
		require.NoError(t, codec.verifyClaudeHistory(msgs, errHist, MaxFrame))
	})

	t.Run("failed_result_with_omitted_is_error_rejected", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock(errText, false, nil))
		err := codec.verifyClaudeHistory(msgs, errHist, MaxFrame)
		require.ErrorIs(t, err, ErrRequest)
		var rf *RequestFault
		require.ErrorAs(t, err, &rf)
		require.Equal(t, "result", rf.Category)
	})

	t.Run("failed_result_with_is_error_false_rejected", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock(errText, true, false))
		require.ErrorIs(t, codec.verifyClaudeHistory(msgs, errHist, MaxFrame), ErrRequest)
	})

	t.Run("failed_result_with_is_error_null_rejected", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock(errText, true, nil))
		require.ErrorIs(t, codec.verifyClaudeHistory(msgs, errHist, MaxFrame), ErrRequest)
	})

	for name, content := range map[string]any{
		"changed text":     "other\n\n" + claudeCounterText,
		"added text":       errText + " more\n\n" + claudeCounterText,
		"no counter":       errText,
		"text after":       errText + "\n\n" + claudeCounterText + "\nmore",
		"text blocks":      []map[string]any{{"type": "text", "text": errText + "\n"}, {"type": "text", "text": claudeCounterText}},
		"claims no output": "Command failed with no output\n\n" + claudeCounterText,
	} {
		t.Run("failed_result_rejected/"+name, func(t *testing.T) {
			block := makeResultBlock(errText, true, true)
			block["content"] = content
			var rf *RequestFault
			require.ErrorAs(t, codec.verifyClaudeHistory(buildMessages(block), errHist, MaxFrame), &rf)
			require.Equal(t, "result text", rf.Category)
		})
	}

	okHist := makeHistory(false, "ok")

	t.Run("ok_result_claimed_empty_rejected", func(t *testing.T) {
		block := makeResultBlock("", false, nil)
		require.ErrorIs(t, codec.verifyClaudeHistory(buildMessages(block), okHist, MaxFrame), ErrRequest)
	})

	t.Run("ok_result_without_is_error_accepted", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock("ok", false, nil))
		require.NoError(t, codec.verifyClaudeHistory(msgs, okHist, MaxFrame))
	})

	t.Run("ok_result_with_is_error_true_rejected", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock("ok", true, true))
		require.ErrorIs(t, codec.verifyClaudeHistory(msgs, okHist, MaxFrame), ErrRequest)
	})

	t.Run("ok_result_with_is_error_false_rejected", func(t *testing.T) {
		msgs := buildMessages(makeResultBlock("ok", true, false))
		require.ErrorIs(t, codec.verifyClaudeHistory(msgs, okHist, MaxFrame), ErrRequest)
	})
}

// E5/E6. OutputConfig must enforce a minimum MaxModelBytes envelope sufficient
// to encode every structured ProgramToolError failure kind without turning a
// recoverable program error into an attempt refusal.
func TestMinModelOutputEnvelopeAndAllFailureKindsAtBoundary(t *testing.T) {
	const minEnvelope = MinAllowedModelOutput

	t.Run("rejects_below_minimum_before_launch", func(t *testing.T) {
		for _, bad := range []int{-1, 1, 16, 128, minEnvelope - 1} {
			_, err := (OutputConfig{MaxModelBytes: bad}).normalizeAndValidate()
			require.ErrorIs(t, err, ErrConfig, "max_model_bytes=%d should be rejected", bad)

			digest := "sha256:" + strings.Repeat("a", 64)
			h := Host{
				Profile: Profile{
					ID:         "fixture",
					Policy:     digest,
					Runtime:    runcForTest,
					LocalTools: []string{LocalToolExecPython},
					Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
					Starter:    syntheticStarter{make(chan net.Conn, 1)},
					Codec:      syntheticCodec{},
				},
				CodeMode: &CodeMode{
					LocalTools: []string{LocalToolExecPython},
					Output:     OutputConfig{MaxModelBytes: bad},
				},
				Model:     finalModel,
				Tool:      noTool,
				Authority: &grant{},
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			_, runErr := h.Run(ctx, sample())
			cancel()
			require.ErrorIs(t, runErr, ErrConfig, "Host.Run with max_model_bytes=%d should fail before launch", bad)
		}

		cfg, err := (OutputConfig{MaxModelBytes: minEnvelope}).normalizeAndValidate()
		require.NoError(t, err)
		require.Equal(t, minEnvelope, cfg.MaxModelBytes)
	})

	t.Run("worst_case_envelope_fits_all_failure_kinds", func(t *testing.T) {
		worstInt := math.MinInt
		kinds := []ProgramFailureKind{
			ProgramFailureExit,
			ProgramFailureTimeout,
			ProgramFailureOOM,
			ProgramFailureLimit,
			ProgramFailureSignal,
		}
		for _, kind := range kinds {
			t.Run(string(kind), func(t *testing.T) {
				raw, got, err := formatProgramToolError(ProgramToolError{
					IsError:       true,
					Reason:        kind,
					Message:       strings.Repeat("boom\x00\"detail\" ", 40),
					ExitCode:      &worstInt,
					Signal:        &worstInt,
					Stdout:        strings.Repeat("stdout-noise\n", 100),
					Stderr:        strings.Repeat("stderr-noise\n", 100),
					TotalBytes:    math.MaxInt64,
					ReturnedBytes: 2600,
					DroppedBytes:  math.MaxInt64,
					DurationMS:    math.MaxInt64,
				}, minEnvelope, 3)
				require.NoError(t, err)
				require.LessOrEqual(t, len(raw), minEnvelope)
				parsed, ok := ParseProgramToolError(ToolResult{Text: string(raw), IsError: true, Structured: raw})
				require.True(t, ok)
				require.Equal(t, kind, parsed.Reason)
				require.True(t, parsed.IsError)
				require.True(t, parsed.Truncated)
				require.Equal(t, got.Reason, parsed.Reason)
			})
		}
	})

	t.Run("end_to_end_recovery_at_minimum_boundary_for_every_failure_kind", func(t *testing.T) {
		exit137 := 137
		sig9 := 9
		sig15 := 15
		sig24 := 24
		cases := []struct {
			kind     ProgramFailureKind
			exitCode *int
			signal   *int
			msg      string
		}{
			{ProgramFailureExit, &exit137, nil, strings.Repeat("exit error detail ", 20)},
			{ProgramFailureTimeout, nil, nil, strings.Repeat("timeout detail ", 20)},
			{ProgramFailureOOM, nil, &sig9, strings.Repeat("oom killed detail ", 20)},
			{ProgramFailureLimit, nil, &sig24, strings.Repeat("limit killed detail ", 20)},
			{ProgramFailureSignal, nil, &sig15, strings.Repeat("signal terminated detail ", 20)},
		}

		for _, tc := range cases {
			t.Run(string(tc.kind), func(t *testing.T) {
				in := Input{
					Instructions: "Run python at minimum model output envelope.",
					Parts:        []string{"Compute"},
					Model:        "host-selected",
					MaxTokens:    64,
					MaxTurns:     3,
					Tools: []Definition{
						{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
					},
				}
				var firstResult ToolResult
				var gotErr ProgramToolError
				var sawStructured bool
				cm := &CodeMode{
					LocalTools: []string{LocalToolExecPython},
					Runtime:    RuntimePython,
					Output: OutputConfig{
						MaxModelBytes: minEnvelope,
						MaxAuditBytes: 1 << 20,
					},
				}
				model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
					switch len(c.History) {
					case 0:
						return Answer{Call: &Call{ID: "try_1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"fail()"}`)}}, CallbackError{}
					case 1:
						firstResult = c.History[0].Result
						gotErr, sawStructured = ParseProgramToolError(firstResult)
						return Answer{Text: "recovered-" + string(tc.kind)}, CallbackError{}
					default:
						return Answer{Text: "unexpected"}, CallbackError{}
					}
				}
				conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
				send(t, conn, inferFrame)
				var r1 Response
				require.NoError(t, dec.Decode(&r1))
				send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"fail()"}}`)
				var r2 Response
				require.NoError(t, dec.Decode(&r2))
				require.True(t, r2.Local)

				chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stderr", Data: strings.Repeat("E", 4096)})
				send(t, conn, string(chunk))

				auditBody, err := json.Marshal(LocalAuditPayload{
					Status:       "error",
					FailureKind:  string(tc.kind),
					ExitCode:     tc.exitCode,
					Signal:       tc.signal,
					Error:        tc.msg,
					TotalBytes:   1 << 30,
					DroppedBytes: (1 << 30) - 4096,
					DurationMS:   123456,
				})
				require.NoError(t, err)
				auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
				send(t, conn, string(auditFrame))

				var r3 Response
				require.NoError(t, dec.Decode(&r3))
				require.Equal(t, "reply", r3.Kind, "recoverable program failure must not become attempt refusal")
				require.True(t, r3.IsError)

				send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
				var r4 Response
				require.NoError(t, dec.Decode(&r4))
				require.True(t, r4.Final)
				send(t, conn, exitFrame)

				res := <-done
				require.NoError(t, res.err)
				require.Equal(t, "recovered-"+string(tc.kind), res.result.Text)
				require.True(t, firstResult.IsError)
				require.LessOrEqual(t, len(firstResult.Text), minEnvelope)
				require.True(t, sawStructured)
				require.Equal(t, tc.kind, gotErr.Reason)
				require.True(t, gotErr.Truncated)
			})
		}
	})
}

// Terminal local_audit validation must reject contradictory success/failure
// evidence, inconsistent byte totals, contradictory observed_bytes, and
// simultaneous inline + streamed output before committing history.
func TestLocalAuditPayloadValidationRejectsContradictions(t *testing.T) {
	exit0 := 0
	exit1 := 1
	sig9 := 9
	sig15 := 15

	cases := []struct {
		name    string
		stream  string
		payload LocalAuditPayload
	}{
		{"ok_with_failure_kind", "", LocalAuditPayload{Status: "ok", FailureKind: "timeout", DurationMS: 1}},
		{"ok_with_error_message", "", LocalAuditPayload{Status: "ok", Error: "failed", DurationMS: 1}},
		{"ok_with_nonzero_exit_code", "", LocalAuditPayload{Status: "ok", ExitCode: &exit1, DurationMS: 1}},
		{"ok_with_signal", "", LocalAuditPayload{Status: "ok", Signal: &sig9, DurationMS: 1}},
		{"error_with_zero_exit_code", "", LocalAuditPayload{Status: "error", FailureKind: "exit_error", ExitCode: &exit0, Error: "bad", DurationMS: 1}},
		{"error_with_both_exit_and_signal", "", LocalAuditPayload{Status: "error", FailureKind: "limit_killed", ExitCode: &exit1, Signal: &sig9, Error: "bad", DurationMS: 1}},
		{"error_signal_without_signal_num", "", LocalAuditPayload{Status: "error", FailureKind: "signal", Error: "killed", DurationMS: 1}},
		{"error_exit_with_signal", "", LocalAuditPayload{Status: "error", FailureKind: "exit_error", Signal: &sig9, Error: "killed", DurationMS: 1}},
		{"error_oom_with_non_sigkill", "", LocalAuditPayload{Status: "error", FailureKind: "oom", Signal: &sig15, Error: "oom", DurationMS: 1}},
		{"error_timeout_with_exit_code", "", LocalAuditPayload{Status: "error", FailureKind: "timeout", ExitCode: &exit1, Error: "timeout", DurationMS: 1}},
		{"error_without_kind_or_message", "", LocalAuditPayload{Status: "error", DurationMS: 1}},
		{"simultaneous_streamed_and_inline_output", "streamed", LocalAuditPayload{Status: "ok", Output: "inline", TotalBytes: 14, DurationMS: 1}},
		{"inflated_total_bytes_streamed", "abcd", LocalAuditPayload{Status: "ok", TotalBytes: 999, DurationMS: 1}},
		{"underreported_total_bytes_streamed", "abcd", LocalAuditPayload{Status: "ok", TotalBytes: 2, DurationMS: 1}},
		{"inflated_total_bytes_inline", "", LocalAuditPayload{Status: "ok", Output: "abcd", TotalBytes: 999, DurationMS: 1}},
		{"dropped_bytes_without_matching_total", "abcd", LocalAuditPayload{Status: "error", FailureKind: "limit_killed", Error: "limit", DroppedBytes: 10, TotalBytes: 0, DurationMS: 1}},
		{"observed_bytes_nonzero_with_zero_total", "", LocalAuditPayload{Status: "ok", ObservedBytes: 10, DurationMS: 1}},
		{"observed_bytes_impossible_utf8_expansion", "0123456789", LocalAuditPayload{Status: "ok", TotalBytes: 10, ObservedBytes: 2, DurationMS: 1}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{
				Instructions: "Run python.",
				Parts:        []string{"Run"},
				Model:        "host-selected",
				MaxTokens:    64,
				MaxTurns:     3,
				Tools: []Definition{
					{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
				},
			}
			var audits []LocalToolAudit
			historyTurns := 0
			cm := &CodeMode{
				LocalTools: []string{LocalToolExecPython},
				OnAudit:    func(a LocalToolAudit) { audits = append(audits, a) },
			}
			model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
				historyTurns = len(c.History)
				if len(c.History) == 0 {
					return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"pass"}`)}}, CallbackError{}
				}
				return Answer{Text: "unexpected"}, CallbackError{}
			}
			conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"pass"}}`)
			var r2 Response
			require.NoError(t, dec.Decode(&r2))
			require.True(t, r2.Local)

			if tc.stream != "" {
				chunk, _ := encodeFrame(Event{Kind: "local_output", ID: 2, Seq: 1, Stream: "stdout", Data: tc.stream})
				send(t, conn, string(chunk))
			}

			auditBody, err := json.Marshal(tc.payload)
			require.NoError(t, err)
			auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
			send(t, conn, string(auditFrame))

			res := <-done
			require.ErrorIs(t, res.err, ErrFrame, "contradictory local_audit must fail with ErrFrame")
			require.Equal(t, 0, historyTurns, "invalid local_audit must not commit history")
			require.Len(t, audits, 1)
			require.Equal(t, "error", audits[0].Status)
		})
	}
}

// G2. Ordinary host-tool ToolResult.IsError must propagate onto the wire
// reply frame (so MCP relay sets isError=true and Claude CLI emits is_error=true
// on the next request's tool_result block, matching recorded history).
func TestOrdinaryHostToolIsErrorPropagatesToReplyAndClaudeHistory(t *testing.T) {
	policy, _, err := LoadPolicy("claude")
	require.NoError(t, err)
	claudeCodec := &wireCodec{policy: policy, label: "claude-sonnet-4-6"}

	for _, tc := range []struct {
		name     string
		toolRes  ToolResult
		wantErr  bool
		wantStop bool
	}{
		{name: "error_with_text", toolRes: ToolResult{Text: "not found", IsError: true}, wantErr: true},
		{name: "error_empty_text", toolRes: ToolResult{Text: "", IsError: true}, wantErr: true},
		{name: "success_empty_text", toolRes: ToolResult{}},
		{name: "success_without_error", toolRes: ToolResult{Text: "found", IsError: false}, wantErr: false},
		{name: "stop_with_is_error_omits_wire_is_error", toolRes: ToolResult{Text: "question", Stop: true, IsError: true}, wantStop: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{
				Instructions: "Call lookup.",
				Parts:        []string{"Look up item"},
				Model:        "claude-sonnet-4-6",
				MaxTokens:    64,
				MaxTurns:     3,
				Tools: []Definition{
					{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)},
				},
			}
			var recordedResult ToolResult
			model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
				if len(c.History) == 0 {
					return Answer{Call: &Call{
						ID:        "toolu_1",
						Name:      "lookup",
						Arguments: json.RawMessage(`{"q":"x"}`),
					}}, CallbackError{}
				}
				recordedResult = c.History[0].Result
				return Answer{Text: "done"}, CallbackError{}
			}
			tool := func(_ context.Context, _ Call) (ToolResult, CallbackError) {
				return tc.toolRes, CallbackError{}
			}

			// Use a test codec that delegates history verification to the real
			// Claude verifyClaudeHistory when turn 2 supplies messages.
			historyCodec := &claudeHistoryDelegateCodec{claude: claudeCodec}
			digest := "sha256:" + strings.Repeat("a", 64)
			h := Host{
				Profile: Profile{
					ID: "claude", Policy: digest, Runtime: runcForTest,
					Config: Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
					Codec:  historyCodec,
				},
				Authority: &grant{},
				Model:     model,
				Tool:      tool,
			}
			conn, dec, done := sessionWithHost(t, h, in)

			send(t, conn, inferFrame)
			var r1 Response
			require.NoError(t, dec.Decode(&r1))
			require.Equal(t, "reply", r1.Kind)

			send(t, conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"x"}}`)
			var rawR2 json.RawMessage
			require.NoError(t, dec.Decode(&rawR2))
			r2, err := DecodeResponse(rawR2)
			require.NoError(t, err)
			require.Equal(t, "reply", r2.Kind)
			if tc.wantStop {
				require.True(t, r2.Stop)
				require.False(t, r2.IsError)
				send(t, conn, `{"kind":"stopped"}`)
				res := <-done
				require.NoError(t, res.err)
				require.True(t, res.result.Stopped)
				return
			}
			require.Equal(t, tc.wantErr, r2.IsError, "ordinary host tool reply must propagate ToolResult.IsError on the wire")

			var bodyText string
			require.NoError(t, json.Unmarshal(r2.Body, &bodyText))
			require.Equal(t, tc.toolRes.Text, bodyText)

			// Reconstruct the Claude CLI's next tool_result block faithfully from
			// the wire reply's is_error flag (as MCP relay -> Claude CLI does).
			resultBlock := map[string]any{
				"type":        "tool_result",
				"tool_use_id": "toolu_1",
				"content":     claudeWireContent(bodyText, r2.IsError, claudeCodec.ToolName("lookup")),
			}
			if r2.IsError {
				resultBlock["is_error"] = true
			}
			turn2Body, err := json.Marshal(map[string]any{
				"messages": []map[string]any{
					{"role": "user", "content": []map[string]any{}},
					{
						"role": "assistant",
						"content": []map[string]any{
							{
								"type":  "tool_use",
								"id":    "toolu_1",
								"name":  claudeCodec.ToolName("lookup"),
								"input": map[string]any{"q": "x"},
							},
						},
					},
					{"role": "user", "content": []map[string]any{resultBlock}},
				},
			})
			require.NoError(t, err)
			infer2, err := json.Marshal(Event{Kind: "infer", ID: 3, Route: "inference", Query: "none", Body: turn2Body})
			require.NoError(t, err)
			send(t, conn, string(infer2))

			var r3 Response
			require.NoError(t, dec.Decode(&r3))
			require.Equal(t, "reply", r3.Kind, "Claude history verification must accept turn 2 built from wire reply")
			require.True(t, r3.Final)
			send(t, conn, exitFrame)

			res := <-done
			require.NoError(t, res.err)
			require.Equal(t, "done", res.result.Text)
			require.Equal(t, tc.wantErr, recordedResult.IsError)
			require.Equal(t, tc.toolRes.Text, recordedResult.Text)
		})
	}
}

type claudeHistoryDelegateCodec struct {
	claude *wireCodec
}

func (c *claudeHistoryDelegateCodec) ToolName(name string) string { return c.claude.ToolName(name) }
func (c *claudeHistoryDelegateCodec) Encode(a Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}
func (c *claudeHistoryDelegateCodec) Verify(_, _ string, body json.RawMessage, expected Conversation) error {
	if len(expected.History) == 0 {
		return nil
	}
	var payload map[string]json.RawMessage
	if err := StrictDecode(body, &payload); err != nil {
		return err
	}
	return c.claude.verifyClaudeHistory(rows(payload["messages"]), expected.History, MaxFrame)
}

func sessionWithHost(t *testing.T, h Host, in Input) (net.Conn, *json.Decoder, <-chan completion) {
	t.Helper()
	peer := make(chan net.Conn, 1)
	h.Profile.Starter = syntheticStarter{peer}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	results := make(chan completion, 1)
	go func() {
		r, e := h.Run(ctx, in)
		results <- completion{r, e}
	}()
	select {
	case conn := <-peer:
		t.Cleanup(func() { conn.Close() })
		dec := json.NewDecoder(conn)
		var start Start
		require.NoError(t, dec.Decode(&start))
		require.Equal(t, "start", start.Kind)
		return conn, dec, results
	case r := <-results:
		t.Fatalf("Unexpected startup result: %v", r.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return nil, nil, nil
}
