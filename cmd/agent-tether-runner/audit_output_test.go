package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"unicode/utf8"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestFinalizeProgramAuditPropagatesFlushAndIncompleteCaptureErrors(t *testing.T) {
	t.Run("non_size_flush_error_fails_zero_exit_outcome", func(t *testing.T) {
		flushBoom := errors.New("chunk channel failed")
		budget := tether.NewOutputBudget(1024, nil)
		stdoutW := tether.NewOutputChunkWriterWithBudget("stdout", 64, budget, func(_, _, _ string) error {
			return flushBoom
		})
		stderrW := tether.NewOutputChunkWriterWithBudget("stderr", 64, budget, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("tail output"))
		require.NoError(t, err)

		zero := 0
		out := tether.ProgramOutcome{OK: true, ExitCode: &zero, DurationMS: 5}
		payload := finalizeProgramAudit(out, stdoutW, stderrW, budget, false)

		require.Equal(t, "error", payload.Status)
		require.Equal(t, string(tether.ProgramFailureExit), payload.FailureKind)
		require.Nil(t, payload.ExitCode)
		require.Contains(t, payload.Error, "chunk channel failed")
		require.EqualValues(t, len("tail output"), payload.DroppedBytes)
		require.EqualValues(t, len("tail output"), payload.TotalBytes)
		require.EqualValues(t, len("tail output"), payload.ObservedBytes)
	})

	t.Run("trailing_utf8_carry_flush_size_exceeded_clears_zero_exit_code", func(t *testing.T) {
		budget := tether.NewOutputBudget(4, nil)
		stdoutW := tether.NewOutputChunkWriterWithBudget("stdout", 64, budget, func(_, _, _ string) error {
			return nil
		})
		stderrW := tether.NewOutputChunkWriterWithBudget("stderr", 64, budget, func(_, _, _ string) error {
			return nil
		})
		// 3 ASCII bytes + 2 incomplete trailing UTF-8 bytes (5 raw bytes total > budget 4 on Flush).
		_, err := stdoutW.Write([]byte{'a', 'b', 'c', 0xf0, 0x9f})
		require.NoError(t, err)

		zero := 0
		out := tether.ProgramOutcome{OK: true, ExitCode: &zero, DurationMS: 3}
		payload := finalizeProgramAudit(out, stdoutW, stderrW, budget, false)

		require.Equal(t, "error", payload.Status)
		require.Equal(t, string(tether.ProgramFailureLimit), payload.FailureKind)
		require.Nil(t, payload.ExitCode)
		require.EqualValues(t, 4, stdoutW.TotalBytes())
		require.EqualValues(t, 1, payload.DroppedBytes)
		require.EqualValues(t, 5, payload.TotalBytes)
		require.EqualValues(t, 5, payload.ObservedBytes)
	})

	t.Run("incomplete_capture_outcome_never_reports_ok", func(t *testing.T) {
		budget := tether.NewOutputBudget(1024, nil)
		stdoutW := tether.NewOutputChunkWriterWithBudget("stdout", 64, budget, func(_, _, _ string) error {
			return nil
		})
		stderrW := tether.NewOutputChunkWriterWithBudget("stderr", 64, budget, func(_, _, _ string) error {
			return nil
		})
		out := tether.ProgramOutcome{
			OK:               false,
			OutputIncomplete: true,
			Err:              errors.New("pipe read EIO"),
			DurationMS:       4,
		}
		payload := finalizeProgramAudit(out, stdoutW, stderrW, budget, false)

		require.Equal(t, "error", payload.Status)
		require.Equal(t, string(tether.ProgramFailureExit), payload.FailureKind)
		require.Contains(t, payload.Error, "pipe read EIO")
	})
}

func TestFinalizeScratchAuditPropagatesFlushErrorAndReconcilesBytes(t *testing.T) {
	flushBoom := errors.New("scratch flush failed")
	stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
		return flushBoom
	})
	_, err := stdoutW.Write([]byte("partial"))
	require.NoError(t, err)

	payload := finalizeScratchAudit(stdoutW, int64(len("partial")), 0, nil, 2)
	require.Equal(t, "error", payload.Status)
	require.Contains(t, payload.Error, "scratch flush failed")
	require.EqualValues(t, 0, stdoutW.TotalBytes())
	require.EqualValues(t, len("partial"), payload.DroppedBytes)
	require.EqualValues(t, len("partial"), payload.TotalBytes)
}

func TestFinalizeScratchAuditValidatesStreamDroppedAgainstEmittedBytes(t *testing.T) {
	t.Run("consistent_stream_dropped_succeeds", func(t *testing.T) {
		stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("hello"))
		require.NoError(t, err)

		payload := finalizeScratchAudit(stdoutW, 20, 15, nil, 3)
		require.Equal(t, "ok", payload.Status)
		require.Empty(t, payload.Error)
		require.EqualValues(t, 20, payload.TotalBytes)
		require.EqualValues(t, 20, payload.ObservedBytes)
		require.EqualValues(t, 15, payload.DroppedBytes)
	})

	t.Run("mismatched_stream_dropped_reports_error_with_consistent_totals", func(t *testing.T) {
		stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("hello"))
		require.NoError(t, err)

		// streamTotal=20, emitted=5, but streamDropped=3 (does not match 20-5=15).
		payload := finalizeScratchAudit(stdoutW, 20, 3, nil, 3)
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, "accounting")
		require.EqualValues(t, 20, payload.TotalBytes)
		require.EqualValues(t, 15, payload.DroppedBytes)
	})

	t.Run("negative_stream_dropped_reports_error", func(t *testing.T) {
		stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("hello"))
		require.NoError(t, err)

		payload := finalizeScratchAudit(stdoutW, 5, -1, nil, 3)
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, "accounting")
		require.EqualValues(t, 5, payload.TotalBytes)
		require.EqualValues(t, 0, payload.DroppedBytes)
	})

	t.Run("write_error_retains_stream_dropped_bytes", func(t *testing.T) {
		stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("hello"))
		require.NoError(t, err)

		// Even if a caller reports streamTotal=5 (written) and streamDropped=15 with an error,
		// finalizeScratchAudit preserves the dropped bytes instead of ignoring streamDropped.
		payload := finalizeScratchAudit(stdoutW, 5, 15, errors.New("write failed"), 3)
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, "write failed")
		require.EqualValues(t, 20, payload.TotalBytes)
		require.EqualValues(t, 15, payload.DroppedBytes)
	})

	t.Run("incomplete_accounting_on_error_is_reported_not_silently_reconstructed", func(t *testing.T) {
		stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("hello"))
		require.NoError(t, err)

		// Caller discarded totals (0, 0) after partial streaming of 5 bytes with ErrUnicode.
		payload := finalizeScratchAudit(stdoutW, 0, 0, tether.ErrUnicode, 3)
		require.Equal(t, "error", payload.Status)
		require.Contains(t, payload.Error, tether.ErrUnicode.Error())
		require.Contains(t, payload.Error, "accounting")
		require.EqualValues(t, 5, payload.TotalBytes)
		require.EqualValues(t, 0, payload.DroppedBytes)
	})

	t.Run("partial_stream_error_with_accurate_file_size_preserves_totals", func(t *testing.T) {
		stdoutW := tether.NewOutputChunkWriter("stdout", 64, 1024, func(_, _, _ string) error {
			return nil
		})
		_, err := stdoutW.Write([]byte("hello"))
		require.NoError(t, err)

		payload := finalizeScratchAudit(stdoutW, 100, 95, tether.ErrUnicode, 3)
		require.Equal(t, "error", payload.Status)
		require.Equal(t, tether.ErrUnicode.Error(), payload.Error)
		require.EqualValues(t, 100, payload.TotalBytes)
		require.EqualValues(t, 100, payload.ObservedBytes)
		require.EqualValues(t, 95, payload.DroppedBytes)
	})
}

func TestClassifyBridgeSetupErrorMapsCapacityExhaustionToRecoverableToolError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"enospc", fmt.Errorf("create program bridge dir: %w", syscall.ENOSPC)},
		{"edquot", fmt.Errorf("create program lib dir: %w", syscall.EDQUOT)},
		{"wrapped_scratch_exhausted", fmt.Errorf("listen program tool socket: %w: %w", tether.ErrScratchExhausted, syscall.ENOSPC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, sandboxErr := classifyBridgeSetupError(tc.err, 7)
			require.NoError(t, sandboxErr, "scratch capacity exhaustion must not fail the attempt as a sandbox error")
			require.Equal(t, "error", payload.Status)
			require.Equal(t, string(tether.ProgramFailureLimit), payload.FailureKind)
			require.EqualValues(t, 7, payload.DurationMS)
			require.NotEmpty(t, payload.Error)
			require.Nil(t, payload.ExitCode)
			require.Nil(t, payload.Signal)
		})
	}

	for _, nonCap := range []error{
		fmt.Errorf("create program bridge dir: %w", syscall.EACCES),
		fmt.Errorf("open program bridge dir: %w", syscall.EROFS),
		errors.New("unexpected confinement failure"),
	} {
		t.Run(nonCap.Error(), func(t *testing.T) {
			_, sandboxErr := classifyBridgeSetupError(nonCap, 3)
			require.ErrorIs(t, sandboxErr, nonCap, "non-capacity bridge failures must stay fail-closed sandbox errors")
		})
	}
}

func TestDecodePythonToolArgsRejectsMissingNullAndMalformedArguments(t *testing.T) {
	malformed := map[string]json.RawMessage{
		"nil":            nil,
		"empty_object":   json.RawMessage(`{}`),
		"top_level_null": json.RawMessage(`null`),
		"null_code":      json.RawMessage(`{"code":null}`),
		"number_code":    json.RawMessage(`{"code":42}`),
		"unknown_field":  json.RawMessage(`{"code":"print(1)","extra":true}`),
		"duplicate_key":  json.RawMessage(`{"code":"a","code":"b"}`),
	}
	for name, raw := range malformed {
		t.Run("reject_"+name, func(t *testing.T) {
			code, errPayload := decodePythonToolArgs(raw, 4)
			require.Empty(t, code)
			require.NotNil(t, errPayload)
			require.Equal(t, "error", errPayload.Status)
			require.Equal(t, string(tether.ProgramFailureExit), errPayload.FailureKind)
			require.NotEmpty(t, errPayload.Error)
			require.True(t, utf8.ValidString(errPayload.Error))
			require.Nil(t, errPayload.ExitCode)
			require.Nil(t, errPayload.Signal)
			require.EqualValues(t, 4, errPayload.DurationMS)
		})
	}

	t.Run("accept_valid_code", func(t *testing.T) {
		code, errPayload := decodePythonToolArgs(json.RawMessage(`{"code":"print('ok')"}`), 2)
		require.Nil(t, errPayload)
		require.Equal(t, "print('ok')", code)
	})
}
