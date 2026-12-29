package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	tether "github.com/airheartdev/agent-tether"
)

func decodePythonToolArgs(rawArgs json.RawMessage, durationMS int64) (string, *tether.LocalAuditPayload) {
	code, err := tether.DecodeExecPythonArgs(rawArgs)
	if err != nil {
		errMsg, _ := tether.TruncateUTF8(strings.ToValidUTF8(err.Error(), "\uFFFD"), 1024)
		return "", &tether.LocalAuditPayload{
			Status:      "error",
			FailureKind: string(tether.ProgramFailureExit),
			Error:       errMsg,
			DurationMS:  durationMS,
		}
	}
	return code, nil
}

func finalizeScratchAudit(stdoutW *tether.OutputChunkWriter, streamTotal, streamDropped int64, execErr error, durationMS int64) tether.LocalAuditPayload {
	flushErr := stdoutW.Flush()
	emitted := stdoutW.TotalBytes()
	writerDropped := stdoutW.DroppedBytes()

	var accountingErr error
	if streamTotal < 0 || streamDropped < 0 || streamDropped > streamTotal {
		accountingErr = fmt.Errorf("scratch output accounting invalid: total=%d dropped=%d", streamTotal, streamDropped)
	}
	if accountingErr == nil {
		if writerDropped == 0 {
			if streamTotal != emitted+streamDropped {
				accountingErr = fmt.Errorf("scratch output accounting mismatch: total=%d emitted=%d dropped=%d", streamTotal, emitted, streamDropped)
			}
		} else if streamTotal < emitted+writerDropped || streamTotal < emitted+streamDropped || streamTotal > emitted+writerDropped+streamDropped {
			accountingErr = fmt.Errorf("scratch output accounting mismatch: total=%d emitted=%d writer_dropped=%d stream_dropped=%d", streamTotal, emitted, writerDropped, streamDropped)
		}
	}

	total := streamTotal
	if total < emitted {
		total = emitted
	}
	if emitted+writerDropped > total {
		total = emitted + writerDropped
	}
	if streamDropped > 0 && emitted+streamDropped > total {
		total = emitted + streamDropped
	}
	dropped := total - emitted
	if dropped < writerDropped {
		dropped = writerDropped
		total = emitted + dropped
	}
	if streamDropped > 0 && dropped < streamDropped {
		dropped = streamDropped
		total = emitted + dropped
	}

	var combinedErr error
	if execErr != nil {
		combinedErr = execErr
	}
	if flushErr != nil && !errors.Is(flushErr, tether.ErrSize) {
		combinedErr = errors.Join(combinedErr, fmt.Errorf("flush local tool output: %w", flushErr))
	}
	if accountingErr != nil {
		combinedErr = errors.Join(combinedErr, accountingErr)
	}

	// Terminal LocalAuditPayload.TotalBytes already includes DroppedBytes
	// (TotalBytes == emitted + DroppedBytes), unlike OutputChunkWriter.TotalBytes()
	// which counts only emitted raw bytes.
	payload := tether.LocalAuditPayload{
		Status:        "ok",
		TotalBytes:    total,
		ObservedBytes: total,
		DroppedBytes:  dropped,
		DurationMS:    durationMS,
	}
	if combinedErr != nil {
		payload.Status = "error"
		errMsg, _ := tether.TruncateUTF8(strings.ToValidUTF8(combinedErr.Error(), "\uFFFD"), 1024)
		payload.Error = errMsg
	}
	return payload
}

func finalizeProgramAudit(out tether.ProgramOutcome, stdoutW, stderrW *tether.OutputChunkWriter, budget *tether.OutputBudget, limitHit bool) tether.LocalAuditPayload {
	stdoutFlushErr := stdoutW.Flush()
	stderrFlushErr := stderrW.Flush()

	var nonSizeFlushErr error
	if stdoutFlushErr != nil && !errors.Is(stdoutFlushErr, tether.ErrSize) {
		nonSizeFlushErr = errors.Join(nonSizeFlushErr, fmt.Errorf("flush stdout: %w", stdoutFlushErr))
	}
	if stderrFlushErr != nil && !errors.Is(stderrFlushErr, tether.ErrSize) {
		nonSizeFlushErr = errors.Join(nonSizeFlushErr, fmt.Errorf("flush stderr: %w", stderrFlushErr))
	}

	exceeded := limitHit ||
		budget.Exceeded() ||
		stdoutW.LimitExceeded() ||
		stderrW.LimitExceeded() ||
		errors.Is(stdoutFlushErr, tether.ErrSize) ||
		errors.Is(stderrFlushErr, tether.ErrSize)

	// OutputChunkWriter.TotalBytes() counts emitted raw bytes (emitted + dropped == observed);
	// terminal LocalAuditPayload.TotalBytes already includes DroppedBytes (emitted + dropped).
	emitted := stdoutW.TotalBytes() + stderrW.TotalBytes()
	dropped := stdoutW.DroppedBytes() + stderrW.DroppedBytes()
	observed := stdoutW.ObservedBytes() + stderrW.ObservedBytes()
	totalBytes := emitted + dropped

	payload := tether.LocalAuditPayload{
		Status:        "ok",
		FailureKind:   out.FailureKind,
		ExitCode:      out.ExitCode,
		Signal:        out.Signal,
		Error:         out.Message,
		TotalBytes:    totalBytes,
		ObservedBytes: observed,
		DroppedBytes:  dropped,
		DurationMS:    out.DurationMS,
	}
	switch {
	case exceeded:
		payload.Status = "error"
		payload.FailureKind = string(tether.ProgramFailureLimit)
		payload.Error = "program output exceeded audit limit"
	case nonSizeFlushErr != nil:
		payload.Status = "error"
		if payload.FailureKind == "" {
			payload.FailureKind = string(tether.ProgramFailureExit)
		}
		if payload.Error == "" {
			payload.Error = fmt.Sprintf("program output capture incomplete: %v", nonSizeFlushErr)
		} else {
			payload.Error = fmt.Sprintf("%s; %v", payload.Error, nonSizeFlushErr)
		}
	case !out.OK || out.OutputIncomplete:
		payload.Status = "error"
		if payload.FailureKind == "" {
			payload.FailureKind = string(tether.ProgramFailureExit)
		}
		if payload.Error == "" {
			if out.Err != nil {
				payload.Error = fmt.Sprintf("program output capture incomplete: %v", out.Err)
			} else {
				payload.Error = "program output capture incomplete"
			}
		}
	}
	if payload.Status == "error" && payload.ExitCode != nil && *payload.ExitCode == 0 {
		payload.ExitCode = nil
	}
	return payload
}

// classifyBridgeSetupError classifies a ProgramToolBridge setup failure.
// Scratch space or inode exhaustion (ENOSPC/EDQUOT/ErrScratchExhausted) maps
// to a recoverable structured E6 tool error (failure_kind="limit_killed") so
// the model can free scratch space and retry within the same attempt, whereas
// non-capacity errors remain fail-closed sandbox failures.
func classifyBridgeSetupError(err error, durationMS int64) (payload tether.LocalAuditPayload, sandboxErr error) {
	if tether.IsStorageExhausted(err) {
		errMsg, _ := tether.TruncateUTF8(err.Error(), 1024)
		return tether.LocalAuditPayload{
			Status:      "error",
			FailureKind: string(tether.ProgramFailureLimit),
			Error:       errMsg,
			DurationMS:  durationMS,
		}, nil
	}
	return tether.LocalAuditPayload{}, err
}
