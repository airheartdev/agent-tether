package agenttether

import (
	"encoding/json"
)

// ProgramFailureKind classifies how a sandbox-local program terminated so the
// model can inspect the failure and retry within the same attempt (E6).
type ProgramFailureKind string

const (
	ProgramFailureNone    ProgramFailureKind = ""
	ProgramFailureExit    ProgramFailureKind = "exit_error"
	ProgramFailureTimeout ProgramFailureKind = "timeout"
	ProgramFailureOOM     ProgramFailureKind = "oom"
	ProgramFailureLimit   ProgramFailureKind = "limit_killed"
	ProgramFailureSignal  ProgramFailureKind = "signal"
)

// ValidProgramFailureKind reports whether k is a recognized program failure kind.
func ValidProgramFailureKind(k ProgramFailureKind) bool {
	switch k {
	case ProgramFailureNone, ProgramFailureExit, ProgramFailureTimeout, ProgramFailureOOM, ProgramFailureLimit, ProgramFailureSignal:
		return true
	}
	return false
}

// ProgramToolError is the structured tool error payload returned to the model
// when a sandbox program exits non-zero, times out, hits OOM, or is killed by
// a resource limit (E6 / B3).
type ProgramToolError struct {
	IsError   bool               `json:"is_error"`
	Reason    ProgramFailureKind `json:"reason"`
	Message   string             `json:"message,omitempty"`
	ExitCode  *int               `json:"exit_code,omitempty"`
	Signal    *int               `json:"signal,omitempty"`
	Stdout    string             `json:"stdout,omitempty"`
	Stderr    string             `json:"stderr,omitempty"`
	Truncated bool               `json:"truncated,omitempty"`
	// TotalBytes is total raw output bytes produced (already including DroppedBytes).
	TotalBytes int64 `json:"total_bytes,omitempty"`
	// ReturnedBytes is raw stdout/stderr bytes represented in Stdout and Stderr (<= TotalBytes).
	ReturnedBytes int `json:"returned_bytes,omitempty"`
	// RenderedBytes is the rendered UTF-8 byte length len(Stdout) + len(Stderr).
	RenderedBytes int `json:"rendered_bytes,omitempty"`
	// DroppedBytes is raw output bytes omitted due to output limits or capture failures.
	DroppedBytes int64 `json:"dropped_bytes,omitempty"`
	DurationMS   int64 `json:"duration_ms"`
}

// ParseProgramToolError decodes a structured ProgramToolError from a ToolResult.
func ParseProgramToolError(tr ToolResult) (ProgramToolError, bool) {
	if !tr.IsError {
		return ProgramToolError{}, false
	}
	raw := tr.Structured
	if len(raw) == 0 && tr.Text != "" {
		raw = json.RawMessage(tr.Text)
	}
	if len(raw) == 0 {
		return ProgramToolError{}, false
	}
	var out ProgramToolError
	if err := StrictDecode(raw, &out); err != nil || !out.IsError || out.Reason == "" {
		return ProgramToolError{}, false
	}
	return out, true
}

func formatProgramToolError(e ProgramToolError, maxBytes int, eventID int) (json.RawMessage, ProgramToolError, error) {
	return formatProgramToolErrorWithStreams(e, nil, nil, maxBytes, eventID)
}

func formatProgramToolErrorWithStreams(e ProgramToolError, stdoutBuf, stderrBuf *modelStreamBuf, maxBytes int, eventID int) (json.RawMessage, ProgramToolError, error) {
	e.IsError = true
	if e.Reason == ProgramFailureNone {
		e.Reason = ProgramFailureExit
	}
	if maxBytes <= 0 || maxBytes > MaxAllowedModelOutput {
		maxBytes = MaxAllowedModelOutput
	}
	rawLenFor := func(buf *modelStreamBuf, s string) int {
		if buf != nil {
			return buf.rawBytesForRendered(len(s))
		}
		return len(s)
	}
	setByteCounts := func(cand *ProgramToolError) {
		cand.ReturnedBytes = rawLenFor(stdoutBuf, cand.Stdout) + rawLenFor(stderrBuf, cand.Stderr)
		cand.RenderedBytes = len(cand.Stdout) + len(cand.Stderr)
	}
	fits := func(cand ProgramToolError) (json.RawMessage, bool) {
		raw, err := json.Marshal(cand)
		if err != nil || len(raw) > maxBytes {
			return nil, false
		}
		if _, ok := localReplyFits(eventID, string(raw), true); !ok {
			return nil, false
		}
		return raw, true
	}

	setByteCounts(&e)
	if raw, ok := fits(e); ok {
		return raw, e, nil
	}

	e.Truncated = true
	origStdout, origStderr, origMsg := e.Stdout, e.Stderr, e.Message

	// First ensure message fits with empty stdout/stderr.
	base := e
	base.Stdout = ""
	base.Stderr = ""
	base.ReturnedBytes = 0
	base.RenderedBytes = 0
	if _, ok := fits(base); !ok {
		lo, hi := 0, len(origMsg)
		bestMsg := ""
		for lo <= hi {
			mid := lo + (hi-lo)/2
			msg, _ := truncateUTF8(origMsg, mid)
			base.Message = msg
			if _, ok := fits(base); ok {
				bestMsg = msg
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		base.Message = bestMsg
		if _, ok := fits(base); !ok {
			// Even minimal header with empty message exceeds maxBytes or MaxFrame.
			base.Message = ""
			raw, ok := fits(base)
			if !ok {
				return nil, ProgramToolError{}, ErrSize
			}
			return raw, base, nil
		}
	}

	// Next allocate remaining budget to stdout and stderr using binary search.
	totalAvail := len(origStdout) + len(origStderr)
	lo, hi := 0, totalAvail
	bestRaw, _ := fits(base)
	bestErr := base
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := base
		if len(origStdout) == 0 {
			cand.Stderr, _ = truncateUTF8(origStderr, mid)
		} else if len(origStderr) == 0 {
			cand.Stdout, _ = truncateUTF8(origStdout, mid)
		} else {
			half := mid / 2
			outLim := min(len(origStdout), half)
			errLim := min(len(origStderr), mid-outLim)
			if outLim+errLim < mid {
				if len(origStdout) > outLim {
					outLim = min(len(origStdout), mid-errLim)
				} else if len(origStderr) > errLim {
					errLim = min(len(origStderr), mid-outLim)
				}
			}
			cand.Stdout, _ = truncateUTF8(origStdout, outLim)
			cand.Stderr, _ = truncateUTF8(origStderr, errLim)
		}
		setByteCounts(&cand)
		if raw, ok := fits(cand); ok {
			bestRaw = raw
			bestErr = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return bestRaw, bestErr, nil
}
