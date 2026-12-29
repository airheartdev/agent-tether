package agenttether

import (
	"context"
	"errors"
	"slices"
)

// ErrorCode is the closed, versioned set of stable protocol error codes (C7).
// Every failure path in AgentTether maps deterministically to exactly one code.
type ErrorCode string

const (
	ErrorCodeConfig        ErrorCode = "config"
	ErrorCodeRevoked       ErrorCode = "revoked"
	ErrorCodeLeaseExpired  ErrorCode = "lease_expired"
	ErrorCodeCheckFailed   ErrorCode = "check_failed"
	ErrorCodeToolRefused   ErrorCode = "tool_refused"
	ErrorCodeModelError    ErrorCode = "model_error"
	ErrorCodeOOM           ErrorCode = "oom"
	ErrorCodeTimeout       ErrorCode = "timeout"
	ErrorCodeLimitExceeded ErrorCode = "limit_exceeded"
	ErrorCodeSandbox       ErrorCode = "sandbox"
	ErrorCodeSessionClosed ErrorCode = "session_closed"
	ErrorCodeQueueFull     ErrorCode = "queue_full"
	ErrorCodeInternal      ErrorCode = "internal"
)

var allErrorCodes = []ErrorCode{
	ErrorCodeConfig,
	ErrorCodeRevoked,
	ErrorCodeLeaseExpired,
	ErrorCodeCheckFailed,
	ErrorCodeToolRefused,
	ErrorCodeModelError,
	ErrorCodeOOM,
	ErrorCodeTimeout,
	ErrorCodeLimitExceeded,
	ErrorCodeSandbox,
	ErrorCodeSessionClosed,
	ErrorCodeQueueFull,
	ErrorCodeInternal,
}

// AllErrorCodes returns a copy of the closed set of stable C7 error codes.
func AllErrorCodes() []ErrorCode {
	return slices.Clone(allErrorCodes)
}

// ValidErrorCode reports whether code belongs to the closed C7 set.
func ValidErrorCode(code ErrorCode) bool {
	return slices.Contains(allErrorCodes, code)
}

// CodedError is the stable, wire-safe error classification for any failure (C7).
// NotSent is true when no model call was sent to the provider, indicating a
// retry cannot double-bill or double-act.
type CodedError struct {
	Code    ErrorCode `json:"code"`
	NotSent bool      `json:"not_sent"`
}

// secondaryError is a failure that goes with the one an operation ended with
// but is not why it ended: a sandbox that could not be removed, evidence that
// could not be read, the write that failed before the box went away. Its cause
// is part of the returned error for errors.Is and errors.As, and ErrorCodeOf
// and the telemetry category do not look at it.
type secondaryError struct {
	cause error
	// hidden, when set, is a sentinel errors.Is does not report.
	hidden error
}

func (e *secondaryError) Error() string { return e.cause.Error() }

func (e *secondaryError) Is(target error) bool {
	if e.hidden != nil && errors.Is(e.hidden, target) {
		return false
	}
	return errors.Is(e.cause, target)
}

// As finds everything in the cause but an *AttemptError. That type says how an
// attempt ended and whether its model call was sent, which a failure that did
// not end the attempt cannot say.
func (e *secondaryError) As(target any) bool {
	if _, ok := target.(**AttemptError); ok {
		return false
	}
	return errors.As(e.cause, target)
}

// joinSecondary returns err with a secondary failure joined to it. With no err
// the other failure is the only one, and is returned as it is.
func joinSecondary(err, secondary error) error {
	if secondary == nil {
		return err
	}
	if err == nil {
		return secondary
	}
	return errors.Join(err, &secondaryError{cause: secondary})
}

// joinWriteFailure joins why a write to the box failed to the error the run
// ended with. The writer reports its failures as sandbox failures, and a box
// that was running and then stopped taking input is not a sandbox that never
// came up, so ErrSandbox is not visible in the result. A failure already
// joined is not joined again.
func joinWriteFailure(err, failure error) error {
	if failure == nil || err == nil || errors.Is(err, failure) {
		return err
	}
	return errors.Join(err, &secondaryError{cause: failure, hidden: ErrSandbox})
}

// primaryFailure returns err without its secondary failures, for
// classification.
func primaryFailure(err error) error {
	primary, _ := pruneError(err, func(e error) (error, bool) {
		_, secondary := e.(*secondaryError)
		return nil, secondary
	})
	return primary
}

// pruneError returns a view of err for errors.Is in which every error that
// replace accepts stands as its replacement, or is left out when that is nil.
// It reports whether anything was replaced.
func pruneError(err error, replace func(error) (error, bool)) (error, bool) {
	if err == nil {
		return nil, false
	}
	if with, ok := replace(err); ok {
		return with, true
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		var out []error
		changed := false
		for _, part := range u.Unwrap() {
			kept, replaced := pruneError(part, replace)
			changed = changed || replaced
			if kept != nil {
				out = append(out, kept)
			}
		}
		if !changed {
			return err, false
		}
		return errors.Join(out...), true
	case interface{ Unwrap() error }:
		inner, replaced := pruneError(u.Unwrap(), replace)
		if !replaced {
			return err, false
		}
		return causeWrapper{outer: err, inner: inner}, true
	default:
		return err, false
	}
}

// ErrorCodeOf maps any error returned by AgentTether to exactly one stable
// ErrorCode. Returns "" when err is nil. A failure of cleanup or diagnosis that
// AgentTether joined to the one the run ended with does not change the code,
// and neither does a callback's failure that is only evidence beside another
// end. A callback failure that did end the run gives its own error's code: a
// provider call that timed out is "timeout", one that names no code is
// "model_error" or "tool_refused".
func ErrorCodeOf(err error) ErrorCode {
	code := classifyError(initiatingCause(err))
	if code != ErrorCodeModelError && code != ErrorCodeToolRefused {
		return code
	}
	var failed *AttemptError
	if !errors.As(err, &failed) {
		return code
	}
	if own := ErrorCodeOf(failed.endingCallback()); own != "" && own != ErrorCodeInternal {
		return own
	}
	return code
}

// classifyError gives the code of the first sentinel err holds.
func classifyError(err error) ErrorCode {
	if err == nil {
		return ""
	}
	switch {
	// Highest-precedence terminal causes (e.g., OOM joined with ErrTransport).
	case errors.Is(err, ErrOOM):
		return ErrorCodeOOM
	case errors.Is(err, ErrRevoked):
		return ErrorCodeRevoked
	case errors.Is(err, ErrLeaseCeiling), errors.Is(err, ErrLease):
		return ErrorCodeLeaseExpired
	case errors.Is(err, context.DeadlineExceeded):
		return ErrorCodeTimeout
	// Protocol & verification checks (checked before raw JSON decode sentinels
	// because ErrRequest/ErrFrame wrap strict JSON decoding failures).
	case errors.Is(err, ErrRequest),
		errors.Is(err, ErrCompaction),
		errors.Is(err, ErrAuxiliary),
		errors.Is(err, ErrListener),
		errors.Is(err, ErrFrame),
		errors.Is(err, ErrConcurrent),
		errors.Is(err, ErrStart):
		return ErrorCodeCheckFailed
	case errors.Is(err, ErrTool), errors.Is(err, ErrOutput):
		return ErrorCodeToolRefused
	case errors.Is(err, ErrProvider), errors.Is(err, ErrResponse), errors.Is(err, ErrCallback):
		return ErrorCodeModelError
	case errors.Is(err, ErrLimit),
		errors.Is(err, ErrSize),
		errors.Is(err, ErrAttachmentCount),
		errors.Is(err, ErrAttachmentSize),
		errors.Is(err, ErrAttachmentTotalSize):
		return ErrorCodeLimitExceeded
	case errors.Is(err, ErrSessionClosed):
		return ErrorCodeSessionClosed
	case errors.Is(err, ErrQueueFull):
		return ErrorCodeQueueFull
	case errors.Is(err, ErrConfig),
		errors.Is(err, ErrInput),
		errors.Is(err, ErrSeed),
		errors.Is(err, ErrDuplicateTool),
		errors.Is(err, ErrToolName),
		errors.Is(err, ErrToolSchema),
		errors.Is(err, ErrDestination),
		errors.Is(err, ErrUnicode),
		errors.Is(err, ErrDepth),
		errors.Is(err, ErrValues),
		errors.Is(err, ErrTrailing),
		errors.Is(err, ErrDuplicate),
		errors.Is(err, ErrUnknown),
		errors.Is(err, ErrAmbiguous),
		errors.Is(err, ErrDelimiter):
		return ErrorCodeConfig
	// Before the sandbox group: a start the caller cancelled is reported as a
	// failed launch too.
	case errors.Is(err, context.Canceled):
		return ErrorCodeRevoked
	case errors.Is(err, ErrSandbox),
		errors.Is(err, ErrCLIExit),
		errors.Is(err, ErrTransport),
		errors.Is(err, ErrWorker):
		return ErrorCodeSandbox
	default:
		return ErrorCodeInternal
	}
}

// ClassifyError maps err and the observed model-call count into a stable
// CodedError carrying both the C7 ErrorCode and the NotSent guarantee.
func ClassifyError(err error, modelCalls int) CodedError {
	if err == nil {
		return CodedError{}
	}
	notSent := false
	if modelCalls <= 0 {
		notSent = true
	} else if modelCalls == 1 {
		var ae *AttemptError
		if errors.As(err, &ae) && ae.NotSent {
			notSent = true
		}
	}
	return CodedError{
		Code:    ErrorCodeOf(err),
		NotSent: notSent,
	}
}
