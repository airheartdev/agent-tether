package agenttether

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// ErrLocalTool reports a sandbox-local tool invocation that is not listed in
// the active profile's policy.
var ErrLocalTool = fmt.Errorf("%w: sandbox-local tool not approved by policy", ErrTool)

// Built-in sandbox-local tool names.
const (
	LocalToolExecPython    = "exec_python"
	LocalToolReadScratch   = "read_scratch"
	LocalToolWriteScratch  = "write_scratch"
	LocalToolListScratch   = "list_scratch"
	LocalToolDeleteScratch = "delete_scratch"
)

// IsKnownLocalTool reports whether name is a built-in sandbox-local tool.
func IsKnownLocalTool(name string) bool {
	switch name {
	case LocalToolExecPython, LocalToolReadScratch, LocalToolWriteScratch, LocalToolListScratch, LocalToolDeleteScratch:
		return true
	}
	return false
}

// ValidateLocalTools checks that a policy's local tool allowlist contains valid,
// unique tool identifiers.
func ValidateLocalTools(names []string) error {
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !toolPattern.MatchString(name) || !utf8.ValidString(name) {
			return fmt.Errorf("local tool %q: %w", name, ErrConfig)
		}
		if seen[name] {
			return fmt.Errorf("duplicate local tool %q: %w", name, ErrConfig)
		}
		seen[name] = true
	}
	return nil
}

// AllowsLocalTool reports whether the policy explicitly permits name as a
// sandbox-local tool.
func (p Policy) AllowsLocalTool(name string) bool {
	return slices.Contains(p.LocalTools, name)
}

// CodeEventKind identifies a code-mode lifecycle event.
type CodeEventKind string

const (
	CodeEventLocalToolStarted    CodeEventKind = "local_tool_started"
	CodeEventLocalToolFinished   CodeEventKind = "local_tool_finished"
	CodeEventLocalToolRefused    CodeEventKind = "local_tool_refused"
	CodeEventProgramToolStarted  CodeEventKind = "program_tool_started"
	CodeEventProgramToolFinished CodeEventKind = "program_tool_finished"
	CodeEventProgramToolRefused  CodeEventKind = "program_tool_refused"
)

// CodeEvent is emitted to the host's event hook for every sandbox-local tool
// lifecycle transition.
type CodeEvent struct {
	Kind            CodeEventKind   `json:"kind"`
	Timestamp       time.Time       `json:"timestamp"`
	CallID          string          `json:"call_id,omitempty"`
	Tool            string          `json:"tool"`
	Arguments       json.RawMessage `json:"arguments,omitempty"`
	Provenance      *ToolProvenance `json:"provenance,omitempty"`
	Status          string          `json:"status,omitempty"`
	DeliveryRefused bool            `json:"delivery_refused,omitempty"`
	DeliveryError   string          `json:"delivery_error,omitempty"`
	Output          string          `json:"output,omitempty"`
	Error           string          `json:"error,omitempty"`
	Duration        time.Duration   `json:"duration,omitempty"`
}

// LocalToolAudit is emitted to the host's audit hook for every sandbox-local
// tool invocation or policy refusal.
type LocalToolAudit struct {
	CallID     string          `json:"call_id"`
	Tool       string          `json:"tool"`
	Arguments  json.RawMessage `json:"arguments,omitempty"`
	Provenance *ToolProvenance `json:"provenance,omitempty"`
	Approved   bool            `json:"approved"`
	Status     string          `json:"status"`
	// DeliveryRefused reports that an approved execution was dispatched or
	// completed, but delivery of its result back to the program or model was
	// rejected (for example due to grant expiry or an invalid/oversized result).
	DeliveryRefused bool   `json:"delivery_refused,omitempty"`
	DeliveryError   string `json:"delivery_error,omitempty"`
	FailureKind     string `json:"failure_kind,omitempty"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	Signal          *int   `json:"signal,omitempty"`
	Output          string `json:"output,omitempty"`
	OutputEncoding  string `json:"output_encoding,omitempty"`
	Stdout          string `json:"stdout,omitempty"`
	StdoutEncoding  string `json:"stdout_encoding,omitempty"`
	Stderr          string `json:"stderr,omitempty"`
	StderrEncoding  string `json:"stderr_encoding,omitempty"`
	Truncated       bool   `json:"truncated,omitempty"`
	AuditTruncated  bool   `json:"audit_truncated,omitempty"`
	// TotalBytes is total raw output bytes produced by the local tool,
	// already including DroppedBytes (TotalBytes == emitted + DroppedBytes).
	TotalBytes int64 `json:"total_bytes,omitempty"`
	// ObservedBytes is total raw output bytes observed by the runner, matching TotalBytes.
	ObservedBytes int64 `json:"observed_bytes,omitempty"`
	// ReturnedBytes is the exact raw stdout/stderr byte count represented in the
	// model-facing output (<= TotalBytes, excluding UTF-8 replacement expansion
	// and synthetic stream separators).
	ReturnedBytes int `json:"returned_bytes,omitempty"`
	// RenderedBytes is the rendered UTF-8 byte length of the model-facing output
	// content (including U+FFFD replacement bytes and any synthetic separator on
	// plain-text ok replies, or len(Stdout)+len(Stderr) on ProgramToolError).
	RenderedBytes int `json:"rendered_bytes,omitempty"`
	// DroppedBytes is raw output bytes dropped due to output limits or capture errors.
	DroppedBytes int64     `json:"dropped_bytes,omitempty"`
	Error        string    `json:"error,omitempty"`
	DurationMS   int64     `json:"duration_ms"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at"`
}

// OutputBytes returns the exact original bytes retained in Output.
func (a LocalToolAudit) OutputBytes() ([]byte, error) {
	if a.Output == "" && a.OutputEncoding == "" {
		return nil, nil
	}
	return DecodeOutputChunk(a.OutputEncoding, a.Output)
}

// StdoutBytes returns the exact original bytes retained in Stdout.
func (a LocalToolAudit) StdoutBytes() ([]byte, error) {
	if a.Stdout == "" && a.StdoutEncoding == "" {
		return nil, nil
	}
	return DecodeOutputChunk(a.StdoutEncoding, a.Stdout)
}

// StderrBytes returns the exact original bytes retained in Stderr.
func (a LocalToolAudit) StderrBytes() ([]byte, error) {
	if a.Stderr == "" && a.StderrEncoding == "" {
		return nil, nil
	}
	return DecodeOutputChunk(a.StderrEncoding, a.Stderr)
}

// LocalAuditPayload is the JSON body of a runner-to-host local_audit frame.
type LocalAuditPayload struct {
	Status      string `json:"status"`
	FailureKind string `json:"failure_kind,omitempty"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	Signal      *int   `json:"signal,omitempty"`
	Output      string `json:"output,omitempty"`
	Error       string `json:"error,omitempty"`
	// TotalBytes is total raw output bytes produced (already including DroppedBytes:
	// TotalBytes == emitted + DroppedBytes).
	TotalBytes int64 `json:"total_bytes,omitempty"`
	// ObservedBytes is raw input bytes observed by the runner, matching TotalBytes when set.
	ObservedBytes int64 `json:"observed_bytes,omitempty"`
	// DroppedBytes is raw output bytes omitted due to audit budget limits or emit/flush failures.
	DroppedBytes int64 `json:"dropped_bytes,omitempty"`
	DurationMS   int64 `json:"duration_ms"`
}

// LocalExecSpec is the host-to-runner authorization payload carried in a
// reply frame with local=true.
type LocalExecSpec struct {
	CallID        string             `json:"call_id"`
	Tool          string             `json:"tool"`
	ProgramID     string             `json:"program_id,omitempty"`
	ScratchBytes  int64              `json:"scratch_bytes,omitempty"`
	Limits        *ProgramLimitsSpec `json:"limits,omitempty"`
	MaxAuditBytes int64              `json:"max_audit_bytes,omitempty"`
}

// ResolvedScratchBytes returns the exact validated scratch capacity carried by
// this LocalExecSpec, rejecting out-of-range or conflicting values.
func (s LocalExecSpec) ResolvedScratchBytes() (int64, error) {
	if s.ScratchBytes < 0 {
		return 0, fmt.Errorf("local exec scratch_bytes %d: %w", s.ScratchBytes, ErrConfig)
	}
	var limBytes int64
	if s.Limits != nil {
		if s.Limits.ScratchBytes < 0 {
			return 0, fmt.Errorf("local exec limits.scratch_bytes %d: %w", s.Limits.ScratchBytes, ErrConfig)
		}
		limBytes = s.Limits.ScratchBytes
	}
	if s.ScratchBytes > 0 && limBytes > 0 && s.ScratchBytes != limBytes {
		return 0, fmt.Errorf("local exec scratch_bytes %d conflicts with limits.scratch_bytes %d: %w", s.ScratchBytes, limBytes, ErrConfig)
	}
	chosen := s.ScratchBytes
	if chosen == 0 {
		chosen = limBytes
	}
	return validatedScratchBytes(chosen)
}

// CodeMode configures opt-in sandbox-local tool execution for an attempt.
// When nil on Host, standard attempt mode runs unchanged.
type CodeMode struct {
	// LocalTools narrows the policy-approved sandbox-local tools for this
	// attempt. Every entry must also be listed in the profile policy; when
	// empty, all policy-listed local tools are enabled.
	LocalTools []string
	// Runtime selects the code interpreter (only RuntimePython is supported).
	Runtime ProgramRuntime
	// Limits bounds each program invocation strictly under the attempt limits.
	Limits ProgramLimits
	// Output bounds model-facing program output while delivering full output to
	// OnAudit and OutputSink (E5).
	Output OutputConfig
	// Grant configures a static host-tool grant for each program execution.
	// When both Grant and GrantFor are nil, programs receive zero host-tool
	// grants (strictest default).
	Grant *ProgramGrant
	// GrantFor dynamically computes the host-tool grant for a specific
	// exec_python model call. When set, it takes precedence over Grant.
	GrantFor func(Call) (ProgramGrant, error)
	// OnAudit receives an audit record for every local tool use or refusal.
	// Calls to OnAudit and OnEvent of one attempt never overlap.
	OnAudit func(LocalToolAudit)
	// OnEvent receives lifecycle events for every local tool use or refusal.
	OnEvent func(CodeEvent)
}

func (cm *CodeMode) resolveLocalTools(policyTools []string) (map[string]bool, error) {
	if err := ValidateLocalTools(policyTools); err != nil {
		return nil, err
	}
	if cm == nil {
		return nil, nil
	}
	if err := ValidateLocalTools(cm.LocalTools); err != nil {
		return nil, err
	}
	policySet := make(map[string]bool, len(policyTools))
	for _, name := range policyTools {
		policySet[name] = true
	}
	approved := make(map[string]bool, len(policySet))
	if len(cm.LocalTools) == 0 {
		for name := range policySet {
			approved[name] = true
		}
		if len(approved) == 0 {
			return nil, fmt.Errorf("profile policy permits no local tools: %w", ErrConfig)
		}
		return approved, nil
	}
	for _, name := range cm.LocalTools {
		if !policySet[name] {
			return nil, fmt.Errorf("local tool %q not in profile policy: %w", name, ErrConfig)
		}
		approved[name] = true
	}
	return approved, nil
}

// emitEvent calls the OnEvent hook. A program's own tool call can end on its
// dispatch goroutine while supervise records the end of the program, so hooks
// share one lock.
func (s *codeModeState) emitEvent(e CodeEvent) {
	if cm := s.cfg; cm != nil && cm.OnEvent != nil {
		s.hooks.Lock()
		defer s.hooks.Unlock()
		if e.Timestamp.IsZero() {
			e.Timestamp = time.Now().UTC()
		}
		cm.OnEvent(e)
	}
}

func (s *codeModeState) emitAudit(a LocalToolAudit) {
	if cm := s.cfg; cm != nil && cm.OnAudit != nil {
		s.hooks.Lock()
		defer s.hooks.Unlock()
		cm.OnAudit(a)
	}
}

// MaxProgramToolCallsPerExec caps host tool calls a single program execution
// may make so frame budgets stay strictly bounded (G10).
const MaxProgramToolCallsPerExec = 64

type validatedLocalAudit struct {
	payload    LocalAuditPayload
	totalBytes int64
}

type localExecution struct {
	requestID      int
	call           Call
	programID      string
	programCalls   int
	programExited  bool
	grant          *activeGrant
	cancelDispatch context.CancelCauseFunc
	output         *outputAccumulator
	validatedAudit *validatedLocalAudit
	startedAt      time.Time
	terminalOnce   sync.Once
}

type crossingExecution struct {
	exec        *localExecution
	abortStatus string
	abortErr    error
}

type codeModeState struct {
	mu sync.Mutex
	// hooks is held while OnAudit or OnEvent runs, and never with mu.
	hooks       sync.Mutex
	cfg         *CodeMode
	approved    map[string]bool
	limits      ProgramLimits
	outputCfg   OutputConfig
	staticGrant *compiledGrant
	nextProg    int
	active      *localExecution
	crossing    *crossingExecution
}

func newCodeModeState(cm *CodeMode, policyTools []string, declaredTools []Definition, attemptLease time.Duration) (*codeModeState, error) {
	return newCodeModeStateForAttempt(cm, policyTools, declaredTools, AttemptMemoryBytes, AttemptMaxPIDs, attemptLease)
}

// newCodeModeStateForAttempt validates per-program limits strictly under the
// attempt's resolved memory and PID limits (Config.Limits) and lease.
func newCodeModeStateForAttempt(cm *CodeMode, policyTools []string, declaredTools []Definition, attemptMemory int64, attemptMaxPIDs int, attemptLease time.Duration) (*codeModeState, error) {
	if cm == nil {
		return nil, nil
	}
	if err := ValidateRuntime(cm.Runtime); err != nil {
		return nil, err
	}
	approved, err := cm.resolveLocalTools(policyTools)
	if err != nil {
		return nil, err
	}
	limits, err := cm.Limits.NormalizeAndValidate(attemptMemory, attemptMaxPIDs, attemptLease)
	if err != nil {
		return nil, err
	}
	outCfg, err := cm.Output.normalizeAndValidate()
	if err != nil {
		return nil, err
	}
	var staticGrant *compiledGrant
	if cm.Grant != nil {
		staticGrant, err = compileGrant(*cm.Grant, declaredTools, approved, limits.Timeout)
		if err != nil {
			return nil, err
		}
	}
	return &codeModeState{cfg: cm, approved: approved, limits: limits, outputCfg: outCfg, staticGrant: staticGrant}, nil
}

type auditOutputSnapshot struct {
	fullStdout     string
	stdoutEnc      string
	fullStderr     string
	stderrEnc      string
	fullOutput     string
	outputEnc      string
	totalBytes     int64
	observedBytes  int64
	droppedBytes   int64
	truncated      bool
	auditTruncated bool
	inlineSinkData string
}

func (s *codeModeState) snapshotAuditOutput(active *localExecution, va *validatedLocalAudit) auditOutputSnapshot {
	var snap auditOutputSnapshot
	acc := active.output
	var streamedBytes int64
	if acc != nil {
		streamedBytes = acc.totalBytes
	}
	if streamedBytes > 0 {
		rawStdout := acc.auditStdout.Bytes()
		rawStderr := acc.auditStderr.Bytes()
		snap.stdoutEnc, snap.fullStdout = encodeAuditBytes(rawStdout)
		snap.stderrEnc, snap.fullStderr = encodeAuditBytes(rawStderr)
		snap.outputEnc, snap.fullOutput = encodeAuditBytes(combineOutputBytes(rawStdout, rawStderr))
		snap.truncated = acc.truncated
		if va != nil {
			snap.totalBytes = va.totalBytes
			snap.observedBytes = va.payload.ObservedBytes
			if snap.observedBytes == 0 {
				snap.observedBytes = snap.totalBytes
			}
			snap.droppedBytes = va.payload.DroppedBytes
			if va.payload.DroppedBytes > 0 {
				snap.auditTruncated = true
				snap.truncated = true
			}
		} else {
			snap.totalBytes = acc.totalBytes
			snap.observedBytes = acc.totalBytes
		}
		if acc.auditMemDropped > 0 {
			// Only reachable when OutputSink caps in-memory retention below MaxAuditBytes;
			// without OutputSink, OutputConfig.normalizeAndValidate guarantees
			// MaxAuditBytes <= MaxAuditMemoryBytes so every accepted byte is retained.
			snap.auditTruncated = true
			if s.outputCfg.OutputSink == nil {
				snap.droppedBytes += acc.auditMemDropped
			}
		}
		return snap
	}
	if va == nil {
		return snap
	}
	snap.totalBytes = va.totalBytes
	snap.observedBytes = va.payload.ObservedBytes
	if snap.observedBytes == 0 {
		snap.observedBytes = snap.totalBytes
	}
	snap.fullOutput = va.payload.Output
	snap.droppedBytes = va.payload.DroppedBytes
	if va.payload.Output != "" {
		snap.inlineSinkData = va.payload.Output
	}
	if len(snap.fullOutput) > s.outputCfg.MaxAuditMemoryBytes {
		// Only reachable when OutputSink caps in-memory retention below MaxAuditBytes.
		kept, _ := truncateUTF8(snap.fullOutput, s.outputCfg.MaxAuditMemoryBytes)
		if s.outputCfg.OutputSink == nil {
			snap.droppedBytes += int64(len(snap.fullOutput) - len(kept))
		}
		snap.fullOutput = kept
		snap.auditTruncated = true
	}
	if va.payload.DroppedBytes > 0 {
		snap.auditTruncated = true
		snap.truncated = true
	} else if len(va.payload.Output) > s.outputCfg.MaxModelBytes {
		snap.truncated = true
	}
	return snap
}

func (s *codeModeState) emitLocalTerminal(active *localExecution, audit LocalToolAudit, inlineSinkData, eventText string, eventDur time.Duration) {
	if s == nil || active == nil {
		return
	}
	active.terminalOnce.Do(func() {
		if s.outputCfg.OutputSink != nil && inlineSinkData != "" {
			s.outputCfg.OutputSink(OutputChunk{
				CallID:    active.call.ID,
				ProgramID: active.programID,
				Seq:       1,
				Stream:    "stdout",
				Data:      inlineSinkData,
			})
		}
		s.emitAudit(audit)
		s.emitEvent(CodeEvent{
			Kind:            CodeEventLocalToolFinished,
			Timestamp:       audit.FinishedAt,
			CallID:          active.call.ID,
			Tool:            active.call.Name,
			Arguments:       bytes.Clone(active.call.Arguments),
			Status:          audit.Status,
			DeliveryRefused: audit.DeliveryRefused,
			DeliveryError:   audit.DeliveryError,
			Output:          eventText,
			Error:           audit.Error,
			Duration:        eventDur,
		})
	})
}

// finalizeAborted writes the terminal record of a local execution that the
// attempt ended before its result was completed. Status and Error say why it
// was ended. If the box had already reported a valid result, the record also
// has that result's output, exit code, signal and duration.
func (s *codeModeState) finalizeAborted(active *localExecution, status string, err error) {
	if s == nil || active == nil {
		return
	}
	finished := time.Now().UTC()
	dur := finished.Sub(active.startedAt)
	if dur < 0 {
		dur = 0
	}
	if status == "" {
		if err == nil || isCancelErr(primaryFailure(err)) {
			status = "canceled"
		} else {
			status = "error"
		}
	}
	va := active.validatedAudit
	errText := ""
	if err != nil {
		errText = err.Error()
	} else if va != nil && va.payload.Error != "" {
		errText = va.payload.Error
	}
	snap := s.snapshotAuditOutput(active, va)
	durationMS := dur.Milliseconds()
	eventDur := dur
	var failureKind string
	var exitCode, signal *int
	if va != nil {
		failureKind = va.payload.FailureKind
		exitCode = va.payload.ExitCode
		signal = va.payload.Signal
		durationMS = va.payload.DurationMS
		eventDur = time.Duration(va.payload.DurationMS) * time.Millisecond
	}
	s.emitLocalTerminal(active, LocalToolAudit{
		CallID:         active.call.ID,
		Tool:           active.call.Name,
		Arguments:      bytes.Clone(active.call.Arguments),
		Approved:       true,
		Status:         status,
		FailureKind:    failureKind,
		ExitCode:       exitCode,
		Signal:         signal,
		Output:         snap.fullOutput,
		OutputEncoding: snap.outputEnc,
		Stdout:         snap.fullStdout,
		StdoutEncoding: snap.stdoutEnc,
		Stderr:         snap.fullStderr,
		StderrEncoding: snap.stderrEnc,
		Truncated:      snap.truncated,
		AuditTruncated: snap.auditTruncated,
		TotalBytes:     snap.totalBytes,
		ObservedBytes:  snap.observedBytes,
		DroppedBytes:   snap.droppedBytes,
		Error:          errText,
		DurationMS:     durationMS,
		StartedAt:      active.startedAt,
		FinishedAt:     finished,
	}, snap.inlineSinkData, "", eventDur)
}

func (s *codeModeState) closeActive(status string, err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	active := s.active
	s.active = nil
	crossing := s.crossing
	s.crossing = nil
	s.mu.Unlock()
	if active != nil {
		active.grant.Close()
		s.finalizeAborted(active, status, err)
	}
	if crossing != nil && crossing.exec != nil {
		crossing.exec.grant.Close()
		finalStatus := crossing.abortStatus
		finalErr := crossing.abortErr
		if err != nil && finalErr == nil {
			finalStatus = status
			finalErr = err
		} else if finalStatus == "" && finalErr == nil {
			finalStatus = status
			finalErr = err
		}
		s.finalizeAborted(crossing.exec, finalStatus, finalErr)
	}
}

func (s *codeModeState) invalidateActiveGrant() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		s.active.grant.Close()
	}
}

func (s *codeModeState) invalidateActiveGrantForExit() {
	if s == nil {
		return
	}
	s.mu.Lock()
	var cancelDispatch context.CancelCauseFunc
	if s.active != nil {
		s.active.grant.CloseForProgramExit()
		cancelDispatch = s.active.cancelDispatch
	}
	s.mu.Unlock()
	if cancelDispatch != nil {
		cancelDispatch(ErrTeardown)
	}
}

func (s *codeModeState) onWireLocalExit(requestID int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	var cancelDispatch context.CancelCauseFunc
	if s.active != nil && s.active.programID != "" && s.active.requestID == requestID {
		s.active.grant.CloseForProgramExit()
		cancelDispatch = s.active.cancelDispatch
	}
	s.mu.Unlock()
	if cancelDispatch != nil {
		cancelDispatch(ErrTeardown)
	}
}

func (s *codeModeState) setActiveDispatchCancel(cancel context.CancelCauseFunc) {
	if s == nil {
		return
	}
	s.mu.Lock()
	exited := false
	if s.active != nil {
		s.active.cancelDispatch = cancel
		exited = s.active.programExited || s.active.grant.IsProgramExited()
	}
	s.mu.Unlock()
	if exited && cancel != nil {
		cancel(ErrTeardown)
	}
}

func (s *codeModeState) clearActiveDispatchCancel() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.active != nil {
		s.active.cancelDispatch = nil
	}
	s.mu.Unlock()
}

func (s *codeModeState) isActiveGrantExited() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active != nil && (s.active.programExited || s.active.grant.IsProgramExited())
}

func (s *codeModeState) markLocalExited(event Event) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if s.active == nil || s.active.programID == "" || s.active.programExited || event.ID != s.active.requestID {
		s.mu.Unlock()
		return false
	}
	s.active.programExited = true
	s.active.grant.CloseForProgramExit()
	cancelDispatch := s.active.cancelDispatch
	s.mu.Unlock()
	if cancelDispatch != nil {
		cancelDispatch(ErrTeardown)
	}
	return true
}

func (s *codeModeState) recordCrossingLocalExit(event Event) error {
	if s == nil {
		return ErrFrame
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.crossing
	if c == nil || c.exec == nil || c.exec.programID == "" || c.exec.programExited || event.ID != c.exec.requestID {
		return ErrFrame
	}
	c.exec.programExited = true
	return nil
}

// markCrossingFromActive ends the active local execution because the attempt
// left its working phases. Its grant closes, its host tool call in flight is
// cancelled as teardown, and the frames the box still sends about it are taken
// as crossing ones. A later call only adds the error the first one lacked.
func (s *codeModeState) markCrossingFromActive(status string, err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	active := s.active
	var cancelDispatch context.CancelCauseFunc
	if active != nil {
		cancelDispatch, active.cancelDispatch = active.cancelDispatch, nil
		s.crossing = &crossingExecution{
			exec:        active,
			abortStatus: status,
			abortErr:    err,
		}
		s.active = nil
	} else if s.crossing != nil && err != nil && s.crossing.abortErr == nil {
		s.crossing.abortStatus = status
		s.crossing.abortErr = err
	}
	s.mu.Unlock()
	// The tool is told it is being torn down before it can see its grant gone.
	if cancelDispatch != nil {
		cancelDispatch(ErrTeardown)
	}
	if active != nil {
		active.grant.Close()
	}
}

func (s *codeModeState) matchesActiveLocalAudit(event Event, expectedID int) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active != nil && event.ID == expectedID && event.Name == s.active.call.Name
}

func (s *codeModeState) validateActiveLocalAudit(event Event) error {
	if s == nil {
		return ErrFrame
	}
	s.mu.Lock()
	active := s.active
	maxAudit := s.outputCfg.MaxAuditBytes
	var streamedBytes int64
	if active != nil && active.output != nil {
		streamedBytes = active.output.totalBytes
	}
	s.mu.Unlock()
	if active == nil || event.Name != active.call.Name {
		return ErrFrame
	}
	var payload LocalAuditPayload
	if err := StrictDecodeWithLimit(event.Body, &payload, HardMaxFrame); err != nil {
		return fmt.Errorf("%w: malformed local_audit payload", ErrFrame)
	}
	totalBytes, err := validateLocalAuditPayload(payload, streamedBytes, maxAudit)
	if err != nil {
		return fmt.Errorf("%w: invalid local_audit payload: %w", ErrFrame, err)
	}
	s.mu.Lock()
	if s.active != active {
		s.mu.Unlock()
		return ErrFrame
	}
	active.validatedAudit = &validatedLocalAudit{
		payload:    payload,
		totalBytes: totalBytes,
	}
	s.mu.Unlock()
	return nil
}

// hasActiveProgram reports whether a program runs that has not reported its
// exit in the order the frames came. The reader marks the grant exited as soon
// as it sees local_exit, which can be before the call the program made ahead of
// it is handled here; that call is valid, and its closed grant refuses it.
func (s *codeModeState) hasActiveProgram() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active != nil && s.active.programID != "" && !s.active.programExited
}

func (s *codeModeState) recordCrossingLocalOutput(event Event) error {
	if s == nil {
		return ErrFrame
	}
	s.mu.Lock()
	c := s.crossing
	if c == nil || c.exec == nil || c.exec.output == nil || c.exec.validatedAudit != nil || event.ID != c.exec.requestID {
		s.mu.Unlock()
		return ErrFrame
	}
	ch, emit, err := c.exec.output.addChunkRecord(event.Seq, event.Stream, event.Encoding, event.Data)
	sink := s.outputCfg.OutputSink
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if emit && sink != nil {
		sink(ch)
	}
	return nil
}

func (s *codeModeState) hasCrossingLocal() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.crossing != nil
}

// crossingProgramRuns reports whether the crossing execution is a program that
// has not reported its exit, and so can still have sent a host tool call.
func (s *codeModeState) crossingProgramRuns() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.crossing != nil && s.crossing.exec.programID != "" && !s.crossing.exec.programExited
}

func (s *codeModeState) consumeCrossingLocalAudit(event Event, expectedID int) error {
	if s == nil {
		return ErrFrame
	}
	s.mu.Lock()
	c := s.crossing
	if c == nil || c.exec == nil || event.ID != expectedID || event.Name != c.exec.call.Name {
		s.mu.Unlock()
		return ErrFrame
	}
	var streamedBytes int64
	if c.exec.output != nil {
		streamedBytes = c.exec.output.totalBytes
	}
	maxAudit := s.outputCfg.MaxAuditBytes
	s.mu.Unlock()

	var payload LocalAuditPayload
	if err := StrictDecodeWithLimit(event.Body, &payload, HardMaxFrame); err != nil {
		return fmt.Errorf("%w: malformed crossing local_audit payload", ErrFrame)
	}
	totalBytes, err := validateLocalAuditPayload(payload, streamedBytes, maxAudit)
	if err != nil {
		return fmt.Errorf("%w: invalid crossing local_audit payload: %w", ErrFrame, err)
	}

	s.mu.Lock()
	if s.crossing != c {
		s.mu.Unlock()
		return ErrFrame
	}
	c.exec.validatedAudit = &validatedLocalAudit{
		payload:    payload,
		totalBytes: totalBytes,
	}
	s.crossing = nil
	s.mu.Unlock()

	s.finalizeAborted(c.exec, c.abortStatus, c.abortErr)
	return nil
}

func (s *codeModeState) frameBudget(maxTurns int) int {
	if s == nil {
		return 2*maxTurns + 2
	}
	// Each turn can emit infer + tool + local_exit + local_audit + granted tool calls.
	// Streamed local_output chunks are budgeted separately by outputFrameBudget.
	return maxTurns*(4+MaxProgramToolCallsPerExec) + 2
}

func (s *codeModeState) outputFrameBudget(maxTurns int) int64 {
	if s == nil {
		return 0
	}
	return int64(maxTurns) * (s.outputCfg.MaxAuditBytes/1024 + 64)
}

func (s *codeModeState) isLocalOrUnlisted(name string) (approved bool, handled bool) {
	if s == nil {
		return false, false
	}
	if s.approved[name] {
		return true, true
	}
	if IsKnownLocalTool(name) {
		return false, true
	}
	return false, false
}

func isCancelErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrTeardown) || errors.Is(err, ErrLease)
}

func (s *codeModeState) startLocal(ctx context.Context, loop *exchangeLoop, event Event) (Response, error) {
	approved, _ := s.isLocalOrUnlisted(event.Name)
	now := time.Now().UTC()
	callID := ""
	if loop.pending != nil && loop.pending.Call != nil {
		callID = loop.pending.Call.ID
	}
	args := bytes.Clone(event.Body)
	recorded := false
	recordTerminal := func(kind CodeEventKind, isApproved bool, status string, err error) {
		if recorded {
			return
		}
		recorded = true
		finished := time.Now().UTC()
		dur := finished.Sub(now)
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		s.emitEvent(CodeEvent{
			Kind:      kind,
			Timestamp: finished,
			CallID:    callID,
			Tool:      event.Name,
			Arguments: bytes.Clone(args),
			Status:    status,
			Error:     errText,
			Duration:  dur,
		})
		s.emitAudit(LocalToolAudit{
			CallID:     callID,
			Tool:       event.Name,
			Arguments:  bytes.Clone(args),
			Approved:   isApproved,
			Status:     status,
			Error:      errText,
			DurationMS: dur.Milliseconds(),
			StartedAt:  now,
			FinishedAt: finished,
		})
	}
	refuse := func(err error, markFailed bool) (Response, error) {
		if markFailed {
			loop.failed = true
		}
		status := "refused"
		if isCancelErr(primaryFailure(err)) {
			status = "canceled"
		}
		recordTerminal(CodeEventLocalToolRefused, false, status, err)
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, err
	}
	if !approved {
		return refuse(ErrLocalTool, true)
	}
	if len(event.Body) > MaxFrame {
		return refuse(ErrSize, true)
	}
	call, err := loop.beginLocal(event.Name, event.Body)
	if err != nil {
		return refuse(err, false)
	}
	callID = call.ID
	args = bytes.Clone(call.Arguments)
	execSpec := LocalExecSpec{
		CallID:        call.ID,
		Tool:          call.Name,
		ScratchBytes:  s.limits.ScratchBytes,
		MaxAuditBytes: s.outputCfg.MaxAuditBytes,
	}
	var progID string
	var ag *activeGrant
	if call.Name == LocalToolExecPython {
		s.nextProg++
		progID = fmt.Sprintf("prog_%d", s.nextProg)
		execSpec.ProgramID = progID
		execSpec.Limits = s.limits.ToSpec()
		var compiled *compiledGrant
		if s.cfg != nil && s.cfg.GrantFor != nil {
			g, err := s.cfg.GrantFor(Call{ID: call.ID, Name: call.Name, Arguments: bytes.Clone(call.Arguments)})
			if err != nil {
				return refuse(joinSecondary(ErrGrant, fmt.Errorf("choose program grant: %w", err)), true)
			}
			compiled, err = compileGrant(g, loop.conversation.Input.Tools, s.approved, s.limits.Timeout)
			if err != nil {
				return refuse(fmt.Errorf("%w: %w", ErrGrant, err), true)
			}
		} else if s.staticGrant != nil {
			compiled = s.staticGrant
		}
		if err := context.Cause(ctx); err != nil {
			return refuse(err, false)
		}
		now = time.Now().UTC()
		ag = newActiveGrantCompiled(call.ID, progID, compiled, now)
	}
	if err := context.Cause(ctx); err != nil {
		return refuse(err, false)
	}
	spec, err := json.Marshal(execSpec)
	if err != nil {
		return refuse(err, true)
	}
	s.mu.Lock()
	s.crossing = nil
	s.active = &localExecution{
		requestID: event.ID,
		call:      call,
		programID: progID,
		grant:     ag,
		output:    newOutputAccumulator(call.ID, progID, s.outputCfg),
		startedAt: now,
	}
	s.mu.Unlock()
	s.emitEvent(CodeEvent{
		Kind:      CodeEventLocalToolStarted,
		Timestamp: now,
		CallID:    call.ID,
		Tool:      call.Name,
		Arguments: bytes.Clone(call.Arguments),
	})
	if err := context.Cause(ctx); err != nil {
		// The attempt is ending, and supervise records why when it closes the
		// execution.
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, err
	}
	return Response{Kind: "reply", ID: event.ID, Local: true, Body: spec}, nil
}

func (s *codeModeState) recordLocalOutput(event Event) error {
	if s == nil {
		return ErrFrame
	}
	s.mu.Lock()
	active := s.active
	if active == nil || active.output == nil || active.validatedAudit != nil || event.ID != active.requestID {
		s.mu.Unlock()
		return ErrFrame
	}
	ch, emit, err := active.output.addChunkRecord(event.Seq, event.Stream, event.Encoding, event.Data)
	sink := s.outputCfg.OutputSink
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if emit && sink != nil {
		sink(ch)
	}
	return nil
}

// errLocalAuditDuration reports a local_audit duration_ms too large to hold
// in a time.Duration.
var errLocalAuditDuration = errors.New("duration_ms overflows a duration")

// maxLocalAuditDurationMS is the largest duration_ms that converts to a
// time.Duration without wrapping.
const maxLocalAuditDurationMS = math.MaxInt64 / int64(time.Millisecond)

func validateLocalAuditPayload(payload LocalAuditPayload, streamedBytes, maxAuditBytes int64) (int64, error) {
	if payload.Status != "ok" && payload.Status != "error" {
		return 0, fmt.Errorf("invalid status %.64q", payload.Status)
	}
	if payload.DurationMS < 0 || payload.TotalBytes < 0 || payload.ObservedBytes < 0 || payload.DroppedBytes < 0 {
		return 0, fmt.Errorf("negative accounting field")
	}
	if payload.DurationMS > maxLocalAuditDurationMS {
		return 0, fmt.Errorf("duration_ms %d exceeds %d: %w", payload.DurationMS, int64(maxLocalAuditDurationMS), errLocalAuditDuration)
	}
	kind := ProgramFailureKind(payload.FailureKind)
	if !ValidProgramFailureKind(kind) {
		return 0, fmt.Errorf("invalid failure_kind %.64q", payload.FailureKind)
	}
	if !utf8.ValidString(payload.Output) || !utf8.ValidString(payload.Error) {
		return 0, fmt.Errorf("invalid UTF-8 in payload")
	}
	if payload.ExitCode != nil && payload.Signal != nil {
		return 0, fmt.Errorf("exit_code and signal are mutually exclusive")
	}
	if payload.ExitCode != nil && (*payload.ExitCode < 0 || *payload.ExitCode > 255) {
		return 0, fmt.Errorf("exit_code %d out of range", *payload.ExitCode)
	}
	if payload.Signal != nil && (*payload.Signal < 1 || *payload.Signal > 64) {
		return 0, fmt.Errorf("signal %d out of range", *payload.Signal)
	}

	if payload.Status == "ok" {
		if kind != ProgramFailureNone || payload.Error != "" || payload.Signal != nil {
			return 0, fmt.Errorf("status ok cannot carry failure evidence")
		}
		if payload.ExitCode != nil && *payload.ExitCode != 0 {
			return 0, fmt.Errorf("status ok cannot carry non-zero exit_code %d", *payload.ExitCode)
		}
	} else {
		if payload.ExitCode != nil && *payload.ExitCode == 0 {
			return 0, fmt.Errorf("status error cannot carry exit_code 0")
		}
		switch kind {
		case ProgramFailureNone:
			if payload.ExitCode != nil || payload.Signal != nil || payload.Error == "" {
				return 0, fmt.Errorf("status error without failure_kind requires error message and no exit/signal")
			}
		case ProgramFailureExit:
			if payload.Signal != nil {
				return 0, fmt.Errorf("exit_error cannot carry signal")
			}
		case ProgramFailureSignal:
			if payload.ExitCode != nil || payload.Signal == nil {
				return 0, fmt.Errorf("signal failure requires signal without exit_code")
			}
		case ProgramFailureOOM:
			if payload.ExitCode != nil || (payload.Signal != nil && *payload.Signal != int(syscall.SIGKILL)) {
				return 0, fmt.Errorf("oom failure requires SIGKILL or omitted signal without exit_code")
			}
		case ProgramFailureTimeout:
			if payload.ExitCode != nil {
				return 0, fmt.Errorf("timeout failure cannot carry exit_code")
			}
		case ProgramFailureLimit:
			// May carry a non-zero exit_code, a signal, or neither (never both).
		}
	}

	inlineBytes := int64(len(payload.Output))
	if streamedBytes > 0 && inlineBytes > 0 {
		return 0, fmt.Errorf("cannot combine streamed local_output with inline output")
	}
	if maxAuditBytes > 0 && inlineBytes > maxAuditBytes {
		return 0, fmt.Errorf("inline output %d exceeds max_audit_bytes %d", inlineBytes, maxAuditBytes)
	}

	emittedBytes := streamedBytes
	if streamedBytes == 0 {
		emittedBytes = inlineBytes
	}
	if payload.DroppedBytes > math.MaxInt64-emittedBytes {
		return 0, fmt.Errorf("output byte total overflow")
	}
	expectedTotal := emittedBytes + payload.DroppedBytes
	if payload.DroppedBytes > 0 {
		if payload.TotalBytes != expectedTotal {
			return 0, fmt.Errorf("total_bytes %d does not equal emitted %d + dropped %d", payload.TotalBytes, emittedBytes, payload.DroppedBytes)
		}
	} else if payload.TotalBytes != 0 && payload.TotalBytes != expectedTotal {
		return 0, fmt.Errorf("total_bytes %d does not equal emitted %d", payload.TotalBytes, expectedTotal)
	}

	if payload.ObservedBytes > 0 && payload.ObservedBytes != expectedTotal {
		return 0, fmt.Errorf("observed_bytes %d does not equal total_bytes %d", payload.ObservedBytes, expectedTotal)
	}
	return expectedTotal, nil
}

func (s *codeModeState) finishLocal(loop *exchangeLoop, event Event) (Response, *toolDelivery, error) {
	if s == nil {
		return Response{}, nil, ErrFrame
	}
	s.mu.Lock()
	active := s.active
	if active == nil || event.Name != active.call.Name {
		s.mu.Unlock()
		return Response{}, nil, ErrFrame
	}
	s.active = nil
	s.crossing = nil
	s.mu.Unlock()
	active.grant.Close()
	acc := active.output
	var streamedBytes int64
	if acc != nil {
		streamedBytes = acc.totalBytes
	}
	va := active.validatedAudit
	var payload LocalAuditPayload
	var totalBytes int64
	if va != nil {
		payload = va.payload
		totalBytes = va.totalBytes
	} else {
		if err := StrictDecodeWithLimit(event.Body, &payload, HardMaxFrame); err != nil {
			err = fmt.Errorf("%w: malformed local_audit payload", ErrFrame)
			s.finalizeAborted(active, "error", err)
			return Response{}, nil, err
		}
		var err error
		totalBytes, err = validateLocalAuditPayload(payload, streamedBytes, s.outputCfg.MaxAuditBytes)
		if err != nil {
			err = fmt.Errorf("%w: invalid local_audit payload: %w", ErrFrame, err)
			s.finalizeAborted(active, "error", err)
			return Response{}, nil, err
		}
		va = &validatedLocalAudit{payload: payload, totalBytes: totalBytes}
	}
	finished := time.Now().UTC()

	// Format either streamed local_output chunks or inline payload.Output
	// (never both), budgeting the complete model result (including truncation
	// notice, structured error JSON overhead, and outer JSON string escaping)
	// strictly within MaxModelBytes and MaxFrame before committing history (E5/E6).
	snap := s.snapshotAuditOutput(active, va)
	var text string
	var returnedBytes, renderedBytes int
	var truncated bool
	var modelStdoutBuf, modelStderrBuf *modelStreamBuf
	var modelAlreadyTruncated bool
	var inlineBuf modelStreamBuf
	if streamedBytes > 0 {
		modelStdoutBuf = &acc.modelStdout
		modelStderrBuf = &acc.modelStderr
		modelAlreadyTruncated = acc.truncated || payload.DroppedBytes > 0
	} else {
		_, inlineTrunc := inlineBuf.appendRaw([]byte(payload.Output), s.outputCfg.MaxModelBytes)
		modelStdoutBuf = &inlineBuf
		modelAlreadyTruncated = inlineTrunc || payload.DroppedBytes > 0
	}

	emitLocalTerminal := func(status, errMsg string, deliveryRefused bool, deliveryErr error) {
		deliveryErrText := ""
		if deliveryErr != nil {
			deliveryErrText = deliveryErr.Error()
		}
		s.emitLocalTerminal(active, LocalToolAudit{
			CallID:          active.call.ID,
			Tool:            active.call.Name,
			Arguments:       bytes.Clone(active.call.Arguments),
			Approved:        true,
			Status:          status,
			DeliveryRefused: deliveryRefused,
			DeliveryError:   deliveryErrText,
			FailureKind:     payload.FailureKind,
			ExitCode:        payload.ExitCode,
			Signal:          payload.Signal,
			Output:          snap.fullOutput,
			OutputEncoding:  snap.outputEnc,
			Stdout:          snap.fullStdout,
			StdoutEncoding:  snap.stdoutEnc,
			Stderr:          snap.fullStderr,
			StderrEncoding:  snap.stderrEnc,
			Truncated:       truncated,
			AuditTruncated:  snap.auditTruncated,
			TotalBytes:      snap.totalBytes,
			ObservedBytes:   snap.observedBytes,
			ReturnedBytes:   returnedBytes,
			RenderedBytes:   renderedBytes,
			DroppedBytes:    snap.droppedBytes,
			Error:           errMsg,
			DurationMS:      payload.DurationMS,
			StartedAt:       active.startedAt,
			FinishedAt:      finished,
		}, snap.inlineSinkData, text, time.Duration(payload.DurationMS)*time.Millisecond)
	}

	var toolRes ToolResult
	if payload.Status == "error" {
		reason := ProgramFailureKind(payload.FailureKind)
		if reason == ProgramFailureNone {
			reason = ProgramFailureExit
		}
		structured, finalErr, err := formatProgramToolErrorWithStreams(ProgramToolError{
			IsError:      true,
			Reason:       reason,
			Message:      payload.Error,
			ExitCode:     payload.ExitCode,
			Signal:       payload.Signal,
			Stdout:       modelStdoutBuf.String(),
			Stderr:       modelStderrBuf.String(),
			Truncated:    modelAlreadyTruncated,
			TotalBytes:   totalBytes,
			DroppedBytes: payload.DroppedBytes,
			DurationMS:   payload.DurationMS,
		}, modelStdoutBuf, modelStderrBuf, s.outputCfg.MaxModelBytes, event.ID)
		if err != nil {
			emitLocalTerminal(payload.Status, payload.Error, true, err)
			return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, nil, err
		}
		truncated = finalErr.Truncated
		returnedBytes = finalErr.ReturnedBytes
		renderedBytes = finalErr.RenderedBytes
		toolRes = ToolResult{
			Text:       string(structured),
			IsError:    true,
			Structured: structured,
		}
		text = toolRes.Text
	} else {
		text, returnedBytes, renderedBytes, truncated = buildBoundedModelText(
			modelStdoutBuf,
			modelStderrBuf,
			totalBytes,
			modelAlreadyTruncated,
			s.outputCfg.MaxModelBytes,
			event.ID,
		)
		toolRes = ToolResult{Text: text}
	}
	body, err := loop.completeLocal(event.ID, toolRes)
	if err != nil {
		emitLocalTerminal(payload.Status, payload.Error, true, err)
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, nil, err
	}
	// The result is ready; the gate decides whether it is delivered and the
	// record is written from that decision.
	delivery := &toolDelivery{record: func(deliveryErr error) {
		emitLocalTerminal(payload.Status, payload.Error, deliveryErr != nil, deliveryErr)
	}}
	return Response{Kind: "reply", ID: event.ID, Body: body, IsError: toolRes.IsError}, delivery, nil
}

// toolDelivery is a tool result that is ready to go to the box but whose
// terminal audit record has not been written. The attempt gate decides whether
// the result is delivered and settles the record from that decision, so the
// record and the delivery cannot disagree. A delivery is settled exactly once;
// one that is dropped is settled with the reason it was dropped.
type toolDelivery struct {
	settled bool
	// grantLost reports why the program grant no longer covers the result at
	// the moment it would be queued, or nil. It is nil for a result no program
	// grant guards.
	grantLost func(now time.Time) error
	// record writes the terminal audit record: delivered when deliveryErr is
	// nil, otherwise an approved execution whose delivery was refused.
	record func(deliveryErr error)
}

// lost tests the program grant at the point of delivery.
func (d *toolDelivery) lost(now time.Time) error {
	if d == nil || d.grantLost == nil {
		return nil
	}
	return d.grantLost(now)
}

// settle writes the audit record once, from the gate's decision.
func (d *toolDelivery) settle(deliveryErr error) {
	if d == nil || d.settled {
		return
	}
	d.settled = true
	d.record(deliveryErr)
}

// invokeProgramTool runs a host tool call made by a running program. host is
// the attempt's controller-backed authority; it is asked again immediately
// before the tool runs, and there is no way to call this without one.
//
// Every refusal it decides itself is recorded before it returns. A result that
// is ready for the box is not recorded here: it comes back with a toolDelivery
// for the gate to settle.
func (s *codeModeState) invokeProgramTool(ctx context.Context, host dispatchAuthority, loop *exchangeLoop, event Event) (Response, *toolDelivery, error) {
	now := time.Now().UTC()
	// prov is this call's own snapshot of the request's provenance. Hooks get
	// a fresh copy with every record, so nothing a hook keeps or changes
	// reaches the callback context or a later record.
	var prov ToolProvenance
	if event.Provenance != nil {
		prov = *event.Provenance
	}
	provCopy := func() *ToolProvenance {
		if event.Provenance == nil {
			return nil
		}
		p := prov
		return &p
	}
	var callID string
	var started bool
	var recorded bool
	recordTerminal := func(kind CodeEventKind, approved bool, status, output string, err error, deliveryRefused bool, deliveryErr error) {
		if recorded {
			return
		}
		recorded = true
		finished := time.Now().UTC()
		dur := finished.Sub(now)
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		deliveryErrText := ""
		if deliveryErr != nil {
			deliveryErrText = deliveryErr.Error()
		}
		s.emitAudit(LocalToolAudit{
			CallID:          callID,
			Tool:            event.Name,
			Arguments:       bytes.Clone(event.Body),
			Provenance:      provCopy(),
			Approved:        approved,
			Status:          status,
			DeliveryRefused: deliveryRefused,
			DeliveryError:   deliveryErrText,
			Output:          output,
			Error:           errText,
			DurationMS:      dur.Milliseconds(),
			StartedAt:       now,
			FinishedAt:      finished,
		})
		s.emitEvent(CodeEvent{
			Kind:            kind,
			Timestamp:       finished,
			CallID:          callID,
			Tool:            event.Name,
			Arguments:       bytes.Clone(event.Body),
			Provenance:      provCopy(),
			Status:          status,
			DeliveryRefused: deliveryRefused,
			DeliveryError:   deliveryErrText,
			Output:          output,
			Error:           errText,
			Duration:        dur,
		})
	}
	refuse := func(err error) (Response, *toolDelivery, error) {
		s.invalidateActiveGrant()
		recordTerminal(CodeEventProgramToolRefused, false, "refused", "", err, false, nil)
		loop.failed = true
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, nil, err
	}
	rejectDelivery := func(execStatus, execOutput string, execErr, deliveryErr, returnErr error) (Response, *toolDelivery, error) {
		s.invalidateActiveGrant()
		loop.failed = true
		recordTerminal(CodeEventProgramToolFinished, true, execStatus, execOutput, execErr, true, deliveryErr)
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(returnErr)}, nil, returnErr
	}
	cancelPostDispatchDelivery := func(execStatus, execOutput string, cancelErr error) (Response, *toolDelivery, error) {
		recordTerminal(CodeEventProgramToolFinished, true, execStatus, execOutput, nil, true, cancelErr)
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(cancelErr)}, nil, cancelErr
	}
	safeAuditOutput := func(text string) string {
		if len(text) > MaxFrame || !utf8.ValidString(text) {
			return ""
		}
		return text
	}
	cancelReturn := func(err error) (Response, *toolDelivery, error) {
		kind := CodeEventProgramToolRefused
		approved := false
		if started {
			kind = CodeEventProgramToolFinished
			approved = true
		}
		recordTerminal(kind, approved, "canceled", "", err, false, nil)
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, nil, err
	}
	if s == nil || event.Provenance == nil {
		return refuse(ErrTool)
	}
	s.mu.Lock()
	active := s.active
	if active == nil && s.crossing != nil {
		// A teardown began after the call was admitted. The execution is still
		// the one the call belongs to, and its grant is closed.
		active = s.crossing.exec
	}
	if active == nil || active.programID == "" {
		s.mu.Unlock()
		if cause := context.Cause(ctx); active == nil && cause != nil {
			return cancelReturn(cause)
		}
		return refuse(ErrTool)
	}
	activeCallID := active.call.ID
	activeProgID := active.programID
	activeGrant := active.grant
	s.mu.Unlock()

	if prov.ModelCallID != activeCallID || prov.ProgramID != activeProgID {
		return refuse(ErrTool)
	}
	// Programs cannot recursively invoke local tools or undeclared tools.
	if s.approved[event.Name] || IsKnownLocalTool(event.Name) {
		return refuse(ErrGrant)
	}
	if !slices.ContainsFunc(loop.conversation.Input.Tools, func(d Definition) bool { return d.Name == event.Name }) {
		return refuse(ErrGrant)
	}
	if cause, cancelled := activeGrant.ended(ctx, time.Now().UTC()); cancelled {
		return cancelReturn(cause)
	}
	if len(event.Body) > MaxFrame {
		return refuse(ErrSize)
	}
	if err := activeGrant.AuthorizeContext(ctx, event.Name, event.Body, time.Now().UTC()); err != nil {
		if cause, cancelled := activeGrant.ended(ctx, time.Now().UTC()); cancelled {
			return cancelReturn(cause)
		}
		return refuse(err)
	}
	if loop.tool == nil {
		return refuse(ErrTool)
	}
	if cause, cancelled := activeGrant.ended(ctx, time.Now().UTC()); cancelled {
		return cancelReturn(cause)
	}
	s.mu.Lock()
	active.programCalls++
	callSeq := active.programCalls
	s.mu.Unlock()
	callID = fmt.Sprintf("%s:%s:%d", prov.ModelCallID, prov.ProgramID, callSeq)
	call := Call{
		ID:        callID,
		Name:      event.Name,
		Arguments: bytes.Clone(event.Body),
	}
	started = true
	s.emitEvent(CodeEvent{
		Kind:       CodeEventProgramToolStarted,
		Timestamp:  now,
		CallID:     callID,
		Tool:       call.Name,
		Arguments:  bytes.Clone(call.Arguments),
		Provenance: provCopy(),
	})
	// Recheck cancellation and grant authorization immediately before invoking
	// Host.Tool in case the synchronous start-event hook outlived either or
	// local_exit invalidated the grant while queued.
	if cause, cancelled := activeGrant.ended(ctx, time.Now().UTC()); cancelled {
		return cancelReturn(cause)
	} else if cause != nil {
		return refuse(cause)
	}
	toolCtx := withToolProvenance(ctx, prov)
	var cancelTool context.CancelFunc
	if deadline := activeGrant.Deadline(); !deadline.IsZero() {
		toolCtx, cancelTool = context.WithDeadlineCause(toolCtx, deadline, ErrGrant)
		defer cancelTool()
	}
	if err := context.Cause(toolCtx); err != nil {
		if cause, cancelled := activeGrant.ended(ctx, time.Now().UTC()); cancelled {
			return cancelReturn(cause)
		}
		return refuse(ErrGrant)
	}
	_, authErr := authorizeDispatch(toolCtx, toolCtx, host)
	// The host's answer may have taken a while. The call and its grant are
	// tested again right before the tool runs.
	cause, cancelled := activeGrant.ended(ctx, time.Now().UTC())
	switch {
	case cancelled:
		return cancelReturn(cause)
	case authErr != nil:
		return refuse(authErr)
	case cause != nil:
		return refuse(cause)
	}
	loop.toolCalls++
	output, fault := loop.tool(toolCtx, call)
	if ctx.Err() == nil && !activeGrant.IsProgramExited() && errors.Is(context.Cause(toolCtx), ErrGrant) {
		activeGrant.Close()
		if fault.Independent != nil {
			returnErr := &AttemptError{Cause: ErrGrant, Callback: fault.Independent, joined: true}
			return rejectDelivery("error", "", fault.Independent, ErrGrant, returnErr)
		}
		if fault.Interrupted {
			return rejectDelivery("canceled", "", ErrGrant, ErrGrant, ErrGrant)
		}
		if fault.NotSent {
			returnErr := &AttemptError{Cause: ErrGrant, Callback: ErrCallback, joined: true}
			return rejectDelivery("error", "", ErrCallback, ErrGrant, returnErr)
		}
		execStatus := "ok"
		if output.IsError {
			execStatus = "error"
		}
		return rejectDelivery(execStatus, safeAuditOutput(output.Text), nil, ErrGrant, ErrGrant)
	}
	if err := callbackFault(ErrTool, fault); err != nil {
		markFailed := !errors.Is(err, ErrTeardown) || fault.Independent != nil
		if markFailed {
			s.invalidateActiveGrant()
			loop.failed = true
		}
		status := "error"
		if !markFailed {
			status = "canceled"
		}
		// Nothing reaches the program when the call was cancelled under the
		// tool, so the cancellation is recorded as the refused delivery, apart
		// from the execution's own status and fault. A tool that failed with
		// nothing cancelled has no refused delivery: its fault is the record.
		var deliveryErr error
		switch cerr := context.Cause(ctx); {
		case cerr != nil:
			deliveryErr = cerr
		case activeGrant.IsProgramExited():
			deliveryErr = ErrTeardown
		case !markFailed:
			deliveryErr = err
		}
		recordTerminal(CodeEventProgramToolFinished, true, status, "", err, deliveryErr != nil, deliveryErr)
		return Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}, nil, err
	}
	execStatus := "ok"
	if output.IsError {
		execStatus = "error"
	}
	auditOutput := safeAuditOutput(output.Text)
	pending := func(grantLost func(time.Time) error) *toolDelivery {
		return &toolDelivery{
			grantLost: grantLost,
			record: func(deliveryErr error) {
				if deliveryErr != nil {
					recordTerminal(CodeEventProgramToolFinished, true, execStatus, auditOutput, nil, true, deliveryErr)
					return
				}
				recordTerminal(CodeEventProgramToolFinished, true, execStatus, output.Text, nil, false, nil)
			},
		}
	}
	if output.Stop {
		if ctx.Err() != nil && !errors.Is(context.Cause(ctx), ErrTeardown) {
			return cancelPostDispatchDelivery(execStatus, auditOutput, context.Cause(ctx))
		}
		if len(output.Text) > MaxFrame {
			return rejectDelivery(execStatus, "", nil, ErrSize, ErrSize)
		}
		if !utf8.ValidString(output.Text) {
			return rejectDelivery(execStatus, "", nil, ErrOutput, ErrOutput)
		}
		loop.stopped = true
		return Response{Kind: "reply", ID: event.ID, Stop: true}, pending(nil), nil
	}
	if cause, cancelled := activeGrant.ended(ctx, time.Now().UTC()); cancelled {
		return cancelPostDispatchDelivery(execStatus, auditOutput, cause)
	} else if cause != nil {
		return rejectDelivery(execStatus, auditOutput, nil, cause, cause)
	}
	if len(output.Text) > MaxFrame {
		return rejectDelivery(execStatus, "", nil, ErrSize, ErrSize)
	}
	if !utf8.ValidString(output.Text) {
		return rejectDelivery(execStatus, "", nil, ErrOutput, ErrOutput)
	}
	body, err := json.Marshal(output.Text)
	if err != nil {
		return rejectDelivery(execStatus, "", nil, ErrOutput, ErrOutput)
	}
	if _, err = encodeFrame(Response{Kind: "reply", ID: event.ID, Body: body, IsError: output.IsError}); err != nil {
		return rejectDelivery(execStatus, auditOutput, nil, err, err)
	}
	if len(body)+256 > MaxFrame {
		return rejectDelivery(execStatus, auditOutput, nil, ErrSize, ErrSize)
	}
	// The grant was live a moment ago, but the host is asked once more before
	// the result is queued and that call may block. The gate tests the grant
	// again at that point and writes the record from what it decides.
	return Response{Kind: "reply", ID: event.ID, Body: body, IsError: output.IsError}, pending(func(now time.Time) error {
		// A cancelled call is the gate's to report.
		cause, cancelled := activeGrant.ended(context.WithoutCancel(ctx), now)
		if cause != nil && !cancelled {
			s.invalidateActiveGrant()
			loop.failed = true
		}
		return cause
	}), nil
}

// DefaultScratchBytes is the default capacity of a sandbox scratch directory.
const DefaultScratchBytes = 64 << 20

type scratchWriteFile interface {
	Write([]byte) (int, error)
	Close() error
}

type scratchWriteOps struct {
	randRead   func([]byte) (int, error)
	createTemp func(root *os.Root, rel string) (scratchWriteFile, error)
	rename     func(root *os.Root, oldRel, newRel string) error
	remove     func(root *os.Root, rel string) error
}

const (
	scratchTempPrefix      = ".tether_write_"
	scratchTempSuffix      = ".tmp"
	maxScratchTempAttempts = 8
)

func writeScratchFileAtomic(root *os.Root, dir, rel string, data []byte, ops scratchWriteOps) error {
	randRead := ops.randRead
	if randRead == nil {
		randRead = rand.Read
	}
	createTemp := ops.createTemp
	if createTemp == nil {
		createTemp = func(r *os.Root, name string) (scratchWriteFile, error) {
			return r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
		}
	}
	rename := ops.rename
	if rename == nil {
		rename = func(r *os.Root, oldRel, newRel string) error {
			return r.Rename(oldRel, newRel)
		}
	}
	remove := ops.remove
	if remove == nil {
		remove = func(r *os.Root, name string) error {
			return r.Remove(name)
		}
	}

	var f scratchWriteFile
	var tmpRel string
	for attempt := 0; attempt < maxScratchTempAttempts; attempt++ {
		var rnd [16]byte
		if _, err := randRead(rnd[:]); err != nil {
			return fmt.Errorf("generate scratch temp name: %w", err)
		}
		tmpName := scratchTempPrefix + hex.EncodeToString(rnd[:]) + scratchTempSuffix
		if dir != "." && dir != "" {
			tmpRel = dir + "/" + tmpName
		} else {
			tmpRel = tmpName
		}
		opened, err := createTemp(root, tmpRel)
		if err == nil {
			f = opened
			break
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return wrapStorageErr("create scratch temp file", err)
	}
	if f == nil {
		return fmt.Errorf("create scratch temp file: exhausted unique names: %w", os.ErrExist)
	}

	// rollback removes the temporary file and reports a failure to do so
	// beside the failure that caused it, since the file still uses capacity.
	rollback := func(cause error) error {
		if rmErr := remove(root, tmpRel); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return errors.Join(cause, fmt.Errorf("remove scratch temp file: %w: %w", ErrProgramCleanup, rmErr))
		}
		return cause
	}
	wn, writeErr := f.Write(data)
	if writeErr == nil && wn != len(data) {
		writeErr = io.ErrShortWrite
	}
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		// Both failures are reported when both happened, and the temporary
		// file is removed once for the pair.
		return rollback(errors.Join(
			wrapStorageErr("write scratch file", writeErr),
			wrapStorageErr("close scratch file", closeErr),
		))
	}
	if err := rename(root, tmpRel, rel); err != nil {
		return rollback(wrapStorageErr("rename scratch file", err))
	}
	return nil
}

// ScratchStore executes bounded, path-confined scratch file operations inside
// a dedicated root directory.
type ScratchStore struct {
	root     string
	maxBytes int64
	writeOps scratchWriteOps
}

// NewScratchStore creates a scratch store rooted at dir with an optional byte cap.
func NewScratchStore(dir string, maxBytes int64) *ScratchStore {
	if maxBytes <= 0 {
		maxBytes = DefaultScratchBytes
	}
	return &ScratchStore{root: dir, maxBytes: maxBytes}
}

func cleanScratchRelPath(rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, '\x00') || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return "", fmt.Errorf("invalid scratch path: %w", ErrInput)
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("scratch path escapes root: %w", ErrInput)
	}
	return filepath.ToSlash(cleaned), nil
}

func rejectSymlinkComponents(root *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("scratch symlink not permitted: %w", ErrInput)
		}
	}
	return nil
}

const (
	scratchReadDirBatchSize = 64
	scratchMaxWalkDepth     = 128
)

var errCapacityExceeded = errors.New("scratch capacity exceeded")

// ErrScratchDepth reports a scratch directory tree deeper than the bounded
// traversal enters. It wraps ErrSize.
var ErrScratchDepth = fmt.Errorf("%w: scratch directory depth exceeds limit", ErrSize)

// checkScratchDirDepth refuses a directory path the bounded traversal could
// not enter. The traversal counts the scratch root as its first frame, so a
// directory may sit at most scratchMaxWalkDepth-1 components below the root.
// dir is a cleaned, slash-separated path relative to the root, or ".".
func checkScratchDirDepth(dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	if depth := strings.Count(dir, "/") + 1; depth > scratchMaxWalkDepth-1 {
		return fmt.Errorf("scratch directory %d levels below the root, limit %d: %w", depth, scratchMaxWalkDepth-1, ErrScratchDepth)
	}
	return nil
}

type scratchWalkHooks struct {
	onBatch func(batchLen int)
}

// walkScratchBatched traverses relBase under root using an explicit bounded
// stack and fixed-size ReadDir batches so neither scratch capacity accounting
// nor directory listing materializes or sorts entire directories in memory.
func walkScratchBatched(root *os.Root, relBase string, visit func(relPath string, d fs.DirEntry) error) error {
	return walkScratchBatchedWithHooks(root, relBase, scratchReadDirBatchSize, scratchWalkHooks{}, visit)
}

func walkScratchBatchedWithHooks(root *os.Root, relBase string, batchSize int, hooks scratchWalkHooks, visit func(relPath string, d fs.DirEntry) error) error {
	if batchSize <= 0 {
		batchSize = scratchReadDirBatchSize
	}
	f, err := root.OpenFile(relBase, os.O_RDONLY|openNoFollow, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return fmt.Errorf("scratch path is not a directory: %w", ErrInput)
	}

	type dirFrame struct {
		rel     string
		file    *os.File
		entries []fs.DirEntry
		idx     int
	}
	stack := make([]dirFrame, 1, 8)
	stack[0] = dirFrame{rel: relBase, file: f}
	defer func() {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].file != nil {
				_ = stack[i].file.Close()
			}
		}
	}()

	for len(stack) > 0 {
		top := &stack[len(stack)-1]
		if top.idx >= len(top.entries) {
			batch, rerr := top.file.ReadDir(batchSize)
			if len(batch) > 0 {
				if hooks.onBatch != nil {
					hooks.onBatch(len(batch))
				}
				top.entries = batch
				top.idx = 0
				if rerr != nil && !errors.Is(rerr, io.EOF) {
					return rerr
				}
			} else {
				_ = top.file.Close()
				top.file = nil
				top.entries = nil
				stack = stack[:len(stack)-1]
				if rerr != nil && !errors.Is(rerr, io.EOF) {
					return rerr
				}
				continue
			}
		}

		d := top.entries[top.idx]
		top.entries[top.idx] = nil
		top.idx++

		var entryPath string
		if top.rel == "." {
			entryPath = d.Name()
		} else {
			entryPath = top.rel + "/" + d.Name()
		}
		if d.Type()&os.ModeSymlink != 0 {
			continue
		}
		if d.IsDir() {
			if len(stack) >= scratchMaxWalkDepth {
				return fmt.Errorf("scratch traversal reached %d open directories: %w", scratchMaxWalkDepth, ErrScratchDepth)
			}
			sub, oerr := root.OpenFile(entryPath, os.O_RDONLY|openNoFollow, 0)
			if oerr != nil {
				if errors.Is(oerr, os.ErrNotExist) || errors.Is(oerr, syscall.ELOOP) || errors.Is(oerr, syscall.ENOTDIR) {
					continue
				}
				return oerr
			}
			sfi, serr := sub.Stat()
			if serr != nil {
				_ = sub.Close()
				if errors.Is(serr, os.ErrNotExist) {
					continue
				}
				return serr
			}
			if !sfi.IsDir() {
				_ = sub.Close()
				continue
			}
			stack = append(stack, dirFrame{rel: entryPath, file: sub})
			continue
		}
		if err := visit(entryPath, d); err != nil {
			return err
		}
	}
	return nil
}

func (s *ScratchStore) totalSize(root *os.Root, stopAbove int64) (int64, error) {
	var total int64
	err := walkScratchBatched(root, ".", func(_ string, d fs.DirEntry) error {
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		total, err = addScratchSize(total, info.Size(), stopAbove)
		return err
	})
	return total, err
}

// addScratchSize adds one file's size to total, up to stopAbove when that is
// not negative. A program chooses the sizes, and a sparse file can claim any,
// so a sum that an int64 cannot hold is over every capacity.
func addScratchSize(total, size, stopAbove int64) (int64, error) {
	if size > math.MaxInt64-total {
		return math.MaxInt64, errCapacityExceeded
	}
	total += size
	if stopAbove >= 0 && total > stopAbove {
		return total, errCapacityExceeded
	}
	return total, nil
}

func decodeStrictJSONObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := StrictDecode(raw, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, fmt.Errorf("arguments must be a JSON object: %w", ErrInput)
	}
	return fields, nil
}

func decodeStrictStringField(raw json.RawMessage, name string) (string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", fmt.Errorf("field %q must be a string, not null: %w", name, ErrInput)
	}
	var s string
	if err := StrictDecode(raw, &s); err != nil {
		return "", fmt.Errorf("field %q must be a string: %w", name, ErrInput)
	}
	return s, nil
}

func decodeLocalToolStringArgs(tool string, rawArgs json.RawMessage, required, optional []string) (map[string]string, error) {
	fields, err := decodeStrictJSONObject(rawArgs)
	if err != nil {
		return nil, fmt.Errorf("%s arguments: %w", tool, err)
	}
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, k := range required {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range fields {
		if !allowed[k] {
			return nil, fmt.Errorf("%s arguments: unknown field %q: %w", tool, k, ErrUnknown)
		}
	}
	out := make(map[string]string, len(fields))
	for _, k := range required {
		raw, ok := fields[k]
		if !ok {
			return nil, fmt.Errorf("%s arguments: missing required field %q: %w", tool, k, ErrInput)
		}
		v, err := decodeStrictStringField(raw, k)
		if err != nil {
			return nil, fmt.Errorf("%s arguments: %w", tool, err)
		}
		out[k] = v
	}
	for _, k := range optional {
		raw, ok := fields[k]
		if !ok {
			continue
		}
		v, err := decodeStrictStringField(raw, k)
		if err != nil {
			return nil, fmt.Errorf("%s arguments: %w", tool, err)
		}
		out[k] = v
	}
	return out, nil
}

// DecodeExecPythonArgs strictly validates exec_python arguments, requiring a
// JSON object containing only the required string field "code" and rejecting
// null, missing, non-string, duplicate, or unknown fields.
func DecodeExecPythonArgs(rawArgs json.RawMessage) (string, error) {
	vals, err := decodeLocalToolStringArgs(LocalToolExecPython, rawArgs, []string{"code"}, nil)
	if err != nil {
		return "", err
	}
	return vals["code"], nil
}

func decodeWriteScratchArgs(rawArgs json.RawMessage) (path, content string, err error) {
	vals, err := decodeLocalToolStringArgs(LocalToolWriteScratch, rawArgs, []string{"path", "content"}, nil)
	if err != nil {
		return "", "", err
	}
	return vals["path"], vals["content"], nil
}

func decodeReadScratchArgs(rawArgs json.RawMessage) (string, error) {
	vals, err := decodeLocalToolStringArgs(LocalToolReadScratch, rawArgs, []string{"path"}, nil)
	if err != nil {
		return "", err
	}
	return vals["path"], nil
}

func decodeDeleteScratchArgs(rawArgs json.RawMessage) (string, error) {
	vals, err := decodeLocalToolStringArgs(LocalToolDeleteScratch, rawArgs, []string{"path"}, nil)
	if err != nil {
		return "", err
	}
	return vals["path"], nil
}

func decodeListScratchArgs(rawArgs json.RawMessage) (string, error) {
	if len(rawArgs) == 0 {
		return "", nil
	}
	vals, err := decodeLocalToolStringArgs(LocalToolListScratch, rawArgs, nil, []string{"dir"})
	if err != nil {
		return "", err
	}
	return vals["dir"], nil
}

// Execute runs a scratch local tool (read_scratch, write_scratch, list_scratch,
// or delete_scratch) against the confined root using symlink-safe os.Root I/O.
func (s *ScratchStore) Execute(name string, rawArgs json.RawMessage) (string, error) {
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return "", err
	}
	defer root.Close()

	switch name {
	case LocalToolWriteScratch:
		path, content, err := decodeWriteScratchArgs(rawArgs)
		if err != nil {
			return "", err
		}
		rel, err := cleanScratchRelPath(path)
		if err != nil {
			return "", err
		}
		if err := rejectSymlinkComponents(root, rel); err != nil {
			return "", err
		}
		var prev int64
		if info, err := root.Lstat(rel); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("scratch symlink not permitted: %w", ErrInput)
			}
			if info.IsDir() {
				return "", fmt.Errorf("scratch target is a directory: %w", ErrInput)
			}
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("scratch target is not a regular file: %w", ErrInput)
			}
			prev = info.Size()
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		// A directory this write would create must stay enterable by the
		// traversal that accounts for capacity before every later write.
		dir := filepath.ToSlash(filepath.Dir(rel))
		if err := checkScratchDirDepth(dir); err != nil {
			return "", err
		}
		data := []byte(content)
		if int64(len(data)) > s.maxBytes {
			return "", fmt.Errorf("scratch capacity exceeded: %w", ErrSize)
		}
		maxUsed := s.maxBytes - int64(len(data))
		if prev > 0 {
			if prev > math.MaxInt64-maxUsed {
				maxUsed = math.MaxInt64
			} else {
				maxUsed += prev
			}
		}
		used, err := s.totalSize(root, maxUsed)
		if errors.Is(err, errCapacityExceeded) {
			return "", fmt.Errorf("scratch capacity exceeded: %w", ErrSize)
		}
		if err != nil {
			return "", err
		}
		if used-prev+int64(len(data)) > s.maxBytes {
			return "", fmt.Errorf("scratch capacity exceeded: %w", ErrSize)
		}
		if dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0700); err != nil {
				return "", wrapStorageErr("create scratch directory", err)
			}
		}
		if err := writeScratchFileAtomic(root, dir, rel, data, s.writeOps); err != nil {
			return "", err
		}
		return fmt.Sprintf("wrote %d bytes to %s", len(data), rel), nil

	case LocalToolReadScratch:
		path, err := decodeReadScratchArgs(rawArgs)
		if err != nil {
			return "", err
		}
		rel, err := cleanScratchRelPath(path)
		if err != nil {
			return "", err
		}
		if err := rejectSymlinkComponents(root, rel); err != nil {
			return "", err
		}
		f, err := root.OpenFile(rel, os.O_RDONLY|openNoFollow, 0)
		if err != nil {
			return "", err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("scratch path is not a regular file: %w", ErrInput)
		}
		data, err := readAllBounded(f, s.maxBytes)
		if err != nil {
			return "", err
		}
		if !utf8.Valid(data) {
			return "", ErrUnicode
		}
		return string(data), nil

	case LocalToolListScratch:
		var out bytes.Buffer
		if _, _, err := s.listScratch(root, rawArgs, s.maxBytes, &out, true); err != nil {
			return "", err
		}
		return out.String(), nil

	case LocalToolDeleteScratch:
		path, err := decodeDeleteScratchArgs(rawArgs)
		if err != nil {
			return "", err
		}
		rel, err := cleanScratchRelPath(path)
		if err != nil {
			return "", err
		}
		if parent := filepath.ToSlash(filepath.Dir(rel)); parent != "." && parent != "" {
			if err := rejectSymlinkComponents(root, parent); err != nil {
				return "", err
			}
		}
		if err := root.Remove(rel); err != nil {
			return "", err
		}
		return fmt.Sprintf("deleted %s", rel), nil

	default:
		return "", ErrLocalTool
	}
}

// ExecuteStream executes a scratch local tool and streams its output into
// streamOut in bounded chunks so large reads or directory listings never
// exceed MaxFrame. When output exceeds maxBytes, streaming stops cleanly and
// droppedBytes reports the exact number of omitted bytes.
func (s *ScratchStore) ExecuteStream(name string, rawArgs json.RawMessage, maxBytes int64, streamOut io.Writer) (totalBytes int64, droppedBytes int64, err error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAuditOutput
	}
	if streamOut == nil {
		out, err := s.Execute(name, rawArgs)
		if err != nil {
			return 0, 0, err
		}
		return int64(len(out)), 0, nil
	}
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()

	switch name {
	case LocalToolReadScratch:
		path, err := decodeReadScratchArgs(rawArgs)
		if err != nil {
			return 0, 0, err
		}
		rel, err := cleanScratchRelPath(path)
		if err != nil {
			return 0, 0, err
		}
		if err := rejectSymlinkComponents(root, rel); err != nil {
			return 0, 0, err
		}
		f, err := root.OpenFile(rel, os.O_RDONLY|openNoFollow, 0)
		if err != nil {
			return 0, 0, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return 0, 0, err
		}
		if !info.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("scratch path is not a regular file: %w", ErrInput)
		}
		return streamScratchFile(f, info.Size(), maxBytes, streamOut)

	case LocalToolListScratch:
		return s.listScratch(root, rawArgs, maxBytes, streamOut, false)

	default:
		out, err := s.Execute(name, rawArgs)
		if err != nil {
			return 0, 0, err
		}
		raw := []byte(out)
		total := int64(len(raw))
		// The confirmation is held to the output budget here, like file and
		// listing output, so a long path is a truncated success and never an
		// overrun the writer has to refuse.
		if maxBytes <= 0 {
			maxBytes = DefaultMaxAuditOutput
		}
		if total > maxBytes {
			raw = raw[:utf8SafeCut(raw, int(maxBytes))]
		}
		wn, werr := streamOut.Write(raw)
		if werr == nil && wn != len(raw) {
			werr = io.ErrShortWrite
		}
		if werr != nil && !errors.Is(werr, ErrSize) {
			return total, total - int64(wn), werr
		}
		return total, total - int64(wn), nil
	}
}

// streamScratchFile streams valid UTF-8 bytes from r up to maxBytes into
// streamOut while preserving file size, emitted bytes, and dropped bytes across
// every failure mode (invalid UTF-8 mid-file or at EOF, read errors, and write errors).
func streamScratchFile(r io.Reader, fileSize int64, maxBytes int64, streamOut io.Writer) (totalBytes int64, droppedBytes int64, err error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAuditOutput
	}
	var bytesRead int64
	var emitted int64
	totalFor := func() int64 {
		total := fileSize
		if bytesRead > total {
			total = bytesRead
		}
		if emitted > total {
			total = emitted
		}
		return total
	}
	buf := make([]byte, DefaultOutputChunkBytes)
	var carry []byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			bytesRead += int64(n)
			chunk := buf[:n]
			if len(carry) > 0 {
				chunk = append(append([]byte(nil), carry...), chunk...)
				carry = carry[:0]
			}
			split := len(chunk)
			if rerr == nil {
				// Hold back any incomplete trailing UTF-8 rune (at most 3 bytes).
				for back := 1; back <= 3 && back <= len(chunk); back++ {
					if utf8.RuneStart(chunk[len(chunk)-back]) {
						if !utf8.FullRune(chunk[len(chunk)-back:]) {
							split = len(chunk) - back
						}
						break
					}
				}
			}
			if !utf8.Valid(chunk[:split]) {
				total := totalFor()
				return total, total - emitted, ErrUnicode
			}
			if split < len(chunk) {
				carry = append(carry[:0], chunk[split:]...)
			}
			piece := chunk[:split]
			if len(piece) > 0 {
				rem := maxBytes - emitted
				if rem <= 0 {
					total := totalFor()
					return total, total - emitted, nil
				}
				hitBudget := false
				if int64(len(piece)) > rem {
					cut := utf8SafeCut(piece, int(rem))
					piece = piece[:cut]
					hitBudget = true
				}
				if len(piece) > 0 {
					wn, werr := streamOut.Write(piece)
					emitted += int64(wn)
					if werr == nil && wn != len(piece) {
						werr = io.ErrShortWrite
					}
					if errors.Is(werr, ErrSize) {
						total := totalFor()
						return total, total - emitted, nil
					}
					if werr != nil {
						total := totalFor()
						return total, total - emitted, werr
					}
				}
				if hitBudget {
					total := totalFor()
					return total, total - emitted, nil
				}
			}
		}
		if errors.Is(rerr, io.EOF) {
			if len(carry) > 0 {
				if !utf8.Valid(carry) {
					total := totalFor()
					return total, total - emitted, ErrUnicode
				}
				rem := maxBytes - emitted
				if rem > 0 && int64(len(carry)) <= rem {
					wn, werr := streamOut.Write(carry)
					emitted += int64(wn)
					if werr == nil && wn != len(carry) {
						werr = io.ErrShortWrite
					}
					if werr != nil && !errors.Is(werr, ErrSize) {
						total := totalFor()
						return total, total - emitted, werr
					}
				}
			}
			total := totalFor()
			return total, total - emitted, nil
		}
		if rerr != nil {
			total := totalFor()
			return total, total - emitted, rerr
		}
	}
}

// listScratch performs a single bounded batched directory traversal via
// walkScratchBatched and streams the JSON array into streamOut without
// materializing or sorting entire directories in memory. When failOnOverflow
// is true, exceeding maxBytes returns ErrSize immediately; otherwise emission
// stops at maxBytes while bounded batched counting continues over remaining
// entries so totalBytes and droppedBytes reflect the full listing.
func (s *ScratchStore) listScratch(root *os.Root, rawArgs json.RawMessage, maxBytes int64, streamOut io.Writer, failOnOverflow bool) (totalBytes int64, droppedBytes int64, err error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAuditOutput
	}
	dir, err := decodeListScratchArgs(rawArgs)
	if err != nil {
		return 0, 0, err
	}
	relBase := "."
	if dir != "" && dir != "." {
		relBase, err = cleanScratchRelPath(dir)
		if err != nil {
			return 0, 0, err
		}
		if err := rejectSymlinkComponents(root, relBase); err != nil {
			return 0, 0, err
		}
		fi, err := root.Lstat(relBase)
		if err != nil {
			return 0, 0, err
		}
		if !fi.IsDir() {
			return 0, 0, fmt.Errorf("scratch list target is not a directory: %w", ErrInput)
		}
	}

	buf := make([]byte, 0, DefaultOutputChunkBytes)
	var emitted int64
	flush := func() (hitLimit bool, err error) {
		if len(buf) == 0 {
			return false, nil
		}
		wn, werr := streamOut.Write(buf)
		emitted += int64(wn)
		expected := len(buf)
		buf = buf[:0]
		if werr == nil && wn != expected {
			werr = io.ErrShortWrite
		}
		if errors.Is(werr, ErrSize) {
			if failOnOverflow {
				return true, ErrSize
			}
			return true, nil
		}
		if werr != nil {
			return false, werr
		}
		return false, nil
	}
	emitPiece := func(piece []byte) (hitLimit bool, err error) {
		rem := maxBytes - (emitted + int64(len(buf)))
		if failOnOverflow && int64(len(piece)) > rem {
			return true, ErrSize
		}
		if rem <= 0 {
			if _, ferr := flush(); ferr != nil {
				return false, ferr
			}
			return true, nil
		}
		if int64(len(piece)) > rem {
			cut := utf8SafeCut(piece, int(rem))
			piece = piece[:cut]
			hitLimit = true
		}
		if len(piece) > 0 {
			buf = append(buf, piece...)
		}
		if len(buf) >= DefaultOutputChunkBytes || hitLimit {
			fHit, ferr := flush()
			if ferr != nil {
				return false, ferr
			}
			if fHit {
				hitLimit = true
			}
		}
		return hitLimit, nil
	}

	totalFor := func() int64 {
		if emitted > totalBytes {
			return emitted
		}
		return totalBytes
	}

	var limitHit bool
	totalBytes = 1
	hit, err := emitPiece([]byte("["))
	if err != nil {
		total := totalFor()
		return total, total - emitted, err
	}
	if hit {
		if _, ferr := flush(); ferr != nil {
			total := totalFor()
			return total, total - emitted, ferr
		}
		limitHit = true
	}

	var count int
	walkErr := walkScratchBatched(root, relBase, func(p string, d fs.DirEntry) error {
		encoded, merr := json.Marshal(filepath.ToSlash(p))
		if merr != nil {
			return merr
		}
		pieceLen := len(encoded)
		if count > 0 {
			pieceLen++
		}
		count++
		totalBytes += int64(pieceLen)
		if limitHit {
			return nil
		}
		var piece []byte
		if count > 1 {
			piece = make([]byte, pieceLen)
			piece[0] = ','
			copy(piece[1:], encoded)
		} else {
			piece = encoded
		}
		stopped, eerr := emitPiece(piece)
		if eerr != nil {
			return eerr
		}
		if stopped {
			if _, ferr := flush(); ferr != nil {
				return ferr
			}
			limitHit = true
		}
		return nil
	})
	if walkErr != nil {
		total := totalFor()
		return total, total - emitted, walkErr
	}

	totalBytes++
	if !limitHit {
		if _, err := emitPiece([]byte("]")); err != nil {
			total := totalFor()
			return total, total - emitted, err
		}
		if _, ferr := flush(); ferr != nil {
			total := totalFor()
			return total, total - emitted, ferr
		}
	}
	return totalBytes, totalBytes - emitted, nil
}

func readAllBounded(f *os.File, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultScratchBytes
	}
	// One byte past the limit tells an over-limit file from one that fits.
	// The largest limit has no byte past it, and nothing can exceed it.
	probe := limit
	if probe < math.MaxInt64 {
		probe++
	}
	data, err := io.ReadAll(io.LimitReader(f, probe))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrSize
	}
	return data, nil
}
