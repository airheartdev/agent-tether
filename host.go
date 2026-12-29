package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type Result struct {
	Text              string
	Stopped           bool
	Calls, ModelCalls int
	LeaseRenewals     int
	ToolCalls         int `json:"-"`
	Reason            string
	Evidence          *ExitEvidence
	Late, Egress      uint64
	Usage             UsageTotals
	CallUsage         []CallUsage `json:"CallUsage,omitempty"`
	Policy            string      `json:"Policy,omitempty"` // applied worker policy, set once the worker proves it launched
}

type Observation struct {
	Profile               string
	Elapsed               time.Duration
	ModelCalls, ToolCalls int
	Egress                uint64
	Outcome               error
}
type Observer func(Observation)

// IsolationCodeMode enables the separate /scratch tmpfs mount for code-mode
// attempts while leaving /tmp noexec and --network=none intact.
type IsolationCodeMode struct {
	ScratchBytes int64
	ExecPython   bool
}

type Isolation struct {
	// Runtime is the admitted runtime the box launches under. The zero value
	// is gVisor ("runsc"); a Starter receives no runtime that runtime
	// admission did not produce.
	Runtime      AdmittedRuntime
	Image        string
	Lease, Grace time.Duration
	Deadline     time.Time
	Limits       Limits
	CodeMode     *IsolationCodeMode
}

// Instance.Close must unblock both Read and Write and remove the sandbox.
type Instance interface {
	io.ReadWriteCloser
	Name() string
	OOMKilled(context.Context) (bool, int, error)
}

// Starter launches one box. Start must honour ctx, which carries the startup
// deadline. The supervisor owns every non-nil Instance that Start returns,
// including one returned together with an error or after ctx has ended: it
// closes such an instance itself, off the calling goroutine, and the caller
// of Run or SessionHost.Start never receives it. A Starter that returns an
// error should still return nil unless it has a sandbox for the supervisor
// to remove.
type Starter interface {
	Start(context.Context, Isolation) (Instance, error)
}

// Profile binds a trusted policy and image to the verifier used by this host.
type Profile struct {
	ID, Policy string
	// Runtime is the admitted runtime the profile's boxes launch under. The
	// zero value is gVisor ("runsc"); any other runtime comes from
	// RuntimePolicy.Admit.
	Runtime       AdmittedRuntime
	LocalTools    []string
	Config        Config
	Codec         Codec
	Starter       Starter
	AllowThinking bool

	pinnedModel  string
	modelNeutral bool
}

type Host struct {
	Profile   Profile
	CodeMode  *CodeMode
	Model     Model
	Tool      Tool
	Observer  Observer
	Authority Authority
	Telemetry Telemetry
}

func (h Host) recordPreflightFailure(parent context.Context, err error) {
	if h.Telemetry == nil || err == nil {
		return
	}
	startTimeout := telemetryStartTimeout(h.Profile.Config.Grace)
	telCtx, rec, cleanupSlot, ok := startAttemptHook(h.Telemetry, parent, AttemptStart{
		Profile:     h.Profile.ID,
		Runtime:     safePreflightRuntime(h.Profile.Runtime.Name()),
		Metadata:    TelemetryMetadata(parent),
		Traceparent: Traceparent(parent),
	}, startTimeout)
	if !ok {
		return
	}
	defer cleanupSlot.Release()
	runCtx, release := bindHostContext(parent, telCtx)
	defer release()
	tel := newAttemptTelemetryWithTimeout(rec, startTimeout, cleanupSlot)
	if tel == nil {
		return
	}
	endedAt := time.Now()
	outcome := AttemptOutcome{EndedAt: endedAt}
	shutdownTimeout := telemetryShutdownTimeout(h.Profile.Config.Grace)
	endCtx, endCancel := context.WithTimeout(context.WithoutCancel(runCtx), shutdownTimeout)
	defer endCancel()
	tel.recordPreflightRefusal(runCtx, err)
	tel.recordTerminal(runCtx, outcome, err)
	errCat := errorCategory(err)
	tel.closeAndWaitFinal(endCtx, shutdownTimeout, func() {
		tel.rec.End(endCtx, outcome, errCat)
	})
}

func (h Host) Run(parent context.Context, input Input) (result Result, err error) {
	p := h.Profile
	deadline, ok := parent.Deadline()
	// The profile's runtime was admitted when the profile was built; the
	// production rule is asked again here, at the launch boundary.
	if rerr := p.Runtime.launchable(); rerr != nil {
		h.recordPreflightFailure(parent, rerr)
		return result, rerr
	}
	if !ok || p.Config.Validate() != nil || p.Starter == nil || p.ID == "" || !pinnedImage.MatchString(p.Policy) || h.Authority == nil {
		h.recordPreflightFailure(parent, ErrConfig)
		return result, ErrConfig
	}
	limits, err := p.Config.Limits.Resolve(false)
	if err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	if cause := context.Cause(parent); cause != nil {
		h.recordPreflightFailure(parent, cause)
		return result, cause
	}
	policyTools := p.LocalTools
	if c, ok := p.Codec.(*wireCodec); ok {
		policyTools = c.policy.LocalTools
	}
	if err := launchInstructionsFit(p.Codec, input.Instructions); err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	if err := p.Runtime.admitsCodeMode(h.CodeMode != nil); err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	if err := codeModeFrameLimit(h.CodeMode != nil, limits.MaxFrame); err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	cmState, err := newCodeModeStateForAttempt(h.CodeMode, policyTools, input.Tools, limits.MemoryBytes, limits.MaxPIDs, p.Config.Lease)
	if err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	var approvedLocal map[string]bool
	if cmState != nil {
		approvedLocal = cmState.approved
	}
	loop, err := newLoopWithLocal(input, h.Model, h.Tool, p.Codec, limits, approvedLocal)
	if err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	started := time.Now()
	if limits.MaxLifetime > 0 {
		if capDeadline := started.Add(limits.MaxLifetime); capDeadline.Before(deadline) {
			deadline = capDeadline
			var stopLifetime context.CancelFunc
			parent, stopLifetime = context.WithDeadlineCause(parent, deadline, context.DeadlineExceeded)
			defer stopLifetime()
		}
	}
	var ceilingDeadline time.Time
	guardDeadline := deadline
	runCtx := parent
	if p.Config.LeaseCeiling > 0 {
		ceilingDeadline = started.Add(p.Config.LeaseCeiling)
		if ceilingDeadline.Before(guardDeadline) {
			guardDeadline = ceilingDeadline
			var stopCeiling context.CancelFunc
			runCtx, stopCeiling = context.WithDeadlineCause(parent, guardDeadline, ErrLeaseCeiling)
			defer stopCeiling()
		}
	}
	initialLeaseDeadline := started.Add(p.Config.Lease)
	if err = checkAuthorityBoundedAt(runCtx, h.Authority, initialLeaseDeadline); err != nil {
		h.recordPreflightFailure(parent, err)
		return result, err
	}
	modelNeutral := p.modelNeutral
	if !modelNeutral {
		if nl, ok := p.Codec.(neutralLaunchCodec); ok {
			modelNeutral = nl.neutralModelLaunch()
		}
	}
	wireModel := ""
	if wm, ok := p.Codec.(wireModelCodec); ok {
		wireModel = wm.launchWireModel(loop.conversation.Input.Model)
	}
	start := startFrame(p, limits)
	start.Input = loop.conversation.Input
	// The runner tightens its guard to this attempt deadline (lifetime and
	// lease ceiling included) via deadline_ms.
	start.DeadlineMillis = guardDeadline.UnixMilli()
	start.ModelNeutral = modelNeutral
	start.WireModel = wireModel
	// The runner is told which tools run in the box. It does not work that
	// out from the policy and the tool names, which cannot tell a code-mode
	// tool from a host tool of the same name.
	for name, ok := range approvedLocal {
		if ok {
			start.LocalTools = append(start.LocalTools, name)
		}
	}
	slices.Sort(start.LocalTools)
	if limits.MaxModelCalls != MaxTurns {
		start.MaxModelCalls = limits.MaxModelCalls
	}
	if limits.MaxOutputTokens != DefaultMaxOutputTokens {
		start.MaxOutputTokens = limits.MaxOutputTokens
	}
	if (input.thinkingEnabled() && !p.AllowThinking) || (p.pinnedModel != "" && p.pinnedModel != input.Model) {
		h.recordPreflightFailure(parent, ErrInput)
		return result, ErrInput
	}
	if v, ok := p.Codec.(inputValidator); ok {
		if verr := v.ValidateInput(input); verr != nil {
			h.recordPreflightFailure(parent, verr)
			return result, verr
		}
	}
	// A codex session continuation (non-empty Seed) carries at most one new
	// part; a fresh codex attempt carries exactly one.
	if _, e := encodeFrameWithLimit(start, limits.MaxFrame); e != nil {
		h.recordPreflightFailure(parent, e)
		return result, e
	}
	var tel *attemptTelemetry
	if h.Telemetry != nil {
		startTimeout := telemetryStartTimeout(p.Config.Grace)
		if telCtx, rec, cleanupSlot, ok := startAttemptHook(h.Telemetry, runCtx, AttemptStart{
			Profile:     p.ID,
			Runtime:     p.Runtime.Name(),
			Model:       input.Model,
			Tools:       toolNames(loop.conversation.Input.Tools),
			Metadata:    TelemetryMetadata(parent),
			Traceparent: Traceparent(parent),
		}, startTimeout); ok {
			defer cleanupSlot.Release()
			var releaseRun func()
			runCtx, releaseRun = bindHostContext(runCtx, telCtx)
			defer releaseRun()
			tel = newAttemptTelemetryWithTimeout(rec, startTimeout, cleanupSlot)
		}
	}
	var startupOnce sync.Once
	var startupFailMu sync.Mutex
	var startupFailedAt time.Time
	markStartupFailed := func(at time.Time) {
		startupFailMu.Lock()
		if startupFailedAt.IsZero() {
			startupFailedAt = at
		}
		startupFailMu.Unlock()
	}
	var endStartup func(StartupOutcome)
	finishStartup := func(out StartupOutcome) {
		if endStartup != nil {
			startupOnce.Do(func() {
				if out.EndedAt.IsZero() {
					startupFailMu.Lock()
					at := startupFailedAt
					startupFailMu.Unlock()
					if at.IsZero() {
						at = time.Now()
					}
					out.EndedAt = at
				}
				endFn := endStartup
				tel.enqueue(func() {
					endFn(out)
				})
			})
		}
	}
	var termFail terminalFailureRecord
	var preflightEndedAt time.Time
	failPreflight := func(ctx context.Context, preErr error) error {
		if preflightEndedAt.IsZero() {
			preflightEndedAt = time.Now()
		}
		tel.recordPreflightRefusal(ctx, preErr)
		return preErr
	}
	defer func() {
		endedAt := preflightEndedAt
		if endedAt.IsZero() {
			endedAt = time.Now()
		}
		elapsed := endedAt.Sub(started)
		if termFail.event != nil {
			tel.recordTerminalFailure(runCtx, *termFail.event, termFail.err)
		}
		startupFailMu.Lock()
		startupEnd := startupFailedAt
		startupFailMu.Unlock()
		if startupEnd.IsZero() {
			startupEnd = endedAt
		}
		finishStartup(StartupOutcome{ErrorCategory: startupErrorCategory(err), EndedAt: startupEnd})
		if tel != nil {
			outcome := attemptOutcome(result, endedAt)
			shutdownTimeout := telemetryShutdownTimeout(p.Config.Grace)
			endCtx, endCancel := context.WithTimeout(context.WithoutCancel(runCtx), shutdownTimeout)
			defer endCancel()
			tel.recordTerminal(runCtx, outcome, err)
			errCat := errorCategory(err)
			tel.closeAndWaitFinal(endCtx, shutdownTimeout, func() {
				tel.rec.End(endCtx, outcome, errCat)
			})
		}
		if h.Observer != nil {
			h.Observer(Observation{p.ID, elapsed, result.ModelCalls, result.ToolCalls, result.Egress, err})
		}
	}()
	if cause := context.Cause(runCtx); cause != nil {
		return result, failPreflight(runCtx, cause)
	}
	startCtx := runCtx
	if tel != nil {
		// Re-check the authority inside the attempt span so the check is traced.
		if err = checkAuthorityBoundedAt(runCtx, h.Authority, initialLeaseDeadline); err != nil {
			return result, failPreflight(runCtx, err)
		}
		if sCtx, endFn, ok := tel.startStartup(runCtx); ok {
			endStartup = endFn
			var releaseStart func()
			startCtx, releaseStart = bindHostContext(runCtx, sCtx)
			defer releaseStart()
		}
		if cause := context.Cause(startCtx); cause != nil {
			return result, failPreflight(startCtx, cause)
		}
	}
	// Re-check the authority immediately before the starter whether or not
	// telemetry is configured, so a revocation (or a parent cancellation that
	// lands during the check) never launches an instance.
	if err = checkAuthorityBoundedAt(startCtx, h.Authority, initialLeaseDeadline); err != nil {
		return result, failPreflight(startCtx, err)
	}
	if cause := context.Cause(parent); cause != nil {
		return result, failPreflight(startCtx, cause)
	}
	if cause := context.Cause(startCtx); cause != nil {
		return result, failPreflight(startCtx, cause)
	}
	var codeMode *IsolationCodeMode
	if cmState != nil {
		codeMode = &IsolationCodeMode{
			ScratchBytes: cmState.limits.ScratchBytes,
			ExecPython:   cmState.approved[LocalToolExecPython],
		}
	}
	instance, err := launch(startCtx, p, guardDeadline, initialLeaseDeadline, codeMode)
	if err != nil {
		return result, err
	}
	result, err = supervise(runCtx, startCtx, instance, h.Authority, p.Config, limits.MaxFrame, started, ceilingDeadline, start, loop, cmState, tel, finishStartup, markStartupFailed, &termFail)
	return result, err
}

type phase uint8

const (
	starting phase = iota
	waiting
	dispatching
	localPending
	finalPending
	stopPending
	refusalPending
	draining
)

// errAttemptDrainGrace ends an attempt whose box could not be written to and
// did not go away within Config.Grace. It is a transport failure.
var errAttemptDrainGrace = fmt.Errorf("drain grace expired: %w", ErrTransport)

// withAttemptWriteFailure joins the first write failure of an attempt to the
// transport failure it ended with. Any other ending (a refusal, a lost lease,
// a terminal frame from the box) is returned unchanged.
func withAttemptWriteFailure(err, failure error) error {
	if !errors.Is(initiatingCause(err), ErrTransport) {
		return err
	}
	return joinWriteFailure(err, failure)
}

func isPostLaunchFailure(event Event) bool {
	switch event.Reason {
	case "cli_exit", "oom", "listener", "concurrency", "protocol":
		return true
	}
	return false
}

// cleanTeardown reports whether a dispatch ended only because the run was
// tearing it down. A callback that failed on its own account is not that,
// even when its error also mentions the teardown.
func cleanTeardown(fault error) bool {
	var ae *AttemptError
	if errors.As(fault, &ae) && ae.Callback != nil {
		return false
	}
	return errors.Is(fault, ErrTeardown)
}

type dispatchResult struct {
	reply Response
	fault error
	// delivery is set for a tool result whose audit record the gate settles
	// when it decides the delivery. See toolDelivery.
	delivery *toolDelivery
}

// authorizeDispatch asks the host, through the attempt's lease controller,
// whether the callback about to run may run.
func authorizeDispatch(hostCtx, callCtx context.Context, host dispatchAuthority) (context.Context, error) {
	if cause := context.Cause(hostCtx); cause != nil {
		return callCtx, cause
	}
	if cause := context.Cause(callCtx); cause != nil {
		return callCtx, cause
	}
	if authErr := host.Check(callCtx); authErr != nil {
		return callCtx, authErr
	}
	return callCtx, nil
}

// dispatch runs one host callback. It takes the controller-backed authority,
// not the host's Authority, so no callback can ask the host around the lease
// controller's refusal latch and grant test.
func dispatch(ctx context.Context, host dispatchAuthority, loop *exchangeLoop, cm *codeModeState, event Event, tel *attemptTelemetry) dispatchResult {
	reply := Response{Kind: "reply", ID: event.ID}
	loop.eventID = event.ID
	var err error
	if event.Kind == "infer" {
		callCtx := ctx
		var releaseCall func()
		defer func() {
			if releaseCall != nil {
				releaseCall()
			}
		}()
		var endModel func(ModelCallOutcome)
		turnsBefore := loop.turns
		reply.Body, err = loop.inferWithHook(ctx, event.Route, event.Query, event.Body, func(c context.Context) (context.Context, error) {
			if tel != nil {
				if rawCtx, endFn, ok := tel.startModelCall(c, ModelCallInfo{
					ID:    event.ID,
					Turn:  loop.turns + 1,
					Model: loop.conversation.Input.Model,
				}); ok {
					endModel = endFn
					callCtx, releaseCall = bindHostContext(c, rawCtx)
				}
			}
			return authorizeDispatch(c, callCtx, host)
		})
		endedAt := time.Now()
		reply.Final = loop.final != nil
		if err != nil {
			aborted := loop.turns == turnsBefore
			wireCat := refusalCategory(err)
			telCat := tel.recordDispatchRefusal(callCtx, "infer", err)
			reply = Response{Kind: "refuse", ID: event.ID, Category: wireCat}
			if endModel != nil {
				out := ModelCallOutcome{Aborted: aborted, RefusalCategory: telCat, ErrorCategory: errorCategory(err), EndedAt: endedAt}
				endFn := endModel
				tel.enqueue(func() { endFn(out) })
			}
		} else if endModel != nil {
			var outcome ModelCallOutcome
			outcome.Final = reply.Final
			outcome.EndedAt = endedAt
			if ans := loop.pending; ans != nil {
				outcome.HasToolCall = ans.Call != nil
			}
			endFn := endModel
			tel.enqueue(func() { endFn(outcome) })
		}
	} else if event.Provenance != nil {
		var delivery *toolDelivery
		reply, delivery, err = cm.invokeProgramTool(ctx, host, loop, event)
		return dispatchResult{reply: reply, fault: err, delivery: delivery}
	} else if _, handled := cm.isLocalOrUnlisted(event.Name); handled {
		reply, err = cm.startLocal(ctx, loop, event)
		return dispatchResult{reply: reply, fault: err}
	} else {
		callCtx := ctx
		var releaseCall func()
		defer func() {
			if releaseCall != nil {
				releaseCall()
			}
		}()
		var endTool func(ToolCallOutcome)
		var output ToolResult
		toolCallsBefore := loop.toolCalls
		output, err = loop.invokeWithHook(ctx, event.Name, event.Body, func(c context.Context) (context.Context, error) {
			if tel != nil {
				if rawCtx, endFn, ok := tel.startToolCall(c, ToolCallInfo{
					ID:   event.ID,
					Name: loop.pending.Call.Name,
				}); ok {
					endTool = endFn
					callCtx, releaseCall = bindHostContext(c, rawCtx)
				}
			}
			return authorizeDispatch(c, callCtx, host)
		})
		endedAt := time.Now()
		if err == nil {
			reply.Stop = output.Stop
			if !output.Stop {
				reply.Body, err = json.Marshal(output.Text)
				reply.IsError = output.IsError
			}
		}
		if err != nil {
			aborted := loop.toolCalls == toolCallsBefore
			wireCat := refusalCategory(err)
			telCat := tel.recordDispatchRefusal(callCtx, "tool", err)
			reply = Response{Kind: "refuse", ID: event.ID, Category: wireCat}
			if endTool != nil {
				out := ToolCallOutcome{Aborted: aborted, RefusalCategory: telCat, ErrorCategory: errorCategory(err), EndedAt: endedAt}
				endFn := endTool
				tel.enqueue(func() { endFn(out) })
			}
		} else if endTool != nil {
			out := ToolCallOutcome{Stop: output.Stop, EndedAt: endedAt}
			endFn := endTool
			tel.enqueue(func() { endFn(out) })
		}
	}
	return dispatchResult{reply: reply, fault: err}
}

// supervise runs one attempt. startCtx, tel, finishStartup and markStartupFailed
// carry optional startup telemetry; termFail records a terminal failure frame
// for the caller's telemetry.
func supervise(parent, startCtx context.Context, conn Instance, host Authority, cfg Config, maxFrame int, started time.Time, ceilingDeadline time.Time, start Start, loop *exchangeLoop, cm *codeModeState, tel *attemptTelemetry, finishStartup func(StartupOutcome), markStartupFailed func(time.Time), termFail *terminalFailureRecord) (result Result, err error) {
	ctx, cancel := context.WithCancelCause(parent)
	var startupMu sync.Mutex
	hasStartupCtx := startCtx != nil && !safeEqual(startCtx, parent)
	startupActive := hasStartupCtx
	var stopStartup func() bool
	startupCause := func() error {
		if !hasStartupCtx {
			return nil
		}
		startupMu.Lock()
		active := startupActive
		startupMu.Unlock()
		if !active {
			return nil
		}
		return context.Cause(startCtx)
	}
	detachStartup := func() error {
		if !hasStartupCtx {
			return nil
		}
		startupMu.Lock()
		if !startupActive {
			startupMu.Unlock()
			return nil
		}
		if cause := context.Cause(startCtx); cause != nil {
			startupActive = false
			cancel(cause)
			startupMu.Unlock()
			if stopStartup != nil {
				stopStartup()
			}
			return cause
		}
		startupActive = false
		startupMu.Unlock()
		if stopStartup != nil {
			stopStartup()
		}
		return nil
	}
	if hasStartupCtx {
		if cause := context.Cause(startCtx); cause != nil {
			startupActive = false
			cancel(cause)
		} else {
			stopStartup = context.AfterFunc(startCtx, func() {
				startupMu.Lock()
				if startupActive {
					cancel(context.Cause(startCtx))
				}
				startupMu.Unlock()
			})
		}
	}
	var sent heartbeatSequence
	var egress atomic.Uint64
	var launched atomic.Bool
	var terminal atomic.Bool
	// tearingDown is set once Config.Grace bounds the attempt. The box is owed
	// no heartbeat from then on, so its missing acknowledgements no longer end
	// the attempt or replace why it ended.
	var tearingDown atomic.Bool
	frames := make(chan Event)
	readDone := make(chan error, 1)
	writeFailed := make(chan error, 1)
	turnBudget := start.Input.MaxTurns
	if loop.maxModelCalls > 0 && loop.maxModelCalls < turnBudget {
		turnBudget = loop.maxModelCalls
	}
	unacknowledged := func(cause error) {
		if !tearingDown.Load() {
			cancel(cause)
		}
	}
	go func() {
		var onLocalExit func(int)
		if cm != nil {
			onLocalExit = cm.onWireLocalExit
		}
		readDone <- readWorkerWithOutputBudget(ctx, conn, frames, &sent, cfg.Lease, cm.frameBudget(turnBudget), cm.outputFrameBudget(turnBudget), maxFrame, unacknowledged, func() { terminal.Store(true) }, &egress, &launched, onLocalExit, time.Now)
	}()
	var closeOnce sync.Once
	var closeErr error
	closeConn := func() error {
		closeOnce.Do(func() {
			closeErr = conn.Close()
		})
		return closeErr
	}
	closeInstance := context.AfterFunc(ctx, func() {
		if markStartupFailed != nil {
			markStartupFailed(time.Now())
		}
		_ = closeConn()
	})
	beat := time.NewTicker(cfg.Heartbeat)
	defer beat.Stop()
	// Every frame to the box, every dispatch and every accepted terminal frame
	// goes through the gate. It builds and alone holds the frame writer and the
	// lease controller, so from here on nothing in this function can write to
	// the box or ask the host except through it.
	gate := newAttemptGate(attemptGateConfig{
		ctx:          ctx,
		parent:       parent,
		cancel:       cancel,
		box:          conn,
		maxFrame:     maxFrame,
		host:         host,
		lease:        cfg.Lease,
		ceiling:      ceilingDeadline,
		started:      started,
		startupCause: startupCause,
		stopped:      func() bool { return loop.stopped },
		writeFailed: func(e error) {
			select {
			case writeFailed <- e:
			default:
			}
		},
	})
	defer gate.stop()
	state := starting
	var grace <-chan time.Time
	var graceTimer *time.Timer
	stopGrace := func() {
		if graceTimer != nil {
			graceTimer.Stop()
			graceTimer = nil
		}
	}
	var refusal error
	// teardownErr is what the attempt ends with when the teardown deadline
	// passes before the box has gone away.
	var teardownErr error
	// returnToLocal is set while a program's own host tool call is dispatched,
	// after which the attempt goes back to localPending.
	returnToLocal := false
	// stopCall cancels the host callback that is running, if one is.
	var stopCall context.CancelCauseFunc
	// drainedFrom is the phase draining began in. The box can have sent a frame
	// that was valid in that phase before it could know that the host had
	// stopped, so the frame crosses the drain and is not a frame error.
	drainedFrom := draining // nothing is outstanding
	// startingBox reports that no data frame has shown yet that the box runs.
	startingBox := func() bool {
		return state == starting || (state == draining && drainedFrom == starting)
	}
	// boxStarted records that the box runs: its startup deadline no longer
	// applies, unless it has passed already, and its startup span ends.
	boxStarted := func() error {
		launched.Store(true)
		if e := detachStartup(); e != nil {
			return e
		}
		if finishStartup != nil {
			finishStartup(StartupOutcome{EndedAt: time.Now()})
		}
		return nil
	}
	// leaveProgram ends the program or local tool the box is running, if any:
	// its grant closes, its host tool call is cancelled, and what the box still
	// sends about it is recorded with this status and error. Every transition
	// out of the working phases does this, so no grant outlives one.
	leaveProgram := func(status string, cause error) {
		cm.markCrossingFromActive(status, cause)
		returnToLocal = false
	}
	// stopping is the only way into stopPending.
	stopping := func() {
		leaveProgram("stopped", nil)
		state = stopPending
	}
	// enterTeardown is the only way into refusalPending or draining. Its first
	// call arms the one Config.Grace deadline with that call's cause; nothing
	// stops or re-arms the deadline until supervise returns, so a later
	// transition keeps both the deadline and the error that began the teardown.
	// It reports whether this call armed the deadline. In the same step it ends
	// the running program (leaveProgram) and cancels a host callback still
	// running, whose outcome can no longer be delivered.
	enterTeardown := func(target phase, cause, programErr error) bool {
		leaveProgram("", programErr)
		if target == draining && state != draining {
			drainedFrom = state
		}
		state = target
		if stopCall != nil {
			stopCall(ErrTeardown)
		}
		if graceTimer != nil {
			return false
		}
		teardownErr = cause
		tearingDown.Store(true)
		grace = time.After(cfg.Grace)
		graceTimer = time.AfterFunc(cfg.Grace, func() {
			cancel(cause)
		})
		return true
	}
	// refuse enters refusalPending for a refusal the box is being sent. The
	// refusal is the attempt's error unless a teardown had already begun.
	refuse := func(fault error) {
		if enterTeardown(refusalPending, fault, fault) {
			refusal = fault
		}
	}
	// drain enters draining after a frame could not be queued or written:
	// nothing more is written, and the box has until the teardown deadline to
	// go away. A refusal already under way keeps its deadline and its error.
	//
	// cause is why the frame was not written. The first one is kept apart
	// from the teardown deadline and the refusal, and is joined to the
	// attempt's error only if the attempt ends as a transport failure.
	var writeFailure error
	noteWriteFailure := func(cause error) {
		if cause != nil && (writeFailure == nil || writeFailure == errWorkerWrite) {
			writeFailure = cause
		}
	}
	// outputEnded is set once the box's output ended without a terminal frame.
	outputEnded := false
	drain := func(cause error) {
		if reported := gate.writeFailure(); reported != nil {
			// A frame that could not be queued says only that the writer had
			// stopped; its own report names what failed.
			cause = reported
		}
		noteWriteFailure(cause)
		gate.closeWriter()
		enterTeardown(draining, errAttemptDrainGrace, cause)
	}
	var active chan dispatchResult
	var retained *AttemptError
	retain := func(e error) {
		var a *AttemptError
		if errors.As(e, &a) && (a.Callback != nil || a.NotSent) {
			retained = a
		}
	}
	defer func() {
		stopGrace()
		gate.stop()
		err = gate.verdict(err)
		if startingBox() && markStartupFailed != nil {
			markStartupFailed(time.Now())
		}
		if hasStartupCtx {
			startupMu.Lock()
			startupActive = false
			startupMu.Unlock()
			if stopStartup != nil {
				stopStartup()
			}
		}
		if stopCall != nil {
			if errors.Is(initiatingCause(err), ErrLease) {
				stopCall(err)
			} else {
				stopCall(ErrTeardown)
			}
		}
		if closeInstance() {
			// The end of the box's output can be seen before the failed write
			// that came first, or before that write has returned. Once ctx has
			// ended the box is being closed from this side, and a write failing
			// on that says nothing.
			if outputEnded {
				noteWriteFailure(gate.settleWrites(ctx, cfg.Grace))
			} else {
				noteWriteFailure(gate.writeFailure())
			}
		}
		gate.closeWriter()
		cancel(ErrTeardown)
		inspectOOM := func() error {
			oomCtx, stop := context.WithTimeout(context.WithoutCancel(parent), 2*cfg.Grace)
			defer stop()
			killed, code, queryErr := conn.OOMKilled(oomCtx)
			if queryErr != nil {
				return fmt.Errorf("inspect OOM for %s: %w", conn.Name(), queryErr)
			}
			if killed && code == 137 {
				err = errors.Join(ErrOOM, err)
			}
			return nil
		}
		oomInspected := false
		var preCloseOOMErr error
		// When the reader already observed EOF (ErrTransport), capture OOM/termination
		// evidence before conn.Close removes the container (G9). If pre-close inspection
		// fails (for example, delayed container exit or missing die evidence), retry
		// after conn.Close finishes.
		if readDone == nil && errors.Is(initiatingCause(err), ErrTransport) && parent.Err() == nil {
			if preCloseOOMErr = inspectOOM(); preCloseOOMErr == nil {
				oomInspected = true
			}
		}
		if cErr := closeConn(); cErr != nil {
			err = joinSecondary(err, fmt.Errorf("close sandbox %s: %w", conn.Name(), cErr))
		}
		if !oomInspected && errors.Is(initiatingCause(err), ErrTransport) && parent.Err() == nil {
			if postErr := inspectOOM(); postErr != nil {
				err = joinSecondary(err, errors.Join(preCloseOOMErr, postErr))
			}
		} else if preCloseOOMErr != nil {
			err = joinSecondary(err, preCloseOOMErr)
		}
		if active != nil {
			// The attempt ended with a callback still running. Its outcome is
			// read here and never delivered, so a result it had ready is
			// recorded as not delivered, with the reason the attempt ended.
			outcome := <-active
			retain(outcome.fault)
			// The host may have refused in answer to the call that was stopped.
			err = gate.verdict(err)
			abandoned := err
			if abandoned == nil {
				abandoned = ErrTeardown
			}
			outcome.delivery.settle(abandoned)
		}
		if readDone != nil {
			<-readDone
		}
		cm.closeActive("", err)
		if launched.Load() {
			result.Policy = start.Policy
		}
		result.Egress = egress.Load()
		result.ModelCalls = loop.turns
		result.ToolCalls = loop.toolCalls
		result.LeaseRenewals = gate.renewals()
		result.Usage = loop.usageTotals.clone()
		result.CallUsage = cloneCallUsage(loop.callUsage)
		err = withAttemptWriteFailure(err, writeFailure)
		if retained != nil {
			err = withCallbackEvidence(err, []error{retained})
		}
	}()
	if err = gate.start(start); err != nil {
		return result, err
	}
	for {
		select {
		case <-ctx.Done():
			return result, gate.ended()
		case <-grace:
			return result, teardownErr
		case e := <-readDone:
			readDone = nil
			if cause := gate.ended(); cause != nil {
				return result, cause
			}
			if cause := startupCause(); cause != nil {
				cancel(cause)
				return result, cause
			}
			outputEnded = e == nil || errors.Is(e, ErrTransport)
			if refusal != nil && errors.Is(e, ErrTransport) {
				// The box going away is the expected end of a refusal, also
				// when a failed write moved the attempt on to draining.
				return result, refusal
			}
			if e == nil {
				e = ErrTransport
			}
			return result, e
		case we := <-writeFailed:
			writeFailed = nil
			if cause := gate.ended(); cause != nil {
				return result, cause
			}
			drain(we)
		case <-beat.C:
			if terminal.Load() {
				continue
			}
			lost, wrote := gate.heartbeat(&sent, func() bool {
				return !terminal.Load() && state != finalPending && state != stopPending && state != refusalPending && state != draining
			})
			if lost != nil {
				return result, lost
			}
			if wrote != nil {
				drain(wrote)
			}
		case m := <-frames:
			if gvisorReportsCgroupCounters(m, start.Runtime) {
				return result, ErrFrame
			}
			switch m.Kind {
			case "failure":
				if startingBox() && isPostLaunchFailure(m) {
					launched.Store(true)
				}
				localActive := state == localPending || (state == dispatching && returnToLocal) || ((state == refusalPending || state == stopPending || state == draining) && cm.hasCrossingLocal())
				failErr := terminalFailure(m, startingBox(), refusal != nil, localActive, refusal)
				if keepsExitEvidence(m, failErr) {
					result.Evidence = m.Evidence
					result.Reason = m.Reason
				}
				if termFail != nil {
					ev := m
					termFail.event = &ev
					termFail.err = failErr
				}
				return result, failErr
			case "exited":
				if state != finalPending {
					return result, ErrFrame
				}
				result.Evidence = m.Evidence
				result.Reason = m.Reason
				if e := gate.accept(false); e != nil {
					return result, e
				}
				result.Text = loop.final.Text
				result.Late = *m.Late
				return result, nil
			case "stopped":
				if state != stopPending {
					return result, ErrFrame
				}
				if e := gate.accept(true); e != nil {
					return result, e
				}
				result.Stopped = true
				return result, nil
			case "infer", "tool":
				if state == draining {
					// The one request the box may have outstanding. It is counted,
					// so that a crossing local_audit keeps its number, and never
					// dispatched.
					crossed := drainedFrom == starting || drainedFrom == waiting
					if m.Kind == "tool" && m.Provenance != nil {
						crossed = drainedFrom == localPending && cm.crossingProgramRuns()
					}
					if !crossed || m.ID != result.Calls+1 {
						return result, ErrFrame
					}
					if drainedFrom == starting {
						if e := boxStarted(); e != nil {
							return result, e
						}
					}
					result.Calls++
					drainedFrom = draining
					continue
				}
				if m.Kind == "tool" && m.Provenance != nil {
					if state != localPending || !cm.hasActiveProgram() || m.ID != result.Calls+1 {
						return result, ErrFrame
					}
					admitted, e := gate.permit(false)
					if e != nil {
						return result, e
					}
					result.Calls++
					state = dispatching
					returnToLocal = true
					callCtx, stop := context.WithCancelCause(ctx)
					stopCall = stop
					cm.setActiveDispatchCancel(stop)
					active = gate.dispatch(admitted, callCtx, loop, cm, m, tel)
					continue
				}
				if (state != starting && state != waiting) || m.ID != result.Calls+1 {
					return result, ErrFrame
				}
				if state == starting {
					launched.Store(true)
				}
				admitted, e := gate.permit(false)
				if e != nil {
					return result, e
				}
				if state == starting {
					if e := boxStarted(); e != nil {
						return result, e
					}
				}
				result.Calls++
				state = dispatching
				returnToLocal = false
				callCtx, stop := context.WithCancelCause(ctx)
				stopCall = stop
				active = gate.dispatch(admitted, callCtx, loop, cm, m, tel)
			case "local_output":
				if state == localPending || (state == dispatching && returnToLocal) {
					if err := cm.recordLocalOutput(m); err != nil {
						return result, err
					}
					continue
				}
				if state == refusalPending || state == stopPending || state == draining {
					if err := cm.recordCrossingLocalOutput(m); err != nil {
						return result, err
					}
					continue
				}
				return result, ErrFrame
			case "local_exit":
				if state == refusalPending || state == stopPending || state == draining {
					if err := cm.recordCrossingLocalExit(m); err != nil {
						return result, err
					}
					continue
				}
				if state == localPending {
					if !cm.markLocalExited(m) {
						return result, ErrFrame
					}
					continue
				}
				if state == dispatching && returnToLocal {
					if !cm.markLocalExited(m) {
						return result, ErrFrame
					}
					stopCall(ErrTeardown)
					outcome := <-active
					active = nil
					stopCall = nil
					cm.clearActiveDispatchCancel()
					retain(outcome.fault)
					returnToLocal = false
					if terminal.Load() {
						outcome.delivery.settle(ErrTeardown)
						state = localPending
						continue
					}
					if outcome.reply.Stop {
						permitted, e := gate.permit(true)
						if e != nil {
							outcome.delivery.settle(e)
							return result, e
						}
						stopping()
						if _, e := gate.deliver(permitted, outcome.reply, outcome.delivery); e != nil {
							if fatalSend(e) {
								return result, e
							}
							drain(e)
						}
						continue
					}
					if outcome.fault != nil && !cleanTeardown(outcome.fault) {
						permitted, e := gate.permit(false)
						if e != nil {
							return result, joinSecondary(e, outcome.fault)
						}
						refuse(outcome.fault)
						if e := gate.send(permitted, outcome.reply); e != nil {
							if fatalSend(e) {
								return result, e
							}
							drain(e)
						}
						continue
					}
					// Program has exited and nested callback is cancelled cleanly;
					// return to localPending with grant closed so remaining drained
					// local_output chunks and final local_audit can arrive. A result
					// the callback had ready is not delivered, and is recorded so.
					outcome.delivery.settle(ErrTeardown)
					state = localPending
					continue
				}
				return result, ErrFrame
			case "local_audit":
				if state == refusalPending || state == stopPending || state == draining {
					if err := cm.consumeCrossingLocalAudit(m, result.Calls+1); err != nil {
						return result, err
					}
					result.Calls++
					continue
				}
				if state == dispatching && returnToLocal && cm.matchesActiveLocalAudit(m, result.Calls+1) {
					// Program terminated while a nested host tool callback was still
					// in flight: cancel callback and invalidate grant immediately.
					stopCall(ErrTeardown)
					cm.invalidateActiveGrantForExit()
					outcome := <-active
					active = nil
					stopCall = nil
					cm.clearActiveDispatchCancel()
					retain(outcome.fault)
					returnToLocal = false
					if err := cm.validateActiveLocalAudit(m); err != nil {
						outcome.delivery.settle(err)
						cm.closeActive("error", err)
						return result, err
					}
					if terminal.Load() {
						outcome.delivery.settle(ErrTeardown)
						state = localPending
						continue
					}
					if outcome.reply.Stop {
						permitted, e := gate.permit(true)
						if e != nil {
							outcome.delivery.settle(e)
							return result, e
						}
						result.Calls++
						stopping()
						if _, e := gate.deliver(permitted, outcome.reply, outcome.delivery); e != nil {
							if fatalSend(e) {
								return result, e
							}
							drain(e)
						}
						// The program's audit is in, so its record is written now.
						cm.closeActive("stopped", nil)
						continue
					}
					if outcome.fault != nil && !cleanTeardown(outcome.fault) {
						permitted, e := gate.permit(false)
						if e != nil {
							return result, joinSecondary(e, outcome.fault)
						}
						result.Calls++
						refuse(outcome.fault)
						if e := gate.send(permitted, outcome.reply); e != nil {
							if fatalSend(e) {
								return result, e
							}
							drain(e)
						}
						// The program's audit is in, so its record is written now.
						cm.closeActive("", outcome.fault)
						continue
					}
					// The nested callback's own result is not delivered: the
					// program's result answers the model call instead.
					outcome.delivery.settle(ErrTeardown)
					permitted, e := gate.permit(false)
					if e != nil {
						return result, e
					}
					result.Calls++
					reply, delivery, finishErr := cm.finishLocal(loop, m)
					if errors.Is(finishErr, ErrFrame) {
						return result, finishErr
					}
					if finishErr != nil {
						refuse(finishErr)
					}
					if _, e := gate.deliver(permitted, reply, delivery); e != nil {
						if fatalSend(e) {
							return result, e
						}
						drain(e)
					} else if finishErr == nil {
						state = waiting
					}
					continue
				}
				if state != localPending || m.ID != result.Calls+1 {
					return result, ErrFrame
				}
				permitted, e := gate.permit(false)
				if e != nil {
					if cm.validateActiveLocalAudit(m) == nil {
						cm.closeActive("", e)
					}
					return result, e
				}
				result.Calls++
				reply, delivery, finishErr := cm.finishLocal(loop, m)
				if errors.Is(finishErr, ErrFrame) {
					return result, finishErr
				}
				if finishErr != nil {
					refuse(finishErr)
				}
				if _, e := gate.deliver(permitted, reply, delivery); e != nil {
					if fatalSend(e) {
						return result, e
					}
					drain(e)
				} else if finishErr == nil {
					state = waiting
				}
			default:
				return result, ErrFrame
			}
		case outcome := <-active:
			active = nil
			stopCall(ErrTeardown)
			stopCall = nil
			cm.clearActiveDispatchCancel()
			retain(outcome.fault)
			if terminal.Load() || state == draining {
				// Nothing can be delivered any more.
				outcome.delivery.settle(ErrTeardown)
				continue
			}
			if returnToLocal && cleanTeardown(outcome.fault) && !outcome.reply.Stop && cm.isActiveGrantExited() {
				// local_exit was already scanned on the wire and cancelled this
				// nested dispatch cleanly before supervise dequeued local_exit.
				// Return to localPending with grant closed; local_exit arrives next.
				state = localPending
				returnToLocal = false
				continue
			}
			reply := outcome.reply
			permitted, e := gate.permit(reply.Stop || loop.stopped)
			if e != nil {
				outcome.delivery.settle(e)
				if errors.Is(initiatingCause(outcome.fault), ErrTeardown) {
					return result, e
				}
				return result, joinSecondary(e, outcome.fault)
			}
			if terminal.Load() {
				outcome.delivery.settle(ErrTeardown)
				continue
			}
			refused, e := gate.deliver(permitted, reply, outcome.delivery)
			if refused != nil && cleanTeardown(refused) && returnToLocal && e == nil {
				// The program exited while the host was being asked. Nothing was
				// queued, as when local_exit cancels the nested dispatch before
				// its outcome is read; local_exit arrives next.
				state = localPending
				returnToLocal = false
				continue
			}
			if refused != nil {
				// The program grant ended before the result could be queued: the
				// gate queued a refusal in its place and recorded the delivery
				// as refused.
				outcome.fault = refused
				retain(refused)
				reply = Response{Kind: "refuse", ID: reply.ID, Category: refusalCategory(refused)}
			}
			if e != nil {
				if fatalSend(e) {
					return result, e
				}
				if outcome.fault != nil {
					// The refusal could not be queued. It still began this
					// teardown, so it is the attempt's error and its deadline.
					refuse(outcome.fault)
				}
				drain(e)
				continue
			}
			switch {
			case outcome.fault != nil:
				refuse(outcome.fault)
			case reply.Stop:
				stopping()
			case reply.Final:
				state = finalPending
				returnToLocal = false
			case reply.Local || returnToLocal:
				state = localPending
				returnToLocal = false
			default:
				state = waiting
			}
		}
	}
}

// terminalFailureRecord carries the worker's terminal failure frame out of
// supervise so attempt telemetry can record it after teardown.
type terminalFailureRecord struct {
	event *Event
	err   error
}
