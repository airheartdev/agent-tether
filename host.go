package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

type Result struct {
	Text              string
	Stopped           bool
	Calls, ModelCalls int
	Reason            string
	Evidence          *ExitEvidence
	Late, Egress      uint64
}

type Observation struct {
	Profile               string
	Elapsed               time.Duration
	ModelCalls, ToolCalls int
	Egress                uint64
	Outcome               error
}
type Observer func(Observation)

type Isolation struct {
	Runtime, Image string
	Lease, Grace   time.Duration
	Deadline       time.Time
}

// Instance.Close must unblock both Read and Write and remove the sandbox.
type Instance interface {
	io.ReadWriteCloser
	Name() string
	OOMKilled(context.Context) (bool, int, error)
}

type Starter interface {
	Start(context.Context, Isolation) (Instance, error)
}

// Profile binds a trusted policy and image to the verifier used by this host.
type Profile struct {
	ID, Policy, Runtime string
	Config              Config
	Codec               Codec
	Starter             Starter
}

type Host struct {
	Profile   Profile
	Model     Model
	Tool      Tool
	Observer  Observer
	Authority Authority
}

func (h Host) Run(parent context.Context, input Input) (result Result, err error) {
	p := h.Profile
	deadline, ok := parent.Deadline()
	if !ok || p.Config.Validate() != nil || p.Starter == nil || p.ID == "" || !pinnedImage.MatchString(p.Policy) || h.Authority == nil || (p.Runtime != "runc" && p.Runtime != "runsc") {
		return result, ErrConfig
	}
	if cause := context.Cause(parent); cause != nil {
		return result, cause
	}
	loop, err := newLoop(input, h.Model, h.Tool, p.Codec)
	if err != nil {
		return result, err
	}
	if err = h.Authority.Check(parent); err != nil {
		return result, errors.Join(ErrLease, err)
	}
	start := Start{"start", ProtocolVersion, p.ID, p.Policy, p.Runtime, 1 << 30, loop.conversation.Input, p.Config.Lease.Milliseconds()}
	if c, ok := p.Codec.(*wireCodec); ok && (c.label != input.Model || (p.ID == "codex" && len(input.Parts) != 1)) {
		return result, ErrInput
	}
	if _, e := encodeFrame(start); e != nil {
		return result, e
	}
	started := time.Now()
	defer func() {
		if h.Observer != nil {
			h.Observer(Observation{p.ID, time.Since(started), result.ModelCalls, result.Calls - result.ModelCalls, result.Egress, err})
		}
	}()
	instance, err := p.Starter.Start(parent, Isolation{p.Runtime, p.Config.Image, p.Config.Lease, p.Config.Grace, deadline})
	if err != nil {
		return result, fmt.Errorf("launch profile %q: %w: %w", p.ID, ErrSandbox, err)
	}
	result, err = supervise(parent, instance, h.Authority, p.Config, start, loop)
	if errors.Is(err, ErrTransport) && parent.Err() == nil {
		ctx, stop := context.WithTimeout(context.WithoutCancel(parent), p.Config.Grace)
		defer stop()
		killed, code, queryErr := instance.OOMKilled(ctx)
		if queryErr != nil {
			err = errors.Join(err, fmt.Errorf("inspect OOM for %s: %w", instance.Name(), queryErr))
		}
		if killed && code == 137 {
			err = errors.Join(ErrOOM, err)
		}
	}
	return result, err
}

type phase uint8

const (
	starting phase = iota
	waiting
	dispatching
	finalPending
	stopPending
	refusalPending
	draining
)

func terminalFailure(event Event, state phase, refusal error) error {
	switch event.Reason {
	case "start":
		if state == starting {
			return ErrStart
		}
	case "sandbox":
		if state == starting {
			return ErrSandbox
		}
	case "refused":
		if state == refusalPending {
			return refusal
		}
	case "protocol":
		return ErrFrame
	case "concurrency":
		return ErrConcurrent
	case "listener":
		if event.Category == "auxiliary" {
			return errors.Join(ErrListener, ErrAuxiliary)
		}
		return fmt.Errorf("%w: %s", ErrListener, event.Category)
	case "oom":
		return ErrOOM
	case "cli_exit":
		return ErrCLIExit
	}
	return ErrFrame
}

type dispatchResult struct {
	reply Response
	fault error
}

func dispatch(ctx context.Context, loop *exchangeLoop, event Event) dispatchResult {
	reply := Response{Kind: "reply", ID: event.ID}
	var err error
	if event.Kind == "infer" {
		reply.Body, err = loop.infer(ctx, event.Route, event.Query, event.Body)
		reply.Final = loop.final != nil
	} else {
		var output ToolResult
		output, err = loop.invoke(ctx, event.Name, event.Body)
		if err == nil {
			reply.Stop = output.Stop
			if !output.Stop {
				reply.Body, err = json.Marshal(output.Text)
			}
		}
	}
	if err != nil {
		reply = Response{Kind: "refuse", ID: event.ID, Category: refusalCategory(err)}
	}
	return dispatchResult{reply, err}
}

func supervise(parent context.Context, conn Instance, host Authority, cfg Config, start Start, loop *exchangeLoop) (result Result, err error) {
	ctx, cancel := context.WithCancelCause(parent)
	var sent heartbeatSequence
	var egress atomic.Uint64
	var terminal atomic.Bool
	frames := make(chan Event)
	readDone := make(chan error, 1)
	channel := pipe{stdin: conn}
	go func() {
		readDone <- readWorker(ctx, conn, frames, &sent, cfg.Lease, 2*start.Input.MaxTurns+2, cancel, func() { terminal.Store(true) }, &egress)
	}()
	closeInstance := context.AfterFunc(ctx, func() { _ = conn.Close() })
	beat := time.NewTicker(cfg.Heartbeat)
	defer beat.Stop()
	writesClosed := false
	var grace <-chan time.Time
	var refusal error
	var active chan dispatchResult
	var stopCall context.CancelCauseFunc
	var retained *AttemptError
	retain := func(e error) {
		var a *AttemptError
		if errors.As(e, &a) && (a.Callback != nil || a.NotSent) {
			retained = a
		}
	}
	defer func() {
		if stopCall != nil {
			if errors.Is(err, ErrLease) {
				stopCall(err)
			} else {
				stopCall(ErrTeardown)
			}
		}
		closeInstance()
		cancel(ErrTeardown)
		_ = conn.Close()
		if active != nil {
			retain((<-active).fault)
		}
		if readDone != nil {
			<-readDone
		}
		result.Egress = egress.Load()
		result.ModelCalls = loop.turns
		if err != nil && retained != nil && err != retained {
			err = &AttemptError{Cause: err, Callback: retained.Callback, NotSent: retained.NotSent}
		}
	}()
	if cause := context.Cause(ctx); cause != nil {
		return result, cause
	}
	if e := host.Check(ctx); e != nil {
		return result, errors.Join(ErrLease, e)
	}
	if err = channel.send(start); err != nil {
		return result, errors.Join(ErrTransport, err)
	}
	state := starting
	check := func(leaseOnly bool) error {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		var e error
		if leaseOnly {
			e = host.CheckLease(ctx)
		} else {
			e = host.Check(ctx)
		}
		if e != nil {
			return errors.Join(ErrLease, e)
		}
		return context.Cause(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return result, context.Cause(ctx)
		case <-grace:
			return result, refusal
		case e := <-readDone:
			readDone = nil
			if cause := context.Cause(ctx); cause != nil {
				return result, cause
			}
			if state == refusalPending && errors.Is(e, ErrTransport) {
				return result, refusal
			}
			if e == nil {
				e = ErrTransport
			}
			return result, e
		case <-beat.C:
			if terminal.Load() {
				writesClosed = true
				continue
			}
			if e := check(true); e != nil {
				return result, e
			}
			if writesClosed || terminal.Load() {
				continue
			}
			if e := sent.send(&channel); e != nil {
				writesClosed = true
			}
		case m := <-frames:
			if m.Evidence != nil && start.Runtime == "runsc" && m.Evidence.Before != nil {
				return result, ErrFrame
			}
			switch m.Kind {
			case "failure":
				return result, terminalFailure(m, state, refusal)
			case "exited":
				if state != finalPending {
					return result, ErrFrame
				}
				if e := check(false); e != nil {
					return result, e
				}
				result.Text = loop.final.Text
				result.Evidence = m.Evidence
				result.Reason = m.Reason
				result.Late = *m.Late
				return result, nil
			case "stopped":
				if state != stopPending {
					return result, ErrFrame
				}
				if e := check(true); e != nil {
					return result, e
				}
				result.Stopped = true
				return result, nil
			case "infer", "tool":
				if (state != starting && state != waiting) || m.ID != result.Calls+1 {
					return result, ErrFrame
				}
				if e := check(false); e != nil {
					return result, e
				}
				result.Calls++
				state = dispatching
				callCtx, stop := context.WithCancelCause(ctx)
				stopCall = stop
				active = make(chan dispatchResult, 1)
				go func(out chan dispatchResult) { out <- dispatch(callCtx, loop, m) }(active)
			default:
				return result, ErrFrame
			}
		case outcome := <-active:
			active = nil
			stopCall(ErrTeardown)
			stopCall = nil
			retain(outcome.fault)
			if terminal.Load() {
				continue
			}
			reply := outcome.reply
			if e := check(reply.Stop || loop.stopped); e != nil {
				if errors.Is(outcome.fault, ErrTeardown) {
					return result, e
				}
				return result, errors.Join(e, outcome.fault)
			}
			if terminal.Load() {
				continue
			}
			switch {
			case outcome.fault != nil:
				refusal = outcome.fault
				state = refusalPending
				grace = time.After(cfg.Grace)
			case reply.Stop:
				state = stopPending
			case reply.Final:
				state = finalPending
			default:
				state = waiting
			}
			if e := channel.send(reply); e != nil {
				if errors.Is(e, ErrSize) {
					return result, e
				}
				state = draining
				grace = nil
				writesClosed = true
			}
		}
	}
}
