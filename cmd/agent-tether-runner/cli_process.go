package main

import (
	"bufio"
	"errors"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

const (
	shutdownGrace   = tether.BoxShutdownGrace
	denyDeadline    = 250 * time.Millisecond
	deliveryTimeout = time.Second
	// startupReportWait bounds the wait, after the CLI has exited, for the
	// wrapper's start-up report. The wrapper's end of the pipe closes when
	// it starts the CLI or exits, so the report is already there; the bound
	// only keeps a pipe that something else holds open from stalling the
	// exit.
	startupReportWait = time.Second
)

// cliProcess is the runner's one handle on the spawned CLI: its exit status,
// the signals sent to its process group, and the exit evidence both the
// attempt loop and the session loop report. The loops never touch the OS.
type cliProcess struct {
	exited <-chan syscall.WaitStatus
	signal func(syscall.Signal) error
	oom    func() *uint64
	before *uint64
	// sentKill and sentTerm record which signals the runner itself sent. They
	// are separate so that a kill from outside after the runner's SIGTERM
	// still counts as one from outside.
	sentKill, sentTerm bool
	// startupErr, when set, yields the CLI wrapper's start-up failure text
	// (empty for a clean start) once the wrapper has closed its pipe.
	startupErr <-chan string
	// startupRead and startupFailure hold the wrapper's report once read.
	startupRead    bool
	startupFailure bool
}

// startupFailed reports, after the CLI has exited, whether its wrapper
// reported that it never started the CLI inside its confinement. The report
// is the only evidence of a failed start: an exit status says nothing, since
// a confined CLI can exit with any status the wrapper uses.
func (p *cliProcess) startupFailed() bool {
	if p.startupErr == nil || p.startupRead {
		return p.startupFailure
	}
	select {
	case msg := <-p.startupErr:
		p.startupRead, p.startupFailure = true, msg != ""
	case <-time.After(startupReportWait):
	}
	return p.startupFailure
}

// awaitStart waits until the wrapper has started the CLI inside its
// confinement, which is when it lets go of the start-up pipe with nothing
// reported. It returns the frame that ends the session when the CLI never
// started or is already gone, and nil once it runs.
func (p *cliProcess) awaitStart() *tether.Event {
	if p.startupErr == nil {
		return nil
	}
	select {
	case msg := <-p.startupErr:
		p.startupRead, p.startupFailure = true, msg != ""
		if p.startupFailure {
			return &tether.Event{Kind: "failure", Reason: "sandbox"}
		}
		// A wrapper that was killed lets go of the pipe too.
		select {
		case status := <-p.exited:
			ev := p.exitFrame(status, false, 0)
			return &ev
		default:
			return nil
		}
	case status := <-p.exited:
		ev := p.exitFrame(status, false, 0)
		return &ev
	}
}

// exitFrame builds the frame that reports an observed CLI exit, for every
// path that observes one: a start the wrapper reported as failed is a
// sandbox failure, an exit whose evidence is inconsistent is a protocol
// failure, and any other exit carries its evidence.
func (p *cliProcess) exitFrame(status syscall.WaitStatus, closing bool, late uint64) tether.Event {
	if p.startupFailed() {
		return tether.Event{Kind: "failure", Reason: "sandbox"}
	}
	ev, _ := p.exitEvent(status, closing, late)
	return ev
}

func (p *cliProcess) kill() {
	if p.signal(syscall.SIGKILL) == nil {
		p.sentKill = true
	}
}

func (p *cliProcess) terminate() {
	if p.signal(syscall.SIGTERM) == nil {
		p.sentTerm = true
	}
}

// exitEvent builds the terminal frame for an observed CLI exit. It reports
// false when the exit evidence is inconsistent.
func (p *cliProcess) exitEvent(status syscall.WaitStatus, closing bool, late uint64) (tether.Event, bool) {
	sent := false
	evidence := tether.ExitEvidence{Sent: &sent, Before: p.before, After: p.oom()}
	if evidence.After == nil {
		evidence.Before = nil
	}
	if status.Signaled() {
		n := int(status.Signal())
		evidence.Signal = &n
		switch status.Signal() {
		case syscall.SIGKILL:
			sent = p.sentKill
		case syscall.SIGTERM:
			sent = p.sentTerm
		}
	} else if status.Exited() {
		n := status.ExitStatus()
		evidence.Code = &n
	}
	reason, err := evidence.Reason()
	if err != nil {
		return tether.Event{Kind: "failure", Reason: "protocol"}, false
	}
	ev := tether.Event{Kind: "failure", Reason: reason, Evidence: &evidence}
	if closing {
		ev.Kind = "exited"
		ev.Late = &late
	}
	return ev, true
}

// terminateOnStdoutError kills a live CLI after a stdout scanner error or
// unexpected EOF and waits up to grace for process exit so the runner always
// terminates with ExitEvidence instead of silently disabling turn tracking.
func (p *cliProcess) terminateOnStdoutError(scanErr error, grace time.Duration) tether.Event {
	if grace <= 0 {
		grace = shutdownGrace
	}
	// For non-ErrTooLong errors (such as EOF or broken pipe), give an imminent
	// natural CLI exit or OOM kill a short window to report unmasked evidence.
	if !errors.Is(scanErr, bufio.ErrTooLong) {
		naturalWait := tether.BoxExitEvidenceWait
		if grace/2 < naturalWait {
			naturalWait = grace / 2
		}
		select {
		case status := <-p.exited:
			return p.exitFrame(status, false, 0)
		case <-time.After(naturalWait):
		}
	}
	p.kill()
	select {
	case status := <-p.exited:
		return p.exitFrame(status, false, 0)
	case <-time.After(grace):
		return tether.Event{Kind: "failure", Reason: "protocol"}
	}
}
