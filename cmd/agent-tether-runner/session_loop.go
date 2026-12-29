package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

// line is one host frame, as the shared box loop reads it.
type line = tether.BoxLine

// runnerLoop holds what both event loops share: the host frame stream, the
// CLI's intercepted requests, the frame emitter and the CLI process handle.
type runnerLoop struct {
	maxFrame int
	emit     func(tether.Event, int) bool
	// emitRaw writes a frame the loop has already encoded and size-checked.
	emitRaw  func(raw []byte, maxFrame int) bool
	proc     *cliProcess
	frames   <-chan line
	requests <-chan request
}

// sessionLoop serves one session: concurrent CLI requests, host messages
// gated on turn boundaries, and a clean shutdown or session-fatal refusal.
type sessionLoop struct {
	runnerLoop
	// overload, when set, reports that the inference listener turned a
	// request away at its in-flight bound, which only more concurrent
	// requests than the session allows can reach.
	overload       <-chan struct{}
	maxConcurrency int
	stdoutLines    <-chan cliStdoutLine
	stdin          *cliWriter
	driver         cliSessionDriver
	turnState      *sessionTurnState
	// phase is written by serve and decides, once serve has returned,
	// whether turn outcomes are still reported.
	phase runnerPhase
}

// runnerPhase is where a session loop stands. Shutdown and refusal exclude
// each other, and only a serving loop accepts requests, host messages and
// turn events.
type runnerPhase uint8

const (
	runnerServing runnerPhase = iota
	runnerClosing
	runnerRefusing
)

// sessionEnd is how a session ends. serve can only return one; it cannot
// write a terminal frame itself. run writes the frame, after the turn outcomes
// the runner still holds, so no way out of serve can lose one.
type sessionEnd struct {
	frame    tether.Event
	maxFrame int
	// hostGone reports that a frame could not be written, so nothing more is.
	hostGone bool
}

func sessionFailure(reason, category string) *sessionEnd {
	return &sessionEnd{frame: tether.Event{Kind: "failure", Reason: reason, Category: category}, maxFrame: tether.DefaultMaxFrame}
}

// hostGone is the end of a session whose host no longer takes frames.
func hostGone() *sessionEnd { return &sessionEnd{hostGone: true} }

// run serves the session and is the only place that ends it: it reports the
// turn outcomes the runner still holds and then writes the terminal frame.
func (l *sessionLoop) run() int {
	defer l.proc.kill()
	defer l.stdin.Close()
	l.turnState.firstUnwritten = l.stdin.FirstUnwritten
	end := l.serve()
	if end.hostGone || !l.reportHeldTurns() {
		return 1
	}
	if !l.emit(end.frame, end.maxFrame) || end.frame.Kind != "exited" {
		return 1
	}
	return 0
}

func (l *sessionLoop) emitIdle(lastID int, status tether.TurnStatus) bool {
	return l.emit(makeTurnIdleEvent(lastID, status), l.maxFrame)
}

// emitReports writes the turn reports the turn state handed over.
func (l *sessionLoop) emitReports(reports []turnReport) bool {
	for _, r := range reports {
		if !l.emitIdle(r.lastID, r.status) {
			return false
		}
	}
	return true
}

// readLine applies one line of CLI output to the driver. It writes nothing to
// the CLI.
func (l *sessionLoop) readLine(raw []byte) (turnStep, error) {
	return l.driver.HandleStdoutLine(raw)
}

// writeToCLI is the only place the session writes to the CLI. Only serve calls
// it, so nothing is written once the session has ended. Frames for a stdin
// that has failed are dropped without an error: the writer reports its failure
// by itself, and until the session ends for that the loop keeps reading.
func (l *sessionLoop) writeToCLI() error {
	for _, f := range l.driver.TakeFrames() {
		switch err := l.stdin.Enqueue(f); {
		case errors.Is(err, errCLIWriterClosed):
			// The writer noted the message as lost, and notes the rest too.
			continue
		case err != nil:
			return err
		}
		l.turnState.Delivered(f.msgID)
	}
	return nil
}

// reportHeldTurns reports every turn outcome the CLI confirmed and the host
// has not been told of, oldest first: what the turn state holds and then what
// is still unread on stdout. The CLI is killed first, so that its stdout ends.
// Once a shutdown or a refusal was accepted turn events are no longer
// reported. It returns false when a frame could not be written.
func (l *sessionLoop) reportHeldTurns() bool {
	if l.phase != runnerServing {
		return true
	}
	l.stdin.Close()
	l.proc.kill()
	// The killed CLI and the closed pipe end a write that was running. Until it
	// has ended, the writer does not know that its message was not sent.
	select {
	case <-l.stdin.Done():
	case <-time.After(stdoutDrainWait):
	}
	// An outcome whose messages the driver was still finding out waits for the
	// last line: the CLI says no more after it.
	return l.emitReports(l.turnState.OnTurnStepAtEnd(turnStep{})) &&
		l.drainStdout() &&
		l.emitReports(l.turnState.TakeAll())
}

// drainStdout reports the turn records left on the CLI's stdout, up to its
// end. A line the driver rejects confirms nothing and does not hide the lines
// after it. Nothing is written to the CLI: the frames the driver asks for are
// not taken, and a boundary releases no buffered message. A descendant of the
// CLI that holds the pipe open cannot hold the drain past stdoutDrainWait. It
// returns false when a frame could not be written.
func (l *sessionLoop) drainStdout() bool {
	if l.stdoutLines == nil {
		return true
	}
	deadline := time.NewTimer(stdoutDrainWait)
	defer deadline.Stop()
	for {
		select {
		case item, ok := <-l.stdoutLines:
			if !ok || item.err != nil {
				return true
			}
			// The session has its error already.
			step, _ := l.readLine(item.raw)
			if !l.emitReports(l.turnState.OnTurnStepAtEnd(step)) {
				return false
			}
		case <-deadline.C:
			return true
		}
	}
}

// serve runs the session until something ends it.
func (l *sessionLoop) serve() *sessionEnd {
	pending := map[int]request{}
	deliverer := newSessionDeliverer(sessionDeliverSlots(l.maxConcurrency), deliveryTimeout)
	var grace <-chan time.Time
	var stdinFailGrace <-chan time.Time
	var shutdownDenyDone <-chan struct{}
	var refuseDenyDone <-chan struct{}
	stdinErrCh := l.stdin.Err()
	var late uint64
	id := 0

	activeRequestCount := func() int {
		return len(pending) + deliverer.InFlight()
	}

	beginShutdownKill := func() {
		l.stdin.Close()
		l.proc.terminate()
		grace = time.After(shutdownGrace)
	}

	// reach writes the reports that are due and then sends the CLI the message
	// that follows them, if any, and whatever else the driver asked for.
	reach := func(b boundary) *sessionEnd {
		if !l.emitReports(b.reports) {
			return hostGone()
		}
		if b.next != nil && l.driver.SendMessage(b.next.ID, b.next.Parts, b.next.CleanTurnBoundary) != nil {
			return sessionFailure("protocol", "")
		}
		if l.writeToCLI() != nil {
			return sessionFailure("protocol", "")
		}
		return nil
	}

	// The driver may have asked for frames when it was started.
	if end := reach(boundary{}); end != nil {
		return end
	}

	for {
		select {
		case <-grace:
			grace = nil
			l.proc.kill()
		case <-refuseDenyDone:
			return sessionFailure("refused", "")
		case <-shutdownDenyDone:
			shutdownDenyDone = nil
			beginShutdownKill()
		case dres := <-deliverer.Results():
			deliverer.Settle()
			if dres.err != nil && l.phase == runnerServing {
				// A CLI that died closes its connections before its exit is
				// reaped. An exit that follows at once is the cause.
				select {
				case status := <-l.proc.exited:
					return &sessionEnd{frame: l.proc.exitFrame(status, false, late), maxFrame: l.maxFrame}
				case <-time.After(tether.BoxExitEvidenceWait):
					return sessionFailure("protocol", "")
				}
			}
			if l.phase != runnerServing {
				continue
			}
			if end := reach(l.turnState.OnRequestFinished(activeRequestCount())); end != nil {
				return end
			}
		case <-stdinFailGrace:
			return sessionFailure("protocol", "")
		case <-stdinErrCh:
			stdinErrCh = nil
			if l.phase == runnerServing {
				// Allow an imminent CLI exit to report its exit/OOM evidence first.
				stdinFailGrace = time.After(tether.BoxExitEvidenceWait)
			}
		case status := <-l.proc.exited:
			if l.phase == runnerRefusing {
				// The accepted refusal is how the session ends. The exit is
				// expected and the bounded denial delivery still finishes.
				continue
			}
			return &sessionEnd{frame: l.proc.exitFrame(status, l.phase == runnerClosing, late), maxFrame: l.maxFrame}
		case item, ok := <-l.stdoutLines:
			if !ok || item.err != nil {
				l.stdoutLines = nil
				if l.phase == runnerServing {
					scanErr := item.err
					if !ok {
						scanErr = io.EOF
					}
					l.stdin.Close()
					return &sessionEnd{frame: l.proc.terminateOnStdoutError(scanErr, shutdownGrace), maxFrame: l.maxFrame}
				}
				continue
			}
			if l.phase != runnerServing {
				continue
			}
			step, err := l.readLine(item.raw)
			if err != nil {
				// The line can have confirmed a turn before it failed. It is
				// held, and run reports it once stdin has closed.
				_ = l.turnState.confirm(step)
				return sessionFailure("protocol", "")
			}
			b, err := l.turnState.OnTurnStep(step, activeRequestCount())
			if err != nil {
				return sessionFailure("protocol", "")
			}
			if step.ready && !l.emitIdle(l.turnState.lastMsgID, tether.TurnReady) {
				return hostGone()
			}
			if end := reach(b); end != nil {
				return end
			}
		case <-l.overload:
			if l.phase != runnerServing {
				continue
			}
			return sessionFailure("concurrency", "")
		case req := <-l.requests:
			if l.phase != runnerServing {
				late++
				req.Reply <- response{Body: refusal, Denied: true}
				continue
			}
			if req.Fault != "" {
				_ = deliverResponse(req, response{Body: refusal, Denied: true}, denyDeadline)
				return sessionFailure("listener", req.Fault)
			}
			if len(pending) >= l.maxConcurrency {
				_ = deliverResponse(req, response{Body: refusal, Denied: true}, denyDeadline)
				return sessionFailure("concurrency", "")
			}
			id++
			req.Event.ID = id
			if !l.emit(req.Event, l.maxFrame) {
				return sessionFailure("listener", "size")
			}
			pending[id] = req
		case line, ok := <-l.frames:
			if !ok || line.Err != nil {
				return sessionFailure("protocol", "")
			}
			reply, err := tether.DecodeResponseWithLimit(line.Raw, l.maxFrame)
			if err != nil {
				return sessionFailure("protocol", "")
			}
			// Once shutdown or a refusal has begun, the host may only heartbeat.
			if reply.Kind != "heartbeat" && l.phase != runnerServing {
				return sessionFailure("protocol", "")
			}
			switch reply.Kind {
			case "heartbeat":
				if !l.emit(tether.Event{Kind: "ack", ID: reply.ID}, l.maxFrame) {
					return hostGone()
				}
			case "shutdown":
				l.phase = runnerClosing
				// The stdin failure timer belongs to the serving phase: the
				// shutdown ends with the CLI's exit evidence instead.
				stdinFailGrace = nil
				if len(pending) > 0 {
					toDeny := pending
					pending = map[int]request{}
					shutdownDenyDone = denyPendingAsync(toDeny, refusal, denyDeadline)
				} else {
					beginShutdownKill()
				}
			case "message":
				b, err := l.turnState.OnHostMessage(reply, activeRequestCount())
				if err != nil {
					return sessionFailure("protocol", "")
				}
				if end := reach(b); end != nil {
					return end
				}
			case "refuse":
				if _, ok := pending[reply.ID]; !ok {
					return sessionFailure("protocol", "")
				}
				l.phase = runnerRefusing
				// The accepted refusal is what ends the session, not a
				// stdin failure seen while serving.
				stdinFailGrace = nil
				toDeny := pending
				pending = map[int]request{}
				refuseDenyDone = denyPendingAsync(toDeny, refusal, deliveryTimeout)
			case "request_error":
				req, ok := pending[reply.ID]
				if !ok {
					return sessionFailure("protocol", "")
				}
				delete(pending, reply.ID)
				status := reply.Status
				if status < 400 || status > 599 {
					status = http.StatusBadRequest
				}
				body := formatRequestErrorBody(req.Event.Kind, reply.Category, reply.Message)
				if deliverer.Deliver(reply.ID, req, response{Body: body, Status: status}) != nil {
					return sessionFailure("protocol", "")
				}
			case "reply":
				if reply.Final || reply.Stop || reply.Local {
					return sessionFailure("protocol", "")
				}
				req, ok := pending[reply.ID]
				if !ok {
					return sessionFailure("protocol", "")
				}
				// Only a tool reply can carry the host's tool-error flag.
				if reply.IsError && req.Event.Kind != "tool" {
					return sessionFailure("protocol", "")
				}
				delete(pending, reply.ID)
				var bodyPtr *string
				if json.Unmarshal(reply.Body, &bodyPtr) != nil || bodyPtr == nil {
					return sessionFailure("protocol", "")
				}
				body := *bodyPtr
				ct := ""
				if req.Event.Kind == "infer" && strings.HasPrefix(strings.TrimSpace(body), "{") {
					ct = "application/json"
				}
				if deliverer.Deliver(reply.ID, req, response{Body: body, ContentType: ct, IsError: reply.IsError}) != nil {
					return sessionFailure("protocol", "")
				}
			default:
				return sessionFailure("protocol", "")
			}
		}
	}
}
