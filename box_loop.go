package agenttether

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// The box loop is the part of a box that sits between the agent CLI and the
// host: it takes the CLI's intercepted model and tool requests, forwards each
// to the host as a frame, and hands the host's reply back. The container
// runner and insecure-dev run this one loop. They differ only in how the CLI
// is spawned, how it is confined and how it is killed, which each supplies as
// the loop's process hooks (Kill, Exited, ExitEvent). Nothing in this file
// knows which of the two it serves.

// BoxRefusal is the body a refused CLI request receives.
const BoxRefusal = `{"type":"error","error":{"type":"permission_error","message":"Request refused."}}`

// BoxShutdownGrace is how long the CLI may keep running after the final
// reply before the loop kills it.
const BoxShutdownGrace = 750 * time.Millisecond

// BoxExitEvidenceWait is how long the box waits for the CLI's exit after its
// connections broke, before it reports the break without exit evidence.
const BoxExitEvidenceWait = 250 * time.Millisecond

// boxDeliveryTimeout bounds how long the loop waits for a reply to be written
// back to the CLI.
const boxDeliveryTimeout = time.Second

// ErrBoxRequestCanceled reports a reply that was not delivered because the
// request it answers was cancelled.
var ErrBoxRequestCanceled = errors.New("request canceled")

// BoxRequest is one CLI request intercepted in the box: the event to forward
// to the host, or the fault that names why the request is malformed, and the
// channel its reply returns on. Canceled, when set, closes if the request is
// abandoned.
type BoxRequest struct {
	Event    Event
	Fault    string
	Reply    chan BoxReply
	Canceled <-chan struct{}
}

// BoxReply is the answer to a BoxRequest. Delivered, when set, receives the
// outcome of writing the answer to the CLI.
type BoxReply struct {
	Body        string
	ErrMsg      string
	Denied      bool
	IsError     bool
	Status      int
	ContentType string
	Delivered   chan error
}

// BoxLine is one host frame read from the box's input, or the read error
// that ended the stream.
type BoxLine struct {
	Raw []byte
	Err error
}

// LocalToolResult is a finished sandbox-local tool: its audit payload, or the
// sandbox failure that stopped it.
type LocalToolResult struct {
	Name       string
	Payload    LocalAuditPayload
	SandboxErr error
}

// LocalOutputChunk is one piece of a local tool's streamed output.
type LocalOutputChunk struct {
	RequestID int
	Seq       int
	Stream    string
	Encoding  string
	Data      string
}

// ReadBoxLines reads newline-delimited host frames of at most maxFrame bytes
// from in until it ends or stop closes. A read error is the last value sent.
func ReadBoxLines(in io.Reader, maxFrame int, stop <-chan struct{}) <-chan BoxLine {
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	ch := make(chan BoxLine)
	go func() {
		defer close(ch)
		scan := bufio.NewScanner(in)
		scan.Buffer(make([]byte, 8192), maxFrame+1)
		for scan.Scan() {
			select {
			case ch <- BoxLine{Raw: bytes.Clone(scan.Bytes())}:
			case <-stop:
				return
			}
		}
		if err := scan.Err(); err != nil {
			select {
			case ch <- BoxLine{Err: err}:
			case <-stop:
			}
		}
	}()
	return ch
}

// EncodeEventWithLimit marshals a box-to-host event and refuses one larger
// than maxFrame with ErrSize.
func EncodeEventWithLimit(event Event, maxFrame int) ([]byte, error) {
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("%w: encode event: %w", ErrFrame, err)
	}
	if len(raw) > maxFrame {
		return nil, ErrSize
	}
	return raw, nil
}

// PrepareProgramToolEvent encodes a program-originated tool event under the
// next request id, leaving the id unchanged when the event does not fit
// maxFrame.
func PrepareProgramToolEvent(event Event, currentID, maxFrame int) ([]byte, int, error) {
	candidate := event
	candidate.ID = currentID + 1
	raw, err := EncodeEventWithLimit(candidate, maxFrame)
	if err != nil {
		return nil, currentID, err
	}
	return raw, candidate.ID, nil
}

// deliver hands reply to the request, giving up when the attempt is over.
func (l *BoxAttempt[S]) deliver(pending BoxRequest, reply BoxReply) error {
	if pending.Canceled == nil {
		pending.Canceled = l.Done
	}
	return DeliverBoxReply(pending, reply, boxDeliveryTimeout)
}

// DeliverBoxReply hands reply to the request's waiting handler and waits up
// to timeout for the handler to report that it wrote the answer. It returns
// ErrBoxRequestCanceled if the request was cancelled and ErrTransport if the
// write was not confirmed in time.
func DeliverBoxReply(pending BoxRequest, reply BoxReply, timeout time.Duration) error {
	if pending.Canceled != nil {
		select {
		case <-pending.Canceled:
			return ErrBoxRequestCanceled
		default:
		}
	}
	done := make(chan error, 1)
	reply.Delivered = done
	select {
	case pending.Reply <- reply:
	case <-pending.Canceled:
		return ErrBoxRequestCanceled
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case e := <-done:
		return e
	case <-pending.Canceled:
		return ErrBoxRequestCanceled
	case <-timer.C:
		return ErrTransport
	}
}

// BoxAttempt serves one attempt: a strict alternation of one pending CLI
// request and one host reply until the final reply or a failure. While a
// sandbox-local code tool runs, the program's own nested tool calls and its
// output chunks are served in between.
//
// S is how the adapter reports that the CLI exited: a wait status in the
// container runner, the wait error in insecure-dev.
type BoxAttempt[S any] struct {
	// MaxFrame is the frame limit negotiated in the start frame.
	MaxFrame int
	// Emit writes an event to the host within the given frame limit.
	Emit func(Event, int) bool
	// EmitRaw writes a frame the loop has already encoded and size-checked.
	EmitRaw func(raw []byte, maxFrame int) bool
	// Frames are the host's frames and Requests the CLI's intercepted requests.
	Frames   <-chan BoxLine
	Requests <-chan BoxRequest

	// Kill, Exited and ExitEvent are the adapter's hold on the CLI process:
	// how it is killed, where its exit is reported, and how that exit reads
	// as a terminal event. ExitEvent reports false when the exit cannot be
	// described.
	Kill      func()
	Exited    <-chan S
	ExitEvent func(status S, closing bool, late uint64) (Event, bool)
	// StartupFailed, when set, reports after the CLI exited that it never
	// started inside its confinement.
	StartupFailed func() bool

	// Active, when set, is asked before each event is served and ends the
	// loop without a frame once the attempt's lease is over. A box whose
	// lease is held by a separate watchdog process leaves it unset.
	Active func() bool
	// Heartbeat, when set, checks a heartbeat's sequence number and renews
	// the lease before the loop acknowledges it. It reports whether the id
	// was the next in sequence and whether the lease is still live.
	Heartbeat func(id int) (inSequence, live bool)
	// Done, when set, ends the loop without a frame when it closes.
	Done <-chan struct{}

	// StartLocal starts a sandbox-local code tool for the request with the
	// given id. The tool reports its output on chunks, its interpreter exit
	// on exited and its audited result on done. It reports false when the
	// policy does not allow the tool. A box without local tools leaves it
	// unset.
	StartLocal func(id int, spec LocalExecSpec, args json.RawMessage, chunks chan<- LocalOutputChunk, exited chan<- int, done chan<- LocalToolResult) bool
}

// fail ends the attempt as a failure. The CLI is killed first: the report can
// wait on a host that is slow to read it, and a CLI that was refused or broke
// the protocol must not run on meanwhile.
func (l *BoxAttempt[S]) fail(reason, category string) int {
	l.Kill()
	l.Emit(Event{Kind: "failure", Reason: reason, Category: category}, DefaultMaxFrame)
	return 1
}

func (l *BoxAttempt[S]) active() bool {
	return l.Active == nil || l.Active()
}

// Run serves the attempt and returns the box's exit code: zero after a clean
// final reply or stop, one otherwise. It kills the CLI on return.
func (l *BoxAttempt[S]) Run() int {
	defer l.Kill()
	var pending *BoxRequest
	var localPending *BoxRequest
	pendingProgID := 0
	localProgExited := false
	localDone := make(chan LocalToolResult, 1)
	localExited := make(chan int, 1)
	localChunks := make(chan LocalOutputChunk)
	var grace <-chan time.Time
	var late uint64
	closing := false
	wantTool := false
	id := 0
	isCanceled := func(ch <-chan struct{}) bool {
		if ch == nil {
			return false
		}
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	handleLocalExit := func(exitID int) (ok bool, protoErr bool) {
		if localPending == nil || localProgExited {
			return true, false
		}
		localProgExited = true
		if pending != nil {
			if pending.Event.Provenance == nil {
				return false, true
			}
			pendingProgID = id
			select {
			case pending.Reply <- BoxReply{Body: BoxRefusal, Denied: true}:
			default:
			}
			pending = nil
		}
		return l.Emit(Event{Kind: "local_exit", ID: exitID}, l.MaxFrame), false
	}
	exited := func(status S) int {
		if !l.active() {
			return 1
		}
		if l.StartupFailed != nil && l.StartupFailed() {
			return l.fail("sandbox", "")
		}
		event, valid := l.ExitEvent(status, closing, late)
		if !valid {
			return l.fail("protocol", "")
		}
		if !l.Emit(event, l.MaxFrame) || !closing {
			return 1
		}
		return 0
	}
	// undelivered ends an attempt whose CLI did not take a reply. A CLI that
	// died closes its connections before its exit is reaped, so an exit that
	// follows at once is the cause and its evidence is what gets reported.
	undelivered := func() int {
		select {
		case status := <-l.Exited:
			return exited(status)
		case <-time.After(BoxExitEvidenceWait):
			return l.fail("protocol", "")
		}
	}
	for {
		select {
		case exitID := <-localExited:
			ok, protoErr := handleLocalExit(exitID)
			if protoErr {
				return l.fail("protocol", "")
			}
			if !ok {
				return l.fail("listener", "size")
			}
		case ch := <-localChunks:
			if localPending == nil {
				continue
			}
			select {
			case exitID := <-localExited:
				ok, protoErr := handleLocalExit(exitID)
				if protoErr {
					return l.fail("protocol", "")
				}
				if !ok {
					return l.fail("listener", "size")
				}
			default:
			}
			if !l.Emit(Event{Kind: "local_output", ID: ch.RequestID, Seq: ch.Seq, Stream: ch.Stream, Encoding: ch.Encoding, Data: ch.Data}, l.MaxFrame) {
				return l.fail("listener", "size")
			}
		case res := <-localDone:
			if localPending == nil {
				return l.fail("protocol", "")
			}
			if res.SandboxErr != nil {
				select {
				case <-localExited:
				default:
				}
				localProgExited = false
				return l.fail("sandbox", "")
			}
			select {
			case exitID := <-localExited:
				ok, protoErr := handleLocalExit(exitID)
				if protoErr {
					return l.fail("protocol", "")
				}
				if !ok {
					return l.fail("listener", "size")
				}
			default:
			}
			if pending != nil {
				if pending.Event.Provenance == nil {
					return l.fail("protocol", "")
				}
				pendingProgID = id
				select {
				case pending.Reply <- BoxReply{Body: BoxRefusal, Denied: true}:
				default:
				}
				pending = nil
			}
			if len(res.Payload.Error) > 1024 {
				truncated, _ := TruncateUTF8(strings.ToValidUTF8(res.Payload.Error, "\uFFFD"), 1024)
				res.Payload.Error = truncated
			}
			body, err := json.Marshal(res.Payload)
			if err != nil {
				return l.fail("protocol", "")
			}
			id++
			if !l.Emit(Event{Kind: "local_audit", ID: id, Name: res.Name, Body: body}, l.MaxFrame) {
				return l.fail("listener", "size")
			}
			pending = localPending
			localPending = nil
			localProgExited = false
		case <-grace:
			grace = nil
			l.Kill()
		case <-l.Done:
			return 1
		case status := <-l.Exited:
			return exited(status)
		case req := <-l.Requests:
			if !l.active() {
				return 1
			}
			if closing {
				late++
				req.Reply <- BoxReply{Body: BoxRefusal, Denied: true}
				continue
			}
			if pending != nil {
				_ = l.deliver(req, BoxReply{Body: BoxRefusal, Denied: true})
				return l.fail("concurrency", "")
			}
			if localPending != nil {
				if req.Event.Kind != "tool" || req.Event.Provenance == nil {
					_ = l.deliver(req, BoxReply{Body: BoxRefusal, Denied: true})
					return l.fail("concurrency", "")
				}
				select {
				case exitID := <-localExited:
					ok, protoErr := handleLocalExit(exitID)
					if protoErr {
						return l.fail("protocol", "")
					}
					if !ok {
						return l.fail("listener", "size")
					}
				default:
				}
				if localProgExited || isCanceled(req.Canceled) {
					_ = l.deliver(req, BoxReply{Body: BoxRefusal, Denied: true})
					continue
				}
				raw, nextID, err := PrepareProgramToolEvent(req.Event, id, l.MaxFrame)
				if err != nil {
					_ = l.deliver(req, BoxReply{Denied: true, ErrMsg: "tool request exceeds frame limit"})
					continue
				}
				if !l.EmitRaw(raw, l.MaxFrame) {
					return l.fail("protocol", "")
				}
				id = nextID
				req.Event.ID = id
				pending = &req
				continue
			}
			if req.Fault != "" {
				_ = l.deliver(req, BoxReply{Body: BoxRefusal, Denied: true})
				return l.fail("listener", req.Fault)
			}
			if wantTool != (req.Event.Kind == "tool") {
				_ = l.deliver(req, BoxReply{Body: BoxRefusal, Denied: true})
				return l.fail("protocol", "")
			}
			candidate := req.Event
			candidate.ID = id + 1
			raw, err := EncodeEventWithLimit(candidate, l.MaxFrame)
			if err != nil {
				_ = l.deliver(req, BoxReply{Body: BoxRefusal, Denied: true})
				return l.fail("listener", "size")
			}
			if !l.EmitRaw(raw, l.MaxFrame) {
				return l.fail("protocol", "")
			}
			id = candidate.ID
			req.Event.ID = id
			pending = &req
		case line, ok := <-l.Frames:
			if !ok || line.Err != nil {
				return l.fail("protocol", "")
			}
			if !l.active() {
				return 1
			}
			reply, err := DecodeResponseWithLimit(line.Raw, l.MaxFrame)
			if err != nil {
				return l.fail("protocol", "")
			}
			if reply.Kind == "heartbeat" {
				if l.Heartbeat != nil {
					inSequence, live := l.Heartbeat(reply.ID)
					if !inSequence {
						return l.fail("protocol", "")
					}
					if !live {
						return 1
					}
				}
				if !l.Emit(Event{Kind: "ack", ID: reply.ID}, l.MaxFrame) {
					return 1
				}
				continue
			}
			if pendingProgID != 0 && reply.ID == pendingProgID {
				pendingProgID = 0
				if reply.Kind == "refuse" {
					return l.fail("refused", "")
				}
				if reply.Stop {
					l.Kill()
					if !l.Emit(Event{Kind: "stopped"}, l.MaxFrame) {
						return 1
					}
					return 0
				}
				if reply.Kind == "reply" && !reply.Final && !reply.Local {
					// Discard crossing reply for the already-terminated program's tool call.
					continue
				}
				return l.fail("protocol", "")
			}
			if pending == nil || reply.ID != id {
				return l.fail("protocol", "")
			}
			pendingProgID = 0
			if reply.Kind == "refuse" {
				// The refusal ends the attempt whether or not the CLI still
				// reads the denial: a CLI that hung up must not turn it into
				// a protocol failure.
				_ = l.deliver(*pending, BoxReply{Body: BoxRefusal, Denied: true})
				return l.fail("refused", "")
			}
			tool := pending.Event.Kind == "tool"
			if reply.Stop {
				if !tool {
					return l.fail("protocol", "")
				}
				l.Kill()
				if !l.Emit(Event{Kind: "stopped"}, l.MaxFrame) {
					return 1
				}
				return 0
			}
			if tool && reply.Final {
				return l.fail("protocol", "")
			}
			if !tool && reply.IsError {
				return l.fail("protocol", "")
			}
			if reply.Local {
				if !tool {
					return l.fail("protocol", "")
				}
				var spec LocalExecSpec
				if StrictDecodeWithLimit(reply.Body, &spec, l.MaxFrame) != nil || spec.Tool != pending.Event.Name {
					return l.fail("protocol", "")
				}
				localProgExited = false
				select {
				case <-localExited:
				default:
				}
				if l.StartLocal == nil || !l.StartLocal(id, spec, pending.Event.Body, localChunks, localExited, localDone) {
					return l.fail("protocol", "")
				}
				localPending = pending
				pending = nil
				continue
			}
			var bodyPtr *string
			if json.Unmarshal(reply.Body, &bodyPtr) != nil || bodyPtr == nil {
				return l.fail("protocol", "")
			}
			body := *bodyPtr
			if localPending != nil && pending.Event.Provenance != nil {
				if err := l.deliver(*pending, BoxReply{Body: body, IsError: reply.IsError}); err != nil && !errors.Is(err, ErrBoxRequestCanceled) {
					return undelivered()
				}
				pending = nil
				continue
			}
			closing = reply.Final
			wantTool = !tool && !closing
			if closing {
				grace = time.After(BoxShutdownGrace)
			}
			if err := l.deliver(*pending, BoxReply{Body: body, IsError: reply.IsError}); err != nil && !closing {
				return undelivered()
			}
			pending = nil
		}
	}
}
