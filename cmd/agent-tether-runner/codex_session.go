package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	tether "github.com/airheartdev/agent-tether"
)

// turnFollow is what a line of CLI output says about what follows the turn
// that ended last.
type turnFollow uint8

const (
	// nothingYet is for a line that says nothing about it.
	nothingYet turnFollow = iota
	// notKnownYet: the driver waits for answers from the CLI first.
	notKnownYet
	// followedByTurn: the driver started another turn itself.
	followedByTurn
	// followedByBoundary: nothing follows until the host sends a message.
	followedByBoundary
)

// turnStep is what one line of CLI output says about the session's turns.
type turnStep struct {
	// ready reports that the CLI can take its first message.
	ready bool
	// outcome is set on the line that confirms a turn as ended, and only then.
	outcome tether.TurnStatus
	// follows and nextMsgID concern the turn that ended last, which may have
	// been on an earlier line. nextMsgID is the first host message that turn
	// is not known to have had, or zero.
	follows   turnFollow
	nextMsgID int
}

// turnEnded is the step of a turn that nothing follows by itself.
func turnEnded(outcome tether.TurnStatus) turnStep {
	return turnStep{outcome: outcome, follows: followedByBoundary}
}

// errMalformedCompletion reports a CLI record that is recognisably a turn
// completion, or an answer to one of the driver's own requests, but whose
// fields do not have the types the record defines. errUnexpectedTurnOutcome
// reports a well-formed completion whose outcome is not one the driver knows.
// Both end the session: a turn outcome is never guessed.
//
// errMalformedRPCResponse reports an answer to one of the Codex driver's own
// requests that carries neither an error nor the result that request
// defines. The request stays outstanding and the session ends.
var (
	errMalformedRPCResponse  = errors.New("malformed codex app-server response")
	errMalformedCompletion   = errors.New("malformed turn completion record")
	errUnexpectedTurnOutcome = errors.New("unexpected turn completion outcome")
	// errEarlyCompletionsFull reports more turn completions than the Codex
	// driver keeps while its turn/start is unanswered.
	errEarlyCompletionsFull = errors.New("codex turn completions before the turn/start answer exceed the bound")
)

// jsonAbsent reports a field that is missing or null.
func jsonAbsent(raw json.RawMessage) bool {
	return len(raw) == 0 || string(raw) == "null"
}

// completionString decodes a string field of a recognised completion record.
func completionString(field string, raw json.RawMessage) (string, error) {
	var v *string
	if json.Unmarshal(raw, &v) != nil || v == nil {
		return "", fmt.Errorf("%w: %s is not a string", errMalformedCompletion, field)
	}
	return *v, nil
}

// cliFrame is one record for the CLI's stdin. msgID is the host message it
// carries, or zero.
type cliFrame struct {
	raw   []byte
	msgID int
}

// frameQueue holds the frames a driver has asked for until the loop takes them.
type frameQueue struct{ frames []cliFrame }

func (q *frameQueue) add(raw []byte, msgID int) {
	q.frames = append(q.frames, cliFrame{raw: raw, msgID: msgID})
}

func (q *frameQueue) TakeFrames() []cliFrame {
	out := q.frames
	q.frames = nil
	return out
}

// cliSessionDriver follows one CLI's protocol. It cannot write to the CLI: it
// asks for frames, and the session loop takes and writes them. So reading a
// line cannot fail for a write, and a line can be read after the session, or
// the CLI's stdin, has ended.
type cliSessionDriver interface {
	Start(initialParts []string) error
	// SendMessage hands the driver the host message with the given id.
	SendMessage(id int, parts []string, cleanBoundary bool) error
	// TakeFrames returns the frames asked for since the last call, in order.
	TakeFrames() []cliFrame
	// HandleStdoutLine returns what a line says about the session's turns.
	// The driver keeps no confirmed outcome: it hands each one over with the
	// line that confirms it. A completion that arrives before the answer to its
	// turn/start names a turn the driver does not know yet, so it confirms
	// nothing until that answer. A step returned with an error still holds.
	HandleStdoutLine(raw []byte) (turnStep, error)
}

func newCLISessionDriver(family, model string, nativeFeatures bool, cwd string, limits turnQueueLimits) cliSessionDriver {
	if family == "codex" {
		return newCodexSessionDriver(model, nativeFeatures, cwd, limits)
	}
	return &claudeSessionDriver{}
}

func newSeededCLISessionDriver(family, model string, nativeFeatures bool, cwd string, limits turnQueueLimits, seedText string) cliSessionDriver {
	inner := newCLISessionDriver(family, model, nativeFeatures, cwd, limits)
	if seedText == "" {
		return inner
	}
	return &seededSessionDriver{inner: inner, pendingSeed: seedText}
}

type seededSessionDriver struct {
	inner       cliSessionDriver
	pendingSeed string
}

func (d *seededSessionDriver) Start(initialParts []string) error {
	if d.pendingSeed != "" && len(initialParts) > 0 {
		parts := make([]string, 0, 1+len(initialParts))
		parts = append(parts, d.pendingSeed)
		parts = append(parts, initialParts...)
		d.pendingSeed = ""
		return d.inner.Start(parts)
	}
	return d.inner.Start(initialParts)
}

func (d *seededSessionDriver) SendMessage(id int, parts []string, cleanBoundary bool) error {
	if d.pendingSeed != "" {
		combined := make([]string, 0, 1+len(parts))
		combined = append(combined, d.pendingSeed)
		combined = append(combined, parts...)
		d.pendingSeed = ""
		return d.inner.SendMessage(id, combined, cleanBoundary)
	}
	return d.inner.SendMessage(id, parts, cleanBoundary)
}

func (d *seededSessionDriver) TakeFrames() []cliFrame { return d.inner.TakeFrames() }

func (d *seededSessionDriver) HandleStdoutLine(raw []byte) (turnStep, error) {
	return d.inner.HandleStdoutLine(raw)
}

type claudeSessionDriver struct{ frameQueue }

func (d *claudeSessionDriver) Start(initialParts []string) error {
	if len(initialParts) == 0 {
		return nil
	}
	return d.SendMessage(0, initialParts, true)
}

func (d *claudeSessionDriver) SendMessage(id int, parts []string, _ bool) error {
	raw, err := formatClaudeUserMessage(parts)
	if err != nil {
		return err
	}
	d.add(raw, id)
	return nil
}

func (d *claudeSessionDriver) HandleStdoutLine(raw []byte) (turnStep, error) {
	// The record is identified by its type alone, so a field of the wrong
	// type in a result record is seen as a malformed result, not skipped as
	// an unrelated line.
	var rec struct {
		Type            json.RawMessage `json:"type"`
		Subtype         json.RawMessage `json:"subtype"`
		IsError         json.RawMessage `json:"is_error"`
		ParentToolUseID json.RawMessage `json:"parent_tool_use_id"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return turnStep{}, nil
	}
	var recordType string
	if json.Unmarshal(rec.Type, &recordType) != nil || recordType != "result" {
		return turnStep{}, nil
	}
	if !jsonAbsent(rec.ParentToolUseID) {
		parent, err := completionString("claude result parent_tool_use_id", rec.ParentToolUseID)
		if err != nil {
			return turnStep{}, err
		}
		if parent != "" {
			// A subagent's result does not end the session's turn.
			return turnStep{}, nil
		}
	}
	subtype := ""
	if len(rec.Subtype) > 0 {
		var err error
		if subtype, err = completionString("claude result subtype", rec.Subtype); err != nil {
			return turnStep{}, err
		}
	}
	isError := false
	if len(rec.IsError) > 0 {
		var v *bool
		if json.Unmarshal(rec.IsError, &v) != nil || v == nil {
			return turnStep{}, fmt.Errorf("%w: claude result is_error is not a boolean", errMalformedCompletion)
		}
		isError = *v
	}
	switch subtype {
	case "success":
		if isError {
			return turnEnded(tether.TurnFailed), nil
		}
		return turnEnded(tether.TurnCompleted), nil
	case "interrupted", "cancelled", "canceled", "aborted":
		return turnEnded(tether.TurnInterrupted), nil
	default:
		if isError || strings.HasPrefix(subtype, "error") {
			return turnEnded(tether.TurnFailed), nil
		}
		return turnStep{}, fmt.Errorf("%w: claude result (subtype=%q, is_error=%v)", errUnexpectedTurnOutcome, subtype, isError)
	}
}

// codexSteer is a turn/steer whose answer has not arrived.
type codexSteer struct {
	id    int
	msgID int
	parts []string
}

// codexMessage is a host message the driver holds until a turn can take it.
type codexMessage struct {
	msgID int
	parts []string
}

// codexSessionDriver speaks the persistent Codex app-server JSON-RPC 2.0
// stdio protocol (initialize -> initialized -> thread/start -> turn/start /
// turn/steer -> turn/completed) for multi-turn sessions.
type codexSessionDriver struct {
	frameQueue
	model          string
	nativeFeatures bool
	cwd            string

	limits      turnQueueLimits
	queuedBytes int

	nextRPCID            int
	initID               int
	threadStartID        int
	turnStartID          int
	threadID             string
	activeTurnID         string
	turnStarting         bool
	deferredTurnComplete bool
	earlyCompleted       map[string]string

	pendingBeforeThread []codexMessage
	pendingSteers       []codexMessage
	failedSteers        []codexSteer
	inFlightSteers      map[int]codexMessage
}

func newCodexSessionDriver(model string, nativeFeatures bool, cwd string, limits turnQueueLimits) *codexSessionDriver {
	return &codexSessionDriver{
		model:          model,
		nativeFeatures: nativeFeatures,
		cwd:            cwd,
		limits:         limits,
		inFlightSteers: map[int]codexMessage{},
	}
}

func (d *codexSessionDriver) queuedItems() int {
	return len(d.pendingBeforeThread) + len(d.pendingSteers) + len(d.inFlightSteers) + len(d.failedSteers)
}

func (d *codexSessionDriver) reserveQueue(parts []string) (int, error) {
	sz := partsByteSize(parts)
	if d.queuedItems() >= d.limits.items || (d.limits.bytes > 0 && d.queuedBytes+sz > d.limits.bytes) {
		return 0, errCLIWriteQueueFull
	}
	d.queuedBytes += sz
	return sz, nil
}

func (d *codexSessionDriver) releaseQueueBytes(parts []string) {
	d.queuedBytes -= partsByteSize(parts)
	if d.queuedBytes < 0 {
		d.queuedBytes = 0
	}
}

// sendRPC asks for one JSON-RPC message to be written. msgID is the host
// message it carries, or zero.
func (d *codexSessionDriver) sendRPC(msgID int, msg map[string]any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	d.add(append(b, '\n'), msgID)
	return nil
}

func (d *codexSessionDriver) allocID() int {
	d.nextRPCID++
	return d.nextRPCID
}

func (d *codexSessionDriver) Start(initialParts []string) error {
	if len(initialParts) > 0 {
		if _, err := d.reserveQueue(initialParts); err != nil {
			return err
		}
		d.pendingBeforeThread = append(d.pendingBeforeThread, codexMessage{parts: slices.Clone(initialParts)})
	}
	d.initID = d.allocID()
	return d.sendRPC(0, map[string]any{
		"jsonrpc": "2.0",
		"id":      d.initID,
		"method":  "initialize",
		"params": map[string]any{
			"clientInfo": map[string]any{
				"name":    "agent-tether",
				"version": "1.0",
			},
		},
	})
}

func codexTextInput(parts []string) []map[string]any {
	items := make([]map[string]any, 0, len(parts))
	for _, text := range parts {
		items = append(items, map[string]any{
			"type": "text",
			"text": text,
		})
	}
	return items
}

func (d *codexSessionDriver) startTurn(msgID int, parts []string) error {
	id := d.allocID()
	d.turnStartID = id
	d.turnStarting = true
	d.earlyCompleted = nil
	return d.sendRPC(msgID, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "turn/start",
		"params": map[string]any{
			"threadId": d.threadID,
			"input":    codexTextInput(parts),
		},
	})
}

func (d *codexSessionDriver) steerTurn(msgID int, parts []string, alreadyReserved bool) error {
	if !alreadyReserved {
		if _, err := d.reserveQueue(parts); err != nil {
			return err
		}
	}
	id := d.allocID()
	cloned := slices.Clone(parts)
	d.inFlightSteers[id] = codexMessage{msgID: msgID, parts: cloned}
	if err := d.sendRPC(msgID, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "turn/steer",
		"params": map[string]any{
			"threadId":       d.threadID,
			"expectedTurnId": d.activeTurnID,
			"input":          codexTextInput(parts),
		},
	}); err != nil {
		delete(d.inFlightSteers, id)
		d.releaseQueueBytes(cloned)
		return err
	}
	return nil
}

func (d *codexSessionDriver) SendMessage(msgID int, parts []string, cleanBoundary bool) error {
	if d.threadID == "" {
		if _, err := d.reserveQueue(parts); err != nil {
			return err
		}
		d.pendingBeforeThread = append(d.pendingBeforeThread, codexMessage{msgID: msgID, parts: slices.Clone(parts)})
		return nil
	}
	if !cleanBoundary && d.activeTurnID != "" {
		return d.steerTurn(msgID, parts, false)
	}
	if !cleanBoundary && d.turnStarting {
		if _, err := d.reserveQueue(parts); err != nil {
			return err
		}
		d.pendingSteers = append(d.pendingSteers, codexMessage{msgID: msgID, parts: slices.Clone(parts)})
		return nil
	}
	if !cleanBoundary && (d.deferredTurnComplete || len(d.inFlightSteers) > 0 || len(d.failedSteers) > 0) {
		if _, err := d.reserveQueue(parts); err != nil {
			return err
		}
		d.failedSteers = append(d.failedSteers, codexSteer{id: d.allocID(), msgID: msgID, parts: slices.Clone(parts)})
		return nil
	}
	return d.startTurn(msgID, parts)
}

// codexRPCError is the error member of a JSON-RPC answer.
type codexRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func classifyCodexTurnStatus(status string) (tether.TurnStatus, error) {
	switch status {
	case "completed":
		return tether.TurnCompleted, nil
	case "failed":
		return tether.TurnFailed, nil
	case "interrupted":
		return tether.TurnInterrupted, nil
	default:
		return "", fmt.Errorf("%w: codex turn status %q", errUnexpectedTurnOutcome, status)
	}
}

func (d *codexSessionDriver) HandleStdoutLine(raw []byte) (turnStep, error) {
	// The envelope is decoded field by field: a field of the wrong type must
	// not make a record the driver recognises look like an unrelated line.
	var envelope struct {
		ID     json.RawMessage `json:"id"`
		Method json.RawMessage `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return turnStep{}, nil
	}
	var msg struct {
		ID     *int
		Method string
		Result json.RawMessage
		Error  *codexRPCError
		Params json.RawMessage
	}
	msg.Result, msg.Params = envelope.Result, envelope.Params
	if !jsonAbsent(envelope.Method) && json.Unmarshal(envelope.Method, &msg.Method) != nil {
		return turnStep{}, nil
	}
	if !jsonAbsent(envelope.ID) {
		var id int
		if json.Unmarshal(envelope.ID, &id) != nil {
			if msg.Method == "" {
				// The driver issues integer ids only, so this answers a
				// request it never made.
				return turnStep{}, nil
			}
		} else {
			msg.ID = &id
		}
	}
	if !jsonAbsent(envelope.Error) {
		// An error answer is an error whatever its details look like.
		msg.Error = &codexRPCError{Message: "malformed error object"}
		var details codexRPCError
		if json.Unmarshal(envelope.Error, &details) == nil {
			msg.Error = &details
		}
	}

	// JSON-RPC responses to our client requests.
	if msg.ID != nil && msg.Method == "" {
		id := *msg.ID
		if msg.Error != nil {
			if steer, ok := d.inFlightSteers[id]; ok {
				delete(d.inFlightSteers, id)
				// Steer raced turn completion; preserve original RPC order and
				// wait until all outstanding steers resolve before deciding
				// whether to restart a turn or publish idle.
				d.failedSteers = append(d.failedSteers, codexSteer{id: id, msgID: steer.msgID, parts: steer.parts})
				return d.followEndedTurn()
			}
			if !d.awaitingAnswer(id) {
				// A repeated or stray answer matches no request, whether it
				// reports a result or an error.
				return turnStep{}, nil
			}
			return turnStep{}, fmt.Errorf("codex app-server error (%d): %s", msg.Error.Code, msg.Error.Message)
		}
		// A success answer carries a result object. One that does not is
		// not an acknowledgement, so it must not consume the request.
		var resultObject map[string]json.RawMessage
		hasResult := !jsonAbsent(msg.Result) && json.Unmarshal(msg.Result, &resultObject) == nil
		if steer, ok := d.inFlightSteers[id]; ok {
			if !hasResult {
				return turnStep{}, fmt.Errorf("%w: turn/steer answer %d has no result object", errMalformedRPCResponse, id)
			}
			delete(d.inFlightSteers, id)
			d.releaseQueueBytes(steer.parts)
			return d.followEndedTurn()
		}
		// The handshake ids are retired once answered (zero is never
		// issued), so a repeated answer matches nothing and is ignored.
		if !d.awaitingAnswer(id) {
			return turnStep{}, nil
		}
		if id == d.initID {
			if !hasResult {
				return turnStep{}, fmt.Errorf("%w: initialize answer has no result object", errMalformedRPCResponse)
			}
			d.initID = 0
			if err := d.sendRPC(0, map[string]any{
				"jsonrpc": "2.0",
				"method":  "initialized",
				"params":  map[string]any{},
			}); err != nil {
				return turnStep{}, err
			}
			sandbox := "read-only"
			if d.nativeFeatures {
				// Container confinement (read-only rootfs, --network=none, Landlock, seccomp)
				// is the external sandbox boundary; avoid nested bwrap/unshare inside the box.
				sandbox = "danger-full-access"
			}
			d.threadStartID = d.allocID()
			return turnStep{}, d.sendRPC(0, map[string]any{
				"jsonrpc": "2.0",
				"id":      d.threadStartID,
				"method":  "thread/start",
				"params": map[string]any{
					"model":          d.model,
					"modelProvider":  "local",
					"ephemeral":      true,
					"approvalPolicy": "never",
					"sandbox":        sandbox,
					"cwd":            d.cwd,
				},
			})
		}
		if id == d.threadStartID {
			var res struct {
				Thread struct {
					ID string `json:"id"`
				} `json:"thread"`
			}
			if err := json.Unmarshal(msg.Result, &res); err != nil || res.Thread.ID == "" {
				return turnStep{}, fmt.Errorf("%w: thread/start answer has no thread id", errMalformedRPCResponse)
			}
			d.threadID = res.Thread.ID
			d.threadStartID = 0
			if len(d.pendingBeforeThread) == 0 {
				return turnStep{ready: true}, nil
			}
			first := d.pendingBeforeThread[0]
			rest := d.pendingBeforeThread[1:]
			d.pendingBeforeThread = nil
			d.releaseQueueBytes(first.parts)
			if err := d.startTurn(first.msgID, first.parts); err != nil {
				return turnStep{}, err
			}
			d.pendingSteers = append(d.pendingSteers, rest...)
			return turnStep{}, nil
		}
		// Check if this is the in-flight turn/start response carrying turn.id.
		if id == d.turnStartID {
			var turnRes struct {
				Turn struct {
					ID string `json:"id"`
				} `json:"turn"`
			}
			if err := json.Unmarshal(msg.Result, &turnRes); err != nil || turnRes.Turn.ID == "" {
				return turnStep{}, fmt.Errorf("%w: turn/start answer has no turn id", errMalformedRPCResponse)
			}
			d.turnStarting = false
			d.turnStartID = 0
			earlyStatus, completedEarly := d.earlyCompleted[turnRes.Turn.ID]
			d.earlyCompleted = nil
			if completedEarly {
				outcome, err := classifyCodexTurnStatus(earlyStatus)
				if err != nil {
					return turnStep{}, err
				}
				return d.endTurn(outcome)
			}
			d.activeTurnID = turnRes.Turn.ID
			if err := d.flushPendingSteers(); err != nil {
				return turnStep{}, err
			}
		}
		return turnStep{}, nil
	}

	// JSON-RPC notifications from Codex app-server.
	switch msg.Method {
	case "turn/started":
		var p struct {
			ThreadID string `json:"threadId"`
			Turn     struct {
				ID string `json:"id"`
			} `json:"turn"`
		}
		if json.Unmarshal(msg.Params, &p) != nil || p.Turn.ID == "" {
			return turnStep{}, nil
		}
		if d.threadID == "" || p.ThreadID != d.threadID {
			return turnStep{}, nil
		}
		// Only the correlated turn/start RPC response authoritatively binds
		// activeTurnID so a stale same-thread turn/started cannot capture the
		// active ID or suppress the actual start response.
		if d.activeTurnID == "" || p.Turn.ID != d.activeTurnID {
			return turnStep{}, nil
		}
		if err := d.flushPendingSteers(); err != nil {
			return turnStep{}, err
		}
	case "turn/completed":
		if d.threadID == "" {
			// No thread is open, so no turn of this session can have ended.
			return turnStep{}, nil
		}
		// A completion is unrelated when it names another thread or another
		// turn, or names none and so cannot be tied to this session's turn.
		// A field that is present must have its type.
		var p struct {
			ThreadID json.RawMessage `json:"threadId"`
			Turn     json.RawMessage `json:"turn"`
		}
		if json.Unmarshal(msg.Params, &p) != nil {
			return turnStep{}, fmt.Errorf("%w: codex turn/completed params are not an object", errMalformedCompletion)
		}
		if jsonAbsent(p.ThreadID) {
			return turnStep{}, nil
		}
		threadID, err := completionString("codex turn/completed threadId", p.ThreadID)
		if err != nil {
			return turnStep{}, err
		}
		if threadID != d.threadID {
			return turnStep{}, nil
		}
		var turn struct {
			ID     json.RawMessage `json:"id"`
			Status json.RawMessage `json:"status"`
		}
		if jsonAbsent(p.Turn) {
			return turnStep{}, nil
		}
		if json.Unmarshal(p.Turn, &turn) != nil {
			return turnStep{}, fmt.Errorf("%w: codex turn/completed turn is not an object", errMalformedCompletion)
		}
		if jsonAbsent(turn.ID) {
			return turnStep{}, nil
		}
		turnID, err := completionString("codex turn/completed turn.id", turn.ID)
		if err != nil {
			return turnStep{}, err
		}
		if turnID == "" {
			return turnStep{}, nil
		}
		if d.turnStarting && d.activeTurnID == "" {
			// The turn this completion belongs to is not known yet, so its
			// status is kept for the start response to classify.
			status, err := completionString("codex turn/completed turn.status", turn.Status)
			if err != nil {
				return turnStep{}, err
			}
			if d.earlyCompleted == nil {
				d.earlyCompleted = map[string]string{}
			}
			if _, exists := d.earlyCompleted[turnID]; !exists {
				kept := len(turnID) + len(status)
				for id, s := range d.earlyCompleted {
					kept += len(id) + len(s)
				}
				if len(d.earlyCompleted) >= max(d.limits.items, 64) || (d.limits.bytes > 0 && kept > d.limits.bytes) {
					return turnStep{}, errEarlyCompletionsFull
				}
				d.earlyCompleted[turnID] = status
			}
			return turnStep{}, nil
		}
		if d.activeTurnID == "" || turnID != d.activeTurnID {
			return turnStep{}, nil
		}
		status, err := completionString("codex turn/completed turn.status", turn.Status)
		if err != nil {
			return turnStep{}, err
		}
		outcome, err := classifyCodexTurnStatus(status)
		if err != nil {
			return turnStep{}, err
		}
		return d.endTurn(outcome)
	}
	return turnStep{}, nil
}

// awaitingAnswer reports whether id is a handshake or turn/start request the
// app-server has not answered. Steers are tracked in inFlightSteers.
func (d *codexSessionDriver) awaitingAnswer(id int) bool {
	return id != 0 && (id == d.initID || id == d.threadStartID || (d.turnStarting && id == d.turnStartID))
}

// unseenMsgID is the earliest host message that is queued, unanswered or
// rejected, or zero. The turn that ended last is not known to have had it.
func (d *codexSessionDriver) unseenMsgID() int {
	first := 0
	note := func(msgID int) {
		if msgID > 0 && (first == 0 || msgID < first) {
			first = msgID
		}
	}
	for _, steer := range d.inFlightSteers {
		note(steer.msgID)
	}
	for _, steer := range d.failedSteers {
		note(steer.msgID)
	}
	for _, steer := range d.pendingSteers {
		note(steer.msgID)
	}
	return first
}

// startNextQueued starts a turn with the oldest rejected steer or, if there is
// none, the oldest queued one. It reports false when there is neither.
func (d *codexSessionDriver) startNextQueued() (bool, error) {
	var next codexMessage
	switch {
	case len(d.failedSteers) > 0:
		slices.SortFunc(d.failedSteers, func(a, b codexSteer) int {
			return cmp.Compare(a.id, b.id)
		})
		next = codexMessage{msgID: d.failedSteers[0].msgID, parts: d.failedSteers[0].parts}
		d.failedSteers[0] = codexSteer{}
		if d.failedSteers = d.failedSteers[1:]; len(d.failedSteers) == 0 {
			d.failedSteers = nil
		}
	case len(d.pendingSteers) > 0:
		next = d.pendingSteers[0]
		d.pendingSteers[0] = codexMessage{}
		if d.pendingSteers = d.pendingSteers[1:]; len(d.pendingSteers) == 0 {
			d.pendingSteers = nil
		}
	default:
		return false, nil
	}
	d.releaseQueueBytes(next.parts)
	return true, d.startTurn(next.msgID, next.parts)
}

// followEndedTurn decides what follows a turn that ended: once every steer
// sent to it is answered, a turn with a steer it did not take, or a boundary.
func (d *codexSessionDriver) followEndedTurn() (turnStep, error) {
	if !d.deferredTurnComplete {
		return turnStep{}, nil
	}
	unseen := d.unseenMsgID()
	if len(d.inFlightSteers) > 0 {
		return turnStep{follows: notKnownYet, nextMsgID: unseen}, nil
	}
	d.deferredTurnComplete = false
	started, err := d.startNextQueued()
	if err != nil {
		// The session ends for this. The ended turn did not have the message.
		return turnStep{follows: notKnownYet, nextMsgID: unseen}, err
	}
	if started {
		return turnStep{follows: followedByTurn, nextMsgID: unseen}, nil
	}
	return turnStep{follows: followedByBoundary}, nil
}

// endTurn records that the CLI confirmed the end of the active turn.
func (d *codexSessionDriver) endTurn(outcome tether.TurnStatus) (turnStep, error) {
	d.activeTurnID = ""
	d.turnStarting = false
	d.turnStartID = 0
	d.earlyCompleted = nil
	d.deferredTurnComplete = true
	step, err := d.followEndedTurn()
	step.outcome = outcome
	return step, err
}

func (d *codexSessionDriver) flushPendingSteers() error {
	for len(d.pendingSteers) > 0 && d.activeTurnID != "" {
		next := d.pendingSteers[0]
		d.pendingSteers[0] = codexMessage{}
		d.pendingSteers = d.pendingSteers[1:]
		if len(d.pendingSteers) == 0 {
			d.pendingSteers = nil
		}
		if err := d.steerTurn(next.msgID, next.parts, true); err != nil {
			return err
		}
	}
	return nil
}
