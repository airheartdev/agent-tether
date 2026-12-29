package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	ErrCLIExit       = errors.New("agent exited before completion")
	ErrAuxiliary     = errors.New("unexpected auxiliary request")
	ErrListener      = errors.New("request refused by loopback listener")
	ErrProvider      = errors.New("model callback failed")
	ErrTeardown      = errors.New("attempt is shutting down")
	ErrConcurrent    = errors.New("concurrent runner requests")
	ErrTransport     = errors.New("runner channel interrupted")
	ErrStart         = errors.New("runner and host protocol or policy mismatch")
	ErrCallback      = errors.New("inconsistent callback result")
	ErrDuplicateTool = errors.New("tool is registered more than once")
	ErrToolName      = errors.New("tool name is not provider-safe")
	ErrToolSchema    = errors.New("tool input schema must be a JSON object")
)

type CallbackError struct {
	Independent error
	Interrupted bool
	NotSent     bool
}

// AttemptError is a run's failure with what its callbacks reported beside it.
// Read it, for example through errors.As, and do not change it: one value can
// be part of several results.
type AttemptError struct {
	Cause    error
	Callback error
	NotSent  bool
	// joined reports that Callback also holds, or only holds, failures of
	// callbacks that did not end the run. ending is then the part that did.
	joined bool
	ending error
}

// endingCallback returns the callback failure that ended the run, if one did.
func (e *AttemptError) endingCallback() error {
	if e.joined {
		return e.ending
	}
	return e.Callback
}

func (e *AttemptError) Error() string {
	return fmt.Sprintf("attempt failed: %v", errors.Join(e.Cause, e.Callback))
}
func (e *AttemptError) Unwrap() []error {
	if e.Callback == nil {
		return []error{e.Cause}
	}
	return []error{e.Cause, e.Callback}
}

type Definition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
}

type Input struct {
	Instructions string          `json:"instructions"`
	Parts        []string        `json:"parts"`
	Seed         []SeedMessage   `json:"seed,omitempty"`
	Attachments  []Attachment    `json:"attachments,omitempty"`
	Model        string          `json:"model"`
	MaxTokens    int             `json:"max_tokens"`
	MaxTurns     int             `json:"max_turns"`
	Tools        []Definition    `json:"tools"`
	Thinking     *ThinkingConfig `json:"thinking,omitempty"`
}

type Call struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type Answer struct {
	Model    string          `json:"model,omitempty"`
	Thinking []ThinkingBlock `json:"thinking,omitempty"`
	Text     string
	Call     *Call
	Usage    Usage
}

type ToolResult struct {
	Text       string
	Stop       bool
	IsError    bool            `json:"IsError,omitempty"`    // omitted when unset: a plain result keeps its two-field JSON shape
	Structured json.RawMessage `json:"Structured,omitempty"` // omitted when unset, for the same reason
}

type Exchange struct {
	Answer Answer
	Result ToolResult
}

type Conversation struct {
	Input   Input
	History []Exchange
}

type Model func(context.Context, Conversation) (Answer, CallbackError)
type Tool func(context.Context, Call) (ToolResult, CallbackError)

// Codec implementations are trusted adapters. They cannot supply provider input.
type Codec interface {
	Verify(route, query string, body json.RawMessage, expected Conversation) error
	Encode(Answer) (json.RawMessage, error)
	ToolName(canonical string) string
}

// limitedCodec is the optional Codec method that verifies under the attempt's
// frame limit instead of the codec's own default.
type limitedCodec interface {
	VerifyWithLimit(route, query string, body json.RawMessage, expected Conversation, maxFrame int) error
}

var toolPattern = regexp.MustCompile("^[A-Za-z0-9_-]+$")

// Validate checks a host Input before launch, requiring every Attachment to
// carry verified host-owned bytes matching its Size and SHA256.
func (in Input) Validate() error {
	return in.validate(Limits{}, true)
}

// ValidateWithLimit validates attempt input under a configured frame bound.
func (in Input) ValidateWithLimit(maxFrame int) error {
	return in.ValidateWithLimits(Limits{MaxFrame: maxFrame})
}

// ValidateWithLimits validates attempt input under resolved attempt limits (D2).
// By default Input.MaxTurns is bounded by MaxTurns (32) and Input.MaxTokens by
// DefaultMaxOutputTokens (65536); configured Limits.MaxModelCalls and
// Limits.MaxOutputTokens may adjust those bounds up to HardMaxModelCalls (10000)
// and HardMaxOutputTokens (262144). Every Attachment must carry verified
// host-owned bytes.
func (in Input) ValidateWithLimits(limits Limits) error {
	return in.validate(limits, true)
}

// ValidateReference checks an Input decoded from a wire Start frame inside the
// sandbox, allowing reference-only Attachments whose raw bytes remain on the host.
func (in Input) ValidateReference() error {
	return in.validate(Limits{}, false)
}

// ValidateReferenceWithLimits is ValidateReference under resolved attempt limits.
func (in Input) ValidateReferenceWithLimits(limits Limits) error {
	return in.validate(limits, false)
}

func (in Input) validate(limits Limits, requireAttachmentBytes bool) error {
	resolved, err := limits.Resolve(false)
	if err != nil {
		return err
	}
	if in.MaxTurns < 1 || in.MaxTurns > resolved.MaxModelCalls || in.MaxTokens < 1 || in.MaxTokens > resolved.MaxOutputTokens || (len(in.Parts) == 0 && len(in.Seed) == 0) || strings.TrimSpace(in.Model) == "" || !launchText(in.Instructions) || !launchText(in.Model) {
		return ErrInput
	}
	if len(in.Seed) > 0 {
		if err := ValidateSeedWithLimit(in.Seed, resolved.MaxFrame); err != nil {
			return err
		}
	}
	if err := in.Thinking.validate(in.MaxTokens); err != nil {
		return err
	}
	for i, part := range in.Parts {
		if !utf8.ValidString(part) {
			return fmt.Errorf("part %d: %w", i, ErrUnicode)
		}
	}
	if err := validateAttachments(in.Attachments, requireAttachmentBytes); err != nil {
		return err
	}
	if err := validateDefinitions(in.Tools, resolved.MaxFrame); err != nil {
		return err
	}
	b, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("encode attempt: %w", err)
	}
	if len(b) > resolved.MaxFrame {
		return ErrSize
	}
	return nil
}

func objectWithLimit(raw json.RawMessage, maxFrame int) error {
	if maxFrame == 0 {
		maxFrame = MaxFrame
	}
	var v map[string]json.RawMessage
	if err := StrictDecodeWithLimit(raw, &v, maxFrame); err != nil {
		return err
	}
	if v == nil {
		return ErrInput
	}
	return nil
}

func (a Answer) clone() Answer {
	a.Thinking = slices.Clone(a.Thinking)
	if a.Call != nil {
		call := *a.Call
		call.Arguments = bytes.Clone(call.Arguments)
		a.Call = &call
	}
	a.Usage = a.Usage.clone()
	return a
}

func (c Conversation) clone() Conversation {
	c.Input.Parts = slices.Clone(c.Input.Parts)
	c.Input.Seed = cloneSeed(c.Input.Seed)
	c.Input.Attachments = cloneAttachments(c.Input.Attachments)
	c.Input.Tools = slices.Clone(c.Input.Tools)
	c.Input.Thinking = c.Input.Thinking.clone()
	for i, d := range c.Input.Tools {
		c.Input.Tools[i].Schema = bytes.Clone(d.Schema)
	}
	c.History = slices.Clone(c.History)
	for i, v := range c.History {
		c.History[i].Answer = v.Answer.clone()
		c.History[i].Result.Structured = bytes.Clone(v.Result.Structured)
	}
	return c
}

type exchangeLoop struct {
	conversation    Conversation
	model           Model
	tool            Tool
	codec           Codec
	maxFrame        int
	maxModelCalls   int
	maxOutputTokens int
	pending         *Answer
	final           *Answer
	turns           int
	toolCalls       int
	usageTotals     UsageTotals
	callUsage       []CallUsage
	stopped         bool
	failed          bool
	// eventID is the id of the runner request being answered, set by the
	// dispatcher. Zero means the loop is driven without frames, and the id
	// is then the one a plain attempt's request order implies.
	eventID int
}

// requestID is the id of the request being answered: the dispatched event's
// id, or implied when the loop runs without frames. Local code-tool events
// take ids too, so the turn count alone does not give it.
func (l *exchangeLoop) requestID(implied int) int {
	if l.eventID > 0 {
		return l.eventID
	}
	return implied
}

func newLoopWithLimits(in Input, model Model, tool Tool, codec Codec, limits Limits) (*exchangeLoop, error) {
	return newLoopWithLocal(in, model, tool, codec, limits, nil)
}

// newLoopWithLocal builds an exchange loop whose approved sandbox-local tools
// (code mode) run without a host Tool callback.
func newLoopWithLocal(in Input, model Model, tool Tool, codec Codec, limits Limits, localTools map[string]bool) (*exchangeLoop, error) {
	resolved, err := limits.Resolve(false)
	if err != nil {
		return nil, err
	}
	if err := in.ValidateWithLimits(resolved); err != nil {
		return nil, err
	}
	needsHostTool := false
	for _, d := range in.Tools {
		if !localTools[d.Name] {
			needsHostTool = true
			break
		}
	}
	if model == nil || isNilCodec(codec) || (needsHostTool && tool == nil) {
		return nil, ErrConfig
	}
	codec = boundCodec(codec, resolved.MaxFrame)
	if scoped, ok := codec.(attemptCodec); ok {
		codec = scoped.forAttempt(in.Model)
	}
	return &exchangeLoop{
		conversation:    Conversation{Input: in}.clone(),
		model:           model,
		tool:            tool,
		codec:           codec,
		maxFrame:        resolved.MaxFrame,
		maxModelCalls:   resolved.MaxModelCalls,
		maxOutputTokens: resolved.MaxOutputTokens,
	}, nil
}

// validateDefinitions is the one rule for host tool definitions in both modes:
// a well-formed, unique name, a UTF-8 description and an object schema within
// the frame limit.
func validateDefinitions(tools []Definition, maxFrame int) error {
	seen := make(map[string]bool, len(tools))
	for i, d := range tools {
		if !toolPattern.MatchString(d.Name) {
			return fmt.Errorf("definition %d: %w", i, ErrToolName)
		}
		if seen[d.Name] {
			return fmt.Errorf("definition %d: %w", i, ErrDuplicateTool)
		}
		seen[d.Name] = true
		if !utf8.ValidString(d.Description) {
			return fmt.Errorf("definition %d: %w", i, ErrUnicode)
		}
		if err := objectWithLimit(d.Schema, maxFrame); err != nil {
			return fmt.Errorf("definition %d: %w: %w", i, ErrToolSchema, err)
		}
	}
	return nil
}

// callbackFault turns a callback's fault into the attempt error. NotSent is the
// model-send guarantee behind ClassifyError: only a model callback can assert
// it. A tool callback that reports NotSent still fails the attempt, but cannot
// mark an already sent model request as safe to retry.
func callbackFault(kind error, fault CallbackError) error {
	notSent := fault.NotSent && kind == ErrProvider
	if fault.Independent != nil {
		return &AttemptError{Cause: kind, Callback: fault.Independent, NotSent: notSent}
	}
	if fault.Interrupted {
		return &AttemptError{Cause: ErrTeardown, NotSent: notSent}
	}
	if fault.NotSent {
		return &AttemptError{Cause: ErrCallback, NotSent: notSent}
	}
	return nil
}

func prepareDispatchContext(hostCtx context.Context, onDispatch func(context.Context) (context.Context, error)) (context.Context, error) {
	if err := context.Cause(hostCtx); err != nil {
		return nil, err
	}
	callCtx := hostCtx
	if onDispatch != nil {
		hookCtx, hookErr := onDispatch(hostCtx)
		if err := context.Cause(hostCtx); err != nil {
			return nil, err
		}
		if hookCtx != nil {
			if err := context.Cause(hookCtx); err != nil {
				return nil, err
			}
			callCtx = hookCtx
		}
		if hookErr != nil {
			return nil, hookErr
		}
	}
	return callCtx, nil
}

func checkDispatchOutcome(kind error, fault CallbackError, hostCtx, callCtx context.Context) error {
	if err := callbackFault(kind, fault); err != nil {
		return err
	}
	if err := context.Cause(hostCtx); err != nil {
		return err
	}
	if err := context.Cause(callCtx); err != nil {
		return err
	}
	return nil
}

// inferWithHook never builds a provider request from runner-supplied data.
func (l *exchangeLoop) inferWithHook(ctx context.Context, route, query string, raw json.RawMessage, onDispatch func(context.Context) (context.Context, error)) (encoded json.RawMessage, failure error) {
	if l.failed {
		return nil, ErrFrame
	}
	defer func() {
		if failure != nil {
			l.failed = true
		}
	}()
	if l.pending != nil || l.final != nil || l.stopped {
		return nil, ErrFrame
	}
	if l.turns >= l.conversation.Input.MaxTurns || (l.maxModelCalls > 0 && l.turns >= l.maxModelCalls) {
		return nil, ErrLimit
	}
	if l.maxOutputTokens > 0 && l.conversation.Input.MaxTokens > l.maxOutputTokens {
		return nil, ErrInput
	}
	if !utf8.ValidString(route) || !utf8.ValidString(query) {
		return nil, ErrUnicode
	}
	if err := objectWithLimit(raw, l.maxFrame); err != nil {
		return nil, fmt.Errorf("validate inference: %w: %w", ErrRequest, err)
	}
	// A codec that takes the frame limit per call is given the attempt's
	// limit; the built-in codec carries it already (boundCodec).
	var verifyErr error
	if lc, ok := l.codec.(limitedCodec); ok {
		verifyErr = lc.VerifyWithLimit(route, query, raw, l.conversation.clone(), l.maxFrame)
	} else {
		verifyErr = l.codec.Verify(route, query, raw, l.conversation.clone())
	}
	if verifyErr != nil {
		return nil, fmt.Errorf("verify turn %d: %w: %w", l.turns+1, ErrRequest, verifyErr)
	}
	hostCtx := ctx
	if err := context.Cause(hostCtx); err != nil {
		return nil, err
	}
	conv := l.conversation.clone()
	callCtx, err := prepareDispatchContext(hostCtx, onDispatch)
	if err != nil {
		return nil, err
	}
	l.turns++
	response, fault := l.model(callCtx, conv)
	if !fault.NotSent && response.Usage.Validate() == nil && !response.Usage.isEmpty() {
		l.usageTotals.Add(response.Usage)
		l.callUsage = append(l.callUsage, CallUsage{RequestID: l.requestID(2*l.turns - 1), Usage: response.Usage.recorded()})
	}
	if err := checkDispatchOutcome(ErrProvider, fault, hostCtx, callCtx); err != nil {
		return nil, err
	}
	a := response.clone()
	if !utf8.ValidString(a.Text) || !utf8.ValidString(a.Model) || a.Usage.Validate() != nil {
		return nil, ErrResponse
	}
	if len(a.Thinking) > 0 {
		if !l.conversation.Input.thinkingEnabled() {
			return nil, ErrResponse
		}
		for _, tb := range a.Thinking {
			if err := tb.validate(); err != nil {
				return nil, err
			}
		}
	}
	if call := a.Call; call != nil {
		if call.ID == "" || !utf8.ValidString(call.ID) || !slices.ContainsFunc(l.conversation.Input.Tools, func(t Definition) bool { return t.Name == call.Name }) {
			return nil, ErrResponse
		}
		if slices.ContainsFunc(l.conversation.History, func(e Exchange) bool { return e.Answer.Call != nil && e.Answer.Call.ID == call.ID }) || hasSeedCallID(l.conversation.Input.Seed, call.ID) {
			return nil, ErrResponse
		}
		if err := objectWithLimit(call.Arguments, l.maxFrame); err != nil {
			return nil, fmt.Errorf("model tool arguments: %w: %w", ErrResponse, err)
		}
	} else if a.Text == "" {
		return nil, ErrResponse
	}
	enc := a.clone()
	enc.Model = l.conversation.Input.Model
	wire, err := l.codec.Encode(enc)
	if err != nil {
		return nil, fmt.Errorf("encode model turn %d: %w: %w", l.turns, ErrResponse, err)
	}
	if len(wire) > l.maxFrame {
		return nil, ErrSize
	}
	var body *string
	if err := StrictDecodeWithLimit(wire, &body, l.maxFrame); err != nil {
		return nil, fmt.Errorf("validate response: %w: %w", ErrResponse, err)
	}
	if body == nil {
		return nil, fmt.Errorf("validate response: %w", ErrResponse)
	}
	rawFrame, err := encodeFrameWithLimit(Response{Kind: "reply", ID: l.requestID(2*l.turns - 1), Body: wire, Final: a.Call == nil}, l.maxFrame)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeResponseWithLimit(rawFrame, l.maxFrame); err != nil {
		return nil, fmt.Errorf("validate response: %w: %w", ErrResponse, err)
	}
	if a.Call == nil {
		l.final = &a
	} else {
		l.pending = &a
	}
	return wire, nil
}

func (l *exchangeLoop) invokeWithHook(ctx context.Context, name string, arguments json.RawMessage, onDispatch func(context.Context) (context.Context, error)) (out ToolResult, failure error) {
	if l.failed {
		return ToolResult{}, ErrFrame
	}
	defer func() {
		if failure != nil {
			l.failed = true
		}
	}()
	if l.pending == nil {
		return ToolResult{}, ErrTool
	}
	call := l.pending.Call
	if name != call.Name || !EquivalentWithLimit(arguments, call.Arguments, l.maxFrame) {
		return ToolResult{}, ErrTool
	}
	hostCtx := ctx
	if err := context.Cause(hostCtx); err != nil {
		return ToolResult{}, err
	}
	callCopy := *l.pending.clone().Call
	callCtx, err := prepareDispatchContext(hostCtx, onDispatch)
	if err != nil {
		return ToolResult{}, err
	}
	l.toolCalls++
	result, fault := l.tool(callCtx, callCopy)
	if err := checkDispatchOutcome(ErrTool, fault, hostCtx, callCtx); err != nil {
		return ToolResult{}, err
	}
	if len(result.Text) > l.maxFrame {
		return ToolResult{}, ErrSize
	}
	if !utf8.ValidString(result.Text) {
		return ToolResult{}, ErrOutput
	}
	if !result.Stop {
		body, err := json.Marshal(result.Text)
		if err != nil {
			return ToolResult{}, fmt.Errorf("encode tool output: %w", err)
		}
		if _, err = encodeFrameWithLimit(Response{Kind: "reply", ID: l.requestID(2 * l.turns), Body: body, IsError: result.IsError}, l.maxFrame); err != nil {
			return ToolResult{}, err
		}
		// Reserve the longest accepted RPC id and the relay's fixed result envelope.
		if len(body)+256 > l.maxFrame {
			return ToolResult{}, ErrSize
		}
	}
	result, err = l.commitExchange(result)
	if err != nil {
		return ToolResult{}, err
	}
	l.stopped = result.Stop
	return result, nil
}

// commitExchange is the only place a tool result enters history. It answers
// the pending call with result and returns the result as history holds it.
//
// History owns what it holds: the structured part is copied, so a callback
// that reuses its buffer cannot rewrite a completed exchange, and a
// structured part that is not JSON is refused as bad tool output, because
// every later model callback would be shown it.
func (l *exchangeLoop) commitExchange(result ToolResult) (ToolResult, error) {
	if len(result.Structured) > 0 {
		var decoded any
		if err := StrictDecodeWithLimit(result.Structured, &decoded, HardMaxFrame); err != nil {
			return ToolResult{}, fmt.Errorf("commit tool result: structured part is not valid JSON: %w: %w", ErrOutput, err)
		}
	}
	result.Structured = bytes.Clone(result.Structured)
	l.conversation.History = append(l.conversation.History, Exchange{*l.pending, result})
	l.pending = nil
	return result, nil
}

func (l *exchangeLoop) beginLocal(name string, arguments json.RawMessage) (Call, error) {
	if l.failed {
		return Call{}, ErrFrame
	}
	if l.pending == nil {
		l.failed = true
		return Call{}, ErrTool
	}
	call := l.pending.Call
	if name != call.Name || !EquivalentWithLimit(arguments, call.Arguments, l.maxFrame) {
		l.failed = true
		return Call{}, ErrTool
	}
	return *l.pending.clone().Call, nil
}

func (l *exchangeLoop) completeLocal(eventID int, result ToolResult) (json.RawMessage, error) {
	if l.failed || l.pending == nil {
		l.failed = true
		return nil, ErrFrame
	}
	if len(result.Text) > l.maxFrame {
		l.failed = true
		return nil, ErrSize
	}
	if !utf8.ValidString(result.Text) {
		l.failed = true
		return nil, ErrOutput
	}
	body, err := json.Marshal(result.Text)
	if err != nil {
		l.failed = true
		return nil, fmt.Errorf("encode tool output: %w", err)
	}
	if _, err = encodeFrameWithLimit(Response{Kind: "reply", ID: eventID, Body: body, IsError: result.IsError}, l.maxFrame); err != nil {
		l.failed = true
		return nil, err
	}
	if len(body)+256 > l.maxFrame {
		l.failed = true
		return nil, ErrSize
	}
	if _, err = l.commitExchange(result); err != nil {
		l.failed = true
		return nil, err
	}
	return body, nil
}
