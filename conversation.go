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

type AttemptError struct {
	Cause    error
	Callback error
	NotSent  bool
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
	Instructions string       `json:"instructions"`
	Parts        []string     `json:"parts"`
	Model        string       `json:"model"`
	MaxTokens    int          `json:"max_tokens"`
	MaxTurns     int          `json:"max_turns"`
	Tools        []Definition `json:"tools"`
}

type Call struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type Usage struct{ Input, Output *int }
type Answer struct {
	Text  string
	Call  *Call
	Usage Usage
}

type ToolResult struct {
	Text string
	Stop bool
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

var toolPattern = regexp.MustCompile("^[A-Za-z0-9_-]+$")

func (in Input) Validate() error {
	if in.MaxTurns < 1 || in.MaxTurns > MaxTurns || in.MaxTokens < 1 || len(in.Parts) == 0 || strings.TrimSpace(in.Model) == "" || !utf8.ValidString(in.Instructions) || !utf8.ValidString(in.Model) {
		return ErrInput
	}
	for i, part := range in.Parts {
		if !utf8.ValidString(part) {
			return fmt.Errorf("part %d: %w", i, ErrUnicode)
		}
	}
	seen := make(map[string]bool, len(in.Tools))
	for i, d := range in.Tools {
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
		if err := object(d.Schema); err != nil {
			return fmt.Errorf("definition %d: %w: %w", i, ErrToolSchema, err)
		}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("encode attempt: %w", err)
	}
	if len(b) > MaxFrame {
		return ErrSize
	}
	return nil
}

func object(raw json.RawMessage) error {
	var v map[string]json.RawMessage
	if err := StrictDecode(raw, &v); err != nil {
		return err
	}
	if v == nil {
		return ErrInput
	}
	return nil
}

func (a Answer) clone() Answer {
	if a.Call != nil {
		call := *a.Call
		call.Arguments = bytes.Clone(call.Arguments)
		a.Call = &call
	}
	if a.Usage.Input != nil {
		n := *a.Usage.Input
		a.Usage.Input = &n
	}
	if a.Usage.Output != nil {
		n := *a.Usage.Output
		a.Usage.Output = &n
	}
	return a
}

func (c Conversation) clone() Conversation {
	c.Input.Parts = slices.Clone(c.Input.Parts)
	c.Input.Tools = slices.Clone(c.Input.Tools)
	for i, d := range c.Input.Tools {
		c.Input.Tools[i].Schema = bytes.Clone(d.Schema)
	}
	c.History = slices.Clone(c.History)
	for i, v := range c.History {
		c.History[i].Answer = v.Answer.clone()
	}
	return c
}

type exchangeLoop struct {
	conversation Conversation
	model        Model
	tool         Tool
	codec        Codec
	pending      *Answer
	final        *Answer
	turns        int
	stopped      bool
	failed       bool
}

func newLoop(in Input, model Model, tool Tool, codec Codec) (*exchangeLoop, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	if model == nil || codec == nil || (len(in.Tools) > 0 && tool == nil) {
		return nil, ErrConfig
	}
	return &exchangeLoop{conversation: Conversation{Input: in}.clone(), model: model, tool: tool, codec: codec}, nil
}

func callbackFault(kind error, fault CallbackError) error {
	if fault.Independent != nil {
		return &AttemptError{Cause: kind, Callback: fault.Independent, NotSent: fault.NotSent}
	}
	if fault.Interrupted {
		return &AttemptError{Cause: ErrTeardown, NotSent: fault.NotSent}
	}
	if fault.NotSent {
		return &AttemptError{Cause: ErrCallback, NotSent: true}
	}
	return nil
}

// infer never builds a provider request from runner-supplied data.
func (l *exchangeLoop) infer(ctx context.Context, route, query string, raw json.RawMessage) (encoded json.RawMessage, failure error) {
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
	if l.turns >= l.conversation.Input.MaxTurns {
		return nil, ErrLimit
	}
	if !utf8.ValidString(route) || !utf8.ValidString(query) {
		return nil, ErrUnicode
	}
	if err := object(raw); err != nil {
		return nil, fmt.Errorf("validate inference: %w: %w", ErrRequest, err)
	}
	if err := l.codec.Verify(route, query, raw, l.conversation.clone()); err != nil {
		return nil, fmt.Errorf("verify turn %d: %w: %w", l.turns+1, ErrRequest, err)
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	l.turns++
	response, fault := l.model(ctx, l.conversation.clone())
	if err := callbackFault(ErrProvider, fault); err != nil {
		return nil, err
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	a := response.clone()
	if !utf8.ValidString(a.Text) || a.Usage.Input != nil && *a.Usage.Input < 0 || a.Usage.Output != nil && *a.Usage.Output < 0 {
		return nil, ErrResponse
	}
	if call := a.Call; call != nil {
		if call.ID == "" || !utf8.ValidString(call.ID) || !slices.ContainsFunc(l.conversation.Input.Tools, func(t Definition) bool { return t.Name == call.Name }) {
			return nil, ErrResponse
		}
		if slices.ContainsFunc(l.conversation.History, func(e Exchange) bool { return e.Answer.Call.ID == call.ID }) {
			return nil, ErrResponse
		}
		if err := object(call.Arguments); err != nil {
			return nil, fmt.Errorf("model tool arguments: %w: %w", ErrResponse, err)
		}
	} else if a.Text == "" {
		return nil, ErrResponse
	}
	wire, err := l.codec.Encode(a.clone())
	if err != nil {
		return nil, fmt.Errorf("encode model turn %d: %w: %w", l.turns, ErrResponse, err)
	}
	if len(wire) > MaxFrame {
		return nil, ErrSize
	}
	var v any
	if err := StrictDecode(wire, &v); err != nil {
		return nil, fmt.Errorf("validate response: %w: %w", ErrResponse, err)
	}
	if _, err := encodeFrame(Response{Kind: "reply", ID: 2*l.turns - 1, Body: wire, Final: a.Call == nil}); err != nil {
		return nil, err
	}
	if a.Call == nil {
		l.final = &a
	} else {
		l.pending = &a
	}
	return wire, nil
}

func (l *exchangeLoop) invoke(ctx context.Context, name string, arguments json.RawMessage) (out ToolResult, failure error) {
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
	if name != call.Name || !Equivalent(arguments, call.Arguments) {
		return ToolResult{}, ErrTool
	}
	if err := context.Cause(ctx); err != nil {
		return ToolResult{}, err
	}
	result, fault := l.tool(ctx, *l.pending.clone().Call)
	if err := callbackFault(ErrTool, fault); err != nil {
		return ToolResult{}, err
	}
	if err := context.Cause(ctx); err != nil {
		return ToolResult{}, err
	}
	if len(result.Text) > MaxFrame {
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
		if _, err = encodeFrame(Response{Kind: "reply", ID: 2 * l.turns, Body: body}); err != nil {
			return ToolResult{}, err
		}
		// Reserve the longest accepted RPC id and the relay's fixed result envelope.
		if len(body)+256 > MaxFrame {
			return ToolResult{}, ErrSize
		}
	}
	l.conversation.History = append(l.conversation.History, Exchange{*l.pending, result})
	l.pending = nil
	l.stopped = result.Stop
	return result, nil
}
