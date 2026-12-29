package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
)

// SyntheticScenario defines the scripted two-turn tool exchange shared by
// offline fixture recording and profile conformance suites.
type SyntheticScenario struct {
	Input         Input
	ExpectedCall  Call
	ToolOutput    string
	FinalText     string
	FirstThinking []ThinkingBlock
}

// NewSyntheticScenario constructs the canonical two-turn scripted conversation
// for model. When thinking is non-nil, Input.Thinking is cloned from it and
// blocks are attached to the first model turn.
func NewSyntheticScenario(model string, thinking *ThinkingConfig, blocks []ThinkingBlock) SyntheticScenario {
	return SyntheticScenario{
		Input: Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        model,
			MaxTokens:    8192,
			MaxTurns:     2,
			Thinking:     thinking.clone(),
			Tools: []Definition{{
				Name:        "lookup",
				Description: "Look up a value.",
				Schema:      json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
			}},
		},
		ExpectedCall: Call{
			ID:        "call_1",
			Name:      "lookup",
			Arguments: json.RawMessage(`{"query":"test"}`),
		},
		ToolOutput:    "synthetic-result",
		FinalText:     "done",
		FirstThinking: slices.Clone(blocks),
	}
}

// ModelCallback returns the scripted Host.Model callback for the scenario.
// When onTurn is non-nil, it is invoked with each observed Conversation.
func (s SyntheticScenario) ModelCallback(onTurn func(Conversation)) func(context.Context, Conversation) (Answer, CallbackError) {
	return func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if onTurn != nil {
			onTurn(c)
		}
		if len(c.History) == 0 {
			call := Call{
				ID:        s.ExpectedCall.ID,
				Name:      s.ExpectedCall.Name,
				Arguments: bytes.Clone(s.ExpectedCall.Arguments),
			}
			return Answer{
				Thinking: slices.Clone(s.FirstThinking),
				Call:     &call,
			}, CallbackError{}
		}
		return Answer{Text: s.FinalText}, CallbackError{}
	}
}

// ToolCallback returns the scripted Host.Tool callback for the scenario.
// When onCall is non-nil, it is invoked with each observed Call.
func (s SyntheticScenario) ToolCallback(onCall func(Call)) func(context.Context, Call) (ToolResult, CallbackError) {
	return func(_ context.Context, k Call) (ToolResult, CallbackError) {
		if onCall != nil {
			onCall(k)
		}
		return ToolResult{Text: s.ToolOutput}, CallbackError{}
	}
}
