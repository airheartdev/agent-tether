package agenttether

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrSeed reports a malformed, inconsistent, or truncated structured
// conversation seed (B1). It wraps ErrInput so callers checking ErrInput
// match it as well.
var ErrSeed = fmt.Errorf("%w: invalid conversation seed", ErrInput)

// SeedRole identifies the speaker of one structured conversation seed entry.
type SeedRole string

const (
	SeedRoleUser      SeedRole = "user"
	SeedRoleAssistant SeedRole = "assistant"
	SeedRoleTool      SeedRole = "tool"
)

// SeedToolCall describes one prior model tool call recorded in a conversation seed.
// Seeded tool calls are historical context only and are never executed again.
type SeedToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// SeedToolResult describes one prior tool result paired with a SeedToolCall.
type SeedToolResult struct {
	CallID  string          `json:"call_id"`
	Text    string          `json:"text,omitempty"`
	Content json.RawMessage `json:"content,omitempty"`
	IsError bool            `json:"is_error,omitempty"`
}

// SeedMessage is one ordered entry in a structured prior conversation (B1).
// Forking a conversation is cutting the slice at any valid message boundary N.
type SeedMessage struct {
	Role        SeedRole         `json:"role"`
	Text        string           `json:"text,omitempty"`
	Parts       []string         `json:"parts,omitempty"`
	ToolCalls   []SeedToolCall   `json:"tool_calls,omitempty"`
	ToolResults []SeedToolResult `json:"tool_results,omitempty"`
}

// ValidateSeed validates a structured conversation seed under DefaultMaxFrame.
func ValidateSeed(seed []SeedMessage) error {
	return ValidateSeedWithLimit(seed, DefaultMaxFrame)
}

// ValidateSeedWithLimit validates a structured conversation seed under maxFrame.
// Malformed entries, duplicate tool call IDs, mismatched tool results, or
// truncated seeds ending with unresolved tool calls are refused with ErrSeed.
func ValidateSeedWithLimit(seed []SeedMessage, maxFrame int) error {
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	seenCallIDs := make(map[string]struct{})
	var unresolved map[string]struct{}

	for i, msg := range seed {
		switch msg.Role {
		case SeedRoleUser:
			if len(unresolved) > 0 {
				return fmt.Errorf("seed[%d]: unresolved tool calls before user message: %w", i, ErrSeed)
			}
			if len(msg.ToolCalls) > 0 || len(msg.ToolResults) > 0 {
				return fmt.Errorf("seed[%d]: user message cannot carry tool calls or results: %w", i, ErrSeed)
			}
			if msg.Text != "" && len(msg.Parts) > 0 {
				return fmt.Errorf("seed[%d]: user message cannot combine text and parts: %w", i, ErrSeed)
			}
			if msg.Text == "" && len(msg.Parts) == 0 {
				return fmt.Errorf("seed[%d]: empty user message: %w", i, ErrSeed)
			}
			if !utf8.ValidString(msg.Text) {
				return fmt.Errorf("seed[%d]: invalid utf-8 text: %w", i, ErrSeed)
			}
			for j, part := range msg.Parts {
				if !utf8.ValidString(part) {
					return fmt.Errorf("seed[%d].parts[%d]: invalid utf-8: %w", i, j, ErrSeed)
				}
			}

		case SeedRoleAssistant:
			if len(unresolved) > 0 {
				return fmt.Errorf("seed[%d]: unresolved tool calls before assistant message: %w", i, ErrSeed)
			}
			if len(msg.Parts) > 0 || len(msg.ToolResults) > 0 {
				return fmt.Errorf("seed[%d]: assistant message cannot carry parts or tool results: %w", i, ErrSeed)
			}
			if msg.Text == "" && len(msg.ToolCalls) == 0 {
				return fmt.Errorf("seed[%d]: empty assistant message: %w", i, ErrSeed)
			}
			if !utf8.ValidString(msg.Text) {
				return fmt.Errorf("seed[%d]: invalid utf-8 text: %w", i, ErrSeed)
			}
			if len(msg.ToolCalls) > 0 {
				unresolved = make(map[string]struct{}, len(msg.ToolCalls))
				for j, tc := range msg.ToolCalls {
					if tc.ID == "" || !utf8.ValidString(tc.ID) {
						return fmt.Errorf("seed[%d].tool_calls[%d]: invalid call id: %w", i, j, ErrSeed)
					}
					if !toolPattern.MatchString(tc.Name) {
						return fmt.Errorf("seed[%d].tool_calls[%d]: invalid tool name: %w", i, j, ErrSeed)
					}
					if _, dup := seenCallIDs[tc.ID]; dup {
						return fmt.Errorf("seed[%d].tool_calls[%d]: duplicate call id %q: %w", i, j, tc.ID, ErrSeed)
					}
					if err := objectWithLimit(tc.Arguments, maxFrame); err != nil {
						return fmt.Errorf("seed[%d].tool_calls[%d]: invalid arguments: %w: %w", i, j, ErrSeed, err)
					}
					seenCallIDs[tc.ID] = struct{}{}
					unresolved[tc.ID] = struct{}{}
				}
			}

		case SeedRoleTool:
			if len(unresolved) == 0 {
				return fmt.Errorf("seed[%d]: tool results without preceding assistant tool calls: %w", i, ErrSeed)
			}
			if msg.Text != "" || len(msg.Parts) > 0 || len(msg.ToolCalls) > 0 {
				return fmt.Errorf("seed[%d]: tool message can only carry tool_results: %w", i, ErrSeed)
			}
			if len(msg.ToolResults) == 0 {
				return fmt.Errorf("seed[%d]: empty tool_results: %w", i, ErrSeed)
			}
			for j, tr := range msg.ToolResults {
				if tr.CallID == "" || !utf8.ValidString(tr.CallID) {
					return fmt.Errorf("seed[%d].tool_results[%d]: invalid call_id: %w", i, j, ErrSeed)
				}
				if _, expected := unresolved[tr.CallID]; !expected {
					return fmt.Errorf("seed[%d].tool_results[%d]: unexpected or duplicate call_id %q: %w", i, j, tr.CallID, ErrSeed)
				}
				if !utf8.ValidString(tr.Text) {
					return fmt.Errorf("seed[%d].tool_results[%d]: invalid utf-8 text: %w", i, j, ErrSeed)
				}
				if len(tr.Content) > 0 {
					if tr.Text != "" {
						return fmt.Errorf("seed[%d].tool_results[%d]: cannot combine text and content: %w", i, j, ErrSeed)
					}
					if bytes.Equal(bytes.TrimSpace(tr.Content), []byte("null")) {
						return fmt.Errorf("seed[%d].tool_results[%d]: null content: %w", i, j, ErrSeed)
					}
					var decoded any
					if err := StrictDecodeWithLimit(tr.Content, &decoded, maxFrame); err != nil {
						return fmt.Errorf("seed[%d].tool_results[%d]: invalid json content: %w: %w", i, j, ErrSeed, err)
					}
				}
				delete(unresolved, tr.CallID)
			}

		default:
			return fmt.Errorf("seed[%d]: unknown role %q: %w", i, msg.Role, ErrSeed)
		}
	}

	if len(unresolved) > 0 {
		return fmt.Errorf("truncated seed with %d unresolved tool call(s): %w", len(unresolved), ErrSeed)
	}
	return nil
}

func cloneSeed(seed []SeedMessage) []SeedMessage {
	if len(seed) == 0 {
		return nil
	}
	out := make([]SeedMessage, len(seed))
	for i, m := range seed {
		cp := SeedMessage{
			Role:  m.Role,
			Text:  m.Text,
			Parts: slices.Clone(m.Parts),
		}
		if len(m.ToolCalls) > 0 {
			cp.ToolCalls = make([]SeedToolCall, len(m.ToolCalls))
			for j, tc := range m.ToolCalls {
				cp.ToolCalls[j] = SeedToolCall{
					ID:        tc.ID,
					Name:      tc.Name,
					Arguments: bytes.Clone(tc.Arguments),
				}
			}
		}
		if len(m.ToolResults) > 0 {
			cp.ToolResults = make([]SeedToolResult, len(m.ToolResults))
			for j, tr := range m.ToolResults {
				cp.ToolResults[j] = SeedToolResult{
					CallID:  tr.CallID,
					Text:    tr.Text,
					Content: bytes.Clone(tr.Content),
					IsError: tr.IsError,
				}
			}
		}
		out[i] = cp
	}
	return out
}

func hasSeedCallID(seed []SeedMessage, id string) bool {
	for _, m := range seed {
		for _, tc := range m.ToolCalls {
			if tc.ID == id {
				return true
			}
		}
	}
	return false
}

type canonicalSeedToolCall struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Arguments    json.RawMessage `json:"arguments,omitempty"`
	RawArguments *string         `json:"raw_arguments,omitempty"`
}

type canonicalSeedToolResult struct {
	CallID     string          `json:"call_id"`
	Text       *string         `json:"text,omitempty"`
	Content    json.RawMessage `json:"content,omitempty"`
	RawContent *string         `json:"raw_content,omitempty"`
	IsError    bool            `json:"is_error"`
}

type canonicalSeedMessage struct {
	Role        SeedRole                  `json:"role"`
	Text        *string                   `json:"text,omitempty"`
	Parts       []string                  `json:"parts,omitempty"`
	ToolCalls   []canonicalSeedToolCall   `json:"tool_calls,omitempty"`
	ToolResults []canonicalSeedToolResult `json:"tool_results,omitempty"`
}

// RenderSeed deterministically renders a validated structured seed into a
// canonical, unambiguously delimited JSON transcript passed over stdin/RPC so
// the sandbox never writes conversation files to disk and distinct structured
// histories cannot collide.
func RenderSeed(seed []SeedMessage) string {
	if len(seed) == 0 {
		return ""
	}
	canonical := make([]canonicalSeedMessage, len(seed))
	for i, msg := range seed {
		cm := canonicalSeedMessage{Role: msg.Role}
		switch msg.Role {
		case SeedRoleUser:
			if len(msg.Parts) > 0 {
				cm.Parts = msg.Parts
			}
			if msg.Text != "" || len(msg.Parts) == 0 {
				t := msg.Text
				cm.Text = &t
			}
		case SeedRoleAssistant:
			if msg.Text != "" {
				t := msg.Text
				cm.Text = &t
			}
			if len(msg.ToolCalls) > 0 {
				cm.ToolCalls = make([]canonicalSeedToolCall, len(msg.ToolCalls))
				for j, tc := range msg.ToolCalls {
					ctc := canonicalSeedToolCall{
						ID:   tc.ID,
						Name: tc.Name,
					}
					args := bytes.TrimSpace(tc.Arguments)
					var compact bytes.Buffer
					if len(args) > 0 && json.Compact(&compact, args) == nil {
						ctc.Arguments = json.RawMessage(compact.Bytes())
					} else {
						raw := string(tc.Arguments)
						ctc.RawArguments = &raw
					}
					cm.ToolCalls[j] = ctc
				}
			}
		case SeedRoleTool:
			if len(msg.ToolResults) > 0 {
				cm.ToolResults = make([]canonicalSeedToolResult, len(msg.ToolResults))
				for j, tr := range msg.ToolResults {
					ctr := canonicalSeedToolResult{
						CallID:  tr.CallID,
						IsError: tr.IsError,
					}
					content := bytes.TrimSpace(tr.Content)
					if len(content) > 0 {
						var compact bytes.Buffer
						if json.Compact(&compact, content) == nil {
							ctr.Content = json.RawMessage(compact.Bytes())
						} else {
							raw := string(tr.Content)
							ctr.RawContent = &raw
						}
					}
					if tr.Text != "" || len(content) == 0 {
						t := tr.Text
						ctr.Text = &t
					}
					cm.ToolResults[j] = ctr
				}
			}
		default:
			if msg.Text != "" {
				t := msg.Text
				cm.Text = &t
			}
			if len(msg.Parts) > 0 {
				cm.Parts = msg.Parts
			}
		}
		canonical[i] = cm
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		// Unreachable because every json.RawMessage field is pre-validated with json.Compact.
		panic(fmt.Sprintf("agenttether: marshal canonical seed: %v", err))
	}
	var b strings.Builder
	b.WriteString("<prior_conversation format=\"agent-tether-seed-v1\">\n")
	b.WriteString("Prior conversation history (completed; do not re-execute prior tool calls; structured JSON):\n")
	b.Write(encoded)
	b.WriteString("\n</prior_conversation>")
	return b.String()
}

// AttemptEffectiveParts returns the ordered user content parts for an attempt
// input. When Input.Seed is empty, it returns Input.Parts unchanged.
func AttemptEffectiveParts(in Input) []string {
	if len(in.Seed) == 0 {
		return in.Parts
	}
	out := make([]string, 0, 1+len(in.Parts))
	out = append(out, RenderSeed(in.Seed))
	out = append(out, in.Parts...)
	return out
}

// CodexPartsValid is the one rule for what the Codex CLI launch accepts: a
// fresh attempt carries exactly one part, and a seeded attempt at most one.
// The codec, the request check and the runner all apply it.
func CodexPartsValid(seedLen, partsLen int) bool {
	if seedLen == 0 {
		return partsLen == 1
	}
	return partsLen <= 1
}

// CodexAttemptPrompt returns the single prompt string for Codex attempt mode.
// When Input.Seed is empty, it returns Input.Parts[0] unchanged.
func CodexAttemptPrompt(in Input) string {
	if len(in.Seed) == 0 {
		if len(in.Parts) == 0 {
			return ""
		}
		return in.Parts[0]
	}
	rendered := RenderSeed(in.Seed)
	if len(in.Parts) == 0 {
		return rendered
	}
	return rendered + "\n\n" + in.Parts[0]
}
