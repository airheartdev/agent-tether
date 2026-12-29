package agenttether

import (
	"fmt"
	"reflect"
	"unicode/utf8"
)

// DefaultThinkingBudgetTokens is the default thinking token budget applied when
// extended thinking is enabled without an explicit BudgetTokens value.
const DefaultThinkingBudgetTokens = 1024

// ThinkingConfig opts an attempt into extended thinking when the profile permits it.
// Thinking is disabled by default when Thinking is nil or Enabled is false.
type ThinkingConfig struct {
	Enabled      bool `json:"enabled"`
	BudgetTokens int  `json:"budget_tokens,omitempty"`
}

// EffectiveBudget returns the effective thinking token budget bounded by
// maxTokens, or 0 when thinking is disabled.
func (c *ThinkingConfig) EffectiveBudget(maxTokens int) int {
	if c == nil || !c.Enabled || maxTokens < 1 {
		return 0
	}
	if c.BudgetTokens > 0 {
		return min(c.BudgetTokens, maxTokens)
	}
	return min(maxTokens, DefaultThinkingBudgetTokens)
}

// ThinkingBlock carries a model reasoning block in an Answer.
// Provider signatures and redacted payloads are preserved untouched.
type ThinkingBlock struct {
	ID        string `json:"id,omitempty"`
	Text      string `json:"text,omitempty"`
	Signature string `json:"signature,omitempty"`
	Redacted  bool   `json:"redacted,omitempty"`
	Data      string `json:"data,omitempty"`
}

// ProfileOption configures optional profile capabilities when building a Profile.
type ProfileOption func(*CodecSpec)

// WithThinking opts a profile into extended thinking support.
func WithThinking() ProfileOption {
	return func(s *CodecSpec) {
		s.Thinking = true
	}
}

// ActiveThinkingCodec is an optional capability implemented by codecs that can
// enforce active thinking/reasoning request settings and verbatim thinking
// block and signature replay during thinking qualification.
// WithActiveThinkingRequired must return a non-nil Codec copy without mutating
// the receiver.
type ActiveThinkingCodec interface {
	Codec
	WithActiveThinkingRequired() (Codec, error)
}

func isNilCodec(c Codec) bool { return isNilValue(c) }

// isNilValue reports whether v is nil, or an interface that holds a nil.
func isNilValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// RequireActiveThinking returns a copy of p whose codec rejects
// thinking-enabled attempts unless every model request carries active
// thinking/reasoning settings within the authorized tier and replays thinking
// blocks and signatures verbatim. Profiles without thinking opt-in or codecs
// that do not implement ActiveThinkingCodec fail closed with ErrConfig.
func RequireActiveThinking(p Profile) (Profile, error) {
	if !p.AllowThinking || isNilCodec(p.Codec) {
		return Profile{}, ErrConfig
	}
	ac, ok := p.Codec.(ActiveThinkingCodec)
	if !ok {
		return Profile{}, fmt.Errorf("codec %T does not support active thinking qualification: %w", p.Codec, ErrConfig)
	}
	strict, err := ac.WithActiveThinkingRequired()
	if err != nil {
		return Profile{}, err
	}
	if isNilCodec(strict) {
		return Profile{}, ErrConfig
	}
	p.Codec = strict
	return p, nil
}

// BuiltinWithOptions binds a verified built-in policy and its codec with optional capabilities.
func BuiltinWithOptions(id string, runtime AdmittedRuntime, label string, cfg Config, opts ...ProfileOption) (Profile, error) {
	return builtinRegistry.ProfileWithOptions(id, runtime, label, cfg, opts...)
}

func (c *ThinkingConfig) validate(maxTokens int) error {
	if c == nil {
		return nil
	}
	if !c.Enabled {
		if c.BudgetTokens != 0 {
			return ErrInput
		}
		return nil
	}
	if c.BudgetTokens < 0 || c.BudgetTokens > maxTokens {
		return ErrInput
	}
	return nil
}

func (c *ThinkingConfig) clone() *ThinkingConfig {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func (b ThinkingBlock) validate() error {
	if !utf8.ValidString(b.ID) || !utf8.ValidString(b.Text) || !utf8.ValidString(b.Signature) || !utf8.ValidString(b.Data) {
		return ErrResponse
	}
	if b.Redacted {
		if b.Data == "" || b.Text != "" || b.Signature != "" {
			return ErrResponse
		}
		return nil
	}
	if b.Data != "" || (b.Text == "" && b.Signature == "") {
		return ErrResponse
	}
	return nil
}

func (in Input) thinkingEnabled() bool {
	return in.Thinking != nil && in.Thinking.Enabled
}

// EffectiveThinkingBudget returns the effective thinking token budget for the
// attempt, or 0 when thinking is disabled.
func (in Input) EffectiveThinkingBudget() int {
	return in.Thinking.EffectiveBudget(in.MaxTokens)
}

// CodexReasoningEffort returns the maximum Codex reasoning effort level
// authorized for the attempt ("none" when thinking is disabled, or "low",
// "medium", or "high" according to EffectiveThinkingBudget).
func (in Input) CodexReasoningEffort() string {
	budget := in.EffectiveThinkingBudget()
	switch {
	case budget <= 0:
		return "none"
	case budget <= 1024:
		return "low"
	case budget <= 4096:
		return "medium"
	default:
		return "high"
	}
}

func codexReasoningEffortRank(effort string) (int, bool) {
	switch effort {
	case "none":
		return 0, true
	case "minimal":
		return 1, true
	case "low":
		return 2, true
	case "medium":
		return 3, true
	case "high":
		return 4, true
	case "xhigh":
		return 5, true
	default:
		return 0, false
	}
}
