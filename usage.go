package agenttether

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

// Usage records per-model-call token accounting as reported by the provider (C5).
// Any field not reported by the provider stays nil/empty and is omitted from JSON
// rather than coerced to zero.
type Usage struct {
	Input      *int   `json:"input_tokens,omitempty"`
	Output     *int   `json:"output_tokens,omitempty"`
	CacheRead  *int   `json:"cache_read_tokens,omitempty"`
	CacheWrite *int   `json:"cache_write_tokens,omitempty"`
	Thinking   *int   `json:"thinking_tokens,omitempty"`
	Model      string `json:"model,omitempty"`
}

// Validate rejects negative token counts or non-UTF-8 model names.
func (u Usage) Validate() error {
	for _, n := range []*int{u.Input, u.Output, u.CacheRead, u.CacheWrite, u.Thinking} {
		if n != nil && *n < 0 {
			return ErrResponse
		}
	}
	if !utf8.ValidString(u.Model) {
		return ErrResponse
	}
	return nil
}

func (u Usage) isEmpty() bool {
	return u.Input == nil && u.Output == nil && u.CacheRead == nil && u.CacheWrite == nil && u.Thinking == nil && u.Model == ""
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (u Usage) clone() Usage {
	return Usage{
		Input:      cloneIntPtr(u.Input),
		Output:     cloneIntPtr(u.Output),
		CacheRead:  cloneIntPtr(u.CacheRead),
		CacheWrite: cloneIntPtr(u.CacheWrite),
		Thinking:   cloneIntPtr(u.Thinking),
		Model:      u.Model,
	}
}

// CallUsage pairs one model request id with its provider-reported Usage (C5).
type CallUsage struct {
	RequestID int   `json:"request_id"`
	Usage     Usage `json:"usage"`
}

func cloneCallUsage(in []CallUsage) []CallUsage {
	if len(in) == 0 {
		return nil
	}
	out := make([]CallUsage, len(in))
	for i, cu := range in {
		out[i] = CallUsage{RequestID: cu.RequestID, Usage: cu.Usage.clone()}
	}
	return out
}

// UsageTotals accumulates per-attempt or per-session token sums (C5).
// A field remains nil (absent in JSON) unless at least one call reported it.
type UsageTotals struct {
	Input      *int `json:"input_tokens,omitempty"`
	Output     *int `json:"output_tokens,omitempty"`
	CacheRead  *int `json:"cache_read_tokens,omitempty"`
	CacheWrite *int `json:"cache_write_tokens,omitempty"`
	Thinking   *int `json:"thinking_tokens,omitempty"`
}

func addUsagePtr(dst **int, src *int) {
	if src == nil {
		return
	}
	// The first count goes through the same ceiling as every later one.
	if *dst == nil {
		*dst = new(int)
	}
	**dst = addCounts(**dst, *src)
}

// MaxUsageCount is the largest token count the module records: 2^53-1, the
// largest whole number every JSON consumer reads exactly. Each call's counts
// are validated non-negative, so a count or total can only go wrong by being
// too large; it is recorded as MaxUsageCount instead of overflowing or being
// rounded by a client that parses numbers as doubles.
const MaxUsageCount = int(min(int64(math.MaxInt), int64(1)<<53-1))

// addCounts adds two non-negative counts and stops at MaxUsageCount.
func addCounts(a, b int) int {
	a, b = min(a, MaxUsageCount), min(b, MaxUsageCount)
	if b > MaxUsageCount-a {
		return MaxUsageCount
	}
	return a + b
}

// recorded is the copy of u the host keeps as a call's usage record, with
// each count held to MaxUsageCount.
func (u Usage) recorded() Usage {
	out := u.clone()
	for _, n := range []*int{out.Input, out.Output, out.CacheRead, out.CacheWrite, out.Thinking} {
		if n != nil && *n > MaxUsageCount {
			*n = MaxUsageCount
		}
	}
	return out
}

// Add folds one model call's Usage into the cumulative totals.
func (t *UsageTotals) Add(u Usage) {
	addUsagePtr(&t.Input, u.Input)
	addUsagePtr(&t.Output, u.Output)
	addUsagePtr(&t.CacheRead, u.CacheRead)
	addUsagePtr(&t.CacheWrite, u.CacheWrite)
	addUsagePtr(&t.Thinking, u.Thinking)
}

func (t UsageTotals) clone() UsageTotals {
	return UsageTotals{
		Input:      cloneIntPtr(t.Input),
		Output:     cloneIntPtr(t.Output),
		CacheRead:  cloneIntPtr(t.CacheRead),
		CacheWrite: cloneIntPtr(t.CacheWrite),
		Thinking:   cloneIntPtr(t.Thinking),
	}
}

// UsageExtractor is an optional SessionCodec extension. A codec that
// implements it reports the provider's token usage for a raw response body, so
// usage accounting follows the codec and not the profile's name. A codec
// without it yields usage only from the structured response fields.
type UsageExtractor interface {
	ExtractUsage(rawBody json.RawMessage, maxFrame int) (Usage, bool)
}

// ExtractUsage reports usage in the built-in profile's own wire format.
func (c *wireCodec) ExtractUsage(rawBody json.RawMessage, maxFrame int) (Usage, bool) {
	// The wire format belongs to the codec, which a profile under another
	// name can share.
	return ExtractProviderUsage(c.policy.CodecName(), rawBody, maxFrame)
}

// wireText returns the provider text of a raw wire body, which is either a
// JSON string holding the text or the text itself.
func wireText(rawBody json.RawMessage, maxFrame int) (string, error) {
	if len(rawBody) > maxFrame {
		return "", ErrSize
	}
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return "", ErrResponse
	}
	if trimmed[0] != '"' {
		return string(trimmed), nil
	}
	var text string
	if err := strictUnmarshalJSON(trimmed, &text, maxFrame); err != nil {
		return "", err
	}
	return text, nil
}

// ExtractProviderUsage parses per-call token usage and responding model from a
// native Anthropic Messages (profile "claude") or OpenAI Responses (profile
// "codex") JSON or SSE wire response body. Fields absent from the provider
// usage block remain nil.
func ExtractProviderUsage(profileID string, rawBody json.RawMessage, maxFrame int) (Usage, bool) {
	if len(rawBody) == 0 {
		return Usage{}, false
	}
	if maxFrame == 0 {
		maxFrame = DefaultMaxFrame
	}
	text, err := wireText(rawBody, maxFrame)
	if err != nil {
		return Usage{}, false
	}
	t := strings.TrimSpace(text)
	if t == "" {
		return Usage{}, false
	}
	switch profileID {
	case "claude":
		return extractClaudeUsage(t, maxFrame)
	case "codex":
		return extractCodexUsage(t, maxFrame)
	default:
		return Usage{}, false
	}
}

type claudeWireUsage struct {
	InputTokens              *int `json:"input_tokens"`
	OutputTokens             *int `json:"output_tokens"`
	CacheReadInputTokens     *int `json:"cache_read_input_tokens"`
	CacheCreationInputTokens *int `json:"cache_creation_input_tokens"`
}

func mergeClaudeUsage(dst *Usage, u *claudeWireUsage) {
	if u == nil {
		return
	}
	if u.InputTokens != nil {
		dst.Input = cloneIntPtr(u.InputTokens)
	}
	if u.OutputTokens != nil {
		dst.Output = cloneIntPtr(u.OutputTokens)
	}
	if u.CacheReadInputTokens != nil {
		dst.CacheRead = cloneIntPtr(u.CacheReadInputTokens)
	}
	if u.CacheCreationInputTokens != nil {
		dst.CacheWrite = cloneIntPtr(u.CacheCreationInputTokens)
	}
}

func extractClaudeUsage(t string, maxFrame int) (Usage, bool) {
	var out Usage
	if strings.HasPrefix(t, "{") {
		var resp struct {
			Model string           `json:"model"`
			Usage *claudeWireUsage `json:"usage"`
		}
		if strictUnmarshalJSON([]byte(t), &resp, maxFrame) != nil {
			return Usage{}, false
		}
		out.Model = resp.Model
		mergeClaudeUsage(&out, resp.Usage)
		return out, !out.isEmpty()
	}
	for _, sev := range parseSSEEvents(t) {
		data := strings.TrimSpace(sev.data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev struct {
			Type    string `json:"type"`
			Message *struct {
				Model string           `json:"model"`
				Usage *claudeWireUsage `json:"usage"`
			} `json:"message"`
			Usage *claudeWireUsage `json:"usage"`
		}
		if strictUnmarshalJSON([]byte(data), &ev, maxFrame) != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				if ev.Message.Model != "" {
					out.Model = ev.Message.Model
				}
				mergeClaudeUsage(&out, ev.Message.Usage)
			}
		case "message_delta":
			mergeClaudeUsage(&out, ev.Usage)
		}
	}
	return out, !out.isEmpty()
}

type codexWireUsage struct {
	InputTokens        *int `json:"input_tokens"`
	OutputTokens       *int `json:"output_tokens"`
	InputTokensDetails *struct {
		CachedTokens *int `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputTokensDetails *struct {
		ReasoningTokens *int `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

func applyCodexUsage(dst *Usage, model string, u *codexWireUsage) {
	if model != "" {
		dst.Model = model
	}
	if u == nil {
		return
	}
	if u.InputTokens != nil {
		dst.Input = cloneIntPtr(u.InputTokens)
	}
	if u.OutputTokens != nil {
		dst.Output = cloneIntPtr(u.OutputTokens)
	}
	if u.InputTokensDetails != nil && u.InputTokensDetails.CachedTokens != nil {
		dst.CacheRead = cloneIntPtr(u.InputTokensDetails.CachedTokens)
	}
	if u.OutputTokensDetails != nil && u.OutputTokensDetails.ReasoningTokens != nil {
		dst.Thinking = cloneIntPtr(u.OutputTokensDetails.ReasoningTokens)
	}
}

func extractCodexUsage(t string, maxFrame int) (Usage, bool) {
	var out Usage
	if strings.HasPrefix(t, "{") {
		var resp struct {
			Model string          `json:"model"`
			Usage *codexWireUsage `json:"usage"`
		}
		if strictUnmarshalJSON([]byte(t), &resp, maxFrame) != nil {
			return Usage{}, false
		}
		applyCodexUsage(&out, resp.Model, resp.Usage)
		return out, !out.isEmpty()
	}
	for _, sev := range parseSSEEvents(t) {
		data := strings.TrimSpace(sev.data)
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev struct {
			Type     string `json:"type"`
			Response *struct {
				Model string          `json:"model"`
				Usage *codexWireUsage `json:"usage"`
			} `json:"response"`
		}
		if strictUnmarshalJSON([]byte(data), &ev, maxFrame) != nil {
			continue
		}
		switch ev.Type {
		case "response.created", "response.completed", "response.incomplete", "response.failed", "response.cancelled":
			if ev.Response != nil {
				applyCodexUsage(&out, ev.Response.Model, ev.Response.Usage)
			}
		}
	}
	return out, !out.isEmpty()
}

func formatWireUsageRecord(profileID string, usage Usage) record {
	usage = usage.recorded()
	u := record{"input_tokens": tokens(usage.Input), "output_tokens": tokens(usage.Output)}
	if profileID == "claude" {
		if usage.CacheRead != nil {
			u["cache_read_input_tokens"] = *usage.CacheRead
		}
		if usage.CacheWrite != nil {
			u["cache_creation_input_tokens"] = *usage.CacheWrite
		}
		return u
	}
	if usage.CacheRead != nil {
		u["input_tokens_details"] = record{"cached_tokens": *usage.CacheRead}
	}
	if usage.Thinking != nil {
		u["output_tokens_details"] = record{"reasoning_tokens": *usage.Thinking}
	}
	u["total_tokens"] = addCounts(tokens(usage.Input), tokens(usage.Output))
	return u
}

func wireModelName(fallback string, usage Usage) string {
	if usage.Model != "" {
		return usage.Model
	}
	return fallback
}

func validateUsageErr(u Usage) error {
	if err := u.Validate(); err != nil {
		return fmt.Errorf("invalid model usage: %w", err)
	}
	return nil
}
