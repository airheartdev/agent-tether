package agenttether

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Compile-time check that *wireCodec satisfies SessionCodec.
var _ SessionCodec = (*wireCodec)(nil)

var claudeMediaTypes = map[string]bool{
	"image":            true,
	"document":         true,
	"audio":            true,
	"video":            true,
	"file":             true,
	"container_upload": true,
}

var responsesMediaTypes = map[string]bool{
	"input_image": true,
	"input_file":  true,
	"input_audio": true,
	"image":       true,
	"document":    true,
	"audio":       true,
	"video":       true,
	"file":        true,

	"computer_screenshot": true,
}

// responsesReferenceKeys are the fields by which Responses input names content
// that is not in the request: a file the provider holds or fetches. They are
// refused in a part of any type, as a string or as an object with a url.
var responsesReferenceKeys = []string{"image_url", "file_url", "file_id"}

// mediaRules say what counts as media in one CLI's requests.
type mediaRules struct {
	types         map[string]bool
	referenceKeys []string
	// toolData names, by item type, the key that holds a tool call's arguments
	// or a list of tool definitions: the tool's own data, whose keys may use
	// any word. It holds only for items that have exactly itemDepth objects
	// around them, which is how deep the CLI puts such items.
	toolData  map[string]string
	itemDepth int
}

var (
	claudeMedia = mediaRules{
		types: claudeMediaTypes,
		// A content block of a message.
		toolData:  map[string]string{"tool_use": "input"},
		itemDepth: 1,
	}
	// A system prompt holds no tool calls.
	claudeSystemMedia = mediaRules{types: claudeMediaTypes}
	responsesMedia    = mediaRules{
		types:         responsesMediaTypes,
		referenceKeys: responsesReferenceKeys,
		// An input item.
		toolData:  map[string]string{"additional_tools": "tools", "tool_search_output": "tools", "tool_search_call": "arguments"},
		itemDepth: 0,
	}
)

var blockedNetworkToolNames = map[string]bool{
	"web_search":         true,
	"web_fetch":          true,
	"code_execution":     true,
	"file_search":        true,
	"code_interpreter":   true,
	"computer_use":       true,
	"image_generation":   true,
	"WebSearch":          true,
	"WebFetch":           true,
	"web_search_preview": true,
}

func (c *wireCodec) VerifySession(route, query string, body json.RawMessage, in SessionInput) (VerifiedRequest, error) {
	maxFrame := c.frameLimit()
	expectedQuery := "none"
	if c.policy.Query != "" {
		expectedQuery = "beta"
	}
	isTokenCount := false
	switch {
	case route == c.policy.Path && query == expectedQuery:
	case c.policy.Session.TokenCountPath != "" && route == c.policy.Session.TokenCountPath && (query == c.policy.tokenCountQueryName()):
		isTokenCount = true
	default:
		return VerifiedRequest{}, ErrAuxiliary
	}

	var x fields
	if err := StrictDecodeWithLimit(body, &x, maxFrame); err != nil {
		return VerifiedRequest{}, fmt.Errorf("session model envelope: %w: %w", ErrRequest, err)
	}

	model := str(x["model"])
	if model == "" || !slices.Contains(in.allowedModels(), model) {
		return VerifiedRequest{}, &RequestFault{Category: "model"}
	}

	if c.policy.CodecName() == "claude" {
		return c.verifySessionMessages(x, body, model, isTokenCount, in, maxFrame)
	}
	return c.verifySessionResponses(x, body, model, isTokenCount, in, maxFrame)
}

const (
	claudeSessionMessagesFields   = "model messages system tools tool_choice metadata max_tokens thinking temperature top_p top_k stop_sequences output_config stream context_management"
	claudeSessionTokenCountFields = "model messages system tools tool_choice thinking output_config context_management"
	codexSessionResponsesFields   = "model instructions input tools tool_choice parallel_tool_calls reasoning store stream include prompt_cache_key client_metadata metadata max_output_tokens text temperature top_p"
)

func (c *wireCodec) verifySessionMessages(x fields, body json.RawMessage, model string, isTokenCount bool, in SessionInput, maxFrame int) (VerifiedRequest, error) {
	// Statelessness check: forbid server-side storage or compaction controls.
	for _, forbidden := range []string{"previous_response_id", "server_compaction", "conversation", "store"} {
		if _, exists := x[forbidden]; exists {
			return VerifiedRequest{}, &RequestFault{Category: "stateful"}
		}
	}
	if rawCM, exists := x["context_management"]; exists {
		if !in.NativeFeatures || !isAllowedClaudeContextManagement(rawCM, maxFrame) {
			return VerifiedRequest{}, &RequestFault{Category: "stateful"}
		}
	}
	// Reject Anthropic server-side execution/connector capabilities explicitly.
	for _, serverCap := range []string{"mcp_servers", "container"} {
		if _, exists := x[serverCap]; exists {
			return VerifiedRequest{}, &RequestFault{Category: "server_tool"}
		}
	}
	allowedFields := claudeSessionMessagesFields
	if isTokenCount {
		allowedFields = claudeSessionTokenCountFields
	}
	if !names(x, allowedFields) {
		return VerifiedRequest{}, &RequestFault{Category: "request"}
	}

	maxTokens := in.MaxTokens
	if !isTokenCount {
		var n int
		if x["max_tokens"] == nil || json.Unmarshal(x["max_tokens"], &n) != nil || !isIntegerJSON(x["max_tokens"]) || n < 1 || n > in.MaxTokens {
			return VerifiedRequest{}, &RequestFault{Category: "tokens"}
		}
		maxTokens = n
	}

	if x["tools"] != nil {
		if err := c.verifySessionClaudeTools(x["tools"], in); err != nil {
			return VerifiedRequest{}, err
		}
	}
	if x["tool_choice"] != nil {
		if err := c.verifySessionClaudeToolChoice(x["tool_choice"], in, maxFrame); err != nil {
			return VerifiedRequest{}, err
		}
	}

	if x["messages"] != nil {
		if hasDisallowedMedia(x["messages"], claudeMedia) {
			return VerifiedRequest{}, &RequestFault{Category: "media"}
		}
	}
	if x["system"] != nil {
		if hasDisallowedMedia(x["system"], claudeSystemMedia) {
			return VerifiedRequest{}, &RequestFault{Category: "media"}
		}
	}

	attr := c.extractClaudeAttribution(x, maxFrame)
	return VerifiedRequest{
		Model:        model,
		MaxTokens:    maxTokens,
		IsTokenCount: isTokenCount,
		Body:         bytes.Clone(body),
		Attribution:  attr,
		Wrappers:     slices.Clone(c.policy.Session.Wrappers),
	}, nil
}

func (c *wireCodec) verifySessionResponses(x fields, body json.RawMessage, model string, isTokenCount bool, in SessionInput, maxFrame int) (VerifiedRequest, error) {
	// Statelessness check: store MUST be explicitly false; forbid server-side state,
	// background execution, stored prompts, truncation, or compaction controls.
	if rawStore, exists := x["store"]; !exists || !eqWithLimit(rawStore, false, maxFrame) {
		return VerifiedRequest{}, &RequestFault{Category: "stateful"}
	}
	for _, forbidden := range []string{"previous_response_id", "context_management", "server_compaction", "conversation", "background", "prompt", "truncation"} {
		if _, exists := x[forbidden]; exists {
			return VerifiedRequest{}, &RequestFault{Category: "stateful"}
		}
	}
	if !names(x, codexSessionResponsesFields) {
		return VerifiedRequest{}, &RequestFault{Category: "request"}
	}
	if rawInclude, exists := x["include"]; exists {
		if !isAllowedResponsesInclude(rawInclude, maxFrame) {
			return VerifiedRequest{}, &RequestFault{Category: "request"}
		}
	}

	maxTokens := in.MaxTokens
	outBody := bytes.Clone(body)
	if rawMax, exists := x["max_output_tokens"]; exists {
		var n int
		if bytes.Equal(bytes.TrimSpace(rawMax), []byte("null")) || json.Unmarshal(rawMax, &n) != nil || !isIntegerJSON(rawMax) || n < 1 || n > in.MaxTokens {
			return VerifiedRequest{}, &RequestFault{Category: "tokens"}
		}
		maxTokens = n
	} else if !isTokenCount {
		// When omitted on OpenAI Responses, host sets max_output_tokens to the session cap.
		capRaw, err := json.Marshal(in.MaxTokens)
		if err != nil {
			return VerifiedRequest{}, &RequestFault{Category: "tokens"}
		}
		x["max_output_tokens"] = capRaw
		rebuilt, err := json.Marshal(x)
		if err != nil {
			return VerifiedRequest{}, &RequestFault{Category: "tokens"}
		}
		outBody = rebuilt
	}

	if x["tools"] != nil {
		if err := c.verifySessionResponsesTools(x["tools"], in, maxFrame); err != nil {
			return VerifiedRequest{}, err
		}
	}
	if x["tool_choice"] != nil {
		if err := c.verifySessionResponsesToolChoice(x["tool_choice"], in, maxFrame); err != nil {
			return VerifiedRequest{}, err
		}
	}

	if x["input"] != nil {
		if err := c.verifySessionResponsesInput(x["input"], in, maxFrame); err != nil {
			return VerifiedRequest{}, err
		}
		if hasDisallowedMedia(x["input"], responsesMedia) {
			return VerifiedRequest{}, &RequestFault{Category: "media"}
		}
	}

	attr := c.extractCodexAttribution(x, maxFrame)
	return VerifiedRequest{
		Model:        model,
		MaxTokens:    maxTokens,
		IsTokenCount: isTokenCount,
		Body:         outBody,
		Attribution:  attr,
		Wrappers:     slices.Clone(c.policy.Session.Wrappers),
	}, nil
}

func (c *wireCodec) verifySessionClaudeToolChoice(raw json.RawMessage, in SessionInput, maxFrame int) error {
	var tc fields
	if StrictDecodeWithLimit(raw, &tc, maxFrame) != nil || tc == nil {
		return &RequestFault{Category: "tools"}
	}
	if !names(tc, "type name disable_parallel_tool_use") {
		return &RequestFault{Category: "tools"}
	}
	switch str(tc["type"]) {
	case "auto", "any", "none":
		if tc["name"] != nil {
			return &RequestFault{Category: "tools"}
		}
		return nil
	case "tool":
		name := str(tc["name"])
		if name == "" {
			return &RequestFault{Category: "tools"}
		}
		if isBlockedTool(name, c.policy.Session.ServerTools) {
			return &RequestFault{Category: "server_tool"}
		}
		if !in.NativeFeatures {
			hostTools := make(map[string]bool, len(in.Tools))
			for _, d := range in.Tools {
				hostTools[c.ToolName(d.Name)] = true
			}
			if !hostTools[name] {
				return &RequestFault{Category: "tools"}
			}
		}
		return nil
	default:
		return &RequestFault{Category: "server_tool"}
	}
}

func (c *wireCodec) verifySessionResponsesToolChoice(raw json.RawMessage, in SessionInput, maxFrame int) error {
	if s := str(raw); s != "" {
		switch s {
		case "auto", "none", "required":
			return nil
		default:
			return &RequestFault{Category: "tools"}
		}
	}
	var tc fields
	if StrictDecodeWithLimit(raw, &tc, maxFrame) != nil || tc == nil {
		return &RequestFault{Category: "tools"}
	}
	if str(tc["type"]) != "function" {
		return &RequestFault{Category: "server_tool"}
	}
	if !names(tc, "type name") {
		return &RequestFault{Category: "tools"}
	}
	name := str(tc["name"])
	if name == "" {
		return &RequestFault{Category: "tools"}
	}
	if isBlockedTool(name, c.policy.Session.ServerTools) {
		return &RequestFault{Category: "server_tool"}
	}
	if !in.NativeFeatures {
		hostTools := make(map[string]bool, len(in.Tools))
		for _, d := range in.Tools {
			hostTools[d.Name] = true
		}
		if !hostTools[name] && !slices.Contains(c.policy.Discard, name) {
			return &RequestFault{Category: "tools"}
		}
	}
	return nil
}

func isAllowedResponsesInclude(raw json.RawMessage, maxFrame int) bool {
	var inc []string
	if StrictDecodeWithLimit(raw, &inc, maxFrame) != nil {
		return false
	}
	for _, entry := range inc {
		if entry != "reasoning.encrypted_content" {
			return false
		}
	}
	return true
}

func (c *wireCodec) verifySessionClaudeTools(rawTools json.RawMessage, in SessionInput) error {
	list := rows(rawTools)
	if list == nil {
		return &RequestFault{Category: "tools"}
	}
	hostTools := make(map[string]bool, len(in.Tools))
	for _, d := range in.Tools {
		hostTools[c.ToolName(d.Name)] = true
	}
	for _, t := range list {
		if t["type"] != nil {
			typ := str(t["type"])
			if typ != "custom" {
				return &RequestFault{Category: "server_tool"}
			}
		}
		name := str(t["name"])
		if name == "" {
			return &RequestFault{Category: "tools"}
		}
		if isBlockedTool(name, c.policy.Session.ServerTools) {
			return &RequestFault{Category: "server_tool"}
		}
		if !in.NativeFeatures && !hostTools[name] {
			return &RequestFault{Category: "tools"}
		}
	}
	return nil
}

func (c *wireCodec) verifySessionResponsesTools(rawTools json.RawMessage, in SessionInput, maxFrame int) error {
	list := rows(rawTools)
	if list == nil {
		return &RequestFault{Category: "tools"}
	}
	hostTools := make(map[string]bool, len(in.Tools))
	for _, d := range in.Tools {
		hostTools[d.Name] = true
	}
	checkFn := func(f fields, inHostNS bool) error {
		if !eqWithLimit(f["type"], "function", maxFrame) {
			return &RequestFault{Category: "server_tool"}
		}
		name := str(f["name"])
		if name == "" {
			return &RequestFault{Category: "tools"}
		}
		if isBlockedTool(name, c.policy.Session.ServerTools) {
			return &RequestFault{Category: "server_tool"}
		}
		if !in.NativeFeatures {
			if inHostNS {
				if !hostTools[name] {
					return &RequestFault{Category: "tools"}
				}
			} else if !hostTools[name] && !slices.Contains(c.policy.Discard, name) {
				return &RequestFault{Category: "tools"}
			}
		}
		return nil
	}
	for _, t := range list {
		typ := str(t["type"])
		if typ == "namespace" {
			nsName := str(t["name"])
			if nsName == "" {
				return &RequestFault{Category: "tools"}
			}
			inner := rows(t["tools"])
			if inner == nil {
				return &RequestFault{Category: "tools"}
			}
			if nsName == c.namespace() {
				for _, f := range inner {
					if err := checkFn(f, true); err != nil {
						return err
					}
				}
				continue
			}
			if isBlockedTool(nsName, c.policy.Session.ServerTools) {
				return &RequestFault{Category: "server_tool"}
			}
			if !in.NativeFeatures {
				return &RequestFault{Category: "tools"}
			}
			for _, f := range inner {
				if err := checkFn(f, false); err != nil {
					return err
				}
			}
			continue
		}
		if typ != "function" {
			return &RequestFault{Category: "server_tool"}
		}
		if err := checkFn(t, false); err != nil {
			return err
		}
	}
	return nil
}

func isAllowedClaudeContextManagement(raw json.RawMessage, maxFrame int) bool {
	var cm fields
	if StrictDecodeWithLimit(raw, &cm, maxFrame) != nil || !names(cm, "edits") {
		return false
	}
	edits := rows(cm["edits"])
	if len(edits) == 0 {
		return false
	}
	for _, ed := range edits {
		if !names(ed, "type keep") || !eqWithLimit(ed["type"], "clear_thinking_20251015", maxFrame) || !eqWithLimit(ed["keep"], "all", maxFrame) {
			return false
		}
	}
	return true
}

func isBlockedTool(name string, extra []string) bool {
	if blockedNetworkToolNames[name] {
		return true
	}
	lower := strings.ToLower(name)
	for _, s := range extra {
		if strings.EqualFold(name, s) || strings.HasPrefix(lower, strings.ToLower(s)+"_") {
			return true
		}
	}
	return false
}

func isIntegerJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// verifySessionResponsesInput admits only input whose every item carries its
// own content. The Responses API can also take an item from what the provider
// stores, given nothing but its id, and can take more tools from an item; the
// host could see neither in the request. An item type that is not listed here
// is refused, so a new way to name something cannot pass unnoticed.
func (c *wireCodec) verifySessionResponsesInput(raw json.RawMessage, in SessionInput, maxFrame int) error {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return nil // includes null
	}
	var items []fields
	if json.Unmarshal(raw, &items) != nil {
		return &RequestFault{Category: "request"}
	}
	for _, item := range items {
		kind := str(item["type"])
		if kind == "" && !hasNonNullJSON(item["type"]) && str(item["role"]) != "" {
			kind = "message"
		}
		var carrier string // the field that holds the item's content
		switch kind {
		case "message", "agent_message":
			carrier = "content"
		case "reasoning", "compaction", "context_compaction":
			carrier = "encrypted_content"
		case "function_call", "tool_search_call":
			carrier = "arguments"
		case "custom_tool_call":
			carrier = "input"
		case "local_shell_call":
			carrier = "action"
		case "function_call_output", "custom_tool_call_output":
			carrier = "output"
		case "additional_tools", "tool_search_output":
			if err := c.verifySessionResponsesTools(item["tools"], in, maxFrame); err != nil {
				return err
			}
			continue
		case "", "item_reference", "compaction_trigger":
			return &RequestFault{Category: "stateful"}
		default:
			return &RequestFault{Category: "request"}
		}
		if !hasNonNullJSON(item[carrier]) {
			return &RequestFault{Category: "stateful"}
		}
		// The content of a call or its output may be empty. An empty message
		// or reasoning item with an id says only which stored one is meant.
		switch carrier {
		case "content", "encrypted_content":
			if hasNonNullJSON(item["id"]) && emptyJSON(item[carrier]) {
				return &RequestFault{Category: "stateful"}
			}
		}
	}
	return nil
}

// emptyJSON reports an empty string, list or object.
func emptyJSON(raw json.RawMessage) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// hasDisallowedMedia reports whether raw holds, at any depth outside a tool's
// own data, an object with a disallowed type, or one that names something under
// a reference key.
func hasDisallowedMedia(raw json.RawMessage, rules mediaRules) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return true
	}
	return walkForMedia(v, rules, 0)
}

func walkForMedia(v any, rules mediaRules, depth int) bool {
	switch x := v.(type) {
	case map[string]any:
		kind, _ := x["type"].(string)
		if rules.types[kind] {
			return true
		}
		for _, key := range rules.referenceKeys {
			ref := x[key]
			if object, ok := ref.(map[string]any); ok {
				ref = object["url"]
			}
			if _, ok := ref.(string); ok {
				return true
			}
		}
		toolData, hasToolData := rules.toolData[kind]
		hasToolData = hasToolData && depth == rules.itemDepth
		for key, val := range x {
			if hasToolData && key == toolData {
				continue
			}
			if walkForMedia(val, rules, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if walkForMedia(item, rules, depth) {
				return true
			}
		}
	}
	return false
}

func isAlnumASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func validCodexSubagentPath(sub string) bool {
	if sub == "" {
		return false
	}
	for _, seg := range strings.Split(sub, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, r := range seg {
			if r <= 0x20 || r == 0x7f || !unicode.IsPrint(r) {
				return false
			}
		}
	}
	return true
}

func (c *wireCodec) extractClaudeAttribution(x fields, maxFrame int) Attribution {
	sys := rows(x["system"])
	if len(sys) == 0 || !textBlockWithLimit(sys[0], maxFrame) {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	for i := 1; i < len(sys); i++ {
		if strings.HasPrefix(str(sys[i]["text"]), "x-anthropic-billing-header:") {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
	}
	hdr := str(sys[0]["text"])
	for _, r := range hdr {
		if r < 0x20 || r == 0x7f {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
	}
	rest, ok := strings.CutPrefix(hdr, "x-anthropic-billing-header:")
	if !ok {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	parts := strings.Split(rest, ";")
	if len(parts) > 0 && strings.TrimSpace(parts[len(parts)-1]) == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	verPrefix := c.policy.Version + "."
	hasVersion := false
	hasEntrypoint := false
	isSubagent := false
	seen := make(map[string]bool, len(parts))
	for _, rawPart := range parts {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
		key, val, hasEq := strings.Cut(part, "=")
		if !hasEq || key == "" || val == "" || key != strings.TrimSpace(key) || val != strings.TrimSpace(val) {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
		if strings.ContainsAny(key, " \t") || strings.ContainsAny(val, " \t") {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
		lowerKey := strings.ToLower(key)
		if seen[lowerKey] {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
		seen[lowerKey] = true
		switch lowerKey {
		case "cc_version":
			suffix, matched := strings.CutPrefix(val, verPrefix)
			if key != "cc_version" || !matched || !isAlnumASCII(suffix) {
				return Attribution{Role: AgentUnknown, Positive: false}
			}
			hasVersion = true
		case "cc_entrypoint":
			if key != "cc_entrypoint" || val != "sdk-cli" {
				return Attribution{Role: AgentUnknown, Positive: false}
			}
			hasEntrypoint = true
		case "cc_is_subagent":
			if key != "cc_is_subagent" {
				return Attribution{Role: AgentUnknown, Positive: false}
			}
			switch val {
			case "true":
				isSubagent = true
			case "false":
				isSubagent = false
			default:
				return Attribution{Role: AgentUnknown, Positive: false}
			}
		default:
			if strings.Contains(lowerKey, "subagent") || strings.Contains(lowerKey, "entrypoint") || strings.Contains(lowerKey, "version") {
				return Attribution{Role: AgentUnknown, Positive: false}
			}
		}
	}
	if !hasVersion || !hasEntrypoint {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	if isSubagent {
		return Attribution{Role: AgentSubagent, Positive: true}
	}
	return Attribution{Role: AgentMain, Positive: true}
}

func (c *wireCodec) extractCodexAttribution(x fields, maxFrame int) Attribution {
	rawCM := x["client_metadata"]
	if len(rawCM) == 0 {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	var cm map[string]string
	if strictUnmarshalJSON(rawCM, &cm, maxFrame) != nil || cm == nil {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	for k := range cm {
		if k != "x-codex-turn-metadata" && strings.EqualFold(k, "x-codex-turn-metadata") {
			return Attribution{Role: AgentUnknown, Positive: false}
		}
	}
	rawTM := cm["x-codex-turn-metadata"]
	if rawTM == "" {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	var tm struct {
		AgentName string `json:"agent_name"`
	}
	if strictUnmarshalJSON([]byte(rawTM), &tm, maxFrame) != nil || tm.AgentName == "" {
		return Attribution{Role: AgentUnknown, Positive: false}
	}
	if tm.AgentName == "/root" {
		return Attribution{Role: AgentMain, AgentID: "/root", Positive: true}
	}
	if sub, ok := strings.CutPrefix(tm.AgentName, "/root/"); ok && validCodexSubagentPath(sub) {
		return Attribution{Role: AgentSubagent, AgentID: tm.AgentName, Positive: true}
	}
	return Attribution{Role: AgentUnknown, Positive: false}
}

func (c *wireCodec) EncodeSession(resp SessionModelResponse) (json.RawMessage, error) {
	if len(resp.RawBody) > 0 {
		if len(resp.Calls) > 0 || resp.Answer != nil {
			return nil, fmt.Errorf("cannot combine RawBody with structured Calls or Answer: %w", ErrResponse)
		}
		// Encoding would replace invalid bytes instead of failing, and the
		// CLI would get an answer the model never gave.
		if !utf8.Valid(resp.RawBody) {
			return nil, fmt.Errorf("RawBody is not valid UTF-8: %w", ErrResponse)
		}
		trimmed := bytes.TrimSpace(resp.RawBody)
		if len(trimmed) > 0 && trimmed[0] == '"' {
			return bytes.Clone(trimmed), nil
		}
		return json.Marshal(string(resp.RawBody))
	}
	var text string
	var usage Usage
	var calls []Call
	if resp.Answer != nil {
		if !utf8.ValidString(resp.Answer.Text) || !utf8.ValidString(resp.Answer.Model) {
			return nil, fmt.Errorf("answer text or model is not valid UTF-8: %w", ErrResponse)
		}
		text = resp.Answer.Text
		usage = resp.Answer.Usage
		if resp.Answer.Call != nil {
			calls = append(calls, *resp.Answer.Call)
		}
	}
	if resp.Usage != nil {
		usage = resp.Usage.clone()
	}
	if len(resp.Calls) > 0 {
		calls = resp.Calls
	}
	if err := usage.Validate(); err != nil {
		return nil, fmt.Errorf("answer usage: %w: %w", ErrResponse, err)
	}
	for i, k := range calls {
		if !utf8.ValidString(k.ID) || !utf8.ValidString(k.Name) || !utf8.Valid(k.Arguments) {
			return nil, fmt.Errorf("answer call %d is not valid UTF-8: %w", i, ErrResponse)
		}
	}
	return c.encodeMulti(text, calls, usage)
}

func (c *wireCodec) encodeMulti(text string, calls []Call, usage Usage) (json.RawMessage, error) {
	var s eventStream
	id := strings.ReplaceAll(uuid.NewString(), "-", "")
	u := formatWireUsageRecord(c.policy.CodecName(), usage)
	if c.policy.CodecName() == "claude" {
		s.send("message_start", record{"message": record{"id": "msg_" + id, "type": "message", "role": "assistant", "content": []any{}, "model": wireModelName(c.label, usage), "stop_reason": nil, "stop_sequence": nil, "usage": u}})
		index := 0
		block := func(start, delta record) {
			s.send("content_block_start", record{"index": index, "content_block": start})
			s.send("content_block_delta", record{"index": index, "delta": delta})
			s.send("content_block_stop", record{"index": index})
			index++
		}
		if text != "" {
			block(record{"type": "text", "text": ""}, record{"type": "text_delta", "text": text})
		}
		reason := "end_turn"
		for _, k := range calls {
			block(record{"type": "tool_use", "id": k.ID, "name": c.ToolName(k.Name), "input": record{}}, record{"type": "input_json_delta", "partial_json": string(k.Arguments)})
			reason = "tool_use"
		}
		s.send("message_delta", record{"delta": record{"stop_reason": reason, "stop_sequence": nil}, "usage": u})
		s.send("message_stop", record{})
	} else {
		output := []record{}
		response := record{"id": "resp_" + id, "object": "response", "model": wireModelName(c.label, usage), "status": "in_progress", "output": []any{}}
		s.send("response.created", record{"response": response})
		if text != "" {
			msgID := "msg_" + id
			addedItem := record{"id": msgID, "role": "assistant", "type": "message", "status": "in_progress", "content": []any{}}
			s.send("response.output_item.added", record{"output_index": 0, "item": addedItem})
			s.send("response.content_part.added", record{"output_index": 0, "content_index": 0, "item_id": msgID, "part": record{"type": "output_text", "text": "", "annotations": []any{}}})
			s.send("response.output_text.delta", record{"output_index": 0, "content_index": 0, "item_id": msgID, "delta": text})
			s.send("response.output_text.done", record{"output_index": 0, "content_index": 0, "item_id": msgID, "text": text})
			s.send("response.content_part.done", record{"output_index": 0, "content_index": 0, "item_id": msgID, "part": record{"type": "output_text", "text": text, "annotations": []any{}}})
			doneItem := record{"id": msgID, "role": "assistant", "type": "message", "status": "completed", "content": []record{{"type": "output_text", "text": text, "annotations": []any{}}}}
			s.send("response.output_item.done", record{"output_index": 0, "item": doneItem})
			output = append(output, doneItem)
		}
		for i, k := range calls {
			fcID := fmt.Sprintf("fc_%s_%d", id, i)
			addedItem := record{"id": fcID, "type": "function_call", "namespace": c.namespace(), "name": k.Name, "arguments": "", "call_id": k.ID, "status": "in_progress"}
			doneItem := record{"id": fcID, "type": "function_call", "namespace": c.namespace(), "name": k.Name, "arguments": string(k.Arguments), "call_id": k.ID, "status": "completed"}
			s.send("response.output_item.added", record{"output_index": len(output), "item": addedItem})
			s.send("response.output_item.done", record{"output_index": len(output), "item": doneItem})
			output = append(output, doneItem)
		}
		response["output"] = output
		response["status"] = "completed"
		response["usage"] = u
		s.send("response.completed", record{"response": response})
	}
	if s.err != nil {
		return nil, fmt.Errorf("encode session event stream: %w", s.err)
	}
	return json.Marshal(s.String())
}

// ExtractToolCalls parses and validates host-declared MCP tool calls from a
// native provider response (SSE or JSON), failing closed unless the response
// reaches the provider's terminal success event or status.
func (c *wireCodec) ExtractToolCalls(rawBody json.RawMessage, tools []Definition) ([]Call, error) {
	if len(rawBody) == 0 {
		return nil, fmt.Errorf("empty session response: %w", ErrResponse)
	}
	maxFrame := c.frameLimit()
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return nil, fmt.Errorf("empty session response: %w", ErrResponse)
	}
	text, err := wireText(rawBody, maxFrame)
	if err != nil {
		return nil, fmt.Errorf("decode session response string: %w: %w", ErrResponse, err)
	}
	hostTools := make(map[string]bool, len(tools))
	for _, d := range tools {
		hostTools[d.Name] = true
	}
	return c.extractResponseToolCalls(text, hostTools, maxFrame)
}

type sseEvent struct {
	event string
	data  string
}

func parseSSEEvents(text string) []sseEvent {
	lines := strings.Split(text, "\n")
	var events []sseEvent
	var curEvent string
	var dataLines []string
	hasEvent := false
	hasData := false

	flush := func() {
		if !hasData && !hasEvent {
			return
		}
		events = append(events, sseEvent{
			event: curEvent,
			data:  strings.Join(dataLines, "\n"),
		})
		curEvent = ""
		dataLines = nil
		hasEvent = false
		hasData = false
	}

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			curEvent = strings.TrimSpace(val)
			hasEvent = true
		case "data":
			dataLines = append(dataLines, val)
			hasData = true
		}
	}
	flush()
	return events
}

func hasNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func validateClaudeStopReason(raw json.RawMessage, maxFrame int) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("missing claude stop_reason: %w", ErrResponse)
	}
	var reason string
	if err := strictUnmarshalJSON(trimmed, &reason, maxFrame); err != nil {
		return fmt.Errorf("invalid claude stop_reason: %w: %w", ErrResponse, err)
	}
	switch reason {
	case "end_turn", "tool_use", "stop_sequence":
		return nil
	default:
		return fmt.Errorf("non-terminal claude stop_reason %q: %w", reason, ErrResponse)
	}
}

func validateResponsesSuccess(status string, errRaw, incompleteRaw json.RawMessage) error {
	if status != "completed" {
		return fmt.Errorf("non-completed responses status %q: %w", status, ErrResponse)
	}
	if hasNonNullJSON(errRaw) || hasNonNullJSON(incompleteRaw) {
		return fmt.Errorf("error or incomplete_details in responses output: %w", ErrResponse)
	}
	return nil
}

func validateResponsesItemStatus(raw json.RawMessage, maxFrame int) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var status string
	if err := strictUnmarshalJSON(trimmed, &status, maxFrame); err != nil {
		return fmt.Errorf("invalid responses item status: %w: %w", ErrResponse, err)
	}
	if status != "completed" {
		return fmt.Errorf("non-completed responses item status %q: %w", status, ErrResponse)
	}
	return nil
}

// extractResponseToolCalls validates that a vendor API response represents a
// turn that completed successfully and extracts G3 host tool authorizations.
// Per the codec trust boundary (SECURITY.md), stream framing from the vendor
// API over TLS is trusted because the model cannot forge it; the codec
// enforces only successful turn completion and tool-call integrity.
func (c *wireCodec) extractResponseToolCalls(text string, hostTools map[string]bool, maxFrame int) ([]Call, error) {
	t := strings.TrimSpace(text)
	if t == "" {
		return nil, fmt.Errorf("empty %s response: %w", c.policy.ID, ErrResponse)
	}

	type seenCall struct {
		isHost    bool
		namespace string
		name      string
		hasArgs   bool
		args      json.RawMessage
	}
	var calls []Call
	seen := map[string]seenCall{}

	matchHost := func(namespace, wireName string) (string, bool) {
		if c.policy.CodecName() == "claude" {
			if c.policy.Prefix != "" {
				bare, ok := strings.CutPrefix(wireName, c.policy.Prefix)
				if !ok || !hostTools[bare] {
					return "", false
				}
				return bare, true
			}
			if !hostTools[wireName] {
				return "", false
			}
			return wireName, true
		}
		if (namespace == "" || namespace == c.namespace()) && hostTools[wireName] {
			return wireName, true
		}
		return "", false
	}

	recordCall := func(id, namespace, wireName string, args json.RawMessage, hasArgs bool) error {
		if id == "" {
			return fmt.Errorf("missing tool call id for %q: %w", wireName, ErrResponse)
		}
		if wireName == "" {
			return fmt.Errorf("missing tool call name for %q: %w", id, ErrResponse)
		}
		bare, isHost := matchHost(namespace, wireName)
		if isHost {
			if !hasArgs || len(args) == 0 || bytes.Equal(args, []byte("null")) {
				return fmt.Errorf("missing tool arguments for %q: %w", id, ErrResponse)
			}
			if err := objectWithLimit(args, maxFrame); err != nil {
				return fmt.Errorf("invalid tool arguments for %q: %w: %w", id, ErrResponse, err)
			}
		}
		if _, exists := seen[id]; exists {
			return fmt.Errorf("duplicate tool call id %q: %w", id, ErrResponse)
		}
		seen[id] = seenCall{
			isHost:    isHost,
			namespace: namespace,
			name:      wireName,
			hasArgs:   hasArgs,
			args:      args,
		}
		if isHost {
			calls = append(calls, Call{ID: id, Name: bare, Arguments: args})
		}
		return nil
	}

	type responsesItem struct {
		Type      string          `json:"type"`
		Status    json.RawMessage `json:"status"`
		Namespace string          `json:"namespace"`
		Name      string          `json:"name"`
		CallID    string          `json:"call_id"`
		Arguments *string         `json:"arguments"`
	}
	recordResponsesItem := func(item *responsesItem) error {
		if item == nil {
			return fmt.Errorf("null responses output item: %w", ErrResponse)
		}
		if err := validateResponsesItemStatus(item.Status, maxFrame); err != nil {
			return err
		}
		if item.Type != "function_call" {
			return nil
		}
		var args json.RawMessage
		hasArgs := false
		if item.Arguments != nil {
			if trimmed := bytes.TrimSpace([]byte(*item.Arguments)); len(trimmed) > 0 {
				args = json.RawMessage(trimmed)
				hasArgs = true
			}
		}
		return recordCall(item.CallID, item.Namespace, item.Name, args, hasArgs)
	}

	complete := false
	isJSON := strings.HasPrefix(t, "{")

	switch {
	case c.policy.CodecName() == "claude" && isJSON:
		var resp struct {
			Type       string          `json:"type"`
			Error      json.RawMessage `json:"error"`
			StopReason json.RawMessage `json:"stop_reason"`
			Content    []struct {
				Type  string          `json:"type"`
				ID    string          `json:"id"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			} `json:"content"`
		}
		if err := strictUnmarshalJSON([]byte(t), &resp, maxFrame); err != nil {
			return nil, fmt.Errorf("parse claude response json: %w: %w", ErrResponse, err)
		}
		if resp.Type != "message" || hasNonNullJSON(resp.Error) {
			return nil, fmt.Errorf("non-success claude response json type %q: %w", resp.Type, ErrResponse)
		}
		if err := validateClaudeStopReason(resp.StopReason, maxFrame); err != nil {
			return nil, err
		}
		for _, blk := range resp.Content {
			if blk.Type != "tool_use" {
				continue
			}
			args := bytes.TrimSpace(blk.Input)
			if err := recordCall(blk.ID, "", blk.Name, json.RawMessage(args), len(args) > 0); err != nil {
				return nil, err
			}
		}
		complete = true

	case c.policy.CodecName() == "claude":
		type claudeToolBlock struct {
			closed     bool
			isHostTool bool
			id         string
			wireName   string
			initial    json.RawMessage
			deltas     strings.Builder
		}
		sawStopReason := false
		sawMessageStop := false
		openToolBlocks := 0
		toolBlocks := map[int]*claudeToolBlock{}
		for _, sev := range parseSSEEvents(text) {
			if sev.event == "error" {
				return nil, fmt.Errorf("claude SSE error event: %w", ErrResponse)
			}
			data := strings.TrimSpace(sev.data)
			if data == "" || data == "[DONE]" {
				continue
			}
			var ev struct {
				Type         string          `json:"type"`
				Error        json.RawMessage `json:"error"`
				Index        *int            `json:"index"`
				ContentBlock *struct {
					Type  string          `json:"type"`
					ID    string          `json:"id"`
					Name  string          `json:"name"`
					Input json.RawMessage `json:"input"`
				} `json:"content_block"`
				Delta *struct {
					Type        string          `json:"type"`
					Error       json.RawMessage `json:"error"`
					PartialJSON string          `json:"partial_json"`
					StopReason  json.RawMessage `json:"stop_reason"`
				} `json:"delta"`
			}
			if err := strictUnmarshalJSON([]byte(data), &ev, maxFrame); err != nil {
				return nil, fmt.Errorf("malformed claude SSE event: %w: %w", ErrResponse, err)
			}
			if ev.Type == "error" || hasNonNullJSON(ev.Error) {
				return nil, fmt.Errorf("error payload in claude SSE %q: %w", ev.Type, ErrResponse)
			}
			switch ev.Type {
			case "content_block_start":
				if ev.ContentBlock == nil || ev.ContentBlock.Type != "tool_use" {
					continue
				}
				if ev.Index == nil || *ev.Index < 0 {
					return nil, fmt.Errorf("malformed tool_use content_block_start index: %w", ErrResponse)
				}
				if ev.ContentBlock.ID == "" {
					return nil, fmt.Errorf("missing tool_use id: %w", ErrResponse)
				}
				if ev.ContentBlock.Name == "" {
					return nil, fmt.Errorf("missing tool_use name: %w", ErrResponse)
				}
				if _, exists := toolBlocks[*ev.Index]; exists {
					return nil, fmt.Errorf("duplicate tool_use index %d: %w", *ev.Index, ErrResponse)
				}
				_, isHostTool := matchHost("", ev.ContentBlock.Name)
				initTrim := bytes.TrimSpace(ev.ContentBlock.Input)
				if isHostTool && len(initTrim) > 0 {
					if bytes.Equal(initTrim, []byte("null")) || objectWithLimit(json.RawMessage(initTrim), maxFrame) != nil {
						return nil, fmt.Errorf("invalid initial tool_use input for %q: %w", ev.ContentBlock.ID, ErrResponse)
					}
				}
				toolBlocks[*ev.Index] = &claudeToolBlock{
					isHostTool: isHostTool,
					id:         ev.ContentBlock.ID,
					wireName:   ev.ContentBlock.Name,
					initial:    json.RawMessage(initTrim),
				}
				openToolBlocks++
			case "content_block_delta":
				if ev.Index == nil || ev.Delta == nil || ev.Delta.Type != "input_json_delta" {
					continue
				}
				blk, exists := toolBlocks[*ev.Index]
				if !exists || blk.closed {
					continue
				}
				blk.deltas.WriteString(ev.Delta.PartialJSON)
			case "content_block_stop":
				if ev.Index == nil {
					continue
				}
				blk, exists := toolBlocks[*ev.Index]
				if !exists || blk.closed {
					continue
				}
				deltaTrim := bytes.TrimSpace([]byte(blk.deltas.String()))
				initTrim := bytes.TrimSpace(blk.initial)
				if blk.isHostTool && len(deltaTrim) > 0 && len(initTrim) > 0 && !EquivalentWithLimit(json.RawMessage(initTrim), json.RawMessage("{}"), maxFrame) {
					return nil, fmt.Errorf("conflicting tool_use initial and delta input for %q: %w", blk.id, ErrResponse)
				}
				args := deltaTrim
				if len(args) == 0 {
					args = initTrim
				}
				if err := recordCall(blk.id, "", blk.wireName, json.RawMessage(args), len(args) > 0); err != nil {
					return nil, err
				}
				blk.closed = true
				openToolBlocks--
			case "message_delta":
				if ev.Delta == nil || hasNonNullJSON(ev.Delta.Error) {
					return nil, fmt.Errorf("invalid claude message_delta: %w", ErrResponse)
				}
				if err := validateClaudeStopReason(ev.Delta.StopReason, maxFrame); err != nil {
					return nil, err
				}
				sawStopReason = true
			case "message_stop":
				if openToolBlocks != 0 {
					return nil, fmt.Errorf("message_stop while tool_use block still open: %w", ErrResponse)
				}
				sawMessageStop = true
			}
		}
		complete = sawStopReason && sawMessageStop && openToolBlocks == 0

	case isJSON:
		var resp struct {
			Status            string           `json:"status"`
			Error             json.RawMessage  `json:"error"`
			IncompleteDetails json.RawMessage  `json:"incomplete_details"`
			Output            []*responsesItem `json:"output"`
		}
		if err := strictUnmarshalJSON([]byte(t), &resp, maxFrame); err != nil {
			return nil, fmt.Errorf("parse responses json: %w: %w", ErrResponse, err)
		}
		if err := validateResponsesSuccess(resp.Status, resp.Error, resp.IncompleteDetails); err != nil {
			return nil, err
		}
		if resp.Output == nil {
			return nil, fmt.Errorf("missing output array in responses json: %w", ErrResponse)
		}
		for _, item := range resp.Output {
			if err := recordResponsesItem(item); err != nil {
				return nil, err
			}
		}
		complete = true

	default:
		sawCompleted := false
		for _, sev := range parseSSEEvents(text) {
			switch sev.event {
			case "error", "response.failed", "response.incomplete", "response.cancelled":
				return nil, fmt.Errorf("responses SSE failure event %q: %w", sev.event, ErrResponse)
			}
			data := strings.TrimSpace(sev.data)
			if data == "" || data == "[DONE]" {
				continue
			}
			var ev struct {
				Type     string          `json:"type"`
				Error    json.RawMessage `json:"error"`
				Response *struct {
					Status            json.RawMessage  `json:"status"`
					Output            []*responsesItem `json:"output"`
					Error             json.RawMessage  `json:"error"`
					IncompleteDetails json.RawMessage  `json:"incomplete_details"`
				} `json:"response"`
			}
			if err := strictUnmarshalJSON([]byte(data), &ev, maxFrame); err != nil {
				return nil, fmt.Errorf("malformed responses SSE event: %w: %w", ErrResponse, err)
			}
			if ev.Type == "error" || ev.Type == "response.failed" || ev.Type == "response.incomplete" || ev.Type == "response.cancelled" || hasNonNullJSON(ev.Error) {
				return nil, fmt.Errorf("responses SSE failure %q: %w", ev.Type, ErrResponse)
			}
			if ev.Type != "response.completed" {
				continue
			}
			if sawCompleted {
				return nil, fmt.Errorf("duplicate response.completed event: %w", ErrResponse)
			}
			if ev.Response == nil {
				return nil, fmt.Errorf("missing response in response.completed: %w", ErrResponse)
			}
			var status string
			if len(bytes.TrimSpace(ev.Response.Status)) > 0 {
				if err := strictUnmarshalJSON(ev.Response.Status, &status, maxFrame); err != nil {
					return nil, fmt.Errorf("invalid status in response.completed: %w: %w", ErrResponse, err)
				}
			}
			if err := validateResponsesSuccess(status, ev.Response.Error, ev.Response.IncompleteDetails); err != nil {
				return nil, err
			}
			if ev.Response.Output == nil {
				return nil, fmt.Errorf("missing output array in response.completed: %w", ErrResponse)
			}
			for _, outItem := range ev.Response.Output {
				if err := recordResponsesItem(outItem); err != nil {
					return nil, err
				}
			}
			sawCompleted = true
		}
		complete = sawCompleted
	}

	if !complete {
		return nil, fmt.Errorf("incomplete %s response: %w", c.policy.ID, ErrResponse)
	}
	return calls, nil
}
