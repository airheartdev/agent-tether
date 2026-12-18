package agenttether

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

type wireCodec struct {
	policy Policy
	label  string
}

// Builtin binds a verified binary policy and its codec to a trusted image.
func Builtin(id, runtime, label string, cfg Config) (Profile, error) {
	p, digest, err := LoadPolicy(id)
	if err != nil {
		return Profile{}, err
	}
	if label == "" || runtime != "runsc" && runtime != "runc" || cfg.Validate() != nil {
		return Profile{}, ErrConfig
	}
	return Profile{ID: id, Policy: digest, Runtime: runtime, Config: cfg, Codec: &wireCodec{p, label}, Starter: Docker{}}, nil
}
func (c *wireCodec) ToolName(name string) string { return c.policy.Prefix + name }

type RequestFault struct{ Category string }

func (e *RequestFault) Error() string { return "model request failed verification: " + e.Category }
func (e *RequestFault) Unwrap() error { return ErrRequest }

type raw = json.RawMessage
type fields = map[string]json.RawMessage

func names(x fields, names string) bool {
	allowed := strings.Fields(names)
	for k := range x {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}
func str(x raw) string {
	var s string
	if json.Unmarshal(x, &s) != nil {
		return ""
	}
	return s
}
func rows(x raw) []fields {
	var r []fields
	if json.Unmarshal(x, &r) != nil {
		return nil
	}
	return r
}
func eq(x raw, v any) bool        { b, e := json.Marshal(v); return e == nil && Equivalent(b, x) }
func fingerprint(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func (c *wireCodec) Verify(route, query string, body raw, v Conversation) error {
	expected := "none"
	if c.policy.Query != "" {
		expected = "beta"
	}
	if route != c.policy.Path || query != expected {
		return ErrAuxiliary
	}
	var x fields
	if err := StrictDecode(body, &x); err != nil {
		return fmt.Errorf("model envelope: %w: %w", ErrRequest, err)
	}
	if v.Input.Model != c.label || !eq(x["stream"], true) {
		return &RequestFault{"settings"}
	}
	if c.policy.ID == "claude" {
		return c.messages(x, v)
	}
	return c.responses(x, v)
}

func (c *wireCodec) tools(wire []fields, want []Definition) bool {
	if wire == nil {
		return false
	}
	seen := map[string]bool{}
	check := func(t fields, field string) bool {
		name := str(t["name"])
		if seen[name] {
			return false
		}
		seen[name] = true
		for _, d := range want {
			if name == c.ToolName(d.Name) {
				return eq(t["description"], d.Description) && c.matchesSchema(t[field], d.Schema)
			}
		}
		return false
	}
	namespace := false
	for _, t := range wire {
		if c.policy.ID == "claude" {
			if !names(t, "name description input_schema cache_control") || !check(t, "input_schema") {
				return false
			}
		} else if str(t["type"]) == "namespace" && str(t["name"]) == "mcp__tools" {
			if namespace || rows(t["tools"]) == nil || !names(t, "name type description tools") {
				return false
			}
			namespace = true
			for _, f := range rows(t["tools"]) {
				if !names(f, "name description parameters type strict") || !eq(f["type"], "function") || !check(f, "parameters") {
					return false
				}
			}
		} else if !names(t, "name description parameters type strict") || !eq(t["type"], "function") || !slices.Contains(c.policy.Discard, str(t["name"])) {
			return false
		}
	}
	return len(seen) == len(want)
}

var (
	billing     = regexp.MustCompile(`^x-anthropic-billing-header: cc_version=2\.1\.346\.[a-zA-Z0-9]+; cc_entrypoint=sdk-cli;$`)
	kernel      = regexp.MustCompile(`OS Version: Linux [A-Za-z0-9._+-]+`)
	counter     = regexp.MustCompile(`^<system-reminder>\n<total_tokens>[0-9]+ tokens left</total_tokens>\n</system-reminder>$`)
	dateWrapper = regexp.MustCompile(`^<system-reminder>\nToday's date is [0-9]{4}-[0-9]{2}-[0-9]{2}\.\n</system-reminder>\n$`)
	wall        = regexp.MustCompile(`^Wall time: [0-9]+(?:\.[0-9]+)? seconds\nOutput:$`)
)

func textBlock(b fields) bool {
	return names(b, "type text cache_control") && eq(b["type"], "text") && b["text"] != nil && (b["cache_control"] == nil || eq(b["cache_control"], record{"type": "ephemeral"}))
}
func (c *wireCodec) messages(x fields, v Conversation) error {
	if !names(x, "model messages system tools metadata max_tokens thinking temperature output_config stream") || !eq(x["model"], c.label) || !eq(x["thinking"], record{"type": "disabled"}) {
		return &RequestFault{"settings"}
	}
	var n int
	if json.Unmarshal(x["max_tokens"], &n) != nil || n < 1 || n > v.Input.MaxTokens {
		return &RequestFault{"tokens"}
	}
	sys := rows(x["system"])
	if len(sys) != 3 || !textBlock(sys[0]) || !textBlock(sys[1]) || !textBlock(sys[2]) || !billing.MatchString(str(sys[0]["text"])) || !eq(sys[1]["text"], "You are a Claude agent, built on Anthropic's Claude Agent SDK.") || !eq(sys[2]["text"], v.Input.Instructions) {
		return &RequestFault{"instructions"}
	}
	if !c.tools(rows(x["tools"]), v.Input.Tools) {
		return &RequestFault{"tools"}
	}
	messages := rows(x["messages"])
	if len(messages) < 1+2*len(v.History) {
		return ErrCompaction
	}
	if len(messages) != 1+2*len(v.History) {
		return &RequestFault{"history"}
	}
	for i, m := range messages {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		if !names(m, "role content") || !eq(m["role"], role) {
			return &RequestFault{"role"}
		}
	}
	parts := rows(messages[0]["content"])
	if len(parts) != 4+len(v.Input.Parts) {
		return &RequestFault{"content"}
	}
	for _, part := range parts {
		if !textBlock(part) {
			return &RequestFault{"text"}
		}
	}
	if fingerprint(kernel.ReplaceAllString(str(parts[0]["text"]), "OS Version: Linux KERNEL")) != "3bef95a6d9b97e4b91b28eddc871f8aaa040b19c9d07d640ba9e98404f8df5d5" || !eq(parts[1]["text"], "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>") || !counter.MatchString(str(parts[2]["text"])) || !dateWrapper.MatchString(str(parts[3]["text"])) {
		return &RequestFault{"reminders"}
	}
	for i, text := range v.Input.Parts {
		if !eq(parts[i+4]["text"], text) {
			return &RequestFault{"content"}
		}
	}
	for i, h := range v.History {
		call := h.Answer.Call
		blocks := rows(messages[1+2*i]["content"])
		if h.Answer.Text != "" {
			if len(blocks) == 0 || !textBlock(blocks[0]) || !eq(blocks[0]["text"], h.Answer.Text) {
				return &RequestFault{"assistant"}
			}
			blocks = blocks[1:]
		}
		if len(blocks) != 1 || !eq(blocks[0]["id"], call.ID) || !eq(blocks[0]["name"], c.ToolName(call.Name)) || !eq(blocks[0]["type"], "tool_use") || !Equivalent(blocks[0]["input"], call.Arguments) || !names(blocks[0], "type id name input cache_control") {
			return &RequestFault{"call"}
		}
		result := rows(messages[2+2*i]["content"])
		if len(result) != 1 || !eq(result[0]["type"], "tool_result") || !eq(result[0]["tool_use_id"], call.ID) || !names(result[0], "type tool_use_id content cache_control") {
			return &RequestFault{"result"}
		}
		content := rows(result[0]["content"])
		if len(content) != 2 || !textBlock(content[0]) || !textBlock(content[1]) || !eq(content[0]["text"], h.Result.Text+"\n") || !counter.MatchString(str(content[1]["text"])) {
			return &RequestFault{"result text"}
		}
	}
	return nil
}

func (c *wireCodec) responses(x fields, v Conversation) error {
	if !names(x, "model instructions input tools tool_choice parallel_tool_calls reasoning store stream include prompt_cache_key client_metadata") || !eq(x["model"], "gpt-4.1") || !eq(x["store"], false) {
		return &RequestFault{"settings"}
	}
	if !eq(x["instructions"], v.Input.Instructions) {
		return &RequestFault{"instructions"}
	}
	if !c.tools(rows(x["tools"]), v.Input.Tools) {
		return &RequestFault{"tools"}
	}
	items := rows(x["input"])
	if len(items) < 3 {
		return ErrCompaction
	}
	if len(v.Input.Parts) != 1 {
		return ErrInput
	}
	for i, m := range items[:3] {
		role := "user"
		if i == 0 {
			role = "developer"
		}
		blocks := rows(m["content"])
		if i == 0 {
			if len(blocks) != 2 || !eq(blocks[1]["type"], "input_text") || !names(blocks[1], "type text") || fingerprint(str(blocks[1]["text"])) != "29dad5ed6993c5e717376e0a1c84d54ab60ee593510916ac6cee4295e803315d" {
				return &RequestFault{"permissions"}
			}
			blocks = blocks[:1]
		}
		if !names(m, "type role id content") || !eq(m["type"], "message") || !eq(m["role"], role) || len(blocks) != 1 || !names(blocks[0], "type text") || !eq(blocks[0]["type"], "input_text") {
			return &RequestFault{"role"}
		}
		text := str(blocks[0]["text"])
		switch i {
		case 0:
			if fingerprint(text) != "9abda8efbba4e425f3f1aab5545525bb91f52d7910b7105bf239870f92a419df" {
				return &RequestFault{"skills"}
			}
		case 1:
			if fingerprint(dateValue.ReplaceAllString(text, "DATE")) != environmentHash {
				return &RequestFault{"environment"}
			}
		case 2:
			if text != v.Input.Parts[0]+"\n" {
				return &RequestFault{"content"}
			}
		}
	}
	items = items[3:]
	for _, h := range v.History {
		if h.Answer.Text != "" {
			if len(items) == 0 {
				return ErrCompaction
			}
			if !names(items[0], "type id role content phase") || !eq(items[0]["type"], "message") || !eq(items[0]["role"], "assistant") || !eq(items[0]["content"], []record{{"type": "output_text", "text": h.Answer.Text}}) {
				return &RequestFault{"assistant"}
			}
			items = items[1:]
		}
		if len(items) < 2 {
			return ErrCompaction
		}
		call := h.Answer.Call
		a, b := items[0], items[1]
		if !names(a, "type id name namespace call_id arguments") || !eq(a["type"], "function_call") || !eq(a["namespace"], "mcp__tools") || !eq(a["name"], call.Name) || !eq(a["call_id"], call.ID) || !Equivalent([]byte(str(a["arguments"])), call.Arguments) {
			return &RequestFault{"call"}
		}
		if !names(b, "type id call_id output") || !eq(b["type"], "function_call_output") || !eq(b["call_id"], call.ID) {
			return &RequestFault{"result"}
		}
		output := rows(b["output"])
		if len(output) != 2 || !names(output[0], "type text") || !names(output[1], "type text") || !eq(output[0]["type"], "input_text") || !wall.MatchString(str(output[0]["text"])) || !names(output[1], "type text") || !eq(output[1]["type"], "input_text") || !eq(output[1]["text"], h.Result.Text) {
			return &RequestFault{"result text"}
		}
		items = items[2:]
	}
	if len(items) != 0 {
		return &RequestFault{"history"}
	}
	return nil
}

var dateValue = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)

const environmentHash = "cbadf5a00996e159504ccb7099caf7da79b14ac957c28dd17dcdc474dfc7d943"

// The CLI drops specific schema constraints while converting MCP tools.
// Only its declaration is compared here. The provider always gets the original.
func (c *wireCodec) matchesSchema(wire, canonical raw) bool {
	if len(c.policy.OmittedSchemaKeywords) == 0 {
		return Equivalent(wire, canonical)
	}
	var schema map[string]any
	if StrictDecode(canonical, &schema) != nil || schema == nil {
		return false
	}
	var project func(map[string]any)
	project = func(node map[string]any) {
		for _, key := range c.policy.OmittedSchemaKeywords {
			delete(node, key)
		}
		if props, ok := node["properties"].(map[string]any); ok {
			for _, prop := range props {
				if child, ok := prop.(map[string]any); ok {
					project(child)
				}
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			project(items)
		}
	}
	project(schema)
	return eq(wire, schema)
}
