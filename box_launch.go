package agenttether

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The launch of an attempt's CLI: its arguments, environment and standard
// input, built once from the start frame and the pinned policy for both the
// container runner and insecure-dev. The two differ only in where the CLI
// runs, which BoxLaunchSite names: its environment, the command that reaches
// the tool relay and where a file may be written. How the process is then
// spawned, confined and killed is each box's own.

// boxCodexInstructionsFile is where the pinned Codex policies read the
// instructions inside a container.
const boxCodexInstructionsFile = "/tmp/cli/instructions.txt"

// BoxLaunchSite is what a launch depends on about where the CLI runs.
type BoxLaunchSite struct {
	// PolicyEnv is the policy's environment as it applies in this box.
	PolicyEnv []string
	// Relay is the command, with its arguments, the CLI starts as its MCP
	// tool server, and RelayEnv that command's environment in order. Unset
	// keeps the policy's pinned relay: the runner binary of the container.
	Relay    []string
	RelayEnv [][2]string
	// InstructionsFile is where the Codex instructions are written. Unset
	// keeps the path the policy pins.
	InstructionsFile string
	// SocketPath replaces {{SOCKET}} in a generic profile.
	SocketPath string
}

// BoxLaunch is one attempt's CLI invocation: the arguments after the
// executable, the policy and launch environment, the standard input without
// its trailing newline, and the files to write before the CLI starts.
type BoxLaunch struct {
	Args  []string
	Env   []string
	Stdin []byte
	Files map[string][]byte
}

// ValidWireModel reports whether a start frame's wire model is absent or a usable
// model name.
func ValidWireModel(wireModel string) bool {
	if wireModel == "" {
		return true
	}
	return strings.TrimSpace(wireModel) != "" && utf8.ValidString(wireModel) && !strings.ContainsRune(wireModel, 0)
}

// BuildBoxLaunch builds the attempt launch for the policy's launch adapter.
// It returns ErrStart for a malformed wire model or an unknown adapter and
// ErrInput for a Codex attempt whose seed and parts cannot be combined.
func BuildBoxLaunch(start Start, p Policy, endpoint string, site BoxLaunchSite) (BoxLaunch, error) {
	in := start.Input
	if !ValidWireModel(start.WireModel) {
		return BoxLaunch{}, ErrStart
	}
	launchModel := in.Model
	exactWireModel := false
	if start.WireModel != "" {
		launchModel = start.WireModel
		exactWireModel = true
	}
	switch p.LaunchAdapter() {
	case "claude":
		budget := in.EffectiveThinkingBudget()
		env := make([]string, 0, len(site.PolicyEnv)+4)
		replaced := false
		for _, entry := range site.PolicyEnv {
			if strings.HasPrefix(entry, "MAX_THINKING_TOKENS=") {
				entry = "MAX_THINKING_TOKENS=" + strconv.Itoa(budget)
				replaced = true
			}
			env = append(env, entry)
		}
		if !replaced {
			env = append(env, "MAX_THINKING_TOKENS="+strconv.Itoa(budget))
		}
		if budget > 0 {
			// For newer models the CLI otherwise asks for adaptive thinking,
			// which names no budget, and wire verification refuses a request
			// that does not stay within the authorized one.
			const adaptiveOff = "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING="
			env = slices.DeleteFunc(env, func(entry string) bool { return strings.HasPrefix(entry, adaptiveOff) })
			env = append(env, adaptiveOff+"1")
		}
		env = append(env, ClaudeLaunchEnv(endpoint, launchModel, in.MaxTokens)...)
		args, err := claudePolicyArgs(p.Args, site)
		if err != nil {
			return BoxLaunch{}, err
		}
		args = append(args, ClaudeLaunchArgs(p.Prefix, in.Tools, true, in.Instructions, launchModel)...)
		parts := AttemptEffectiveParts(in)
		for _, att := range in.Attachments {
			parts = append(parts, att.Reference())
		}
		stdin, err := FormatClaudeUserMessage(parts)
		if err != nil {
			return BoxLaunch{}, err
		}
		return BoxLaunch{Args: args, Env: env, Stdin: bytes.TrimSuffix(stdin, []byte("\n"))}, nil
	case "codex":
		if !CodexPartsValid(len(in.Seed), len(in.Parts)) {
			return BoxLaunch{}, ErrInput
		}
		resolved, _ := ResolveCodexModelArgs(p.Args, launchModel, start.ModelNeutral || exactWireModel, exactWireModel)
		args := append([]string(nil), resolved...)
		instructions := boxCodexInstructionsFile
		if site.InstructionsFile != "" {
			instructions = site.InstructionsFile
			for i, a := range args {
				if strings.HasPrefix(a, "model_instructions_file=") {
					args[i] = "model_instructions_file=" + strconv.Quote(instructions)
				}
			}
		}
		if effort := in.CodexReasoningEffort(); effort != "none" {
			args = append(args, "-c", `model_reasoning_effort="`+effort+`"`, "-c", `model_reasoning_summary="auto"`)
		} else {
			// Thinking is off, and the launch says so: left to its defaults
			// the pinned CLI requests a reasoning summary, which wire
			// verification refuses for an attempt that did not opt in.
			args = append(args, "-c", `model_reasoning_effort="none"`, "-c", `model_reasoning_summary="none"`)
		}
		args = append(args, CodexProviderArgs(endpoint, in.Tools, p.Disabled, site, defaultAttemptCLIRequestTimeoutMs, false)...)
		args = append(args, "-")
		return BoxLaunch{
			Args:  args,
			Env:   append([]string(nil), site.PolicyEnv...),
			Stdin: []byte(FormatCodexPrompt(in)),
			Files: map[string][]byte{instructions: []byte(in.Instructions)},
		}, nil
	case "generic":
		launchIn := in
		launchIn.Model = launchModel
		env := substituteLaunchPlaceholders(site.PolicyEnv, endpoint, site.SocketPath, launchIn)
		env = append(env, "AGENT_TETHER_ENDPOINT="+endpoint, "AGENT_TETHER_SOCKET="+site.SocketPath)
		stdin, err := json.Marshal(in)
		if err != nil {
			return BoxLaunch{}, err
		}
		return BoxLaunch{Args: substituteLaunchPlaceholders(p.Args, endpoint, site.SocketPath, launchIn), Env: env, Stdin: stdin}, nil
	default:
		return BoxLaunch{}, ErrStart
	}
}

const defaultAttemptCLIRequestTimeoutMs int64 = 600000

func substituteLaunchPlaceholders(values []string, endpoint, socketPath string, in Input) []string {
	replacer := strings.NewReplacer(
		"{{ENDPOINT}}", endpoint,
		"{{MODEL}}", in.Model,
		"{{MAX_TOKENS}}", strconv.Itoa(in.MaxTokens),
		"{{SOCKET}}", socketPath,
	)
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = replacer.Replace(v)
	}
	return out
}

// claudePolicyArgs returns the policy's arguments, with the MCP server
// configuration pointed at the site's relay when the site names one.
func claudePolicyArgs(policyArgs []string, site BoxLaunchSite) ([]string, error) {
	args := append([]string(nil), policyArgs...)
	if len(site.Relay) == 0 {
		return args, nil
	}
	server := map[string]any{"command": site.Relay[0]}
	if len(site.Relay) > 1 {
		server["args"] = site.Relay[1:]
	}
	if len(site.RelayEnv) > 0 {
		env := make(map[string]string, len(site.RelayEnv))
		for _, kv := range site.RelayEnv {
			env[kv[0]] = kv[1]
		}
		server["env"] = env
	}
	raw, err := json.Marshal(map[string]any{"mcpServers": map[string]any{"tools": server}})
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--mcp-config" {
			args[i+1] = string(raw)
			i++
		}
	}
	return args, nil
}

// ClaudeLaunchEnv is the environment a Claude launch adds to the policy's.
func ClaudeLaunchEnv(endpoint, model string, maxTokens int) []string {
	return []string{
		"ANTHROPIC_BASE_URL=" + endpoint,
		"ANTHROPIC_SMALL_FAST_MODEL=" + model,
		"CLAUDE_CODE_MAX_OUTPUT_TOKENS=" + strconv.Itoa(maxTokens),
	}
}

// ClaudeLaunchArgs are the arguments a Claude launch adds to the policy's:
// the allowed host tools, when allowToolList is set, the system prompt and
// the model.
func ClaudeLaunchArgs(prefix string, tools []Definition, allowToolList bool, instructions, model string) []string {
	var args []string
	if allowToolList && len(tools) > 0 {
		args = append(args, "--allowedTools")
		for _, tool := range tools {
			args = append(args, prefix+tool.Name)
		}
	}
	return append(args, claudeSystemPromptFlag+instructions, "--model="+model)
}

const (
	claudeSystemPromptFlag = "--system-prompt="
	// maxLaunchArg is the longest argument Linux passes to a program, its
	// terminating NUL included.
	maxLaunchArg = 128 << 10
	// MaxClaudeInstructions is the largest instructions text, in bytes, that a
	// Claude launch can carry. Codex reads its instructions from a file.
	MaxClaudeInstructions = maxLaunchArg - len(claudeSystemPromptFlag) - 1
)

// launchText reports whether s can be part of a program's arguments.
func launchText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// launchInstructionsFit refuses instructions that the codec's CLI could not be
// started with.
func launchInstructionsFit(codec Codec, instructions string) error {
	c, ok := codec.(*wireCodec)
	if ok && c.policy.LaunchAdapter() == "claude" && len(instructions) > MaxClaudeInstructions {
		return fmt.Errorf("instructions of %d bytes, at most %d fit a claude launch: %w", len(instructions), MaxClaudeInstructions, ErrSize)
	}
	return nil
}

// FormatClaudeUserMessage encodes parts as one stream-json user message,
// newline-terminated.
func FormatClaudeUserMessage(parts []string) ([]byte, error) {
	content := make([]map[string]string, 0, len(parts))
	for _, text := range parts {
		content = append(content, map[string]string{"type": "text", "text": text})
	}
	b, err := json.Marshal(map[string]any{
		"type":    "user",
		"message": map[string]any{"role": "user", "content": content},
	})
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// CodexProviderArgs are the arguments a Codex launch adds to the policy's:
// the MCP tool server reached through the site's relay with every host tool
// pre-approved, the local model provider at endpoint, and the disabled
// features. includeToolTimeout adds the tool timeout a session needs.
func CodexProviderArgs(endpoint string, tools []Definition, disabled []string, site BoxLaunchSite, requestTimeoutMs int64, includeToolTimeout bool) []string {
	approvals := make([]string, 0, len(tools))
	for _, tool := range tools {
		approvals = append(approvals, tool.Name+`={approval_mode="approve"}`)
	}
	relay := site.Relay
	if len(relay) == 0 {
		relay = []string{isolationEntrypoint}
	}
	parts := []string{"command=" + strconv.Quote(relay[0])}
	if len(relay) > 1 {
		quoted := make([]string, len(relay)-1)
		for i, a := range relay[1:] {
			quoted[i] = strconv.Quote(a)
		}
		parts = append(parts, "args=["+strings.Join(quoted, ",")+"]")
	}
	if len(site.RelayEnv) > 0 {
		env := make([]string, len(site.RelayEnv))
		for i, kv := range site.RelayEnv {
			env[i] = kv[0] + "=" + strconv.Quote(kv[1])
		}
		parts = append(parts, "env={"+strings.Join(env, ",")+"}")
	}
	parts = append(parts, "required=true", "enabled=true")
	if includeToolTimeout {
		toolTimeoutSec := (requestTimeoutMs + 999) / 1000
		parts = append(parts, "tool_timeout_sec="+strconv.FormatInt(toolTimeoutSec, 10))
	}
	parts = append(parts, "tools={"+strings.Join(approvals, ",")+"}")
	args := []string{
		"-c", "mcp_servers={tools={" + strings.Join(parts, ",") + "}}",
		"-c", `model_providers.local={name="Local",base_url="` + endpoint + `/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=` + strconv.FormatInt(requestTimeoutMs, 10) + `}`,
	}
	for _, name := range disabled {
		args = append(args, "--disable", name)
	}
	return args
}
