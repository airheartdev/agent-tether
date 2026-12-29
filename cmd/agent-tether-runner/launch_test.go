package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestLoadRunnerPolicyIndependentDir(t *testing.T) {
	// Built-in policies load even when the runner profiles dir does not exist.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	wantP, wantDigest, err := tether.LoadPolicyForArch("claude", runtime.GOARCH)
	require.NoError(t, err)
	gotP, err := loadRunnerPolicy(missingDir, "claude", runtime.GOARCH, wantDigest)
	require.NoError(t, err)
	require.Equal(t, wantP, gotP)

	// Mismatched policy digest fails closed.
	_, err = loadRunnerPolicy(missingDir, "claude", runtime.GOARCH, "sha256:"+strings.Repeat("0", 64))
	require.ErrorIs(t, err, tether.ErrStart)

	// A digest bound to another architecture fails closed.
	otherArch := "amd64"
	if runtime.GOARCH == "amd64" {
		otherArch = "arm64"
	}
	if _, otherDigest, otherErr := tether.LoadPolicyForArch("claude", otherArch); otherErr == nil {
		_, err = loadRunnerPolicy(missingDir, "claude", runtime.GOARCH, otherDigest)
		require.ErrorIs(t, err, tether.ErrStart)
	}

	// Independently pinned runner-side third-party profile loads when digest matches.
	dir := t.TempDir()
	binHash := strings.Repeat("e", 64)
	raw := []byte(fmt.Sprintf(`{
  "id": "custom-agent",
  "version": "1.0.0",
  "codec": "custom-wire",
  "launch": "generic",
  "sha256": %q,
  "sha256_by_arch": {"amd64": %q, "arm64": %q},
  "executable": "/opt/custom-agent",
  "path": "/v1/custom",
  "query": "",
  "credential": "X-Api-Key",
  "value": "placeholder",
  "args": ["--endpoint", "{{ENDPOINT}}", "--model", "{{MODEL}}"],
  "env": ["CUSTOM_MODE=1"],
  "disabled": [],
  "discard": [],
  "prefix": "ext__"
}`, binHash, binHash, binHash))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "custom-agent.json"), raw, 0600))
	reg := tether.NewRegistry()
	require.NoError(t, reg.RegisterDir(dir))
	_, expectedDigest, err := reg.LoadForArch("custom-agent", runtime.GOARCH)
	require.NoError(t, err)

	customP, err := loadRunnerPolicy(dir, "custom-agent", runtime.GOARCH, expectedDigest)
	require.NoError(t, err)
	require.Equal(t, "custom-agent", customP.ID)
	require.Equal(t, "custom-wire", customP.CodecName())
	require.Equal(t, "generic", customP.LaunchAdapter())

	// Wrong digest for runner-side profile fails closed.
	_, err = loadRunnerPolicy(dir, "custom-agent", runtime.GOARCH, "sha256:"+strings.Repeat("1", 64))
	require.ErrorIs(t, err, tether.ErrStart)

	// Runner-side directory attempting to shadow a built-in profile fails closed.
	shadowDir := t.TempDir()
	shadow := strings.ReplaceAll(string(raw), `"custom-agent"`, `"claude"`)
	require.NoError(t, os.WriteFile(filepath.Join(shadowDir, "claude.json"), []byte(shadow), 0600))
	_, err = loadRunnerPolicy(shadowDir, "claude", runtime.GOARCH, wantDigest)
	require.ErrorIs(t, err, tether.ErrStart)

	// Runner-side profile with an unsupported credential header fails closed.
	badCredDir := t.TempDir()
	badCred := strings.ReplaceAll(string(raw), `"X-Api-Key"`, `"X-Custom-Key"`)
	require.NoError(t, os.WriteFile(filepath.Join(badCredDir, "custom-agent.json"), []byte(badCred), 0600))
	badCredDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(badCred)))
	_, err = loadRunnerPolicy(badCredDir, "custom-agent", runtime.GOARCH, badCredDigest)
	require.ErrorIs(t, err, tether.ErrStart)
}

func TestBuildLaunchSpecExplicitAdapters(t *testing.T) {
	in := tether.Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "custom-model-1",
		MaxTokens:    4096,
		MaxTurns:     2,
		Tools:        []tether.Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
	start := tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: in}

	t.Run("rejects_unknown_codec_without_explicit_launch_adapter", func(t *testing.T) {
		p := tether.Policy{
			ID:           "custom-agent",
			Codec:        "custom-wire",
			Executable:   "/opt/custom-agent",
			SHA256:       strings.Repeat("a", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		}
		_, err := buildLaunchSpec(start, p, "http://127.0.0.1:1234", "/tmp/cli/tools.sock")
		require.ErrorIs(t, err, tether.ErrStart)
	})

	t.Run("rejects_unknown_launch_adapter", func(t *testing.T) {
		p := tether.Policy{
			ID:           "custom-agent",
			Codec:        "claude",
			Launch:       "unknown-adapter",
			Executable:   "/opt/custom-agent",
			SHA256:       strings.Repeat("a", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		}
		_, err := buildLaunchSpec(start, p, "http://127.0.0.1:1234", "/tmp/cli/tools.sock")
		require.ErrorIs(t, err, tether.ErrStart)
	})

	t.Run("generic_launch_adapter", func(t *testing.T) {
		p := tether.Policy{
			ID:           "custom-agent",
			Codec:        "custom-wire",
			Launch:       "generic",
			Executable:   "/opt/custom-agent",
			SHA256:       strings.Repeat("a", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
			Args:         []string{"--endpoint={{ENDPOINT}}", "--model", "{{MODEL}}", "--tokens={{MAX_TOKENS}}"},
			Env:          []string{"CUSTOM_URL={{ENDPOINT}}", "CUSTOM_SOCK={{SOCKET}}"},
		}
		spec, err := buildLaunchSpec(start, p, "http://127.0.0.1:4321", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Equal(t, []string{
			"cli", "runc", "/opt/custom-agent",
			"--endpoint=http://127.0.0.1:4321", "--model", "custom-model-1", "--tokens=4096",
		}, spec.args)
		require.Contains(t, spec.env, "AGENT_TETHER_ENDPOINT=http://127.0.0.1:4321")
		require.Contains(t, spec.env, "AGENT_TETHER_SOCKET=/tmp/cli/tools.sock")
		require.Contains(t, spec.env, "CUSTOM_URL=http://127.0.0.1:4321")
		require.Contains(t, spec.env, "CUSTOM_SOCK=/tmp/cli/tools.sock")
		require.Empty(t, spec.files)
		var decoded tether.Input
		require.NoError(t, tether.StrictDecode(spec.stdin, &decoded))
		require.Equal(t, in, decoded)
	})

	t.Run("claude_launch_adapter_via_codec", func(t *testing.T) {
		p, _, err := tether.LoadPolicy("claude")
		require.NoError(t, err)
		spec, err := buildLaunchSpec(start, p, "http://127.0.0.1:5000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, spec.env, "ANTHROPIC_BASE_URL=http://127.0.0.1:5000")
		require.Contains(t, spec.args, "--model=custom-model-1")
	})

	t.Run("codex_launch_adapter_via_codec", func(t *testing.T) {
		p, _, err := tether.LoadPolicy("codex")
		require.NoError(t, err)
		// Default launch preserves the built-in policy's pinned -m gpt-4.1 flag.
		spec, err := buildLaunchSpec(start, p, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, spec.args, "gpt-4.1")
		require.NotContains(t, spec.args, "custom-model-1")
		require.Equal(t, []byte("Do research."), spec.files["/tmp/cli/instructions.txt"])
		require.Equal(t, []byte("Hello"), spec.stdin)

		// Explicitly opting into neutral launch substitutes the attempt's model.
		neutralStart := start
		neutralStart.ModelNeutral = true
		neutralSpec, err := buildLaunchSpec(neutralStart, p, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, neutralSpec.args, "custom-model-1")
		require.NotContains(t, neutralSpec.args, "gpt-4.1")

		// An unrelated {{MODEL}} placeholder must still append -m <model> when no model flag is present.
		unrelatedNoFlag := p
		unrelatedNoFlag.Args = []string{"exec", "-c", `profile_tag="{{MODEL}}"`, "--json"}
		unrelatedSpec, err := buildLaunchSpec(start, unrelatedNoFlag, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, unrelatedSpec.args, `profile_tag="custom-model-1"`)
		require.Contains(t, unrelatedSpec.args, "-m")
		require.Contains(t, unrelatedSpec.args, "custom-model-1")

		// An unrelated {{MODEL}} placeholder alongside an explicit model flag substitutes both without duplicating -m.
		unrelatedWithFlag := p
		unrelatedWithFlag.Args = []string{"exec", "--tag={{MODEL}}", "-m", "openai/{{MODEL}}", "--json"}
		unrelatedFlagSpec, err := buildLaunchSpec(start, unrelatedWithFlag, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, unrelatedFlagSpec.args, "--tag=custom-model-1")
		require.Contains(t, unrelatedFlagSpec.args, "openai/custom-model-1")
		mCount := 0
		for _, a := range unrelatedFlagSpec.args {
			if a == "-m" {
				mCount++
			}
		}
		require.Equal(t, 1, mCount)
	})

	t.Run("wire_model_override_applies_consistently_across_adapters", func(t *testing.T) {
		overrideStart := start
		overrideStart.WireModel = "wire-override-model"

		// Codex pinned flag is replaced by Start.WireModel even when ModelNeutral is false.
		codexPinned, _, err := tether.LoadPolicy("codex")
		require.NoError(t, err)
		specCodexPinned, err := buildLaunchSpec(overrideStart, codexPinned, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, specCodexPinned.args, "wire-override-model")
		require.NotContains(t, specCodexPinned.args, "gpt-4.1")
		require.NotContains(t, specCodexPinned.args, "custom-model-1")

		// Codex policy without model flag appends -m <WireModel>.
		codexNoFlag := codexPinned
		codexNoFlag.Args = []string{"exec", "--json"}
		specCodexNoFlag, err := buildLaunchSpec(overrideStart, codexNoFlag, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, specCodexNoFlag.args, "-m")
		require.Contains(t, specCodexNoFlag.args, "wire-override-model")

		// Codex partial template replaces the whole flag value with the exact wire model.
		codexPartial := codexPinned
		codexPartial.Args = []string{"exec", "-m", "openai/{{MODEL}}", "--json"}
		specCodexPartial, err := buildLaunchSpec(overrideStart, codexPartial, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, specCodexPartial.args, "wire-override-model")
		require.NotContains(t, specCodexPartial.args, "openai/wire-override-model")

		// Claude uses Start.WireModel for both --model and ANTHROPIC_SMALL_FAST_MODEL.
		claudeP, _, err := tether.LoadPolicy("claude")
		require.NoError(t, err)
		specClaude, err := buildLaunchSpec(overrideStart, claudeP, "http://127.0.0.1:5000", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, specClaude.args, "--model=wire-override-model")
		require.Contains(t, specClaude.env, "ANTHROPIC_SMALL_FAST_MODEL=wire-override-model")

		// Generic adapter substitutes Start.WireModel into {{MODEL}} placeholders while preserving Input on stdin.
		genericP := tether.Policy{
			ID:           "custom-agent",
			Codec:        "custom-wire",
			Launch:       "generic",
			Executable:   "/opt/custom-agent",
			SHA256:       strings.Repeat("a", 64),
			SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
			Args:         []string{"--model={{MODEL}}"},
			Env:          []string{"MODEL={{MODEL}}"},
		}
		specGeneric, err := buildLaunchSpec(overrideStart, genericP, "http://127.0.0.1:4321", "/tmp/cli/tools.sock")
		require.NoError(t, err)
		require.Contains(t, specGeneric.args, "--model=wire-override-model")
		require.Contains(t, specGeneric.env, "MODEL=wire-override-model")
		var decoded tether.Input
		require.NoError(t, tether.StrictDecode(specGeneric.stdin, &decoded))
		require.Equal(t, in.Model, decoded.Model)

		// Invalid whitespace or NUL wire_model fails closed with ErrStart.
		for _, bad := range []string{"   ", "bad\x00model"} {
			badStart := start
			badStart.WireModel = bad
			_, err := buildLaunchSpec(badStart, codexPinned, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
			require.ErrorIs(t, err, tether.ErrStart)
		}
	})
}

func TestBuildLaunchSpecClaudeThinkingBudget(t *testing.T) {
	customClaude := tether.Policy{
		ID:           "claude-custom",
		Codec:        "claude",
		Executable:   "/opt/claude",
		SHA256:       strings.Repeat("a", 64),
		SHA256ByArch: map[string]string{"amd64": strings.Repeat("a", 64)},
		Prefix:       "mcp__tools__",
	}
	baseIn := tether.Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    8192,
		MaxTurns:     2,
	}

	// Thinking disabled enforces MAX_THINKING_TOKENS=0 even when omitted from policy env.
	specOff, err := buildLaunchSpec(tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: baseIn}, customClaude, "http://127.0.0.1:5000", "/tmp/cli/tools.sock")
	require.NoError(t, err)
	require.Contains(t, specOff.env, "MAX_THINKING_TOKENS=0")
	require.NotContains(t, specOff.env, "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING=1")

	// Default thinking budget uses 1024 capped by MaxTokens.
	inDefault := baseIn
	inDefault.Thinking = &tether.ThinkingConfig{Enabled: true}
	specDefault, err := buildLaunchSpec(tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: inDefault}, customClaude, "http://127.0.0.1:5000", "/tmp/cli/tools.sock")
	require.NoError(t, err)
	require.Contains(t, specDefault.env, "MAX_THINKING_TOKENS=1024")
	// Adaptive thinking names no budget, so the CLI must not choose it.
	require.Contains(t, specDefault.env, "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING=1")

	inSmall := inDefault
	inSmall.MaxTokens = 512
	specSmall, err := buildLaunchSpec(tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: inSmall}, customClaude, "http://127.0.0.1:5000", "/tmp/cli/tools.sock")
	require.NoError(t, err)
	require.Contains(t, specSmall.env, "MAX_THINKING_TOKENS=512")

	inExplicit := baseIn
	inExplicit.Thinking = &tether.ThinkingConfig{Enabled: true, BudgetTokens: 2048}
	specExplicit, err := buildLaunchSpec(tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: inExplicit}, customClaude, "http://127.0.0.1:5000", "/tmp/cli/tools.sock")
	require.NoError(t, err)
	require.Contains(t, specExplicit.env, "MAX_THINKING_TOKENS=2048")
}

func TestBuildLaunchSpecCodexReasoning(t *testing.T) {
	p, _, err := tether.LoadPolicy("codex")
	require.NoError(t, err)
	baseIn := tether.Input{
		Instructions: "Do research.",
		Parts:        []string{"Hello"},
		Model:        "gpt-5",
		MaxTokens:    8192,
		MaxTurns:     2,
	}

	// With thinking off the launch says so explicitly: left to its defaults,
	// the pinned CLI asks for a reasoning summary, which wire verification
	// refuses for an attempt that did not opt in to thinking.
	t.Run("disabled_launches_with_explicit_no_reasoning", func(t *testing.T) {
		wantArgs := append([]string{"cli", "runc", p.Executable}, p.Args...)
		wantArgs = append(wantArgs,
			"-c", `model_reasoning_effort="none"`, "-c", `model_reasoning_summary="none"`,
			"-c", `mcp_servers={tools={command="/agent-tether-runner",required=true,enabled=true,tools={}}}`,
			"-c", `model_providers.local={name="Local",base_url="http://127.0.0.1:6000/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=600000}`,
		)
		for _, name := range p.Disabled {
			wantArgs = append(wantArgs, "--disable", name)
		}
		wantArgs = append(wantArgs, "-")

		for _, tc := range []struct {
			name     string
			thinking *tether.ThinkingConfig
		}{
			{"nil_thinking", nil},
			{"explicit_disabled", &tether.ThinkingConfig{Enabled: false}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := baseIn
				in.Thinking = tc.thinking
				spec, err := buildLaunchSpec(tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: in}, p, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
				require.NoError(t, err)
				require.Equal(t, wantArgs, spec.args)
			})
		}
	})

	t.Run("opt_in_qualifies_effort_and_summary", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			budget     int
			wantEffort string
		}{
			{"default_low", 0, "low"},
			{"medium", 2048, "medium"},
			{"high", 8192, "high"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				in := baseIn
				in.Thinking = &tether.ThinkingConfig{Enabled: true, BudgetTokens: tc.budget}
				spec, err := buildLaunchSpec(tether.Start{Kind: "start", Protocol: tether.ProtocolVersion, Runtime: "runc", Input: in}, p, "http://127.0.0.1:6000", "/tmp/cli/tools.sock")
				require.NoError(t, err)
				require.Contains(t, spec.args, `model_reasoning_effort="`+tc.wantEffort+`"`)
				require.Contains(t, spec.args, `model_reasoning_summary="auto"`)
			})
		}
	})
}

// The runner prepares for the sandbox-local tools the host names in the start
// frame, not for whatever the policy would allow: a host tool that shares a
// local tool's name needs no code-mode confinement. A name the pinned policy
// does not allow locally refuses the start.
func TestLocalToolNeedsComeFromTheStartFrame(t *testing.T) {
	p := tether.Policy{LocalTools: []string{tether.LocalToolWriteScratch, tether.LocalToolExecPython}}

	local, python, ok := localToolNeeds(p, nil)
	require.True(t, ok)
	require.False(t, local, "a code-capable policy alone asks for nothing")
	require.False(t, python)

	local, python, ok = localToolNeeds(p, []string{tether.LocalToolWriteScratch})
	require.True(t, ok)
	require.True(t, local)
	require.False(t, python, "a narrowed set does not ask for exec_python")

	local, python, ok = localToolNeeds(p, []string{tether.LocalToolExecPython})
	require.True(t, ok)
	require.True(t, local)
	require.True(t, python)

	_, _, ok = localToolNeeds(tether.Policy{}, []string{tether.LocalToolWriteScratch})
	require.False(t, ok, "the policy does not allow it")
}
