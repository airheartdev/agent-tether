package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestVerifyExecutableDigest(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-cli")
	content := []byte("pinned-binary-bytes")
	require.NoError(t, os.WriteFile(bin, content, 0500))
	sum := sha256.Sum256(content)
	goodHex := hex.EncodeToString(sum[:])

	require.NoError(t, verifyExecutable(bin, goodHex))
	require.ErrorIs(t, verifyExecutable(bin, "0000000000000000000000000000000000000000000000000000000000000000"), tether.ErrStart)
	require.Error(t, verifyExecutable(filepath.Join(dir, "missing"), goodHex))
}

func TestSharedProviderConfigurationPrimitives(t *testing.T) {
	claudePolicy, _, err := tether.LoadPolicy("claude")
	require.NoError(t, err)

	env := claudeLaunchEnv(claudePolicy.Env, "http://127.0.0.1:9999", "claude-sonnet-4-6", 4096)
	require.Contains(t, env, "HOME=/tmp/cli")
	require.Contains(t, env, "TMPDIR=/tmp/cli")
	require.Contains(t, env, "ANTHROPIC_BASE_URL=http://127.0.0.1:9999")
	require.Contains(t, env, "ANTHROPIC_SMALL_FAST_MODEL=claude-sonnet-4-6")
	require.Contains(t, env, "CLAUDE_CODE_MAX_OUTPUT_TOKENS=4096")

	tools := []tether.Definition{{Name: "lookup"}, {Name: "search"}}
	codexArgs := tether.CodexProviderArgs("http://127.0.0.1:9999", tools, []string{"browser_use", "apps"}, tether.BoxLaunchSite{}, 600000, false)
	require.Contains(t, codexArgs, `mcp_servers={tools={command="/agent-tether-runner",required=true,enabled=true,tools={lookup={approval_mode="approve"},search={approval_mode="approve"}}}}`)
	for _, arg := range codexArgs {
		require.NotContains(t, arg, "tool_timeout_sec", "attempt mode codex args must stay unchanged without session tool_timeout_sec")
	}
	require.Contains(t, codexArgs, `model_providers.local={name="Local",base_url="http://127.0.0.1:9999/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=600000}`)
	require.Contains(t, codexArgs, "--disable")
	require.Contains(t, codexArgs, "browser_use")
	require.Contains(t, codexArgs, "apps")
}

// TestSessionCLIConfigCarriesRequestTimeoutAboveMaxPause verifies that the host
// sets each profile's CLI request timeout above the maximum pause so a held
// call is never retried by the CLI.
func TestSessionCLIConfigCarriesRequestTimeoutAboveMaxPause(t *testing.T) {
	claudePolicy, _, err := tether.LoadPolicy("claude")
	require.NoError(t, err)
	codexPolicy, _, err := tether.LoadPolicy("codex")
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		maxPause time.Duration
	}{
		{"default_30m", tether.DefaultMaxPause},
		{"custom_45m", 45 * time.Minute},
		{"custom_subsecond_ceiling", 10*time.Minute + 500*time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeoutMs := tether.SessionCLIRequestTimeout(tc.maxPause).Milliseconds()
			require.Greater(t, timeoutMs, tc.maxPause.Milliseconds(), "session CLI request timeout must exceed maxPause")

			for _, envBase := range [][]string{claudePolicy.Env, claudePolicy.Session.NativeEnv} {
				env := claudeSessionLaunchEnv(envBase, "http://127.0.0.1:9999", "claude-sonnet-4-6", 4096, timeoutMs)
				apiMatches := 0
				for _, kv := range env {
					if kv == "API_TIMEOUT_MS="+strconv.FormatInt(timeoutMs, 10) {
						apiMatches++
					} else {
						require.NotRegexp(t, `^API_TIMEOUT_MS=`, kv, "stale API_TIMEOUT_MS must be replaced")
					}
				}
				require.Equal(t, 1, apiMatches, "Claude session config must carry exactly one API_TIMEOUT_MS above maxPause")
				require.Contains(t, env, "MCP_TOOL_TIMEOUT="+strconv.FormatInt(timeoutMs, 10))
				require.Contains(t, env, "CLAUDE_CODE_MAX_RETRIES=0")
			}

			tools := []tether.Definition{{Name: "lookup"}}
			codexArgs := codexSessionProviderArgs("http://127.0.0.1:9999", tools, codexPolicy.Disabled, timeoutMs)
			wantToolTimeoutSec := (timeoutMs + 999) / 1000
			require.Greater(t, wantToolTimeoutSec*1000, tc.maxPause.Milliseconds(), "Codex MCP tool_timeout_sec must exceed maxPause")
			wantMCP := `mcp_servers={tools={command="/agent-tether-runner",required=true,enabled=true,tool_timeout_sec=` + strconv.FormatInt(wantToolTimeoutSec, 10) + `,tools={lookup={approval_mode="approve"}}}}`
			wantProvider := `model_providers.local={name="Local",base_url="http://127.0.0.1:9999/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=` + strconv.FormatInt(timeoutMs, 10) + `}`
			require.Contains(t, codexArgs, wantMCP)
			require.Contains(t, codexArgs, wantProvider)
		})
	}

	t.Run("zero_timeout_defaults_above_default_max_pause", func(t *testing.T) {
		defaultTimeoutMs := tether.SessionCLIRequestTimeout(0).Milliseconds()
		defaultToolTimeoutSec := (defaultTimeoutMs + 999) / 1000
		require.Greater(t, defaultTimeoutMs, tether.DefaultMaxPause.Milliseconds())
		require.Greater(t, defaultToolTimeoutSec*1000, tether.DefaultMaxPause.Milliseconds())

		env := claudeSessionLaunchEnv(claudePolicy.Env, "http://127.0.0.1:9999", "claude-sonnet-4-6", 4096, 0)
		require.Contains(t, env, "API_TIMEOUT_MS="+strconv.FormatInt(defaultTimeoutMs, 10))
		require.Contains(t, env, "MCP_TOOL_TIMEOUT="+strconv.FormatInt(defaultTimeoutMs, 10))

		tools := []tether.Definition{{Name: "lookup"}}
		codexArgs := codexSessionProviderArgs("http://127.0.0.1:9999", tools, codexPolicy.Disabled, 0)
		require.Contains(t, codexArgs, `mcp_servers={tools={command="/agent-tether-runner",required=true,enabled=true,tool_timeout_sec=`+strconv.FormatInt(defaultToolTimeoutSec, 10)+`,tools={lookup={approval_mode="approve"}}}}`)
		require.Contains(t, codexArgs, `model_providers.local={name="Local",base_url="http://127.0.0.1:9999/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=`+strconv.FormatInt(defaultTimeoutMs, 10)+`}`)
	})

	t.Run("pinned_codex_cli_parses_session_mcp_tool_timeout_sec", func(t *testing.T) {
		codexBin, err := exec.LookPath("codex")
		if err != nil {
			t.Skip("codex CLI not found on PATH")
		}
		verOut, err := exec.Command(codexBin, "--version").CombinedOutput()
		if err != nil || !strings.Contains(string(verOut), codexPolicy.Version) {
			t.Skipf("codex CLI version %q does not match pinned %s", strings.TrimSpace(string(verOut)), codexPolicy.Version)
		}
		timeoutMs := tether.SessionCLIRequestTimeout(tether.DefaultMaxPause).Milliseconds()
		wantSec := float64((timeoutMs + 999) / 1000)
		tools := []tether.Definition{{Name: "lookup"}}
		codexArgs := codexSessionProviderArgs("http://127.0.0.1:9999", tools, codexPolicy.Disabled, timeoutMs)
		var mcpOverride string
		for i := 0; i+1 < len(codexArgs); i++ {
			if codexArgs[i] == "-c" && strings.HasPrefix(codexArgs[i+1], "mcp_servers=") {
				mcpOverride = codexArgs[i+1]
				break
			}
		}
		require.NotEmpty(t, mcpOverride)
		tmp := t.TempDir()
		cmd := exec.Command(codexBin, "-c", mcpOverride, "mcp", "get", "tools", "--json")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "CODEX_HOME=" + tmp}
		out, err := cmd.Output()
		require.NoError(t, err)
		var parsed struct {
			Name           string   `json:"name"`
			ToolTimeoutSec *float64 `json:"tool_timeout_sec"`
		}
		require.NoError(t, json.Unmarshal(out, &parsed))
		require.Equal(t, "tools", parsed.Name)
		require.NotNil(t, parsed.ToolTimeoutSec)
		require.Equal(t, wantSec, *parsed.ToolTimeoutSec)
	})
}
