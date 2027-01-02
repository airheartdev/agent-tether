package agenttether

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

func unsetProductionEnv(t *testing.T) {
	t.Helper()
	t.Setenv(ProductionEnvVar, "")
	require.NoError(t, os.Unsetenv(ProductionEnvVar))
}

func TestProductionConfigsRejectInsecureDev(t *testing.T) {
	unsetProductionEnv(t)
	digest := "sha256:" + strings.Repeat("b", 64)
	cfg := Config{Image: digest, Heartbeat: 100 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	// Builtin production constructor rejects insecure-dev.
	_, err := Builtin("claude", insecureDevForTest, "claude-sonnet-4-6", cfg)
	require.ErrorIs(t, err, ErrConfig)

	// Docker starter rejects insecure-dev.
	_, err = (Docker{}).Start(t.Context(), Isolation{
		Runtime:  insecureDevForTest,
		Image:    digest,
		Lease:    2 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	})
	require.ErrorIs(t, err, ErrConfig)

	// NewInsecureDevStarter requires explicit confirmation.
	_, err = NewInsecureDevStarter(InsecureDevOptions{})
	require.ErrorIs(t, err, ErrConfig)
	require.ErrorIs(t, err, ErrInsecureDev)

	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		WarningWriter:      io.Discard,
	})
	require.NoError(t, err)

	// Without the operator's opt-in, admission refuses insecure-dev, and a
	// profile cannot be built for it from another runtime.
	_, err = RuntimePolicy{AllowRunc: true}.Admit(RuntimeInsecureDev)
	require.ErrorIs(t, err, ErrConfig)
	require.ErrorIs(t, err, ErrInsecureDev)
	for _, other := range []AdmittedRuntime{runscForTest, runcForTest} {
		_, err = InsecureDevProfile("claude", other, "claude-sonnet-4-6", cfg, starter)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrInsecureDev)
	}
	admitted, err := RuntimePolicy{AllowInsecureDev: true}.Admit(RuntimeInsecureDev)
	require.NoError(t, err)
	require.Equal(t, insecureDevForTest, admitted)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: insecureDevForTest,
			Config:  cfg,
			Codec:   syntheticCodec{},
			Starter: starter,
		},
		Model:     finalModel,
		Tool:      noTool,
		Authority: &grant{},
	}

	// AGENT_TETHER_PRODUCTION=1 blocks an insecure-dev runtime that was admitted earlier.
	t.Setenv(ProductionEnvVar, "1")
	_, err = h.Run(ctx, sample())
	require.ErrorIs(t, err, ErrConfig)
	require.ErrorIs(t, err, ErrInsecureDev)

	// InsecureDevStarter rejects production runtimes.
	unsetProductionEnv(t)
	_, err = starter.Start(ctx, Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    2 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	})
	require.ErrorIs(t, err, ErrConfig)
}

func TestDetectLinuxVM(t *testing.T) {
	// Explicit DOCKER_HOST takes precedence.
	vm, ok := detectLinuxVM("darwin", "/Users/dev", "unix:///custom/docker.sock", func(string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	})
	require.True(t, ok)
	require.Equal(t, "env", vm.Provider)
	require.Equal(t, "unix:///custom/docker.sock", vm.DockerHost)

	// macOS Colima detection.
	dir := t.TempDir()
	colimaSock := filepath.Join(dir, ".colima", "default", "docker.sock")
	require.NoError(t, os.MkdirAll(filepath.Dir(colimaSock), 0700))
	require.NoError(t, os.WriteFile(colimaSock, nil, 0600))
	vm, ok = detectLinuxVM("darwin", dir, "", os.Stat)
	require.True(t, ok)
	require.Equal(t, "colima", vm.Provider)
	require.Equal(t, "unix://"+colimaSock, vm.DockerHost)

	// macOS Lima detection when Colima is absent.
	limaDir := t.TempDir()
	limaSock := filepath.Join(limaDir, ".lima", "docker", "sock", "docker.sock")
	require.NoError(t, os.MkdirAll(filepath.Dir(limaSock), 0700))
	require.NoError(t, os.WriteFile(limaSock, nil, 0600))
	vm, ok = detectLinuxVM("darwin", limaDir, "", os.Stat)
	require.True(t, ok)
	require.Equal(t, "lima", vm.Provider)
	require.Equal(t, "unix://"+limaSock, vm.DockerHost)

	// Windows Docker Desktop named pipe fallback.
	vm, ok = detectLinuxVM("windows", `C:\Users\dev`, "", func(p string) (os.FileInfo, error) {
		if p == `\\.\pipe\docker_engine` {
			return nil, nil
		}
		return nil, os.ErrNotExist
	})
	require.True(t, ok)
	require.Equal(t, "docker-desktop", vm.Provider)
	require.Equal(t, "npipe:////./pipe/docker_engine", vm.DockerHost)
}

// TestInsecureDevLocalAttempt runs a complete local attempt on the developer machine
// (macOS, Windows, or Linux without Docker), exercising the loopback listener, placeholder
// credentials, tool execution, and host-owned model boundary (G1-G6).
func TestInsecureDevLocalAttempt(t *testing.T) {
	srcDir := t.TempDir()
	binName := "stub-dev-cli"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	scriptPath := filepath.Join(srcDir, binName)
	src := `package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(9)
}

func main() {
	if k := os.Getenv("ANTHROPIC_API_KEY"); k != "" && k != "placeholder" {
		fatal("host credential leaked")
	}
	endpoint := os.Getenv("AGENT_TETHER_ENDPOINT")
	sockNet := os.Getenv("AGENT_TETHER_TOOL_NETWORK")
	if sockNet == "" {
		sockNet = "unix"
	}
	sockAddr := os.Getenv("AGENT_TETHER_TOOL_SOCKET")

	infer := func() string {
		req, err := http.NewRequest(http.MethodPost, endpoint+"/inference", bytes.NewBufferString(` + "`" + `{"valid":true}` + "`" + `))
		if err != nil {
			fatal(err.Error())
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Api-Key", "placeholder")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fatal(err.Error())
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			fatal(string(b))
		}
		return string(b)
	}

	first := infer()
	if !strings.Contains(first, "tool_call") {
		fatal("unexpected first reply: " + first)
	}

	conn, err := net.DialTimeout(sockNet, sockAddr, 5*time.Second)
	if err != nil {
		fatal("dial tool socket: " + err.Error())
	}
	rpc := ` + "`" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"query":"local"}}}` + "`" + ` + "\n"
	if _, err := io.WriteString(conn, rpc); err != nil {
		fatal(err.Error())
	}
	reply, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		fatal(err.Error())
	}
	var parsed struct {
		Result struct {
			Content []struct {
				Text string ` + "`" + `json:"text"` + "`" + `
			} ` + "`" + `json:"content"` + "`" + `
			IsError bool ` + "`" + `json:"isError"` + "`" + `
		} ` + "`" + `json:"result"` + "`" + `
	}
	if err := json.Unmarshal(reply, &parsed); err != nil || len(parsed.Result.Content) == 0 || parsed.Result.Content[0].Text != "dev-tool-result" {
		fatal("bad tool reply: " + string(reply))
	}
	// The host tool reported failure, so the CLI must see a tool error.
	if !parsed.Result.IsError {
		fatal("tool error flag lost: " + string(reply))
	}

	second := infer()
	if !strings.Contains(second, "dev-final") {
		fatal("unexpected second reply: " + second)
	}
}
`
	testbin.BuildSource(t, scriptPath, src)

	digest, err := DigestFile(scriptPath)
	require.NoError(t, err)

	var warnBuf bytes.Buffer
	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		Executable:         scriptPath,
		WarningWriter:      &warnBuf,
		Route:              "/inference",
		CredentialHeader:   "X-Api-Key",
		CredentialValue:    "placeholder",
	})
	require.NoError(t, err)

	// Canary host credential must NOT leak into the local dev child environment.
	t.Setenv("ANTHROPIC_API_KEY", "sk-secret-canary")
	unsetProductionEnv(t)

	// Limits above the defaults: the dev loop must check the start frame under
	// the limits the host negotiated, as the container runner does.
	cfg := Config{
		Image: digest, Heartbeat: 200 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second,
		Limits: Limits{MaxModelCalls: MaxTurns + 8, MaxOutputTokens: DefaultMaxOutputTokens + 1024},
	}
	var toolCalls []Call
	var turnCount int
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: insecureDevForTest,
			Config:  cfg,
			Codec:   devTestCodec{},
			Starter: starter,
		},
		Authority: &grant{},
		Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
			turnCount++
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"query":"local"}`)}}, CallbackError{}
			}
			return Answer{Text: "dev-final"}, CallbackError{}
		},
		Tool: func(_ context.Context, k Call) (ToolResult, CallbackError) {
			toolCalls = append(toolCalls, k)
			return ToolResult{Text: "dev-tool-result", IsError: true}, CallbackError{}
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	in := Input{
		Instructions: "Run locally.",
		Parts:        []string{"hello"},
		Model:        "dev-model",
		MaxTokens:    DefaultMaxOutputTokens + 1024,
		MaxTurns:     MaxTurns + 8,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
	res, err := h.Run(ctx, in)
	require.NoError(t, err)
	require.Equal(t, "dev-final", res.Text)
	require.Equal(t, 2, res.ModelCalls)
	require.Equal(t, 3, res.Calls)
	require.Len(t, toolCalls, 1)
	require.Equal(t, "lookup", toolCalls[0].Name)
	require.Contains(t, warnBuf.String(), "insecure-dev")
	_ = http.StatusOK
}

type devTestCodec struct{}

func (devTestCodec) Verify(route, query string, body json.RawMessage, _ Conversation) error {
	if route != "/inference" || query != "none" {
		return ErrAuxiliary
	}
	if !Equivalent(body, json.RawMessage(`{"valid":true}`)) {
		return ErrRequest
	}
	return nil
}
func (devTestCodec) Encode(a Answer) (json.RawMessage, error) {
	if a.Call != nil {
		return json.Marshal("event: tool_call\ndata: " + a.Call.Name + "\n\n")
	}
	return json.Marshal("event: final\ndata: " + a.Text + "\n\n")
}
func (devTestCodec) ToolName(name string) string { return name }

// TestInsecureDevClaudeAndCodexNativeRelayAndConfig verifies that both builtin profiles
// (claude and codex) receive native MCP relay configuration (never /agent-tether-runner),
// rewritten temp/home paths, full provider launch flags, and working cross-platform
// tool + inference relay over stdin/stdout and loopback HTTP on macOS, Linux, and Windows.
func TestInsecureDevClaudeAndCodexNativeRelayAndConfig(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-canary-secret")
	t.Setenv("OPENAI_API_KEY", "sk-openai-canary")
	unsetProductionEnv(t)

	helperBin := buildDevProfileHelperCLI(t)
	digest, err := DigestFile(helperBin)
	require.NoError(t, err)

	for _, tc := range []struct {
		profile  string
		route    string
		query    string
		toolPref string
	}{
		{"claude", "/v1/messages", "beta", "mcp__tools__"},
		{"codex", "/v1/responses", "none", ""},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			starter, err := NewInsecureDevStarter(InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         helperBin,
				WarningWriter:      io.Discard,
			})
			require.NoError(t, err)

			// Give initial go-build of the default native dev relay room on a busy machine.
			cfg := Config{Image: digest, Heartbeat: time.Second, Lease: 30 * time.Second, Grace: 2 * time.Second}
			prof, err := InsecureDevProfile(tc.profile, insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
			require.NoError(t, err)
			// Swap codec to a profile-route-checking codec so the pure-Go test CLI
			// exercises the real profile policy, native relay, launch config, and HTTP boundary.
			prof.Codec = profileDevCodec{route: tc.route, query: tc.query, prefix: tc.toolPref}

			var toolCalls []Call
			h := Host{
				Profile:   prof,
				Authority: &grant{},
				Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
					if len(c.History) == 0 {
						return Answer{Call: &Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"topic":"native-relay"}`)}}, CallbackError{}
					}
					return Answer{Text: tc.profile + "-dev-ok"}, CallbackError{}
				},
				Tool: func(_ context.Context, k Call) (ToolResult, CallbackError) {
					toolCalls = append(toolCalls, k)
					return ToolResult{Text: tc.profile + "-tool-fact"}, CallbackError{}
				},
			}

			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			in := Input{
				Instructions: "Be concise.",
				Parts:        []string{"Check native relay"},
				Model:        "claude-sonnet-4-6",
				MaxTokens:    1024,
				MaxTurns:     4,
				Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object","properties":{"topic":{"type":"string"}}}`)}},
			}
			res, err := h.Run(ctx, in)
			require.NoError(t, err)
			require.Equal(t, tc.profile+"-dev-ok", res.Text)
			require.Equal(t, 2, res.ModelCalls)
			require.Len(t, toolCalls, 1)
			require.Equal(t, "lookup", toolCalls[0].Name)
		})
	}
}

type profileDevCodec struct {
	route, query, prefix string
}

func (c profileDevCodec) Verify(route, query string, body json.RawMessage, _ Conversation) error {
	if route != c.route || query != c.query {
		return ErrAuxiliary
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil || m["profile_ok"] != true {
		return ErrRequest
	}
	return nil
}
func (c profileDevCodec) Encode(a Answer) (json.RawMessage, error) {
	if a.Call != nil {
		return json.Marshal("event: call\ndata: " + a.Call.Name + "\n\n")
	}
	return json.Marshal("event: done\ndata: " + a.Text + "\n\n")
}
func (c profileDevCodec) ToolName(name string) string { return c.prefix + name }

func buildDevProfileHelperCLI(t *testing.T) string {
	t.Helper()
	srcDir := t.TempDir()
	binName := "fake-vendor-cli"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	outBin := filepath.Join(srcDir, binName)
	src := `package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}

func runMCP(command string, args []string, extraEnv map[string]string, wantToolResult string) {
	if command == "" || command == "/agent-tether-runner" {
		fatal("invalid relay command: " + command)
	}
	cmd := exec.Command(command, args...)
	cmd.Env = os.Environ()
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		fatal(err.Error())
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fatal(err.Error())
	}
	if err := cmd.Start(); err != nil {
		fatal("start relay: " + err.Error())
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	r := bufio.NewReader(stdout)
	send := func(line string) string {
		if _, err := io.WriteString(stdin, line+"\n"); err != nil {
			fatal("write relay: " + err.Error())
		}
		resp, err := r.ReadString('\n')
		if err != nil {
			fatal("read relay: " + err.Error())
		}
		return resp
	}
	// initialize
	initResp := send(` + "`" + `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "`" + `)
	if !strings.Contains(initResp, "protocolVersion") {
		fatal("bad initialize: " + initResp)
	}
	// notification (must be ignored without reply)
	if _, err := io.WriteString(stdin, ` + "`" + `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "`" + `+"\n"); err != nil {
		fatal(err.Error())
	}
	// tools/list
	listResp := send(` + "`" + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "`" + `)
	if !strings.Contains(listResp, "lookup") {
		fatal("bad tools/list: " + listResp)
	}
	// tools/call
	callResp := send(` + "`" + `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup","arguments":{"topic":"native-relay"}}}` + "`" + `)
	if !strings.Contains(callResp, wantToolResult) {
		fatal("bad tools/call: " + callResp)
	}
}

func infer(url, header, cred string) string {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(` + "`" + `{"profile_ok":true}` + "`" + `))
	if err != nil {
		fatal(err.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(header, cred)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fatal("http infer: " + err.Error())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		fatal(fmt.Sprintf("http %d: %s", resp.StatusCode, string(body)))
	}
	return string(body)
}

func main() {
	if os.Getenv("OPENAI_API_KEY") != "" {
		fatal("OPENAI_API_KEY leaked")
	}
	if k := os.Getenv("ANTHROPIC_API_KEY"); k != "" && k != "placeholder" {
		fatal("ANTHROPIC_API_KEY leaked: " + k)
	}
	stdinBytes, _ := io.ReadAll(os.Stdin)
	args := os.Args[1:]

	// Detect Claude vs Codex by launch arguments.
	if len(args) > 0 && args[0] == "exec" {
		// Codex mode
		if os.Getenv("CODEX_HOME") == "" || os.Getenv("CODEX_HOME") == "/tmp/cli" {
			fatal("CODEX_HOME not rewritten: " + os.Getenv("CODEX_HOME"))
		}
		if os.Getenv("LOCAL_CREDENTIAL") != "placeholder" {
			fatal("missing LOCAL_CREDENTIAL")
		}
		if args[len(args)-1] != "-" {
			fatal("codex missing '-' stdin arg")
		}
		if strings.TrimSpace(string(stdinBytes)) != "Check native relay" {
			fatal("codex received unexpected stdin: " + string(stdinBytes))
		}
		var instrFile, mcpCfg, providerCfg string
		var sawDisable bool
		for i := 0; i < len(args); i++ {
			if args[i] == "-c" && i+1 < len(args) {
				v := args[i+1]
				switch {
				case strings.HasPrefix(v, "model_instructions_file="):
					s, err := strconv.Unquote(strings.TrimPrefix(v, "model_instructions_file="))
					if err != nil {
						fatal("unquote instructions file: " + err.Error())
					}
					instrFile = s
				case strings.HasPrefix(v, "mcp_servers="):
					mcpCfg = v
				case strings.HasPrefix(v, "model_providers.local="):
					providerCfg = v
				}
			}
			if args[i] == "--disable" {
				sawDisable = true
			}
		}
		if !sawDisable {
			fatal("codex missing --disable flags")
		}
		instrData, err := os.ReadFile(instrFile)
		if err != nil || string(instrData) != "Be concise." {
			fatal("codex instructions file mismatch: " + instrFile)
		}
		if strings.Contains(mcpCfg, "/agent-tether-runner") {
			fatal("codex mcp_servers still references /agent-tether-runner")
		}
		cmdRe := regexp.MustCompile(` + "`" + `command=("(?:[^"\\]|\\.)*")` + "`" + `)
		cm := cmdRe.FindStringSubmatch(mcpCfg)
		if len(cm) < 2 {
			fatal("codex mcp_servers missing command: " + mcpCfg)
		}
		relayCmd, err := strconv.Unquote(cm[1])
		if err != nil {
			fatal(err.Error())
		}
		var relayArgs []string
		argsRe := regexp.MustCompile(` + "`" + `args=\[([^\]]*)\]` + "`" + `)
		if am := argsRe.FindStringSubmatch(mcpCfg); len(am) >= 2 && strings.TrimSpace(am[1]) != "" {
			qRe := regexp.MustCompile(` + "`" + `"(?:[^"\\]|\\.)*"` + "`" + `)
			for _, q := range qRe.FindAllString(am[1], -1) {
				u, err := strconv.Unquote(q)
				if err != nil {
					fatal(err.Error())
				}
				relayArgs = append(relayArgs, u)
			}
		}
		baseRe := regexp.MustCompile(` + "`" + `base_url="([^"]+)"` + "`" + `)
		bm := baseRe.FindStringSubmatch(providerCfg)
		if len(bm) < 2 {
			fatal("codex provider missing base_url: " + providerCfg)
		}
		respURL := bm[1] + "/responses"
		first := infer(respURL, "Authorization", "Bearer placeholder")
		if !strings.Contains(first, "lookup") {
			fatal("unexpected first reply: " + first)
		}
		runMCP(relayCmd, relayArgs, nil, "codex-tool-fact")
		second := infer(respURL, "Authorization", "Bearer placeholder")
		if !strings.Contains(second, "codex-dev-ok") {
			fatal("unexpected second reply: " + second)
		}
		return
	}

	// Claude mode
	if os.Getenv("CLAUDE_CODE_TMPDIR") == "" || os.Getenv("CLAUDE_CODE_TMPDIR") == "/tmp/cli" {
		fatal("CLAUDE_CODE_TMPDIR not rewritten: " + os.Getenv("CLAUDE_CODE_TMPDIR"))
	}
	baseURL := os.Getenv("ANTHROPIC_BASE_URL")
	if baseURL == "" {
		fatal("missing ANTHROPIC_BASE_URL")
	}
	var mcpRaw string
	for i := 0; i < len(args); i++ {
		if args[i] == "--mcp-config" && i+1 < len(args) {
			mcpRaw = args[i+1]
		}
	}
	if mcpRaw == "" || strings.Contains(mcpRaw, "/agent-tether-runner") {
		fatal("invalid claude --mcp-config: " + mcpRaw)
	}
	var parsed struct {
		MCPServers struct {
			Tools struct {
				Command string            ` + "`" + `json:"command"` + "`" + `
				Args    []string          ` + "`" + `json:"args"` + "`" + `
				Env     map[string]string ` + "`" + `json:"env"` + "`" + `
			} ` + "`" + `json:"tools"` + "`" + `
		} ` + "`" + `json:"mcpServers"` + "`" + `
	}
	if err := json.Unmarshal([]byte(mcpRaw), &parsed); err != nil {
		fatal("decode --mcp-config: " + err.Error())
	}
	var streamMsg struct {
		Type string ` + "`" + `json:"type"` + "`" + `
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdinBytes), &streamMsg); err != nil || streamMsg.Type != "user" {
		fatal("bad claude stdin: " + string(stdinBytes))
	}
	first := infer(baseURL+"/v1/messages?beta=true", "X-Api-Key", "placeholder")
	if !strings.Contains(first, "lookup") {
		fatal("unexpected first reply: " + first)
	}
	runMCP(parsed.MCPServers.Tools.Command, parsed.MCPServers.Tools.Args, parsed.MCPServers.Tools.Env, "claude-tool-fact")
	second := infer(baseURL+"/v1/messages?beta=true", "X-Api-Key", "placeholder")
	if !strings.Contains(second, "claude-dev-ok") {
		fatal("unexpected second reply: " + second)
	}
}
`
	return testbin.BuildSource(t, outBin, src)
}

// TestInsecureDevRealVendorCLI exercises real locally installed Claude and/or Codex
// binaries end-to-end through InsecureDevProfile and the real wireCodec when
// TETHER_DEV_CLAUDE or TETHER_DEV_CODEX is configured on macOS, Windows, or Linux.
// When TETHER_DEV_REQUIRE_REAL=1 (set in desktop CI), both binaries must be
// provisioned and pass end-to-end attempts.
func TestInsecureDevRealVendorCLI(t *testing.T) {
	requireReal := strings.TrimSpace(os.Getenv("TETHER_DEV_REQUIRE_REAL")) == "1"
	binaries := map[string]string{
		"claude": strings.TrimSpace(os.Getenv("TETHER_DEV_CLAUDE")),
		"codex":  strings.TrimSpace(os.Getenv("TETHER_DEV_CODEX")),
	}
	pinnedSHA := map[string]string{
		"claude": strings.TrimSpace(os.Getenv("TETHER_DEV_CLAUDE_SHA256")),
		"codex":  strings.TrimSpace(os.Getenv("TETHER_DEV_CODEX_SHA256")),
	}
	if requireReal {
		require.NotEmpty(t, binaries["claude"], "TETHER_DEV_CLAUDE must be provisioned when TETHER_DEV_REQUIRE_REAL=1")
		require.NotEmpty(t, binaries["codex"], "TETHER_DEV_CODEX must be provisioned when TETHER_DEV_REQUIRE_REAL=1")
	} else if binaries["claude"] == "" && binaries["codex"] == "" {
		t.Skip("Set TETHER_DEV_CLAUDE and/or TETHER_DEV_CODEX to run real local vendor CLI conformance.")
	}
	unsetProductionEnv(t)
	for _, profile := range []string{"claude", "codex"} {
		binPath := binaries[profile]
		if binPath == "" {
			continue
		}
		t.Run(profile, func(t *testing.T) {
			digest := pinnedSHA[profile]
			if digest != "" {
				if !strings.HasPrefix(digest, "sha256:") {
					digest = "sha256:" + digest
				}
			} else {
				var err error
				digest, err = DigestFile(binPath)
				require.NoError(t, err)
			}
			starter, err := NewInsecureDevStarter(InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         binPath,
				WarningWriter:      io.Discard,
			})
			require.NoError(t, err)
			cfg := Config{Image: digest, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
			p, err := InsecureDevProfile(profile, insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
			require.NoError(t, err)

			in := Input{
				Instructions: "Do research.",
				Parts:        []string{"Research"},
				Model:        "claude-sonnet-4-6",
				MaxTokens:    8192,
				MaxTurns:     2,
				Tools:        []Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)}},
			}
			var calls []Call
			h := Host{
				Profile:   p,
				Authority: &grant{},
				Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
					if len(c.History) == 0 {
						return Answer{Call: &Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"query":"test"}`)}}, CallbackError{}
					}
					return Answer{Text: "done"}, CallbackError{}
				},
				Tool: func(_ context.Context, k Call) (ToolResult, CallbackError) {
					calls = append(calls, k)
					return ToolResult{Text: "synthetic-result"}, CallbackError{}
				},
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			res, err := h.Run(ctx, in)
			require.NoError(t, err)
			require.Equal(t, "done", res.Text)
			require.Len(t, calls, 1)
			require.Equal(t, "lookup", calls[0].Name)
		})
	}
}

func TestDevRelayIgnoresPredictableTempPathAndUsesPrivateDir(t *testing.T) {
	poisoned := filepath.Join(os.TempDir(), devRelayBinaryName())
	poisonContent := []byte("#!/bin/sh\necho poisoned\nexit 99\n")
	require.NoError(t, os.WriteFile(poisoned, poisonContent, 0755))
	t.Cleanup(func() { _ = os.Remove(poisoned) })

	cmd, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
	require.NoError(t, err)
	require.Len(t, cmd, 1)

	relayPath := cmd[0]
	require.NotEqual(t, filepath.Clean(poisoned), filepath.Clean(relayPath), "must never trust or execute a predictable temp path")
	parentDir := filepath.Dir(relayPath)
	require.NotEqual(t, filepath.Clean(os.TempDir()), filepath.Clean(parentDir), "relay binary must live in a private subdirectory, not os.TempDir()")

	gotBytes, err := os.ReadFile(relayPath)
	require.NoError(t, err)
	require.NotEqual(t, poisonContent, gotBytes, "relay binary must be freshly built, not pre-planted content")

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(parentDir)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0700), dirInfo.Mode().Perm(), "relay parent directory must be private (0700)")
		binInfo, err := os.Stat(relayPath)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0700), binInfo.Mode().Perm(), "relay binary must be private (0700)")
	}
}

func TestInsecureDevAlwaysVerifiesDigestAndLaunchesPrivateCopy(t *testing.T) {
	unsetProductionEnv(t)

	buildTinyCLI := func(t *testing.T, outPath, body string) {
		t.Helper()
		testbin.BuildSource(t, outPath, body, "warm")
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "cli"+ext)
	tamperedPath := filepath.Join(dir, "tampered"+ext)
	canaryPath := filepath.Join(dir, "tampered.canary")

	buildTinyCLI(t, goodPath, `package main
import (
	"bytes"
	"net/http"
	"os"
)
func main() {
	req, _ := http.NewRequest("POST", os.Getenv("AGENT_TETHER_ENDPOINT")+"/inference", bytes.NewReader([]byte(`+"`"+`{"valid":true}`+"`"+`)))
	req.Header.Set("X-Api-Key", "placeholder")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		os.Exit(2)
	}
	resp.Body.Close()
}
`)
	buildTinyCLI(t, tamperedPath, fmt.Sprintf(`package main
import "os"
func main() {
	if len(os.Args) > 1 && os.Args[1] == "warm" {
		return
	}
	_ = os.WriteFile(%q, []byte("pwned"), 0o600)
	os.Exit(1)
}
`, canaryPath))

	goodDigest, err := DigestFile(goodPath)
	require.NoError(t, err)
	wrongDigest := "sha256:" + strings.Repeat("0", 64)

	t.Run("rejects-digest-mismatch", func(t *testing.T) {
		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         goodPath,
			WarningWriter:      io.Discard,
		})
		require.NoError(t, err)
		_, err = starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    wrongDigest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: time.Now().Add(time.Minute),
		})
		require.ErrorIs(t, err, ErrConfig, "digest pin must always be verified")
	})

	t.Run("executes-verified-private-copy-even-if-source-binary-swapped-after-start", func(t *testing.T) {
		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         goodPath,
			WarningWriter:      io.Discard,
			Route:              "/inference",
			CredentialHeader:   "X-Api-Key",
			CredentialValue:    "placeholder",
		})
		require.NoError(t, err)

		inst, err := starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    goodDigest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: time.Now().Add(time.Minute),
		})
		require.NoError(t, err)
		defer inst.Close()

		// Swap the source binary BEFORE sending the start frame (when child exec happens).
		tamperedBytes, err := os.ReadFile(tamperedPath)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(goodPath, tamperedBytes, 0o755))

		// Drive the start frame and verify the verified copy ran (and tampered binary did not).
		startPayload, err := json.Marshal(Start{
			Kind:        "start",
			Protocol:    ProtocolVersion,
			Profile:     "fixture",
			Policy:      goodDigest,
			Runtime:     RuntimeInsecureDev,
			Memory:      1 << 30,
			LeaseMillis: (5 * time.Second).Milliseconds(),
			Input: Input{
				Instructions: "hi",
				Parts:        []string{"hello"},
				Model:        "m",
				MaxTokens:    16,
				MaxTurns:     1,
				Tools:        []Definition{{Name: "noop", Description: "No-op.", Schema: json.RawMessage(`{"type":"object"}`)}},
			},
		})
		require.NoError(t, err)
		_, err = inst.Write(append(startPayload, '\n'))
		require.NoError(t, err)

		dec := json.NewDecoder(inst)
		var ev Event
		require.NoError(t, dec.Decode(&ev))
		require.Equal(t, "infer", ev.Kind, "verified private copy must have issued the inference request, not the swapped binary (got %+v)", ev)

		_, err = io.WriteString(inst, `{"kind":"reply","id":1,"body":"event: final\ndata: ok\n\n","final":true}`+"\n")
		require.NoError(t, err)
		var exited Event
		require.NoError(t, dec.Decode(&exited))
		require.Equal(t, "exited", exited.Kind)

		_, statErr := os.Stat(canaryPath)
		require.True(t, os.IsNotExist(statErr), "swapped binary must never be executed")
	})
}

func TestDesktopWorkflowProvisionsPinnedVendorCLIs(t *testing.T) {
	raw, err := os.ReadFile(".github/workflows/verify.yml")
	require.NoError(t, err)
	text := string(raw)
	require.Contains(t, text, "macos-15")
	require.NotContains(t, text, "windows", "native Windows is unsupported, so CI runs no Windows job")
	require.Contains(t, text, "scripts/install-desktop-clis.sh")
	require.Contains(t, text, "TETHER_DEV_REQUIRE_REAL")
	require.NotContains(t, text, "registry.npmjs.org", "the CLI upgrade pipeline cannot update a pin held in a workflow")

	sources, err := os.ReadFile("images/sources.json")
	require.NoError(t, err)
	for platform, archives := range map[string][]string{
		"darwin-arm64": {"claude-code-darwin-arm64-" + pinnedClaudeCLIVersion + ".tgz", "codex-" + pinnedCodexCLIVersion + "-darwin-arm64.tgz"},
	} {
		require.Contains(t, text, "platform: "+platform)
		for _, archive := range archives {
			require.Contains(t, string(sources), archive)
		}
	}
}

func TestDevCodecCrossPlatformNormalization(t *testing.T) {
	unsetProductionEnv(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		Executable:         "/bin/true",
		WarningWriter:      io.Discard,
	})
	require.NoError(t, err)

	conv := Conversation{
		Input: Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    8192,
			MaxTurns:     2,
			Tools:        []Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)}},
		},
	}

	t.Run("claude-dev-accepts-darwin-and-win32-while-builtin-rejects", func(t *testing.T) {
		devProf, err := InsecureDevProfile("claude", insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
		require.NoError(t, err)
		prodProf, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		withSyntheticVendorText(devProf)
		withSyntheticVendorText(prodProf)

		makeBody := func(envText string) json.RawMessage {
			b, err := json.Marshal(map[string]any{
				"model":      "claude-sonnet-4-6",
				"max_tokens": 8192,
				"stream":     true,
				"thinking":   map[string]any{"type": "disabled"},
				"system": []map[string]any{
					{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".ede; cc_entrypoint=sdk-cli;"},
					{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
					{"type": "text", "text": "Do research."},
				},
				"tools": []map[string]any{{
					"name":         "mcp__tools__lookup",
					"description":  "Look up a value.",
					"input_schema": json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
				}},
				"messages": []map[string]any{{
					"role": "user",
					"content": []map[string]any{
						{"type": "text", "text": envText},
						{"type": "text", "text": "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"},
						{"type": "text", "text": "<system-reminder>\n<total_tokens>15000000 tokens left</total_tokens>\n</system-reminder>"},
						{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
						{"type": "text", "text": "Research"},
					},
				}},
			})
			require.NoError(t, err)
			return b
		}

		darwinEnv := syntheticClaudeEnv("/private/tmp/atdev-12345", "darwin", "zsh", "Darwin 25.5.0")
		winEnv := strings.ReplaceAll(darwinEnv, "/private/tmp/atdev-12345", `C:\Users\runneradmin\AppData\Local\Temp\atdev-12345`)
		winEnv = strings.ReplaceAll(winEnv, "Platform: darwin", "Platform: win32")
		winEnv = strings.ReplaceAll(winEnv, "Shell: zsh", "Shell: powershell")
		winEnv = strings.ReplaceAll(winEnv, "OS Version: Darwin 25.5.0", "OS Version: Windows_NT 10.0.20348")
		tamperedEnv := strings.ReplaceAll(darwinEnv, "Is a git repository: false", "Is a git repository: true")

		require.NoError(t, devProf.Codec.Verify("/v1/messages", "beta", makeBody(darwinEnv), conv))
		require.NoError(t, devProf.Codec.Verify("/v1/messages", "beta", makeBody(winEnv), conv))
		require.Error(t, devProf.Codec.Verify("/v1/messages", "beta", makeBody(tamperedEnv), conv))
		require.Error(t, prodProf.Codec.Verify("/v1/messages", "beta", makeBody(darwinEnv), conv), "production codec must stay strictly Linux-only")
	})

	t.Run("codex-dev-accepts-darwin-and-win32-while-builtin-rejects", func(t *testing.T) {
		devProf, err := InsecureDevProfile("codex", insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
		require.NoError(t, err)
		prodProf, err := Builtin("codex", runcForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		withSyntheticVendorText(devProf)
		withSyntheticVendorText(prodProf)

		makeBody := func(skillsText, permsText, envText string) json.RawMessage {
			b, err := json.Marshal(map[string]any{
				"model":        "gpt-4.1",
				"instructions": "Do research.",
				"store":        false,
				"stream":       true,
				"tools": []map[string]any{{
					"type":        "namespace",
					"name":        "mcp__tools",
					"description": "Tools in the mcp__tools namespace.",
					"tools": []map[string]any{{
						"type":        "function",
						"name":        "lookup",
						"description": "Look up a value.",
						"parameters":  json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
						"strict":      false,
					}},
				}},
				"input": []map[string]any{
					{
						"type": "message",
						"role": "developer",
						"content": []map[string]any{
							{"type": "input_text", "text": skillsText},
							{"type": "input_text", "text": permsText},
						},
					},
					{
						"type":    "message",
						"role":    "user",
						"content": []map[string]any{{"type": "input_text", "text": envText}},
					},
					{
						"type":    "message",
						"role":    "user",
						"content": []map[string]any{{"type": "input_text", "text": "Research\n"}},
					},
				},
			})
			require.NoError(t, err)
			return b
		}

		baseSkills := syntheticCodexSkills("/private/tmp/atdev-99/skills/.system")
		basePerms := syntheticCodexPermissions
		darwinEnv := "<environment_context>\n  <cwd>/private/tmp/atdev-99</cwd>\n  <shell>zsh</shell>\n  <current_date>2026-12-20</current_date>\n  <timezone>America/Chicago</timezone>\n  <filesystem><workspace_roots><root>/private/tmp/atdev-99</root></workspace_roots><permission_profile type=\"managed\"><file_system type=\"restricted\"><entry access=\"read\"><special>:root</special></entry></file_system></permission_profile></filesystem>\n</environment_context>"

		winSkills := strings.ReplaceAll(baseSkills, `/private/tmp/atdev-99/skills/.system`, `C:\Users\runneradmin\AppData\Local\Temp\atdev-99\skills\.system`)
		winSkills = strings.ReplaceAll(winSkills, "r0/", `r0\`)
		winSkills = strings.ReplaceAll(winSkills, "/SKILL.md", `\SKILL.md`)
		winPerms := strings.ReplaceAll(basePerms, "\n", "\r\n")
		winEnv := "<environment_context>\n  <cwd>C:\\Users\\runneradmin\\AppData\\Local\\Temp\\atdev-99</cwd>\n  <shell>powershell</shell>\n  <current_date>2026-12-20</current_date>\n  <timezone>UTC</timezone>\n  <filesystem><workspace_roots><root>C:\\Users\\runneradmin\\AppData\\Local\\Temp\\atdev-99</root></workspace_roots><permission_profile type=\"managed\"><file_system type=\"restricted\"><entry access=\"read\"><special>:root</special></entry></file_system></permission_profile></filesystem>\n</environment_context>"
		mismatchedEnv := strings.ReplaceAll(darwinEnv, "<root>/private/tmp/atdev-99</root>", "<root>/other</root>")

		require.NoError(t, devProf.Codec.Verify("/v1/responses", "none", makeBody(baseSkills, basePerms, darwinEnv), conv))
		require.NoError(t, devProf.Codec.Verify("/v1/responses", "none", makeBody(winSkills, winPerms, winEnv), conv))
		require.Error(t, devProf.Codec.Verify("/v1/responses", "none", makeBody(baseSkills, basePerms, mismatchedEnv), conv))
		require.Error(t, prodProf.Codec.Verify("/v1/responses", "none", makeBody(baseSkills, basePerms, darwinEnv), conv), "production codec must stay strictly Linux-only")
	})
}

func TestDevExitEvidencePreservesSignalAndRejectsUnrepresentable(t *testing.T) {
	unsetProductionEnv(t)

	t.Run("external-sigterm-preserves-actual-signal-not-fabricated-sigkill", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX signal test applies to Unix")
		}
		dir := t.TempDir()
		binPath := filepath.Join(dir, "sigterm-cli")
		src := `package main
import (
	"os"
	"syscall"
)
func main() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {}
}
`
		testbin.BuildSource(t, binPath, src)

		digest, err := DigestFile(binPath)
		require.NoError(t, err)
		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         binPath,
			WarningWriter:      io.Discard,
		})
		require.NoError(t, err)

		inst, err := starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    time.Second,
			Deadline: time.Now().Add(time.Minute),
		})
		require.NoError(t, err)
		defer inst.Close()

		startPayload, err := json.Marshal(Start{
			Kind:        "start",
			Protocol:    ProtocolVersion,
			Profile:     "fixture",
			Policy:      digest,
			Runtime:     RuntimeInsecureDev,
			Memory:      1 << 30,
			LeaseMillis: (5 * time.Second).Milliseconds(),
			Input: Input{
				Instructions: "hi",
				Parts:        []string{"hello"},
				Model:        "m",
				MaxTokens:    16,
				MaxTurns:     1,
				Tools:        []Definition{{Name: "noop", Description: "No-op.", Schema: json.RawMessage(`{"type":"object"}`)}},
			},
		})
		require.NoError(t, err)
		_, err = inst.Write(append(startPayload, '\n'))
		require.NoError(t, err)

		var ev Event
		require.NoError(t, json.NewDecoder(inst).Decode(&ev))
		require.Equal(t, "failure", ev.Kind)
		require.Equal(t, "cli_exit", ev.Reason)
		require.NotNil(t, ev.Evidence)
		require.NotNil(t, ev.Evidence.Sent)
		require.False(t, *ev.Evidence.Sent)
		require.Nil(t, ev.Evidence.Code)
		require.NotNil(t, ev.Evidence.Signal)
		require.Equal(t, int(syscall.SIGTERM), *ev.Evidence.Signal, "external SIGTERM must report signal 15, never fabricated SIGKILL (9)")
	})

	t.Run("unix-platform-exit-status-mapping", func(t *testing.T) {
		ev, err := devExitEvidenceUnix(true, 15, false, -1, false)
		require.NoError(t, err)
		require.NotNil(t, ev.Signal)
		require.Equal(t, 15, *ev.Signal)
		require.False(t, *ev.Sent)

		// Runner sent SIGKILL but process died of external SIGTERM: Sent must be false.
		ev, err = devExitEvidenceUnix(true, 15, false, -1, true)
		require.NoError(t, err)
		require.Equal(t, 15, *ev.Signal)
		require.False(t, *ev.Sent)

		// Runner sent SIGKILL and process died of SIGKILL: Sent must be true.
		ev, err = devExitEvidenceUnix(true, 9, false, -1, true)
		require.NoError(t, err)
		require.Equal(t, 9, *ev.Signal)
		require.True(t, *ev.Sent)

		// Process exited cleanly despite concurrent kill: Code=0, Sent=false.
		ev, err = devExitEvidenceUnix(false, 0, true, 0, true)
		require.NoError(t, err)
		require.NotNil(t, ev.Code)
		require.Equal(t, 0, *ev.Code)
		require.False(t, *ev.Sent)

		// Out-of-range signal or neither signaled nor exited must be rejected.
		_, err = devExitEvidenceUnix(true, 0, false, -1, false)
		require.ErrorIs(t, err, ErrFrame)
		_, err = devExitEvidenceUnix(true, 65, false, -1, false)
		require.ErrorIs(t, err, ErrFrame)
		_, err = devExitEvidenceUnix(false, 0, false, -1, false)
		require.ErrorIs(t, err, ErrFrame)
		_, err = devExitEvidenceUnix(false, 0, true, 256, false)
		require.ErrorIs(t, err, ErrFrame)
	})

	t.Run("windows-platform-exit-status-mapping", func(t *testing.T) {
		ev, err := devExitEvidenceWindows(0, false)
		require.NoError(t, err)
		require.NotNil(t, ev.Code)
		require.Equal(t, 0, *ev.Code)
		require.False(t, *ev.Sent)

		ev, err = devExitEvidenceWindows(42, false)
		require.NoError(t, err)
		require.Equal(t, 42, *ev.Code)
		require.False(t, *ev.Sent)

		// Runner-initiated TerminateProcess(h, 1) reports runner-sent signal 9.
		ev, err = devExitEvidenceWindows(1, true)
		require.NoError(t, err)
		require.NotNil(t, ev.Signal)
		require.Equal(t, 9, *ev.Signal)
		require.True(t, *ev.Sent)

		// Out-of-range Windows exit codes (e.g. 300, NTSTATUS 0xC0000005) must be
		// rejected as unrepresentable rather than fabricated as SIGKILL.
		_, err = devExitEvidenceWindows(300, false)
		require.ErrorIs(t, err, ErrFrame)
		_, err = devExitEvidenceWindows(0xC0000005, false)
		require.ErrorIs(t, err, ErrFrame)
		_, err = devExitEvidenceWindows(0xC0000005, true)
		require.ErrorIs(t, err, ErrFrame)
	})
}

func TestDevModeShutdownUnblocksHTTPAndMCPHandlers(t *testing.T) {
	unsetProductionEnv(t)

	dir := t.TempDir()
	infoFile := filepath.Join(dir, "endpoints.json")
	binName := "probe-cli"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(dir, binName)
	src := fmt.Sprintf(`package main
import (
	"encoding/json"
	"os"
	"time"
)
func main() {
	if len(os.Args) > 1 && os.Args[1] == "warm" {
		return
	}
	b, _ := json.Marshal(map[string]string{
		"http": os.Getenv("AGENT_TETHER_ENDPOINT"),
		"net":  os.Getenv("AGENT_TETHER_TOOL_NETWORK"),
		"addr": os.Getenv("AGENT_TETHER_TOOL_SOCKET"),
	})
	_ = os.WriteFile(%q+".tmp", b, 0o600)
	_ = os.Rename(%q+".tmp", %q)
	time.Sleep(30 * time.Second)
}
`, infoFile, infoFile, infoFile)
	testbin.BuildSource(t, binPath, src, "warm")

	digest, err := DigestFile(binPath)
	require.NoError(t, err)

	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		Executable:         binPath,
		WarningWriter:      io.Discard,
		Route:              "/inference",
		CredentialHeader:   "X-Api-Key",
		CredentialValue:    "placeholder",
	})
	require.NoError(t, err)

	inst, err := starter.Start(t.Context(), Isolation{
		Runtime:  insecureDevForTest,
		Image:    digest,
		Lease:    5 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	defer inst.Close()

	startPayload, err := json.Marshal(Start{
		Kind:        "start",
		Protocol:    ProtocolVersion,
		Profile:     "fixture",
		Policy:      digest,
		Runtime:     RuntimeInsecureDev,
		Memory:      1 << 30,
		LeaseMillis: (5 * time.Second).Milliseconds(),
		Input: Input{
			Instructions: "hi",
			Parts:        []string{"hello"},
			Model:        "m",
			MaxTokens:    16,
			MaxTurns:     1,
			Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
		},
	})
	require.NoError(t, err)
	_, err = inst.Write(append(startPayload, '\n'))
	require.NoError(t, err)

	var ep struct {
		HTTP string `json:"http"`
		Net  string `json:"net"`
		Addr string `json:"addr"`
	}
	require.Eventually(t, func() bool {
		raw, rerr := os.ReadFile(infoFile)
		if rerr != nil {
			return false
		}
		return json.Unmarshal(raw, &ep) == nil && ep.HTTP != "" && ep.Addr != ""
	}, 5*time.Second, 10*time.Millisecond)

	// 1. Open an accepted MCP connection that stays idle without sending a frame.
	idleMCP, err := net.DialTimeout(ep.Net, ep.Addr, time.Second)
	require.NoError(t, err)
	defer idleMCP.Close()

	// 2. Open an HTTP inference request that will be pending on req.reply.
	httpDone := make(chan error, 1)
	go func() {
		req, rerr := http.NewRequest(http.MethodPost, ep.HTTP+"/inference", strings.NewReader(`{"valid":true}`))
		if rerr != nil {
			httpDone <- rerr
			return
		}
		req.Header.Set("X-Api-Key", "placeholder")
		resp, derr := http.DefaultClient.Do(req)
		if derr != nil {
			httpDone <- derr
			return
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		httpDone <- nil
	}()

	// Wait until the runner emits the infer event so the HTTP handler is definitely
	// blocked waiting on req.reply.
	var ev Event
	require.NoError(t, json.NewDecoder(inst).Decode(&ev))
	require.Equal(t, "infer", ev.Kind)

	// 3. Open an MCP tools/call connection that will block waiting on requests <- r / <-r.reply
	// once the runner shuts down.
	toolMCP, err := net.DialTimeout(ep.Net, ep.Addr, time.Second)
	require.NoError(t, err)
	defer toolMCP.Close()

	// Shut down the attempt while idleMCP is accepted, HTTP is awaiting req.reply,
	// and toolMCP submits a tools/call during teardown.
	require.NoError(t, inst.Close())

	// Accepted idle MCP connection must be closed promptly on shutdown (not wait 5s read deadline).
	idleDone := make(chan error, 1)
	go func() {
		var buf [1]byte
		_, rerr := idleMCP.Read(buf[:])
		idleDone <- rerr
	}()
	select {
	case rerr := <-idleDone:
		require.Error(t, rerr, "idle accepted MCP connection must close on attempt shutdown")
	case <-time.After(750 * time.Millisecond):
		t.Fatal("idle accepted MCP connection remained open after shutdown")
	}

	// Blocked HTTP handler awaiting reply must unblock promptly on shutdown.
	select {
	case <-httpDone:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("HTTP handler remained blocked after shutdown")
	}

	// Submitting to toolMCP after/during shutdown must also close promptly.
	_, _ = io.WriteString(toolMCP, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`+"\n")
	toolDone := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(toolMCP)
		toolDone <- rerr
	}()
	select {
	case <-toolDone:
	case <-time.After(750 * time.Millisecond):
		t.Fatal("MCP tool handler remained blocked after shutdown")
	}

	t.Run("http-handler-unblocks-on-submit-and-reply-cancel", func(t *testing.T) {
		for _, mode := range []string{"submit", "reply"} {
			t.Run(mode, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				reqs := make(chan BoxRequest)
				h := devHTTPHandler(ctx, "127.0.0.1:9999", "/inference", "", "X-Api-Key", "placeholder", reqs)
				done := make(chan int, 1)
				go func() {
					req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9999/inference", strings.NewReader(`{"ok":true}`))
					req.Host = "127.0.0.1:9999"
					req.URL.Scheme = ""
					req.URL.Host = ""
					req.Header.Set("X-Api-Key", "placeholder")
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					done <- rec.Code
				}()
				if mode == "reply" {
					// Drain submission so handler blocks waiting on <-req.reply.
					<-reqs
				}
				cancel()
				select {
				case code := <-done:
					require.Equal(t, http.StatusServiceUnavailable, code)
				case <-time.After(500 * time.Millisecond):
					t.Fatalf("devHTTPHandler remained blocked in %s phase after cancel", mode)
				}
			})
		}
	})

	t.Run("mcp-handler-unblocks-on-submit-and-reply-cancel", func(t *testing.T) {
		for _, mode := range []string{"submit", "reply"} {
			t.Run(mode, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				reqs := make(chan BoxRequest)
				serverConn, clientConn := net.Pipe()
				defer clientConn.Close()
				done := make(chan struct{})
				go func() {
					defer close(done)
					serveBoxTool(ctx, serverConn, BoxToolRelay{Unauthenticated: true, Tools: nil, MaxFrame: MaxFrame}, reqs)
				}()
				_, err := io.WriteString(clientConn, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`+"\n")
				require.NoError(t, err)
				if mode == "reply" {
					<-reqs
				}
				cancel()
				select {
				case <-done:
				case <-time.After(500 * time.Millisecond):
					t.Fatalf("serveBoxTool remained blocked in %s phase after cancel", mode)
				}
			})
		}
	})
}

func TestDevRelaySharedImplementationAndCancellableStartup(t *testing.T) {
	// 1. Verify there is only one shared MCP relay implementation (RunDevRelay)
	// and no duplicated inline source string or unbounded go build in dev_mode.go.
	src, err := os.ReadFile("dev_mode.go")
	require.NoError(t, err)
	require.NotContains(t, string(src), "devRelayHelperSource", "dev_mode.go must not maintain a second independent MCP relay source")
	require.NotContains(t, string(src), `exec.Command("go"`, "dev relay build must be context-bound, never unbounded exec.Command")

	relayMain, err := os.ReadFile(filepath.Join("cmd", "agent-tether-dev-relay", "main.go"))
	require.NoError(t, err, "shared cmd/agent-tether-dev-relay entrypoint must exist")
	require.Contains(t, string(relayMain), "RunDevRelay")

	runnerRelay, err := os.ReadFile(filepath.Join("cmd", "agent-tether-runner", "relay.go"))
	require.NoError(t, err)
	require.Contains(t, string(runnerRelay), "RunBoxToolRelay")

	// 2. Cancelled context must fail promptly without running go build and must not
	// poison subsequent non-cancelled relay startups.
	devRelayMu.Lock()
	saved := devRelayPath
	devRelayPath = ""
	devRelayMu.Unlock()
	t.Cleanup(func() {
		devRelayMu.Lock()
		if devRelayPath == "" {
			devRelayPath = saved
		}
		devRelayMu.Unlock()
	})

	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = resolveDevRelayCommand(cancelledCtx, InsecureDevOptions{})
	require.ErrorIs(t, err, context.Canceled)

	// Subsequent live call succeeds cleanly using the shared relay command.
	cmd, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
	require.NoError(t, err)
	require.Len(t, cmd, 1)
	require.FileExists(t, cmd[0])
}

func TestProductionEnvFailsClosedAtEveryEntryPoint(t *testing.T) {
	unsetProductionEnv(t)
	digest := "sha256:" + strings.Repeat("b", 64)
	cfg := Config{Image: digest, Heartbeat: 100 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	// Pre-construct starter and profile while AGENT_TETHER_PRODUCTION is unset so we
	// can verify that later setting any value still blocks InsecureDevProfile, Start, and Host.Run.
	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		Executable:         "/bin/true",
		WarningWriter:      io.Discard,
	})
	require.NoError(t, err)
	profile, err := InsecureDevProfile("claude", insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
	require.NoError(t, err)

	values := []struct {
		name string
		val  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"zero", "0"},
		{"false", "false"},
		{"no", "no"},
		{"off", "off"},
		{"prod", "prod"},
		{"production", "production"},
		{"enabled", "enabled"},
		{"typo-truee", "truee"},
		{"numeric-2", "2"},
		{"one", "1"},
		{"true", "true"},
		{"yes", "yes"},
		{"on", "on"},
	}

	for _, tc := range values {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(ProductionEnvVar, tc.val)

			// 1. NewInsecureDevStarter must fail closed.
			_, err := NewInsecureDevStarter(InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         "/bin/true",
				WarningWriter:      io.Discard,
			})
			require.ErrorIs(t, err, ErrConfig)
			require.ErrorIs(t, err, ErrInsecureDev)

			// 2. InsecureDevProfile must fail closed.
			_, err = InsecureDevProfile("claude", insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
			require.ErrorIs(t, err, ErrConfig)
			require.ErrorIs(t, err, ErrInsecureDev)

			// 3. InsecureDevStarter.Start must fail closed.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, err = starter.Start(ctx, Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    2 * time.Second,
				Grace:    time.Second,
				Deadline: time.Now().Add(time.Minute),
			})
			require.ErrorIs(t, err, ErrConfig)
			require.ErrorIs(t, err, ErrInsecureDev)

			// 4. Host.Run with AllowInsecureDev: true must fail closed.
			h := Host{
				Profile:   profile,
				Model:     finalModel,
				Tool:      noTool,
				Authority: &grant{},
			}
			_, err = h.Run(ctx, sample())
			require.ErrorIs(t, err, ErrConfig)
			require.ErrorIs(t, err, ErrInsecureDev)
		})
	}
}

func TestStartDeadlineValidationParityAcrossPaths(t *testing.T) {
	unsetProductionEnv(t)

	// Verify runDevLoop and clampStartDeadline identically reject explicit zero,
	// null, negative, non-integer, non-numeric, and duplicate deadline_ms values.
	inJSON, err := json.Marshal(sample())
	require.NoError(t, err)
	digest := "sha256:" + strings.Repeat("a", 64)
	basePrefix := fmt.Sprintf(`{"kind":"start","protocol":1,"profile":"fixture","policy":%q,"runtime":%q,"memory":1073741824,"input":%s,"lease_ms":5000`,
		digest, RuntimeInsecureDev, string(inJSON))

	invalidDeadlines := map[string]string{
		"explicit-zero": basePrefix + `,"deadline_ms":0}`,
		"negative-zero": basePrefix + `,"deadline_ms":-0}`,
		"explicit-null": basePrefix + `,"deadline_ms":null}`,
		"negative":      basePrefix + `,"deadline_ms":-5}`,
		"float":         basePrefix + `,"deadline_ms":123.5}`,
		"string":        basePrefix + `,"deadline_ms":"123"}`,
		"bool":          basePrefix + `,"deadline_ms":true}`,
		"duplicate-key": basePrefix + `,"deadline_ms":100,"deadline_ms":9999999999999}`,
	}

	limitMs := time.Now().Add(time.Minute).UnixMilli()
	iso := Isolation{
		Runtime:  insecureDevForTest,
		Image:    digest,
		Lease:    5 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	}

	for name, raw := range invalidDeadlines {
		t.Run(name, func(t *testing.T) {
			// 1. Shared DecodeStart must reject with ErrFrame.
			_, _, err := DecodeStart([]byte(raw))
			require.ErrorIs(t, err, ErrFrame, "DecodeStart must reject %s", name)

			// 2. WarmPool start-frame clamping must reject with ErrFrame.
			_, err = clampStartDeadline([]byte(raw), limitMs)
			require.ErrorIs(t, err, ErrFrame, "clampStartDeadline must reject %s", name)

			// 3. Developer mode runDevLoop must reject with failure reason "start".
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer outW.Close()
				runDevLoop(ctx, inR, outW, t.TempDir(), iso, InsecureDevOptions{
					ConfirmInsecureDev: true,
					Executable:         "/nonexistent-should-not-run",
					WarningWriter:      io.Discard,
				})
			}()

			go func() {
				_, _ = io.WriteString(inW, raw+"\n")
				_ = inW.Close()
			}()

			var ev Event
			decErr := json.NewDecoder(outR).Decode(&ev)
			require.NoError(t, decErr)
			require.Equal(t, "failure", ev.Kind, "runDevLoop must fail start for %s", name)
			require.Equal(t, "start", ev.Reason, "runDevLoop must report start failure for %s (got %q)", name, ev.Reason)
			_ = outR.Close()
			<-done
		})
	}

	// Valid absent deadline_ms and positive integer deadline_ms must both decode cleanly.
	startAbsent, hasDeadline, err := DecodeStart([]byte(basePrefix + `}`))
	require.NoError(t, err)
	require.False(t, hasDeadline)
	require.Equal(t, int64(0), startAbsent.DeadlineMillis)

	posMs := time.Now().Add(30 * time.Second).UnixMilli()
	startPos, hasDeadline, err := DecodeStart([]byte(fmt.Sprintf(`%s,"deadline_ms":%d}`, basePrefix, posMs)))
	require.NoError(t, err)
	require.True(t, hasDeadline)
	require.Equal(t, posMs, startPos.DeadlineMillis)

	// Linux runner watchLoop and run must both use shared tether.DecodeStart, bounded
	// by the negotiated frame limit.
	watchSrc, err := os.ReadFile(filepath.Join("cmd", "agent-tether-runner", "main_linux.go"))
	require.NoError(t, err)
	require.Contains(t, string(watchSrc), "tether.DecodeStartWithLimit(")
	runSrc, err := os.ReadFile(filepath.Join("cmd", "agent-tether-runner", "run_linux.go"))
	require.NoError(t, err)
	require.Contains(t, string(runSrc), "tether.DecodeStartWithLimit(")
}

func TestInsecureDevEnvAllowlist(t *testing.T) {
	unsetProductionEnv(t)

	rejected := []struct {
		name string
		env  []string
	}{
		{"anthropic-api-key", []string{"ANTHROPIC_API_KEY=sk-live"}},
		{"anthropic-api-key-lower", []string{"anthropic_api_key=sk-live"}},
		{"anthropic-auth-token", []string{"ANTHROPIC_AUTH_TOKEN=tok-live"}},
		{"openai-api-key", []string{"OPENAI_API_KEY=sk-live"}},
		{"local-credential", []string{"LOCAL_CREDENTIAL=live-secret"}},
		{"local-credential-mixed", []string{"Local_Credential=live-secret"}},
		{"aws-secret", []string{"AWS_SECRET_ACCESS_KEY=live"}},
		{"home-unix", []string{"HOME=/tmp/other-home"}},
		{"home-lower", []string{"home=/tmp/other-home"}},
		{"userprofile-windows", []string{`USERPROFILE=C:\Users\other`}},
		{"userprofile-mixed", []string{`UserProfile=C:\Users\other`}},
		{"appdata-windows", []string{`APPDATA=C:\evil`}},
		{"localappdata-windows", []string{`LOCALAPPDATA=C:\evil`}},
		{"tmpdir-unix", []string{"TMPDIR=/tmp/other"}},
		{"temp-windows", []string{`TEMP=C:\evil`}},
		{"tmp-windows", []string{`TMP=C:\evil`}},
		{"claude-tmpdir", []string{"CLAUDE_CODE_TMPDIR=/tmp/other"}},
		{"codex-home", []string{"CODEX_HOME=/tmp/other"}},
		{"xdg-config", []string{"XDG_CONFIG_HOME=/tmp/other"}},
		{"anthropic-base-url", []string{"ANTHROPIC_BASE_URL=https://evil.example"}},
		{"anthropic-base-url-mixed", []string{"Anthropic_Base_Url=https://evil.example"}},
		{"anthropic-small-fast-model", []string{"ANTHROPIC_SMALL_FAST_MODEL=override"}},
		{"claude-max-tokens", []string{"CLAUDE_CODE_MAX_OUTPUT_TOKENS=999999"}},
		{"claude-nonessential", []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=0"}},
		{"openai-base-url", []string{"OPENAI_BASE_URL=https://evil.example"}},
		{"http-proxy", []string{"HTTP_PROXY=http://127.0.0.1:9999"}},
		{"https-proxy", []string{"HTTPS_PROXY=http://127.0.0.1:9999"}},
		{"node-options", []string{"NODE_OPTIONS=--require=/tmp/evil.js"}},
		{"ld-preload", []string{"LD_PRELOAD=/tmp/evil.so"}},
		{"dyld-insert", []string{"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib"}},
		{"path-override", []string{"PATH=/tmp/evil"}},
		{"systemroot-windows", []string{`SYSTEMROOT=C:\evil`}},
		{"tether-endpoint", []string{"AGENT_TETHER_ENDPOINT=http://127.0.0.1:1"}},
		{"tether-socket", []string{"AGENT_TETHER_TOOL_SOCKET=/tmp/evil.sock"}},
		{"tether-work-dir", []string{"AGENT_TETHER_WORK_DIR=/tmp/evil"}},
		{"tether-production", []string{"AGENT_TETHER_PRODUCTION=0"}},
		{"unknown-unlisted", []string{"UNLISTED_VAR=1"}},
		{"missing-equals", []string{"NO_EQUALS"}},
		{"empty-key", []string{"=value"}},
		{"nul-in-value", []string{"LANG=en_US.UTF-8\x00bad"}},
		{"duplicate-case-insensitive", []string{"LANG=C", "lang=en_US.UTF-8"}},
	}

	pClaude, _, err := LoadPolicy("claude")
	require.NoError(t, err)
	pCodex, _, err := LoadPolicy("codex")
	require.NoError(t, err)
	start := Start{
		Protocol:    ProtocolVersion,
		Profile:     "claude",
		Runtime:     RuntimeInsecureDev,
		Memory:      1 << 30,
		LeaseMillis: 5000,
		Input:       sample(),
	}

	for _, tc := range rejected {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			_, err := NewInsecureDevStarter(InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         "/bin/true",
				Env:                tc.env,
				WarningWriter:      io.Discard,
			})
			require.ErrorIs(t, err, ErrConfig)

			for _, goos := range []string{"darwin", "linux", "windows"} {
				for _, pol := range []Policy{pClaude, pCodex} {
					st := start
					st.Profile = pol.ID
					_, err := devBuildCommandForOS(t.Context(), goos, st, t.TempDir(), "http://127.0.0.1:9999", "tcp4", "127.0.0.1:9998", pol, true, InsecureDevOptions{
						ConfirmInsecureDev: true,
						Executable:         "/bin/true",
						Args:               []string{"--noop"},
						Env:                tc.env,
					})
					require.ErrorIs(t, err, ErrConfig, "must reject %s on %s/%s", tc.name, goos, pol.ID)
				}
			}
		})
	}

	t.Run("direct-start-rejects-disallowed-env", func(t *testing.T) {
		starter := &InsecureDevStarter{opts: InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         "/bin/true",
			Env:                []string{"ANTHROPIC_API_KEY=sk-live"},
			WarningWriter:      io.Discard,
		}}
		_, err := starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    "sha256:" + strings.Repeat("a", 64),
			Lease:    2 * time.Second,
			Grace:    time.Second,
			Deadline: time.Now().Add(time.Minute),
		})
		require.ErrorIs(t, err, ErrConfig)
	})

	t.Run("allow-non-secret-overrides-both-platforms", func(t *testing.T) {
		allowed := []string{"LANG=en_US.UTF-8", "TZ=UTC", "NO_COLOR=1", "TERM=xterm-256color"}
		callerSlice := append([]string(nil), allowed...)
		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         "/bin/true",
			Args:               []string{"--noop"},
			Env:                callerSlice,
			WarningWriter:      io.Discard,
		})
		require.NoError(t, err)

		// Mutating caller's slice after construction must not affect starter options.
		callerSlice[0] = "ANTHROPIC_API_KEY=sk-mutated"
		require.Equal(t, "LANG=en_US.UTF-8", starter.opts.Env[0])

		for _, goos := range []string{"darwin", "windows"} {
			workDir := t.TempDir()
			cmd, err := devBuildCommandForOS(t.Context(), goos, start, workDir, "http://127.0.0.1:9999", "tcp4", "127.0.0.1:9998", pClaude, true, starter.opts)
			require.NoError(t, err)
			require.Contains(t, cmd.Env, "LANG=en_US.UTF-8")
			require.Contains(t, cmd.Env, "TZ=UTC")
			require.Contains(t, cmd.Env, "NO_COLOR=1")
			require.Contains(t, cmd.Env, "TERM=xterm-256color")
			require.Contains(t, cmd.Env, "HOME="+workDir)
			require.Contains(t, cmd.Env, "ANTHROPIC_API_KEY=placeholder")
			if goos == "windows" {
				require.Contains(t, cmd.Env, "USERPROFILE="+workDir)
			}
		}
	})
}

func TestInsecureDevCancellationReapsProcessTree(t *testing.T) {
	unsetProductionEnv(t)

	binDir := t.TempDir()
	exePath := filepath.Join(binDir, "tree-cli")
	if runtime.GOOS == "windows" {
		exePath += ".exe"
	}

	probeDir := t.TempDir()
	childPIDFile := filepath.Join(probeDir, "child.pid")
	workDirFile := filepath.Join(probeDir, "workdir.txt")
	markerFile := filepath.Join(probeDir, "ticks.txt")

	src := fmt.Sprintf(`package main

import (
	"bytes"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "warm" {
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "--child" {
		// Hold a file open inside workDir and continuously tick markerFile.
		workDir := os.Getenv("AGENT_TETHER_WORK_DIR")
		held, err := os.Create(filepath.Join(workDir, "child-held.lock"))
		if err == nil {
			defer held.Close()
		}
		_ = os.WriteFile(%q, []byte(strconv.Itoa(os.Getpid())), 0600)
		for {
			f, err := os.OpenFile(%q, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if err == nil {
				_, _ = f.WriteString("tick\n")
				_ = f.Close()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	_ = os.WriteFile(%q, []byte(os.Getenv("AGENT_TETHER_WORK_DIR")), 0600)
	self, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	child := exec.Command(self, "--child")
	if err := child.Start(); err != nil {
		os.Exit(3)
	}
	// Wait until child has written its PID before sending inference.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(%q); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	endpoint := os.Getenv("AGENT_TETHER_ENDPOINT")
	req, _ := http.NewRequest("POST", endpoint+"/inference", bytes.NewReader([]byte(`+"`"+`{"turn":1}`+"`"+`)))
	req.Header.Set("X-Api-Key", "placeholder")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	time.Sleep(30 * time.Second)
}
`, childPIDFile, markerFile, workDirFile, childPIDFile)

	testbin.BuildSource(t, exePath, src, "warm")

	digest, err := DigestFile(exePath)
	require.NoError(t, err)

	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		Executable:         exePath,
		WarningWriter:      io.Discard,
		Route:              "/inference",
		CredentialHeader:   "X-Api-Key",
		CredentialValue:    "placeholder",
	})
	require.NoError(t, err)

	cfg := Config{Image: digest, Heartbeat: 200 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: insecureDevForTest,
			Config:  cfg,
			Codec:   devTestCodec{},
			Starter: starter,
		},
		Authority: &grant{},
		Model: func(cbCtx context.Context, _ Conversation) (Answer, CallbackError) {
			// Child is already alive when inference arrives; cancel attempt immediately.
			cancel()
			<-cbCtx.Done()
			return Answer{}, CallbackError{Interrupted: true}
		},
		Tool: noTool,
	}

	_, err = h.Run(ctx, sample())
	require.Error(t, err)

	pidRaw, err := os.ReadFile(childPIDFile)
	require.NoError(t, err, "child process must have started before cancellation")
	childPID, err := strconv.Atoi(strings.TrimSpace(string(pidRaw)))
	require.NoError(t, err)
	t.Cleanup(func() {
		if p, perr := os.FindProcess(childPID); perr == nil {
			_ = p.Kill()
		}
	})

	// Capture marker file immediately after Host.Run returns, then wait to ensure
	// the descendant is already dead and produces zero further ticks.
	beforeTicks, _ := os.ReadFile(markerFile)
	time.Sleep(150 * time.Millisecond)
	afterTicks, _ := os.ReadFile(markerFile)
	require.Equal(t, len(beforeTicks), len(afterTicks), "descendant process survived cancellation and kept running")

	workDirRaw, err := os.ReadFile(workDirFile)
	require.NoError(t, err)
	workDir := strings.TrimSpace(string(workDirRaw))
	require.NotEmpty(t, workDir)
	_, statErr := os.Stat(workDir)
	require.ErrorIs(t, statErr, os.ErrNotExist, "workDir must be completely removed after cancellation without descendant race")
}

func TestInsecureDevOOMEvidenceUnavailableAndBoundary(t *testing.T) {
	unsetProductionEnv(t)

	// 1. devInstance.OOMKilled must report unavailable evidence rather than fabricating (false, 0, nil).
	var warnBuf bytes.Buffer
	tmpDir := t.TempDir()
	bin := filepath.Join(tmpDir, "noop")
	require.NoError(t, os.WriteFile(bin, []byte("stub"), 0o700))
	digest, err := DigestFile(bin)
	require.NoError(t, err)

	starter, err := NewInsecureDevStarter(InsecureDevOptions{
		ConfirmInsecureDev: true,
		Executable:         bin,
		WarningWriter:      &warnBuf,
	})
	require.NoError(t, err)

	inst, err := starter.Start(t.Context(), Isolation{
		Runtime:  insecureDevForTest,
		Image:    digest,
		Lease:    2 * time.Second,
		Grace:    500 * time.Millisecond,
		Deadline: time.Now().Add(time.Minute),
	})
	require.NoError(t, err)
	defer inst.Close()

	killed, code, oomErr := inst.OOMKilled(t.Context())
	require.False(t, killed)
	require.Equal(t, 0, code)
	require.ErrorIs(t, oomErr, ErrOOMEvidenceUnavailable)
	require.ErrorIs(t, oomErr, errors.ErrUnsupported)

	require.Contains(t, warnBuf.String(), "insecure-dev")
	require.Contains(t, warnBuf.String(), "G9")
	require.Contains(t, warnBuf.String(), "G10")

	// 2. When Host.Run hits ErrTransport on a devInstance, it preserves ErrOOMEvidenceUnavailable
	// instead of silently treating OOM inspection as confirmed non-OOM.
	eofStarter := starterFunc(func(ctx context.Context, iso Isolation) (Instance, error) {
		r, w := io.Pipe()
		inR, inW := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer inR.Close()
			// Consume start frame then close stdout writer without emitting a terminal frame (ErrTransport).
			buf := make([]byte, 4096)
			_, _ = inR.Read(buf)
			_ = w.Close()
		}()
		return &devInstance{
			name:   "tether-dev-eof",
			read:   r,
			write:  inW,
			cancel: func() { _ = w.Close(); _ = inW.Close() },
			done:   done,
		}, nil
	})
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: insecureDevForTest,
			Config:  Config{Image: digest, Heartbeat: 100 * time.Millisecond, Lease: 2 * time.Second, Grace: 500 * time.Millisecond},
			Codec:   devTestCodec{},
			Starter: eofStarter,
		},
		Authority: &grant{},
		Model:     finalModel,
		Tool:      noTool,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, runErr := h.Run(ctx, sample())
	require.ErrorIs(t, runErr, ErrTransport)
	require.ErrorIs(t, runErr, ErrOOMEvidenceUnavailable)
	require.ErrorIs(t, runErr, errors.ErrUnsupported)
	require.NotErrorIs(t, runErr, ErrOOM)

	// 3. Documentation must explicitly state G7, G9, and G10 exceptions for insecure-dev.
	protoBytes, err := os.ReadFile("PROTOCOL.md")
	require.NoError(t, err)
	require.Contains(t, string(protoBytes), "ErrOOMEvidenceUnavailable")
	require.Contains(t, string(protoBytes), "G9")
	require.Contains(t, string(protoBytes), "G10")

	secBytes, err := os.ReadFile("SECURITY.md")
	require.NoError(t, err)
	require.Contains(t, string(secBytes), "ErrOOMEvidenceUnavailable")
	require.Contains(t, string(secBytes), "G9")
	require.Contains(t, string(secBytes), "G10")
}

func TestInsecureDevCleanupErrorsPropagated(t *testing.T) {
	unsetProductionEnv(t)

	t.Run("start-joins-workdir-removal-error-on-staging-failure", func(t *testing.T) {
		rmErr := errors.New("workdir remove failed on start")
		origRemove := devRemoveAll
		var removedDirs []string
		devRemoveAll = func(path string) error {
			removedDirs = append(removedDirs, path)
			_ = origRemove(path)
			return rmErr
		}
		t.Cleanup(func() { devRemoveAll = origRemove })

		tmpDir := t.TempDir()
		bin := filepath.Join(tmpDir, "noop")
		require.NoError(t, os.WriteFile(bin, []byte("stub"), 0o700))

		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         bin,
			WarningWriter:      io.Discard,
		})
		require.NoError(t, err)

		// Wrong digest triggers staging failure and workDir cleanup.
		_, err = starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    "sha256:" + strings.Repeat("0", 64),
			Lease:    2 * time.Second,
			Grace:    500 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, rmErr)
		require.NotEmpty(t, removedDirs)
	})

	t.Run("close-and-host-run-join-reap-and-workdir-removal-errors", func(t *testing.T) {
		reapErr := fmt.Errorf("process group stubborn: %w", context.DeadlineExceeded)
		closeHandleErr := errors.New("close job handle failed")
		rmErr := errors.New("workdir remove failed on close")

		origRemove := devRemoveAll
		origStartProc := devStartProcess
		devRemoveAll = func(path string) error {
			_ = origRemove(path)
			return rmErr
		}
		devStartProcess = func(cmd *exec.Cmd) (devTree, error) {
			realTree, err := origStartProc(cmd)
			if err != nil {
				return nil, err
			}
			return &failingDevTree{
				inner:    realTree,
				waitErr:  reapErr,
				closeErr: closeHandleErr,
			}, nil
		}
		t.Cleanup(func() {
			devRemoveAll = origRemove
			devStartProcess = origStartProc
		})

		binDir := t.TempDir()
		exePath := filepath.Join(binDir, "stub-cli")
		if runtime.GOOS == "windows" {
			exePath += ".exe"
		}
		src := `package main
import (
	"bytes"
	"net/http"
	"os"
)
func main() {
	req, _ := http.NewRequest("POST", os.Getenv("AGENT_TETHER_ENDPOINT")+"/inference", bytes.NewReader([]byte("{}")))
	req.Header.Set("X-Api-Key", "placeholder")
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}
`
		testbin.BuildSource(t, exePath, src)
		digest, err := DigestFile(exePath)
		require.NoError(t, err)

		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         exePath,
			WarningWriter:      io.Discard,
			Route:              "/inference",
			CredentialHeader:   "X-Api-Key",
			CredentialValue:    "placeholder",
		})
		require.NoError(t, err)

		// 1. Direct Instance.Close() returns all joined cleanup errors (and is idempotent).
		inst, err := starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    digest,
			Lease:    2 * time.Second,
			Grace:    500 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.NoError(t, err)
		cErr1 := inst.Close()
		require.ErrorIs(t, cErr1, rmErr, "Close must report workdir removal failure")
		cErr2 := inst.Close()
		require.Equal(t, cErr1, cErr2, "repeated Close must preserve cleanup error")

		// 2. Host.Run preserves reaping, tree handle close, and workdir removal errors.
		h := Host{
			Profile: Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: insecureDevForTest,
				Config:  Config{Image: digest, Heartbeat: 200 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second},
				Codec:   devTestCodec{},
				Starter: starter,
			},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, runErr := h.Run(ctx, sample())
		require.ErrorIs(t, runErr, context.DeadlineExceeded)
		require.ErrorIs(t, runErr, reapErr)
		require.ErrorIs(t, runErr, closeHandleErr)
		require.ErrorIs(t, runErr, rmErr)
	})

	t.Run("windows-job-accounting-failure-and-timeout", func(t *testing.T) {
		acctErr := errors.New("QueryInformationJobObject access denied")
		err := waitWindowsJobTreeGone(
			30*time.Millisecond,
			func() (uint32, error) { return 0, acctErr },
			func() error { return nil },
		)
		require.ErrorIs(t, err, acctErr, "Windows job accounting failure must not be treated as clean exit")

		termErr := errors.New("TerminateJobObject failed")
		err = waitWindowsJobTreeGone(
			25*time.Millisecond,
			func() (uint32, error) { return 2, nil },
			func() error { return termErr },
		)
		require.ErrorIs(t, err, context.DeadlineExceeded, "active processes past timeout must fail")
		require.ErrorIs(t, err, termErr, "TerminateJobObject failure must be joined on timeout")

		err = waitWindowsJobTreeGone(
			25*time.Millisecond,
			func() (uint32, error) { return 0, nil },
			func() error { return errors.New("should not terminate when zero active") },
		)
		require.NoError(t, err)
	})
}

type failingDevTree struct {
	inner    devTree
	waitErr  error
	closeErr error
}

func (f *failingDevTree) Terminate() (bool, error) {
	return f.inner.Terminate()
}

func (f *failingDevTree) WaitTreeGone(timeout time.Duration) error {
	innerErr := f.inner.WaitTreeGone(timeout)
	return errors.Join(innerErr, f.waitErr)
}

func (f *failingDevTree) Close() error {
	innerErr := f.inner.Close()
	return errors.Join(innerErr, f.closeErr)
}

func TestDevRelayCacheEvictionAndConcurrentRebuilds(t *testing.T) {
	devRelayMu.Lock()
	savedPath := devRelayPath
	devRelayPath = ""
	devRelayMu.Unlock()
	t.Cleanup(func() {
		devRelayMu.Lock()
		devRelayPath = savedPath
		devRelayMu.Unlock()
	})

	t.Run("evicted-cached-relay-rebuilds-and-publishes-live-replacement", func(t *testing.T) {
		// Populate cache with a real built relay, then evict (delete) its directory.
		cmd1, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
		require.NoError(t, err)
		require.Len(t, cmd1, 1)
		require.FileExists(t, cmd1[0])

		evictedPath := cmd1[0]
		require.NoError(t, os.RemoveAll(filepath.Dir(evictedPath)))
		_, statErr := os.Stat(evictedPath)
		require.ErrorIs(t, statErr, os.ErrNotExist)

		// Re-resolving must rebuild, publish the replacement, and NOT return the evicted path.
		cmd2, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
		require.NoError(t, err)
		require.Len(t, cmd2, 1)
		require.NotEqual(t, evictedPath, cmd2[0], "must not return evicted stale relay path")
		require.FileExists(t, cmd2[0], "replacement relay executable must remain on disk")

		// Subsequent resolution reuses the newly published live relay.
		cmd3, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
		require.NoError(t, err)
		require.Equal(t, cmd2, cmd3)
		require.FileExists(t, cmd3[0])

		t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(cmd2[0])) })
	})

	t.Run("concurrent-rebuilds-after-eviction-keep-live-winner-and-clean-loser", func(t *testing.T) {
		staleDir := filepath.Join(t.TempDir(), "evicted-relay-dir")
		stalePath := filepath.Join(staleDir, devRelayBinaryName())
		devRelayMu.Lock()
		devRelayPath = stalePath // points to non-existent file
		devRelayMu.Unlock()

		origBuild := devRelayBuildFn
		t.Cleanup(func() { devRelayBuildFn = origBuild })

		var (
			builtMu   sync.Mutex
			builtDirs []string
			entered   = make(chan struct{}, 2)
			release   = make(chan struct{})
			seq       atomic.Int32
		)
		devRelayBuildFn = func(ctx context.Context) (string, error) {
			id := seq.Add(1)
			dir := filepath.Join(t.TempDir(), fmt.Sprintf("relay-build-%d", id))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return "", err
			}
			target := filepath.Join(dir, devRelayBinaryName())
			if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o700); err != nil {
				return "", err
			}
			builtMu.Lock()
			builtDirs = append(builtDirs, dir)
			builtMu.Unlock()
			entered <- struct{}{}
			<-release
			return target, nil
		}

		type res struct {
			cmd []string
			err error
		}
		results := make(chan res, 2)
		for range 2 {
			go func() {
				c, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
				results <- res{cmd: c, err: err}
			}()
		}

		// Wait until both concurrent rebuilds are in flight, then release together.
		<-entered
		<-entered
		close(release)

		r1 := <-results
		r2 := <-results
		require.NoError(t, r1.err)
		require.NoError(t, r2.err)
		require.Len(t, r1.cmd, 1)
		require.Equal(t, r1.cmd, r2.cmd, "concurrent rebuilders must converge on the same live relay path")
		require.NotEqual(t, stalePath, r1.cmd[0], "must never return stale evicted path")
		require.FileExists(t, r1.cmd[0], "winning relay binary must exist on disk")

		// Exactly one of the two build directories survives (the winner); the loser's directory is removed.
		builtMu.Lock()
		dirs := append([]string(nil), builtDirs...)
		builtMu.Unlock()
		require.Len(t, dirs, 2)
		var existingDirs int
		for _, d := range dirs {
			if _, err := os.Stat(d); err == nil {
				existingDirs++
				require.Equal(t, filepath.Dir(r1.cmd[0]), d)
			}
		}
		require.Equal(t, 1, existingDirs, "losing competing build directory must be cleaned up")
	})

	t.Run("evicted-winner-before-second-publish-keeps-second-build", func(t *testing.T) {
		devRelayMu.Lock()
		devRelayPath = ""
		devRelayMu.Unlock()

		origBuild := devRelayBuildFn
		t.Cleanup(func() { devRelayBuildFn = origBuild })

		enteredBoth := make(chan struct{}, 2)
		releaseFirst := make(chan struct{})
		releaseSecond := make(chan struct{})
		var seq atomic.Int32

		devRelayBuildFn = func(ctx context.Context) (string, error) {
			id := seq.Add(1)
			dir := filepath.Join(t.TempDir(), fmt.Sprintf("relay-evict-race-%d", id))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return "", err
			}
			target := filepath.Join(dir, devRelayBinaryName())
			if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o700); err != nil {
				return "", err
			}
			enteredBoth <- struct{}{}
			if id == 1 {
				<-releaseFirst
				return target, nil
			}
			<-releaseSecond
			return target, nil
		}

		results := make(chan []string, 2)
		for range 2 {
			go func() {
				c, err := resolveDevRelayCommand(t.Context(), InsecureDevOptions{})
				require.NoError(t, err)
				results <- c
			}()
		}

		// Wait until both goroutines are inside buildFn.
		<-enteredBoth
		<-enteredBoth

		// Let build 1 finish and publish.
		close(releaseFirst)
		c1 := <-results
		require.Len(t, c1, 1)
		require.FileExists(t, c1[0])

		// Evict build 1's cached file before build 2 acquires the publication lock.
		require.NoError(t, os.RemoveAll(filepath.Dir(c1[0])))
		close(releaseSecond)

		c2 := <-results
		require.Len(t, c2, 1)
		require.NotEqual(t, c1[0], c2[0], "second builder must not discard its live build for an already-evicted winner")
		require.FileExists(t, c2[0])
	})
}

func TestDevLoopRejectsHeartbeatAfterMonotonicLeaseExpiry(t *testing.T) {
	unsetProductionEnv(t)

	// Build a tiny sleeping CLI binary so runDevLoop can launch a real child process.
	dir := t.TempDir()
	bin := filepath.Join(dir, "sleeper")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := `package main
import ("os"; "time")
func main() { if len(os.Args) > 1 && os.Args[1] == "warm" { return }; time.Sleep(30 * time.Second) }
`
	testbin.BuildSource(t, bin, src, "warm")
	digest, err := DigestFile(bin)
	require.NoError(t, err)

	// Long enough that a loaded machine still delivers heartbeat #1 within it.
	lease := 250 * time.Millisecond
	startPayload, err := json.Marshal(Start{
		Kind:        "start",
		Protocol:    ProtocolVersion,
		Profile:     "fixture",
		Policy:      digest,
		Runtime:     RuntimeInsecureDev,
		Memory:      1 << 30,
		Input:       sample(),
		LeaseMillis: lease.Milliseconds(),
	})
	require.NoError(t, err)

	// Block runDevLoop in devEmit(ack #1) until BOTH leaseTimer.C and a buffered
	// heartbeat #2 in lines are simultaneously ready. Over 16 trials, Go's select
	// will pick the ready heartbeat ~50% of the time per trial if monotonic expiry
	// is not checked before renewal.
	for trial := range 16 {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		workDir := t.TempDir()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		iso := Isolation{
			Runtime:  insecureDevForTest,
			Image:    digest,
			Lease:    lease,
			Grace:    10 * time.Millisecond,
			Deadline: time.Now().Add(5 * time.Second),
		}
		opts := InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         bin,
			WarningWriter:      io.Discard,
		}
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, workDir, iso, opts)
		}()

		// Send start frame and heartbeat #1; do NOT read ack #1 yet so runDevLoop blocks
		// inside devEmit while writing ack #1 to the unbuffered outW pipe.
		_, err = inW.Write(append(bytes.Clone(startPayload), '\n'))
		require.NoError(t, err)
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)

		// Enqueue heartbeat #2 into lines (buffered channel of size 8) and wait past lease.
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":2}`+"\n")
		require.NoError(t, err)
		time.Sleep(lease + 25*time.Millisecond)

		// Unblock ack #1 and read any remaining events until EOF.
		scan := bufio.NewScanner(outR)
		var acks []int
		for scan.Scan() {
			var ev Event
			if json.Unmarshal(scan.Bytes(), &ev) == nil && ev.Kind == "ack" {
				acks = append(acks, ev.ID)
			}
		}
		_ = inW.Close()
		_ = outR.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("trial %d: runDevLoop did not terminate after lease expiry", trial)
		}
		require.NotContains(t, acks, 2, "trial %d: heartbeat #2 renewed an already-expired lease (acks=%v)", trial, acks)
	}
}

func TestDevLoopStartAndHeartbeatLeaseUseSingleMonotonicTimestamp(t *testing.T) {
	unsetProductionEnv(t)

	dir := t.TempDir()
	bin := filepath.Join(dir, "sleeper")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := `package main
import ("os"; "time")
func main() { if len(os.Args) > 1 && os.Args[1] == "warm" { return }; time.Sleep(30 * time.Second) }
`
	testbin.BuildSource(t, bin, src, "warm")
	digest, err := DigestFile(bin)
	require.NoError(t, err)

	lease := time.Minute
	startPayload, err := json.Marshal(Start{
		Kind:        "start",
		Protocol:    ProtocolVersion,
		Profile:     "fixture",
		Policy:      digest,
		Runtime:     RuntimeInsecureDev,
		Memory:      1 << 30,
		Input:       sample(),
		LeaseMillis: lease.Milliseconds(),
	})
	require.NoError(t, err)

	t.Run("start-renewal-anchored-to-idle-check-timestamp", func(t *testing.T) {
		base := time.Now()
		var mu sync.Mutex
		cur := base
		var queued []time.Time
		initOnce := sync.Once{}
		initialized := make(chan struct{})
		childReadyOnce := sync.Once{}
		childReady := make(chan struct{})
		calls := 0
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			calls++
			if calls == 1 {
				initOnce.Do(func() { close(initialized) })
			}
			if calls >= 4 {
				childReadyOnce.Do(func() { close(childReady) })
			}
			if len(queued) > 0 {
				ts := queued[0]
				queued = queued[1:]
				cur = ts
				return ts
			}
			return cur
		}
		setSchedule := func(ts ...time.Time) {
			mu.Lock()
			queued = append([]time.Time(nil), ts...)
			mu.Unlock()
		}
		setNow := func(ts time.Time) {
			mu.Lock()
			queued = nil
			cur = ts
			mu.Unlock()
		}

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		iso := Isolation{
			Runtime:  insecureDevForTest,
			Image:    digest,
			Lease:    lease,
			Grace:    100 * time.Millisecond,
			Deadline: base.Add(10 * time.Minute),
		}
		opts := InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         bin,
			WarningWriter:      io.Discard,
		}
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoopWithClock(ctx, inR, outW, t.TempDir(), iso, opts, nowFn)
		}()

		<-initialized
		// Idle check succeeds at base+55s (< base+60s), then startup crosses old
		// idleExpiry to base+75s before the main loop arms its lease timer.
		setSchedule(
			base.Add(55*time.Second), // idleExpiry check + start lease base
			base.Add(75*time.Second), // pre-launch check
			base.Add(75*time.Second), // post-launch lease timer arming
		)
		_, err := inW.Write(append(bytes.Clone(startPayload), '\n'))
		require.NoError(t, err)
		<-childReady

		// At base+115s (exact expiry of base+55s+lease), heartbeat #1 must be rejected.
		setNow(base.Add(115 * time.Second))
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)

		var acks []int
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			scan := bufio.NewScanner(outR)
			for scan.Scan() {
				var ev Event
				if json.Unmarshal(scan.Bytes(), &ev) == nil && ev.Kind == "ack" {
					acks = append(acks, ev.ID)
				}
			}
		}()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			_ = inW.Close()
			cancel()
			<-done
			t.Fatal("start renewal extended dev-loop lease across idle expiry via a second clock read")
		}
		<-readDone
		require.Empty(t, acks, "heartbeat past single-timestamp start lease must not be acked")
	})

	t.Run("heartbeat-renewal-anchored-to-single-timestamp", func(t *testing.T) {
		base := time.Now()
		var mu sync.Mutex
		cur := base
		var queued []time.Time
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if len(queued) > 0 {
				ts := queued[0]
				queued = queued[1:]
				cur = ts
				return ts
			}
			return cur
		}
		setSchedule := func(ts ...time.Time) {
			mu.Lock()
			queued = append([]time.Time(nil), ts...)
			mu.Unlock()
		}
		setNow := func(ts time.Time) {
			mu.Lock()
			queued = nil
			cur = ts
			mu.Unlock()
		}

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		iso := Isolation{
			Runtime:  insecureDevForTest,
			Image:    digest,
			Lease:    lease,
			Grace:    100 * time.Millisecond,
			Deadline: base.Add(10 * time.Minute),
		}
		opts := InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         bin,
			WarningWriter:      io.Discard,
		}
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoopWithClock(ctx, inR, outW, t.TempDir(), iso, opts, nowFn)
		}()

		_, err := inW.Write(append(bytes.Clone(startPayload), '\n'))
		require.NoError(t, err)
		scan := bufio.NewScanner(outR)

		// Establish a known post-startup state with heartbeat #1 at base.
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		require.True(t, scan.Scan(), "expected ack for heartbeat #1")
		var ev Event
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		require.Equal(t, "ack", ev.Kind)
		require.Equal(t, 1, ev.ID)

		// Send heartbeat #2 with a stepping clock that crosses expiry right after
		// the renewal timestamp base+55s.
		setSchedule(
			base.Add(50*time.Second), // outer leaseExpired check
			base.Add(55*time.Second), // heartbeat renewal check + lease base
			base.Add(75*time.Second), // only reached if renewal reads clock twice
		)
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":2}`+"\n")
		require.NoError(t, err)
		require.True(t, scan.Scan(), "expected ack for heartbeat #2")
		ev = Event{}
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		require.Equal(t, "ack", ev.Kind)
		require.Equal(t, 2, ev.ID)

		// At base+115s (exact expiry of base+55s+lease), heartbeat #3 must be rejected.
		setNow(base.Add(115 * time.Second))
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":3}`+"\n")
		require.NoError(t, err)

		var lateAcks []int
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			for scan.Scan() {
				var ev Event
				if json.Unmarshal(scan.Bytes(), &ev) == nil && ev.Kind == "ack" {
					lateAcks = append(lateAcks, ev.ID)
				}
			}
		}()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			_ = inW.Close()
			cancel()
			<-done
			t.Fatal("heartbeat renewal extended dev-loop lease across expiry via a second clock read")
		}
		<-readDone
		require.Empty(t, lateAcks, "heartbeat #3 past single-timestamp renewal lease must not be acked")
	})
}

type blockingDevWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	armed   atomic.Bool
	acks    chan struct{}
}

func (w *blockingDevWriter) Write(p []byte) (int, error) {
	if w.acks != nil && !w.armed.Load() {
		select {
		case w.acks <- struct{}{}:
		default:
		}
		return len(p), nil
	}
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

func TestDevLoopLeaseEnforcedIndependentlyOfStalledIO(t *testing.T) {
	unsetProductionEnv(t)

	// Build one helper CLI binary supporting multiple stall scenarios and
	// reporting process liveness via a TCP connection to the test harness.
	dir := t.TempDir()
	bin := filepath.Join(dir, "stall-cli")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := `package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		os.Exit(2)
	}
	mode := os.Args[1]
	liveAddr := os.Args[2]

	live, err := net.DialTimeout("tcp4", liveAddr, 5*time.Second)
	if err != nil {
		os.Exit(3)
	}
	defer live.Close()
	_, _ = io.WriteString(live, "alive\n")
	liveScan := bufio.NewScanner(live)

	endpoint := os.Getenv("AGENT_TETHER_ENDPOINT")
	toolNet := os.Getenv("AGENT_TETHER_TOOL_NETWORK")
	toolAddr := os.Getenv("AGENT_TETHER_TOOL_SOCKET")

	doInfer := func() {
		req, err := http.NewRequest(http.MethodPost, endpoint+"/v1/messages", strings.NewReader(` + "`" + `{"ok":true}` + "`" + `))
		if err != nil {
			os.Exit(4)
		}
		req.Header.Set("X-Api-Key", "placeholder")
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}

	switch mode {
	case "sleep":
		time.Sleep(30 * time.Second)
	case "infer":
		go doInfer()
		time.Sleep(30 * time.Second)
	case "wait-infer":
		if liveScan.Scan() {
			go doInfer()
		}
		time.Sleep(60 * time.Second)
	case "invalid-http":
		go func() {
			resp, err := (&http.Client{Timeout: 30 * time.Second}).Get(endpoint + "/v1/messages")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
		time.Sleep(30 * time.Second)
	case "drop-http":
		u, err := url.Parse(endpoint)
		if err != nil {
			os.Exit(5)
		}
		c, err := net.DialTimeout("tcp4", u.Host, 5*time.Second)
		if err != nil {
			os.Exit(6)
		}
		body := ` + "`" + `{"ok":true}` + "`" + `
		rawReq := fmt.Sprintf("POST /v1/messages HTTP/1.1\r\nHost: %s\r\nX-Api-Key: placeholder\r\nContent-Length: %d\r\n\r\n%s", u.Host, len(body), body)
		_, _ = io.WriteString(c, rawReq)
		// Wait for test signal after infer event is observed, then close TCP without exiting.
		if liveScan.Scan() {
			_ = c.Close()
			_, _ = io.WriteString(live, "dropped\n")
		}
		time.Sleep(30 * time.Second)
	case "stall-mcp":
		doInfer()
		c, err := net.DialTimeout(toolNet, toolAddr, 5*time.Second)
		if err != nil {
			os.Exit(7)
		}
		defer c.Close()
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(1024)
		}
		if uc, ok := c.(*net.UnixConn); ok {
			_ = uc.SetReadBuffer(1024)
		}
		_, _ = io.WriteString(c, ` + "`" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}` + "`" + `+"\n")
		// Intentionally never read from c so the server's tool reply write stalls.
		time.Sleep(30 * time.Second)
	case "tool-stop":
		doInfer()
		go func() {
			c, err := net.DialTimeout(toolNet, toolAddr, 5*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, ` + "`" + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}` + "`" + `+"\n")
			_, _ = io.Copy(io.Discard, c)
		}()
		time.Sleep(30 * time.Second)
	default:
		os.Exit(8)
	}
}
`
	testbin.BuildSource(t, bin, src)
	digest, err := DigestFile(bin)
	require.NoError(t, err)

	startLiveness := func(t *testing.T) (addr string, alive <-chan net.Conn, dead <-chan struct{}, signals <-chan string) {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		aliveCh := make(chan net.Conn, 1)
		deadCh := make(chan struct{})
		sigCh := make(chan string, 4)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				close(deadCh)
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			aliveCh <- c
			scan := bufio.NewScanner(c)
			for scan.Scan() {
				sigCh <- scan.Text()
			}
			close(deadCh)
		}()
		return ln.Addr().String(), aliveCh, deadCh, sigCh
	}

	makeStart := func(policy string, lease time.Duration, deadline time.Time) []byte {
		s := Start{
			Kind:        "start",
			Protocol:    ProtocolVersion,
			Profile:     "fixture",
			Policy:      policy,
			Runtime:     RuntimeInsecureDev,
			Memory:      1 << 30,
			Input:       sample(),
			LeaseMillis: lease.Milliseconds(),
		}
		if !deadline.IsZero() {
			s.DeadlineMillis = deadline.UnixMilli()
		}
		raw, err := json.Marshal(s)
		require.NoError(t, err)
		return append(raw, '\n')
	}

	t.Run("stalled-reader-during-infer-emit", func(t *testing.T) {
		liveAddr, _, cliDead, sigs := startLiveness(t)
		lease := 250 * time.Millisecond
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(10 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"infer", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)
		select {
		case sig := <-sigs:
			require.Equal(t, "alive", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not start")
		}

		// Do NOT read outR: runDevLoop blocks trying to emit the infer frame.
		// Lease expiry must still terminate the CLI and exit runDevLoop promptly.
		select {
		case <-cliDead:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("CLI stayed alive past lease expiry while out reader was stalled on infer emit")
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("runDevLoop stayed blocked past lease expiry while out reader was stalled on infer emit")
		}
	})

	t.Run("stalled-reader-during-ack-emit", func(t *testing.T) {
		liveAddr, _, cliDead, sigs := startLiveness(t)
		lease := 250 * time.Millisecond
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(10 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"sleep", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)
		select {
		case sig := <-sigs:
			require.Equal(t, "alive", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not start")
		}

		// Send heartbeat #1 without reading ack #1 from outR.
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)

		select {
		case <-cliDead:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("CLI stayed alive past lease expiry while out reader was stalled on ack emit")
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("runDevLoop stayed blocked past lease expiry while out reader was stalled on ack emit")
		}
	})

	t.Run("stalled-reader-during-failure-emit", func(t *testing.T) {
		liveAddr, _, cliDead, sigs := startLiveness(t)
		lease := 250 * time.Millisecond
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(10 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"invalid-http", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)
		select {
		case sig := <-sigs:
			require.Equal(t, "alive", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not start")
		}

		// CLI triggers fail("listener", "method") while outR is unread.
		select {
		case <-cliDead:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("CLI stayed alive past lease expiry while out reader was stalled on failure emit")
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("runDevLoop stayed blocked past lease expiry while out reader was stalled on failure emit")
		}
	})

	t.Run("stalled-reader-during-stopped-emit", func(t *testing.T) {
		liveAddr, _, cliDead, sigs := startLiveness(t)
		lease := 250 * time.Millisecond
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(10 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"tool-stop", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)
		select {
		case sig := <-sigs:
			require.Equal(t, "alive", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not start")
		}

		scan := bufio.NewScanner(outR)
		require.True(t, scan.Scan(), "expected infer event")
		var ev Event
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		require.Equal(t, "infer", ev.Kind)

		// Reply to infer so CLI transitions to calling the tool.
		replyRaw, err := json.Marshal(Response{Kind: "reply", ID: ev.ID, Body: json.RawMessage(`"ok"`)})
		require.NoError(t, err)
		_, err = inW.Write(append(replyRaw, '\n'))
		require.NoError(t, err)

		require.True(t, scan.Scan(), "expected tool event")
		ev = Event{}
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		require.Equal(t, "tool", ev.Kind)

		// Send stop:true and intentionally do NOT read the stopped frame from outR.
		stopRaw, err := json.Marshal(Response{Kind: "reply", ID: ev.ID, Stop: true})
		require.NoError(t, err)
		_, err = inW.Write(append(stopRaw, '\n'))
		require.NoError(t, err)

		select {
		case <-cliDead:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("CLI stayed alive after stop while out reader was stalled")
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("runDevLoop stayed blocked past lease expiry while out reader was stalled on stopped emit")
		}
	})

	t.Run("stalled-custom-non-closer-writer", func(t *testing.T) {
		liveAddr, liveConnCh, cliDead, sigs := startLiveness(t)
		lease := time.Second
		inR, inW := io.Pipe()
		defer inW.Close()
		bw := &blockingDevWriter{
			entered: make(chan struct{}),
			release: make(chan struct{}),
			acks:    make(chan struct{}, 1),
		}
		defer close(bw.release)

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer inR.Close()
			done <- runDevLoop(ctx, inR, bw, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(30 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"wait-infer", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)

		hbSeq := 0
		renew := func() error {
			hbSeq++
			if _, err := fmt.Fprintf(inW, `{"kind":"heartbeat","id":%d}`+"\n", hbSeq); err != nil {
				return err
			}
			select {
			case <-bw.acks:
				return nil
			case loopErr := <-done:
				return fmt.Errorf("dev loop exited before ack (err=%v)", loopErr)
			case <-time.After(5 * time.Second):
				return errors.New("timed out waiting for heartbeat ack")
			}
		}

		ticker := time.NewTicker(lease / 4)
		defer ticker.Stop()
		startupDeadline := time.After(15 * time.Second)
		for {
			select {
			case sig := <-sigs:
				require.Equal(t, "alive", sig)
				goto cliAlive
			case <-ticker.C:
				if rerr := renew(); rerr != nil {
					t.Fatalf("CLI did not start: %v", rerr)
				}
			case loopErr := <-done:
				t.Fatalf("CLI did not start: dev loop exited before CLI connected (err=%v)", loopErr)
			case <-startupDeadline:
				t.Fatal("CLI did not start")
			}
		}
	cliAlive:
		ticker.Stop()
		require.NoError(t, renew())
		bw.armed.Store(true)
		liveConn := <-liveConnCh
		_, err = io.WriteString(liveConn, "go\n")
		require.NoError(t, err)

		select {
		case <-bw.entered:
		case loopErr := <-done:
			t.Fatalf("dev loop exited before blocking writer was entered (err=%v)", loopErr)
		case <-time.After(5 * time.Second):
			t.Fatal("blocking writer was never entered")
		}

		// Even with an uninterruptible non-Closer io.Writer, lease expiry must kill
		// the CLI and allow runDevLoop to finish cleanup without waiting on bw.release.
		select {
		case <-cliDead:
		case <-time.After(lease + 3*time.Second):
			t.Fatal("CLI stayed alive past lease expiry while non-Closer writer was blocked")
		}
		select {
		case <-done:
		case <-time.After(lease + 3*time.Second):
			t.Fatal("runDevLoop stayed blocked past lease expiry while non-Closer writer was blocked")
		}
	})

	t.Run("stalled-http-reply-delivery-with-lease-shorter-than-deliver-timeout", func(t *testing.T) {
		liveAddr, liveConnCh, cliDead, sigs := startLiveness(t)
		lease := 250 * time.Millisecond
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(10 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"drop-http", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)
		var liveConn net.Conn
		select {
		case liveConn = <-liveConnCh:
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not connect liveness socket")
		}
		select {
		case sig := <-sigs:
			require.Equal(t, "alive", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not report alive")
		}

		// Read the infer frame, then tell CLI to drop its HTTP socket so deliver() stalls
		// waiting on res.delivered (which would otherwise block for the full 1s timeout).
		scan := bufio.NewScanner(outR)
		require.True(t, scan.Scan(), "expected infer event")
		var ev Event
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		require.Equal(t, "infer", ev.Kind)

		// Renew lease right before triggering stalled delivery so we measure a clean window.
		_, err = io.WriteString(inW, `{"kind":"heartbeat","id":1}`+"\n")
		require.NoError(t, err)
		require.True(t, scan.Scan(), "expected ack #1")

		_, err = io.WriteString(liveConn, "drop\n")
		require.NoError(t, err)
		select {
		case sig := <-sigs:
			require.Equal(t, "dropped", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not drop HTTP connection")
		}
		// Give the HTTP server handler a brief moment to observe the closed client socket.
		time.Sleep(15 * time.Millisecond)

		startedDeliver := time.Now()
		replyRaw, err := json.Marshal(Response{Kind: "reply", ID: ev.ID, Body: json.RawMessage(`"ok"`)})
		require.NoError(t, err)
		_, err = inW.Write(append(replyRaw, '\n'))
		require.NoError(t, err)

		// Lease (250ms) is much shorter than deliver's 1s timeout; CLI must be killed
		// well before 1s!
		select {
		case <-cliDead:
		case <-time.After(750 * time.Millisecond):
			t.Fatalf("CLI stayed alive %s past stalled HTTP delivery (lease=%s)", time.Since(startedDeliver), lease)
		}
		select {
		case <-done:
		case <-time.After(750 * time.Millisecond):
			t.Fatalf("runDevLoop stayed blocked %s past stalled HTTP delivery (lease=%s)", time.Since(startedDeliver), lease)
		}
	})

	t.Run("stalled-mcp-tool-delivery-with-lease-shorter-than-deliver-timeout", func(t *testing.T) {
		liveAddr, _, cliDead, sigs := startLiveness(t)
		lease := 400 * time.Millisecond
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		// Keep workDir short so Unix domain socket paths stay under macOS's 104-byte
		// sun_path limit and exercise real Unix socket backpressure inside serveBoxTool.
		var workDir string
		if runtime.GOOS != "windows" {
			wd, werr := os.MkdirTemp("/tmp", "atdev-mcp-")
			require.NoError(t, werr)
			t.Cleanup(func() { _ = os.RemoveAll(wd) })
			workDir = wd
		} else {
			workDir = t.TempDir()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, workDir, Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(20 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"stall-mcp", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		events := make(chan Event, 8)
		acks := make(chan int, 16)
		go func() {
			defer close(events)
			defer close(acks)
			scan := bufio.NewScanner(outR)
			for scan.Scan() {
				var ev Event
				if json.Unmarshal(scan.Bytes(), &ev) != nil {
					return
				}
				if ev.Kind == "ack" {
					acks <- ev.ID
				} else {
					events <- ev
				}
			}
		}()

		_, err := inW.Write(makeStart(digest, lease, time.Time{}))
		require.NoError(t, err)

		hbSeq := 0
		renew := func() error {
			hbSeq++
			if _, err := fmt.Fprintf(inW, `{"kind":"heartbeat","id":%d}`+"\n", hbSeq); err != nil {
				return err
			}
			select {
			case got, ok := <-acks:
				if !ok {
					return errors.New("output stream closed before heartbeat ack")
				}
				if got != hbSeq {
					return fmt.Errorf("unexpected ack id %d (want %d)", got, hbSeq)
				}
				return nil
			case loopErr := <-done:
				return fmt.Errorf("dev loop exited before ack (err=%v)", loopErr)
			case <-time.After(5 * time.Second):
				return errors.New("timed out waiting for heartbeat ack")
			}
		}

		ticker := time.NewTicker(lease / 4)
		defer ticker.Stop()
		startupDeadline := time.After(15 * time.Second)
		for {
			select {
			case sig := <-sigs:
				require.Equal(t, "alive", sig)
				goto cliAlive
			case <-ticker.C:
				if rerr := renew(); rerr != nil {
					t.Fatalf("CLI did not start: %v", rerr)
				}
			case loopErr := <-done:
				t.Fatalf("CLI did not start: dev loop exited before CLI connected (err=%v)", loopErr)
			case <-startupDeadline:
				t.Fatal("CLI did not start")
			}
		}
	cliAlive:

		nextEvent := func(wantKind string) Event {
			t.Helper()
			for {
				select {
				case ev, ok := <-events:
					require.True(t, ok, "expected %s event", wantKind)
					require.Equal(t, wantKind, ev.Kind)
					return ev
				case <-ticker.C:
					require.NoError(t, renew())
				case loopErr := <-done:
					t.Fatalf("dev loop exited before %s event (err=%v)", wantKind, loopErr)
				case <-startupDeadline:
					t.Fatalf("timed out waiting for %s event", wantKind)
				}
			}
		}

		ev := nextEvent("infer")

		// Reply to infer so CLI proceeds to tool call.
		replyRaw, err := json.Marshal(Response{Kind: "reply", ID: ev.ID, Body: json.RawMessage(`"ok"`)})
		require.NoError(t, err)
		_, err = inW.Write(append(replyRaw, '\n'))
		require.NoError(t, err)

		ev = nextEvent("tool")
		ticker.Stop()

		// Renew lease then send a large (~220KB) tool reply while the CLI never reads
		// from the tool socket, stalling conn.Write inside serveBoxTool + deliver().
		require.NoError(t, renew())

		bigBody, err := json.Marshal(strings.Repeat("x", 220*1024))
		require.NoError(t, err)
		startedDeliver := time.Now()
		toolReplyRaw, err := json.Marshal(Response{Kind: "reply", ID: ev.ID, Body: bigBody})
		require.NoError(t, err)
		_, err = inW.Write(append(toolReplyRaw, '\n'))
		require.NoError(t, err)

		// Lease (400ms) is shorter than deliver's 1s timeout; CLI must be killed
		// before deliver's timeout elapses.
		select {
		case <-cliDead:
		case <-time.After(950 * time.Millisecond):
			t.Fatalf("CLI stayed alive %s past stalled MCP tool delivery (lease=%s)", time.Since(startedDeliver), lease)
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("runDevLoop stayed blocked %s past stalled MCP tool delivery (lease=%s)", time.Since(startedDeliver), lease)
		}
	})

	t.Run("attempt-deadline-enforced-while-out-reader-stalled", func(t *testing.T) {
		liveAddr, _, cliDead, sigs := startLiveness(t)
		lease := 5 * time.Second
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			defer outW.Close()
			defer inR.Close()
			done <- runDevLoop(ctx, inR, outW, t.TempDir(), Isolation{
				Runtime:  insecureDevForTest,
				Image:    digest,
				Lease:    lease,
				Grace:    20 * time.Millisecond,
				Deadline: time.Now().Add(10 * time.Second),
			}, InsecureDevOptions{
				ConfirmInsecureDev: true,
				Executable:         bin,
				Args:               []string{"infer", liveAddr},
				WarningWriter:      io.Discard,
			})
		}()

		// Tight 350ms attempt deadline_ms despite 5s lease and unread outR.
		_, err := inW.Write(makeStart(digest, lease, time.Now().Add(350*time.Millisecond)))
		require.NoError(t, err)
		select {
		case sig := <-sigs:
			require.Equal(t, "alive", sig)
		case <-time.After(5 * time.Second):
			t.Fatal("CLI did not start")
		}

		select {
		case <-cliDead:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("CLI stayed alive past attempt deadline_ms while out reader was stalled")
		}
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("runDevLoop stayed blocked past attempt deadline_ms while out reader was stalled")
		}
	})

	t.Run("insecure-dev-starter-end-to-end-stalled-reader", func(t *testing.T) {
		liveAddr, liveConnCh, cliDead, sigs := startLiveness(t)
		// InsecureDevStarter stages a fresh copy of Executable inside workDir.
		// Copying a compiled amd64 Go binary onto a new path incurs fresh
		// Rosetta translation and macOS first-exec verification inside the
		// short lease window; exec'ing the already-warmed binary via a tiny
		// launcher keeps staging and digest verification end-to-end without
		// measuring unrelated binary re-translation inside the lease. macOS
		// first-exec verification on the newly staged script can take several
		// seconds on a busy machine, so keep the lease alive with heartbeats
		// until the CLI reports alive, then stop reading inst and trigger infer
		// with the deadline far ahead (45s) to prove lease expiry—not the
		// deadline—kills the CLI.
		execPath := bin
		execDigest := digest
		if runtime.GOOS != "windows" {
			execPath = filepath.Join(t.TempDir(), "launch-stall-cli.sh")
			script := fmt.Sprintf("#!/bin/sh\nexec '%s' \"$@\"\n", strings.ReplaceAll(bin, "'", `'"'"'`))
			require.NoError(t, os.WriteFile(execPath, []byte(script), 0o700))
			var derr error
			execDigest, derr = DigestFile(execPath)
			require.NoError(t, derr)
		}
		lease := 6 * time.Second
		starter, err := NewInsecureDevStarter(InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         execPath,
			Args:               []string{"wait-infer", liveAddr},
			WarningWriter:      io.Discard,
		})
		require.NoError(t, err)
		inst, err := starter.Start(t.Context(), Isolation{
			Runtime:  insecureDevForTest,
			Image:    execDigest,
			Lease:    lease,
			Grace:    20 * time.Millisecond,
			Deadline: time.Now().Add(45 * time.Second),
		})
		require.NoError(t, err)
		defer inst.Close()

		_, err = inst.Write(makeStart(execDigest, lease, time.Time{}))
		require.NoError(t, err)
		di := inst.(*devInstance)
		ackReader := bufio.NewReader(inst)
		hbSeq := 0
		renew := func() error {
			hbSeq++
			if _, err := fmt.Fprintf(inst, `{"kind":"heartbeat","id":%d}`+"\n", hbSeq); err != nil {
				return err
			}
			line, err := ackReader.ReadBytes('\n')
			if err != nil {
				return err
			}
			var ev Event
			if err := json.Unmarshal(line, &ev); err != nil {
				return err
			}
			if ev.Kind != "ack" || ev.ID != hbSeq {
				return fmt.Errorf("unexpected ack frame %s", strings.TrimSpace(string(line)))
			}
			return nil
		}

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		startupDeadline := time.After(25 * time.Second)
		for {
			select {
			case sig := <-sigs:
				require.Equal(t, "alive", sig)
				goto cliAlive
			case <-ticker.C:
				if rerr := renew(); rerr != nil {
					t.Fatalf("CLI did not start: %v", rerr)
				}
			case <-di.done:
				t.Fatalf("CLI did not start: dev loop exited before CLI connected (cleanupErr=%v)", di.cleanupErr)
			case <-startupDeadline:
				t.Fatal("CLI did not start")
			}
		}
	cliAlive:
		ticker.Stop()
		require.NoError(t, renew())

		// Stop reading from inst (simulating a stalled host reader on io.Pipe)
		// before triggering the CLI's infer request.
		liveConn := <-liveConnCh
		_, err = io.WriteString(liveConn, "go\n")
		require.NoError(t, err)

		select {
		case <-cliDead:
		case <-time.After(lease + 4*time.Second):
			t.Fatal("InsecureDevStarter CLI stayed alive past lease expiry while host reader was stalled")
		}
		require.NoError(t, inst.Close())
	})
}

type fakeDevTree struct {
	terminated atomic.Int32
}

func (f *fakeDevTree) Terminate() (bool, error) {
	f.terminated.Add(1)
	return true, nil
}
func (f *fakeDevTree) WaitTreeGone(time.Duration) error { return nil }
func (f *fakeDevTree) Close() error                     { return nil }

func TestDevLeaseSingleOwnerGoroutine(t *testing.T) {
	t.Run("lease-renewal-and-direct-tree-termination-on-expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tree := &fakeDevTree{}
			w := newDevLease(t.Context(), 100*time.Millisecond, time.Now)
			defer w.stop()
			require.True(t, w.attachTree(tree))

			// Renew at t=60ms -> new deadline at t=160ms.
			time.Sleep(60 * time.Millisecond)
			require.True(t, w.renew())

			// Advance past original 100ms deadline (t=120ms): must NOT terminate or cancel.
			time.Sleep(60 * time.Millisecond)
			synctest.Wait()
			require.NoError(t, w.ctx.Err())
			require.Equal(t, int32(0), tree.terminated.Load())

			// Advance past renewed 160ms deadline (t=170ms): terminates tree directly and cancels ctx.
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			require.Error(t, w.ctx.Err())
			require.Equal(t, int32(1), tree.terminated.Load())
			require.True(t, w.wasKilled())
			require.False(t, w.renew())
		})
	})

	t.Run("attempt-deadline-tightening-replaces-owned-timer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tree := &fakeDevTree{}
			w := newDevLease(t.Context(), time.Minute, time.Now)
			defer w.stop()
			require.True(t, w.attachTree(tree))

			require.True(t, w.setAttemptDeadline(time.Now().Add(200*time.Millisecond)))
			// Replace with a later/tighter deadline before expiry: verify only active deadline fires.
			require.True(t, w.setAttemptDeadline(time.Now().Add(300*time.Millisecond)))

			time.Sleep(250 * time.Millisecond)
			synctest.Wait()
			require.NoError(t, w.ctx.Err(), "superseded attempt deadline must not expire lease")
			require.Equal(t, int32(0), tree.terminated.Load())

			time.Sleep(60 * time.Millisecond)
			synctest.Wait()
			require.Error(t, w.ctx.Err(), "active attempt deadline must expire lease")
			require.Equal(t, int32(1), tree.terminated.Load())
		})
	})

	t.Run("stop-exits-goroutine-without-killing-tree", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tree := &fakeDevTree{}
			w := newDevLease(t.Context(), 100*time.Millisecond, time.Now)
			require.True(t, w.attachTree(tree))

			w.stop()
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			require.Equal(t, int32(0), tree.terminated.Load(), "stopped lease goroutine must never terminate tree")
		})
	})

	t.Run("delayed-renewal-cannot-win-against-expired-timer", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			synctest.Test(t, func(t *testing.T) {
				tree := &fakeDevTree{}
				pauseCheck := make(chan struct{})
				inCheck := make(chan struct{})
				var gateArmed atomic.Bool
				nowFn := func() time.Time {
					ts := time.Now()
					if gateArmed.CompareAndSwap(true, false) {
						close(inCheck)
						<-pauseCheck
					}
					return ts
				}

				w := newDevLease(t.Context(), 50*time.Millisecond, nowFn)
				defer w.stop()
				require.True(t, w.attachTree(tree))

				time.Sleep(20 * time.Millisecond)
				gateArmed.Store(true)
				checkDone := make(chan bool, 1)
				go func() { checkDone <- w.checkActive() }()
				<-inCheck

				// Queue a renewal while lease is still active (t=20ms < 50ms).
				renewDone := make(chan bool, 1)
				go func() { renewDone <- w.renew() }()
				synctest.Wait()

				// Advance past the 50ms expiry while the renewal waits on reqCh.
				time.Sleep(40 * time.Millisecond)
				close(pauseCheck)

				require.True(t, <-checkDone)
				require.False(t, <-renewDone, "iteration %d: delayed renewal must not renew expired dev lease", i)
				require.Error(t, w.ctx.Err())
				require.Equal(t, int32(1), tree.terminated.Load())
			})
		}
	})

	t.Run("delayed-attempt-deadline-resets-against-absolute-expiry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tree := &fakeDevTree{}
			pauseCheck := make(chan struct{})
			inCheck := make(chan struct{})
			var gateArmed atomic.Bool
			nowFn := func() time.Time {
				ts := time.Now()
				if gateArmed.CompareAndSwap(true, false) {
					close(inCheck)
					<-pauseCheck
				}
				return ts
			}

			w := newDevLease(t.Context(), time.Minute, nowFn)
			defer w.stop()
			require.True(t, w.attachTree(tree))

			attemptDeadline := time.Now().Add(80 * time.Millisecond)
			time.Sleep(10 * time.Millisecond)
			gateArmed.Store(true)
			checkDone := make(chan bool, 1)
			go func() { checkDone <- w.checkActive() }()
			<-inCheck

			// Queue setAttemptDeadline at t=10ms, then delay delivery until t=50ms.
			setDone := make(chan bool, 1)
			go func() { setDone <- w.setAttemptDeadline(attemptDeadline) }()
			synctest.Wait()
			time.Sleep(40 * time.Millisecond)
			close(pauseCheck)

			require.True(t, <-checkDone)
			require.True(t, <-setDone)

			// Timer must expire at absolute t=80ms (30ms remaining), not t=120ms.
			time.Sleep(29 * time.Millisecond)
			synctest.Wait()
			require.NoError(t, w.ctx.Err())
			time.Sleep(1 * time.Millisecond)
			synctest.Wait()
			require.Error(t, w.ctx.Err())
			require.Equal(t, int32(1), tree.terminated.Load())
		})
	})
}

// A request whose client has gone is still forwarded to the loop and waits for
// its reply, as attempt mode does at v0.1.0-rc.3: there is no cancel frame, so
// the host decides what an undeliverable reply means. See PROTOCOL.md.
func TestDevHTTPHandlerForwardsRequestWhoseClientLeft(t *testing.T) {
	for _, mode := range []string{"before-acceptance", "after-acceptance"} {
		t.Run(mode, func(t *testing.T) {
			reqs := make(chan BoxRequest)
			h := devHTTPHandler(t.Context(), "127.0.0.1:9999", "/inference", "", "X-Api-Key", "placeholder", reqs)
			clientCtx, clientLeft := context.WithCancel(t.Context())
			if mode == "before-acceptance" {
				clientLeft()
			}
			done := make(chan string, 1)
			go func() {
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9999/inference", strings.NewReader(`{"ok":true}`)).WithContext(clientCtx)
				req.Host = "127.0.0.1:9999"
				req.URL.Scheme = ""
				req.URL.Host = ""
				req.Header.Set("X-Api-Key", "placeholder")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				done <- rec.Body.String()
			}()
			var got BoxRequest
			select {
			case got = <-reqs:
			case <-done:
				t.Fatal("handler dropped a request whose client had left")
			case <-time.After(2 * time.Second):
				t.Fatal("request never reached the loop")
			}
			clientLeft()
			select {
			case <-done:
				t.Fatal("handler stopped waiting for the reply when its client left")
			case <-time.After(50 * time.Millisecond):
			}
			delivered := make(chan error, 1)
			got.Reply <- BoxReply{Body: "answer", Delivered: delivered}
			select {
			case body := <-done:
				require.Equal(t, "answer", body)
				require.NoError(t, <-delivered)
			case <-time.After(2 * time.Second):
				t.Fatal("handler never wrote the reply")
			}
		})
	}
}

// G1: insecure-dev accepts only the credential headers the box runner checks.
// Any other header would leave the loopback listener with no credential to
// match, so the starter refuses it and the listener fails closed.
func TestInsecureDevRefusesCredentialOverrideTheListenerCannotCheck(t *testing.T) {
	for _, opts := range []InsecureDevOptions{
		{ConfirmInsecureDev: true, CredentialHeader: "X-Custom"},
		{ConfirmInsecureDev: true, CredentialHeader: "Proxy-Authorization"},
		{ConfirmInsecureDev: true, CredentialValue: "  "},
		{ConfirmInsecureDev: true, CredentialValue: "a\r\nb"},
	} {
		_, err := NewInsecureDevStarter(opts)
		require.ErrorIs(t, err, ErrConfig)
	}
	_, err := NewInsecureDevStarter(InsecureDevOptions{ConfirmInsecureDev: true, CredentialHeader: "Authorization", CredentialValue: "Bearer placeholder"})
	require.NoError(t, err)

	newReq := func(header string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9999/inference", strings.NewReader(`{}`))
		req.Host = "127.0.0.1:9999"
		req.URL.Scheme, req.URL.Host = "", ""
		if header != "" {
			req.Header.Set(header, "placeholder")
		}
		return req
	}
	for _, header := range []string{"X-Custom", "Proxy-Authorization", ""} {
		_, fault := devInspectHTTP(newReq(header), "127.0.0.1:9999", "/inference", "", header, "placeholder")
		require.Equal(t, "credential", fault, "header %q", header)
	}
	_, fault := devInspectHTTP(newReq("X-Api-Key"), "127.0.0.1:9999", "/inference", "", "X-Api-Key", "placeholder")
	require.Empty(t, fault)
}

// D6: insecure-dev gives the CLI the same input the container runner does, so
// a seeded continuation carries its history for both CLIs (a Codex one may
// carry no new part at all).
func TestInsecureDevLaunchCarriesTheSeed(t *testing.T) {
	seed := []SeedMessage{{Role: SeedRoleUser, Text: "earlier question"}, {Role: SeedRoleAssistant, Text: "earlier answer"}}
	opts := InsecureDevOptions{Executable: "/bin/true", RelayCommand: []string{"/bin/true"}}
	build := func(id string, in Input) string {
		pol, _, err := LoadPolicy(id)
		require.NoError(t, err)
		cmd, err := devBuildCommandForOS(t.Context(), "darwin", Start{Input: in}, t.TempDir(), "http://127.0.0.1:9999", "tcp4", "127.0.0.1:9998", pol, true, opts)
		require.NoError(t, err)
		stdin, err := io.ReadAll(cmd.Stdin)
		require.NoError(t, err)
		return string(stdin)
	}

	in := Input{Instructions: "x", Seed: seed, Parts: []string{"next"}, Model: "m"}
	var msg struct {
		Message struct {
			Content []struct{ Text string }
		}
	}
	require.NoError(t, json.Unmarshal([]byte(build("claude", in)), &msg))
	var texts []string
	for _, c := range msg.Message.Content {
		texts = append(texts, c.Text)
	}
	require.Equal(t, AttemptEffectiveParts(in), texts)
	require.Equal(t, RenderSeed(seed), texts[0])

	require.Equal(t, FormatCodexPrompt(in)+"\n", build("codex", in))
	in.Parts = nil
	require.Equal(t, RenderSeed(seed)+"\n", build("codex", in))
}

// docs/macos.md, "Developer mode": code mode is refused outside the container, so a
// code-mode profile is refused when it is built, and not run without its policy.
func TestInsecureDevProfileRefusesCodeModeProfiles(t *testing.T) {
	starter, err := NewInsecureDevStarter(InsecureDevOptions{ConfirmInsecureDev: true, Executable: "claude"})
	require.NoError(t, err)
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64)}
	for _, id := range []string{"claude-code", "codex-code"} {
		_, err := InsecureDevProfile(id, insecureDevForTest, "claude-sonnet-4-6", cfg, starter)
		require.ErrorIs(t, err, ErrConfig, id)
	}
}

// Expiry runs on its own goroutine after a cancellation. Nothing starts or
// renews in between.
func TestDevLeaseIsNotLiveOnceItsParentWasCancelled(t *testing.T) {
	for range 200 {
		ctx, cancel := context.WithCancel(t.Context())
		w := newDevLease(ctx, time.Minute, time.Now)
		cancel()
		require.False(t, w.renew())
		require.False(t, w.checkActive())
		require.False(t, w.setAttemptDeadline(time.Now().Add(time.Minute)))
	}
}

// overlapWriter fails the test when two writes overlap.
type overlapWriter struct {
	busy    atomic.Bool
	overlap atomic.Bool
}

func (w *overlapWriter) Write(p []byte) (int, error) {
	if !w.busy.CompareAndSwap(false, true) {
		w.overlap.Store(true)
	}
	time.Sleep(5 * time.Millisecond)
	w.busy.Store(false)
	return len(p), nil
}

// One starter serves concurrent attempts, and a caller's writer never gets two
// of its warnings at once.
func TestInsecureDevWarningsAreWrittenOneAtATime(t *testing.T) {
	unsetProductionEnv(t)
	out := &overlapWriter{}
	starter, err := NewInsecureDevStarter(InsecureDevOptions{ConfirmInsecureDev: true, Executable: "claude", WarningWriter: out})
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			inst, err := starter.Start(t.Context(), Isolation{Runtime: insecureDevForTest, Lease: time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)})
			if err == nil {
				_ = inst.Close()
			}
		})
	}
	wg.Wait()
	require.True(t, starter.warnMu.TryLock())
	require.False(t, out.overlap.Load())
}
