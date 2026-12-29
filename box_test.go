package agenttether

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var devIdentifier = regexp.MustCompile(`InsecureDev|Dev[A-Z]|^dev[A-Z]|^Dev$`)

// The container runner and insecure-dev run one box: the same lease
// watchdog, loop, listeners, relay and launch builder, each from its own
// adapter. The shared files spawn and kill nothing and know nothing of
// insecure-dev, and the production runner references no dev-only code. See
// SECURITY.md, "One box loop".
func TestTheBoxIsSharedAndDevCodeStaysOutOfTheRunner(t *testing.T) {
	identifiers := func(path string) (*ast.File, []string) {
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		file, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		require.NoError(t, err)
		var names []string
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				names = append(names, id.Name)
			}
			return true
		})
		return file, names
	}
	uses := func(path, name string) bool {
		_, names := identifiers(path)
		for _, n := range names {
			if n == name {
				return true
			}
		}
		return false
	}

	shared, err := filepath.Glob("box_*.go")
	require.NoError(t, err)
	runner, err := filepath.Glob("cmd/agent-tether-runner/*.go")
	require.NoError(t, err)
	require.NotEmpty(t, runner)
	checked := 0
	for _, path := range append(shared, runner...) {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		checked++
		file, names := identifiers(path)
		for _, name := range names {
			require.False(t, devIdentifier.MatchString(name), "%s references dev-only code: %s", path, name)
		}
		if strings.HasPrefix(path, "box_") {
			for _, imp := range file.Imports {
				pkg, err := strconv.Unquote(imp.Path.Value)
				require.NoError(t, err)
				require.NotContains(t, []string{"os/exec", "syscall", "os"}, pkg, "%s must leave spawning, confining and killing to its adapters", path)
			}
		}
	}
	require.Greater(t, checked, 10)

	// Both adapters run the shared pieces, not their own.
	for name, sites := range map[string][2]string{
		"NewBoxLease":    {"dev_mode.go", "cmd/agent-tether-runner/main_linux.go"},
		"BoxAttempt":     {"dev_mode.go", "cmd/agent-tether-runner/attempt_loop.go"},
		"BuildBoxLaunch": {"dev_mode.go", "cmd/agent-tether-runner/launch.go"},
		"ServeBoxTools":  {"dev_mode.go", "cmd/agent-tether-runner/relay.go"},
	} {
		for _, path := range sites {
			require.True(t, uses(path, name), "%s must use the shared %s", path, name)
		}
	}
	// The inference listener is one handler: insecure-dev takes its default
	// bound and the runner sets the bound its mode needs.
	require.True(t, uses("dev_mode.go", "BoxInferenceHandler"), "dev_mode.go must use the shared BoxInferenceHandler")
	require.True(t, uses("cmd/agent-tether-runner/listener_linux.go", "BoxInferenceHandlerWithLimit"), "the runner must use the shared BoxInferenceHandlerWithLimit")
}

// The launch the container runner and insecure-dev give one attempt is the
// same command line and the same input; they differ only in the site: where
// the tool relay is and where the instructions file lives. See SECURITY.md,
// "One box loop".
func TestBoxLaunchDiffersOnlyBySite(t *testing.T) {
	in := Input{
		Model:        "m-1",
		MaxTokens:    512,
		Instructions: "be brief",
		Parts:        []string{"hello"},
		Tools:        []Definition{{Name: "lookup", Description: "d", Schema: []byte(`{"type":"object"}`)}},
	}
	start := Start{Kind: "start", Protocol: ProtocolVersion, Runtime: RuntimeRunsc, Input: in, WireModel: "wire-m"}
	devSite := func(p Policy) BoxLaunchSite {
		return BoxLaunchSite{
			PolicyEnv:        p.Env,
			Relay:            []string{"/work/relay", "dev-relay"},
			RelayEnv:         [][2]string{{"AGENT_TETHER_TOOL_NETWORK", "unix"}, {"AGENT_TETHER_TOOL_SOCKET", "/work/t.sock"}},
			InstructionsFile: "/work/instructions.txt",
		}
	}
	siteSpecific := func(args []string) []string {
		out := append([]string(nil), args...)
		for i, a := range out {
			if strings.HasPrefix(a, "model_instructions_file=") || strings.HasPrefix(a, "mcp_servers=") || (i > 0 && out[i-1] == "--mcp-config") {
				out[i] = "<site>"
			}
		}
		return out
	}
	for _, id := range []string{"claude", "codex"} {
		t.Run(id, func(t *testing.T) {
			p, _, err := LoadPolicy(id)
			require.NoError(t, err)
			container, err := BuildBoxLaunch(start, p, "http://127.0.0.1:1", BoxLaunchSite{PolicyEnv: p.Env})
			require.NoError(t, err)
			dev, err := BuildBoxLaunch(start, p, "http://127.0.0.1:1", devSite(p))
			require.NoError(t, err)

			require.Equal(t, container.Stdin, dev.Stdin)
			require.Equal(t, container.Env, dev.Env)
			require.Equal(t, siteSpecific(container.Args), siteSpecific(dev.Args))
			require.NotEqual(t, container.Args, dev.Args)
			require.Contains(t, strings.Join(container.Args, "\n"), "wire-m")

			// The container keeps exactly what the policy pins.
			require.Equal(t, p.Args[0], container.Args[0])
			joined := strings.Join(dev.Args, "\n")
			require.Contains(t, joined, "/work/relay")
			require.Contains(t, joined, "AGENT_TETHER_TOOL_SOCKET")
			if id == "codex" {
				require.Contains(t, container.Files, boxCodexInstructionsFile)
				require.Contains(t, dev.Files, "/work/instructions.txt")
				require.Contains(t, strings.Join(container.Args, "\n"), `command="/agent-tether-runner",required=true,enabled=true,tools={lookup={approval_mode="approve"}}`)
			}
		})
	}

	_, err := BuildBoxLaunch(Start{Input: in, WireModel: " "}, Policy{Codec: "claude"}, "http://127.0.0.1:1", BoxLaunchSite{})
	require.ErrorIs(t, err, ErrStart)
}

// A tool relay with no token serves nothing unless it says it is
// unauthenticated, and one with a token refuses a connection that does not
// send it. See SECURITY.md, "Security hooks are required at construction".
func TestBoxToolRelayNeedsATokenOrAnExplicitOptOut(t *testing.T) {
	call := func(relay BoxToolRelay, preamble string) string {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); ServeBoxTools(ctx, ln, relay, make(chan BoxRequest)) }()
		defer func() { cancel(); _ = ln.Close(); <-done }()
		conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
		if err != nil {
			return ""
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte(preamble + `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"))
		out, _ := io.ReadAll(conn)
		return string(out)
	}
	require.Empty(t, call(BoxToolRelay{}, ""))
	require.Empty(t, call(BoxToolRelay{Token: "secret", Unauthenticated: true}, "secret\n"))
	require.Empty(t, call(BoxToolRelay{Token: "secret"}, ""))
	require.Empty(t, call(BoxToolRelay{Token: "secret"}, "wrong!\n"))
	require.Contains(t, call(BoxToolRelay{Token: "secret"}, "secret\n"), `"result"`)
	require.Contains(t, call(BoxToolRelay{Unauthenticated: true}, ""), `"result"`)
}
