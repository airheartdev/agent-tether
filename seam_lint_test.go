package agenttether

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// moduleGoFiles returns every Go file of the module, by path relative to the
// module root.
func moduleGoFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	require.NoError(t, filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") {
			files = append(files, filepath.ToSlash(path))
		}
		return nil
	}))
	require.NotEmpty(t, files)
	return files
}

// callsIn lists, for one file, the functions and methods it calls by the name
// written at the call: "f" for f(...) and ".m" for x.m(...).
func callsIn(t *testing.T, path string) map[string]int {
	t.Helper()
	src, err := os.ReadFile(path)
	require.NoError(t, err)
	file, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	require.NoError(t, err)
	calls := map[string]int{}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			calls[fn.Name]++
		case *ast.SelectorExpr:
			calls["."+fn.Sel.Name]++
		}
		return true
	})
	return calls
}

// The verifier that accepts every program-bridge peer is for tests. No
// production file may import it, so a bridge that serves any local process
// cannot be built by accident. See SECURITY.md, "Security hooks are required
// at construction".
func TestOnlyTestsImportTheUnverifiedPeerAdapter(t *testing.T) {
	const adapter = "github.com/airheartdev/agent-tether/internal/unverifiedpeer"
	importers := 0
	for _, path := range moduleGoFiles(t) {
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range file.Imports {
			got, err := strconv.Unquote(imp.Path.Value)
			require.NoError(t, err)
			if got != adapter {
				continue
			}
			importers++
			require.True(t, strings.HasSuffix(path, "_test.go"), "%s imports the unverified peer adapter outside a test", path)
		}
	}
	require.NotZero(t, importers, "the adapter is unused; delete it")
}

// Attempt mode reaches its box only through the attempt gate: the gate alone
// builds the frame writer and the lease controller of an attempt and alone
// queues frames, and a dispatch takes the controller-backed authority. See
// PROTOCOL.md, "One emit gate for attempt mode".
func TestAttemptModeWritesOnlyThroughTheGate(t *testing.T) {
	host := callsIn(t, "host.go")
	require.Zero(t, host["newFrameWriter"], "host.go builds a frame writer; only the attempt gate may")
	require.Zero(t, host["newLeaseController"], "host.go builds a lease controller; only the attempt gate may")
	hostSrc, err := os.ReadFile("host.go")
	require.NoError(t, err)
	// tel.enqueue is the telemetry queue, not the box; no frame writer is
	// named anywhere in the file.
	require.NotContains(t, string(hostSrc), "rameWriter", "host.go names a frame writer; frames go through the attempt gate")
	require.NotZero(t, host[".permit"], "supervise no longer asks the gate for permits")
	require.NotZero(t, host[".send"])

	gate := callsIn(t, "attempt_gate.go")
	require.Equal(t, 1, gate["newFrameWriter"])
	require.Equal(t, 1, gate["newLeaseController"])

	// The two run modes each have one owner of their writer and controller.
	for _, path := range moduleGoFiles(t) {
		if strings.HasSuffix(path, "_test.go") || strings.Contains(path, "/") {
			continue
		}
		calls := callsIn(t, path)
		switch path {
		case "attempt_gate.go", "session.go":
		case "supervisor.go":
			require.Zero(t, calls["newLeaseController"], path)
		default:
			require.Zero(t, calls["newFrameWriter"], "%s builds a frame writer", path)
			require.Zero(t, calls["newLeaseController"], "%s builds a lease controller", path)
		}
	}

	// dispatch and its authority check cannot be handed the host's Authority.
	src := hostSrc
	require.Contains(t, string(src), "func dispatch(ctx context.Context, host dispatchAuthority,")
	require.Contains(t, string(src), "func authorizeDispatch(hostCtx, callCtx context.Context, host dispatchAuthority)")
	code, err := os.ReadFile("code_mode.go")
	require.NoError(t, err)
	require.Contains(t, string(code), "invokeProgramTool(ctx context.Context, host dispatchAuthority,")
}
