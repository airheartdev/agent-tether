package testbin

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Build compiles target into outPath and runs it once with warmArgs so first-exec
// OS verification and Rosetta translation do not consume short test budgets.
func Build(t testing.TB, outPath, target string, warmArgs ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", outPath, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build test binary %s: %v\n%s", outPath, err, string(out))
	}
	_ = exec.CommandContext(t.Context(), outPath, warmArgs...).Run()
	return outPath
}

// BuildSource writes src to a temporary main.go, compiles it into outPath, and
// warms the resulting binary once with warmArgs.
func BuildSource(t testing.TB, outPath, src string, warmArgs ...string) string {
	t.Helper()
	srcPath := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write test binary source for %s: %v", outPath, err)
	}
	return Build(t, outPath, srcPath, warmArgs...)
}
