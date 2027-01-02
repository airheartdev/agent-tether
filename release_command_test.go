package agenttether_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReleasePublishesTheCommand(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	require.NoError(t, err)
	_, job, found := strings.Cut(string(raw), "\n  command:\n")
	require.True(t, found)
	// The runner's job holds the gate: a valid tag and a green verify.yml run.
	require.Contains(t, job, "needs: [build-and-attest, command-on-macos]")
	for _, platform := range []string{"darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64"} {
		require.Contains(t, job, "- platform: "+platform+"\n")
		require.Contains(t, string(raw), platform+": ${{ steps.build.outputs."+platform+" }}")
	}
	last := 0
	for _, step := range []string{
		"scripts/build-command.sh",
		`"$sum" != "$ELSEWHERE"`,
		"scripts/check-command.sh",
		"${BINARY}.spdx.json",
		"actions/attest-build-provenance@",
		"actions/attest-sbom@",
		"scripts/verify-release.sh",
		"actions/upload-artifact@",
	} {
		at := strings.Index(job, step)
		require.Greater(t, at, last, "%s is missing or out of order", step)
		last = at
	}
	// Only a valid release tag publishes; a run by hand on anything else does not.
	require.Contains(t, string(raw), "release_tag: ${{ steps.ref-check.outputs.release_tag }}")
	for _, step := range []string{"Attest the command's build provenance", "Attest the command's SBOM", "Verify the command's attestations", "Upload the command"} {
		require.Contains(t, job, "- name: "+step+"\n        if: needs.build-and-attest.outputs.release_tag != ''\n")
	}
	toolchain, err := os.ReadFile("go.mod")
	require.NoError(t, err)
	_, version, found := strings.Cut(string(toolchain), "\ntoolchain go")
	require.True(t, found)
	version, _, _ = strings.Cut(version, "\n")
	require.Equal(t, 3, strings.Count(string(raw), `"`+version+`"`), "every job has to build with the toolchain of go.mod")
}

func TestBuiltCommandServes(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("no command is released for this system")
	}
	binary := filepath.Join(t.TempDir(), "agent-tether")
	out, err := exec.Command("bash", "scripts/build-command.sh", runtime.GOOS, runtime.GOARCH, binary).CombinedOutput()
	require.NoError(t, err, string(out))
	require.Regexp(t, `^[0-9a-f]{64}\n$`, string(out))
	out, err = exec.Command("bash", "scripts/check-command.sh", binary).CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), "serves")

	require.Error(t, exec.Command("bash", "scripts/check-command.sh", "/usr/bin/true").Run())
	require.Error(t, exec.Command("bash", "scripts/build-command.sh", "windows", "amd64", binary).Run())
}
