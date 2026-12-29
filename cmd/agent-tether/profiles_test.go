package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// writeHostProfiles writes a host-supplied profile directory holding one
// profile, id, that reuses the built-in claude wire format: its policy and its
// versioned fixture are the built-in ones under the new id.
func writeHostProfiles(t *testing.T, id string) string {
	t.Helper()
	dir := t.TempDir()
	rewrite := func(src, dst, key string) {
		raw, err := os.ReadFile(src)
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))
		doc[key] = id
		if key == "id" {
			doc["codec"], doc["launch"] = "claude", "claude"
		}
		out, err := json.Marshal(doc)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
		require.NoError(t, os.WriteFile(dst, out, 0o644))
	}
	base, _, err := tether.LoadPolicy("claude")
	require.NoError(t, err)
	rewrite(filepath.Join("..", "..", "profiles", "claude.json"), filepath.Join(dir, id+".json"), "id")
	rewrite(filepath.Join("..", "..", "profiles", "fixtures", "claude-"+base.Version+".json"), filepath.Join(dir, "fixtures", id+"-"+base.Version+".json"), "profile")
	return dir
}

// A -profiles directory adds host-supplied profiles to the built-in ones
// without a fork, and they resolve through the same checks: a pinned image, a
// gVisor starter by default, and no replacing of a built-in profile.
func TestProfileRegistryLoadsHostSuppliedProfiles(t *testing.T) {
	dir := writeHostProfiles(t, "acme")
	image := "sha256:" + strings.Repeat("a", 64)
	cfg := tether.Config{Image: image, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}

	reg, err := profileRegistry(dir)
	require.NoError(t, err)
	require.Contains(t, reg.IDs(), "acme")
	require.Contains(t, reg.IDs(), "claude", "the built-in profiles stay available")

	p, err := reg.ProfileForArch("acme", runscForTest, "claude-sonnet-4-6", "arm64", cfg)
	require.NoError(t, err)
	require.Equal(t, tether.RuntimeRunsc, p.Runtime.Name(), "a host-supplied profile defaults to gVisor")
	require.Equal(t, tether.Docker{RequireRuntime: tether.RuntimeRunsc}, p.Starter)
	require.Regexp(t, `^sha256:[a-f0-9]{64}$`, p.Policy)
	builtin, err := tether.BuiltinForArch("claude", runscForTest, "claude-sonnet-4-6", "arm64", cfg)
	require.NoError(t, err)
	require.NotEqual(t, builtin.Policy, p.Policy, "the policy digest covers the host-supplied policy file")

	_, err = reg.ProfileForArch("acme", runscForTest, "claude-sonnet-4-6", "arm64", tether.Config{Image: "acme:latest", Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second})
	require.ErrorIs(t, err, tether.ErrConfig, "a host-supplied profile still needs a pinned image")
	_, err = reg.ProfileForArch("missing", runscForTest, "claude-sonnet-4-6", "arm64", cfg)
	require.ErrorIs(t, err, tether.ErrConfig)

	_, err = profileRegistry("relative/profiles")
	require.ErrorIs(t, err, errProfilesDir)
	require.ErrorIs(t, err, tether.ErrConfig)
	_, err = profileRegistry(filepath.Join(dir, "absent"))
	require.ErrorIs(t, err, errProfilesDir)

	shadow := writeHostProfiles(t, "claude")
	_, err = profileRegistry(shadow)
	require.ErrorIs(t, err, errProfilesDir, "a host-supplied profile cannot replace a built-in one")
	require.ErrorIs(t, err, tether.ErrConfig)
}

// The run command accepts -profiles and keeps its runtime checks for a
// host-supplied profile; a directory that cannot be loaded fails the attempt
// before anything starts.
func TestRunCommandProfilesFlagKeepsRuntimeChecks(t *testing.T) {
	dir := writeHostProfiles(t, "acme")
	image := "sha256:" + strings.Repeat("a", 64)
	input := `{"instructions":"test","parts":["hi"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
	run := func(args ...string) error {
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		return execute(ctx, append([]string{"-profile", "acme", "-image", image, "-endpoint", "http://127.0.0.1:8080/model"}, args...), strings.NewReader(input), &out)
	}

	err := run("-profiles", dir, "-runtime", "runc")
	require.ErrorIs(t, err, tether.ErrRuntimePinned, "runc still needs the explicit opt-out")

	err = run("-profiles", dir, "-runtime", tether.RuntimeInsecureDev, "-allow-insecure-dev", "-dev-executable", "/bin/true")
	require.ErrorIs(t, err, errProfilesDir, "host-supplied profiles run in the box only")

	// A stalled Docker daemon is still bounded by -timeout on this path.
	t.Setenv("PATH", buildStalledFakeDocker(t)+string(os.PathListSeparator)+os.Getenv("PATH"))
	err = run("-profiles", filepath.Join(dir, "absent"), "-timeout", "5s")
	require.ErrorIs(t, err, errProfilesDir)
	err = run("-profiles", dir, "-timeout", "150ms")
	require.ErrorIs(t, err, context.DeadlineExceeded, "the host-supplied profile was resolved and reached the daemon probe")
}

// The serve command accepts -profiles and refuses a directory it cannot load.
func TestServeCommandProfilesFlag(t *testing.T) {
	dir := writeHostProfiles(t, "acme")
	sockDir, err := os.MkdirTemp("/tmp", "at-prof-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	err = executeServe(t.Context(), []string{"-socket", filepath.Join(sockDir, "a.sock"), "-profiles", filepath.Join(dir, "absent")}, nil)
	require.ErrorIs(t, err, errProfilesDir)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	sock := filepath.Join(sockDir, "b.sock")
	go func() { done <- executeServe(ctx, []string{"-socket", sock, "-profiles", dir}, nil) }()
	require.Eventually(t, func() bool { _, err := os.Stat(sock); return err == nil }, 5*time.Second, 10*time.Millisecond)
	cancel()
	require.NoError(t, <-done)
}
