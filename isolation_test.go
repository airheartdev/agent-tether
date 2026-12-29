package agenttether

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testWorker(t *testing.T, ctx context.Context, cfg Config, name string, deadline time.Time) *exec.Cmd {
	t.Helper()
	path := t.TempDir() + "/seccomp.json"
	require.NoError(t, os.WriteFile(path, filter, 0600))
	sock, err := resolveLocalDockerSocket()
	require.NoError(t, err)
	configDir, err := createIsolatedDockerConfig()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(configDir) })
	return dockerCommand(ctx, sock, configDir, workerArgs(Isolation{Runtime: runtimeForTest(testRuntime()), Image: cfg.Image, Lease: cfg.Lease, Deadline: deadline}, name, path)...)
}

func testRuntime() string {
	if r := os.Getenv("TETHER_RUNTIME"); r != "" {
		return r
	}
	return DefaultProductionRuntime
}

// HOST-2. Every launch uses the complete fixed isolation argument list.
func TestLaunchFlags(t *testing.T) {
	s := Isolation{Runtime: runscForTest, Image: "image", Deadline: time.UnixMilli(5000), Lease: time.Second}
	cmd := dockerCommand(t.Context(), "", "", workerArgs(s, "fixture", "policy")...)
	require.Equal(t, []string{"docker", "run", "--rm", "--interactive", "--pull=never", "--name=fixture", "--network=none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777", "--runtime=runsc", "--cgroupns=private", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--security-opt=seccomp=policy", "--pids-limit=128", "--memory=1g", "--memory-swap=1g", "--cpus=1", "--log-driver=none", "--user=1000:1000", "--entrypoint=/agent-tether-runner", "image", "guard", "5000", "1000"}, cmd.Args)

	isolated := dockerCommand(t.Context(), "/var/run/docker.sock", "/tmp/isolated-cfg", workerArgs(s, "fixture", "policy")...)
	require.Equal(t, []string{"docker", "--host=unix:///var/run/docker.sock", "--config=/tmp/isolated-cfg", "run", "--rm", "--interactive", "--pull=never", "--name=fixture", "--network=none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777", "--runtime=runsc", "--cgroupns=private", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--security-opt=seccomp=policy", "--pids-limit=128", "--memory=1g", "--memory-swap=1g", "--cpus=1", "--log-driver=none", "--user=1000:1000", "--entrypoint=/agent-tether-runner", "image", "guard", "5000", "1000"}, isolated.Args)
}
