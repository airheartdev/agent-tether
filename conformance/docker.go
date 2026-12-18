package conformance

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// Docker verifies the live container independently of its entrypoint.
func Docker(t *testing.T, ctx context.Context, name string, spec tether.Isolation) {
	t.Helper()
	image := spec.Image
	var state struct {
		Image  string
		State  struct{ Running bool }
		Config struct {
			User string
			Env  []string
		}
		HostConfig struct {
			Privileged, ReadonlyRootfs                   bool
			NetworkMode                                  string
			CapDrop, CapAdd, SecurityOpt, Binds, Devices []string
			Tmpfs                                        map[string]string
			Memory, MemorySwap, NanoCpus, PidsLimit      int64
		}
		Mounts []struct{ Type, Destination string }
	}
	require.Eventually(t, func() bool {
		raw, err := exec.CommandContext(ctx, "docker", "container", "inspect", "--format", "{{json .}}", name).Output()
		return err == nil && json.Unmarshal(raw, &state) == nil && state.State.Running
	}, 15*time.Second, 150*time.Millisecond)
	require.Equal(t, image, state.Image)
	require.Equal(t, "1000:1000", state.Config.User)
	for _, pair := range state.Config.Env {
		key, _, _ := strings.Cut(pair, "=")
		switch key {
		case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "OPENAI_API_KEY":
			t.Fatal("A host credential variable reached the worker.")
		}
	}
	h := state.HostConfig
	require.False(t, h.Privileged)
	require.True(t, h.ReadonlyRootfs)
	require.Equal(t, "none", h.NetworkMode)
	require.Empty(t, h.CapAdd)
	require.Contains(t, h.CapDrop, "ALL")
	require.Contains(t, h.SecurityOpt, "no-new-privileges")
	require.Empty(t, h.Binds)
	require.Empty(t, h.Devices)
	for _, mount := range state.Mounts {
		require.Equal(t, "tmpfs", mount.Type)
		require.Equal(t, "/tmp", mount.Destination)
	}
	require.Len(t, h.Tmpfs, 1)
	for _, flag := range []string{"nosuid", "nodev", "noexec", "size=64m"} {
		require.Contains(t, strings.Split(h.Tmpfs["/tmp"], ","), flag)
	}
	require.EqualValues(t, 1<<30, h.Memory)
	require.EqualValues(t, h.Memory, h.MemorySwap)
	require.EqualValues(t, 1_000_000_000, h.NanoCpus)
	require.EqualValues(t, 128, h.PidsLimit)
}
