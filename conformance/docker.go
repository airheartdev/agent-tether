package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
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
		switch strings.ToUpper(key) {
		case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "OPENAI_API_KEY",
			"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY":
			t.Fatal("A host credential or proxy variable reached the worker.")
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
	wantTmpfs := 1
	if spec.CodeMode != nil {
		wantTmpfs = 2
	}
	for _, mount := range state.Mounts {
		require.Equal(t, "tmpfs", mount.Type)
		if spec.CodeMode != nil {
			require.Contains(t, []string{"/tmp", "/scratch"}, mount.Destination)
		} else {
			require.Equal(t, "/tmp", mount.Destination)
		}
	}
	limits, err := spec.Limits.Resolve(false)
	if err != nil {
		limits, err = spec.Limits.Resolve(true)
	}
	require.NoError(t, err)
	require.Len(t, h.Tmpfs, wantTmpfs)
	tmpfsSize := "size=" + strconv.FormatInt(limits.TmpfsBytes/(1<<20), 10) + "m"
	for _, flag := range []string{"nosuid", "nodev", "noexec", tmpfsSize} {
		require.Contains(t, strings.Split(h.Tmpfs["/tmp"], ","), flag)
	}
	if spec.CodeMode != nil {
		scratchFlags := strings.Split(h.Tmpfs["/scratch"], ",")
		require.Contains(t, scratchFlags, "nosuid")
		require.Contains(t, scratchFlags, "nodev")
		wantScratch := spec.CodeMode.ScratchBytes
		if wantScratch == 0 {
			wantScratch = tether.DefaultScratchBytes
		}
		require.Contains(t, scratchFlags, fmt.Sprintf("size=%d", wantScratch))
		if spec.CodeMode.ExecPython {
			require.Contains(t, scratchFlags, "exec")
		} else {
			require.Contains(t, scratchFlags, "noexec")
		}
	}
	require.EqualValues(t, limits.MemoryBytes, h.Memory)
	require.EqualValues(t, h.Memory, h.MemorySwap)
	require.EqualValues(t, int64(limits.CPUs)*1_000_000_000, h.NanoCpus)
	require.EqualValues(t, limits.MaxPIDs, h.PidsLimit)
}
