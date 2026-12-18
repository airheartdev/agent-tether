package agenttether_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/conformance"

	"github.com/stretchr/testify/require"
)

// HOST-1 and HOST-2 are tested using real CLI binaries and a synthetic provider.
func TestProfileTurns(t *testing.T) {
	runtime := os.Getenv("TETHER_RUNTIME")
	if runtime == "" {
		t.Skip("Set TETHER_RUNTIME and both local image IDs to run offline container tests.")
	}
	var baseline []byte
	for _, profile := range []string{"claude", "codex"} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv("ANTHROPIC_API_KEY", "fixture-canary")
			cfg := tether.Config{Image: os.Getenv("TETHER_IMAGE_" + profile), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
			p, err := tether.Builtin(profile, runtime, "claude-sonnet-4-6", cfg)
			require.NoError(t, err)
			turns := conformance.Profile(t, p, "claude-sonnet-4-6", conformance.Docker)
			data, err := json.Marshal(turns)
			require.NoError(t, err)
			if baseline == nil {
				baseline = data
			} else {
				require.Equal(t, baseline, data)
			}
		})
	}
}
