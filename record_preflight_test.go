package agenttether

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// docs/production-gvisor.md "Production runtime: gVisor (F4)": a runtime admitted on a development host
// is refused at every launch boundary once production is declared, and the
// refusal is ErrRuntimePinned. Recording is a launch boundary, so its refusal
// must still match ErrRuntimePinned as well as ErrConfig, and its other
// configuration refusals must stay ErrConfig.
func TestRecordFixturePreflightKeepsTheRefusalCause(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	valid := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}

	t.Run("runtime_refused_in_production", func(t *testing.T) {
		t.Setenv(ProductionEnvVar, "1")
		_, _, err := RecordFixture(t.Context(), RecordOptions{Profile: "claude", Runtime: runcForTest, Config: valid})
		require.ErrorIs(t, err, ErrRuntimePinned)
		require.ErrorIs(t, err, ErrConfig)
	})
	t.Run("uncontained_runtime", func(t *testing.T) {
		_, _, err := RecordFixture(t.Context(), RecordOptions{Profile: "claude", Runtime: AdmittedRuntime{kind: runtimeUnisolated}, Config: valid})
		require.ErrorIs(t, err, ErrConfig)
		require.NotErrorIs(t, err, ErrRuntimePinned)
	})
	t.Run("empty_profile", func(t *testing.T) {
		_, _, err := RecordFixture(t.Context(), RecordOptions{Runtime: runcForTest, Config: valid})
		require.ErrorIs(t, err, ErrConfig)
		require.NotErrorIs(t, err, ErrRuntimePinned)
	})
	t.Run("invalid_config", func(t *testing.T) {
		bad := valid
		bad.Grace = 0
		_, _, err := RecordFixture(t.Context(), RecordOptions{Profile: "claude", Runtime: runcForTest, Config: bad})
		require.ErrorIs(t, err, ErrConfig)
		require.NotErrorIs(t, err, ErrRuntimePinned)
	})
}
