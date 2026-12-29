package agenttether

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Production requires gVisor: with ProductionEnvVar set, the runc opt-out is
// refused at every entry point and code mode is refused outright, because its
// local tools do not run under runsc yet.
func TestProductionRefusesRuncAndCodeMode(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}
	profile := func(runtime string) Profile {
		return Profile{
			ID: "fixture", Policy: digest, Runtime: runtimeForTest(runtime), Config: cfg,
			LocalTools: []string{LocalToolExecPython},
			Starter:    syntheticStarter{make(chan net.Conn, 1)},
			Codec:      syntheticCodec{},
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	iso := Isolation{Runtime: runcForTest, Image: digest, Lease: 2 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)}

	unsetProductionEnv(t)
	optOut := RuntimePolicy{AllowRunc: true, AllowInsecureDev: true}
	admitted, err := optOut.Admit(RuntimeRunc)
	require.NoError(t, err, "outside production the explicit opt-out still selects runc")
	require.Equal(t, runcForTest, admitted)

	t.Setenv(ProductionEnvVar, "1")

	_, err = optOut.Admit(RuntimeRunc)
	require.ErrorIs(t, err, ErrConfig)
	require.ErrorIs(t, err, ErrRuntimePinned)
	_, err = optOut.Admit(RuntimeInsecureDev)
	require.ErrorIs(t, err, ErrConfig)
	require.ErrorIs(t, err, ErrInsecureDev)
	got, err := optOut.Admit("")
	require.NoError(t, err)
	require.Equal(t, RuntimeRunsc, got.Name())

	_, err = Host{Profile: profile(RuntimeRunc), Authority: &grant{}, Model: finalModel, Tool: noTool}.Run(ctx, sample())
	require.ErrorIs(t, err, ErrRuntimePinned, "attempt mode refuses the runc opt-out in production")

	_, err = SessionHost{Profile: profile(RuntimeRunc), Authority: &grant{}}.Start(ctx, sampleSessionInput())
	require.ErrorIs(t, err, ErrRuntimePinned, "session mode refuses the runc opt-out in production")

	_, err = Docker{RequireRuntime: RuntimeRunc}.resolveIsolation(iso)
	require.ErrorIs(t, err, ErrRuntimePinned, "the Docker starter refuses runc in production")
	require.ErrorIs(t, validateDelegatedIsolation(iso), ErrRuntimePinned, "the delegated runc starter refuses to start in production")

	for _, runtime := range []string{RuntimeRunsc, RuntimeRunc} {
		_, err = Host{
			Profile: profile(runtime), Authority: &grant{}, Model: finalModel, Tool: noTool,
			CodeMode: &CodeMode{LocalTools: []string{LocalToolExecPython}},
		}.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig, "runtime %s", runtime)
		if runtime == RuntimeRunsc {
			require.ErrorIs(t, err, ErrProgramConfinement, "code mode is refused in production even under gVisor")
		}
	}

	// The starters refuse code mode themselves, so a caller that skips Host
	// cannot provision a code-mode box in production, with or without Python.
	for _, python := range []bool{false, true} {
		codeIso := iso
		codeIso.Runtime = runscForTest
		codeIso.CodeMode = &IsolationCodeMode{ExecPython: python}
		_, err = Docker{}.resolveIsolation(codeIso)
		require.ErrorIs(t, err, ErrProgramConfinement, "Docker starter, python=%v", python)
		require.ErrorIs(t, err, ErrConfig)
		_, err = Docker{}.Start(ctx, codeIso)
		require.ErrorIs(t, err, ErrProgramConfinement, "Docker.Start, python=%v", python)
		require.ErrorIs(t, validateIsolation(codeIso), ErrProgramConfinement, "shared isolation check, python=%v", python)

		_, err = DelegatedRunc{}.Start(ctx, codeIso)
		require.ErrorIs(t, err, ErrProgramConfinement, "DelegatedRunc, python=%v", python)
		require.ErrorIs(t, err, ErrConfig)

		backing := &recordingRuntimeStarter{}
		pool := &WarmPool{cfg: WarmPoolConfig{Starter: backing}}
		_, err = pool.Start(ctx, codeIso)
		require.ErrorIs(t, err, ErrProgramConfinement, "warm pool cold start, python=%v", python)
		require.Empty(t, backing.seen, "the warm pool must not reach its backing starter")
	}

	unsetProductionEnv(t)
	codeIso := iso
	codeIso.Runtime = runscForTest
	codeIso.CodeMode = &IsolationCodeMode{}
	require.ErrorIs(t, validateIsolation(codeIso), ErrProgramConfinement, "gVisor cannot confine code mode outside production either")
	codeIso.Runtime = runcForTest
	require.NoError(t, validateIsolation(codeIso), "outside production the starter boundary accepts code mode under runc")
}

// Code mode sizes its frames against the default frame limit, so it is refused
// under a smaller configured limit at Host.Run and at the starter boundary,
// and accepted at the default or above.
func TestCodeModeRefusesFrameLimitBelowDefault(t *testing.T) {
	unsetProductionEnv(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	iso := Isolation{
		Runtime: runcForTest, Image: digest, Lease: 2 * time.Second, Grace: time.Second,
		Deadline: time.Now().Add(time.Minute), CodeMode: &IsolationCodeMode{},
	}
	for _, tc := range []struct {
		maxFrame int
		refused  bool
	}{{0, false}, {DefaultMaxFrame, false}, {1 << 20, false}, {DefaultMaxFrame - 1, true}, {8192, true}} {
		iso.Limits = Limits{MaxFrame: tc.maxFrame}
		_, err := Docker{RequireRuntime: RuntimeRunc}.resolveIsolation(iso)
		if tc.refused {
			require.ErrorIs(t, err, ErrCodeModeFrameLimit, "max frame %d", tc.maxFrame)
			require.ErrorIs(t, err, ErrConfig)
		} else {
			require.NoError(t, err, "max frame %d", tc.maxFrame)
		}
		plain := iso
		plain.CodeMode = nil
		_, err = Docker{RequireRuntime: RuntimeRunc}.resolveIsolation(plain)
		require.NoError(t, err, "attempts without code mode keep any valid frame limit (%d)", tc.maxFrame)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	starter := &recordingRuntimeStarter{}
	_, err := Host{
		Profile: Profile{
			ID: "fixture", Policy: digest, Runtime: runcForTest,
			Config:     Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second, Limits: Limits{MaxFrame: 8192}},
			LocalTools: []string{LocalToolExecPython},
			Starter:    starter,
			Codec:      syntheticCodec{},
		},
		Authority: &grant{}, Model: finalModel, Tool: noTool,
		CodeMode: &CodeMode{LocalTools: []string{LocalToolExecPython}},
	}.Run(ctx, sample())
	require.ErrorIs(t, err, ErrCodeModeFrameLimit)
	require.Empty(t, starter.seen, "the sandbox must not start")
}

// A warm box is started with the default confinement and frame limit, so a
// request with different box limits must cold start with its own limits; the
// insecure-dev runtime, which cannot apply box limits at all, refuses them.
func TestPrestartedAndDevBoxesDoNotSubstituteDefaultLimits(t *testing.T) {
	require.True(t, Limits{}.usesDefaultBox())
	require.True(t, Limits{MemoryBytes: DefaultMemory, TmpfsBytes: DefaultTmpfs, MaxPIDs: DefaultPIDs, CPUs: DefaultCPUs, MaxFrame: DefaultMaxFrame}.usesDefaultBox())
	require.True(t, Limits{MaxModelCalls: 4, MaxOutputTokens: 1024, MaxLifetime: time.Minute}.usesDefaultBox(), "host-side limits do not change the box")
	custom := []Limits{{MemoryBytes: DefaultMemory / 2}, {TmpfsBytes: DefaultTmpfs * 2}, {MaxPIDs: DefaultPIDs / 2}, {CPUs: DefaultCPUs + 1}, {MaxFrame: DefaultMaxFrame * 2}}
	for _, l := range custom {
		require.NoError(t, l.Validate(), "%+v", l)
	}

	digest := "sha256:" + strings.Repeat("b", 64)
	pool := &WarmPool{cfg: WarmPoolConfig{Runtime: runscForTest, Image: digest, Lease: 5 * time.Second, Grace: time.Second}}
	iso := Isolation{Runtime: runscForTest, Image: digest, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)}
	require.True(t, pool.matches(iso))
	for _, l := range custom {
		require.False(t, l.usesDefaultBox(), "%+v", l)
		withLimits := iso
		withLimits.Limits = l
		require.False(t, pool.matches(withLimits), "a warm box must not serve %+v", l)
	}

	unsetProductionEnv(t)
	dev := &InsecureDevStarter{opts: InsecureDevOptions{ConfirmInsecureDev: true}}
	devIso := iso
	devIso.Runtime = insecureDevForTest
	for _, l := range custom {
		devIso.Limits = l
		_, err := dev.Start(t.Context(), devIso)
		require.ErrorIs(t, err, ErrDevLimits, "%+v", l)
		require.ErrorIs(t, err, ErrConfig)
	}
}

// Resolving a profile keeps the reason a runtime was refused, so a caller can
// tell a production runtime refusal from any other configuration error.
func TestProfileResolutionKeepsRuntimeRefusalCause(t *testing.T) {
	cfg := Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
	t.Setenv(ProductionEnvVar, "1")
	_, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", cfg)
	require.ErrorIs(t, err, ErrRuntimePinned)
	require.ErrorIs(t, err, ErrConfig)
	_, err = NewRegistry().ProfileForArch("claude", runcForTest, "claude-sonnet-4-6", "arm64", cfg)
	require.ErrorIs(t, err, ErrRuntimePinned)
	_, err = Builtin("claude", runscForTest, "claude-sonnet-4-6", cfg)
	require.NoError(t, err)

	unsetProductionEnv(t)
	_, err = RuntimePolicy{AllowRunc: true, AllowInsecureDev: true}.Admit("bogus-runtime")
	require.ErrorIs(t, err, ErrConfig)
	require.NotErrorIs(t, err, ErrRuntimePinned)
}
