package agenttether

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

// buildRuntimeFakeDocker compiles a fake Docker CLI that answers `info` from
// FAKE_RUNTIMES (or fails when FAKE_INFO_FAIL is set), starts every container
// at once, and appends each invocation's arguments to logPath.
func buildRuntimeFakeDocker(t *testing.T, logPath string) string {
	t.Helper()
	dir := t.TempDir()
	useFakeDockerSocket(t)
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := fmt.Sprintf(`package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	if f, err := os.OpenFile(%q, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(strings.Join(os.Args[1:], "\x1f") + "\n")
		_ = f.Close()
	}
	switch os.Args[1] {
	case "version", "image":
		// Answer D6's daemon and image platform probes with the native platform.
		fmt.Println("linux/" + runtime.GOARCH)
	case "info":
		if os.Getenv("FAKE_INFO_FAIL") != "" {
			fmt.Fprintln(os.Stderr, "Cannot connect to the Docker daemon")
			os.Exit(1)
		}
		fmt.Println(os.Getenv("FAKE_RUNTIMES"))
	case "events":
		fmt.Println("start")
		time.Sleep(30 * time.Second)
	case "run":
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "inspect":
		fmt.Printf("true %%s %%s\n", os.Getenv("FAKE_RUNTIME"), os.Getenv("FAKE_IMAGE"))
	case "rm":
	}
}
`, logPath)
	testbin.BuildSource(t, bin, src)
	return dir
}

func dockerInvocations(t *testing.T, logPath string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	var calls [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line != "" {
			calls = append(calls, strings.Split(line, "\x1f"))
		}
	}
	return calls
}

func runtimeTestIsolation(runtimeName, image string) Isolation {
	return Isolation{Runtime: runtimeForTest(runtimeName), Image: image, Lease: 30 * time.Second, Grace: time.Second, Deadline: time.Now().Add(2 * time.Minute)}
}

// G7: a box asked for gVisor never starts unless the daemon registers runsc
// with OCI seccomp enforcement. Each refusal happens before any container is
// created and names its cause. See SECURITY-REVIEW.md and docs/production-gvisor.md.
func TestDockerRefusesRunscWithoutOCISeccomp(t *testing.T) {
	image := "sha256:" + strings.Repeat("9", 64)
	t.Setenv("FAKE_IMAGE", image)
	t.Setenv("FAKE_RUNTIME", "runsc")
	cases := []struct {
		name     string
		runtimes string
		infoFail bool
		want     error
	}{
		{name: "not-registered", runtimes: `{"runc":{"path":"runc"},"io.containerd.runc.v2":{"path":"runc"}}`, want: ErrRuntimeUnavailable},
		{name: "daemon-unreachable", infoFail: true, want: ErrRuntimeUnavailable},
		{name: "malformed-report", runtimes: `{"runsc":`, want: ErrRuntimeUnavailable},
		{name: "null-report", runtimes: `null`, want: ErrRuntimeUnavailable},
		{name: "no-runtime-args", runtimes: `{"runsc":{"path":"/usr/local/bin/runsc"}}`, want: ErrRuntimeSeccomp},
		{name: "other-args-only", runtimes: `{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--platform=systrap"]}}`, want: ErrRuntimeSeccomp},
		{name: "explicitly-false", runtimes: `{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp=false"]}}`, want: ErrRuntimeSeccomp},
		{name: "later-false-wins", runtimes: `{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp","-oci-seccomp=0"]}}`, want: ErrRuntimeSeccomp},
		{name: "after-terminator", runtimes: `{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--","--oci-seccomp"]}}`, want: ErrRuntimeSeccomp},
		{name: "unreadable-value", runtimes: `{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp=yes"]}}`, want: ErrRuntimeSeccomp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "docker.log")
			t.Setenv("PATH", buildRuntimeFakeDocker(t, logPath)+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("FAKE_RUNTIMES", tc.runtimes)
			if tc.infoFail {
				t.Setenv("FAKE_INFO_FAIL", "1")
			}
			inst, err := (Docker{}).Start(t.Context(), runtimeTestIsolation("runsc", image))
			require.Nil(t, inst)
			require.ErrorIs(t, err, ErrSandbox)
			require.ErrorIs(t, err, tc.want)
			calls := dockerInvocations(t, logPath)
			require.Len(t, calls, 1, "only the runtime check may reach the daemon")
			require.Equal(t, []string{"info", "--format", "{{json .Runtimes}}"}, calls[0])
		})
	}
}

// G7: running under gVisor changes only the runtime flag. Every other
// isolation flag stays identical to the runc launch, and the daemon check
// runs before the container is created. See SECURITY-REVIEW.md.
func TestDockerRunscKeepsEveryIsolationFlag(t *testing.T) {
	image := "sha256:" + strings.Repeat("8", 64)
	t.Setenv("FAKE_IMAGE", image)
	t.Setenv("FAKE_RUNTIMES", `{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp"]}}`)

	runArgs := map[string][]string{}
	deadline := time.Now().Add(time.Minute)
	for _, rt := range []string{"runc", "runsc"} {
		logPath := filepath.Join(t.TempDir(), "docker.log")
		t.Setenv("PATH", buildRuntimeFakeDocker(t, logPath)+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("FAKE_RUNTIME", rt)
		iso := runtimeTestIsolation(rt, image)
		iso.Deadline = deadline
		inst, err := (Docker{RequireRuntime: rt}).Start(t.Context(), iso)
		require.NoError(t, err, rt)
		require.NoError(t, inst.Close(), rt)

		calls := dockerInvocations(t, logPath)
		runAt := slices.IndexFunc(calls, func(c []string) bool { return c[0] == "run" })
		require.GreaterOrEqual(t, runAt, 0, rt)
		infoAt := slices.IndexFunc(calls, func(c []string) bool { return c[0] == "info" })
		if rt == "runsc" {
			require.Equal(t, 0, infoAt, "the runsc check must run before any other daemon call")
		} else {
			require.Equal(t, -1, infoAt, "runc launches need no daemon runtime check")
		}
		args := slices.Clone(calls[runAt])
		for i, a := range args {
			switch {
			case strings.HasPrefix(a, "--name="):
				args[i] = "--name=NAME"
			case strings.HasPrefix(a, "--security-opt=seccomp="):
				args[i] = "--security-opt=seccomp=PROFILE"
			case strings.HasPrefix(a, "--runtime="):
				require.Equal(t, "--runtime="+rt, a)
				args[i] = "--runtime=RUNTIME"
			}
		}
		runArgs[rt] = args
	}
	require.Equal(t, runArgs["runc"], runArgs["runsc"], "gVisor must not change any isolation flag except the runtime")
	for _, flag := range []string{"--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--security-opt=seccomp=PROFILE", "--cgroupns=private", "--pids-limit=128", "--memory=1g", "--memory-swap=1g", "--cpus=1", "--log-driver=none", "--user=1000:1000", "--pull=never"} {
		require.Contains(t, runArgs["runsc"], flag)
	}
}

// G7: Docker.RequireRuntime pins a production starter to gVisor. A profile
// or warm pool set to runc is refused before the daemon is contacted.
func TestDockerRequireRuntimeRefusesOtherRuntimes(t *testing.T) {
	image := "sha256:" + strings.Repeat("5", 64)
	logPath := filepath.Join(t.TempDir(), "docker.log")
	t.Setenv("PATH", buildRuntimeFakeDocker(t, logPath)+string(os.PathListSeparator)+os.Getenv("PATH"))
	inst, err := (Docker{RequireRuntime: "runsc"}).Start(t.Context(), runtimeTestIsolation("runc", image))
	require.Nil(t, inst)
	require.ErrorIs(t, err, ErrConfig)
	require.ErrorIs(t, err, ErrRuntimePinned)
	require.Empty(t, dockerInvocations(t, logPath))

	// A pin can never widen what validateIsolation accepts.
	_, err = (Docker{RequireRuntime: RuntimeInsecureDev}).Start(t.Context(), runtimeTestIsolation(RuntimeInsecureDev, image))
	require.ErrorIs(t, err, ErrConfig)
	require.Empty(t, dockerInvocations(t, logPath))
}

// G7: runsc's --oci-seccomp flag is read with Go flag semantics, and any
// value that is not clearly true leaves the container profile unenforced.
func TestOCISeccompEnabledFlagSemantics(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"--oci-seccomp"}, true},
		{[]string{"-oci-seccomp"}, true},
		{[]string{"--oci-seccomp=true"}, true},
		{[]string{"--oci-seccomp=1"}, true},
		{[]string{"--platform=systrap", "--oci-seccomp"}, true},
		{[]string{"--oci-seccomp=false"}, false},
		{[]string{"--oci-seccomp", "--oci-seccomp=false"}, false},
		{[]string{"--oci-seccomp=false", "--oci-seccomp"}, true},
		{[]string{"--oci-seccomp=yes"}, false},
		{[]string{"---oci-seccomp"}, false},
		{[]string{"oci-seccomp"}, false},
		{[]string{"do", "--oci-seccomp"}, false},
		{[]string{"--", "--oci-seccomp"}, false},
		{[]string{"--oci-seccomp-extra"}, false},
		// A flag the host does not know may consume the argument after it.
		{[]string{"--platform", "systrap", "--oci-seccomp"}, true},
		{[]string{"--debug", "--oci-seccomp"}, false},
		{[]string{"--oci-seccomp", "--debug"}, true},
		{[]string{"--debug-log", "--oci-seccomp"}, false},
		{[]string{"--oci-seccomp", "--platform", "systrap", "--oci-seccomp=false"}, false},
		{[]string{"--oci-seccomp", "--root", "--oci-seccomp=false"}, false},
		{[]string{"--oci-seccomp", "do", "--oci-seccomp=false"}, true},
	} {
		require.Equal(t, tc.want, ociSeccompEnabled(tc.args), "%q", tc.args)
	}
}

type recordingRuntimeStarter struct {
	seen []Isolation
	err  error
}

func (s *recordingRuntimeStarter) Start(_ context.Context, iso Isolation) (Instance, error) {
	s.seen = append(s.seen, iso)
	if s.err != nil {
		return nil, s.err
	}
	return nil, errors.New("stop after recording isolation")
}

// G7 / F4: production defaults resolve omitted runtimes to gVisor (runsc)
// across Builtin, Isolation validation, Docker, Host, and WarmPool, and
// require an explicit opt-out before launching under host-kernel runc.
func TestProductionRuntimeDefaultsAndRuncOptOut(t *testing.T) {
	image := "sha256:" + strings.Repeat("7", 64)
	cfg := Config{Image: image, Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}

	require.Equal(t, "runsc", DefaultProductionRuntime)
	require.Equal(t, "runsc", RuntimeRunsc)
	require.Equal(t, "runc", RuntimeRunc)

	t.Run("builtin-defaults-omitted-runtime-to-runsc-and-pins-starter", func(t *testing.T) {
		pDefault, err := Builtin("claude", runscForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		require.Equal(t, RuntimeRunsc, pDefault.Runtime.Name())
		require.Equal(t, Docker{RequireRuntime: RuntimeRunsc}, pDefault.Starter)

		pArchDefault, err := BuiltinForArch("codex", runscForTest, "claude-sonnet-4-6", "amd64", cfg)
		require.NoError(t, err)
		require.Equal(t, RuntimeRunsc, pArchDefault.Runtime.Name())
		require.Equal(t, Docker{RequireRuntime: RuntimeRunsc}, pArchDefault.Starter)

		pRunsc, err := Builtin("claude", runscForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		require.Equal(t, RuntimeRunsc, pRunsc.Runtime.Name())
		require.Equal(t, Docker{RequireRuntime: RuntimeRunsc}, pRunsc.Starter)

		pRunc, err := Builtin("claude", runcForTest, "claude-sonnet-4-6", cfg)
		require.NoError(t, err)
		require.Equal(t, RuntimeRunc, pRunc.Runtime.Name())
		require.Equal(t, Docker{RequireRuntime: RuntimeRunc}, pRunc.Starter)

		_, err = Builtin("claude", insecureDevForTest, "claude-sonnet-4-6", cfg)
		require.ErrorIs(t, err, ErrConfig)
		_, err = RuntimePolicy{AllowRunc: true, AllowInsecureDev: true}.Admit("kata")
		require.ErrorIs(t, err, ErrConfig)
	})

	t.Run("admission-defaults-empty-to-runsc-and-refuses-runc-without-opt-out", func(t *testing.T) {
		for _, name := range []string{"", RuntimeRunsc} {
			rt, err := RuntimePolicy{}.Admit(name)
			require.NoError(t, err)
			require.Equal(t, RuntimeRunsc, rt.Name())
			require.NoError(t, validateIsolation(Isolation{Runtime: rt, Image: image, Lease: 10 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)}))
		}
		_, err := RuntimePolicy{}.Admit(RuntimeRunc)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
		require.NoError(t, validateIsolation(runtimeTestIsolation(RuntimeRunc, image)))
		require.ErrorIs(t, validateIsolation(runtimeTestIsolation(RuntimeInsecureDev, image)), ErrConfig)
	})

	t.Run("docker-zero-value-requires-runsc-and-allows-explicit-runc-opt-out", func(t *testing.T) {
		t.Setenv("FAKE_IMAGE", image)
		t.Setenv("FAKE_RUNTIMES", `{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp"]}}`)

		// Zero-value Docker{} refuses runc without contacting the daemon.
		logPath := filepath.Join(t.TempDir(), "docker-refuse.log")
		t.Setenv("PATH", buildRuntimeFakeDocker(t, logPath)+string(os.PathListSeparator)+os.Getenv("PATH"))
		inst, err := (Docker{}).Start(t.Context(), runtimeTestIsolation(RuntimeRunc, image))
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
		require.Empty(t, dockerInvocations(t, logPath))

		// Explicit RequireRuntime: runsc refuses an admitted runc.
		inst, err = (Docker{RequireRuntime: RuntimeRunsc}).Start(t.Context(), runtimeTestIsolation(RuntimeRunc, image))
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
		require.Empty(t, dockerInvocations(t, logPath))

		// Zero-value Docker{} resolves omitted runtime "" to runsc.
		logDefault := filepath.Join(t.TempDir(), "docker-default.log")
		t.Setenv("PATH", buildRuntimeFakeDocker(t, logDefault)+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("FAKE_RUNTIME", RuntimeRunsc)
		inst, err = (Docker{}).Start(t.Context(), runtimeTestIsolation("", image))
		require.NoError(t, err)
		require.NoError(t, inst.Close())
		calls := dockerInvocations(t, logDefault)
		runAt := slices.IndexFunc(calls, func(c []string) bool { return c[0] == "run" })
		require.GreaterOrEqual(t, runAt, 0)
		require.Contains(t, calls[runAt], "--runtime=runsc")
		require.Equal(t, 0, slices.IndexFunc(calls, func(c []string) bool { return c[0] == "info" }))

		// Docker{RequireRuntime: runc} launches an admitted runc box.
		logRunc := filepath.Join(t.TempDir(), "docker-runc.log")
		t.Setenv("PATH", buildRuntimeFakeDocker(t, logRunc)+string(os.PathListSeparator)+os.Getenv("PATH"))
		t.Setenv("FAKE_RUNTIME", RuntimeRunc)
		inst, err = (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), runtimeTestIsolation(RuntimeRunc, image))
		require.NoError(t, err)
		require.NoError(t, inst.Close())
		calls = dockerInvocations(t, logRunc)
		runAt = slices.IndexFunc(calls, func(c []string) bool { return c[0] == "run" })
		require.GreaterOrEqual(t, runAt, 0)
		require.Contains(t, calls[runAt], "--runtime=runc")

		// Docker{RequireRuntime: runc} permits runc and refuses omitted/runsc.
		inst, err = (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), runtimeTestIsolation("", image))
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
		inst, err = (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), runtimeTestIsolation(RuntimeRunsc, image))
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
	})

	t.Run("host-defaults-omitted-runtime-to-runsc-and-requires-allow-runc", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		// Omitted runtime resolves to runsc before reaching Starter.Start.
		rec := &recordingRuntimeStarter{}
		hDefault := Host{
			Profile:   Profile{ID: "fixture", Policy: image, Runtime: runscForTest, Config: cfg, Codec: syntheticCodec{}, Starter: rec},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		_, err := hDefault.Run(ctx, sample())
		require.ErrorIs(t, err, ErrSandbox)
		require.Len(t, rec.seen, 1)
		require.Equal(t, RuntimeRunsc, rec.seen[0].Runtime.Name())

		// Without the opt-out no runc runtime exists for a Host to launch:
		// admission refuses it.
		_, err = RuntimePolicy{AllowInsecureDev: true}.Admit(RuntimeRunc)
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)

		// In production Host refuses a runc runtime that was admitted earlier.
		for _, prod := range []string{"", "1"} {
			t.Setenv(ProductionEnvVar, prod)
			recRunc := &recordingRuntimeStarter{}
			hRunc := Host{
				Profile:   Profile{ID: "fixture", Policy: image, Runtime: runcForTest, Config: cfg, Codec: syntheticCodec{}, Starter: recRunc},
				Authority: &grant{},
				Model:     finalModel,
				Tool:      noTool,
			}
			_, err = hRunc.Run(ctx, sample())
			require.ErrorIs(t, err, ErrConfig)
			require.ErrorIs(t, err, ErrRuntimePinned)
			require.Empty(t, recRunc.seen, "Host must refuse runc before calling Starter.Start")
		}

		// Production requires gVisor: the explicit opt-out is refused there too.
		t.Setenv(ProductionEnvVar, "1")
		recProd := &recordingRuntimeStarter{}
		_, err = Host{
			Profile:   Profile{ID: "fixture", Policy: image, Runtime: runcForTest, Config: cfg, Codec: syntheticCodec{}, Starter: recProd},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
		require.Empty(t, recProd.seen, "Host must refuse the runc opt-out in production before calling Starter.Start")
		unsetProductionEnv(t)

		// Outside production, an admitted runc runtime launches when the starter also allows runc.
		recOptOut := &recordingRuntimeStarter{}
		hOptOut := Host{
			Profile:   Profile{ID: "fixture", Policy: image, Runtime: runcForTest, Config: cfg, Codec: syntheticCodec{}, Starter: recOptOut},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		_, err = hOptOut.Run(ctx, sample())
		require.ErrorIs(t, err, ErrSandbox)
		require.Len(t, recOptOut.seen, 1)
		require.Equal(t, RuntimeRunc, recOptOut.seen[0].Runtime.Name())

		// Defense in depth: an admitted runc runtime still fails at the default Docker{} starter.
		hDocker := Host{
			Profile:   Profile{ID: "fixture", Policy: image, Runtime: runcForTest, Config: cfg, Codec: syntheticCodec{}, Starter: Docker{}},
			Authority: &grant{},
			Model:     finalModel,
			Tool:      noTool,
		}
		_, err = hDocker.Run(ctx, sample())
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
	})

	t.Run("warm-pool-defaults-omitted-runtime-to-runsc-and-requires-allow-runc", func(t *testing.T) {
		// NewWarmPool refuses an admitted runc runtime in production.
		t.Setenv(ProductionEnvVar, "1")
		_, err := NewWarmPool(WarmPoolConfig{
			Starter: &recordingRuntimeStarter{},
			Runtime: runcForTest,
			Image:   image,
			Lease:   5 * time.Second,
			Grace:   time.Second,
			Size:    1,
			MaxAge:  3 * time.Second,
		})
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)
		unsetProductionEnv(t)

		// NewWarmPool with omitted Runtime defaults to runsc and matches omitted Start runtime.
		fake := &recordingStarter{}
		pool, err := NewWarmPool(WarmPoolConfig{
			Starter:            fake,
			Runtime:            runscForTest,
			Image:              image,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             3 * time.Second,
			MaxAttemptDuration: time.Minute,
		})
		require.NoError(t, err)
		defer pool.Close()

		waitCtx, cancelWait := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelWait()
		require.NoError(t, pool.WaitReady(waitCtx))

		inst, err := pool.Start(t.Context(), Isolation{Runtime: runscForTest, Image: image, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(30 * time.Second)})
		require.NoError(t, err)
		metrics, ok := inst.(StartupMetrics)
		require.True(t, ok)
		require.True(t, metrics.WasWarm(), "omitted Start runtime must match default runsc warm box")
		require.NoError(t, inst.Close())
		fake.mu.Lock()
		require.NotEmpty(t, fake.specs)
		require.Equal(t, RuntimeRunsc, fake.specs[0].Runtime.Name())
		fake.mu.Unlock()

		// Default pool refuses runc checkout even as cold fallback.
		_, err = pool.Start(t.Context(), Isolation{Runtime: runcForTest, Image: image, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(30 * time.Second)})
		require.ErrorIs(t, err, ErrConfig)
		require.ErrorIs(t, err, ErrRuntimePinned)

		// A pool for an admitted runc runtime serves runc boxes.
		fakeRunc := &recordingStarter{}
		runcPool, err := NewWarmPool(WarmPoolConfig{
			Starter:            fakeRunc,
			Runtime:            runcForTest,
			Image:              image,
			Lease:              5 * time.Second,
			Grace:              time.Second,
			Size:               1,
			MaxAge:             3 * time.Second,
			MaxAttemptDuration: time.Minute,
		})
		require.NoError(t, err)
		defer runcPool.Close()
		waitCtx2, cancelWait2 := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelWait2()
		require.NoError(t, runcPool.WaitReady(waitCtx2))

		inst, err = runcPool.Start(t.Context(), Isolation{Runtime: runcForTest, Image: image, Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(30 * time.Second)})
		require.NoError(t, err)
		runcMetrics, ok := inst.(StartupMetrics)
		require.True(t, ok)
		require.True(t, runcMetrics.WasWarm())
		require.NoError(t, inst.Close())
		fakeRunc.mu.Lock()
		require.NotEmpty(t, fakeRunc.specs)
		require.Equal(t, RuntimeRunc, fakeRunc.specs[0].Runtime.Name())
		fakeRunc.mu.Unlock()
	})
}
