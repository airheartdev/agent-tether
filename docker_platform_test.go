package agenttether

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

// buildPlatformFakeDocker builds a docker CLI stand-in that reports the
// daemon and image platforms from the environment and records any launch.
func buildPlatformFakeDocker(t *testing.T) (dir, launched string) {
	t.Helper()
	dir = t.TempDir()
	launched = filepath.Join(dir, "launched")
	useFakeDockerSocket(t)
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"time"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	if stall := os.Getenv("FAKE_DOCKER_STALL"); stall != "" && (stall == "all" || stall == os.Args[1]) {
		if ready := os.Getenv("FAKE_DOCKER_STALL_READY"); ready != "" {
			_ = os.WriteFile(ready, []byte(os.Args[1]), 0600)
		}
		time.Sleep(30 * time.Second)
	}
	switch os.Args[1] {
	case "info":
		// F4's runtime availability probe: runc is installed.
		fmt.Println("{\"runc\":{\"path\":\"runc\"}}")
	case "version":
		if os.Getenv("FAKE_DOCKER_VERSION_FAIL") != "" {
			fmt.Fprintln(os.Stderr, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
			os.Exit(1)
		}
		fmt.Println(os.Getenv("FAKE_DAEMON_PLATFORM"))
	case "image":
		fmt.Println(os.Getenv("FAKE_IMAGE_PLATFORM"))
	case "create":
		os.Exit(0)
	case "export":
		os.Exit(1)
	case "run":
		_ = os.WriteFile(%q, []byte(os.Args[1]), 0600)
		if os.Getenv("FAKE_DOCKER_RUN_HOLD") != "" {
			time.Sleep(30 * time.Second)
		}
		os.Exit(1)
	case "rm":
		if os.Getenv("FAKE_DOCKER_RM_OK") != "" {
			os.Exit(0)
		}
		os.Exit(1)
	case "events", "inspect":
		_ = os.WriteFile(%q, []byte(os.Args[1]), 0600)
		os.Exit(1)
	}
}
`, launched, launched)
	testbin.BuildSource(t, bin, src)
	return dir, launched
}

func requireErrorLabelledOnce(t *testing.T, err, label error) {
	t.Helper()
	require.ErrorIs(t, err, label)
	require.Equal(t, 1, strings.Count(err.Error(), label.Error()), "expected %q once in %q", label.Error(), err.Error())
}

func requireStartErrorMode(t *testing.T, mode string, err, customCause error) {
	t.Helper()
	require.Error(t, err)
	switch mode {
	case "plain-cancel":
		require.NotErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, ErrorCodeRevoked, ErrorCodeOf(err))
	case "custom-cause-cancel":
		require.NotErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, customCause)
		require.NotEqual(t, ErrorCodeSandbox, ErrorCodeOf(err))
	case "expired-deadline":
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, ErrorCodeTimeout, ErrorCodeOf(err))
		requireErrorLabelledOnce(t, err, ErrSandbox)
	default:
		t.Fatalf("unknown start error mode %q", mode)
	}
}

func runStartErrorModes(t *testing.T, customCause error, prepare func(t *testing.T) (waitReady func(t *testing.T)), run func(ctx context.Context) error, extraCheck func(t *testing.T, err error)) {
	t.Helper()
	for _, mode := range []string{"plain-cancel", "custom-cause-cancel", "expired-deadline"} {
		t.Run(mode, func(t *testing.T) {
			var waitReady func(t *testing.T)
			if prepare != nil {
				waitReady = prepare(t)
			}
			var (
				ctx    context.Context
				cancel func()
			)
			switch mode {
			case "plain-cancel":
				var c context.CancelFunc
				ctx, c = context.WithCancel(t.Context())
				cancel = c
			case "custom-cause-cancel":
				var c context.CancelCauseFunc
				ctx, c = context.WithCancelCause(t.Context())
				cancel = func() { c(customCause) }
			case "expired-deadline":
				var c context.CancelFunc
				ctx, c = context.WithTimeout(t.Context(), 120*time.Millisecond)
				defer c()
			}

			errCh := make(chan error, 1)
			go func() { errCh <- run(ctx) }()

			if mode != "expired-deadline" {
				if waitReady != nil {
					waitReady(t)
				} else {
					time.Sleep(20 * time.Millisecond)
				}
				cancel()
			}

			var err error
			select {
			case err = <-errCh:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s timed out waiting for return", mode)
			}
			if extraCheck != nil {
				extraCheck(t, err)
			}
			requireStartErrorMode(t, mode, err, customCause)
		})
	}
}

func runDockerStallStartErrorModes(t *testing.T, stallSub string, customCause error, run func(ctx context.Context) error, extraCheck func(t *testing.T, err error)) {
	t.Helper()
	runStartErrorModes(t, customCause, func(t *testing.T) func(t *testing.T) {
		t.Helper()
		readyPath := filepath.Join(t.TempDir(), "ready")
		t.Setenv("FAKE_DOCKER_STALL", stallSub)
		t.Setenv("FAKE_DOCKER_STALL_READY", readyPath)
		return func(t *testing.T) {
			t.Helper()
			require.Eventually(t, func() bool {
				_, err := os.Stat(readyPath)
				return err == nil
			}, 5*time.Second, 5*time.Millisecond, "fake docker %s did not reach stall point", stallSub)
		}
	}, run, extraCheck)
}

// G7 (ROADMAP.md, D6 developer mode): Docker Desktop on macOS and Windows only
// warns when an image needs emulation, so Docker.Start must refuse an image that
// is not native to the daemon's Linux VM, and refuse a Windows-container daemon,
// before any container or event subscription is created.
func TestDockerStartRefusesNonNativePlatform(t *testing.T) {
	dir, launched := buildPlatformFakeDocker(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	iso := Isolation{Runtime: runcForTest, Image: "sha256:" + strings.Repeat("7", 64), Lease: 5 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute)}

	for _, tc := range []struct{ name, daemon, image string }{
		{"emulated-amd64-image-on-arm64-desktop", "linux/arm64", "linux/amd64"},
		{"emulated-arm64-image-on-amd64-desktop", "linux/amd64", "linux/arm64"},
		{"windows-container-daemon", "windows/amd64", "linux/amd64"},
		{"unsupported-daemon-arch", "linux/riscv64", "linux/riscv64"},
		{"windows-image", "linux/amd64", "windows/amd64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(launched)
			t.Setenv("FAKE_DAEMON_PLATFORM", tc.daemon)
			t.Setenv("FAKE_IMAGE_PLATFORM", tc.image)
			inst, err := Docker{RequireRuntime: RuntimeRunc}.Start(t.Context(), iso)
			require.Nil(t, inst)
			require.ErrorIs(t, err, ErrPlatform)
			require.NotErrorIs(t, err, ErrSandbox)
			var pe *PlatformError
			require.ErrorAs(t, err, &pe)
			require.Contains(t, pe.Error(), tc.daemon)
			_, statErr := os.Stat(launched)
			require.ErrorIs(t, statErr, os.ErrNotExist, "no container may be launched on a non-native platform")
		})
	}

	t.Run("native-platform-proceeds-to-launch", func(t *testing.T) {
		_ = os.Remove(launched)
		t.Setenv("FAKE_DAEMON_PLATFORM", "linux/arm64")
		t.Setenv("FAKE_IMAGE_PLATFORM", "linux/arm64")
		_, err := Docker{RequireRuntime: RuntimeRunc}.Start(t.Context(), iso)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrPlatform)
		_, statErr := os.Stat(launched)
		require.NoError(t, statErr, "a native image must reach the launch path")
	})
}

// G7 (ROADMAP.md, D6 developer mode): the policy architecture comes from the
// Docker daemon, which on macOS and Windows is the Docker Desktop Linux VM.
func TestDockerArchReportsDaemonArchitecture(t *testing.T) {
	dir, _ := buildPlatformFakeDocker(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for daemon, want := range map[string]string{"linux/arm64": "arm64", "linux/amd64": "amd64"} {
		t.Setenv("FAKE_DAEMON_PLATFORM", daemon)
		got, err := DockerArch(t.Context())
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	t.Setenv("FAKE_DAEMON_PLATFORM", "windows/amd64")
	_, err := DockerArch(t.Context())
	require.ErrorIs(t, err, ErrPlatform)
	require.NotErrorIs(t, err, ErrSandbox)
}

// G10 (ROADMAP.md, D6 developer mode): DockerArch and Docker.Start platform
// probes must honor caller and lease timeouts and propagate context deadlines
// when the Docker daemon stalls, without launching any container.
func TestDockerPlatformProbeTimeoutOnStalledDaemon(t *testing.T) {
	dir, launched := buildPlatformFakeDocker(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_DAEMON_PLATFORM", "linux/arm64")
	t.Setenv("FAKE_IMAGE_PLATFORM", "linux/arm64")

	t.Run("docker-arch-stalled-daemon", func(t *testing.T) {
		t.Setenv("FAKE_DOCKER_STALL", "version")
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		_, err := DockerArch(ctx)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, ErrorCodeTimeout, ErrorCodeOf(err))
	})

	t.Run("docker-profile-stalled-daemon-labels-once", func(t *testing.T) {
		t.Setenv("FAKE_DOCKER_STALL", "version")
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		_, err := BuiltinForDocker(ctx, "claude", runcForTest, "claude-sonnet-4-6", Config{
			Image:     "sha256:" + strings.Repeat("7", 64),
			Heartbeat: time.Second,
			Lease:     15 * time.Second,
			Grace:     2 * time.Second,
		})
		requireErrorLabelledOnce(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("docker-start-stalled-version", func(t *testing.T) {
		_ = os.Remove(launched)
		t.Setenv("FAKE_DOCKER_STALL", "version")
		iso := Isolation{
			Runtime:  runcForTest,
			Image:    "sha256:" + strings.Repeat("7", 64),
			Lease:    150 * time.Millisecond,
			Grace:    50 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		}
		inst, err := Docker{RequireRuntime: RuntimeRunc}.Start(t.Context(), iso)
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, ErrorCodeTimeout, ErrorCodeOf(err))
		_, statErr := os.Stat(launched)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	// The runtime check that gVisor needs comes first. One that was cut short
	// says why, and not that the runtime is missing.
	t.Run("docker-start-stalled-runtime-check", func(t *testing.T) {
		t.Setenv("FAKE_DOCKER_STALL", "info")
		inst, err := Docker{}.Start(t.Context(), Isolation{
			Image:    "sha256:" + strings.Repeat("7", 64),
			Lease:    150 * time.Millisecond,
			Grace:    50 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NotErrorIs(t, err, ErrRuntimeUnavailable)
		require.Equal(t, ErrorCodeTimeout, ErrorCodeOf(err))
	})

	t.Run("docker-start-stalled-image-inspect", func(t *testing.T) {
		_ = os.Remove(launched)
		t.Setenv("FAKE_DOCKER_STALL", "image")
		iso := Isolation{
			Runtime:  runcForTest,
			Image:    "sha256:" + strings.Repeat("7", 64),
			Lease:    150 * time.Millisecond,
			Grace:    50 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		}
		inst, err := Docker{RequireRuntime: RuntimeRunc}.Start(t.Context(), iso)
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, ErrorCodeTimeout, ErrorCodeOf(err))
		_, statErr := os.Stat(launched)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("docker-start-missing-binary-reports-sandbox", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		iso := Isolation{
			Runtime:  runcForTest,
			Image:    "sha256:" + strings.Repeat("7", 64),
			Lease:    time.Second,
			Grace:    100 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		}
		inst, err := Docker{RequireRuntime: RuntimeRunc}.Start(t.Context(), iso)
		require.Nil(t, inst)
		require.ErrorIs(t, err, ErrSandbox)
		require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
	})
}

// G7 (ROADMAP.md, D6 developer mode): against a real daemon (Docker Desktop on
// macOS or Windows, or Linux), the native image passes the platform check and
// an image of the other architecture is refused. Set TETHER_FOREIGN_IMAGE to an
// image built with the other ARCH to exercise the refusal.
func TestDockerNativePlatformReal(t *testing.T) {
	image := os.Getenv("TETHER_TEST_IMAGE")
	if os.Getenv("TETHER_RUNTIME") == "" || image == "" {
		t.Skip("Set TETHER_RUNTIME and TETHER_TEST_IMAGE to check the real Docker platform.")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	require.NoError(t, verifyNativePlatform(ctx, "", "", image))
	foreign := os.Getenv("TETHER_FOREIGN_IMAGE")
	if foreign == "" {
		return
	}
	err := verifyNativePlatform(ctx, "", "", foreign)
	require.ErrorIs(t, err, ErrPlatform)
	iso := Isolation{Runtime: runtimeForTest(testRuntime()), Image: foreign, Lease: 15 * time.Second, Grace: 2 * time.Second, Deadline: time.Now().Add(time.Minute)}
	inst, err := Docker{RequireRuntime: testRuntime()}.Start(ctx, iso)
	require.Nil(t, inst)
	require.ErrorIs(t, err, ErrPlatform)
}

// G9 (ROADMAP.md, D6 developer mode): OOM evidence comes from the daemon's
// event history, which Docker Desktop exposes like a Linux daemon. Set
// TETHER_OOM_PROBE_IMAGE to a local Linux image that provides `tail`.
func TestDockerOOMEvidenceReal(t *testing.T) {
	probe := os.Getenv("TETHER_OOM_PROBE_IMAGE")
	if os.Getenv("TETHER_RUNTIME") == "" || probe == "" {
		t.Skip("Set TETHER_RUNTIME and TETHER_OOM_PROBE_IMAGE to check real OOM evidence.")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	name := "tether-oom-" + strings.ReplaceAll(t.Name(), "/", "-") + fmt.Sprint(time.Now().UnixNano())
	started := time.Now().UTC()
	out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull=never", "--name="+name,
		"--network=none", "--runtime="+testRuntime(), "--memory=32m", "--memory-swap=32m",
		"--entrypoint=tail", probe, "/dev/zero").CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "docker run: %s", out)
	require.Equal(t, 137, exit.ExitCode())
	// The evidence is read as the starter reads it: over the local socket it
	// resolved, which need not be the default /var/run/docker.sock.
	local, err := Docker{}.resolveLocal()
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		oom, code, err := confirmedOOM(ctx, name, started, 10*time.Second, local.localSocket)
		return err == nil && oom && code == 137
	}, 30*time.Second, time.Second)
}

// README.md, "Developer mode on macOS (D6)": a native Windows process is
// refused by name before anything looks for a daemon.
func TestDockerRefusesNativeWindowsHost(t *testing.T) {
	previous := dockerHostOS
	dockerHostOS = "windows"
	t.Cleanup(func() { dockerHostOS = previous })
	t.Setenv("DOCKER_HOST", "npipe:////./pipe/docker_engine")

	iso := Isolation{
		Runtime: runcForTest, Image: "sha256:" + strings.Repeat("a", 64),
		Lease: 2 * time.Second, Grace: time.Second, Deadline: time.Now().Add(time.Minute),
	}
	_, startErr := Docker{RequireRuntime: RuntimeRunc}.Start(t.Context(), iso)
	_, archErr := DockerArch(t.Context())
	_, profileErr := BuiltinForDocker(t.Context(), "claude-code", runcForTest, "claude-sonnet-4-6", Config{Image: iso.Image})
	for name, err := range map[string]error{"Docker.Start": startErr, "DockerArch": archErr, "BuiltinForDocker": profileErr} {
		require.ErrorIs(t, err, ErrDockerHostUnsupported, name)
		require.ErrorIs(t, err, errors.ErrUnsupported, name)
		require.ErrorIs(t, err, ErrConfig, name)
		require.NotErrorIs(t, err, ErrSandbox, name)
	}
}

func TestSandboxStartErrorCancellationAndDeadline(t *testing.T) {
	dir, _ := buildPlatformFakeDocker(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_DAEMON_PLATFORM", "linux/arm64")
	t.Setenv("FAKE_IMAGE_PLATFORM", "linux/arm64")

	const image = "sha256:" + "7777777777777777777777777777777777777777777777777777777777777777"
	cfg := Config{
		Image:     image,
		Heartbeat: time.Second,
		Lease:     15 * time.Second,
		Grace:     2 * time.Second,
	}
	runcIso := Isolation{
		Runtime:  runcForTest,
		Image:    image,
		Lease:    15 * time.Second,
		Grace:    200 * time.Millisecond,
		Deadline: time.Now().Add(time.Minute),
	}
	runscIso := Isolation{
		Image:    image,
		Lease:    15 * time.Second,
		Grace:    200 * time.Millisecond,
		Deadline: time.Now().Add(time.Minute),
	}

	customCause := errors.New("caller aborted sandbox startup")

	t.Run("docker-arch-version", func(t *testing.T) {
		runDockerStallStartErrorModes(t, "version", customCause, func(ctx context.Context) error {
			_, err := DockerArch(ctx)
			return err
		}, nil)
	})

	t.Run("docker-profile-target-arch", func(t *testing.T) {
		runDockerStallStartErrorModes(t, "version", customCause, func(ctx context.Context) error {
			_, err := BuiltinForDocker(ctx, "claude", runcForTest, "claude-sonnet-4-6", cfg)
			return err
		}, nil)
	})

	t.Run("check-daemon-runtime-direct", func(t *testing.T) {
		runStartErrorModes(t, customCause, nil, func(ctx context.Context) error {
			return checkDaemonRuntime(ctx, RuntimeRunsc, func(c context.Context) ([]byte, error) {
				<-c.Done()
				return nil, fmt.Errorf("read Docker runtimes: %w", withContextCause(c, errors.New("signal: killed")))
			})
		}, func(t *testing.T, err error) {
			require.NotErrorIs(t, err, ErrRuntimeUnavailable)
		})
	})

	t.Run("docker-start-runtime-check", func(t *testing.T) {
		runDockerStallStartErrorModes(t, "info", customCause, func(ctx context.Context) error {
			_, err := Docker{}.Start(ctx, runscIso)
			return err
		}, func(t *testing.T, err error) {
			require.NotErrorIs(t, err, ErrRuntimeUnavailable)
		})
	})

	t.Run("docker-start-version-probe", func(t *testing.T) {
		runDockerStallStartErrorModes(t, "version", customCause, func(ctx context.Context) error {
			_, err := Docker{RequireRuntime: RuntimeRunc}.Start(ctx, runcIso)
			return err
		}, nil)
	})

	t.Run("docker-start-image-inspect", func(t *testing.T) {
		runDockerStallStartErrorModes(t, "image", customCause, func(ctx context.Context) error {
			_, err := Docker{RequireRuntime: RuntimeRunc}.Start(ctx, runcIso)
			return err
		}, nil)
	})

	t.Run("docker-start-wait-for-start-event", func(t *testing.T) {
		t.Setenv("FAKE_DOCKER_RUN_HOLD", "1")
		t.Setenv("FAKE_DOCKER_RM_OK", "1")
		runDockerStallStartErrorModes(t, "events", customCause, func(ctx context.Context) error {
			_, err := Docker{RequireRuntime: RuntimeRunc}.Start(ctx, runcIso)
			return err
		}, nil)
	})

	t.Run("launch-cancellation-and-single-label", func(t *testing.T) {
		baseProfile := Profile{
			ID:      "claude",
			Runtime: runcForTest,
			Config:  cfg,
		}
		runStartErrorModes(t, customCause, nil, func(ctx context.Context) error {
			p := baseProfile
			p.Starter = startFunc(func(c context.Context, _ Isolation) (Instance, error) {
				<-c.Done()
				return nil, context.Cause(c)
			})
			_, err := launch(ctx, p, time.Now().Add(time.Minute), time.Now().Add(15*time.Second), nil)
			return err
		}, nil)

		t.Run("already-labelled-sandbox-error-labelled-once", func(t *testing.T) {
			p := baseProfile
			p.Starter = startFunc(func(context.Context, Isolation) (Instance, error) {
				return nil, fmt.Errorf("daemon unavailable: %w", ErrSandbox)
			})
			_, err := launch(t.Context(), p, time.Now().Add(time.Minute), time.Now().Add(15*time.Second), nil)
			requireErrorLabelledOnce(t, err, ErrSandbox)
			require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
		})

		t.Run("plain-starter-error-gains-sandbox-once", func(t *testing.T) {
			p := baseProfile
			p.Starter = startFunc(func(context.Context, Isolation) (Instance, error) {
				return nil, errors.New("boom")
			})
			_, err := launch(t.Context(), p, time.Now().Add(time.Minute), time.Now().Add(15*time.Second), nil)
			requireErrorLabelledOnce(t, err, ErrSandbox)
			require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
		})

		t.Run("config-error-does-not-gain-sandbox", func(t *testing.T) {
			p := baseProfile
			p.Starter = startFunc(func(context.Context, Isolation) (Instance, error) {
				return nil, fmt.Errorf("bad isolation: %w", ErrConfig)
			})
			_, err := launch(t.Context(), p, time.Now().Add(time.Minute), time.Now().Add(15*time.Second), nil)
			require.ErrorIs(t, err, ErrConfig)
			require.NotErrorIs(t, err, ErrSandbox)
			require.Equal(t, ErrorCodeConfig, ErrorCodeOf(err))
		})
	})
}

func TestDockerTargetArchClassification(t *testing.T) {
	dir, _ := buildPlatformFakeDocker(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfg := Config{
		Image:     "sha256:" + strings.Repeat("7", 64),
		Heartbeat: time.Second,
		Lease:     15 * time.Second,
		Grace:     2 * time.Second,
	}

	t.Run("platform-error-keeps-sandbox-once", func(t *testing.T) {
		t.Setenv("FAKE_DAEMON_PLATFORM", "windows/amd64")
		_, err := BuiltinForDocker(t.Context(), "claude", runcForTest, "claude-sonnet-4-6", cfg)
		requireErrorLabelledOnce(t, err, ErrSandbox)
		require.ErrorIs(t, err, ErrPlatform)
		var pe *PlatformError
		require.ErrorAs(t, err, &pe)
		require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
	})

	t.Run("unreachable-socket-keeps-sandbox-once", func(t *testing.T) {
		t.Setenv("FAKE_DOCKER_VERSION_FAIL", "1")
		_, err := BuiltinForDocker(t.Context(), "claude", runcForTest, "claude-sonnet-4-6", cfg)
		requireErrorLabelledOnce(t, err, ErrSandbox)
		require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))
	})

	t.Run("config-error-does-not-gain-sandbox", func(t *testing.T) {
		t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
		t.Setenv("DOCKER_CONTEXT", "")
		_, err := BuiltinForDocker(t.Context(), "claude", runcForTest, "claude-sonnet-4-6", cfg)
		require.ErrorIs(t, err, ErrConfig)
		require.NotErrorIs(t, err, ErrSandbox)
		require.Equal(t, ErrorCodeConfig, ErrorCodeOf(err))
	})
}

func TestSandboxStartErrorHelper(t *testing.T) {
	require.NoError(t, sandboxStartError(t.Context(), nil))

	plainCancel, cancelPlain := context.WithCancel(t.Context())
	cancelPlain()
	requireStartErrorMode(t, "plain-cancel", sandboxStartError(plainCancel, errors.New("signal: killed")), nil)

	customCause := errors.New("custom cancel cause")
	causeCancel, cancelCustom := context.WithCancelCause(t.Context())
	cancelCustom(customCause)
	requireStartErrorMode(t, "custom-cause-cancel", sandboxStartError(causeCancel, errors.New("signal: killed")), customCause)

	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	requireStartErrorMode(t, "expired-deadline", sandboxStartError(expired, errors.New("signal: killed")), nil)

	leaseExpired, cancelLease := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), ErrLease)
	defer cancelLease()
	err := sandboxStartError(leaseExpired, errors.New("signal: killed"))
	requireErrorLabelledOnce(t, err, ErrSandbox)
	require.ErrorIs(t, err, ErrLease)
	require.Equal(t, ErrorCodeLeaseExpired, ErrorCodeOf(err))

	cfgErr := fmt.Errorf("bad host: %w", ErrConfig)
	err = sandboxStartError(t.Context(), cfgErr)
	require.ErrorIs(t, err, ErrConfig)
	require.NotErrorIs(t, err, ErrSandbox)

	already := fmt.Errorf("daemon down: %w", ErrSandbox)
	err = sandboxStartError(t.Context(), already)
	requireErrorLabelledOnce(t, err, ErrSandbox)

	// A secondary ErrSandbox on cleanup must not prevent labelling a plain primary failure.
	withSec := joinSecondary(errors.New("start failed"), fmt.Errorf("cleanup: %w", ErrSandbox))
	err = sandboxStartError(t.Context(), withSec)
	require.ErrorIs(t, primaryFailure(err), ErrSandbox)
	require.Equal(t, ErrorCodeSandbox, ErrorCodeOf(err))

	t.Run("merged-telemetry-context-preserves-deadline-and-cancel", func(t *testing.T) {
		customDeadline := errors.New("custom deadline cause")
		for _, tc := range []struct {
			name      string
			makeHost  func(t *testing.T) context.Context
			wantCause error
			wantCode  ErrorCode
			wantBox   bool
		}{
			{
				name: "deadline-exceeded",
				makeHost: func(t *testing.T) context.Context {
					c, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
					t.Cleanup(stop)
					return c
				},
				wantCause: context.DeadlineExceeded,
				wantCode:  ErrorCodeTimeout,
				wantBox:   true,
			},
			{
				name: "lease-ceiling-deadline",
				makeHost: func(t *testing.T) context.Context {
					c, stop := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), ErrLeaseCeiling)
					t.Cleanup(stop)
					return c
				},
				wantCause: ErrLeaseCeiling,
				wantCode:  ErrorCodeLeaseExpired,
				wantBox:   true,
			},
			{
				name: "custom-deadline-cause",
				makeHost: func(t *testing.T) context.Context {
					c, stop := context.WithDeadlineCause(t.Context(), time.Now().Add(-time.Second), customDeadline)
					t.Cleanup(stop)
					return c
				},
				wantCause: customDeadline,
				wantCode:  ErrorCodeSandbox,
				wantBox:   true,
			},
			{
				name: "plain-cancel",
				makeHost: func(t *testing.T) context.Context {
					c, stop := context.WithCancel(t.Context())
					stop()
					return c
				},
				wantCause: context.Canceled,
				wantCode:  ErrorCodeRevoked,
				wantBox:   false,
			},
			{
				name: "custom-cancel-cause",
				makeHost: func(t *testing.T) context.Context {
					c, stop := context.WithCancelCause(t.Context())
					stop(customCause)
					return c
				},
				wantCause: customCause,
				wantCode:  ErrorCodeInternal,
				wantBox:   false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				telCtx, stopTel := context.WithTimeout(context.Background(), time.Hour)
				defer stopTel()
				bound, release := bindHostContext(tc.makeHost(t), telCtx)
				defer release()

				child, stopChild := context.WithDeadline(bound, time.Now().Add(time.Minute))
				defer stopChild()

				for subName, ctx := range map[string]context.Context{"direct": bound, "child-deadline": child} {
					got := sandboxStartError(ctx, errors.New("signal: killed"))
					require.ErrorIs(t, got, tc.wantCause, subName)
					require.Equal(t, tc.wantCode, ErrorCodeOf(got), subName)
					if tc.wantBox {
						requireErrorLabelledOnce(t, got, ErrSandbox)
					} else {
						require.NotErrorIs(t, got, ErrSandbox, subName)
					}
				}
			})
		}
	})
}

func TestHostRunMergedTelemetryDeadlineKeepsErrSandbox(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name         string
		callerBound  time.Duration
		lease        time.Duration
		leaseCeiling time.Duration
		cancelCaller bool
		wantCause    error
		wantCode     ErrorCode
		wantSandbox  bool
	}{
		{
			name:        "caller-deadline-expiry",
			callerBound: 80 * time.Millisecond,
			lease:       5 * time.Second,
			wantCause:   context.DeadlineExceeded,
			wantCode:    ErrorCodeTimeout,
			wantSandbox: true,
		},
		{
			name:         "lease-ceiling-expiry",
			callerBound:  5 * time.Second,
			lease:        80 * time.Millisecond,
			leaseCeiling: 80 * time.Millisecond,
			wantCause:    ErrLeaseCeiling,
			wantCode:     ErrorCodeLeaseExpired,
			wantSandbox:  true,
		},
		{
			name:         "caller-cancel",
			callerBound:  5 * time.Second,
			lease:        5 * time.Second,
			cancelCaller: true,
			wantCause:    context.Canceled,
			wantCode:     ErrorCodeRevoked,
			wantSandbox:  false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			tel := &blockingTelemetry{
				onAttempt: func(context.Context) context.Context {
					c, stop := context.WithTimeout(context.Background(), time.Hour)
					t.Cleanup(stop)
					return c
				},
				onStartup: func(context.Context) context.Context {
					c, stop := context.WithTimeout(context.Background(), time.Hour)
					t.Cleanup(stop)
					return c
				},
			}
			cfg := Config{
				Image:        digest,
				Heartbeat:    20 * time.Millisecond,
				Lease:        tc.lease,
				Grace:        20 * time.Millisecond,
				LeaseCeiling: tc.leaseCeiling,
			}
			p := Profile{
				ID:      "fixture",
				Policy:  digest,
				Runtime: runscForTest,
				Config:  cfg,
				Codec:   syntheticCodec{},
				Starter: startFunc(func(ctx context.Context, s Isolation) (Instance, error) {
					startup, stop := context.WithDeadline(ctx, dockerStartupDeadline(time.Now(), s.Lease, s.Deadline))
					defer stop()
					close(started)
					<-startup.Done()
					return nil, sandboxStartError(startup, errors.New("signal: killed"))
				}),
			}
			h := Host{
				Profile:   p,
				Authority: &grant{},
				Model: func(context.Context, Conversation) (Answer, CallbackError) {
					return Answer{Text: "ok"}, CallbackError{}
				},
				Tool: func(context.Context, Call) (ToolResult, CallbackError) {
					return ToolResult{Text: "ok"}, CallbackError{}
				},
				Telemetry: tel,
			}
			ctx, cancel := context.WithTimeout(t.Context(), tc.callerBound)
			defer cancel()
			if tc.cancelCaller {
				go func() {
					<-started
					cancel()
				}()
			}
			_, err := h.Run(ctx, sample())
			require.ErrorIs(t, err, tc.wantCause)
			require.Equal(t, tc.wantCode, ErrorCodeOf(err))
			if tc.wantSandbox {
				requireErrorLabelledOnce(t, err, ErrSandbox)
			} else {
				require.NotErrorIs(t, err, ErrSandbox)
			}
		})
	}
}
