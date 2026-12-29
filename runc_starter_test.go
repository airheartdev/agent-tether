package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

func TestDelegatedRuncValidation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	valid := Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    10 * time.Second,
		Grace:    2 * time.Second,
		Deadline: time.Now().Add(30 * time.Second),
		CodeMode: &IsolationCodeMode{ScratchBytes: DefaultScratchBytes, ExecPython: true},
	}
	require.NoError(t, validateDelegatedIsolation(valid))

	// runsc lacks Landlock per-program confinement and must fail closed.
	runscIso := valid
	runscIso.Runtime = runscForTest
	_, err := (DelegatedRunc{}).Start(t.Context(), runscIso)
	require.ErrorIs(t, err, ErrSandbox)
	require.ErrorIs(t, err, ErrProgramConfinement)

	// Unpinned image must fail with ErrConfig.
	unpinned := valid
	unpinned.Image = "debian:bookworm-slim"
	_, err = (DelegatedRunc{}).Start(t.Context(), unpinned)
	require.ErrorIs(t, err, ErrConfig)

	// Expired deadline must fail with ErrConfig.
	expired := valid
	expired.Deadline = time.Now().Add(-time.Second)
	_, err = (DelegatedRunc{}).Start(t.Context(), expired)
	require.ErrorIs(t, err, ErrConfig)
}

func TestDelegatedRuncOCISpecHardening(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	deadline := time.UnixMilli(1800000000000)

	t.Run("exec_python_enabled", func(t *testing.T) {
		iso := Isolation{
			Runtime:  runcForTest,
			Image:    digest,
			Lease:    15 * time.Second,
			Grace:    2 * time.Second,
			Deadline: deadline,
			CodeMode: &IsolationCodeMode{ScratchBytes: 64 << 20, ExecPython: true},
		}
		raw, err := buildDelegatedOCISpec(iso, "tether-test", "/agent-tether", "arm64")
		require.NoError(t, err)

		var spec ociSpec
		require.NoError(t, json.Unmarshal(raw, &spec))

		require.True(t, spec.Root.Readonly)
		require.Equal(t, "rootfs", spec.Root.Path)
		require.Equal(t, uint32(1000), spec.Process.User.UID)
		require.Equal(t, uint32(1000), spec.Process.User.GID)
		require.True(t, spec.Process.NoNewPrivileges)
		require.Empty(t, spec.Process.Capabilities.Bounding)
		require.Empty(t, spec.Process.Capabilities.Effective)
		require.Empty(t, spec.Process.Capabilities.Inheritable)
		require.Empty(t, spec.Process.Capabilities.Permitted)
		require.Empty(t, spec.Process.Capabilities.Ambient)
		require.Equal(t, []string{"/agent-tether-runner", "guard", "1800000000000", "15000"}, spec.Process.Args)

		// Namespaces: pid, network (none), ipc, uts, mount, cgroup (private).
		nsTypes := map[string]bool{}
		for _, ns := range spec.Linux.Namespaces {
			nsTypes[ns.Type] = true
			require.Empty(t, ns.Path, "namespace %s must be private", ns.Type)
		}
		for _, want := range []string{"pid", "network", "ipc", "uts", "mount", "cgroup"} {
			require.True(t, nsTypes[want], "missing namespace %s", want)
		}

		// Resources: 1 GiB memory & swap, 128 PIDs, 1 CPU.
		require.EqualValues(t, 1<<30, *spec.Linux.Resources.Memory.Limit)
		require.EqualValues(t, 1<<30, *spec.Linux.Resources.Memory.Swap)
		require.EqualValues(t, 128, spec.Linux.Resources.Pids.Limit)
		require.EqualValues(t, 100000, *spec.Linux.Resources.CPU.Quota)
		require.EqualValues(t, 100000, *spec.Linux.Resources.CPU.Period)

		// Mounts: /tmp noexec, /scratch exec, /sys/fs/cgroup rw.
		mounts := map[string]ociMount{}
		for _, m := range spec.Mounts {
			mounts[m.Destination] = m
		}
		require.Contains(t, mounts["/tmp"].Options, "noexec")
		require.Contains(t, mounts["/tmp"].Options, "nosuid")
		require.Contains(t, mounts["/tmp"].Options, "nodev")
		require.Contains(t, mounts["/scratch"].Options, "exec")
		require.Contains(t, mounts["/scratch"].Options, "nosuid")
		require.Contains(t, mounts["/scratch"].Options, "nodev")
		require.Contains(t, mounts["/sys/fs/cgroup"].Options, "rw")

		// Seccomp: embedded policy converted for arm64 with getsid(2147483647) sentinel and no CAP_SYS_ADMIN rules.
		require.NotNil(t, spec.Linux.Seccomp)
		require.Equal(t, "SCMP_ACT_ERRNO", spec.Linux.Seccomp.DefaultAction)
		require.Contains(t, spec.Linux.Seccomp.Architectures, "SCMP_ARCH_AARCH64")
		var sawSentinel, sawMountAllow bool
		for _, rule := range spec.Linux.Seccomp.Syscalls {
			for _, name := range rule.Names {
				if name == "mount" && rule.Action == "SCMP_ACT_ALLOW" {
					sawMountAllow = true
				}
				if name == "getsid" && rule.Action == "SCMP_ACT_ERRNO" && rule.ErrnoRet != nil && *rule.ErrnoRet == 42 {
					sawSentinel = true
				}
			}
		}
		require.True(t, sawSentinel, "seccomp must preserve getsid(2147483647) ENOMSG sentinel")
		require.False(t, sawMountAllow, "CAP_SYS_ADMIN-only mount rule must be excluded")
	})

	t.Run("scratch_only_keeps_cgroup_ro_and_scratch_noexec", func(t *testing.T) {
		iso := Isolation{
			Runtime:  runcForTest,
			Image:    digest,
			Lease:    15 * time.Second,
			Grace:    2 * time.Second,
			Deadline: deadline,
			CodeMode: &IsolationCodeMode{ScratchBytes: 64 << 20, ExecPython: false},
		}
		raw, err := buildDelegatedOCISpec(iso, "tether-scratch", "/agent-tether", "arm64")
		require.NoError(t, err)
		var spec ociSpec
		require.NoError(t, json.Unmarshal(raw, &spec))
		mounts := map[string]ociMount{}
		for _, m := range spec.Mounts {
			mounts[m.Destination] = m
		}
		require.Contains(t, mounts["/scratch"].Options, "noexec")
		require.Contains(t, mounts["/sys/fs/cgroup"].Options, "ro")
	})
}

func TestDelegatedRuncCgroupDelegationTargetsExcludeLimitFiles(t *testing.T) {
	dir := "/sys/fs/cgroup/agent-tether/tether-123"
	req, opt := delegatedCgroupTargets(dir)
	all := append(append([]string(nil), req...), opt...)
	require.Contains(t, req, dir)
	require.Contains(t, req, filepath.Join(dir, "cgroup.procs"))
	require.Contains(t, req, filepath.Join(dir, "cgroup.subtree_control"))
	for _, forbidden := range []string{"memory.max", "memory.swap.max", "pids.max", "cpu.max", "memory.events", "memory.events.local"} {
		require.NotContains(t, all, filepath.Join(dir, forbidden), "limit file %s must remain root-owned", forbidden)
	}
}

func TestReadAttemptOOMKillCountIgnoresChildCgroupOOM(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "supervisor"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "prog-1"), 0700))

	// Hierarchical memory.events reflects recoverable child program OOM kills,
	// while local counters for root and supervisor remain 0.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events"), []byte("low 0\noom_kill 5\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte("low 0\noom_kill 0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "supervisor", "memory.events.local"), []byte("low 0\noom_kill 0\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "prog-1", "memory.events"), []byte("low 0\noom_kill 5\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "prog-1", "memory.events.local"), []byte("low 0\noom_kill 5\n"), 0600))

	count, ok := ReadAttemptOOMKillCount(dir)
	require.True(t, ok)
	require.Equal(t, uint64(0), count)

	// Attempt OOM in supervisor increments attempt count.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "supervisor", "memory.events.local"), []byte("low 0\noom_kill 1\n"), 0600))
	count, ok = ReadAttemptOOMKillCount(dir)
	require.True(t, ok)
	require.Equal(t, uint64(1), count)

	// Attempt OOM in root (before migration or non-delegated) also increments attempt count.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte("low 0\noom_kill 2\n"), 0600))
	count, ok = ReadAttemptOOMKillCount(dir)
	require.True(t, ok)
	require.Equal(t, uint64(3), count)

	// Missing memory.events.local fails closed.
	emptyDir := t.TempDir()
	_, ok = ReadAttemptOOMKillCount(emptyDir)
	require.False(t, ok)

	// Malformed or duplicate oom_kill lines fail closed.
	for _, bad := range []string{"oom_kill nope\noom_kill 0\n", "oom_kill 0 extra\n", "oom_kill 0\noom_kill 1\n"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte(bad), 0600))
		_, ok = ReadAttemptOOMKillCount(dir)
		require.False(t, ok, "input %q", bad)
	}
}

func TestRuncInstanceOOMKilledVerifiesActualExitStatus(t *testing.T) {
	makeClosedDone := func() chan struct{} {
		ch := make(chan struct{})
		close(ch)
		return ch
	}

	t.Run("recoverable_child_oom_not_attempt_oom", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "supervisor"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill 3\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte("oom_kill 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "supervisor", "memory.events.local"), []byte("oom_kill 0\n"), 0600))

		inst := &runcInstance{
			name:        "tether-test",
			cgroupDir:   dir,
			baselineOOM: 0,
			done:        makeClosedDone(),
			hasExitCode: true,
			exitCode:    1,
		}
		killed, code, err := inst.OOMKilled(context.Background())
		require.NoError(t, err)
		require.False(t, killed)
		require.Equal(t, 1, code)
	})

	t.Run("attempt_oom_does_not_fabricate_137", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "supervisor"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte("oom_kill 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "supervisor", "memory.events.local"), []byte("oom_kill 1\n"), 0600))

		inst := &runcInstance{
			name:        "tether-test",
			cgroupDir:   dir,
			baselineOOM: 0,
			done:        makeClosedDone(),
			hasExitCode: true,
			exitCode:    1,
		}
		killed, code, err := inst.OOMKilled(context.Background())
		require.NoError(t, err)
		require.True(t, killed)
		require.Equal(t, 1, code)
	})

	t.Run("attempt_oom_with_actual_137_attributed", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "supervisor"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte("oom_kill 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "supervisor", "memory.events.local"), []byte("oom_kill 1\n"), 0600))

		inst := &runcInstance{
			name:        "tether-test",
			cgroupDir:   dir,
			baselineOOM: 0,
			done:        makeClosedDone(),
			hasExitCode: true,
			exitCode:    137,
		}
		killed, code, err := inst.OOMKilled(context.Background())
		require.NoError(t, err)
		require.True(t, killed)
		require.Equal(t, 137, code)
	})

	t.Run("missing_exit_status_returns_error", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events.local"), []byte("oom_kill 1\n"), 0600))

		inst := &runcInstance{
			name:        "tether-test",
			cgroupDir:   dir,
			baselineOOM: 0,
			done:        makeClosedDone(),
			hasExitCode: false,
		}
		killed, code, err := inst.OOMKilled(context.Background())
		require.Error(t, err)
		require.False(t, killed)
		require.Equal(t, 0, code)
	})
}

func TestRuncInstanceCloseRequiresVerifiedTeardown(t *testing.T) {
	t.Run("a_hanging_runc_run_is_killed", func(t *testing.T) {
		done := make(chan struct{})
		inst := &runcInstance{
			name:        "tether-hang",
			grace:       10 * time.Millisecond,
			killTimeout: 100 * time.Millisecond,
			done:        done,
			bundleDir:   t.TempDir(),
			runCmd: func(context.Context, ...string) ([]byte, error) {
				return []byte("container does not exist"), errors.New("exit status 1")
			},
			killRun: func() error { close(done); return nil },
		}
		require.NoError(t, inst.Close())
		select {
		case <-done:
		default:
			t.Fatal("runc run was left running")
		}
	})

	t.Run("state_query_error_does_not_count_as_stopped", func(t *testing.T) {
		var calls []string
		inst := &runcInstance{
			name:        "tether-state-err",
			runcBin:     "runc",
			grace:       20 * time.Millisecond,
			killTimeout: 40 * time.Millisecond,
			runCmd: func(_ context.Context, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(args, " "))
				switch args[0] {
				case "state":
					return []byte("permission denied"), os.ErrPermission
				case "kill":
					return nil, nil
				case "delete":
					return nil, nil
				default:
					return nil, nil
				}
			},
		}
		err := inst.Close()
		require.ErrorIs(t, err, ErrSandbox)
		require.Contains(t, calls, "kill --all tether-state-err KILL")
	})

	t.Run("malformed_state_json_does_not_count_as_stopped", func(t *testing.T) {
		var calls []string
		inst := &runcInstance{
			name:        "tether-bad-json",
			runcBin:     "runc",
			grace:       20 * time.Millisecond,
			killTimeout: 40 * time.Millisecond,
			runCmd: func(_ context.Context, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(args, " "))
				if args[0] == "state" {
					return []byte("{not-json"), nil
				}
				return nil, nil
			},
		}
		err := inst.Close()
		require.ErrorIs(t, err, ErrSandbox)
		require.Contains(t, calls, "kill --all tether-bad-json KILL")
	})

	t.Run("kill_failure_propagates", func(t *testing.T) {
		inst := &runcInstance{
			name:        "tether-kill-fail",
			runcBin:     "runc",
			grace:       20 * time.Millisecond,
			killTimeout: 40 * time.Millisecond,
			runCmd: func(_ context.Context, args ...string) ([]byte, error) {
				switch args[0] {
				case "state":
					return []byte(`{"status":"running"}`), nil
				case "kill":
					return []byte("kill failed"), os.ErrPermission
				case "delete":
					return nil, nil
				default:
					return nil, nil
				}
			},
		}
		err := inst.Close()
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorContains(t, err, "kill")
	})

	t.Run("delete_failure_propagates", func(t *testing.T) {
		done := make(chan struct{})
		close(done)
		inst := &runcInstance{
			name:    "tether-delete-fail",
			runcBin: "runc",
			grace:   20 * time.Millisecond,
			done:    done,
			runCmd: func(_ context.Context, args ...string) ([]byte, error) {
				switch args[0] {
				case "state":
					return []byte(`{"status":"stopped"}`), nil
				case "delete":
					return []byte("busy"), os.ErrPermission
				default:
					return nil, nil
				}
			},
		}
		err := inst.Close()
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorContains(t, err, "delete")
	})

	t.Run("clean_verified_teardown_succeeds", func(t *testing.T) {
		done := make(chan struct{})
		close(done)
		bundleDir := t.TempDir()
		cgDir := filepath.Join(t.TempDir(), "cg")
		require.NoError(t, os.Mkdir(cgDir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(cgDir, "memory.events.local"), []byte("oom_kill 0\n"), 0600))
		deleted := false
		inst := &runcInstance{
			name:      "tether-ok",
			runcBin:   "runc",
			bundleDir: bundleDir,
			cgroupDir: cgDir,
			grace:     20 * time.Millisecond,
			done:      done,
			runCmd: func(_ context.Context, args ...string) ([]byte, error) {
				switch args[0] {
				case "state":
					if deleted {
						return []byte("container does not exist"), os.ErrNotExist
					}
					return []byte(`{"status":"stopped"}`), nil
				case "delete":
					deleted = true
					_ = os.RemoveAll(cgDir)
					return nil, nil
				default:
					return nil, nil
				}
			},
		}
		require.NoError(t, inst.Close())
		_, err := os.Stat(bundleDir)
		require.True(t, os.IsNotExist(err))
	})
}

func TestRunPipedCommandsDoesNotDeadlockOnEarlyConsumerExit(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	t.Run("consumer_exits_early_with_error_does_not_deadlock", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		// Producer writes far more than pipe buffer; consumer fails immediately without reading.
		started := time.Now()
		prodErr, consErr, _, consStderr := runPipedCommands(
			ctx,
			func(c context.Context) *exec.Cmd {
				return exec.CommandContext(c, pythonPath, "-c", "import sys\nchunk = b'A' * 65536\nfor _ in range(256):\n    sys.stdout.buffer.write(chunk)\n    sys.stdout.buffer.flush()\n")
			},
			func(c context.Context) *exec.Cmd {
				return exec.CommandContext(c, pythonPath, "-c", "import sys\nsys.stderr.write('tar unpack failed\\n')\nsys.exit(2)\n")
			},
		)
		elapsed := time.Since(started)

		require.NoError(t, ctx.Err(), "pipeline deadlocked until context timeout")
		require.Less(t, elapsed, 2*time.Second)
		require.Error(t, consErr)
		require.Contains(t, consStderr, "tar unpack failed")
		require.Error(t, prodErr)
	})

	t.Run("consumer_exits_early_while_producer_ignores_sigpipe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		started := time.Now()
		_, consErr, _, _ := runPipedCommands(
			ctx,
			func(c context.Context) *exec.Cmd {
				return exec.CommandContext(c, pythonPath, "-c", "import sys, time\ntry:\n    sys.stdout.buffer.write(b'A' * (4 * 1024 * 1024))\n    sys.stdout.buffer.flush()\nexcept Exception:\n    pass\ntime.sleep(5)\n")
			},
			func(c context.Context) *exec.Cmd {
				return exec.CommandContext(c, pythonPath, "-c", "import sys\nsys.exit(1)\n")
			},
		)
		elapsed := time.Since(started)

		require.NoError(t, ctx.Err(), "pipeline hung instead of cancelling producer on consumer failure")
		require.Less(t, elapsed, 2*time.Second)
		require.Error(t, consErr)
	})

	t.Run("normal_pipeline_succeeds", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		outFile := filepath.Join(t.TempDir(), "copied.bin")
		prodErr, consErr, _, _ := runPipedCommands(
			ctx,
			func(c context.Context) *exec.Cmd {
				return exec.CommandContext(c, pythonPath, "-c", "import sys\nsys.stdout.buffer.write(b'hello-rootfs' * 1000)\n")
			},
			func(c context.Context) *exec.Cmd {
				return exec.CommandContext(c, pythonPath, "-c", "import sys\ndata = sys.stdin.buffer.read()\nopen(sys.argv[1], 'wb').write(data)\n", outFile)
			},
		)
		require.NoError(t, prodErr)
		require.NoError(t, consErr)
		got, err := os.ReadFile(outFile)
		require.NoError(t, err)
		require.Equal(t, strings.Repeat("hello-rootfs", 1000), string(got))
	})
}

// SECURITY.md, delegated runc: a box is handed over only when its init process
// is seen inside the delegated cgroup. A running report with no process id is
// refused, as is a process placed anywhere else.
func TestRunningContainerIsAcceptedOnlyInsideItsCgroup(t *testing.T) {
	const dir = "/sys/fs/cgroup/tether/box-1"
	at := func(got string, err error) func(int) (string, error) {
		return func(int) (string, error) { return got, err }
	}
	never := func(int) (string, error) {
		t.Fatal("a report without a process id must not be resolved")
		return "", nil
	}
	for _, pid := range []int{0, -1} {
		err := runningContainerPlacement("box-1", pid, dir, never)
		requireErrorLabelledOnce(t, err, ErrCgroupUnavailable)
		requireErrorLabelledOnce(t, err, ErrSandbox)
		require.ErrorContains(t, err, "without a process id")
	}
	require.NoError(t, runningContainerPlacement("box-1", 42, dir, at(dir, nil)))
	require.NoError(t, runningContainerPlacement("box-1", 42, dir, at(filepath.Join(dir, "init"), nil)))
	err := runningContainerPlacement("box-1", 42, dir, at(dir+"-other", nil))
	requireErrorLabelledOnce(t, err, ErrCgroupUnavailable)
	requireErrorLabelledOnce(t, err, ErrSandbox)
	err = runningContainerPlacement("box-1", 42, dir, at("/sys/fs/cgroup", nil))
	requireErrorLabelledOnce(t, err, ErrCgroupUnavailable)
	requireErrorLabelledOnce(t, err, ErrSandbox)

	// The resolver owns ErrCgroupUnavailable; runningContainerPlacement wraps its
	// error once without duplicating or fabricating the label.
	resolverErr := fmt.Errorf("read /proc/42/cgroup: %w: %w", ErrCgroupUnavailable, os.ErrNotExist)
	err = runningContainerPlacement("box-1", 42, dir, at("", resolverErr))
	require.ErrorIs(t, err, os.ErrNotExist)
	requireErrorLabelledOnce(t, err, ErrCgroupUnavailable)
	requireErrorLabelledOnce(t, err, ErrSandbox)

	plainErr := errors.New("no such process")
	err = runningContainerPlacement("box-1", 42, dir, at("", plainErr))
	require.ErrorIs(t, err, plainErr)
	require.NotErrorIs(t, err, ErrCgroupUnavailable)
}

func TestDelegatedRuncWaitForRunningCancellationAndDeadline(t *testing.T) {
	dir := t.TempDir()
	runcBin := filepath.Join(dir, "runc")
	if runtime.GOOS == "windows" {
		runcBin += ".exe"
	}
	runcSrc := `package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "state":
		if ready := os.Getenv("FAKE_RUNC_STATE_READY"); ready != "" {
			_ = os.WriteFile(ready, []byte("1"), 0o600)
		}
		if deleted := os.Getenv("FAKE_RUNC_DELETED"); deleted != "" {
			if _, err := os.Stat(deleted); err == nil {
				fmt.Fprintln(os.Stderr, "container does not exist")
				os.Exit(1)
			}
		}
		if killed := os.Getenv("FAKE_RUNC_KILLED"); killed != "" {
			if _, err := os.Stat(killed); err == nil {
				fmt.Println(` + "`" + `{"status":"stopped","pid":0}` + "`" + `)
				return
			}
		}
		if out := os.Getenv("FAKE_RUNC_STATE_JSON"); out != "" {
			fmt.Println(out)
			return
		}
		fmt.Println(` + "`" + `{"status":"created","pid":0}` + "`" + `)
	case "kill":
		if killed := os.Getenv("FAKE_RUNC_KILLED"); killed != "" {
			_ = os.WriteFile(killed, []byte("1"), 0o600)
		}
	case "delete":
		if deleted := os.Getenv("FAKE_RUNC_DELETED"); deleted != "" {
			_ = os.WriteFile(deleted, []byte("1"), 0o600)
		}
	default:
		os.Exit(1)
	}
}
`
	testbin.BuildSource(t, runcBin, runcSrc)

	newWaitInst := func(t *testing.T) (*runcInstance, string, string) {
		t.Helper()
		work := t.TempDir()
		bundleDir := filepath.Join(work, "bundle")
		cgroupDir := filepath.Join(work, "cgroup")
		require.NoError(t, os.Mkdir(bundleDir, 0o700))
		require.NoError(t, os.Mkdir(cgroupDir, 0o700))
		inR, inW, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = inR.Close(); _ = inW.Close() })
		outR, outW, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = outR.Close(); _ = outW.Close() })

		done := make(chan struct{})
		var closeOnce sync.Once
		inst := &runcInstance{
			name:        "tether-wait-test",
			runcBin:     runcBin,
			bundleDir:   bundleDir,
			cgroupDir:   cgroupDir,
			stdin:       inW,
			stdout:      outR,
			grace:       25 * time.Millisecond,
			killTimeout: 25 * time.Millisecond,
			done:        done,
			killRun: func() error {
				closeOnce.Do(func() { close(done) })
				return nil
			},
		}
		return inst, filepath.Join(bundleDir, "runc-run.log"), bundleDir
	}

	customCause := errors.New("caller aborted runc wait")
	t.Run("startup-done-modes", func(t *testing.T) {
		var (
			inst      *runcInstance
			logFile   string
			bundleDir string
		)
		runStartErrorModes(t, customCause, func(t *testing.T) func(t *testing.T) {
			t.Helper()
			inst, logFile, bundleDir = newWaitInst(t)
			readyPath := filepath.Join(t.TempDir(), "state.ready")
			killedPath := filepath.Join(t.TempDir(), "runc.killed")
			deletedPath := filepath.Join(t.TempDir(), "runc.deleted")
			t.Setenv("FAKE_RUNC_STATE_READY", readyPath)
			t.Setenv("FAKE_RUNC_KILLED", killedPath)
			t.Setenv("FAKE_RUNC_DELETED", deletedPath)
			return func(t *testing.T) {
				t.Helper()
				require.Eventually(t, func() bool {
					_, err := os.Stat(readyPath)
					return err == nil
				}, 5*time.Second, 5*time.Millisecond, "fake runc state was never polled")
			}
		}, func(ctx context.Context) error {
			return (DelegatedRunc{}).waitForRunning(ctx, inst, logFile, func(int) (string, error) {
				return inst.cgroupDir, nil
			})
		}, func(t *testing.T, _ error) {
			_, statErr := os.Stat(bundleDir)
			require.ErrorIs(t, statErr, os.ErrNotExist, "waitForRunning must close instance and remove bundleDir")
		})
	})

	t.Run("container-exited-during-startup", func(t *testing.T) {
		inst, logFile, _ := newWaitInst(t)
		require.NoError(t, os.WriteFile(logFile, []byte("init failed"), 0o600))
		inst.waitErr = errors.New("exit status 1")
		close(inst.done)
		killedPath := filepath.Join(t.TempDir(), "runc.killed")
		deletedPath := filepath.Join(t.TempDir(), "runc.deleted")
		require.NoError(t, os.WriteFile(killedPath, []byte("1"), 0o600))
		t.Setenv("FAKE_RUNC_KILLED", killedPath)
		t.Setenv("FAKE_RUNC_DELETED", deletedPath)

		err := (DelegatedRunc{}).waitForRunning(t.Context(), inst, logFile, func(int) (string, error) {
			return inst.cgroupDir, nil
		})
		requireErrorLabelledOnce(t, err, ErrSandbox)
		require.ErrorContains(t, err, "init failed")
	})

	t.Run("running-inside-cgroup-succeeds", func(t *testing.T) {
		inst, logFile, _ := newWaitInst(t)
		t.Setenv("FAKE_RUNC_STATE_JSON", `{"status":"running","pid":42}`)
		err := (DelegatedRunc{}).waitForRunning(t.Context(), inst, logFile, func(pid int) (string, error) {
			require.Equal(t, 42, pid)
			return inst.cgroupDir, nil
		})
		require.NoError(t, err)
	})
}
