package agenttether

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/unverifiedpeer"
	"github.com/stretchr/testify/require"
)

// E2. Only Python is supported now; JavaScript and unknown runtimes are rejected.
func TestCodeRuntimePythonOnly(t *testing.T) {
	require.Equal(t, []ProgramRuntime{RuntimePython}, SupportedRuntimes())
	require.NoError(t, ValidateRuntime(""))
	require.NoError(t, ValidateRuntime(RuntimePython))
	require.ErrorIs(t, ValidateRuntime("javascript"), ErrUnsupportedRuntime)
	require.ErrorIs(t, ValidateRuntime("node"), ErrUnsupportedRuntime)
	require.ErrorIs(t, ValidateRuntime("javascript"), ErrConfig)
}

// E2. Program limits must stay strictly under attempt ceilings and representable.
func TestProgramLimitsUnderAttemptCeilings(t *testing.T) {
	lim, err := (ProgramLimits{}).NormalizeAndValidate(1<<30, 128, 5*time.Minute)
	require.NoError(t, err)
	require.GreaterOrEqual(t, lim.CPUMillis, MinProgramCPUMillis)
	require.Less(t, lim.CPUMillis, AttemptMaxCPUMillis)
	require.Greater(t, lim.MemoryBytes, int64(0))
	require.Less(t, lim.MemoryBytes, int64(1<<30))
	require.GreaterOrEqual(t, lim.MaxPIDs, MinProgramMaxPIDs)
	require.Less(t, lim.MaxPIDs, 128)
	require.GreaterOrEqual(t, lim.Timeout, time.Millisecond)
	require.Less(t, lim.Timeout, 5*time.Minute)

	// Default timeout under a short lease stays strictly subordinate to lease.
	shortLim, err := (ProgramLimits{}).NormalizeAndValidate(1<<30, 128, 2*time.Second)
	require.NoError(t, err)
	require.Less(t, shortLim.Timeout, 2*time.Second)
	require.Equal(t, time.Duration(0), shortLim.Timeout%time.Millisecond)

	// No valid whole-millisecond timeout fits strictly under a 1ms lease.
	_, err = (ProgramLimits{}).NormalizeAndValidate(1<<30, 128, time.Millisecond)
	require.ErrorIs(t, err, ErrConfig)

	// Equal-to-ceiling, below-representable-minimum, sub-millisecond, or
	// over-ceiling limits must fail with ErrConfig.
	for _, bad := range []ProgramLimits{
		{CPUMillis: 1},
		{CPUMillis: 9},
		{CPUMillis: AttemptMaxCPUMillis},
		{CPUMillis: 1001},
		{MemoryBytes: 1 << 30},
		{MaxPIDs: 1},
		{MaxPIDs: MinProgramMaxPIDs - 1},
		{MaxPIDs: 128},
		{Timeout: 5 * time.Minute},
		{Timeout: 6 * time.Minute},
		{Timeout: 1500 * time.Microsecond},
		{ScratchBytes: 512 << 20},
	} {
		_, err := bad.NormalizeAndValidate(1<<30, 128, 5*time.Minute)
		require.ErrorIs(t, err, ErrConfig, "bad limits: %+v", bad)
	}

	// writeChildCgroupLimits must reject non-representable or non-subordinate CPU and PID limits
	// rather than silently clamping quotaUS up to 1000us or writing unviable pids.max.
	dir := filepath.Join(t.TempDir(), "prog-bad-cpu")
	require.NoError(t, os.Mkdir(dir, 0700))
	for _, badCPU := range []int{1, 9, AttemptMaxCPUMillis} {
		err := writeChildCgroupLimits(dir, ProgramLimits{
			CPUMillis:   badCPU,
			MemoryBytes: 128 << 20,
			MaxPIDs:     16,
			Timeout:     time.Second,
		})
		require.ErrorIs(t, err, ErrConfig, "badCPU=%d", badCPU)
	}
	for _, badPIDs := range []int{1, MinProgramMaxPIDs - 1} {
		pidDir := filepath.Join(t.TempDir(), fmt.Sprintf("prog-bad-pids-%d", badPIDs))
		require.NoError(t, os.Mkdir(pidDir, 0700))
		err := writeChildCgroupLimits(pidDir, ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 128 << 20,
			MaxPIDs:     badPIDs,
			Timeout:     time.Second,
		})
		require.ErrorIs(t, err, ErrConfig, "badPIDs=%d", badPIDs)
		_, statErr := os.Stat(filepath.Join(pidDir, "pids.max"))
		require.ErrorIs(t, statErr, os.ErrNotExist)
	}

	// Lowest accepted MaxPIDs (MinProgramMaxPIDs) succeeds validation and cgroup limit formatting.
	minLim, err := (ProgramLimits{
		CPUMillis:   MinProgramCPUMillis,
		MemoryBytes: MinProgramMemoryBytes,
		MaxPIDs:     MinProgramMaxPIDs,
		Timeout:     time.Second,
	}).NormalizeAndValidate(AttemptMemoryBytes, AttemptMaxPIDs, 5*time.Minute)
	require.NoError(t, err)
	require.Equal(t, MinProgramMaxPIDs, minLim.MaxPIDs)
	minDir := filepath.Join(t.TempDir(), "prog-min-pids")
	require.NoError(t, os.Mkdir(minDir, 0700))
	require.NoError(t, writeChildCgroupLimits(minDir, minLim))
	minPidRaw, err := os.ReadFile(filepath.Join(minDir, "pids.max"))
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("%d", MinProgramMaxPIDs), strings.TrimSpace(string(minPidRaw)))
}

// E2/E6. Child program limits must reserve supervisor and CLI memory, PID, and
// CPU headroom underneath the attempt ceilings so runaway programs cannot kill
// or starve the runner before E6 recovery.
func TestProgramLimitsReserveSupervisorAndCLIHeadroom(t *testing.T) {
	maxCPU := MaxProgramCPUMillis()
	maxMemDefaultScratch := MaxProgramMemoryBytes(AttemptMemoryBytes, DefaultScratchBytes)
	maxMemMaxScratch := MaxProgramMemoryBytes(AttemptMemoryBytes, MaxProgramScratchBytes)
	maxPIDs := MaxProgramPIDs(AttemptMaxPIDs)

	require.Equal(t, AttemptMaxCPUMillis-SupervisorCPUHeadroomMillis, maxCPU)
	require.Equal(t, AttemptMemoryBytes-SupervisorMemoryHeadroom-DefaultScratchBytes, maxMemDefaultScratch)
	require.Equal(t, AttemptMemoryBytes-SupervisorMemoryHeadroom-MaxProgramScratchBytes, maxMemMaxScratch)
	require.Equal(t, AttemptMaxPIDs-SupervisorPIDHeadroom, maxPIDs)

	// Maximum permitted limits (with both default and max scratch) are accepted.
	for _, allowed := range []ProgramLimits{
		{
			CPUMillis:    maxCPU,
			MemoryBytes:  maxMemDefaultScratch,
			MaxPIDs:      maxPIDs,
			Timeout:      5*time.Minute - time.Millisecond,
			ScratchBytes: DefaultScratchBytes,
		},
		{
			CPUMillis:    maxCPU,
			MemoryBytes:  maxMemMaxScratch,
			MaxPIDs:      maxPIDs,
			Timeout:      time.Second,
			ScratchBytes: MaxProgramScratchBytes,
		},
	} {
		got, err := allowed.NormalizeAndValidate(AttemptMemoryBytes, AttemptMaxPIDs, 5*time.Minute)
		require.NoError(t, err, "maximum permitted limits must succeed: %+v", allowed)
		require.Equal(t, allowed, got)

		dir := filepath.Join(t.TempDir(), "prog-max")
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, writeChildCgroupLimits(dir, got))
		memRaw, err := os.ReadFile(filepath.Join(dir, "memory.max"))
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("%d", got.MemoryBytes), strings.TrimSpace(string(memRaw)))
		pidRaw, err := os.ReadFile(filepath.Join(dir, "pids.max"))
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("%d", got.MaxPIDs), strings.TrimSpace(string(pidRaw)))
		cpuRaw, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("%d 100000", got.CPUMillis*100), strings.TrimSpace(string(cpuRaw)))
	}

	// One byte / PID / millicore over the reserved headroom boundary, or near-attempt
	// limits that starve the runner/CLI, must be rejected by both NormalizeAndValidate
	// and writeChildCgroupLimits.
	for _, starving := range []ProgramLimits{
		{CPUMillis: maxCPU + 1, MemoryBytes: DefaultProgramMemory, MaxPIDs: DefaultProgramMaxPIDs, Timeout: time.Second, ScratchBytes: DefaultScratchBytes},
		{CPUMillis: AttemptMaxCPUMillis - 1, MemoryBytes: DefaultProgramMemory, MaxPIDs: DefaultProgramMaxPIDs, Timeout: time.Second, ScratchBytes: DefaultScratchBytes},
		{CPUMillis: DefaultProgramCPUMillis, MemoryBytes: maxMemDefaultScratch + 1, MaxPIDs: DefaultProgramMaxPIDs, Timeout: time.Second, ScratchBytes: DefaultScratchBytes},
		{CPUMillis: DefaultProgramCPUMillis, MemoryBytes: maxMemMaxScratch + 1, MaxPIDs: DefaultProgramMaxPIDs, Timeout: time.Second, ScratchBytes: MaxProgramScratchBytes},
		{CPUMillis: DefaultProgramCPUMillis, MemoryBytes: AttemptMemoryBytes - 1, MaxPIDs: DefaultProgramMaxPIDs, Timeout: time.Second, ScratchBytes: DefaultScratchBytes},
		{CPUMillis: DefaultProgramCPUMillis, MemoryBytes: DefaultProgramMemory, MaxPIDs: maxPIDs + 1, Timeout: time.Second, ScratchBytes: DefaultScratchBytes},
		{CPUMillis: DefaultProgramCPUMillis, MemoryBytes: DefaultProgramMemory, MaxPIDs: AttemptMaxPIDs - 1, Timeout: time.Second, ScratchBytes: DefaultScratchBytes},
	} {
		_, err := starving.NormalizeAndValidate(AttemptMemoryBytes, AttemptMaxPIDs, 5*time.Minute)
		require.ErrorIs(t, err, ErrConfig, "starving limits must be rejected: %+v", starving)

		dir := filepath.Join(t.TempDir(), "prog-starving")
		require.NoError(t, os.Mkdir(dir, 0700))
		err = writeChildCgroupLimits(dir, starving)
		require.ErrorIs(t, err, ErrConfig, "writeChildCgroupLimits must reject starving limits: %+v", starving)
		_, statErr := os.Stat(filepath.Join(dir, "memory.max"))
		require.ErrorIs(t, statErr, os.ErrNotExist, "invalid limits must not partially write cgroup files")
	}

	// Attempt ceilings too small to leave supervisor headroom fail closed.
	_, err := (ProgramLimits{MemoryBytes: MinProgramMemoryBytes}).NormalizeAndValidate(SupervisorMemoryHeadroom+DefaultScratchBytes, AttemptMaxPIDs, 5*time.Minute)
	require.ErrorIs(t, err, ErrConfig)
	_, err = (ProgramLimits{MaxPIDs: MinProgramMaxPIDs}).NormalizeAndValidate(AttemptMemoryBytes, SupervisorPIDHeadroom, 5*time.Minute)
	require.ErrorIs(t, err, ErrConfig)
	_, err = (ProgramLimits{MaxPIDs: MinProgramMaxPIDs}).NormalizeAndValidate(AttemptMemoryBytes, SupervisorPIDHeadroom+MinProgramMaxPIDs-1, 5*time.Minute)
	require.ErrorIs(t, err, ErrConfig)

	// NewProgramExecutor accepts maximum permitted limits and runs Python cleanly.
	if pythonPath, lookErr := exec.LookPath("python3"); lookErr == nil {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits: ProgramLimits{
				CPUMillis:    maxCPU,
				MemoryBytes:  maxMemDefaultScratch,
				MaxPIDs:      maxPIDs,
				Timeout:      5 * time.Second,
				ScratchBytes: DefaultScratchBytes,
			},
		})
		require.NoError(t, err)
		out := execer.Run(t.Context(), "print('max-limits-ok')\n")
		require.True(t, out.OK, out.Stderr)
		require.Equal(t, "max-limits-ok\n", out.Stdout)
	}
}

// E2. Unit test for child cgroup limit-file formatting, OOM event counter parsing, and kill/cleanup.
// Real kernel cgroup confinement is verified separately by TestCreateChildCgroupFailsClosed
// and container E2E tests.
func TestChildCgroupFormattingAndOOMParsing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "prog-1")
	require.NoError(t, os.Mkdir(dir, 0700))
	limits := ProgramLimits{
		CPUMillis:   500,
		MemoryBytes: 128 << 20,
		MaxPIDs:     16,
		Timeout:     5 * time.Second,
	}
	require.NoError(t, writeChildCgroupLimits(dir, limits))

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return strings.TrimSpace(string(b))
	}
	require.Equal(t, "134217728", read("memory.max"))
	require.Equal(t, "0", read("memory.swap.max"))
	require.Equal(t, "16", read("pids.max"))
	require.Equal(t, "50000 100000", read("cpu.max"))

	cg := &ChildCgroup{dir: dir}
	// Missing memory.events -> error (never silently false).
	killed, err := cg.OOMKilled()
	require.ErrorIs(t, err, ErrCgroupUnavailable)
	require.False(t, killed)

	// Missing oom_kill field -> error.
	require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "memory.events"), []byte("low 0\nhigh 0\n"), 0600))
	killed, err = cg.OOMKilled()
	require.ErrorIs(t, err, ErrCgroupUnavailable)
	require.False(t, killed)

	// Malformed / duplicate oom_kill lines -> error.
	for _, bad := range []string{
		"oom_kill\n",
		"oom_kill nope\n",
		"oom_kill -1\n",
		"oom_kill 1 2\n",
		"oom_kill nope\noom_kill 0\n",
		"oom_kill 0\noom_kill 1\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "memory.events"), []byte(bad), 0600))
		killed, err = cg.OOMKilled()
		require.ErrorIs(t, err, ErrCgroupUnavailable, "input %q", bad)
		require.False(t, killed)
	}

	// Baseline oom_kill = 0 -> not OOM.
	require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "memory.events"), []byte("low 0\noom_kill 0\n"), 0600))
	killed, err = cg.OOMKilled()
	require.NoError(t, err)
	require.False(t, killed)

	// Rising oom_kill -> OOM detected.
	require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "memory.events"), []byte("low 0\noom_kill 1\n"), 0600))
	killed, err = cg.OOMKilled()
	require.NoError(t, err)
	require.True(t, killed)

	require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "cgroup.kill"), nil, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "cgroup.procs"), nil, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(cg.Dir(), "cgroup.events"), []byte("populated 0\nfrozen 0\n"), 0600))

	require.NoError(t, cg.Kill())
	require.Equal(t, "1", read("cgroup.kill"))

	require.NoError(t, cg.Cleanup())
	_, err = os.Stat(cg.Dir())
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestChildCgroupKillRequiresWorkingKillAndEmptyVerification(t *testing.T) {
	t.Run("missing_cgroup_kill_fails_closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "prog-no-kill")
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 0\n"), 0600))

		cg := &ChildCgroup{dir: dir, killTimeout: 40 * time.Millisecond}
		require.ErrorIs(t, cg.Kill(), ErrCgroupUnavailable)
		require.ErrorIs(t, cg.Cleanup(), ErrCgroupUnavailable)
		_, err := os.Stat(dir)
		require.NoError(t, err, "directory must not be removed when kill failed")
	})

	t.Run("surviving_pids_in_cgroup_procs_fails_closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "prog-surviving-pid")
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.kill"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte("42424\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\n"), 0600))

		cg := &ChildCgroup{dir: dir, killTimeout: 40 * time.Millisecond}
		require.ErrorIs(t, cg.Kill(), ErrSandbox)
		require.ErrorIs(t, cg.Cleanup(), ErrSandbox)
	})

	t.Run("populated_events_with_empty_procs_fails_closed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "prog-populated")
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.kill"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\n"), 0600))

		cg := &ChildCgroup{dir: dir, killTimeout: 40 * time.Millisecond}
		require.ErrorIs(t, cg.Kill(), ErrSandbox)
	})
}

func TestProgramExecutorPropagatesCgroupKillAndCleanupFailure(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	scratchDir := filepath.Join(t.TempDir(), "scratch")
	require.NoError(t, os.MkdirAll(scratchDir, 0700))

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: scratchDir,
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 128 << 20,
			MaxPIDs:     16,
			Timeout:     5 * time.Second,
		},
	})
	require.NoError(t, err)
	execer.spec.RequireChildCgroup = true

	fakeCGDir := filepath.Join(t.TempDir(), "prog-stuck")
	require.NoError(t, os.Mkdir(fakeCGDir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "cgroup.kill"), nil, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "cgroup.procs"), []byte("99999\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "cgroup.events"), []byte("populated 1\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(fakeCGDir, "memory.events"), []byte("oom_kill 0\n"), 0600))

	execer.attachAtClone = attachFakeCgroup
	execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
		return &ChildCgroup{
			dir:         fakeCGDir,
			killTimeout: 40 * time.Millisecond,
			verifyPID:   func(string, int) error { return nil },
		}, nil
	}

	out := execer.Run(t.Context(), "print('done')\n")
	require.False(t, out.OK)
	require.True(t, out.ConfinementFailed)
	require.ErrorIs(t, out.Err, ErrSandbox)
}

func TestProgramExitRevokesBridgeBeforeInheritedPipeCloses(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	scratchDir := filepath.Join(t.TempDir(), "scratch")
	require.NoError(t, os.MkdirAll(scratchDir, 0700))

	var postExitCalls atomic.Int32
	bridge, err := NewProgramToolBridgeWithContext("/tmp", func(_ context.Context, name string, _ json.RawMessage) (string, error) {
		if name == "after_exit" {
			postExitCalls.Add(1)
		}
		return "ok", nil
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)
	defer bridge.Close()

	var exitCallbackAt atomic.Int64
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     pythonPath,
		ScratchDir:     scratchDir,
		ToolSocketPath: bridge.SocketPath(),
		PythonLibDir:   bridge.LibDir(),
		OnProcessExit: func() {
			exitCallbackAt.Store(time.Now().UnixNano())
			bridge.Shutdown()
		},
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     4 * time.Second,
		},
	})
	require.NoError(t, err)

	// Spawn a detached child that inherits stdout/stderr, waits briefly after
	// parent exit, then attempts to invoke a host tool through the bridge while
	// holding stdout open. Interpreter exit must be detected independently of
	// the inherited pipe and must revoke the bridge immediately.
	code := `import subprocess, sys
child = """
import os, time, tether_tools
os.setsid()
time.sleep(0.25)
try:
    tether_tools.call("after_exit", {})
except Exception:
    pass
time.sleep(2.0)
"""
subprocess.Popen([sys.executable, "-c", child])
print("PARENT_DONE", flush=True)
`
	start := time.Now()
	out := execer.Run(t.Context(), code)
	elapsed := time.Since(start)

	require.True(t, out.OK, "expected parent exit 0; got kind=%s msg=%s stderr=%s", out.FailureKind, out.Message, out.Stderr)
	require.Contains(t, out.Stdout, "PARENT_DONE")
	require.NotZero(t, exitCallbackAt.Load(), "OnProcessExit must run immediately upon interpreter exit")
	require.Less(t, elapsed, 2*time.Second, "Run must not wait for inherited pipe held by detached descendant")
	// Wait past the child's 0.25s sleep to ensure the bridge was truly revoked.
	time.Sleep(350 * time.Millisecond)
	require.Equal(t, int32(0), postExitCalls.Load(), "descendant must not invoke host tools after interpreter exit")
}

// E4. Interpreter exit notification must cancel the bridge and signal
// local_exit immediately without waiting for recursive bridge-directory
// cleanup (for example when a program created nested files under sockDir).
func TestProgramExitNotificationDoesNotWaitForBridgeDirectoryCleanup(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	scratchDir := filepath.Join(t.TempDir(), "scratch")
	require.NoError(t, os.MkdirAll(scratchDir, 0700))

	entered := make(chan struct{})
	handlerCanceled := make(chan struct{})
	bridge, err := NewProgramToolBridgeWithContext("/tmp", func(ctx context.Context, _ string, _ json.RawMessage) (string, error) {
		close(entered)
		<-ctx.Done()
		close(handlerCanceled)
		return "", ctx.Err()
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)

	allowCleanup := make(chan struct{})
	var cleanupCalls atomic.Int32
	bridge.removeAll = func(dir string) error {
		cleanupCalls.Add(1)
		<-allowCleanup
		return os.RemoveAll(dir)
	}
	defer func() {
		select {
		case <-allowCleanup:
		default:
			close(allowCleanup)
		}
		_ = bridge.Close()
	}()

	localExited := make(chan int, 1)
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     pythonPath,
		ScratchDir:     scratchDir,
		ToolSocketPath: bridge.SocketPath(),
		PythonLibDir:   bridge.LibDir(),
		OnProcessExit: func() {
			bridge.Shutdown()
			select {
			case localExited <- 1:
			default:
			}
		},
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     4 * time.Second,
		},
	})
	require.NoError(t, err)

	// Populate nested directories inside the bridge dir, start an in-flight
	// host tool call, and exit abruptly so OnProcessExit must cancel and notify
	// immediately without waiting for os.RemoveAll.
	code := `import os, threading, tether_tools
sock_dir = os.path.dirname(os.environ["TETHER_TOOL_SOCKET"])
nested = os.path.join(sock_dir, "junk", "a", "b")
os.makedirs(nested, exist_ok=True)
with open(os.path.join(nested, "file.txt"), "w") as f:
    f.write("junk")
threading.Timer(0.1, os._exit, [0]).start()
tether_tools.call("slow_tool", {})
`
	runDone := make(chan ProgramOutcome, 1)
	go func() {
		runDone <- execer.Run(t.Context(), code)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight bridge handler did not start")
	}

	// Both exit notification and handler cancellation must fire immediately
	// while cleanup is still blocked and has never even been invoked.
	select {
	case exitID := <-localExited:
		require.Equal(t, 1, exitID)
	case <-time.After(1 * time.Second):
		t.Fatal("exit notification delayed before bridge cleanup")
	}
	select {
	case <-handlerCanceled:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("in-flight bridge handler was not canceled immediately on exit")
	}
	require.Zero(t, cleanupCalls.Load(), "OnProcessExit must not run recursive bridge directory cleanup")

	out := <-runDone
	require.True(t, out.OK, "expected clean exit 0; got %+v", out)

	// Deferred bridge.Close() now removes sockDir including the nested files.
	close(allowCleanup)
	require.NoError(t, bridge.Close())
	require.Equal(t, int32(1), cleanupCalls.Load())
	_, statErr := os.Stat(filepath.Dir(bridge.SocketPath()))
	require.True(t, os.IsNotExist(statErr), "bridge.Close() must remove sockDir and nested files")
}

// E2. Docker launch flags mount a separate /scratch tmpfs in code mode
// (noexec for scratch-only, exec only when ExecPython is enabled) while keeping
// /tmp noexec and --network=none, and leaving default attempt mode unchanged.
func TestDockerLaunchFlagsCodeMode(t *testing.T) {
	sExec := Isolation{
		Runtime:  runcForTest,
		Image:    "image",
		Deadline: time.UnixMilli(5000),
		Lease:    time.Second,
		CodeMode: &IsolationCodeMode{ScratchBytes: 64 << 20, ExecPython: true},
	}
	cmd := workerCommand(t.Context(), sExec, "fixture", "policy")
	args := cmd.Args
	require.Contains(t, args, "--network=none")
	require.Contains(t, args, "--read-only")
	require.Contains(t, args, "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777")
	require.Contains(t, args, "/scratch:rw,nosuid,nodev,exec,size=67108864,mode=1777")

	sScratchOnly := Isolation{
		Runtime:  runcForTest,
		Image:    "image",
		Deadline: time.UnixMilli(5000),
		Lease:    time.Second,
		CodeMode: &IsolationCodeMode{ScratchBytes: 64 << 20, ExecPython: false},
	}
	cmdScratch := workerCommand(t.Context(), sScratchOnly, "fixture", "policy")
	require.Contains(t, cmdScratch.Args, "/scratch:rw,nosuid,nodev,noexec,size=67108864,mode=1777")
}

// E2. A real Python runaway program is killed on timeout without killing the attempt,
// and scratch is separate from /tmp and destroyed when the executor closes.
func TestPythonRunawayKilledWithoutKillingAttempt(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	scratchDir := filepath.Join(t.TempDir(), "scratch")
	require.NoError(t, os.MkdirAll(scratchDir, 0700))

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: scratchDir,
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     300 * time.Millisecond,
		},
	})
	require.NoError(t, err)

	// 1. Runaway infinite loop is killed cleanly and reports timeout.
	outcome := execer.Run(t.Context(), "import time\nwhile True:\n    time.sleep(0.05)\n")
	require.False(t, outcome.OK)
	require.Equal(t, "timeout", outcome.FailureKind)

	// 2. Subsequent program in the same executor succeeds and writes to scratch.
	outcome2 := execer.Run(t.Context(), "import os\nopen('ok.txt', 'w').write('alive')\nprint(os.getcwd())\n")
	require.True(t, outcome2.OK, outcome2.Stderr)
	require.Contains(t, outcome2.Stdout, "scratch")
	data, err := os.ReadFile(filepath.Join(scratchDir, "ok.txt"))
	require.NoError(t, err)
	require.Equal(t, "alive", string(data))

	// 3. Destroy wipes scratch completely.
	require.NoError(t, execer.Destroy())
	_, err = os.Stat(scratchDir)
	require.ErrorIs(t, err, os.ErrNotExist)
}

// E2. End-to-end attempt: a runaway Python program is killed and reported as an error
// without killing the attempt, allowing the model to finish on the next turn.
func TestRunawayProgramDoesNotKillAttempt(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	in := Input{
		Instructions: "Run python.",
		Parts:        []string{"Compute"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     3,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python code.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
		},
	}
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     250 * time.Millisecond,
		},
	}
	var firstResultText string
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		if len(c.History) == 0 {
			return Answer{Call: &Call{
				ID:        "prog_1",
				Name:      LocalToolExecPython,
				Arguments: json.RawMessage(`{"code":"while True: pass"}`),
			}}, CallbackError{}
		}
		firstResultText = c.History[0].Result.Text
		return Answer{Text: "recovered"}, CallbackError{}
	}
	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
	send(t, conn, inferFrame)
	var r1 Response
	require.NoError(t, dec.Decode(&r1))

	send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"while True: pass"}}`)
	var r2 Response
	require.NoError(t, dec.Decode(&r2))
	require.True(t, r2.Local)

	var spec LocalExecSpec
	require.NoError(t, StrictDecode(r2.Body, &spec))
	require.NotNil(t, spec.Limits)

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: t.TempDir(),
		Limits:     spec.Limits.ToProgramLimits(),
	})
	require.NoError(t, err)
	defer execer.Destroy()

	out := execer.Run(t.Context(), "while True: pass")
	require.Equal(t, "timeout", out.FailureKind)

	auditBody, err := json.Marshal(LocalAuditPayload{
		Status:      "error",
		FailureKind: out.FailureKind,
		Error:       out.Message,
		DurationMS:  out.DurationMS,
	})
	require.NoError(t, err)
	auditFrame, err := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolExecPython, Body: auditBody})
	require.NoError(t, err)
	send(t, conn, string(auditFrame))

	var r3 Response
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "reply", r3.Kind)

	send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
	var r4 Response
	require.NoError(t, dec.Decode(&r4))
	require.True(t, r4.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "recovered", res.result.Text)
	require.Contains(t, firstResultText, "timeout")
}

// E2. Docker CLI provides no writable cgroup v2 delegation, so exec_python must fail closed.
func TestDockerStartFailsClosedForExecPythonWithoutCgroupDelegation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("d", 64)
	iso := Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    2 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(5 * time.Second),
		CodeMode: &IsolationCodeMode{ScratchBytes: 64 << 20, ExecPython: true},
	}
	// The zero Docker starter refuses runc (runsc is the production default).
	_, err := (Docker{}).Start(t.Context(), iso)
	require.ErrorIs(t, err, ErrRuntimePinned)
	// With the explicit runc opt-out, exec_python still fails closed.
	_, err = (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), iso)
	require.ErrorIs(t, err, ErrSandbox)
	require.ErrorIs(t, err, ErrCgroupUnavailable)
}

// E2. CreateChildCgroup must fail closed on non-cgroupfs directories, missing controllers,
// read-only subtree_control, and nil AddPID.
func TestCreateChildCgroupFailsClosed(t *testing.T) {
	limits := ProgramLimits{
		CPUMillis:   500,
		MemoryBytes: 128 << 20,
		MaxPIDs:     16,
		Timeout:     5 * time.Second,
	}
	// Plain temp directory is not a verified writable Linux cgroup v2 filesystem.
	_, err := CreateChildCgroup(t.TempDir(), "prog-1", limits)
	require.ErrorIs(t, err, ErrCgroupUnavailable)

	// Nil receiver AddPID must never succeed silently.
	var nilCG *ChildCgroup
	require.Error(t, nilCG.AddPID(12345))

	// Missing required controllers in cgroup.controllers must fail closed.
	badRoot := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(badRoot, "cgroup.controllers"), []byte("memory\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(badRoot, "cgroup.subtree_control"), []byte("memory\n"), 0600))
	_, err = createChildCgroup(badRoot, "prog-bad", limits, func(string) error { return nil })
	require.ErrorIs(t, err, ErrCgroupUnavailable)
}

// E2. ProgramExecutor must fail closed and never execute Python when child cgroup
// confinement is required or configured and unavailable or attachment fails.
func TestProgramExecutorFailsClosedWithoutVerifiedCgroup(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	// RequireChildCgroup without CgroupRoot fails at construction.
	_, err = NewProgramExecutor(ProgramSpec{
		Runtime:            RuntimePython,
		PythonPath:         pythonPath,
		ScratchDir:         t.TempDir(),
		RequireChildCgroup: true,
	})
	require.ErrorIs(t, err, ErrCgroupUnavailable)

	// Configured CgroupRoot pointing to a non-cgroupfs directory fails closed.
	_, err = NewProgramExecutor(ProgramSpec{
		Runtime:            RuntimePython,
		PythonPath:         pythonPath,
		ScratchDir:         t.TempDir(),
		CgroupRoot:         t.TempDir(),
		RequireChildCgroup: true,
	})
	require.ErrorIs(t, err, ErrCgroupUnavailable)

	// If child cgroup creation fails at Run time, Python must NEVER execute.
	scratchDir := t.TempDir()
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: scratchDir,
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     time.Second,
		},
	})
	require.NoError(t, err)
	execer.spec.RequireChildCgroup = true
	execer.spec.CgroupRoot = t.TempDir()

	marker := filepath.Join(scratchDir, "must_not_exist.txt")
	out := execer.Run(t.Context(), "open('must_not_exist.txt', 'w').write('ran')\n")
	require.False(t, out.OK)
	require.True(t, out.ConfinementFailed)
	_, statErr := os.Stat(marker)
	require.ErrorIs(t, statErr, os.ErrNotExist, "Python executed despite failed child cgroup creation")

	// If cgroup attachment (AddPID/verifyPID) fails, child is killed and ConfinementFailed is reported.
	fakeCGDir := filepath.Join(t.TempDir(), "prog-attach-fail")
	require.NoError(t, os.Mkdir(fakeCGDir, 0700))
	execer.attachAtClone = attachFakeCgroup
	execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
		return &ChildCgroup{
			dir: fakeCGDir,
			verifyPID: func(string, int) error {
				return ErrCgroupUnavailable
			},
		}, nil
	}
	outAttach := execer.Run(t.Context(), "import time\ntime.sleep(5)\n")
	require.False(t, outAttach.OK)
	require.True(t, outAttach.ConfinementFailed)
	require.ErrorIs(t, outAttach.Err, ErrCgroupUnavailable)
}

// SECURITY.md, "Fail-closed code-mode confinement": code mode never runs under
// the gVisor default, which has no Landlock to confine a program or to keep the
// CLI out of the scratch directory. Each local tool is refused, not only
// exec_python.
func TestRunscRejectsEveryCodeModeTool(t *testing.T) {
	for _, tool := range []string{LocalToolExecPython, LocalToolReadScratch, LocalToolWriteScratch, LocalToolListScratch, LocalToolDeleteScratch} {
		t.Run(tool, func(t *testing.T) { requireRunscRefusesLocalTool(t, tool) })
	}
}

func requireRunscRefusesLocalTool(t *testing.T, tool string) {
	t.Helper()
	digest := "sha256:" + strings.Repeat("e", 64)
	cfg := Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second}
	prof, err := BuiltinForArch("claude-code", runscForTest, "claude-sonnet-4-6", "arm64", cfg)
	require.NoError(t, err)
	prof.Starter = syntheticStarter{make(chan net.Conn, 1)}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	in := sample()
	in.Model = "claude-sonnet-4-6"
	_, err = (Host{
		Profile:   prof,
		CodeMode:  &CodeMode{LocalTools: []string{tool}},
		Model:     finalModel,
		Tool:      noTool,
		Authority: &grant{},
	}).Run(ctx, in)
	require.ErrorIs(t, err, ErrSandbox)
	require.ErrorIs(t, err, ErrProgramConfinement)
}

// E2. Dedicated /scratch mount verification must reject symlinks, shared devices with
// / or /tmp, non-tmpfs, read-only, missing nosuid/nodev, and noexec when exec is required.
func TestScratchMountValidation(t *testing.T) {
	valid := scratchMountInfo{
		isDir:   true,
		dev:     42,
		rootDev: 1,
		tmpDev:  2,
		isTmpfs: true,
		noSuid:  true,
		noDev:   true,
	}
	require.NoError(t, validateScratchMountInfo(valid, true))
	require.NoError(t, validateScratchMountInfo(valid, false))

	noExec := valid
	noExec.noExec = true
	require.NoError(t, validateScratchMountInfo(noExec, false))
	require.ErrorIs(t, validateScratchMountInfo(noExec, true), ErrSandbox)

	for name, bad := range map[string]scratchMountInfo{
		"not_dir":       {isDir: false, dev: 42, rootDev: 1, tmpDev: 2, isTmpfs: true, noSuid: true, noDev: true},
		"symlink":       {isDir: true, isSymlink: true, dev: 42, rootDev: 1, tmpDev: 2, isTmpfs: true, noSuid: true, noDev: true},
		"same_as_root":  {isDir: true, dev: 1, rootDev: 1, tmpDev: 2, isTmpfs: true, noSuid: true, noDev: true},
		"same_as_tmp":   {isDir: true, dev: 2, rootDev: 1, tmpDev: 2, isTmpfs: true, noSuid: true, noDev: true},
		"not_tmpfs":     {isDir: true, dev: 42, rootDev: 1, tmpDev: 2, isTmpfs: false, noSuid: true, noDev: true},
		"read_only":     {isDir: true, dev: 42, rootDev: 1, tmpDev: 2, isTmpfs: true, readOnly: true, noSuid: true, noDev: true},
		"missing_suid":  {isDir: true, dev: 42, rootDev: 1, tmpDev: 2, isTmpfs: true, noSuid: false, noDev: true},
		"missing_nodev": {isDir: true, dev: 42, rootDev: 1, tmpDev: 2, isTmpfs: true, noSuid: true, noDev: false},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, validateScratchMountInfo(bad, false), ErrSandbox)
		})
	}
}

// E3. NewProgramToolBridgeAt must not silently fall back to /tmp when baseDir is empty.
func TestNewProgramToolBridgeAtRejectsEmptyBaseDir(t *testing.T) {
	_, err := NewProgramToolBridgeAt("", func(string, json.RawMessage) (string, error) { return "", nil }, unverifiedpeer.AnyPeer{})
	require.ErrorIs(t, err, ErrConfig)
}

// E2. ProgramExecutor must create unpredictable scripts exclusively inside scratch root,
// immune to pre-planted symlinks at predictable names like .tether_prog_1.py.
func TestProgramExecutorUsesExclusiveUnpredictableScript(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	scratchDir := t.TempDir()
	outsideTarget := filepath.Join(t.TempDir(), "clobbered.py")
	// Plant a dangling symlink at the old predictable script path.
	require.NoError(t, os.Symlink(outsideTarget, filepath.Join(scratchDir, ".tether_prog_1.py")))

	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: scratchDir,
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     2 * time.Second,
		},
	})
	require.NoError(t, err)

	out := execer.Run(t.Context(), "print('isolated')\n")
	require.True(t, out.OK, out.Message)
	require.Equal(t, "isolated\n", out.Stdout)

	_, statErr := os.Stat(outsideTarget)
	require.ErrorIs(t, statErr, os.ErrNotExist, "script write followed pre-planted symlink outside scratch")
}

// E2/E6. Multi-failure same-attempt recovery with real Python execution:
// timeout followed by non-zero exit followed by a successful retry inside one attempt.
func TestSameAttemptMultiFailureRecovery(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	in := Input{
		Instructions: "Run python and recover from multiple failures.",
		Parts:        []string{"Retry until success"},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     5,
		Tools: []Definition{
			{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}`)},
		},
	}
	var audits []LocalToolAudit
	cm := &CodeMode{
		LocalTools: []string{LocalToolExecPython},
		Runtime:    RuntimePython,
		Limits: ProgramLimits{
			CPUMillis:   500,
			MemoryBytes: 256 << 20,
			MaxPIDs:     32,
			Timeout:     200 * time.Millisecond,
		},
		OnAudit: func(a LocalToolAudit) { audits = append(audits, a) },
	}
	codes := []string{
		"import time\nwhile True:\n    time.sleep(0.05)\n",
		"import sys\nprint('boom', file=sys.stderr)\nsys.exit(3)\n",
		"print('recovered-3')\n",
	}
	var turn0Res, turn1Res, turn2Res ToolResult
	model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
		switch len(c.History) {
		case 0:
			args, _ := json.Marshal(map[string]string{"code": codes[0]})
			return Answer{Call: &Call{ID: "m1", Name: LocalToolExecPython, Arguments: args}}, CallbackError{}
		case 1:
			turn0Res = c.History[0].Result
			args, _ := json.Marshal(map[string]string{"code": codes[1]})
			return Answer{Call: &Call{ID: "m2", Name: LocalToolExecPython, Arguments: args}}, CallbackError{}
		case 2:
			turn1Res = c.History[1].Result
			args, _ := json.Marshal(map[string]string{"code": codes[2]})
			return Answer{Call: &Call{ID: "m3", Name: LocalToolExecPython, Arguments: args}}, CallbackError{}
		default:
			turn2Res = c.History[2].Result
			return Answer{Text: "all-recovered"}, CallbackError{}
		}
	}

	conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
	scratchDir := t.TempDir()
	nextID := 1
	for i, code := range codes {
		inf, _ := json.Marshal(Event{Kind: "infer", ID: nextID, Route: "inference", Query: "none", Body: json.RawMessage(`{"valid":true}`)})
		nextID++
		send(t, conn, string(inf))
		var ri Response
		require.NoError(t, dec.Decode(&ri))

		args, _ := json.Marshal(map[string]string{"code": code})
		tf, _ := json.Marshal(Event{Kind: "tool", ID: nextID, Name: LocalToolExecPython, Body: args})
		nextID++
		send(t, conn, string(tf))
		var rt Response
		require.NoError(t, dec.Decode(&rt))
		require.True(t, rt.Local)

		var spec LocalExecSpec
		require.NoError(t, StrictDecode(rt.Body, &spec))
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits:     spec.Limits.ToProgramLimits(),
		})
		require.NoError(t, err)
		out := execer.Run(t.Context(), code)
		status := "ok"
		if !out.OK {
			status = "error"
		}
		ab, _ := json.Marshal(LocalAuditPayload{
			Status:      status,
			FailureKind: out.FailureKind,
			ExitCode:    out.ExitCode,
			Signal:      out.Signal,
			Output:      out.Stdout + out.Stderr,
			Error:       out.Message,
			DurationMS:  out.DurationMS,
		})
		af, _ := json.Marshal(Event{Kind: "local_audit", ID: nextID, Name: LocalToolExecPython, Body: ab})
		nextID++
		send(t, conn, string(af))
		var ra Response
		require.NoError(t, dec.Decode(&ra))
		require.Equal(t, i < 2, ra.IsError)
	}

	infFinal, _ := json.Marshal(Event{Kind: "infer", ID: nextID, Route: "inference", Query: "none", Body: json.RawMessage(`{"valid":true}`)})
	send(t, conn, string(infFinal))
	var rf Response
	require.NoError(t, dec.Decode(&rf))
	require.True(t, rf.Final)
	send(t, conn, exitFrame)

	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, "all-recovered", res.result.Text)
	pe0, ok := ParseProgramToolError(turn0Res)
	require.True(t, ok)
	require.Equal(t, ProgramFailureTimeout, pe0.Reason)
	pe1, ok := ParseProgramToolError(turn1Res)
	require.True(t, ok)
	require.Equal(t, ProgramFailureExit, pe1.Reason)
	require.NotNil(t, pe1.ExitCode)
	require.Equal(t, 3, *pe1.ExitCode)
	require.False(t, turn2Res.IsError)
	require.Equal(t, "recovered-3\n", turn2Res.Text)
	require.Len(t, audits, 3)
	require.Equal(t, string(ProgramFailureTimeout), audits[0].FailureKind)
	require.Equal(t, string(ProgramFailureExit), audits[1].FailureKind)
	require.Equal(t, "ok", audits[2].Status)
}

// E2. Confinement and interpreter startup failures must propagate through a
// dedicated startup-error channel as ErrSandbox rather than ordinary Python
// exit errors, while a real Python sys.exit(126) remains a normal exit_error.
func TestProgramExecutorPropagatesStartupAndConfinementErrorsAsErrSandbox(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	t.Run("startup_error_channel_propagates_ErrSandbox", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 2 * time.Second},
			CommandBuilder: func(ctx context.Context, _ string, _ []string) *exec.Cmd {
				// Simulate agent-tether-runner prog failing confinement and writing to the startup-error fd.
				script := "import os, sys\nfd = int(os.environ['" + StartupErrorFDEnv + "'])\nos.write(fd, b'program Landlock failed: invalid argument')\nos.close(fd)\nsys.exit(126)\n"
				return exec.CommandContext(ctx, pythonPath, "-c", script)
			},
		})
		require.NoError(t, err)

		out := execer.Run(t.Context(), "print('unreachable')\n")
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed)
		require.ErrorIs(t, out.Err, ErrSandbox)
		require.Contains(t, out.Message, "program Landlock failed")
	})

	t.Run("python_exit_126_without_startup_error_is_normal_exit_error", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 2 * time.Second},
			CommandBuilder: func(ctx context.Context, py string, pyArgs []string) *exec.Cmd {
				// Simulate successful exec where CLOEXEC closes the startup-error fd with zero bytes written.
				wrapper := "import os, sys\nfd = int(os.environ.pop('" + StartupErrorFDEnv + "'))\nos.close(fd)\nos.execv(sys.argv[1], sys.argv[1:])\n"
				args := append([]string{"-c", wrapper, py}, pyArgs...)
				return exec.CommandContext(ctx, py, args...)
			},
		})
		require.NoError(t, err)

		out := execer.Run(t.Context(), "import sys\nsys.exit(126)\n")
		require.False(t, out.OK)
		require.False(t, out.ConfinementFailed)
		require.NoError(t, out.Err)
		require.Equal(t, string(ProgramFailureExit), out.FailureKind)
		require.NotNil(t, out.ExitCode)
		require.Equal(t, 126, *out.ExitCode)
	})

	t.Run("command_builder_wrapper_env_preserved_without_spoofing_startup_fds", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: MinProgramMaxPIDs, Timeout: 2 * time.Second},
			CommandBuilder: func(ctx context.Context, py string, pyArgs []string) *exec.Cmd {
				wrapper := fmt.Sprintf(`
import os, sys
assert os.environ.get('GOMAXPROCS') == '1', os.environ.get('GOMAXPROCS')
assert os.environ.get('GODEBUG') == 'updatemaxprocs=0', os.environ.get('GODEBUG')
fd = int(os.environ.pop(%q))
assert fd == 3, fd
os.close(fd)
os.environ.pop('GOMAXPROCS', None)
os.environ.pop('GODEBUG', None)
os.execv(sys.argv[1], sys.argv[1:])
`, StartupErrorFDEnv)
				args := append([]string{"-c", wrapper, py}, pyArgs...)
				cmd := exec.CommandContext(ctx, py, args...)
				cmd.Env = []string{
					"GOMAXPROCS=1",
					"GODEBUG=updatemaxprocs=0",
					StartupErrorFDEnv + "=99",
					StartSyncFDEnv + "=98",
				}
				return cmd
			},
		})
		require.NoError(t, err)

		out := execer.Run(t.Context(), "import os\nassert 'GOMAXPROCS' not in os.environ\nassert 'GODEBUG' not in os.environ\nprint('wrapper-env-ok')\n")
		require.True(t, out.OK, "got: %+v", out)
		require.Equal(t, "wrapper-env-ok\n", out.Stdout)
	})

	t.Run("missing_interpreter_start_failure_propagates_ErrSandbox", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: filepath.Join(t.TempDir(), "missing-python3"),
			ScratchDir: t.TempDir(),
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 2 * time.Second},
		})
		require.NoError(t, err)

		out := execer.Run(t.Context(), "print('hi')\n")
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed)
		require.ErrorIs(t, out.Err, ErrSandbox)
	})
}

// E2. A runner-reported sandbox failure during active local execution must
// surface as ErrSandbox on the host, while unsolicited sandbox failures in
// waiting remain ErrFrame.
func TestHostPropagatesSandboxFailureDuringLocalExecution(t *testing.T) {
	t.Run("during_local_pending", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Compute"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     2,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		cm := &CodeMode{LocalTools: []string{LocalToolExecPython}, Runtime: RuntimePython}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"print(1)"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"exec_python","body":{"code":"print(1)"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.True(t, r2.Local)

		send(t, conn, `{"kind":"failure","reason":"sandbox"}`)
		res := <-done
		require.ErrorIs(t, res.err, ErrSandbox)
	})

	t.Run("rejected_in_waiting", func(t *testing.T) {
		in := Input{
			Instructions: "Run python.",
			Parts:        []string{"Compute"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     2,
			Tools: []Definition{
				{Name: LocalToolExecPython, Description: "Run Python.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		cm := &CodeMode{LocalTools: []string{LocalToolExecPython}, Runtime: RuntimePython}
		model := func(_ context.Context, _ Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "c1", Name: LocalToolExecPython, Arguments: json.RawMessage(`{"code":"print(1)"}`)}}, CallbackError{}
		}
		conn, dec, done := codeSession(t, in, []string{LocalToolExecPython}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		// Host is in waiting (no local execution active): sandbox failure is a frame error.
		send(t, conn, `{"kind":"failure","reason":"sandbox"}`)
		res := <-done
		require.ErrorIs(t, res.err, ErrFrame)
	})
}

// E5. Run and RunWithStreams with either nil stream sink must bound in-memory
// capture outside the child cgroup and immediately terminate runaway programs.
func TestProgramExecutorBoundedCaptureAllEntryPoints(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	newExecer := func(t *testing.T) *ProgramExecutor {
		t.Helper()
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     4 * time.Second,
			},
		})
		require.NoError(t, err)
		return execer
	}

	floodCode := func(stream string) string {
		return "import sys, time\n" +
			"chunk = 'Z' * (64 * 1024)\n" +
			"try:\n" +
			"    for _ in range(64):\n" +
			"        sys." + stream + ".write(chunk)\n" +
			"        sys." + stream + ".flush()\n" +
			"except Exception:\n" +
			"    pass\n" +
			"time.sleep(3.5)\n"
	}

	t.Run("Run_bounds_stdout_and_cancels", func(t *testing.T) {
		execer := newExecer(t)
		started := time.Now()
		out := execer.Run(t.Context(), floodCode("stdout"))
		elapsed := time.Since(started)

		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind)
		require.LessOrEqual(t, len(out.Stdout)+len(out.Stderr), DefaultMaxAuditMemoryBytes)
		require.Less(t, elapsed, 2*time.Second)
	})

	t.Run("RunWithStreams_nil_stderr_sink_bounded", func(t *testing.T) {
		execer := newExecer(t)
		stdoutW := NewOutputChunkWriter("stdout", DefaultOutputChunkBytes, DefaultMaxAuditOutput, func(_, _, _ string) error { return nil })
		started := time.Now()
		out := execer.RunWithStreams(t.Context(), floodCode("stderr"), stdoutW, nil)
		elapsed := time.Since(started)

		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind)
		require.LessOrEqual(t, len(out.Stderr), DefaultMaxAuditMemoryBytes)
		require.Less(t, elapsed, 2*time.Second)
	})

	t.Run("RunWithStreams_nil_stdout_sink_bounded", func(t *testing.T) {
		execer := newExecer(t)
		stderrW := NewOutputChunkWriter("stderr", DefaultOutputChunkBytes, DefaultMaxAuditOutput, func(_, _, _ string) error { return nil })
		started := time.Now()
		out := execer.RunWithStreams(t.Context(), floodCode("stdout"), nil, stderrW)
		elapsed := time.Since(started)

		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind)
		require.LessOrEqual(t, len(out.Stdout), DefaultMaxAuditMemoryBytes)
		require.Less(t, elapsed, 2*time.Second)
	})

	t.Run("Run_bounds_combined_stdout_and_stderr_under_custom_cap", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:        RuntimePython,
			PythonPath:     pythonPath,
			ScratchDir:     t.TempDir(),
			MaxOutputBytes: 16 << 10,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     4 * time.Second,
			},
		})
		require.NoError(t, err)

		code := `import sys, time
try:
    sys.stdout.write("A" * (12 * 1024))
    sys.stdout.flush()
    sys.stderr.write("B" * (12 * 1024))
    sys.stderr.flush()
except Exception:
    pass
time.sleep(3.5)
`
		started := time.Now()
		out := execer.Run(t.Context(), code)
		elapsed := time.Since(started)

		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureLimit), out.FailureKind)
		require.LessOrEqual(t, len(out.Stdout)+len(out.Stderr), 16<<10)
		require.Less(t, elapsed, 2*time.Second)
	})

	t.Run("MaxOutputBytes_validation_enforces_bounds", func(t *testing.T) {
		for _, bad := range []int{-1, MaxAllowedAuditMemory + 1} {
			_, err := NewProgramExecutor(ProgramSpec{
				Runtime:        RuntimePython,
				PythonPath:     pythonPath,
				ScratchDir:     t.TempDir(),
				MaxOutputBytes: bad,
			})
			require.ErrorIs(t, err, ErrConfig, "bad=%d", bad)
		}
	})
}

// E2. Both starters must propagate the exact validated scratch byte capacity
// without rounding down to whole MiB or silently clamping out-of-range values.
func TestScratchCapacityPropagatedExactlyWithoutRounding(t *testing.T) {
	const exactBytes = int64((1 << 20) + (512 << 10)) // 1.5 MiB = 1572864 bytes
	digest := "sha256:" + strings.Repeat("d", 64)
	iso := Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    10 * time.Second,
		Grace:    2 * time.Second,
		Deadline: time.Now().Add(30 * time.Second),
		CodeMode: &IsolationCodeMode{ScratchBytes: exactBytes, ExecPython: false},
	}

	t.Run("docker_uses_exact_bytes", func(t *testing.T) {
		cmd := workerCommand(t.Context(), iso, "fixture", "policy")
		require.Contains(t, cmd.Args, "/scratch:rw,nosuid,nodev,noexec,size=1572864,mode=1777")
	})

	t.Run("runc_uses_exact_bytes", func(t *testing.T) {
		raw, err := buildDelegatedOCISpec(iso, "tether-exact", "/agent-tether", "arm64")
		require.NoError(t, err)
		var spec ociSpec
		require.NoError(t, json.Unmarshal(raw, &spec))
		var scratchOpts []string
		for _, m := range spec.Mounts {
			if m.Destination == "/scratch" {
				scratchOpts = m.Options
			}
		}
		require.Contains(t, scratchOpts, "size=1572864")
	})

	t.Run("starters_reject_invalid_scratch_bytes", func(t *testing.T) {
		for _, bad := range []int64{-1, 512, (1 << 20) - 1, MaxProgramScratchBytes + 1} {
			badIso := iso
			badIso.CodeMode = &IsolationCodeMode{ScratchBytes: bad, ExecPython: false}
			_, err := (Docker{}).Start(t.Context(), badIso)
			require.ErrorIs(t, err, ErrConfig, "Docker bad=%d", bad)
			require.ErrorIs(t, validateDelegatedIsolation(badIso), ErrConfig, "runc validate bad=%d", bad)
			_, err = buildDelegatedOCISpec(badIso, "tether-bad", "/agent-tether", "arm64")
			require.ErrorIs(t, err, ErrConfig, "runc spec bad=%d", bad)
		}
	})

	t.Run("local_exec_spec_propagates_and_enforces_exact_scratch_bytes", func(t *testing.T) {
		in := Input{
			Instructions: "Write scratch.",
			Parts:        []string{"Write file"},
			Model:        "host-selected",
			MaxTokens:    64,
			MaxTurns:     3,
			Tools: []Definition{
				{Name: LocalToolWriteScratch, Description: "Write scratch.", Schema: json.RawMessage(`{"type":"object"}`)},
			},
		}
		writeArgs := json.RawMessage(`{"path":"a.txt","content":"hi"}`)
		cm := &CodeMode{
			LocalTools: []string{LocalToolWriteScratch},
			Limits:     ProgramLimits{ScratchBytes: exactBytes},
		}
		model := func(_ context.Context, c Conversation) (Answer, CallbackError) {
			if len(c.History) == 0 {
				return Answer{Call: &Call{ID: "w1", Name: LocalToolWriteScratch, Arguments: writeArgs}}, CallbackError{}
			}
			return Answer{Text: "done"}, CallbackError{}
		}

		conn, dec, done := codeSession(t, in, []string{LocalToolWriteScratch}, cm, model, nil, &grant{})
		send(t, conn, inferFrame)
		var r1 Response
		require.NoError(t, dec.Decode(&r1))
		send(t, conn, `{"kind":"tool","id":2,"name":"write_scratch","body":{"path":"a.txt","content":"hi"}}`)
		var r2 Response
		require.NoError(t, dec.Decode(&r2))
		require.True(t, r2.Local)

		var spec LocalExecSpec
		require.NoError(t, StrictDecode(r2.Body, &spec))
		require.Equal(t, exactBytes, spec.ScratchBytes)

		resolved, err := spec.ResolvedScratchBytes()
		require.NoError(t, err)
		require.Equal(t, exactBytes, resolved)

		// Verify ScratchStore enforces exact resolved capacity instead of fixed 64 MiB.
		scratchDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(scratchDir, "existing.bin"), make([]byte, exactBytes-10), 0600))
		store := NewScratchStore(scratchDir, resolved)
		overArgs, err := json.Marshal(map[string]string{
			"path":    "too_big.txt",
			"content": "0123456789X", // 11 bytes -> exceeds exactBytes by 1 byte
		})
		require.NoError(t, err)
		_, err = store.Execute(LocalToolWriteScratch, overArgs)
		require.ErrorIs(t, err, ErrSize)

		fitArgs, err := json.Marshal(map[string]string{
			"path":    "exact.txt",
			"content": "0123456789", // 10 bytes -> hits exactBytes exactly
		})
		require.NoError(t, err)
		_, err = store.Execute(LocalToolWriteScratch, fitArgs)
		require.NoError(t, err)

		auditBody, _ := json.Marshal(LocalAuditPayload{Status: "ok", Output: "wrote 2 bytes to a.txt", DurationMS: 1})
		auditFrame, _ := json.Marshal(Event{Kind: "local_audit", ID: 3, Name: LocalToolWriteScratch, Body: auditBody})
		send(t, conn, string(auditFrame))
		var r3 Response
		require.NoError(t, dec.Decode(&r3))
		send(t, conn, `{"kind":"infer","id":4,"route":"inference","query":"none","body":{"valid":true}}`)
		var r4 Response
		require.NoError(t, dec.Decode(&r4))
		send(t, conn, exitFrame)
		res := <-done
		require.NoError(t, res.err)
	})

	t.Run("resolved_scratch_bytes_validation", func(t *testing.T) {
		got, err := (LocalExecSpec{}).ResolvedScratchBytes()
		require.NoError(t, err)
		require.Equal(t, int64(DefaultScratchBytes), got)

		got, err = (LocalExecSpec{Limits: &ProgramLimitsSpec{ScratchBytes: exactBytes}}).ResolvedScratchBytes()
		require.NoError(t, err)
		require.Equal(t, exactBytes, got)

		_, err = (LocalExecSpec{
			ScratchBytes: exactBytes,
			Limits:       &ProgramLimitsSpec{ScratchBytes: 2 << 20},
		}).ResolvedScratchBytes()
		require.ErrorIs(t, err, ErrConfig)

		_, err = (LocalExecSpec{ScratchBytes: 512}).ResolvedScratchBytes()
		require.ErrorIs(t, err, ErrConfig)
	})
}

// E6. Verified resource failures (child-cgroup OOM and timeout) must take
// precedence over a zero exit status from a surviving parent interpreter.
func TestProgramResourceFailurePrecedesZeroExit(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	makeFakeCgroup := func(t *testing.T, name string) (string, func()) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), name)
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.kill"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill 0\n"), 0600))

		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(5 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					b, rerr := os.ReadFile(filepath.Join(dir, "cgroup.kill"))
					if rerr == nil && strings.TrimSpace(string(b)) == "1" {
						// Atomically clear cgroup.procs; leave cgroup.events untouched
						// (already "populated 0\n") so concurrent readers never observe
						// a truncated file during os.WriteFile.
						tmp := filepath.Join(dir, ".cgroup.procs.tmp")
						if os.WriteFile(tmp, nil, 0600) == nil {
							_ = os.Rename(tmp, filepath.Join(dir, "cgroup.procs"))
						}
						return
					}
				}
			}
		}()
		return dir, func() {
			close(stop)
			<-done
		}
	}

	t.Run("child_cgroup_oom_with_surviving_parent_exit_0", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-oom-parent-survives")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		// Simulate a descendant hitting child memory.max (kernel increments
		// memory.events oom_kill) while the parent Python process survives and exits 0.
		code := fmt.Sprintf("with open(%q, 'w') as f:\n    f.write('oom_kill 1\\n')\nprint('parent survived')\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK, "child cgroup OOM must override parent exit 0")
		require.Equal(t, string(ProgramFailureOOM), out.FailureKind)
		require.Nil(t, out.ExitCode)
		require.Nil(t, out.Signal, "descendant OOM must not fabricate SIGKILL for an interpreter that exited 0")
		require.Contains(t, out.Stdout, "parent survived")
		_, err = validateLocalAuditPayload(LocalAuditPayload{
			Status:      "error",
			FailureKind: out.FailureKind,
			ExitCode:    out.ExitCode,
			Signal:      out.Signal,
			Output:      out.Stdout,
			Error:       out.Message,
			DurationMS:  out.DurationMS,
		}, 0, DefaultMaxAuditOutput)
		require.NoError(t, err)
	})

	t.Run("child_cgroup_oom_with_sigkill_interpreter", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-oom-sigkill")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import signal\nwith open(%q, 'w') as f:\n    f.write('oom_kill 1\\n')\nsignal.raise_signal(signal.SIGKILL)\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureOOM), out.FailureKind)
		require.Nil(t, out.ExitCode)
		require.NotNil(t, out.Signal, "observed interpreter SIGKILL must be preserved on OOM")
		require.Equal(t, int(syscall.SIGKILL), *out.Signal)
		_, err = validateLocalAuditPayload(LocalAuditPayload{
			Status:      "error",
			FailureKind: out.FailureKind,
			ExitCode:    out.ExitCode,
			Signal:      out.Signal,
			Error:       out.Message,
			DurationMS:  out.DurationMS,
		}, 0, DefaultMaxAuditOutput)
		require.NoError(t, err)
	})

	t.Run("child_cgroup_oom_with_nonzero_parent_exit", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-oom-parent-exit-7")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import sys\nwith open(%q, 'w') as f:\n    f.write('oom_kill 1\\n')\nsys.exit(7)\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureOOM), out.FailureKind)
		require.Nil(t, out.ExitCode)
		require.Nil(t, out.Signal, "descendant OOM must not fabricate SIGKILL for an interpreter that exited non-zero")
		_, err = validateLocalAuditPayload(LocalAuditPayload{
			Status:      "error",
			FailureKind: out.FailureKind,
			ExitCode:    out.ExitCode,
			Signal:      out.Signal,
			Error:       out.Message,
			DurationMS:  out.DurationMS,
		}, 0, DefaultMaxAuditOutput)
		require.NoError(t, err)
	})

	t.Run("child_cgroup_oom_with_non_sigkill_parent_signal", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-oom-parent-sigterm")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import signal\nwith open(%q, 'w') as f:\n    f.write('oom_kill 1\\n')\nsignal.raise_signal(signal.SIGTERM)\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.Equal(t, string(ProgramFailureOOM), out.FailureKind)
		require.Nil(t, out.ExitCode)
		require.Nil(t, out.Signal, "descendant OOM must not fabricate SIGKILL or attach non-SIGKILL signal")
		_, err = validateLocalAuditPayload(LocalAuditPayload{
			Status:      "error",
			FailureKind: out.FailureKind,
			ExitCode:    out.ExitCode,
			Signal:      out.Signal,
			Error:       out.Message,
			DurationMS:  out.DurationMS,
		}, 0, DefaultMaxAuditOutput)
		require.NoError(t, err)
	})

	t.Run("timeout_with_parent_exit_0", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-timeout-exit-0")
		defer stopCG()
		marker := filepath.Join(scratchDir, "exited.flag")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     120 * time.Millisecond,
			},
			// Return an exec.Cmd whose Wait returns nil on exit 0 even when ctx
			// expires concurrently (reproducing the exact Wait/timeout race).
			CommandBuilder: func(_ context.Context, py string, args []string) *exec.Cmd {
				return exec.Command(py, args...)
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir: fakeCGDir,
				verifyPID: func(string, int) error {
					// Wait until Python has written its marker and exited 0,
					// then let the program timeout expire before Wait reaps it.
					deadline := time.Now().Add(2 * time.Second)
					for time.Now().Before(deadline) {
						if _, err := os.Stat(marker); err == nil {
							break
						}
						time.Sleep(5 * time.Millisecond)
					}
					time.Sleep(150 * time.Millisecond)
					return nil
				},
			}, nil
		}

		code := fmt.Sprintf("open(%q, 'w').close()\nprint('finished at deadline')\n", marker)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK, "verified timeout must override exit 0")
		require.Equal(t, string(ProgramFailureTimeout), out.FailureKind)
		require.Nil(t, out.ExitCode)
	})

	t.Run("successful_exit_does_not_become_timeout_during_delayed_drain", func(t *testing.T) {
		timeout := 250 * time.Millisecond
		exited := make(chan struct{})
		var exitOnce sync.Once
		var captured strings.Builder

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     timeout,
			},
			OnProcessExit: func() {
				exitOnce.Do(func() { close(exited) })
			},
		})
		require.NoError(t, err)
		execer.drainTimeout = 2 * time.Second

		delayedStdout := &delayedAfterExitWriter{
			exited: exited,
			delay:  timeout + 100*time.Millisecond,
			dst:    &captured,
		}
		out := execer.RunWithStreams(t.Context(), "print('drained after deadline', flush=True)\n", delayedStdout, nil)
		require.True(t, out.OK, "successful exit must not become timeout during output drain: %+v", out)
		require.Empty(t, out.FailureKind)
		require.NotNil(t, out.ExitCode)
		require.Equal(t, 0, *out.ExitCode)
		require.Equal(t, "drained after deadline\n", captured.String())
	})

	t.Run("missing_oom_evidence_fails_closed_on_zero_exit", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-missing-oom-exit-0")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import os\nos.remove(%q)\nprint('exited zero without oom evidence')\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK, "missing terminal OOM evidence must not report OK")
		require.True(t, out.ConfinementFailed)
		require.ErrorIs(t, out.Err, ErrCgroupUnavailable)
		require.ErrorIs(t, out.Err, ErrSandbox)
		require.Nil(t, out.ExitCode)
	})

	t.Run("malformed_oom_evidence_fails_closed_on_signal_exit", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-malformed-oom-sigkill")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import signal\nwith open(%q, 'w') as f:\n    f.write('oom_kill nope\\n')\nsignal.raise_signal(signal.SIGKILL)\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed, "malformed terminal OOM evidence must fail closed instead of classifying as signal: %+v", out)
		require.NotEqual(t, string(ProgramFailureSignal), out.FailureKind)
		require.ErrorIs(t, out.Err, ErrCgroupUnavailable)
		require.ErrorIs(t, out.Err, ErrSandbox)
		require.Nil(t, out.Signal)
	})

	t.Run("missing_oom_evidence_fails_closed_on_output_limit", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-missing-oom-output-limit")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:        RuntimePython,
			PythonPath:     pythonPath,
			ScratchDir:     scratchDir,
			MaxOutputBytes: 1024,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import os, sys\nos.remove(%q)\nsys.stdout.write('X' * 65536)\nsys.stdout.flush()\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed, "output-limit return must not bypass terminal OOM evidence validation: %+v", out)
		require.ErrorIs(t, out.Err, ErrCgroupUnavailable)
		require.ErrorIs(t, out.Err, ErrSandbox)
		require.Nil(t, out.ExitCode)
		require.Nil(t, out.Signal)
	})

	t.Run("malformed_oom_evidence_fails_closed_on_timeout", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-malformed-oom-timeout")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     150 * time.Millisecond,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = attachFakeCgroup
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		code := fmt.Sprintf("import time\nwith open(%q, 'w') as f:\n    f.write('oom_kill corrupt\\n')\ntime.sleep(5)\n", memEvents)
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed, "timeout return must not bypass terminal OOM evidence validation: %+v", out)
		require.NotEqual(t, string(ProgramFailureTimeout), out.FailureKind)
		require.ErrorIs(t, out.Err, ErrCgroupUnavailable)
		require.ErrorIs(t, out.Err, ErrSandbox)
	})

	t.Run("missing_oom_evidence_fails_closed_on_timeout", func(t *testing.T) {
		scratchDir := t.TempDir()
		fakeCGDir, stopCG := makeFakeCgroup(t, "prog-missing-oom-timeout")
		defer stopCG()
		memEvents := filepath.Join(fakeCGDir, "memory.events")

		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratchDir,
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     300 * time.Millisecond,
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.attachAtClone = func(cmd *exec.Cmd, cg *ChildCgroup) (func(), bool, error) {
			// Remove memory.events deterministically before the program starts
			// so slow Python startup cannot hit the timeout first.
			require.NoError(t, os.Remove(memEvents))
			return attachFakeCgroup(cmd, cg)
		}
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) {
			return &ChildCgroup{
				dir:       fakeCGDir,
				verifyPID: func(string, int) error { return nil },
			}, nil
		}

		out := execer.Run(t.Context(), "import time\ntime.sleep(5)\n")
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed, "timeout return must not bypass missing terminal OOM evidence validation: %+v", out)
		require.NotEqual(t, string(ProgramFailureTimeout), out.FailureKind)
		require.ErrorIs(t, out.Err, ErrCgroupUnavailable)
		require.ErrorIs(t, out.Err, ErrSandbox)
	})
}

type delayedAfterExitWriter struct {
	exited <-chan struct{}
	delay  time.Duration
	once   sync.Once
	dst    io.Writer
}

func (w *delayedAfterExitWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		<-w.exited
		time.Sleep(w.delay)
	})
	return w.dst.Write(p)
}

type shortOutputWriter struct {
	limit int
}

func (w *shortOutputWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := len(p) / 2
	if w.limit > 0 && n > w.limit {
		n = w.limit
	}
	if n == 0 && len(p) > 0 {
		return 0, nil
	}
	return n, nil
}

// E5. Short writes, non-EOF pipe read errors, and drain deadline timeouts must
// never silently lose program output or return OK.
func TestProgramExecutorPropagatesCaptureErrors(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	t.Run("short_write_fails_and_marks_incomplete", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)

		out := execer.RunWithStreams(t.Context(), "print('hello world from python')\n", &shortOutputWriter{}, nil)
		require.False(t, out.OK, "short write must not silently succeed")
		require.True(t, out.OutputIncomplete)
		require.ErrorIs(t, out.Err, io.ErrShortWrite)
		require.Equal(t, string(ProgramFailureExit), out.FailureKind)
		require.Nil(t, out.ExitCode)
	})

	t.Run("drain_timeout_fails_and_marks_incomplete", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.drainTimeout = 40 * time.Millisecond

		// Spawn a detached child in a new session that keeps stdout open past
		// drainTimeout while the parent interpreter exits 0 immediately.
		code := `import subprocess, sys
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.35)"], start_new_session=True)
print("parent done", flush=True)
`
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK, "drain timeout must not silently return OK")
		require.True(t, out.OutputIncomplete)
		require.ErrorIs(t, out.Err, os.ErrDeadlineExceeded)
		require.Nil(t, out.ExitCode)
	})

	t.Run("drain_deadline_error_is_propagated_and_unblocks", func(t *testing.T) {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits: ProgramLimits{
				CPUMillis:   500,
				MemoryBytes: 128 << 20,
				MaxPIDs:     16,
				Timeout:     5 * time.Second,
			},
		})
		require.NoError(t, err)
		execer.drainTimeout = 30 * time.Millisecond
		execer.setReadDeadline = func(*os.File, time.Time) error {
			return os.ErrNoDeadline
		}

		code := `import subprocess, sys
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.35)"], start_new_session=True)
print("parent done", flush=True)
`
		out := execer.Run(t.Context(), code)
		require.False(t, out.OK)
		require.True(t, out.OutputIncomplete)
		require.ErrorIs(t, out.Err, os.ErrNoDeadline)
		require.ErrorIs(t, out.Err, os.ErrDeadlineExceeded)
		require.Nil(t, out.ExitCode)
	})

	t.Run("non_eof_pipe_read_error_is_propagated", func(t *testing.T) {
		readBoom := syscall.EIO
		var gotErr error
		r := &errOnceReadCloser{data: []byte("partial"), err: readBoom}
		var dst strings.Builder
		drainProgramPipe("stdout", r, &dst, func(err error) {
			gotErr = err
		})
		require.Equal(t, "partial", dst.String())
		require.ErrorIs(t, gotErr, readBoom)
	})
}

type errOnceReadCloser struct {
	data []byte
	err  error
	read bool
}

func (r *errOnceReadCloser) Read(p []byte) (int, error) {
	if !r.read {
		r.read = true
		n := copy(p, r.data)
		return n, r.err
	}
	return 0, io.EOF
}

func (r *errOnceReadCloser) Close() error { return nil }

func TestProgramExecutorRejectsUnsafePythonLibDir(t *testing.T) {
	scratch := t.TempDir()
	baseLimits := ProgramLimits{
		CPUMillis:   500,
		MemoryBytes: 256 << 20,
		MaxPIDs:     32,
		Timeout:     5 * time.Second,
	}

	aliasDir := t.TempDir()
	scratchSymlink := filepath.Join(aliasDir, "scratch-link")
	require.NoError(t, os.Symlink(scratch, scratchSymlink))

	for _, tc := range []struct {
		name   string
		libDir string
	}{
		{name: "relative_dot", libDir: "."},
		{name: "relative_subpath", libDir: "lib"},
		{name: "equals_scratch", libDir: scratch},
		{name: "symlink_to_scratch", libDir: scratchSymlink},
		{name: "trailing_path_separator", libDir: filepath.Join(scratch, "lib") + string(os.PathListSeparator)},
		{name: "leading_path_separator", libDir: string(os.PathListSeparator) + filepath.Join(scratch, "lib")},
		{name: "multiple_path_entries", libDir: filepath.Join(scratch, "lib1") + string(os.PathListSeparator) + filepath.Join(scratch, "lib2")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewProgramExecutor(ProgramSpec{
				Runtime:      RuntimePython,
				ScratchDir:   scratch,
				Limits:       baseLimits,
				PythonLibDir: tc.libDir,
			})
			require.ErrorIs(t, err, ErrConfig)
		})
	}
}

// E2. When atomic CLONE_INTO_CGROUP falls back to post-clone cgroup attachment,
// the sync gate must release ONLY by writing StartSyncOKByte after cg.AddPID
// verifies attachment, and must fail closed on AddPID failure, premature EOF,
// sync-write error, or missing wrapper.
func TestProgramExecutorFallbackSyncGateRequiresExplicitToken(t *testing.T) {
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}

	makeFakeCG := func(t *testing.T, verifyFn func(string, int) error) (*ChildCgroup, string) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "prog-fallback-cg")
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(""), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 0\n"), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("0\n"), 0600))
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(5 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					b, rerr := os.ReadFile(filepath.Join(dir, "cgroup.kill"))
					if rerr == nil && strings.TrimSpace(string(b)) == "1" {
						tmp := filepath.Join(dir, ".cgroup.procs.tmp")
						if os.WriteFile(tmp, nil, 0600) == nil {
							_ = os.Rename(tmp, filepath.Join(dir, "cgroup.procs"))
						}
						return
					}
				}
			}
		}()
		t.Cleanup(func() {
			close(stop)
			<-done
		})
		return &ChildCgroup{
			dir:       dir,
			verifyPID: verifyFn,
		}, dir
	}

	t.Run("writes_explicit_token_only_after_verified_addpid", func(t *testing.T) {
		scratch := t.TempDir()
		attachedCh := make(chan struct{})
		var addPIDCalled atomic.Bool
		cg, _ := makeFakeCG(t, func(_ string, pid int) error {
			require.Greater(t, pid, 0)
			// Delay briefly so wrapper is guaranteed to be blocked reading syncFD
			// before AddPID finishes.
			time.Sleep(40 * time.Millisecond)
			addPIDCalled.Store(true)
			close(attachedCh)
			return nil
		})

		var startCalls atomic.Int32
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratch,
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 5 * time.Second},
			CommandBuilder: func(ctx context.Context, py string, pyArgs []string) *exec.Cmd {
				// Simulate agent-tether-runner prog: read exact StartSyncOKByte from
				// StartSyncFDEnv before execing Python; fail closed on EOF/mismatch.
				wrapper := fmt.Sprintf(`
import os, sys
err_fd = int(os.environ.pop(%q))
sync_fd = int(os.environ.pop(%q))
data = os.read(sync_fd, 2)
os.close(sync_fd)
if data != bytes([%d]):
    os.write(err_fd, f"bad sync token: {data!r}".encode())
    os.close(err_fd)
    sys.exit(126)
os.close(err_fd)
os.execv(sys.argv[1], sys.argv[1:])
`, StartupErrorFDEnv, StartSyncFDEnv, StartSyncOKByte)
				args := append([]string{"-c", wrapper, py}, pyArgs...)
				return exec.CommandContext(ctx, py, args...)
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) { return cg, nil }
		execer.attachAtClone = func(_ *exec.Cmd, _ *ChildCgroup) (func(), bool, error) {
			return func() {}, true, nil
		}
		execer.startCmd = func(cmd *exec.Cmd) error {
			if startCalls.Add(1) == 1 {
				return syscall.ENOSYS
			}
			return cmd.Start()
		}

		out := execer.Run(t.Context(), "print('attached-ok')\n")
		require.True(t, out.OK, "expected success, got: %+v", out)
		require.False(t, out.ConfinementFailed)
		require.Equal(t, "attached-ok\n", out.Stdout)
		require.True(t, addPIDCalled.Load())
		require.Equal(t, int32(2), startCalls.Load())
	})

	t.Run("addpid_failure_never_writes_token_and_never_runs_python", func(t *testing.T) {
		scratch := t.TempDir()
		marker := filepath.Join(scratch, "must_not_run.txt")
		cg, _ := makeFakeCG(t, func(string, int) error {
			return ErrCgroupUnavailable
		})

		var startCalls atomic.Int32
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratch,
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 5 * time.Second},
			CommandBuilder: func(ctx context.Context, py string, pyArgs []string) *exec.Cmd {
				// Simulate a fail-closed prog wrapper that only proceeds if it reads
				// StartSyncOKByte. Even if EOF arrives before SIGKILL, it must not exec Python.
				wrapper := fmt.Sprintf(`
import os, sys
err_fd = int(os.environ.pop(%q))
sync_fd = int(os.environ.pop(%q))
data = os.read(sync_fd, 2)
os.close(sync_fd)
if data != bytes([%d]):
    os.write(err_fd, b"sync gate closed without token")
    os.close(err_fd)
    sys.exit(126)
os.close(err_fd)
os.execv(sys.argv[1], sys.argv[1:])
`, StartupErrorFDEnv, StartSyncFDEnv, StartSyncOKByte)
				args := append([]string{"-c", wrapper, py}, pyArgs...)
				return exec.CommandContext(ctx, py, args...)
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) { return cg, nil }
		execer.attachAtClone = func(_ *exec.Cmd, _ *ChildCgroup) (func(), bool, error) {
			return func() {}, true, nil
		}
		execer.startCmd = func(cmd *exec.Cmd) error {
			if startCalls.Add(1) == 1 {
				return syscall.ENOSYS
			}
			return cmd.Start()
		}

		out := execer.Run(t.Context(), fmt.Sprintf("open(%q, 'w').write('ran')\n", marker))
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed)
		require.ErrorIs(t, out.Err, ErrCgroupUnavailable)
		_, statErr := os.Stat(marker)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("sync_write_failure_on_early_wrapper_exit_fails_closed", func(t *testing.T) {
		scratch := t.TempDir()
		closedSync := filepath.Join(scratch, "sync_closed.flag")
		cg, _ := makeFakeCG(t, func(string, int) error {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(closedSync); err == nil {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Give wrapper a moment to close sync_fd and exit so parent Write sees EPIPE.
			time.Sleep(30 * time.Millisecond)
			return nil
		})

		var startCalls atomic.Int32
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratch,
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 5 * time.Second},
			CommandBuilder: func(ctx context.Context, py string, pyArgs []string) *exec.Cmd {
				wrapper := fmt.Sprintf(`
import os, sys
err_fd = int(os.environ.pop(%q))
sync_fd = int(os.environ.pop(%q))
os.close(sync_fd)
os.write(err_fd, b"wrapper failed before sync")
os.close(err_fd)
open(%q, 'w').close()
sys.exit(126)
`, StartupErrorFDEnv, StartSyncFDEnv, closedSync)
				args := append([]string{"-c", wrapper, py}, pyArgs...)
				return exec.CommandContext(ctx, py, args...)
			},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) { return cg, nil }
		execer.attachAtClone = func(_ *exec.Cmd, _ *ChildCgroup) (func(), bool, error) {
			return func() {}, true, nil
		}
		execer.startCmd = func(cmd *exec.Cmd) error {
			if startCalls.Add(1) == 1 {
				return syscall.ENOSYS
			}
			return cmd.Start()
		}

		out := execer.Run(t.Context(), "print('unreachable')\n")
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed)
		require.ErrorIs(t, out.Err, ErrSandbox)
		require.Contains(t, out.Message, "wrapper failed before sync")
	})

	t.Run("enosys_without_command_builder_fails_closed", func(t *testing.T) {
		scratch := t.TempDir()
		marker := filepath.Join(scratch, "ungated.txt")
		cg, _ := makeFakeCG(t, func(string, int) error { return nil })

		var startCalls atomic.Int32
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: scratch,
			Limits:     ProgramLimits{CPUMillis: 500, MemoryBytes: 256 << 20, MaxPIDs: 32, Timeout: 5 * time.Second},
		})
		require.NoError(t, err)
		execer.spec.RequireChildCgroup = true
		execer.createCgroup = func(_, _ string, _ ProgramLimits) (*ChildCgroup, error) { return cg, nil }
		execer.attachAtClone = func(_ *exec.Cmd, _ *ChildCgroup) (func(), bool, error) {
			return func() {}, true, nil
		}
		execer.startCmd = func(cmd *exec.Cmd) error {
			startCalls.Add(1)
			return syscall.ENOSYS
		}

		out := execer.Run(t.Context(), fmt.Sprintf("open(%q, 'w').write('ran')\n", marker))
		require.False(t, out.OK)
		require.True(t, out.ConfinementFailed)
		require.ErrorIs(t, out.Err, ErrSandbox)
		require.Equal(t, int32(1), startCalls.Load(), "must not retry ungated without CommandBuilder")
		_, statErr := os.Stat(marker)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})
}

// D2/E1: program limits are checked against the attempt's own memory and PID
// limits at every stage. A program that fits a larger configured attempt is
// accepted by the host check, the executor and the child cgroup writer alike,
// and the same program is refused by all three under the default attempt.
func TestProgramLimitsUseTheAttemptLimitsAtEveryStage(t *testing.T) {
	const attemptMemory, attemptPIDs = int64(2 << 30), 256
	prog := ProgramLimits{CPUMillis: 500, MemoryBytes: 768 << 20, MaxPIDs: 96, Timeout: time.Second}

	host, err := prog.NormalizeAndValidate(attemptMemory, attemptPIDs, 5*time.Minute)
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "prog")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, writeChildCgroupLimits(dir, host), "the cgroup writer applies the attempt's ceilings")

	spec := ProgramSpec{Runtime: RuntimePython, PythonPath: "/usr/bin/python3", ScratchDir: t.TempDir(), Limits: prog, AttemptMemoryBytes: attemptMemory, AttemptMaxPIDs: attemptPIDs}
	if _, statErr := os.Stat(spec.PythonPath); statErr == nil {
		_, err = NewProgramExecutor(spec)
		require.NoError(t, err, "the executor applies the attempt's ceilings")
		spec.AttemptMemoryBytes, spec.AttemptMaxPIDs = 0, 0
		_, err = NewProgramExecutor(spec)
		require.ErrorIs(t, err, ErrConfig, "the default attempt has no room for this program")
	}

	_, err = prog.NormalizeAndValidate(AttemptMemoryBytes, AttemptMaxPIDs, 5*time.Minute)
	require.ErrorIs(t, err, ErrConfig)
	unchecked := prog
	unchecked.ScratchBytes = DefaultScratchBytes
	dir2 := filepath.Join(t.TempDir(), "prog")
	require.NoError(t, os.Mkdir(dir2, 0700))
	require.ErrorIs(t, writeChildCgroupLimits(dir2, unchecked), ErrConfig, "limits not validated under an attempt get the default ceilings")

	// Validating again under another attempt replaces the first attempt's
	// ceilings, for memory and PIDs alike.
	small := ProgramLimits{CPUMillis: 500, MemoryBytes: 64 << 20, MaxPIDs: 16, Timeout: time.Second}
	under, err := small.NormalizeAndValidate(512<<20, 96, 5*time.Minute)
	require.NoError(t, err)
	under.MemoryBytes, under.MaxPIDs = 512<<20, 48
	again, err := under.NormalizeAndValidate(AttemptMemoryBytes, AttemptMaxPIDs, 5*time.Minute)
	require.NoError(t, err)
	dir3 := filepath.Join(t.TempDir(), "prog")
	require.NoError(t, os.Mkdir(dir3, 0700))
	require.NoError(t, writeChildCgroupLimits(dir3, again))
}

// attachFakeCgroup stands in for attachCgroupAtClone where a test's child
// cgroup is a plain directory: Linux refuses to clone a process into one. It
// reports no attachment at clone, so the run still goes through AddPID.
func attachFakeCgroup(*exec.Cmd, *ChildCgroup) (func(), bool, error) {
	return func() {}, false, nil
}
