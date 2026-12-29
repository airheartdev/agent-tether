package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/unverifiedpeer"
	"github.com/stretchr/testify/require"
)

func hostPython(t *testing.T) string {
	t.Helper()
	pythonPath, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed on host")
	}
	return pythonPath
}

func hostProgramLimits() ProgramLimits {
	return ProgramLimits{CPUMillis: 500, MemoryBytes: 128 << 20, MaxPIDs: 16, Timeout: 5 * time.Second}
}

// PROTOCOL.md, "Python safe-path isolation against cross-program shadowing":
// the program runs inside the scratch directory, so the executor hands it an
// absolute script path, HOME and TMPDIR whatever form the configured scratch
// directory had.
func TestProgramExecutorRunsFromARelativeScratchDir(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: "/usr/bin/python3",
		ScratchDir: "scratch",
		Limits:     hostProgramLimits(),
	})
	require.NoError(t, err)
	require.True(t, filepath.IsAbs(execer.spec.ScratchDir), "scratch dir %q must be absolute", execer.spec.ScratchDir)
	require.Equal(t, "scratch", filepath.Base(execer.spec.ScratchDir))

	execer.spec.PythonPath = hostPython(t)
	out := execer.Run(t.Context(), "import os\nprint(os.path.isabs(os.environ['HOME']), os.path.isabs(__file__))\n")
	require.True(t, out.OK, "program must run from a relative scratch dir: %s %s", out.Message, out.Stderr)
	require.Equal(t, "True True\n", out.Stdout)
	_, statErr := os.Stat(filepath.Join(base, "scratch", "scratch"))
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

// stalledSink blocks inside Write until it is released, and records every
// Write that reaches it.
type stalledSink struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	writes  atomic.Int32
}

func newStalledSink() *stalledSink {
	return &stalledSink{entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *stalledSink) Write(p []byte) (int, error) {
	s.writes.Add(1)
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return len(p), nil
}

// abortableStalledSink is a stalledSink that the executor can interrupt.
type abortableStalledSink struct {
	*stalledSink
	aborted atomic.Int32
	cause   atomic.Value
}

func (s *abortableStalledSink) Write(p []byte) (int, error) {
	if _, err := s.stalledSink.Write(p); err != nil {
		return 0, err
	}
	if cause, ok := s.cause.Load().(error); ok {
		return 0, cause
	}
	return len(p), nil
}

func (s *abortableStalledSink) AbortOutputDrain(cause error) {
	s.aborted.Add(1)
	s.cause.Store(cause)
	close(s.release)
}

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": drain deadline failures propagate
// as incomplete capture. A writer that never returns from Write must not hold
// the run past that deadline.
func TestRunWithStreamsReturnsWhenASinkNeverReturnsFromWrite(t *testing.T) {
	pythonPath := hostPython(t)
	newExecutor := func(t *testing.T) *ProgramExecutor {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits:     hostProgramLimits(),
		})
		require.NoError(t, err)
		execer.drainTimeout = 40 * time.Millisecond
		execer.sinkStallGrace = 40 * time.Millisecond
		return execer
	}
	run := func(t *testing.T, execer *ProgramExecutor, stdout io.Writer) ProgramOutcome {
		t.Helper()
		done := make(chan ProgramOutcome, 1)
		go func() {
			done <- execer.RunWithStreams(context.Background(), "print('first', flush=True)\n", stdout, io.Discard)
		}()
		select {
		case out := <-done:
			return out
		case <-time.After(20 * time.Second):
			t.Fatal("RunWithStreams did not return while a sink was inside Write")
			return ProgramOutcome{}
		}
	}

	t.Run("a_sink_that_cannot_be_interrupted_is_abandoned", func(t *testing.T) {
		sink := newStalledSink()
		t.Cleanup(func() { close(sink.release) })
		out := run(t, newExecutor(t), sink)
		require.False(t, out.OK)
		require.True(t, out.OutputIncomplete)
		require.ErrorIs(t, out.Err, ErrOutputSinkStalled)
		require.ErrorIs(t, out.Err, os.ErrDeadlineExceeded)
		require.EqualValues(t, 1, sink.writes.Load())
	})

	t.Run("a_sink_that_can_be_interrupted_is_asked_once", func(t *testing.T) {
		sink := &abortableStalledSink{stalledSink: newStalledSink()}
		out := run(t, newExecutor(t), sink)
		require.False(t, out.OK)
		require.True(t, out.OutputIncomplete)
		require.ErrorIs(t, out.Err, os.ErrDeadlineExceeded)
		require.NotErrorIs(t, out.Err, ErrOutputSinkStalled)
		require.EqualValues(t, 1, sink.aborted.Load())
		cause, _ := sink.cause.Load().(error)
		require.ErrorIs(t, cause, os.ErrDeadlineExceeded)
	})
}

// A sealed sink refuses every Write, so a copy that outlives its run cannot
// write to the caller's writer again.
func TestProgramSinkRefusesWritesOnceSealed(t *testing.T) {
	var got []byte
	output := newProgramOutput()
	sink := output.stream("stdout", writerFunc(func(p []byte) (int, error) {
		got = append(got, p...)
		return len(p), nil
	}))
	n, err := sink.Write([]byte("a"))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Nil(t, output.seal(), "no Write is running")
	n, err = sink.Write([]byte("b"))
	require.ErrorIs(t, err, ErrOutputSinkStalled)
	require.Zero(t, n)
	require.Equal(t, "a", string(got))
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// PROTOCOL.md, "Immediate exit notification separated from bridge directory
// cleanup": Close removes the bridge directory. A removal that fails is
// returned, and a later Close tries it again.
func TestProgramToolBridgeCloseReturnsARemovalFailureAndRetries(t *testing.T) {
	bridge, err := NewProgramToolBridgeAt("/tmp", func(string, json.RawMessage) (string, error) {
		return "", nil
	}, unverifiedpeer.AnyPeer{})
	require.NoError(t, err)

	removeErr := errors.New("directory is busy")
	var calls int
	bridge.removeAll = func(dir string) error {
		calls++
		if calls == 1 {
			return removeErr
		}
		return os.RemoveAll(dir)
	}

	err = bridge.Close()
	require.ErrorIs(t, err, ErrProgramCleanup)
	require.ErrorIs(t, err, removeErr)
	_, statErr := os.Stat(bridge.sockDir)
	require.NoError(t, statErr, "a failed removal leaves the directory in place")

	require.NoError(t, bridge.Close())
	_, statErr = os.Stat(bridge.sockDir)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	require.NoError(t, bridge.Close())
	require.Equal(t, 2, calls, "a Close after a successful removal removes nothing")
}

// PROTOCOL.md, "Code mode headroom, storage exhaustion recovery, and stream
// accounting": a bridge setup failure is classified by its cause. A half-built
// bridge directory that cannot be removed is reported beside that cause.
func TestProgramToolBridgeSetupReportsAFailedRollback(t *testing.T) {
	listenErr := errors.New("address unavailable")
	removeErr := errors.New("directory is busy")
	var dir string
	_, err := newProgramToolBridgeWithOps("/tmp", func(context.Context, string, json.RawMessage) (string, error) {
		return "", nil
	}, unverifiedpeer.AnyPeer{}, bridgeStorageOps{
		listenUnix: func(string) (net.Listener, error) { return nil, listenErr },
		removeAll: func(d string) error {
			dir = d
			return removeErr
		},
	})
	require.ErrorIs(t, err, listenErr)
	require.ErrorIs(t, err, ErrProgramCleanup)
	require.ErrorIs(t, err, removeErr)
	require.NotEmpty(t, dir)
	require.NoError(t, os.RemoveAll(dir))
}

// SECURITY.md, "Supervisor headroom, bounded scratch exhaustion recovery, and
// continuous audit prefixes": files left in scratch use its capacity. A
// generated program script that cannot be removed is reported in the outcome;
// a script the program deleted itself is not a failure.
func TestProgramExecutorReportsAScriptItCannotRemove(t *testing.T) {
	pythonPath := hostPython(t)
	newExecutor := func(t *testing.T) *ProgramExecutor {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime:    RuntimePython,
			PythonPath: pythonPath,
			ScratchDir: t.TempDir(),
			Limits:     hostProgramLimits(),
		})
		require.NoError(t, err)
		return execer
	}

	t.Run("removal_fails", func(t *testing.T) {
		execer := newExecutor(t)
		removeErr := errors.New("read-only file system")
		execer.removeScript = func(*os.Root, string) error { return removeErr }
		out := execer.Run(t.Context(), "print('ran')\n")
		require.Equal(t, "ran", strings.TrimSpace(out.Stdout))
		require.True(t, out.OK, "the program's own result is kept")
		require.ErrorIs(t, out.Err, ErrProgramCleanup)
		require.ErrorIs(t, out.Err, removeErr)
	})

	t.Run("program_deleted_its_own_script", func(t *testing.T) {
		out := newExecutor(t).Run(t.Context(), "import os\nos.remove(__file__)\nprint('ran')\n")
		require.True(t, out.OK, "%s %s", out.Message, out.Stderr)
		require.NoError(t, out.Err)
	})
}

// PROTOCOL.md, "Atomic `write_scratch` replacement": a failed write removes
// its temporary file. A temporary file that cannot be removed still uses
// scratch capacity, so that failure is reported beside the write's own.
func TestWriteScratchReportsATemporaryFileItCannotRemove(t *testing.T) {
	renameErr := errors.New("rename refused")
	removeErr := errors.New("remove refused")
	store := NewScratchStore(t.TempDir(), 1<<20)
	store.writeOps = scratchWriteOps{
		rename: func(*os.Root, string, string) error { return renameErr },
		remove: func(*os.Root, string) error { return removeErr },
	}
	_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"a.txt","content":"x"}`))
	require.ErrorIs(t, err, renameErr)
	require.ErrorIs(t, err, ErrProgramCleanup)
	require.ErrorIs(t, err, removeErr)
}

// SECURITY.md, "Supervisor headroom, bounded scratch exhaustion recovery, and
// continuous audit prefixes": scratch that is full is a recoverable tool
// error, and any other failure to prepare it fails closed.
func TestScratchPreparationFailsClosedUnlessScratchIsFull(t *testing.T) {
	newExecutor := func(t *testing.T) *ProgramExecutor {
		execer, err := NewProgramExecutor(ProgramSpec{
			Runtime: RuntimePython, PythonPath: hostPython(t), ScratchDir: t.TempDir(), Limits: hostProgramLimits(),
		})
		require.NoError(t, err)
		return execer
	}
	execer := newExecutor(t)
	notADirectory := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADirectory, nil, 0600))
	execer.spec.ScratchDir = notADirectory
	out := execer.Run(t.Context(), "print('unreachable')\n")
	require.False(t, out.OK)
	require.True(t, out.ConfinementFailed)
	require.ErrorIs(t, out.Err, ErrSandbox)
}

// A process that outlives the program and still holds its start-up report open
// cannot hold the run.
func TestProgramRunEndsWhileItsStartupReportIsHeldOpen(t *testing.T) {
	pythonPath := hostPython(t)
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime: RuntimePython, PythonPath: pythonPath, ScratchDir: t.TempDir(), Limits: hostProgramLimits(),
		CommandBuilder: func(ctx context.Context, _ string, _ []string) *exec.Cmd {
			script := "import os, subprocess, sys\nfd = int(os.environ['" + StartupErrorFDEnv + "'])\n" +
				"subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)'], pass_fds=[fd], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
			return exec.CommandContext(ctx, pythonPath, "-c", script)
		},
	})
	require.NoError(t, err)
	started := time.Now()
	execer.Run(t.Context(), "print('unreachable')\n")
	require.Less(t, time.Since(started), 6*time.Second)
}
