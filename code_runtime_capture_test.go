//go:build !windows

package agenttether

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": drain deadline failures propagate
// explicitly as incomplete capture. A run that fails at startup still reports
// that the diagnostics it wrote were not captured. The wrapper's own channel is
// an inherited descriptor, which Windows does not have.
func TestRunWithStreamsReportsIncompleteCaptureBesideAStartupFailure(t *testing.T) {
	pythonPath := hostPython(t)
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: t.TempDir(),
		Limits:     hostProgramLimits(),
		CommandBuilder: func(ctx context.Context, _ string, _ []string) *exec.Cmd {
			// The wrapper explains itself on stderr, reports the startup
			// failure on its own channel, and exits.
			script := "import os, sys\nprint('landlock detail', file=sys.stderr, flush=True)\nfd = int(os.environ['" + StartupErrorFDEnv + "'])\nos.write(fd, b'program Landlock failed')\nos.close(fd)\nsys.exit(126)\n"
			return exec.CommandContext(ctx, pythonPath, "-c", script)
		},
	})
	require.NoError(t, err)
	execer.drainTimeout = 40 * time.Millisecond
	execer.sinkStallGrace = 40 * time.Millisecond

	stalled := newStalledSink()
	t.Cleanup(func() { close(stalled.release) })
	out := execer.RunWithStreams(t.Context(), "print('unreachable')\n", io.Discard, stalled)
	require.True(t, out.ConfinementFailed)
	require.ErrorIs(t, out.Err, ErrSandbox, "the startup failure stays the primary failure")
	require.Contains(t, out.Message, "program Landlock failed")
	require.True(t, out.OutputIncomplete)
	require.ErrorIs(t, out.Err, ErrOutputSinkStalled)
	require.ErrorIs(t, out.Err, os.ErrDeadlineExceeded)
}

// A run that fails at startup returns the diagnostics it captured. See
// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture".
func TestRunReturnsCapturedDiagnosticsBesideAStartupFailure(t *testing.T) {
	pythonPath := hostPython(t)
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: pythonPath,
		ScratchDir: t.TempDir(),
		Limits:     hostProgramLimits(),
		CommandBuilder: func(ctx context.Context, _ string, _ []string) *exec.Cmd {
			script := "import os, sys\nprint('landlock detail', file=sys.stderr, flush=True)\nfd = int(os.environ['" + StartupErrorFDEnv + "'])\nos.write(fd, b'program Landlock failed')\nos.close(fd)\nsys.exit(126)\n"
			return exec.CommandContext(ctx, pythonPath, "-c", script)
		},
	})
	require.NoError(t, err)
	out := execer.Run(t.Context(), "print('unreachable')\n")
	require.True(t, out.ConfinementFailed)
	require.Contains(t, out.Message, "program Landlock failed")
	require.Contains(t, out.Stderr, "landlock detail")
	require.False(t, out.OutputIncomplete)
}

// Output that could not be captured does not hide how the interpreter ended.
func TestCaptureFailureKeepsTheExitStatus(t *testing.T) {
	execer := newSinkExecutor(t)
	sinkErr := errors.New("sink failed")
	out := execer.RunWithStreams(t.Context(), "import sys\nsys.stderr.write('x')\nsys.stderr.flush()\nsys.exit(7)\n", io.Discard, errorWriter{sinkErr})
	require.False(t, out.OK)
	require.True(t, out.OutputIncomplete)
	require.ErrorIs(t, out.Err, sinkErr)
	require.Nil(t, out.Signal, "the SIGKILL that ends a program whose capture failed is not its own")
	if out.ExitCode != nil {
		// The kill may win the race with the program's own exit.
		require.Equal(t, 7, *out.ExitCode)
	}
	requireReportable(t, out)
}

// A program that ends by a signal while its output cannot be captured is still
// a tool error for the model, not a frame the host refuses.
func TestCaptureFailureWithASignalCanBeReported(t *testing.T) {
	for _, tc := range []struct {
		name, kill, kind string
	}{
		{"abort", "SIGABRT", "signal"},
		{"segv", "SIGSEGV", "signal"},
		{"cpu_limit", "SIGXCPU", "limit_killed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			execer := newSinkExecutor(t)
			execer.drainTimeout = 40 * time.Millisecond
			execer.sinkStallGrace = 40 * time.Millisecond
			stalled := newStalledSink()
			t.Cleanup(func() { close(stalled.release) })
			out := execer.RunWithStreams(t.Context(), "import os, signal, sys\nsys.stderr.write('x')\nsys.stderr.flush()\nos.kill(os.getpid(), signal."+tc.kill+")\n", io.Discard, stalled)
			require.True(t, out.OutputIncomplete)
			require.NotNil(t, out.Signal)
			require.Equal(t, tc.kind, out.FailureKind)
			requireReportable(t, out)
		})
	}
}

// requireReportable passes what the runner reports for out to the check the
// host applies to it.
func requireReportable(t *testing.T, out ProgramOutcome) {
	t.Helper()
	_, err := validateLocalAuditPayload(LocalAuditPayload{
		Status: "error", FailureKind: out.FailureKind, ExitCode: out.ExitCode, Signal: out.Signal, Error: out.Message,
	}, 0, 1<<20)
	require.NoError(t, err)
}

type errorWriter struct{ err error }

func (w errorWriter) Write([]byte) (int, error) { return 0, w.err }
