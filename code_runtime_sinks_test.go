package agenttether

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// overlapDetector is a writer that is not safe for concurrent use and counts
// every Write that began while another was still running.
type overlapDetector struct {
	busy     atomic.Bool
	overlaps atomic.Int32
	bytes    atomic.Int64
}

func (d *overlapDetector) Write(p []byte) (int, error) {
	if !d.busy.CompareAndSwap(false, true) {
		d.overlaps.Add(1)
		return len(p), nil
	}
	time.Sleep(200 * time.Microsecond)
	d.bytes.Add(int64(len(p)))
	d.busy.Store(false)
	return len(p), nil
}

const bothStreamsProgram = `import sys, threading
for s in (sys.stdout, sys.stderr):
    s.reconfigure(newline="\n")
def spam(stream):
    for _ in range(400):
        stream.write("x" * 512 + "\n")
        stream.flush()
threads = [threading.Thread(target=spam, args=(s,)) for s in (sys.stdout, sys.stderr)]
[t.start() for t in threads]
[t.join() for t in threads]
`

// uncomparableWriter cannot be compared with == (it holds a slice).
type uncomparableWriter struct{ sink []io.Writer }

func (w uncomparableWriter) Write(p []byte) (int, error) { return w.sink[0].Write(p) }

func newSinkExecutor(t *testing.T) *ProgramExecutor {
	t.Helper()
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:    RuntimePython,
		PythonPath: hostPython(t),
		ScratchDir: t.TempDir(),
		Limits:     hostProgramLimits(),
	})
	require.NoError(t, err)
	return execer
}

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": output capture is lossless. One
// Write runs at a time across both streams, whatever the two writers are: the
// same value, values that cannot be compared, or different wrappers of one
// destination.
func TestRunWithStreamsRunsOneWriteAtATimeAcrossBothStreams(t *testing.T) {
	for name, writers := range map[string]func(shared io.Writer) (stdout, stderr io.Writer){
		"same_writer":       func(w io.Writer) (io.Writer, io.Writer) { return w, w },
		"uncomparable":      func(w io.Writer) (io.Writer, io.Writer) { u := uncomparableWriter{[]io.Writer{w}}; return u, u },
		"distinct_wrappers": func(w io.Writer) (io.Writer, io.Writer) { return &struct{ io.Writer }{w}, &struct{ io.Writer }{w} },
	} {
		t.Run(name, func(t *testing.T) {
			shared := &overlapDetector{}
			stdout, stderr := writers(shared)
			out := newSinkExecutor(t).RunWithStreams(t.Context(), bothStreamsProgram, stdout, stderr)
			require.True(t, out.OK, "%s %v", out.Message, out.Err)
			require.Zero(t, shared.overlaps.Load(), "the destination received overlapping writes")
			require.EqualValues(t, 2*400*513, shared.bytes.Load())
		})
	}
}

// While one stream's writer is stalled the other stream's output waits: the
// executor cannot know that the two writers are unrelated. A writer that can
// be interrupted releases the other stream, and one that cannot is reported
// and nothing more is written to either.
func TestRunWithStreamsHoldsTheOtherStreamBehindAStalledWriter(t *testing.T) {
	// Write each line in a single os.write syscall (print under
	// PYTHONUNBUFFERED=1 splits the text and newline across two writes, so the
	// second byte could stay unread in the pipe when drain closes it) and wait
	// on a gate file created once the stalled writer is actually entered.
	program := func(gate string) string {
		return fmt.Sprintf("import os, sys, time\nos.write(sys.stdout.fileno(), b'out\\n')\nwhile not os.path.exists(%q):\n    time.sleep(0.005)\nos.write(sys.stderr.fileno(), b'err\\n')\n", gate)
	}
	gateOnEnter := func(t *testing.T, entered <-chan struct{}) string {
		t.Helper()
		gate := filepath.Join(t.TempDir(), "stalled")
		done := make(chan struct{})
		go func() {
			defer close(done)
			select {
			case <-entered:
				_ = os.WriteFile(gate, nil, 0600)
			case <-t.Context().Done():
			}
		}()
		t.Cleanup(func() { <-done })
		return gate
	}
	newExecutor := func(t *testing.T) *ProgramExecutor {
		execer := newSinkExecutor(t)
		execer.drainTimeout = 150 * time.Millisecond
		execer.sinkStallGrace = 500 * time.Millisecond
		return execer
	}

	t.Run("cannot_be_interrupted", func(t *testing.T) {
		stalled := newStalledSink()
		other := &overlapDetector{}
		gate := gateOnEnter(t, stalled.entered)
		out := newExecutor(t).RunWithStreams(t.Context(), program(gate), stalled, other)
		require.ErrorIs(t, out.Err, ErrOutputSinkStalled)
		require.ErrorContains(t, out.Err, "program stdout output")
		require.True(t, out.OutputIncomplete)
		close(stalled.release)
		time.Sleep(20 * time.Millisecond)
		require.Zero(t, other.bytes.Load(), "nothing is written once the output is sealed")
		require.EqualValues(t, 1, stalled.writes.Load())
	})
	t.Run("can_be_interrupted", func(t *testing.T) {
		stalled := &abortableStalledSink{stalledSink: newStalledSink()}
		other := &overlapDetector{}
		gate := gateOnEnter(t, stalled.entered)
		out := newExecutor(t).RunWithStreams(t.Context(), program(gate), stalled, other)
		require.True(t, out.OutputIncomplete)
		require.NotErrorIs(t, out.Err, ErrOutputSinkStalled)
		require.EqualValues(t, 1, stalled.aborted.Load())
		require.EqualValues(t, len("err\n"), other.bytes.Load())
	})
	t.Run("the_stream_that_waits_is_drained_first", func(t *testing.T) {
		stalled := &abortableStalledSink{stalledSink: newStalledSink()}
		other := &overlapDetector{}
		gate := gateOnEnter(t, stalled.entered)
		swapped := "import sys\nsys.stdout, sys.stderr = sys.stderr, sys.stdout\n" + program(gate)
		out := newExecutor(t).RunWithStreams(t.Context(), swapped, other, stalled)
		require.True(t, out.OutputIncomplete)
		require.NotErrorIs(t, out.Err, ErrOutputSinkStalled)
		require.EqualValues(t, 1, stalled.aborted.Load())
		require.EqualValues(t, len("err\n"), other.bytes.Load())
	})
}

// PROTOCOL.md, "Immediate exit authority revocation, strict audit/teardown
// validation, and lossless output capture": output that went over the capture
// budget is reported as incomplete also when the run ends on evidence it could
// not read.
func TestRunReportsTruncatedCaptureBesideUnreadableOOMEvidence(t *testing.T) {
	execer, err := NewProgramExecutor(ProgramSpec{
		Runtime:        RuntimePython,
		PythonPath:     hostPython(t),
		ScratchDir:     t.TempDir(),
		Limits:         hostProgramLimits(),
		MaxOutputBytes: 16,
	})
	require.NoError(t, err)
	// The cgroup's memory.events disappears before the run reads it back.
	dir := t.TempDir()
	for name, content := range map[string]string{"cgroup.kill": "", "cgroup.procs": "", "cgroup.events": "populated 0\n", "memory.events": "oom_kill 0\n", "pids.events": "max 0\n"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
	}
	execer.spec.CgroupRoot = dir
	execer.createCgroup = func(string, string, ProgramLimits) (*ChildCgroup, error) { return &ChildCgroup{dir: dir}, nil }
	execer.attachAtClone = func(*exec.Cmd, *ChildCgroup) (func(), bool, error) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill not-a-number\n"), 0600))
		return func() {}, true, nil
	}
	out := execer.Run(t.Context(), "print('x' * 4096)\n")
	require.True(t, out.ConfinementFailed)
	require.ErrorContains(t, out.Err, "OOM evidence")
	require.True(t, out.OutputIncomplete, "the captured output was cut at the budget")
}
