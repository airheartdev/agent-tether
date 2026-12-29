package agenttether

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func cgroupTestLimits() ProgramLimits {
	return ProgramLimits{CPUMillis: 500, MemoryBytes: 128 << 20, MaxPIDs: 16, Timeout: time.Second, ScratchBytes: DefaultScratchBytes}
}

// fakeCgroupRoot is a plain directory that passes the delegation checks.
func fakeCgroupRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory pids\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("cpu memory pids\n"), 0600))
	return root
}

// SECURITY.md, "Fail-closed code-mode confinement": a child cgroup that cannot
// be set up fails closed. When the half-built cgroup cannot be removed either,
// that failure is reported beside the one that caused it, so the leftover
// directory is not hidden.
func TestCreateChildCgroupReportsAFailedRollback(t *testing.T) {
	root := fakeCgroupRoot(t)
	removeErr := errors.New("device or resource busy")
	var removed string
	// A plain directory has no cgroup.kill, so setup fails after the limits
	// were written.
	_, err := createChildCgroupWith(root, "prog-1", cgroupTestLimits(), func(string) error { return nil }, func(dir string) error {
		removed = dir
		return removeErr
	})
	require.ErrorIs(t, err, ErrCgroupUnavailable, "the setup failure stays the primary failure")
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.ErrorIs(t, err, ErrCgroupCleanup)
	require.ErrorIs(t, err, removeErr)
	require.Equal(t, filepath.Join(root, "prog-1"), removed)

	// A rollback that works reports only the setup failure.
	_, err = createChildCgroup(root, "prog-2", cgroupTestLimits(), func(string) error { return nil })
	require.ErrorIs(t, err, ErrCgroupUnavailable)
	require.NotErrorIs(t, err, ErrCgroupCleanup)
	_, statErr := os.Stat(filepath.Join(root, "prog-2"))
	require.ErrorIs(t, statErr, fs.ErrNotExist)
}

// SECURITY.md, "Fail-closed code-mode confinement": delegation that cannot be
// enabled fails closed, and the error names every filesystem operation that
// failed on the way, including a cgroup.procs that could not be read.
func TestPrepareCgroupDelegationKeepsTheUnderlyingFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file modes do not restrict root")
	}
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory pids\n"), 0600))
	// Readable but not writable, and missing the controllers.
	require.NoError(t, os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("\n"), 0400))
	// A directory cannot be read as a file on any platform.
	require.NoError(t, os.Mkdir(filepath.Join(root, "cgroup.procs"), 0700))

	err := prepareCgroupDelegationWith(root, func(string) error { return nil })
	require.ErrorIs(t, err, ErrCgroupUnavailable)
	require.ErrorIs(t, err, fs.ErrPermission)
	require.ErrorContains(t, err, "cgroup.subtree_control")
	require.ErrorContains(t, err, "read cgroup.procs")
}
