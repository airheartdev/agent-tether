package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Landlock judges the file a path leads to, not the path. The self-check must
// therefore fail for any path that ends at a readable file, and pass only where
// the kernel refused the open. SECURITY.md, "Fail-closed code-mode confinement".
func TestProgramSelfCheckFollowsLinksUnderLandlock(t *testing.T) {
	allowed, outside := t.TempDir(), t.TempDir()
	readable, secret := filepath.Join(allowed, "readable"), filepath.Join(outside, "secret")
	require.NoError(t, os.WriteFile(readable, []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(secret, []byte("b"), 0o644))
	linkOut, linkIn := filepath.Join(allowed, "link-out"), filepath.Join(outside, "link-in")
	require.NoError(t, os.Symlink(secret, linkOut))
	require.NoError(t, os.Symlink(readable, linkIn))

	// Without confinement every path opens, so the check must fail for each.
	for _, path := range []string{readable, secret, linkOut, linkIn} {
		require.ErrorContains(t, refusedPaths([]string{path}), "expected EACCES")
	}

	results := map[string]error{}
	setup := make(chan error, 1)
	go func() {
		// The thread stays confined, so it is never unlocked: it ends here.
		runtime.LockOSThread()
		setup <- func() error {
			attr := unix.LandlockRulesetAttr{Handled_access_fs: llAccessReadFile | llAccessReadDir}
			fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr.Handled_access_fs), 0)
			if errno != 0 {
				return errno
			}
			defer unix.Close(int(fd))
			if err := applyLandlockRules(fd, []landlockRule{{path: allowed, rights: llDirR, isDir: true, mustExist: true}}, "test"); err != nil {
				return err
			}
			if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
				return err
			}
			if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
				return errno
			}
			for _, path := range []string{readable, secret, linkOut, linkIn, filepath.Join(outside, "missing")} {
				results[path] = refusedPaths([]string{path})
			}
			return nil
		}()
	}()
	err := <-setup
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("this kernel has no Landlock: %v", err)
	}
	require.NoError(t, err)

	require.NoError(t, results[secret], "a file outside the allowed directory is refused")
	require.NoError(t, results[linkOut], "a link inside it to a refused file is refused too")
	require.Error(t, results[readable], "a readable file must fail the check")
	require.Error(t, results[linkIn], "a link outside it to a readable file must fail the check")
	require.Error(t, results[filepath.Join(outside, "missing")], "a missing file proves nothing")
}
