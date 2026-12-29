//go:build linux

package agenttether

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ProgramCgroupPeerCheck returns a Unix-socket peer verifier that enforces
// kernel SO_PEERCRED UID/GID matching and requires the connecting peer PID to
// belong to cgroupDir (or a descendant sub-cgroup), preventing the vendor CLI
// or any process outside the active program's child cgroup from spoofing
// program-originated host tool calls on ProgramToolBridge.
func ProgramCgroupPeerCheck(cgroupDir string) func(net.Conn) error {
	want := filepath.Clean(cgroupDir)
	return func(conn net.Conn) error {
		if !strings.HasPrefix(want, "/sys/fs/cgroup/") {
			return fmt.Errorf("invalid child cgroup target %q: %w", cgroupDir, ErrSandbox)
		}
		unixConn, ok := conn.(*net.UnixConn)
		if !ok {
			return fmt.Errorf("expected Unix socket peer: %w", ErrSandbox)
		}
		rawConn, err := unixConn.SyscallConn()
		if err != nil {
			return fmt.Errorf("access Unix socket syscall conn: %w: %w", ErrSandbox, err)
		}
		var (
			ucred    *unix.Ucred
			ucredErr error
		)
		if ctrlErr := rawConn.Control(func(fd uintptr) {
			ucred, ucredErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		}); ctrlErr != nil {
			return fmt.Errorf("inspect SO_PEERCRED: %w: %w", ErrSandbox, ctrlErr)
		}
		if ucredErr != nil || ucred == nil {
			return fmt.Errorf("read SO_PEERCRED: %w: %w", ErrSandbox, ucredErr)
		}
		if ucred.Pid <= 0 || ucred.Uid != uint32(os.Getuid()) || ucred.Gid != uint32(os.Getgid()) {
			return fmt.Errorf("peer credentials mismatch (pid=%d uid=%d gid=%d): %w", ucred.Pid, ucred.Uid, ucred.Gid, ErrSandbox)
		}
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", ucred.Pid))
		if err != nil {
			return fmt.Errorf("read peer cgroup for pid %d: %w: %w", ucred.Pid, ErrSandbox, err)
		}
		return matchCgroupV2Path(raw, want)
	}
}
