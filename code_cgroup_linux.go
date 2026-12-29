//go:build linux

package agenttether

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func verifyCgroupFilesystem(root string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(root, &st); err != nil {
		return fmt.Errorf("statfs cgroup root %s: %w: %w", root, ErrCgroupUnavailable, err)
	}
	if st.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("cgroup root %s is not cgroup2: %w", root, ErrCgroupUnavailable)
	}
	if st.Flags&unix.ST_RDONLY != 0 {
		return fmt.Errorf("cgroup root %s is read-only: %w", root, ErrCgroupUnavailable)
	}
	return nil
}

func verifyPIDInCgroup(dir string, pid int) error {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return fmt.Errorf("verify pid %d cgroup: %w: %w", pid, ErrCgroupUnavailable, err)
	}
	wantSuffix := "/" + filepath.Base(dir)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if after, ok := strings.CutPrefix(line, "0::"); ok {
			if after == wantSuffix || strings.HasSuffix(after, wantSuffix) {
				return nil
			}
		}
	}
	return fmt.Errorf("pid %d not attached to child cgroup %s: %w", pid, dir, ErrCgroupUnavailable)
}
