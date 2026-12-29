//go:build linux

package agenttether

import (
	"fmt"
	"os/exec"

	"golang.org/x/sys/unix"
)

func attachCgroupAtClone(cmd *exec.Cmd, cg *ChildCgroup) (func(), bool, error) {
	if cg == nil {
		return func() {}, false, ErrCgroupUnavailable
	}
	fd, err := unix.Open(cg.Dir(), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return func() {}, false, fmt.Errorf("open child cgroup fd %s: %w: %w", cg.Dir(), ErrCgroupUnavailable, err)
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = fd
	return func() { _ = unix.Close(fd) }, true, nil
}
