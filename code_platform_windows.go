//go:build windows

package agenttether

import (
	"os"
	"syscall"
)

// Windows has no O_NOFOLLOW, process groups or resource-limit signals. The
// package builds here for developer mode; programs run inside the box, which
// is Linux, and scratch access stays confined by its os.Root.

const openNoFollow = 0

func ownProcessGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{} }

func killProcessGroup(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func resourceLimitSignal(syscall.Signal) bool { return false }
