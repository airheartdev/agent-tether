//go:build !windows

package agenttether

import "syscall"

// The code-mode file and process primitives that differ by platform. Programs
// run inside the box, which is Linux; the other platforms only need the
// package to build for developer mode.

// openNoFollow refuses to open a path whose last component is a symlink.
const openNoFollow = syscall.O_NOFOLLOW

// ownProcessGroup starts a program in a process group of its own, so that it
// and everything it spawns can be killed together.
func ownProcessGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// killProcessGroup kills the process group a program was started in.
func killProcessGroup(pid int) { _ = syscall.Kill(-pid, syscall.SIGKILL) }

// resourceLimitSignal reports whether sig is how the kernel ends a program
// that ran past a CPU or file-size limit.
func resourceLimitSignal(sig syscall.Signal) bool {
	return sig == syscall.SIGXCPU || sig == syscall.SIGXFSZ
}
