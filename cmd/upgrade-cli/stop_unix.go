//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// stopTreeOnCancel puts cmd in a process group of its own and makes a
// cancellation ask the whole group to end, so that a script's own children do
// not outlive it.
func stopTreeOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
}

// killTree kills what is left of the group stopTreeOnCancel made.
func killTree(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
