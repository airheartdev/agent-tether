//go:build unix

package agenttether

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

type devProcessTree struct {
	pid    int
	pgid   int
	killFn func(int, syscall.Signal) error
}

func devStartCommand(cmd *exec.Cmd) (*devProcessTree, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	return &devProcessTree{pid: pid, pgid: pid}, nil
}

func (t *devProcessTree) kill(pid int, sig syscall.Signal) error {
	if t.killFn != nil {
		return t.killFn(pid, sig)
	}
	return syscall.Kill(pid, sig)
}

func (t *devProcessTree) Terminate() (bool, error) {
	if t == nil || t.pgid <= 0 {
		return false, nil
	}
	err := t.kill(-t.pgid, syscall.SIGKILL)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	pidErr := t.kill(t.pid, syscall.SIGKILL)
	if pidErr == nil {
		return true, nil
	}
	if errors.Is(pidErr, syscall.ESRCH) {
		return false, nil
	}
	return false, fmt.Errorf("terminate dev process group %d: %w", t.pgid, errors.Join(err, pidErr))
}

func (t *devProcessTree) WaitTreeGone(timeout time.Duration) error {
	if t == nil || t.pgid <= 0 {
		return nil
	}
	deadline := time.Now().Add(timeout)
	var lastKillErr error
	for {
		err := t.kill(-t.pgid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("probe dev process group %d: %w", t.pgid, err)
		}
		if time.Now().After(deadline) {
			timeoutErr := fmt.Errorf("dev process group %d still alive after %s: %w", t.pgid, timeout, context.DeadlineExceeded)
			return joinSecondary(timeoutErr, lastKillErr)
		}
		if kerr := t.kill(-t.pgid, syscall.SIGKILL); kerr != nil && !errors.Is(kerr, syscall.ESRCH) {
			lastKillErr = fmt.Errorf("kill dev process group %d: %w", t.pgid, kerr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (t *devProcessTree) Close() error { return nil }
