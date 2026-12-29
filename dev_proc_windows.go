//go:build windows

package agenttether

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type jobObjectBasicAccountingInformation struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

type devProcessTree struct {
	mu  sync.Mutex
	job windows.Handle
	cmd *exec.Cmd
}

func devStartCommand(cmd *exec.Cmd) (*devProcessTree, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}

	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}

	pid := uint32(cmd.Process.Pid)
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = windows.CloseHandle(job)
		return nil, err
	}
	assignErr := windows.AssignProcessToJobObject(job, proc)
	_ = windows.CloseHandle(proc)
	if assignErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = windows.CloseHandle(job)
		return nil, assignErr
	}

	if err := resumeProcessThreads(pid); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		_ = cmd.Wait()
		return nil, err
	}
	return &devProcessTree{job: job, cmd: cmd}, nil
}

func resumeProcessThreads(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)

	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	if err := windows.Thread32First(snap, &te); err != nil {
		return err
	}
	resumed := 0
	for {
		if te.OwnerProcessID == pid {
			th, oerr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
			if oerr == nil {
				_, rerr := windows.ResumeThread(th)
				_ = windows.CloseHandle(th)
				if rerr == nil {
					resumed++
				}
			}
		}
		te.Size = uint32(unsafe.Sizeof(te))
		if err := windows.Thread32Next(snap, &te); err != nil {
			break
		}
	}
	if resumed == 0 {
		return errors.New("no suspended threads found for dev child process")
	}
	return nil
}

func (t *devProcessTree) Terminate() (bool, error) {
	if t == nil {
		return false, nil
	}
	t.mu.Lock()
	job := t.job
	t.mu.Unlock()
	var queryErr, termErr error
	if job != 0 {
		var acct jobObjectBasicAccountingInformation
		var retLen uint32
		active := true
		if err := windows.QueryInformationJobObject(
			job,
			windows.JobObjectBasicAccountingInformation,
			uintptr(unsafe.Pointer(&acct)),
			uint32(unsafe.Sizeof(acct)),
			&retLen,
		); err != nil {
			queryErr = fmt.Errorf("query Windows job object accounting: %w", err)
		} else if acct.ActiveProcesses == 0 {
			active = false
		}
		if err := windows.TerminateJobObject(job, 1); err == nil {
			return active, queryErr
		} else {
			termErr = fmt.Errorf("terminate Windows job object: %w", err)
		}
	}
	if t.cmd != nil && t.cmd.Process != nil {
		if err := t.cmd.Process.Kill(); err == nil {
			return true, errors.Join(queryErr, termErr)
		} else if !errors.Is(err, os.ErrProcessDone) {
			return false, errors.Join(queryErr, termErr, fmt.Errorf("kill Windows dev process: %w", err))
		}
	}
	return false, errors.Join(queryErr, termErr)
}

func (t *devProcessTree) WaitTreeGone(timeout time.Duration) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	job := t.job
	t.mu.Unlock()
	if job == 0 {
		return nil
	}
	return waitWindowsJobTreeGone(
		timeout,
		func() (uint32, error) {
			var acct jobObjectBasicAccountingInformation
			var retLen uint32
			if err := windows.QueryInformationJobObject(
				job,
				windows.JobObjectBasicAccountingInformation,
				uintptr(unsafe.Pointer(&acct)),
				uint32(unsafe.Sizeof(acct)),
				&retLen,
			); err != nil {
				return 0, err
			}
			return acct.ActiveProcesses, nil
		},
		func() error {
			return windows.TerminateJobObject(job, 1)
		},
	)
}

func (t *devProcessTree) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	job := t.job
	t.job = 0
	t.mu.Unlock()
	if job != 0 {
		if err := windows.CloseHandle(job); err != nil {
			return fmt.Errorf("close Windows job object: %w", err)
		}
	}
	return nil
}
