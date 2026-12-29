//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"golang.org/x/sys/windows"
)

var (
	modkernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procCancelSynchronousIo = modkernel32.NewProc("CancelSynchronousIo")
)

func cancelSynchronousIo(thread windows.Handle) error {
	if err := procCancelSynchronousIo.Find(); err != nil {
		return err
	}
	r1, _, e1 := procCancelSynchronousIo.Call(uintptr(thread))
	if r1 == 0 {
		if errno, ok := e1.(syscall.Errno); ok && errno != 0 {
			return errno
		}
		return syscall.EINVAL
	}
	return nil
}

type windowsStdinReader struct {
	f          *os.File
	raw        syscall.RawConn
	name       string
	mu         sync.Mutex
	deadline   time.Time
	closed     bool
	timer      *time.Timer
	readThread windows.Handle
	readSeq    uint64
	cancelSeq  uint64
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

// prepareInterruptibleStdin wraps redirected Windows stdin files, anonymous
// pipes and console/NUL character handles so SetReadDeadline cancels blocked
// synchronous ReadFile calls via CancelSynchronousIo without mutating shared
// handle flags or leaking detached reader goroutines. Handles that already
// support overlapped Go read deadlines natively are returned directly.
func prepareInterruptibleStdin(f *os.File) (io.Reader, func(), error) {
	if f == nil {
		return nil, func() {}, fmt.Errorf("stdin reader: %w", tether.ErrConfig)
	}
	info, err := f.Stat()
	if err != nil {
		return nil, func() {}, fmt.Errorf("stat stdin: %w: %w", tether.ErrConfig, err)
	}
	if info.IsDir() {
		return nil, func() {}, fmt.Errorf("stdin is a directory: %w", tether.ErrConfig)
	}
	if devNullInfo, err := os.Stat(os.DevNull); err == nil && os.SameFile(info, devNullInfo) {
		return &devNullReader{}, func() {}, nil
	}
	if err := f.SetReadDeadline(time.Time{}); err == nil {
		return f, func() {}, nil
	}
	if err := procCancelSynchronousIo.Find(); err != nil {
		return nil, func() {}, fmt.Errorf("stdin cancellation unavailable: %w: %w", tether.ErrConfig, err)
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, func() {}, fmt.Errorf("prepare interruptible stdin: %w: %w", tether.ErrConfig, err)
	}
	var (
		fileType uint32
		probeErr error
	)
	if err := raw.Control(func(fd uintptr) {
		fileType, probeErr = windows.GetFileType(windows.Handle(fd))
	}); err != nil {
		return nil, func() {}, fmt.Errorf("probe interruptible stdin: %w: %w", tether.ErrConfig, err)
	}
	if probeErr != nil {
		return nil, func() {}, fmt.Errorf("probe interruptible stdin: %w: %w", tether.ErrConfig, probeErr)
	}
	switch fileType {
	case windows.FILE_TYPE_DISK, windows.FILE_TYPE_PIPE, windows.FILE_TYPE_CHAR:
	default:
		return nil, func() {}, fmt.Errorf("stdin handle type %d is not supported: %w: %w", fileType, tether.ErrConfig, os.ErrNoDeadline)
	}
	r := &windowsStdinReader{
		f:    f,
		raw:  raw,
		name: f.Name(),
	}
	return r, r.close, nil
}

func (r *windowsStdinReader) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return os.ErrClosed
	}
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.deadline = t
	if !t.IsZero() {
		rem := time.Until(t)
		if rem <= 0 {
			r.ensureCancelLocked(r.readSeq)
		} else {
			r.timer = time.AfterFunc(rem, r.onDeadline)
		}
	}
	return nil
}

func (r *windowsStdinReader) onDeadline() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.deadline.IsZero() || time.Now().Before(r.deadline) {
		return
	}
	r.ensureCancelLocked(r.readSeq)
}

func (r *windowsStdinReader) ensureCancelLocked(seq uint64) {
	if r.readThread == 0 {
		return
	}
	err := cancelSynchronousIo(r.readThread)
	if err == nil || r.cancelSeq == seq {
		return
	}
	r.cancelSeq = seq
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		for {
			<-ticker.C
			r.mu.Lock()
			if r.readSeq != seq || r.readThread == 0 {
				r.mu.Unlock()
				return
			}
			cancelErr := cancelSynchronousIo(r.readThread)
			r.mu.Unlock()
			if cancelErr == nil {
				return
			}
		}
	}()
}

func (r *windowsStdinReader) close() {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		if r.timer != nil {
			r.timer.Stop()
			r.timer = nil
		}
		r.ensureCancelLocked(r.readSeq)
		r.mu.Unlock()
		r.wg.Wait()
	})
}

func (r *windowsStdinReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, os.ErrClosed
	}
	if !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
		r.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()

	if len(p) == 0 {
		return 0, nil
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	proc := windows.CurrentProcess()
	var th windows.Handle
	if err := windows.DuplicateHandle(proc, windows.CurrentThread(), proc, &th, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, &os.PathError{Op: "read", Path: r.name, Err: err}
	}
	defer func() {
		_ = windows.CloseHandle(th)
	}()

	var (
		n     uint32
		ioErr error
	)
	ctrlErr := r.raw.Control(func(fd uintptr) {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			ioErr = os.ErrClosed
			return
		}
		if !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
			r.mu.Unlock()
			ioErr = os.ErrDeadlineExceeded
			return
		}
		r.readSeq++
		r.readThread = th
		r.mu.Unlock()

		err := windows.ReadFile(windows.Handle(fd), p, &n, nil)

		r.mu.Lock()
		r.readThread = 0
		closedNow := r.closed
		dlNow := r.deadline
		r.mu.Unlock()

		if err == nil {
			if n == 0 {
				ioErr = io.EOF
			}
			return
		}
		switch {
		case errors.Is(err, windows.ERROR_OPERATION_ABORTED):
			if closedNow {
				ioErr = os.ErrClosed
			} else if !dlNow.IsZero() && !time.Now().Before(dlNow) {
				ioErr = os.ErrDeadlineExceeded
			} else {
				ioErr = err
			}
		case errors.Is(err, windows.ERROR_BROKEN_PIPE), errors.Is(err, windows.ERROR_HANDLE_EOF):
			if n == 0 {
				ioErr = io.EOF
			}
		case errors.Is(err, windows.ERROR_MORE_DATA):
			if n == 0 {
				ioErr = err
			}
		default:
			ioErr = err
		}
	})
	if ctrlErr != nil {
		return 0, ctrlErr
	}
	if ioErr != nil {
		if errors.Is(ioErr, io.EOF) || errors.Is(ioErr, os.ErrClosed) || errors.Is(ioErr, os.ErrDeadlineExceeded) {
			return int(n), ioErr
		}
		return int(n), &os.PathError{Op: "read", Path: r.name, Err: ioErr}
	}
	return int(n), nil
}
