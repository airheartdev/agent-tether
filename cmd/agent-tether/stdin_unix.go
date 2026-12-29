//go:build unix

package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"golang.org/x/sys/unix"
)

type pollFileReader struct {
	f         *os.File
	raw       syscall.RawConn
	name      string
	mu        sync.Mutex
	deadline  time.Time
	closed    bool
	wakeR     int
	wakeW     int
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// prepareInterruptibleStdin wraps f in an interruptible poll-based reader so
// SetReadDeadline wakes blocked reads via a private wakeup pipe without duping
// f or changing shared open-file-description flags such as O_NONBLOCK. It
// rejects descriptors that cannot be polled interruptibly instead of falling
// back to a blocking read.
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
	raw, err := f.SyscallConn()
	if err != nil {
		return nil, func() {}, fmt.Errorf("prepare interruptible stdin: %w: %w", tether.ErrConfig, err)
	}
	var (
		probeErr error
		revents  int16
		badFD    bool
	)
	if err := raw.Control(func(fd uintptr) {
		if fd > math.MaxInt32 {
			badFD = true
			return
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			_, e := unix.Poll(pfd, 0)
			if e == syscall.EINTR {
				continue
			}
			probeErr = e
			revents = pfd[0].Revents
			return
		}
	}); err != nil {
		return nil, func() {}, fmt.Errorf("probe interruptible stdin: %w: %w", tether.ErrConfig, err)
	}
	if badFD || revents&unix.POLLNVAL != 0 {
		return nil, func() {}, fmt.Errorf("stdin does not support interruptible polling: %w: %w", tether.ErrConfig, os.ErrNoDeadline)
	}
	if probeErr != nil {
		return nil, func() {}, fmt.Errorf("probe interruptible stdin: %w: %w", tether.ErrConfig, probeErr)
	}

	var wakeFDs [2]int
	if err := unix.Pipe(wakeFDs[:]); err != nil {
		return nil, func() {}, fmt.Errorf("create stdin wakeup pipe: %w: %w", tether.ErrConfig, err)
	}
	unix.CloseOnExec(wakeFDs[0])
	unix.CloseOnExec(wakeFDs[1])
	if err := unix.SetNonblock(wakeFDs[0], true); err != nil {
		_ = unix.Close(wakeFDs[0])
		_ = unix.Close(wakeFDs[1])
		return nil, func() {}, fmt.Errorf("configure stdin wakeup pipe: %w: %w", tether.ErrConfig, err)
	}
	if err := unix.SetNonblock(wakeFDs[1], true); err != nil {
		_ = unix.Close(wakeFDs[0])
		_ = unix.Close(wakeFDs[1])
		return nil, func() {}, fmt.Errorf("configure stdin wakeup pipe: %w: %w", tether.ErrConfig, err)
	}
	pr := &pollFileReader{
		f:     f,
		raw:   raw,
		name:  f.Name(),
		wakeR: wakeFDs[0],
		wakeW: wakeFDs[1],
	}
	return pr, pr.close, nil
}

func (r *pollFileReader) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return os.ErrClosed
	}
	r.deadline = t
	r.wakeLocked()
	r.mu.Unlock()
	return nil
}

func (r *pollFileReader) wakeLocked() {
	if r.wakeW < 0 {
		return
	}
	var b [1]byte
	for {
		_, err := unix.Write(r.wakeW, b[:])
		if err == syscall.EINTR {
			continue
		}
		return
	}
}

func drainWakePipe(wakeR int) {
	var buf [64]byte
	for {
		n, err := unix.Read(wakeR, buf[:])
		if n > 0 {
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		return
	}
}

func (r *pollFileReader) close() {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.wakeLocked()
		r.mu.Unlock()
		r.wg.Wait()
		r.mu.Lock()
		wakeR, wakeW := r.wakeR, r.wakeW
		r.wakeR, r.wakeW = -1, -1
		r.mu.Unlock()
		if wakeW >= 0 {
			_ = unix.Close(wakeW)
		}
		if wakeR >= 0 {
			_ = unix.Close(wakeR)
		}
	})
}

func (r *pollFileReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, os.ErrClosed
	}
	wakeR := r.wakeR
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()

	if len(p) == 0 {
		r.mu.Lock()
		dl := r.deadline
		r.mu.Unlock()
		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, nil
	}

	for {
		drainWakePipe(wakeR)

		r.mu.Lock()
		closed := r.closed
		dl := r.deadline
		r.mu.Unlock()
		if closed {
			return 0, os.ErrClosed
		}
		timeoutMs := -1
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			ms := rem.Milliseconds()
			if ms <= 0 {
				ms = 1
			}
			if ms > math.MaxInt32 {
				ms = math.MaxInt32
			}
			timeoutMs = int(ms)
		}

		var (
			n     int
			ioErr error
			retry bool
		)
		ctrlErr := r.raw.Control(func(fd uintptr) {
			if fd > math.MaxInt32 {
				ioErr = syscall.EBADF
				return
			}
			fds := []unix.PollFd{
				{Fd: int32(fd), Events: unix.POLLIN},
				{Fd: int32(wakeR), Events: unix.POLLIN},
			}
			ready, err := unix.Poll(fds, timeoutMs)
			if err != nil {
				if err == syscall.EINTR {
					retry = true
					return
				}
				ioErr = err
				return
			}
			if ready == 0 {
				retry = true
				return
			}
			if fds[1].Revents != 0 {
				retry = true
				return
			}
			if fds[0].Revents&unix.POLLNVAL != 0 {
				ioErr = syscall.EBADF
				return
			}
			if fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) == 0 {
				retry = true
				return
			}
			r.mu.Lock()
			c := r.closed
			d := r.deadline
			r.mu.Unlock()
			if c {
				ioErr = os.ErrClosed
				return
			}
			if !d.IsZero() && !time.Now().Before(d) {
				ioErr = os.ErrDeadlineExceeded
				return
			}
			n, err = unix.Read(int(fd), p)
			if err != nil {
				if err == syscall.EINTR || err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
					retry = true
					return
				}
				ioErr = err
				return
			}
			if n == 0 {
				ioErr = io.EOF
			}
		})
		if ctrlErr != nil {
			return 0, ctrlErr
		}
		if retry {
			continue
		}
		if ioErr != nil {
			if errors.Is(ioErr, io.EOF) || errors.Is(ioErr, os.ErrClosed) || errors.Is(ioErr, os.ErrDeadlineExceeded) {
				return 0, ioErr
			}
			return 0, &os.PathError{Op: "read", Path: r.name, Err: ioErr}
		}
		return n, nil
	}
}
