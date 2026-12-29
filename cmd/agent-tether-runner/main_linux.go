// Command agent-tether-runner isolates the agent and relays framed requests to its host.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/guardpipe"
	"golang.org/x/sys/unix"
)

const binary = "/agent-tether-runner"

func prepareStartupChannels() (errFD int, syncFD int, cleanEnv []string, syncErr error) {
	return parseStartupChannels(os.Environ(), unix.CloseOnExec)
}

func writeStartupError(fd int, msg string) {
	if fd < 0 {
		return
	}
	msg, _ = tether.TruncateUTF8(msg, 4096)
	_, _ = unix.Write(fd, []byte(msg))
	_ = unix.Close(fd)
}

func waitSyncFD(fd int) error {
	if fd < 0 {
		return nil
	}
	return awaitStartSyncToken(
		func(p []byte) (int, error) { return unix.Read(fd, p) },
		func() error { return unix.Close(fd) },
	)
}

func main() { os.Exit(entry(os.Args[1:])) }
func entry(args []string) int {
	if len(args) == 0 {
		return relay()
	}
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		errFD, _, _, _ := prepareStartupChannels()
		writeStartupError(errFD, "disable process dumps failed")
		return 125
	}
	switch args[0] {
	case "guard":
		if (len(args) != 3 && len(args) != 4) || os.Getpid() != 1 {
			return 125
		}
		deadline, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || deadline <= time.Now().UnixMilli() {
			return 124
		}
		maxFrame := tether.DefaultMaxFrame
		if len(args) == 4 {
			mf, err := strconv.Atoi(args[3])
			if err != nil || mf < tether.HardMinFrame || mf > tether.HardMaxFrame {
				return 125
			}
			maxFrame = mf
		}
		return guard(time.UnixMilli(deadline), args[2], maxFrame)
	case "watch":
		var boxDeadline time.Time
		var leaseArg string
		maxFrame := tether.DefaultMaxFrame
		switch len(args) {
		case 2:
			leaseArg = args[1]
		case 3, 4:
			deadlineMs, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil || deadlineMs <= 0 {
				return 125
			}
			boxDeadline = time.UnixMilli(deadlineMs)
			leaseArg = args[2]
			if len(args) == 4 {
				mf, err := strconv.Atoi(args[3])
				if err != nil || mf < tether.HardMinFrame || mf > tether.HardMaxFrame {
					return 125
				}
				maxFrame = mf
			}
		default:
			return 125
		}
		ms, err := strconv.ParseInt(leaseArg, 10, 64)
		if err != nil || ms < 1 || ms > tether.HardMaxLease.Milliseconds() {
			return 125
		}
		return watch(time.Duration(ms)*time.Millisecond, boxDeadline, maxFrame)
	case "run":
		if len(args) != 2 && len(args) != 3 {
			return 125
		}
		maxFrame := tether.DefaultMaxFrame
		if len(args) == 3 {
			mf, err := strconv.Atoi(args[2])
			if err != nil || mf < tether.HardMinFrame || mf > tether.HardMaxFrame {
				return 125
			}
			maxFrame = mf
		}
		return run(args[1], maxFrame)
	case "inspect-parent":
		if inspectParent() != nil {
			return 125
		}
		return 0
	case "cli":
		errFD, _, childEnv, _ := prepareStartupChannels()
		if len(args) < 3 || args[1] != "runc" && args[1] != "runsc" {
			writeStartupError(errFD, "invalid cli wrapper arguments")
			return 125
		}
		runtime.LockOSThread()
		if err := confine(args[1], args[2], ""); err != nil {
			writeStartupError(errFD, err.Error())
			return 126
		}
		if err := unix.Exec(args[2], args[2:], childEnv); err != nil {
			writeStartupError(errFD, fmt.Sprintf("exec %s: %v", args[2], err))
			return 126
		}
	case "cli-native":
		errFD, _, childEnv, _ := prepareStartupChannels()
		if len(args) < 4 || args[1] != "runc" && args[1] != "runsc" {
			writeStartupError(errFD, "invalid cli-native wrapper arguments")
			return 125
		}
		runtime.LockOSThread()
		if err := confine(args[1], args[3], args[2]); err != nil {
			writeStartupError(errFD, err.Error())
			return 126
		}
		if err := unix.Exec(args[3], args[3:], childEnv); err != nil {
			writeStartupError(errFD, fmt.Sprintf("exec %s: %v", args[3], err))
			return 126
		}
	case "prog":
		errFD, syncFD, childEnv, syncErr := prepareStartupChannels()
		childEnv = stripProgWrapperEnv(childEnv)
		if len(args) < 4 || args[1] != "runc" && args[1] != "runsc" {
			writeStartupError(errFD, "invalid prog wrapper arguments")
			return 125
		}
		if syncErr != nil {
			writeStartupError(errFD, syncErr.Error())
			return 126
		}
		if err := waitSyncFD(syncFD); err != nil {
			writeStartupError(errFD, err.Error())
			return 126
		}
		runtime.LockOSThread()
		if err := confineProgram(args[1], args[2], args[3]); err != nil {
			writeStartupError(errFD, err.Error())
			return 126
		}
		if err := unix.Exec(args[3], args[3:], childEnv); err != nil {
			writeStartupError(errFD, fmt.Sprintf("exec %s: %v", args[3], err))
			return 126
		}
	}
	return 125
}

// PID 1 exits on the absolute deadline even when every descendant is stalled.
// The kernel then terminates every process in this private PID namespace.
// Warm checkouts can tighten this deadline via the start frame's deadline_ms.
func guard(deadline time.Time, lease string, maxFrame int) int {
	for sig := syscall.Signal(1); sig <= 64; sig++ {
		switch sig {
		case syscall.SIGKILL, syscall.SIGSTOP, syscall.SIGCHLD, syscall.SIGURG:
			continue
		}
		signal.Ignore(sig)
	}
	if !time.Now().Before(deadline) {
		return 124
	}
	timer := guardpipe.NewDeadlineTimer(deadline, time.Now, func() { os.Exit(124) })
	defer timer.Stop()

	tightenR, tightenW, err := os.Pipe()
	if err != nil {
		return 125
	}
	ackR, ackW, err := os.Pipe()
	if err != nil {
		_ = tightenR.Close()
		_ = tightenW.Close()
		return 125
	}
	go func() {
		defer tightenR.Close()
		defer ackW.Close()
		_ = guardpipe.Serve(tightenR, ackW, deadline, timer.Tighten)
	}()

	watchArgs := []string{"watch", strconv.FormatInt(deadline.UnixMilli(), 10), lease}
	if maxFrame != tether.DefaultMaxFrame {
		watchArgs = append(watchArgs, strconv.Itoa(maxFrame))
	}
	child := exec.Command(binary, watchArgs...)
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.ExtraFiles = []*os.File{tightenW, ackR}
	if err := child.Start(); err != nil {
		_ = tightenW.Close()
		_ = ackR.Close()
		return 125
	}
	_ = tightenW.Close()
	_ = ackR.Close()
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 125
		}
		if pid == child.Process.Pid {
			return childExitCode(status)
		}
	}
}

// childExitCode is the exit code guard and watch give for how their child
// ended. A child that was killed gives 137, which with the daemon's record of
// an OOM kill lets the host report the memory limit.
func childExitCode(status unix.WaitStatus) int {
	switch {
	case status.Exited():
		return status.ExitStatus()
	case status.Signaled() && status.Signal() == unix.SIGKILL:
		return 128 + int(unix.SIGKILL)
	}
	return 125
}

func readLines(in io.Reader, maxFrame int) <-chan line {
	return readLinesUntil(in, maxFrame, nil)
}

func readLinesUntil(in io.Reader, maxFrame int, stop <-chan struct{}) <-chan line {
	return tether.ReadBoxLines(in, maxFrame, stop)
}

func openInheritedPipe(fd int, name string) (*os.File, error) {
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("enable nonblocking mode on %s fd %d: %w", name, fd, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, fmt.Errorf("invalid %s descriptor %d", name, fd)
	}
	return f, nil
}

// The watchdog exclusively owns stdin. A stalled runner cannot stall lease expiry
// or attempt deadline enforcement.
func watch(lease time.Duration, boxDeadline time.Time, maxFrame int) int {
	var guardPipe *os.File
	var guardAck *os.File
	if !boxDeadline.IsZero() {
		var err error
		guardPipe, err = openInheritedPipe(3, "guard-deadline")
		if err != nil {
			return 125
		}
		guardAck, err = openInheritedPipe(4, "guard-deadline-ack")
		if err != nil {
			_ = guardPipe.Close()
			return 125
		}
		defer guardPipe.Close()
		defer guardAck.Close()
	}
	var onDeadline func(time.Time, time.Time) error
	if guardPipe != nil && guardAck != nil {
		onDeadline = func(d, ioDeadline time.Time) error {
			err := guardpipe.Install(guardPipe, guardAck, d, ioDeadline)
			closeReqErr := guardPipe.Close()
			closeAckErr := guardAck.Close()
			if err != nil {
				return err
			}
			if closeReqErr != nil {
				return closeReqErr
			}
			return closeAckErr
		}
	}
	runArgs := []string{"run", strconv.FormatInt(lease.Milliseconds(), 10)}
	if maxFrame != tether.DefaultMaxFrame {
		runArgs = append(runArgs, strconv.Itoa(maxFrame))
	}
	child := exec.Command(binary, runArgs...)
	child.Stdout = os.Stdout
	stdin, err := child.StdinPipe()
	if err != nil {
		return 125
	}
	if err = child.Start(); err != nil {
		return 125
	}
	done := make(chan int, 1)
	go func() {
		err := child.Wait()
		code := 125
		var exit *exec.ExitError
		if err == nil {
			code = 0
		} else if errors.As(err, &exit) {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				code = childExitCode(unix.WaitStatus(status))
			}
		}
		done <- code
	}()
	terminate := func() {
		if child.Process != nil {
			_ = child.Process.Kill()
		}
		if guardPipe != nil {
			_ = guardPipe.Close()
		}
		if guardAck != nil {
			_ = guardAck.Close()
		}
	}
	return watchLoopWithLimit(os.Stdin, stdin, lease, boxDeadline, onDeadline, done, time.Now, terminate, maxFrame)
}

func watchLoop(in io.Reader, childStdin io.Writer, lease time.Duration, boxDeadline time.Time, onDeadline func(time.Time) error, done <-chan int) int {
	var wrapped func(time.Time, time.Time) error
	if onDeadline != nil {
		wrapped = func(d, _ time.Time) error { return onDeadline(d) }
	}
	return watchLoopWithClockAndTerminate(in, childStdin, lease, boxDeadline, wrapped, done, time.Now, nil)
}

func watchLoopWithClock(in io.Reader, childStdin io.Writer, lease time.Duration, boxDeadline time.Time, onDeadline func(attemptDeadline, ioDeadline time.Time) error, done <-chan int, now func() time.Time) int {
	return watchLoopWithClockAndTerminate(in, childStdin, lease, boxDeadline, onDeadline, done, now, nil)
}

func watchLoopWithClockAndTerminate(in io.Reader, childStdin io.Writer, lease time.Duration, boxDeadline time.Time, onDeadline func(attemptDeadline, ioDeadline time.Time) error, done <-chan int, now func() time.Time, terminate func()) int {
	return watchLoopWithLimit(in, childStdin, lease, boxDeadline, onDeadline, done, now, terminate, tether.DefaultMaxFrame)
}

// watchLoopWithLimit decodes heartbeat frames against the session's negotiated frame limit.
func watchLoopWithLimit(in io.Reader, childStdin io.Writer, lease time.Duration, boxDeadline time.Time, onDeadline func(attemptDeadline, ioDeadline time.Time) error, done <-chan int, now func() time.Time, terminate func(), maxFrame int) int {
	if now == nil {
		now = time.Now
	}
	stopRead := make(chan struct{})
	defer close(stopRead)
	input := readLinesUntil(in, maxFrame, stopRead)

	wd := tether.NewBoxLease(lease, boxDeadline, now, terminate)
	defer wd.Stop()

	started := false
	seq := 0
	// Preserve frame order while continuing to observe EOF, lease expiry, and attempt deadline.
	queue := make(chan []byte, 8)
	failed := make(chan struct{})
	go func() {
		for raw := range queue {
			if _, err := fmt.Fprintf(childStdin, "%s\n", raw); err != nil {
				close(failed)
				return
			}
		}
	}()
	defer close(queue)
	// ended is the exit code for something that ended the loop, unless the
	// lease or a deadline is over: expiry stops the child and closes the guard
	// pipe, so what they report then is its effect and not the cause.
	ended := func(code int) int {
		if st := wd.Check(); code != 0 && st.Expired {
			return st.Code
		}
		return code
	}
	// inputClosed is the exit code once the child took no more input. A child
	// that ended closes its input before its exit is reaped, so an exit that
	// follows at once is the cause.
	inputClosed := func() int {
		select {
		case code := <-wd.Expired():
			return code
		case code := <-done:
			return ended(code)
		case <-time.After(tether.BoxExitEvidenceWait):
			return ended(125)
		}
	}
	for {
		var msg line
		var ok bool
		select {
		case code := <-wd.Expired():
			return code
		case code := <-done:
			return ended(code)
		case <-failed:
			return inputClosed()
		case msg, ok = <-input:
			if !ok {
				return 0
			}
			if msg.Err != nil {
				return ended(125)
			}
		}
		if st := wd.Check(); st.Expired {
			return st.Code
		}
		if started {
			frame, err := tether.DecodeResponseWithLimit(msg.Raw, maxFrame)
			if err != nil {
				return 125
			}
			if frame.Kind == "heartbeat" {
				if frame.ID != seq+1 {
					return 125
				}
				if code, ok := wd.Renew(); !ok {
					return code
				}
				seq++
			}
		} else {
			start, hasDeadline, err := tether.DecodeStartWithLimit(msg.Raw, maxFrame)
			if err != nil {
				return 125
			}
			if hasDeadline {
				reqDeadline := time.UnixMilli(start.DeadlineMillis)
				if !boxDeadline.IsZero() && reqDeadline.After(boxDeadline) {
					return 125
				}
				st := wd.Check()
				if st.Expired {
					return st.Code
				}
				current := st.Now
				rem := reqDeadline.Sub(current)
				if rem <= 0 {
					return 124
				}
				if !boxDeadline.IsZero() && onDeadline == nil {
					return 125
				}
				if onDeadline != nil {
					ioRem := rem
					if leaseRem := st.LeaseExpiry.Sub(current); leaseRem < ioRem {
						ioRem = leaseRem
					}
					ioDeadline := current.Add(ioRem)
					errCh := make(chan error, 1)
					go func() {
						errCh <- onDeadline(reqDeadline, ioDeadline)
					}()
					var err error
					select {
					case code := <-wd.Expired():
						return code
					case err = <-errCh:
					}
					if err != nil {
						if errors.Is(err, guardpipe.ErrDeadlineExpired) {
							return 124
						}
						afterSt := wd.Check()
						if afterSt.Expired {
							return afterSt.Code
						}
						if errors.Is(err, os.ErrDeadlineExceeded) && !afterSt.Now.Before(reqDeadline) {
							return 124
						}
						return 125
					}
				}
				// Install the attempt deadline and reset the lease watchdog timer
				// atomically inside the owning goroutine so delayed delivery
				// cannot renew across expiry.
				if code, ok := wd.SetAttemptAndRenew(reqDeadline); !ok {
					return code
				}
			} else {
				// Reset the lease watchdog timer when the start frame arrives so pre-started
				// warm boxes receive a full attempt lease from checkout, provided neither
				// the idle lease nor any deadline has elapsed.
				if code, ok := wd.Renew(); !ok {
					return code
				}
			}
			started = true
		}
		// A burst waits here for the child to take it. A stalled child cannot
		// accumulate an unbounded backlog: nothing more is read, so nothing
		// renews the lease, and the lease ends the box.
		select {
		case queue <- msg.Raw:
		case code := <-wd.Expired():
			return code
		case code := <-done:
			return ended(code)
		case <-failed:
			return inputClosed()
		}
	}
}
