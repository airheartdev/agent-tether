// Command agent-tether-runner isolates the agent and relays framed requests to its host.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"golang.org/x/sys/unix"
)

const binary = "/agent-tether-runner"

func main() { os.Exit(entry(os.Args[1:])) }
func entry(args []string) int {
	if len(args) == 0 {
		return relay()
	}
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		return 125
	}
	switch args[0] {
	case "guard":
		if len(args) != 3 || os.Getpid() != 1 {
			return 125
		}
		deadline, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || deadline <= time.Now().UnixMilli() {
			return 124
		}
		return guard(time.UnixMilli(deadline), args[2])
	case "watch":
		if len(args) != 2 {
			return 125
		}
		ms, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || ms < 1 || ms > 300000 {
			return 125
		}
		return watch(time.Duration(ms) * time.Millisecond)
	case "run":
		if len(args) != 2 {
			return 125
		}
		return run(args[1])
	case "inspect-parent":
		if inspectParent() != nil {
			return 125
		}
		return 0
	case "cli":
		if len(args) < 3 || args[1] != "runc" && args[1] != "runsc" {
			return 125
		}
		runtime.LockOSThread()
		if err := confine(args[1], args[2]); err != nil {
			return 126
		}
		if err := unix.Exec(args[2], args[2:], os.Environ()); err != nil {
			return 126
		}
	}
	return 125
}

// PID 1 exits on the absolute deadline even when every descendant is stalled.
// The kernel then terminates every process in this private PID namespace.
func guard(deadline time.Time, lease string) int {
	for sig := syscall.Signal(1); sig <= 64; sig++ {
		switch sig {
		case syscall.SIGKILL, syscall.SIGSTOP, syscall.SIGCHLD, syscall.SIGURG:
			continue
		}
		signal.Ignore(sig)
	}
	timer := time.AfterFunc(time.Until(deadline), func() { os.Exit(124) })
	defer timer.Stop()
	child := exec.Command(binary, "watch", lease)
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	if err := child.Start(); err != nil {
		return 125
	}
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
			if status.Exited() {
				return status.ExitStatus()
			}
			return 125
		}
	}
}

type line struct {
	raw []byte
	err error
}

func readLines(in *os.File) <-chan line {
	ch := make(chan line)
	go func() {
		defer close(ch)
		scan := bufio.NewScanner(in)
		scan.Buffer(make([]byte, 8192), tether.MaxFrame+1)
		for scan.Scan() {
			ch <- line{raw: bytes.Clone(scan.Bytes())}
		}
		if err := scan.Err(); err != nil {
			ch <- line{err: err}
		}
	}()
	return ch
}

// The watchdog exclusively owns stdin. A stalled runner cannot stall lease expiry.
func watch(lease time.Duration) int {
	child := exec.Command(binary, "run", strconv.FormatInt(lease.Milliseconds(), 10))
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
		if child.Wait() == nil {
			done <- 0
		} else {
			done <- 125
		}
	}()
	input := readLines(os.Stdin)
	deadline := time.NewTimer(lease)
	defer deadline.Stop()
	started := false
	seq := 0
	// Preserve frame order while continuing to observe EOF and lease expiry.
	queue := make(chan []byte, 8)
	failed := make(chan struct{})
	go func() {
		for raw := range queue {
			if _, err := fmt.Fprintf(stdin, "%s\n", raw); err != nil {
				close(failed)
				return
			}
		}
	}()
	defer close(queue)
	for {
		var msg line
		var ok bool
		select {
		case <-deadline.C:
			return 123
		case code := <-done:
			return code
		case <-failed:
			return 125
		case msg, ok = <-input:
			if !ok {
				return 0
			}
			if msg.err != nil {
				return 125
			}
		}
		if started {
			frame, err := tether.DecodeResponse(msg.raw)
			if err != nil {
				return 125
			}
			if frame.Kind == "heartbeat" {
				if frame.ID != seq+1 {
					return 125
				}
				seq++
				deadline.Reset(lease)
			}
		} else {
			started = true
		}
		select {
		case queue <- msg.raw:
		default:
			// A stalled child cannot accumulate an unbounded backlog.
			return 125
		}
	}
}
