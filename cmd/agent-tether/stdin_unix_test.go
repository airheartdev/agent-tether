//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func getFileStatusFlags(t *testing.T, f *os.File) int {
	t.Helper()
	raw, err := f.SyscallConn()
	require.NoError(t, err)
	var flags int
	var fcntlErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		flags, fcntlErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}))
	require.NoError(t, fcntlErr)
	return flags
}

func TestPrepareInterruptibleStdinOnBlockingPipe(t *testing.T) {
	var fds [2]int
	require.NoError(t, unix.Pipe(fds[:]))
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])

	siblingFD, err := unix.FcntlInt(uintptr(fds[0]), unix.F_DUPFD_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(siblingFD)

	blockingStdin := os.NewFile(uintptr(fds[0]), "blocking-stdin")
	defer blockingStdin.Close()
	pw := os.NewFile(uintptr(fds[1]), "blocking-stdin-writer")
	defer pw.Close()

	beforeFlags := getFileStatusFlags(t, blockingStdin)
	require.Zero(t, beforeFlags&unix.O_NONBLOCK, "pipe must start in blocking mode")

	stdin, cleanup, err := prepareInterruptibleStdin(blockingStdin)
	require.NoError(t, err)
	_, ok := stdin.(*pollFileReader)
	require.True(t, ok, "blocking pipe must be wrapped in pollFileReader")

	duringFlags := getFileStatusFlags(t, blockingStdin)
	siblingDuringFlags, err := unix.FcntlInt(uintptr(siblingFD), unix.F_GETFL, 0)
	require.NoError(t, err)
	require.Equal(t, beforeFlags, duringFlags, "prepareInterruptibleStdin must not mutate file status flags on original fd")
	require.Equal(t, beforeFlags, siblingDuringFlags, "prepareInterruptibleStdin must not mutate shared file status flags on sibling fd")

	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)

	done := make(chan error, 1)
	go func() {
		_, rErr := readCLIInput(ctx, stdin, nil)
		done <- rErr
	}()

	time.AfterFunc(30*time.Millisecond, func() { cancel(tether.ErrLease) })

	select {
	case err := <-done:
		require.ErrorIs(t, err, tether.ErrLease)
	case <-time.After(2 * time.Second):
		_ = pw.Close()
		cleanup()
		t.Fatal("prepareInterruptibleStdin did not make blocking pipe stdin interruptible on cancel")
	}

	cleanup()

	afterFlags := getFileStatusFlags(t, blockingStdin)
	siblingAfterFlags, err := unix.FcntlInt(uintptr(siblingFD), unix.F_GETFL, 0)
	require.NoError(t, err)
	require.Equal(t, beforeFlags, afterFlags, "cleanup must preserve original fd file status flags")
	require.Equal(t, beforeFlags, siblingAfterFlags, "cleanup must preserve sibling fd file status flags")

	// Original descriptor must remain open and usable by its owner.
	_, err = pw.Write([]byte("x"))
	require.NoError(t, err)
	buf := make([]byte, 1)
	n, err := blockingStdin.Read(buf)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, byte('x'), buf[0])
}

func TestPrepareInterruptibleStdinPreservesNonblockingPipeFlags(t *testing.T) {
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	defer pw.Close()
	defer pr.Close()

	beforeFlags := getFileStatusFlags(t, pr)
	require.NotZero(t, beforeFlags&unix.O_NONBLOCK, "os.Pipe should start in non-blocking mode")

	stdin, cleanup, err := prepareInterruptibleStdin(pr)
	require.NoError(t, err)
	_, ok := stdin.(*pollFileReader)
	require.True(t, ok, "non-blocking pipe must be wrapped in pollFileReader")

	duringFlags := getFileStatusFlags(t, pr)
	require.Equal(t, beforeFlags, duringFlags, "prepareInterruptibleStdin must preserve O_NONBLOCK on already non-blocking fd")

	go func() {
		_, _ = io.WriteString(pw, `{"instructions":"Read","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)
		_ = pw.Close()
	}()

	in, err := readCLIInput(t.Context(), stdin, nil)
	require.NoError(t, err)
	require.Equal(t, "claude-sonnet-4-6", in.Model)

	cleanup()

	afterFlags := getFileStatusFlags(t, pr)
	require.Equal(t, beforeFlags, afterFlags, "cleanup must preserve O_NONBLOCK on already non-blocking fd")
}

func TestPrepareInterruptibleStdinSocketRegularFileAndDevNull(t *testing.T) {
	t.Run("blocking_socket_interrupts_without_mutating_flags", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		require.NoError(t, err)
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])

		rFile := os.NewFile(uintptr(fds[0]), "sock-read")
		defer rFile.Close()
		wFile := os.NewFile(uintptr(fds[1]), "sock-write")
		defer wFile.Close()

		beforeFlags := getFileStatusFlags(t, rFile)
		require.Zero(t, beforeFlags&unix.O_NONBLOCK)

		stdin, cleanup, err := prepareInterruptibleStdin(rFile)
		require.NoError(t, err)
		defer cleanup()
		_, ok := stdin.(*pollFileReader)
		require.True(t, ok, "blocking socket must be wrapped in pollFileReader")

		require.Equal(t, beforeFlags, getFileStatusFlags(t, rFile))

		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		done := make(chan error, 1)
		go func() {
			_, rErr := readCLIInput(ctx, stdin, nil)
			done <- rErr
		}()
		time.AfterFunc(30*time.Millisecond, func() { cancel(tether.ErrLease) })

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrLease)
		case <-time.After(2 * time.Second):
			_ = wFile.Close()
			t.Fatal("blocking socket stdin did not interrupt on cancel")
		}

		cleanup()
		require.Equal(t, beforeFlags, getFileStatusFlags(t, rFile))
	})

	t.Run("regular_file_reads_full_input_and_preserves_flags", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "stdin-*.json")
		require.NoError(t, err)
		defer f.Close()
		_, err = io.WriteString(f, `{"instructions":"Read","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)
		require.NoError(t, err)
		_, err = f.Seek(0, io.SeekStart)
		require.NoError(t, err)

		beforeFlags := getFileStatusFlags(t, f)
		stdin, cleanup, err := prepareInterruptibleStdin(f)
		require.NoError(t, err)
		_, ok := stdin.(*pollFileReader)
		require.True(t, ok, "regular file must be wrapped in pollFileReader")
		in, err := readCLIInput(t.Context(), stdin, nil)
		cleanup()
		require.NoError(t, err)
		require.Equal(t, "claude-sonnet-4-6", in.Model)
		require.Equal(t, beforeFlags, getFileStatusFlags(t, f))
	})

	t.Run("dev_null_returns_eof_cleanly", func(t *testing.T) {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		defer f.Close()

		beforeFlags := getFileStatusFlags(t, f)
		stdin, cleanup, err := prepareInterruptibleStdin(f)
		require.NoError(t, err)
		rd, ok := stdin.(readDeadliner)
		require.True(t, ok, "/dev/null must be wrapped in a deadline-capable reader")
		require.NoError(t, rd.SetReadDeadline(time.Time{}))
		buf := make([]byte, 16)
		n, err := stdin.Read(buf)
		cleanup()
		require.Equal(t, 0, n)
		require.ErrorIs(t, err, io.EOF)
		require.Equal(t, beforeFlags, getFileStatusFlags(t, f))
	})
}

func TestPrepareInterruptibleStdinRejectsUnsupportedDescriptors(t *testing.T) {
	t.Run("nil_file", func(t *testing.T) {
		stdin, cleanup, err := prepareInterruptibleStdin(nil)
		cleanup()
		require.Nil(t, stdin)
		require.ErrorIs(t, err, tether.ErrConfig)
	})

	t.Run("closed_file", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "closed-*")
		require.NoError(t, err)
		require.NoError(t, f.Close())

		stdin, cleanup, err := prepareInterruptibleStdin(f)
		cleanup()
		require.Nil(t, stdin)
		require.ErrorIs(t, err, tether.ErrConfig)
	})

	t.Run("directory", func(t *testing.T) {
		d, err := os.Open(t.TempDir())
		require.NoError(t, err)
		defer d.Close()

		stdin, cleanup, err := prepareInterruptibleStdin(d)
		cleanup()
		require.Nil(t, stdin)
		require.ErrorIs(t, err, tether.ErrConfig)
	})

	t.Run("raw_blocking_pipe_rejected_by_execute_and_readAllContext", func(t *testing.T) {
		var fds [2]int
		require.NoError(t, unix.Pipe(fds[:]))
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])

		blockingPipe := os.NewFile(uintptr(fds[0]), "raw-blocking-pipe")
		defer blockingPipe.Close()
		pw := os.NewFile(uintptr(fds[1]), "raw-blocking-writer")
		defer pw.Close()

		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			done <- execute(t.Context(), []string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-timeout", "80ms",
			}, blockingPipe, &out)
		}()

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrConfig)
			require.ErrorIs(t, err, os.ErrNoDeadline)
		case <-time.After(500 * time.Millisecond):
			_ = pw.Close()
			t.Fatal("execute blocked on raw blocking pipe without prepareInterruptibleStdin")
		}

		_, err := readAllContext(t.Context(), blockingPipe, 1024)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.ErrorIs(t, err, os.ErrNoDeadline)
	})
}

func TestCLIExecutableStdinCancellationAndFlagPreservation(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "agent-tether")
	testbin.Build(t, binPath, ".", "-h")

	baseArgs := []string{
		"-profile", "nonexistent",
		"-image", "sha256:" + strings.Repeat("a", 64),
		"-endpoint", "http://127.0.0.1:8080/model",
	}

	t.Run("timeout_cancels_stalled_blocking_pipe_and_preserves_flags", func(t *testing.T) {
		var fds [2]int
		require.NoError(t, unix.Pipe(fds[:]))
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])

		rFile := os.NewFile(uintptr(fds[0]), "exec-stdin-r")
		defer rFile.Close()
		wFile := os.NewFile(uintptr(fds[1]), "exec-stdin-w")
		defer wFile.Close()

		beforeFlags := getFileStatusFlags(t, rFile)
		require.Zero(t, beforeFlags&unix.O_NONBLOCK)

		args := append(append([]string(nil), baseArgs...), "-timeout", "100ms")
		cmd := exec.Command(binPath, args...)
		cmd.Stdin = rFile
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		require.NoError(t, cmd.Start())

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()

		select {
		case err := <-waitCh:
			var exitErr *exec.ExitError
			require.True(t, errors.As(err, &exitErr), "expected non-zero exit error, got %v", err)
			require.Equal(t, 1, exitErr.ExitCode())
			require.Contains(t, stderr.String(), "Attempt failed")
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
			t.Fatal("agent-tether executable did not exit on -timeout with stalled blocking pipe stdin")
		}

		require.Equal(t, beforeFlags, getFileStatusFlags(t, rFile), "executable must not mutate shared O_NONBLOCK on stdin pipe")
	})

	for _, tc := range []struct {
		name string
		sig  syscall.Signal
	}{
		{name: "sigint_cancels_stalled_blocking_pipe_and_preserves_flags", sig: syscall.SIGINT},
		{name: "sigterm_cancels_stalled_blocking_pipe_and_preserves_flags", sig: syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fds [2]int
			require.NoError(t, unix.Pipe(fds[:]))
			unix.CloseOnExec(fds[0])
			unix.CloseOnExec(fds[1])

			rFile := os.NewFile(uintptr(fds[0]), "exec-sig-stdin-r")
			defer rFile.Close()
			wFile := os.NewFile(uintptr(fds[1]), "exec-sig-stdin-w")
			defer wFile.Close()

			beforeFlags := getFileStatusFlags(t, rFile)
			require.Zero(t, beforeFlags&unix.O_NONBLOCK)

			args := append(append([]string(nil), baseArgs...), "-timeout", "30s")
			cmd := exec.Command(binPath, args...)
			cmd.Stdin = rFile
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			require.NoError(t, cmd.Start())

			// Write >64 KiB (larger than the kernel pipe buffer, smaller than
			// maxCLIEnvelopeBytes) of incomplete JSON so returning from Write
			// proves the child has installed signal.NotifyContext and is
			// actively reading stdin inside scanCLIInput.
			partial := `{"instructions":"` + strings.Repeat("a", 160<<10)
			writeDone := make(chan error, 1)
			go func() {
				_, wErr := io.WriteString(wFile, partial)
				writeDone <- wErr
			}()
			select {
			case err := <-writeDone:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal("timed out waiting for executable to begin reading stdin")
			}

			require.Equal(t, beforeFlags, getFileStatusFlags(t, rFile), "executable must not mutate shared O_NONBLOCK while reading stdin")
			require.NoError(t, cmd.Process.Signal(tc.sig))

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()

			select {
			case err := <-waitCh:
				var exitErr *exec.ExitError
				require.True(t, errors.As(err, &exitErr), "expected clean exit code 1 from signal.NotifyContext, got %v", err)
				require.Equal(t, 1, exitErr.ExitCode(), "expected exit code 1 (handled signal, not default termination); stderr=%q", stderr.String())
				require.Contains(t, stderr.String(), "Attempt failed")
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-waitCh
				t.Fatalf("agent-tether executable did not exit on %v with stalled blocking pipe stdin", tc.sig)
			}

			require.Equal(t, beforeFlags, getFileStatusFlags(t, rFile), "executable must preserve shared O_NONBLOCK after signal exit")
		})
	}

	t.Run("directory_stdin_rejected_while_help_still_succeeds", func(t *testing.T) {
		dirFile, err := os.Open(t.TempDir())
		require.NoError(t, err)
		defer dirFile.Close()

		cmd := exec.CommandContext(t.Context(), binPath, append(append([]string(nil), baseArgs...), "-timeout", "1s")...)
		cmd.Stdin = dirFile
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err = cmd.Run()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr))
		require.Equal(t, 1, exitErr.ExitCode())
		require.Contains(t, stderr.String(), "Attempt failed")

		helpCmd := exec.CommandContext(t.Context(), binPath, "-h")
		helpCmd.Stdin = dirFile
		require.NoError(t, helpCmd.Run())
	})
}
