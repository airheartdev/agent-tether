//go:build unix

package guardpipe

import (
	"io"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func dupPipeWithNonblock(t *testing.T, f *os.File, nonblock bool) *os.File {
	t.Helper()
	// f.Fd() puts the underlying file into blocking mode (matching exec.Cmd.ExtraFiles
	// inheritance into a child process). Dup it so closing the copy doesn't close f.
	dupFD, err := syscall.Dup(int(f.Fd()))
	require.NoError(t, err)
	syscall.CloseOnExec(dupFD)
	require.NoError(t, syscall.SetNonblock(dupFD, nonblock))
	nf := os.NewFile(uintptr(dupFD), f.Name()+"-dup")
	require.NotNil(t, nf)
	t.Cleanup(func() { _ = nf.Close() })
	return nf
}

func TestInstallBlockingInheritedPipeFailsClosedAndNonblockingHonorsDeadline(t *testing.T) {
	reqR, reqW, err := os.Pipe()
	require.NoError(t, err)
	defer reqR.Close()
	defer reqW.Close()
	ackR, ackW, err := os.Pipe()
	require.NoError(t, err)
	defer ackR.Close()
	defer ackW.Close()

	// Drain reqR so writes never block; never write to ackW (stalled PID 1).
	go func() { _, _ = io.Copy(io.Discard, reqR) }()

	// Blocking inherited descriptors (O_NONBLOCK cleared before os.NewFile) do not
	// support runtime poller deadlines; Install must fail closed with os.ErrNoDeadline
	// instead of ignoring the error and hanging forever on stalled PID 1.
	blockingReq := dupPipeWithNonblock(t, reqW, false)
	blockingAck := dupPipeWithNonblock(t, ackR, false)
	start := time.Now()
	err = Install(blockingReq, blockingAck, time.Now().Add(time.Minute), time.Now().Add(80*time.Millisecond))
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrNoDeadline)
	require.Less(t, time.Since(start), 500*time.Millisecond)

	// Nonblocking inherited descriptors (O_NONBLOCK set before os.NewFile) register
	// with the netpoller and bound a stalled PID 1 within ioDeadline.
	pollableReq := dupPipeWithNonblock(t, reqW, true)
	pollableAck := dupPipeWithNonblock(t, ackR, true)
	start = time.Now()
	err = Install(pollableReq, pollableAck, time.Now().Add(time.Minute), time.Now().Add(80*time.Millisecond))
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Less(t, time.Since(start), time.Second)
}
