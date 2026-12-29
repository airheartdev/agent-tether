package main

import (
	"errors"
	"io"
	"os"
	"syscall"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestAwaitStartSyncTokenFailsClosedUnlessExplicitTokenReceived(t *testing.T) {
	t.Run("explicit_success_byte_authorizes", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		_, err = w.Write([]byte{tether.StartSyncOKByte})
		require.NoError(t, err)
		require.NoError(t, w.Close())

		closed := false
		err = awaitStartSyncToken(r.Read, func() error {
			closed = true
			return r.Close()
		})
		require.NoError(t, err)
		require.True(t, closed)
	})

	t.Run("eof_without_token_fails_closed", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		// Premature supervisor loss / failed AddPID closes write end without writing token.
		require.NoError(t, w.Close())

		closed := false
		err = awaitStartSyncToken(r.Read, func() error {
			closed = true
			return r.Close()
		})
		require.Error(t, err)
		require.True(t, closed)
	})

	t.Run("posix_zero_read_eof_fails_closed", func(t *testing.T) {
		closed := false
		err := awaitStartSyncToken(func([]byte) (int, error) {
			return 0, nil
		}, func() error {
			closed = true
			return nil
		})
		require.Error(t, err)
		require.True(t, closed)
	})

	t.Run("read_error_fails_closed", func(t *testing.T) {
		for _, rerr := range []error{syscall.EBADF, syscall.EIO, syscall.EAGAIN, io.ErrUnexpectedEOF} {
			closed := false
			err := awaitStartSyncToken(func([]byte) (int, error) {
				return 0, rerr
			}, func() error {
				closed = true
				return nil
			})
			require.Error(t, err)
			require.True(t, closed)
		}
	})

	t.Run("unexpected_byte_fails_closed", func(t *testing.T) {
		for _, bad := range []byte{0x00, '0', 'X', '\n'} {
			r, w, err := os.Pipe()
			require.NoError(t, err)
			_, err = w.Write([]byte{bad})
			require.NoError(t, err)
			require.NoError(t, w.Close())

			err = awaitStartSyncToken(r.Read, r.Close)
			require.Error(t, err)
		}
	})

	t.Run("extra_bytes_fail_closed", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		_, err = w.Write([]byte{tether.StartSyncOKByte, tether.StartSyncOKByte})
		require.NoError(t, err)
		require.NoError(t, w.Close())

		err = awaitStartSyncToken(r.Read, r.Close)
		require.Error(t, err)
	})

	t.Run("eintr_retries_until_explicit_token", func(t *testing.T) {
		calls := 0
		err := awaitStartSyncToken(func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				return 0, syscall.EINTR
			}
			p[0] = tether.StartSyncOKByte
			return 1, nil
		}, nil)
		require.NoError(t, err)
		require.Equal(t, 2, calls)
	})

	t.Run("eintr_then_eof_still_fails_closed", func(t *testing.T) {
		calls := 0
		err := awaitStartSyncToken(func([]byte) (int, error) {
			calls++
			if calls == 1 {
				return 0, syscall.EINTR
			}
			return 0, errors.New("broken pipe")
		}, nil)
		require.Error(t, err)
		require.Equal(t, 2, calls)
	})
}

func TestParseStartupChannelsFailsClosedOnInvalidSyncFD(t *testing.T) {
	t.Run("absent_sync_fd_is_optional", func(t *testing.T) {
		var cloexec []int
		errFD, syncFD, clean, syncErr := parseStartupChannels(
			[]string{"FOO=bar", tether.StartupErrorFDEnv + "=3"},
			func(fd int) { cloexec = append(cloexec, fd) },
		)
		require.NoError(t, syncErr)
		require.Equal(t, 3, errFD)
		require.Equal(t, -1, syncFD)
		require.Equal(t, []string{"FOO=bar"}, clean)
		require.Equal(t, []int{3}, cloexec)
	})

	t.Run("valid_sync_fd_parsed_and_stripped", func(t *testing.T) {
		var cloexec []int
		errFD, syncFD, clean, syncErr := parseStartupChannels(
			[]string{"A=1", tether.StartupErrorFDEnv + "=3", tether.StartSyncFDEnv + "=4", "B=2"},
			func(fd int) { cloexec = append(cloexec, fd) },
		)
		require.NoError(t, syncErr)
		require.Equal(t, 3, errFD)
		require.Equal(t, 4, syncFD)
		require.Equal(t, []string{"A=1", "B=2"}, clean)
		require.Equal(t, []int{3, 4}, cloexec)
	})

	for _, tc := range []struct {
		name string
		env  []string
	}{
		{"empty_value", []string{tether.StartSyncFDEnv + "="}},
		{"non_numeric", []string{tether.StartSyncFDEnv + "=abc"}},
		{"negative", []string{tether.StartSyncFDEnv + "=-1"}},
		{"stdin", []string{tether.StartSyncFDEnv + "=0"}},
		{"stderr", []string{tether.StartSyncFDEnv + "=2"}},
		{"duplicate", []string{tether.StartSyncFDEnv + "=4", tether.StartSyncFDEnv + "=5"}},
		{"collides_with_err_fd", []string{tether.StartupErrorFDEnv + "=3", tether.StartSyncFDEnv + "=3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, syncFD, _, syncErr := parseStartupChannels(tc.env, func(int) {})
			require.Error(t, syncErr)
			require.Equal(t, -1, syncFD)
		})
	}
}

func TestStripProgWrapperEnv(t *testing.T) {
	in := []string{
		"HOME=/scratch",
		"GOMAXPROCS=1",
		"PYTHONPATH=/scratch/.tether_lib",
		"GODEBUG=updatemaxprocs=0",
		"TETHER_TOOL_SOCKET=/scratch/.tether_sock/t.sock",
	}
	got := stripProgWrapperEnv(in)
	require.Equal(t, []string{
		"HOME=/scratch",
		"PYTHONPATH=/scratch/.tether_lib",
		"TETHER_TOOL_SOCKET=/scratch/.tether_sock/t.sock",
	}, got)
}
