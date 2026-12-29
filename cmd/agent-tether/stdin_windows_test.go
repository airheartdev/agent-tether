//go:build windows

package main

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestPrepareInterruptibleStdinWindowsPipeAndFile(t *testing.T) {
	t.Run("regular_file_attachment_free", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "stdin-win-*.json")
		require.NoError(t, err)
		defer f.Close()
		_, err = io.WriteString(f, `{"instructions":"Read","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)
		require.NoError(t, err)
		_, err = f.Seek(0, io.SeekStart)
		require.NoError(t, err)

		stdin, cleanup, err := prepareInterruptibleStdin(f)
		require.NoError(t, err)
		defer cleanup()
		_, ok := stdin.(*windowsStdinReader)
		require.True(t, ok, "Windows regular file stdin must be wrapped in windowsStdinReader")

		in, err := readCLIInput(t.Context(), stdin, nil)
		require.NoError(t, err)
		require.Equal(t, "claude-sonnet-4-6", in.Model)
	})

	t.Run("anonymous_pipe_reads_and_interrupts_on_cancel", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pr.Close()
		defer pw.Close()

		stdin, cleanup, err := prepareInterruptibleStdin(pr)
		require.NoError(t, err)
		defer cleanup()
		_, ok := stdin.(*windowsStdinReader)
		require.True(t, ok, "Windows anonymous pipe stdin must be wrapped in windowsStdinReader")

		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		done := make(chan error, 1)
		go func() {
			_, rErr := readCLIInput(ctx, stdin, nil)
			done <- rErr
		}()

		time.AfterFunc(40*time.Millisecond, func() { cancel(tether.ErrLease) })

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrLease)
		case <-time.After(3 * time.Second):
			_ = pw.Close()
			t.Fatal("Windows anonymous pipe stdin did not interrupt on cancel")
		}
	})

	t.Run("nul_device_returns_eof", func(t *testing.T) {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		defer f.Close()

		stdin, cleanup, err := prepareInterruptibleStdin(f)
		require.NoError(t, err)
		defer cleanup()

		rd, ok := stdin.(readDeadliner)
		require.True(t, ok)
		require.NoError(t, rd.SetReadDeadline(time.Time{}))
		buf := make([]byte, 16)
		n, err := stdin.Read(buf)
		require.Equal(t, 0, n)
		require.ErrorIs(t, err, io.EOF)
	})
}
