//go:build unix

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// opening a FIFO attachment inside an allowlisted directory must not block
// before the regular-file check.
func TestCLINonblockingFIFOAttachmentRejected(t *testing.T) {
	allowDir := t.TempDir()
	fifoPath := filepath.Join(allowDir, "pipe.txt")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0600))

	payload := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"fifo-1","kind":"document","media_type":"text/plain","path":%q}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, fifoPath)

	done := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		done <- execute(t.Context(), []string{
			"-profile", "nonexistent",
			"-image", "sha256:" + strings.Repeat("a", 64),
			"-endpoint", "http://127.0.0.1:8080/model",
			"-attachment-dir", allowDir,
			"-timeout", "2s",
		}, strings.NewReader(payload), &out)
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, tether.ErrInput)
	case <-time.After(300 * time.Millisecond):
		// Unblock any stalled open(O_RDONLY) on the FIFO so the goroutine exits cleanly.
		if w, err := os.OpenFile(fifoPath, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("execute blocked while opening FIFO attachment path")
	}
}
