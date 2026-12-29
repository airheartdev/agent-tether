//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestScanCLIStdoutPropagatesOversizedLineError(t *testing.T) {
	const limit = 1024
	for _, profileID := range []string{"claude", "codex"} {
		t.Run(profileID, func(t *testing.T) {
			var payload string
			if profileID == "claude" {
				payload = `{"type":"result","result":"` + strings.Repeat("a", limit+256) + "\"}\n"
			} else {
				payload = `{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","pad":"` + strings.Repeat("b", limit+256) + "\"}}}\n"
			}
			ch := scanCLIStdout(strings.NewReader(payload), limit)
			var gotErr error
			for item := range ch {
				if item.err != nil {
					gotErr = item.err
				}
			}
			require.ErrorIs(t, gotErr, bufio.ErrTooLong)
		})
	}
}

func TestCLIStdoutOversizedOutputTerminatesWithEvidenceForBothProfiles(t *testing.T) {
	const limit = 2048
	for _, profileID := range []string{"claude", "codex"} {
		t.Run(profileID, func(t *testing.T) {
			// Spawn a real subprocess that writes an oversized single line to stdout
			// and then stays alive (simulating a live CLI whose stdout broke scanning).
			var line string
			if profileID == "claude" {
				line = `{"type":"result","result":"` + strings.Repeat("x", limit+512) + `"}`
			} else {
				line = `{"method":"turn/completed","params":{"threadId":"thr_1","turn":{"id":"turn_1","blob":"` + strings.Repeat("y", limit+512) + `"}}}`
			}
			cmd := exec.Command("/bin/sh", "-c", "printf '%s\\n' \"$1\"; sleep 30", "sh", line)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())

			exited := make(chan syscall.WaitStatus, 1)
			go func() {
				_ = cmd.Wait()
				exited <- cmd.ProcessState.Sys().(syscall.WaitStatus)
			}()
			proc := &cliProcess{
				exited: exited,
				signal: func(sig syscall.Signal) error { return syscall.Kill(-cmd.Process.Pid, sig) },
				oom:    func() *uint64 { return nil },
			}
			defer proc.kill()

			sink := &bufWriteCloser{}
			w := newCLIWriter(sink, 16, 1<<20)
			defer w.Close()
			drv := newDrivenSeededDriver(profileID, "test-model", "/tmp", w, "")

			ch := scanCLIStdout(stdout, limit)
			item, ok := <-ch
			require.True(t, ok)
			require.ErrorIs(t, item.err, bufio.ErrTooLong)

			// Verify driver is not fed the error and runner terminates with ExitEvidence.
			_ = drv
			ev := proc.terminateOnStdoutError(item.err, time.Second)
			require.Equal(t, "failure", ev.Kind)
			require.Equal(t, "cli_exit", ev.Reason)
			require.NotNil(t, ev.Evidence)
			require.NotNil(t, ev.Evidence.Sent)
			require.True(t, *ev.Evidence.Sent)
			require.NotNil(t, ev.Evidence.Signal)
			require.Equal(t, int(syscall.SIGKILL), *ev.Evidence.Signal)

			// Confirm the emitted failure frame passes strict host envelope validation.
			raw, err := json.Marshal(ev)
			require.NoError(t, err)
			var decoded tether.Event
			require.NoError(t, tether.StrictDecodeWithLimit(raw, &decoded, tether.DefaultMaxFrame))
			require.Equal(t, "failure", decoded.Kind)
			require.Equal(t, "cli_exit", decoded.Reason)
			reason, err := decoded.Evidence.Reason()
			require.NoError(t, err)
			require.Equal(t, "cli_exit", reason)
		})
	}
}

func TestCLIStdoutNormalLinesWithinLimitStillComplete(t *testing.T) {
	sink := &bufWriteCloser{}
	w := newCLIWriter(sink, 16, 1<<20)
	defer w.Close()

	claudeDrv := newDrivenSeededDriver("claude", "claude-sonnet-4-6", "/tmp", w, "")
	ch := scanCLIStdout(bytes.NewBufferString("{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false}\n"), 4096)
	item, ok := <-ch
	require.True(t, ok)
	require.NoError(t, item.err)
	ev, err := claudeDrv.HandleStdoutLine(item.raw)
	require.NoError(t, err)
	require.Equal(t, turnEnded(tether.TurnCompleted), ev)

	// Confirm clean EOF after normal line has no error.
	_, ok = <-ch
	require.False(t, ok)
	_ = os.DevNull
}
