package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

func TestPrepareInterruptibleStdinFilesPipesAndErrors(t *testing.T) {
	const attachmentFreeJSON = `{"instructions":"Summarize.","parts":["Hello"],"model":"claude-sonnet-4-6","max_tokens":256,"max_turns":2,"tools":[]}`
	digest := "sha256:" + strings.Repeat("a", 64)

	runEndToEnd := func(t *testing.T, stdin io.Reader) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Text":"Done."}`)
		}))
		defer srv.Close()

		peer := make(chan net.Conn, 1)
		buildProfile := func(id string, rt tether.AdmittedRuntime, _ string, cfg tether.Config) (tether.Profile, error) {
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: rt,
				Config:  cfg,
				Starter: pipeStarter{peer: peer},
				Codec:   plainTestCodec{},
			}, nil
		}

		var stdout bytes.Buffer
		done := make(chan error, 1)
		go func() {
			done <- executeWithOptions(t.Context(), []string{
				"-profile", "claude",
				"-image", digest,
				"-runtime", "runsc",
				"-endpoint", srv.URL,
				"-timeout", "5s",
			}, stdin, &stdout, runOptions{profileLoader: buildProfile})
		}()

		conn := <-peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		require.Empty(t, start.Input.Attachments)

		_, err := io.WriteString(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`+"\n")
		require.NoError(t, err)
		var reply tether.Response
		require.NoError(t, dec.Decode(&reply))
		require.Equal(t, "reply", reply.Kind)
		require.True(t, reply.Final)

		_, err = io.WriteString(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
		require.NoError(t, err)
		require.NoError(t, <-done)

		var res map[string]any
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &res))
		require.Equal(t, "Done.", res["Text"])
	}

	t.Run("redirected_regular_file_runs_attachment_free_attempt", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "stdin-file-*.json")
		require.NoError(t, err)
		defer f.Close()
		_, err = io.WriteString(f, attachmentFreeJSON)
		require.NoError(t, err)
		_, err = f.Seek(0, io.SeekStart)
		require.NoError(t, err)

		stdin, cleanup, err := prepareInterruptibleStdin(f)
		require.NoError(t, err)
		defer cleanup()

		runEndToEnd(t, stdin)
	})

	t.Run("redirected_pipe_runs_attachment_free_attempt", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pr.Close()

		stdin, cleanup, err := prepareInterruptibleStdin(pr)
		require.NoError(t, err)
		defer cleanup()

		go func() {
			_, _ = io.WriteString(pw, attachmentFreeJSON)
			_ = pw.Close()
		}()

		runEndToEnd(t, stdin)
	})

	t.Run("stalled_pipe_interrupts_on_timeout_and_cancel", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pr.Close()
		defer pw.Close()

		stdin, cleanup, err := prepareInterruptibleStdin(pr)
		require.NoError(t, err)
		defer cleanup()

		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, rErr := readCLIInput(ctx, stdin, nil)
			done <- rErr
		}()

		select {
		case err := <-done:
			require.ErrorIs(t, err, context.DeadlineExceeded)
		case <-time.After(3 * time.Second):
			_ = pw.Close()
			t.Fatal("stalled pipe stdin did not interrupt on timeout")
		}
	})

	t.Run("invalid_descriptors_rejected", func(t *testing.T) {
		stdin, cleanup, err := prepareInterruptibleStdin(nil)
		cleanup()
		require.Nil(t, stdin)
		require.ErrorIs(t, err, tether.ErrConfig)

		f, err := os.CreateTemp(t.TempDir(), "closed-*")
		require.NoError(t, err)
		require.NoError(t, f.Close())
		stdin, cleanup, err = prepareInterruptibleStdin(f)
		cleanup()
		require.Nil(t, stdin)
		require.ErrorIs(t, err, tether.ErrConfig)

		d, err := os.Open(t.TempDir())
		require.NoError(t, err)
		defer d.Close()
		stdin, cleanup, err = prepareInterruptibleStdin(d)
		cleanup()
		require.Nil(t, stdin)
		require.ErrorIs(t, err, tether.ErrConfig)
	})
}

func TestCLIExecutableRedirectedFilesAndPipes(t *testing.T) {
	binName := "agent-tether"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	testbin.Build(t, binPath, ".", "-h")

	digest := "sha256:" + strings.Repeat("a", 64)
	// Valid attachment-free JSON: with a stalled fake Docker daemon on PATH the
	// executable gets past stdin ingestion and callback validation, then times
	// out in the daemon probe. stderr reports code=timeout ONLY if stdin was
	// accepted and decoded; a rejected stdin would report code=config.
	stalledDocker := buildStalledFakeDocker(t)
	stalledEnv := append(os.Environ(), "PATH="+stalledDocker+string(os.PathListSeparator)+os.Getenv("PATH"))
	toolPath := filepath.Join(t.TempDir(), "lookup")
	const jsonWithTool = `{"instructions":"Summarize.","parts":["Hello"],"model":"claude-sonnet-4-6","max_tokens":256,"max_turns":2,"tools":[{"name":"lookup","description":"Look up.","schema":{"type":"object"}}]}`
	const jsonNoTools = `{"instructions":"Summarize.","parts":["Hello"],"model":"claude-sonnet-4-6","max_tokens":256,"max_turns":2,"tools":[]}`

	t.Run("redirected_regular_file_with_tool_accepted_through_stdin", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "exec-stdin-*.json")
		require.NoError(t, err)
		defer f.Close()
		_, err = io.WriteString(f, jsonWithTool)
		require.NoError(t, err)
		_, err = f.Seek(0, io.SeekStart)
		require.NoError(t, err)

		cmd := exec.CommandContext(t.Context(), binPath,
			"-profile", "claude",
			"-image", digest,
			"-endpoint", "http://127.0.0.1:8080/model",
			"-tool", toolPath,
			"-timeout", "1s",
		)
		cmd.Env = stalledEnv
		cmd.Stdin = f
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err = cmd.Run()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr))
		require.Equal(t, 1, exitErr.ExitCode())
		require.Contains(t, stderr.String(), "Attempt failed (code=timeout",
			"redirected regular file stdin should pass ingestion and reach the daemon probe; stderr=%q", stderr.String())
	})

	t.Run("redirected_regular_file_attachment_free_no_tools_accepted_through_stdin", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "exec-stdin-notools-*.json")
		require.NoError(t, err)
		defer f.Close()
		_, err = io.WriteString(f, jsonNoTools)
		require.NoError(t, err)
		_, err = f.Seek(0, io.SeekStart)
		require.NoError(t, err)

		cmd := exec.CommandContext(t.Context(), binPath,
			"-profile", "claude",
			"-image", digest,
			"-endpoint", "http://127.0.0.1:8080/model",
			"-timeout", "1s",
		)
		cmd.Env = stalledEnv
		cmd.Stdin = f
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err = cmd.Run()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr))
		require.Equal(t, 1, exitErr.ExitCode())
		require.Contains(t, stderr.String(), "Attempt failed (code=timeout",
			"attachment-free regular file stdin should pass ingestion and reach the daemon probe; stderr=%q", stderr.String())
	})

	t.Run("redirected_pipe_accepted_through_stdin", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pr.Close()

		cmd := exec.CommandContext(t.Context(), binPath,
			"-profile", "claude",
			"-image", digest,
			"-endpoint", "http://127.0.0.1:8080/model",
			"-tool", toolPath,
			"-timeout", "1s",
		)
		cmd.Env = stalledEnv
		cmd.Stdin = pr
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		require.NoError(t, cmd.Start())

		_, err = io.WriteString(pw, jsonWithTool)
		require.NoError(t, err)
		require.NoError(t, pw.Close())

		err = cmd.Wait()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr))
		require.Equal(t, 1, exitErr.ExitCode())
		require.Contains(t, stderr.String(), "Attempt failed (code=timeout",
			"redirected pipe stdin should pass ingestion and reach the daemon probe; stderr=%q", stderr.String())
	})

	t.Run("stalled_pipe_exits_on_timeout", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pr.Close()
		defer pw.Close()

		cmd := exec.Command(binPath,
			"-profile", "nonexistent",
			"-image", digest,
			"-endpoint", "http://127.0.0.1:8080/model",
			"-timeout", "100ms",
		)
		cmd.Stdin = pr
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		require.NoError(t, cmd.Start())

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()

		select {
		case err := <-waitCh:
			var exitErr *exec.ExitError
			require.True(t, errors.As(err, &exitErr))
			require.Equal(t, 1, exitErr.ExitCode())
			require.Contains(t, stderr.String(), "Attempt failed")
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
			t.Fatal("agent-tether executable hung past -timeout with stalled pipe stdin")
		}
	})

	t.Run("dev_null_and_help", func(t *testing.T) {
		nullFile, err := os.Open(os.DevNull)
		require.NoError(t, err)
		defer nullFile.Close()

		helpCmd := exec.CommandContext(t.Context(), binPath, "-h")
		helpCmd.Stdin = nullFile
		require.NoError(t, helpCmd.Run())
	})
}
