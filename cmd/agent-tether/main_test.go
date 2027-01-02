package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/airheartdev/agent-tether/internal/testpng"
	"github.com/stretchr/testify/require"
)

type testInstance struct{ net.Conn }

func (testInstance) Name() string                                 { return "cli-test" }
func (testInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type testCodec struct{}

func (testCodec) ToolName(name string) string { return name }
func (testCodec) Verify(route, query string, body json.RawMessage, _ tether.Conversation) error {
	if route != "/v1/messages" || query != "beta" || string(body) != `{"ok":true}` {
		return tether.ErrRequest
	}
	return nil
}
func (testCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	return json.Marshal(a.Text)
}

type testStarter struct {
	wantPolicy string
	gotPolicy  *string
}

func (s testStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		dec := json.NewDecoder(b)
		var start tether.Start
		if err := dec.Decode(&start); err != nil {
			return
		}
		if s.gotPolicy != nil {
			*s.gotPolicy = start.Policy
		}
		if s.wantPolicy != "" && start.Policy != s.wantPolicy {
			f, _ := json.Marshal(tether.Event{Kind: "failure", Reason: "start"})
			_, _ = fmt.Fprintln(b, string(f))
			return
		}
		infer, _ := json.Marshal(tether.Event{Kind: "infer", ID: 1, Route: "/v1/messages", Query: "beta", Body: json.RawMessage(`{"ok":true}`)})
		_, _ = fmt.Fprintln(b, string(infer))
		var reply tether.Response
		if err := dec.Decode(&reply); err != nil || reply.Kind != "reply" || !reply.Final {
			return
		}
		code := 0
		sent := false
		exited, _ := json.Marshal(tether.Event{Kind: "exited", Reason: "cli_exit", Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent}, Late: new(uint64)})
		_, _ = fmt.Fprintln(b, string(exited))
	}()
	return testInstance{a}, nil
}

// HOST-1. Callback configuration stays on the host and redirects cannot export conversations.
func TestCallbacks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/other")
		w.WriteHeader(307)
	}))
	defer server.Close()
	toolName := "tool"
	toolBody := "#!/bin/sh\ncat >/dev/null\necho '{\"Text\":\"ok\",\"Stop\":false}'\n"
	if runtime.GOOS == "windows" {
		toolName = "tool.bat"
		toolBody = "@echo {\"Text\":\"ok\",\"Stop\":false}\r\n"
	}
	c := callbacks{endpoint: server.URL, executable: filepath.Join(t.TempDir(), toolName)}
	require.NoError(t, c.validate(true))
	_, fault := c.model(t.Context(), tether.Conversation{})
	require.ErrorIs(t, fault.Independent, responseStatus(307))
	require.NoError(t, os.WriteFile(c.executable, []byte(toolBody), 0700))
	result, fault := c.tool(t.Context(), tether.Call{Name: "lookup"})
	require.NoError(t, fault.Independent)
	require.Equal(t, "ok", result.Text)
	c.endpoint = "http://example.org"
	require.ErrorIs(t, c.validate(true), errEndpoint)
}

// HOST-1. Streaming a tool response must enforce the frame limit.
func TestToolOutputLimit(t *testing.T) {
	var out boundedOutput
	_, err := io.Copy(&out, struct{ io.Reader }{bytes.NewReader(make([]byte, tether.MaxFrame+1))})
	require.ErrorIs(t, err, tether.ErrSize)
	require.LessOrEqual(t, out.data.Len(), tether.MaxFrame)
}

type fakeCodec struct{}

func (fakeCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	return nil
}
func (fakeCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	return json.Marshal(a.Text)
}
func (fakeCodec) ToolName(name string) string { return name }

type pipeInstance struct {
	name      string
	hostR     *io.PipeReader
	hostW     *io.PipeWriter
	guestR    *io.PipeReader
	guestW    *io.PipeWriter
	closeOnce sync.Once
	closed    chan struct{}
}

func newPipeInstance(name string) *pipeInstance {
	hr, gw := io.Pipe()
	gr, hw := io.Pipe()
	return &pipeInstance{
		name:   name,
		hostR:  hr,
		hostW:  hw,
		guestR: gr,
		guestW: gw,
		closed: make(chan struct{}),
	}
}

func (p *pipeInstance) Read(b []byte) (int, error)  { return p.hostR.Read(b) }
func (p *pipeInstance) Write(b []byte) (int, error) { return p.hostW.Write(b) }
func (p *pipeInstance) Name() string                { return p.name }
func (p *pipeInstance) OOMKilled(context.Context) (bool, int, error) {
	return false, 0, nil
}
func (p *pipeInstance) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
		_ = p.hostR.Close()
		_ = p.hostW.Close()
		_ = p.guestR.Close()
		_ = p.guestW.Close()
	})
	return nil
}

type funcStarter func(context.Context, tether.Isolation) (tether.Instance, error)

func (f funcStarter) Start(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
	return f(ctx, iso)
}

func testFakeProfile(t *testing.T, starter tether.Starter) tether.Profile {
	t.Helper()
	return tether.Profile{
		ID:      "fake",
		Policy:  "sha256:" + strings.Repeat("a", 64),
		Runtime: runcForTest,
		Config: tether.Config{
			Image:     "sha256:" + strings.Repeat("b", 64),
			Heartbeat: 50 * time.Millisecond,
			Lease:     2 * time.Second,
			Grace:     200 * time.Millisecond,
		},
		Codec:   fakeCodec{},
		Starter: starter,
	}
}

func TestCommandSIGTERMRevokeMidAttemptAndNoPostRevokeToolDispatch(t *testing.T) {
	var toolDispatches atomic.Int32
	modelCalled := make(chan struct{}, 1)
	releaseModel := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var conv tether.Conversation
		require.NoError(t, json.NewDecoder(r.Body).Decode(&conv))
		select {
		case modelCalled <- struct{}{}:
		default:
		}
		<-releaseModel
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tether.Answer{
			Call: &tether.Call{
				ID:        "call_1",
				Name:      "lookup",
				Arguments: json.RawMessage(`{"q":"test"}`),
			},
		})
	}))
	defer server.Close()

	toolScript := filepath.Join(t.TempDir(), "tool.sh")
	toolMarker := filepath.Join(t.TempDir(), "tool_ran")
	require.NoError(t, os.WriteFile(toolScript, []byte("#!/bin/sh\necho ran > "+toolMarker+"\ncat >/dev/null\necho '{\"Text\":\"ok\",\"Stop\":false}'\n"), 0700))

	inst := newPipeInstance("revoke-test")
	starter := funcStarter(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
		go func() {
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			// Send infer request #1.
			infer := `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}` + "\n"
			_, _ = inst.guestW.Write([]byte(infer))
			// Even if the guest attempts to send a tool call after revoke, host must never dispatch it.
			for scan.Scan() {
				var resp tether.Response
				if json.Unmarshal(scan.Bytes(), &resp) == nil && resp.Kind == "heartbeat" {
					_, _ = inst.guestW.Write([]byte(fmt.Sprintf("{\"kind\":\"ack\",\"id\":%d}\n", resp.ID)))
				}
			}
		}()
		return inst, nil
	})

	inJSON := `{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":2,"tools":[{"name":"lookup","description":"Look up","schema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", server.URL,
		"-tool", toolScript,
		"-timeout", "10s",
	}

	sigCh := make(chan os.Signal, 1)
	var stdout bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
			profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
				return testFakeProfile(t, starter), nil
			},
			signals: sigCh,
			onToolWrap: func(next tether.Tool) tether.Tool {
				return func(ctx context.Context, call tether.Call) (tether.ToolResult, tether.CallbackError) {
					toolDispatches.Add(1)
					return next(ctx, call)
				}
			},
		})
	}()

	select {
	case <-modelCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("model callback was not reached")
	}

	// Deliver SIGTERM as revoke while the model call is in flight.
	sigCh <- syscall.SIGTERM
	close(releaseModel)

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, tether.ErrRevoked)
		require.ErrorIs(t, err, tether.ErrLease)
	case <-time.After(5 * time.Second):
		t.Fatal("command did not exit promptly after SIGTERM")
	}

	// Verify orderly teardown closed the instance.
	select {
	case <-inst.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("instance was not closed on SIGTERM revoke")
	}

	// Verify no tool call was dispatched after revoke.
	require.Equal(t, int32(0), toolDispatches.Load())
	_, statErr := os.Stat(toolMarker)
	require.True(t, errors.Is(statErr, os.ErrNotExist), "tool executable must not run after revoke")

	// Verify usual terminal frame emitted on stdout with revoke evidence matching Go-API revoke.
	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.True(t, term.Revoked)
	require.Equal(t, "revoked", term.Error)
	require.Equal(t, "revoked", term.Reason)
	require.Equal(t, 1, term.Calls)
	require.Equal(t, 1, term.ModelCalls)
}

func TestCommandSIGTERMRevokeBeforeToolDispatch(t *testing.T) {
	var toolDispatches atomic.Int32
	modelDone := make(chan struct{}, 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tether.Answer{
			Call: &tether.Call{
				ID:        "call_1",
				Name:      "lookup",
				Arguments: json.RawMessage(`{"q":"test"}`),
			},
		})
		select {
		case modelDone <- struct{}{}:
		default:
		}
	}))
	defer server.Close()

	toolScript := filepath.Join(t.TempDir(), "tool.sh")
	require.NoError(t, os.WriteFile(toolScript, []byte("#!/bin/sh\ncat >/dev/null\necho '{\"Text\":\"ok\",\"Stop\":false}'\n"), 0700))

	gotReply := make(chan struct{}, 1)
	releaseToolFrame := make(chan struct{})
	inst := newPipeInstance("revoke-before-tool")
	starter := funcStarter(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
		go func() {
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			_, _ = inst.guestW.Write([]byte(`{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}` + "\n"))
			for scan.Scan() {
				var resp tether.Response
				if json.Unmarshal(scan.Bytes(), &resp) == nil && resp.Kind == "reply" {
					select {
					case gotReply <- struct{}{}:
					default:
					}
					<-releaseToolFrame
					_, _ = inst.guestW.Write([]byte(`{"kind":"tool","id":2,"name":"lookup","body":{"q":"test"}}` + "\n"))
					return
				}
			}
		}()
		return inst, nil
	})

	inJSON := `{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":2,"tools":[{"name":"lookup","description":"Look up","schema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", server.URL,
		"-tool", toolScript,
		"-timeout", "10s",
	}

	sigCh := make(chan os.Signal, 1)
	revoked := make(chan struct{})
	var stdout bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
			profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
				return testFakeProfile(t, starter), nil
			},
			signals:         sigCh,
			onSignalHandled: func() { close(revoked) },
			onToolWrap: func(next tether.Tool) tether.Tool {
				return func(ctx context.Context, call tether.Call) (tether.ToolResult, tether.CallbackError) {
					toolDispatches.Add(1)
					return next(ctx, call)
				}
			},
		})
	}()

	select {
	case <-gotReply:
	case <-time.After(5 * time.Second):
		t.Fatal("guest never received model reply")
	}

	// Revoke via SIGTERM before the guest sends its tool call: the signal has
	// taken effect, not merely been sent, when the frame is released.
	sigCh <- syscall.SIGTERM
	select {
	case <-revoked:
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM was not handled")
	}
	close(releaseToolFrame)

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, tether.ErrRevoked)
	case <-time.After(5 * time.Second):
		t.Fatal("command did not exit after SIGTERM")
	}

	require.Equal(t, int32(0), toolDispatches.Load(), "tool call arriving after SIGTERM must never dispatch")
	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.True(t, term.Revoked)
	require.Equal(t, "revoked", term.Error)
	require.Equal(t, 1, term.ModelCalls)
}

func TestCommandServeSubcommand(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "at-cli-")
	require.NoError(t, err)
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "srv.sock")

	sigCh := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- executeWithOptions(t.Context(), []string{"serve", "-socket", sock}, strings.NewReader(""), io.Discard, runOptions{signals: sigCh})
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	require.Eventually(t, func() bool {
		resp, err := client.Get("http://unix/v1/health")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 3*time.Second, 20*time.Millisecond)

	sigCh <- syscall.SIGTERM
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("agent-tether serve did not exit cleanly on SIGTERM")
	}
}

func TestCommandSIGTERMRevokeDuringBlockedStdinRead(t *testing.T) {
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	defer pr.Close()
	defer pw.Close()

	_, err = pw.Write([]byte(`{"instructions":"incomplete"`))
	require.NoError(t, err)

	var loaderCalls atomic.Int32
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", "http://127.0.0.1:18080/model",
		"-timeout", "10s",
	}

	sigCh := make(chan os.Signal, 1)
	var stdout bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- executeWithOptions(t.Context(), args, pr, &stdout, runOptions{
			profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
				loaderCalls.Add(1)
				return tether.Profile{}, errors.New("should not be called")
			},
			signals: sigCh,
		})
	}()

	time.Sleep(50 * time.Millisecond)
	sigCh <- syscall.SIGTERM

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, tether.ErrRevoked)
		require.ErrorIs(t, err, tether.ErrLease)
	case <-time.After(2 * time.Second):
		t.Fatal("command blocked on incomplete stdin after SIGTERM")
	}

	require.Equal(t, int32(0), loaderCalls.Load(), "profile loader must not run after SIGTERM during stdin read")
	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.True(t, term.Revoked)
	require.Equal(t, "revoked", term.Error)
	require.Equal(t, tether.ErrorCodeRevoked, term.ErrorCode)
	require.Equal(t, "revoked", term.Reason)
	require.True(t, term.NotSent)
	require.Equal(t, 0, term.ModelCalls)
	require.Equal(t, 0, term.Calls)
}

func TestCommandPreQueuedSIGTERMRevokesBeforeStdinRead(t *testing.T) {
	inJSON := `{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":1,"tools":[]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", "http://127.0.0.1:18080/model",
		"-timeout", "10s",
	}

	var loaderCalls atomic.Int32
	sigCh := make(chan os.Signal, 1)
	sigCh <- syscall.SIGTERM
	var stdout bytes.Buffer

	err := executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
		profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
			loaderCalls.Add(1)
			return tether.Profile{}, errors.New("should not be called")
		},
		signals: sigCh,
	})
	require.ErrorIs(t, err, tether.ErrRevoked)
	require.Equal(t, int32(0), loaderCalls.Load())
	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.True(t, term.Revoked)
	require.Equal(t, tether.ErrorCodeRevoked, term.ErrorCode)
	require.True(t, term.NotSent)
}

func TestCommandTimeoutDuringBlockedStdinRead(t *testing.T) {
	// io.PipeReader has no read deadline, so hand the CLI explicit ownership:
	// the interruptible stdin reader closes it on timeout.
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", "http://127.0.0.1:18080/model",
		"-timeout", "50ms",
	}

	var stdout bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- executeWithOptions(t.Context(), args, ownReadCloser(pr), &stdout, runOptions{})
	}()

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(2 * time.Second):
		t.Fatal("command blocked on stdin past timeout")
	}

	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.False(t, term.Revoked)
	require.Equal(t, tether.ErrorCodeTimeout, term.ErrorCode)
	require.Equal(t, "timeout", term.Error)
	require.True(t, term.NotSent)
}

func TestCommandSIGTERMRevokeDuringBlockedProfileLoad(t *testing.T) {
	inJSON := `{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":1,"tools":[]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", "http://127.0.0.1:18080/model",
		"-timeout", "10s",
	}

	loaderEntered := make(chan struct{}, 1)
	releaseLoader := make(chan struct{})
	defer close(releaseLoader)

	sigCh := make(chan os.Signal, 1)
	var stdout bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
			profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
				select {
				case loaderEntered <- struct{}{}:
				default:
				}
				<-releaseLoader
				return tether.Profile{}, errors.New("late loader return")
			},
			signals: sigCh,
		})
	}()

	select {
	case <-loaderEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("profileLoader was not entered")
	}

	sigCh <- syscall.SIGTERM

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, tether.ErrRevoked)
	case <-time.After(2 * time.Second):
		t.Fatal("command blocked in profileLoader after SIGTERM")
	}

	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.True(t, term.Revoked)
	require.Equal(t, tether.ErrorCodeRevoked, term.ErrorCode)
	require.True(t, term.NotSent)
}

func TestCommandServePreQueuedSIGTERM(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "at-cli-pre-")
	require.NoError(t, err)
	defer os.RemoveAll(dir)
	// Missing parent directory guarantees service.New would return an error if reached.
	sock := filepath.Join(dir, "missing", "srv.sock")

	sigCh := make(chan os.Signal, 1)
	sigCh <- syscall.SIGTERM
	err = executeWithOptions(t.Context(), []string{"serve", "-socket", sock}, strings.NewReader(""), io.Discard, runOptions{signals: sigCh})
	require.NoError(t, err)
}

func intPtr(v int) *int { return &v }

func TestCommandFailedAttemptEmitsPartialUsageAndC7Classification(t *testing.T) {
	var modelCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := modelCalls.Add(1)
		if n == 1 {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(tether.Answer{
				Call: &tether.Call{
					ID:        "call_1",
					Name:      "lookup",
					Arguments: json.RawMessage(`{"q":"test"}`),
				},
				Usage: tether.Usage{
					Input:      intPtr(120),
					Output:     intPtr(35),
					CacheRead:  intPtr(40),
					CacheWrite: intPtr(15),
					Thinking:   intPtr(10),
					Model:      "claude-sonnet-4-6",
				},
			})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	toolScript := filepath.Join(t.TempDir(), "tool.sh")
	require.NoError(t, os.WriteFile(toolScript, []byte("#!/bin/sh\ncat >/dev/null\necho '{\"Text\":\"tool-ok\",\"Stop\":false}'\n"), 0700))

	inst := newPipeInstance("partial-usage-fail")
	starter := funcStarter(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
		go func() {
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			_, _ = inst.guestW.Write([]byte(`{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}` + "\n"))
			for scan.Scan() {
				var resp tether.Response
				if json.Unmarshal(scan.Bytes(), &resp) != nil {
					continue
				}
				switch resp.Kind {
				case "heartbeat":
					_, _ = inst.guestW.Write([]byte(fmt.Sprintf("{\"kind\":\"ack\",\"id\":%d}\n", resp.ID)))
				case "reply":
					if resp.ID == 1 {
						_, _ = inst.guestW.Write([]byte(`{"kind":"tool","id":2,"name":"lookup","body":{"q":"test"}}` + "\n"))
					} else if resp.ID == 2 {
						_, _ = inst.guestW.Write([]byte(`{"kind":"infer","id":3,"route":"/v1/messages","query":"none","body":{}}` + "\n"))
					}
				case "refuse":
					_, _ = inst.guestW.Write([]byte(`{"kind":"failure","reason":"refused"}` + "\n"))
					return
				}
			}
		}()
		return inst, nil
	})

	inJSON := `{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":3,"tools":[{"name":"lookup","description":"Look up","schema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", server.URL,
		"-tool", toolScript,
		"-timeout", "10s",
	}

	var stdout bytes.Buffer
	err := executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
		profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
			return testFakeProfile(t, starter), nil
		},
	})
	require.ErrorIs(t, err, tether.ErrProvider)
	require.False(t, errors.Is(err, tether.ErrRevoked))

	var rawMap map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &rawMap), "stdout=%q", stdout.String())
	require.Contains(t, rawMap, "NotSent")
	require.Equal(t, "false", string(rawMap["NotSent"]))

	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.False(t, term.Revoked)
	require.Equal(t, "model_error", term.Error)
	require.Equal(t, tether.ErrorCodeModelError, term.ErrorCode)
	require.False(t, term.NotSent)
	require.Equal(t, 2, term.ModelCalls)
	require.Equal(t, 3, term.Calls)
	require.NotNil(t, term.Usage.Input)
	require.Equal(t, 120, *term.Usage.Input)
	require.NotNil(t, term.Usage.Output)
	require.Equal(t, 35, *term.Usage.Output)
	require.NotNil(t, term.Usage.CacheRead)
	require.Equal(t, 40, *term.Usage.CacheRead)
	require.NotNil(t, term.Usage.CacheWrite)
	require.Equal(t, 15, *term.Usage.CacheWrite)
	require.NotNil(t, term.Usage.Thinking)
	require.Equal(t, 10, *term.Usage.Thinking)
	require.Len(t, term.CallUsage, 1)
	require.Equal(t, 1, term.CallUsage[0].RequestID)
	require.Equal(t, "claude-sonnet-4-6", term.CallUsage[0].Usage.Model)
}

func TestCommandToolFailureEmitsPartialUsageAndC7Classification(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tether.Answer{
			Call: &tether.Call{
				ID:        "call_1",
				Name:      "lookup",
				Arguments: json.RawMessage(`{"q":"test"}`),
			},
			Usage: tether.Usage{
				Input:  intPtr(80),
				Output: intPtr(20),
			},
		})
	}))
	defer server.Close()

	toolScript := filepath.Join(t.TempDir(), "tool.sh")
	require.NoError(t, os.WriteFile(toolScript, []byte("#!/bin/sh\nexit 1\n"), 0700))

	inst := newPipeInstance("tool-fail-usage")
	starter := funcStarter(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
		go func() {
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			_, _ = inst.guestW.Write([]byte(`{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}` + "\n"))
			for scan.Scan() {
				var resp tether.Response
				if json.Unmarshal(scan.Bytes(), &resp) != nil {
					continue
				}
				switch resp.Kind {
				case "reply":
					if resp.ID == 1 {
						_, _ = inst.guestW.Write([]byte(`{"kind":"tool","id":2,"name":"lookup","body":{"q":"test"}}` + "\n"))
					}
				case "refuse":
					_, _ = inst.guestW.Write([]byte(`{"kind":"failure","reason":"refused"}` + "\n"))
					return
				}
			}
		}()
		return inst, nil
	})

	inJSON := `{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":2,"tools":[{"name":"lookup","description":"Look up","schema":{"type":"object","properties":{"q":{"type":"string"}}}}]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", server.URL,
		"-tool", toolScript,
		"-timeout", "10s",
	}

	var stdout bytes.Buffer
	err := executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
		profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
			return testFakeProfile(t, starter), nil
		},
	})
	require.ErrorIs(t, err, tether.ErrTool)

	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.False(t, term.Revoked)
	require.Equal(t, "tool_refused", term.Error)
	require.Equal(t, tether.ErrorCodeToolRefused, term.ErrorCode)
	require.False(t, term.NotSent)
	require.Equal(t, 1, term.ModelCalls)
	require.NotNil(t, term.Usage.Input)
	require.Equal(t, 80, *term.Usage.Input)
	require.NotNil(t, term.Usage.Output)
	require.Equal(t, 20, *term.Usage.Output)
	require.Nil(t, term.Usage.CacheRead)
	require.Nil(t, term.Usage.CacheWrite)
	require.Nil(t, term.Usage.Thinking)
	require.Len(t, term.CallUsage, 1)
}

func TestCommandPreLaunchConfigFailureEmitsC7TerminalOutput(t *testing.T) {
	// Truncated B1 seed rejected before launch emits C7 config + NotSent=true.
	inJSON := `{"instructions":"Test","parts":["next"],"seed":[{"role":"assistant","tool_calls":[{"id":"c1","name":"lookup","arguments":{}}]}],"model":"test-model","max_tokens":1024,"max_turns":2,"tools":[]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", "http://127.0.0.1:18080/model",
		"-timeout", "10s",
	}

	var started atomic.Int32
	starter := funcStarter(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
		started.Add(1)
		return nil, tether.ErrSandbox
	})

	var stdout bytes.Buffer
	err := executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
		profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
			return testFakeProfile(t, starter), nil
		},
	})
	require.ErrorIs(t, err, tether.ErrSeed)
	require.Equal(t, int32(0), started.Load())

	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.False(t, term.Revoked)
	require.Equal(t, "config", term.Error)
	require.Equal(t, tether.ErrorCodeConfig, term.ErrorCode)
	require.True(t, term.NotSent)
	require.Equal(t, 0, term.ModelCalls)
}

// B1: a valid structured seed on stdin reaches the host model callback intact
// and the seeded attempt completes.
func TestCommandValidStructuredSeedReachesModelAndCompletes(t *testing.T) {
	var seen atomic.Pointer[tether.Conversation]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var conv tether.Conversation
		require.NoError(t, json.NewDecoder(r.Body).Decode(&conv))
		seen.Store(&conv)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tether.Answer{Text: "continued"})
	}))
	defer server.Close()

	inst := newPipeInstance("seeded")
	starter := funcStarter(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
		go func() {
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			_, _ = inst.guestW.Write([]byte(`{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}` + "\n"))
			for scan.Scan() {
				var resp tether.Response
				if json.Unmarshal(scan.Bytes(), &resp) == nil && resp.Kind == "reply" {
					_, _ = inst.guestW.Write([]byte(`{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}` + "\n"))
					return
				}
			}
		}()
		return inst, nil
	})

	inJSON := `{"instructions":"Test","parts":["next"],"seed":[{"role":"user","text":"first question"},{"role":"assistant","tool_calls":[{"id":"s1","name":"lookup","arguments":{"q":"a"}}]},{"role":"tool","tool_results":[{"call_id":"s1","text":"seeded result"}]},{"role":"assistant","text":"prior answer"}],"model":"test-model","max_tokens":1024,"max_turns":2,"tools":[]}`
	args := []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", server.URL,
		"-timeout", "10s",
	}
	var stdout bytes.Buffer
	err := executeWithOptions(t.Context(), args, strings.NewReader(inJSON), &stdout, runOptions{
		profileLoader: func(_ string, _ tether.AdmittedRuntime, _ string, _ tether.Config) (tether.Profile, error) {
			return testFakeProfile(t, starter), nil
		},
	})
	require.NoError(t, err, "stdout=%q", stdout.String())

	conv := seen.Load()
	require.NotNil(t, conv)
	require.Len(t, conv.Input.Seed, 4)
	require.Equal(t, "prior answer", conv.Input.Seed[3].Text)
	require.Equal(t, "seeded result", conv.Input.Seed[2].ToolResults[0].Text)
	require.Contains(t, stdout.String(), "continued")
}

func TestCLIRejectsInsecureDevWithoutOptIn(t *testing.T) {
	input := `{"instructions":"test","parts":["hi"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
	var out bytes.Buffer
	err := execute(t.Context(), []string{
		"-profile", "claude",
		"-image", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"-runtime", tether.RuntimeInsecureDev,
		"-endpoint", "http://127.0.0.1:8080/model",
	}, bytes.NewBufferString(input), &out)
	require.ErrorIs(t, err, tether.ErrConfig)
	require.ErrorIs(t, err, tether.ErrInsecureDev)
}

func TestCLIRejectsInsecureDevWhenProductionEnvSet(t *testing.T) {
	input := `{"instructions":"test","parts":["hi"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
	for _, val := range []string{"", "   ", "0", "false", "no", "off", "prod", "production", "truee", "1"} {
		t.Run("val="+val, func(t *testing.T) {
			t.Setenv(tether.ProductionEnvVar, val)
			var out bytes.Buffer
			err := execute(t.Context(), []string{
				"-profile", "claude",
				"-image", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"-runtime", tether.RuntimeInsecureDev,
				"-allow-insecure-dev",
				"-dev-executable", "/bin/true",
				"-endpoint", "http://127.0.0.1:8080/model",
			}, bytes.NewBufferString(input), &out)
			require.ErrorIs(t, err, tether.ErrConfig)
			require.ErrorIs(t, err, tether.ErrInsecureDev)
		})
	}
}

// cliFakeDockerSkipGlobalFlags is spliced at the top of each compiled fake
// docker CLI's main. The library prefixes every docker call with
// --host=unix://<socket> and --config=<dir>, so the fakes drop those leading
// global flags before reading os.Args[1] as the subcommand.
const cliFakeDockerSkipGlobalFlags = `
	for len(os.Args) > 1 && (strings.HasPrefix(os.Args[1], "--host=") || strings.HasPrefix(os.Args[1], "--config=")) {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}`

// useFakeDockerSocket gives a test whose docker command is a fake a local
// daemon socket to resolve, so that it does not need a real one on the machine.
// Docker on native Windows has no local Unix socket, so nothing changes there.
func useFakeDockerSocket(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	// A short directory: a socket path is limited to 104 bytes on macOS.
	dir, err := os.MkdirTemp("", "at-sock-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "docker.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	t.Setenv("DOCKER_HOST", "unix://"+filepath.Join(dir, "docker.sock"))
}

// buildStalledFakeDocker returns a directory for PATH with a docker command
// whose daemon does not answer.
func buildStalledFakeDocker(t *testing.T) string {
	t.Helper()
	useFakeDockerSocket(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := `package main

import (
	"os"
	"strings"
	"time"
)

func main() {` + cliFakeDockerSkipGlobalFlags + `
	if len(os.Args) >= 2 && os.Args[1] == "version" {
		time.Sleep(30 * time.Second)
	}
	os.Exit(1)
}
`
	testbin.BuildSource(t, bin, src)
	return dir
}

// G10 (ROADMAP.md, D6 developer mode): -timeout must bound the DockerArch
// daemon probe as well as the attempt itself, so a stalled Docker daemon
// cannot hang the CLI indefinitely.
func TestCLIExecuteTimeoutBoundsStalledDockerDaemon(t *testing.T) {
	dir := buildStalledFakeDocker(t)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	input := `{"instructions":"test","parts":["hi"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
	image := "sha256:" + strings.Repeat("a", 64)

	t.Run("stalled-daemon-honors-timeout", func(t *testing.T) {
		parentCtx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		var out bytes.Buffer
		err := execute(parentCtx, []string{
			"-profile", "claude",
			"-image", image,
			"-runtime", "runc",
			"-allow-runc",
			"-endpoint", "http://127.0.0.1:8080/model",
			"-timeout", "120ms",
		}, bytes.NewBufferString(input), &out)
		require.Error(t, err)
		require.NoError(t, parentCtx.Err(), "-timeout must cancel DockerArch before the outer context expires")
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("invalid-config-fails-without-probing-daemon", func(t *testing.T) {
		parentCtx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		var out bytes.Buffer
		err := execute(parentCtx, []string{
			"-profile", "claude",
			"-image", "not-pinned",
			"-runtime", "runc",
			"-allow-runc",
			"-endpoint", "http://127.0.0.1:8080/model",
			"-timeout", "10s",
		}, bytes.NewBufferString(input), &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.NoError(t, parentCtx.Err())
	})
}

func buildCLIFakeDocker(t *testing.T, logPath string) string {
	t.Helper()
	useFakeDockerSocket(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := `package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

func main() {` + cliFakeDockerSkipGlobalFlags + `
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	if f, err := os.OpenFile(os.Getenv("CLI_DOCKER_LOG"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(strings.Join(os.Args[1:], "\x1f") + "\n")
		_ = f.Close()
	}
	switch os.Args[1] {
	case "version", "image":
		// Answer D6's daemon and image platform probes with the native platform.
		fmt.Println("linux/" + runtime.GOARCH)
	case "info":
		fmt.Println(os.Getenv("CLI_FAKE_RUNTIMES"))
	case "events":
		fmt.Println("die")
	default:
		os.Exit(1)
	}
}
`
	testbin.BuildSource(t, bin, src)
	t.Setenv("CLI_DOCKER_LOG", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func TestCLIDefaultsToRunscAndRequiresRuncOptOut(t *testing.T) {
	input := `{"instructions":"test","parts":["hi"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
	image := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	t.Run("omitted-runtime-defaults-to-runsc", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "docker.log")
		buildCLIFakeDocker(t, logPath)
		t.Setenv("CLI_FAKE_RUNTIMES", `{"runc":{"path":"runc"}}`)

		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"-profile", "claude",
			"-image", image,
			"-endpoint", "http://127.0.0.1:8080/model",
		}, bytes.NewBufferString(input), &out)
		require.ErrorIs(t, err, tether.ErrSandbox)
		require.ErrorIs(t, err, tether.ErrRuntimeUnavailable)
	})

	t.Run("empty-runtime-defaults-to-runsc", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "docker.log")
		buildCLIFakeDocker(t, logPath)
		t.Setenv("CLI_FAKE_RUNTIMES", `{"runc":{"path":"runc"}}`)

		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"-profile", "claude",
			"-image", image,
			"-runtime", "",
			"-endpoint", "http://127.0.0.1:8080/model",
		}, bytes.NewBufferString(input), &out)
		require.ErrorIs(t, err, tether.ErrSandbox)
		require.ErrorIs(t, err, tether.ErrRuntimeUnavailable)
	})

	t.Run("runc-without-opt-out-refused-before-docker", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "docker.log")
		buildCLIFakeDocker(t, logPath)
		t.Setenv("CLI_FAKE_RUNTIMES", `{"runc":{"path":"runc"}}`)

		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"-profile", "claude",
			"-image", image,
			"-runtime", tether.RuntimeRunc,
			"-endpoint", "http://127.0.0.1:8080/model",
		}, bytes.NewBufferString(input), &out)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.ErrorIs(t, err, tether.ErrRuntimePinned)
		_, statErr := os.Stat(logPath)
		require.ErrorIs(t, statErr, os.ErrNotExist, "runc refusal must happen before invoking Docker")
	})

	t.Run("runc-with-allow-runc-opt-out-reaches-docker", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "docker.log")
		buildCLIFakeDocker(t, logPath)
		t.Setenv("CLI_FAKE_RUNTIMES", `{"runc":{"path":"runc"}}`)

		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"-profile", "claude",
			"-image", image,
			"-runtime", tether.RuntimeRunc,
			"-allow-runc",
			"-endpoint", "http://127.0.0.1:8080/model",
		}, bytes.NewBufferString(input), &out)
		require.ErrorIs(t, err, tether.ErrSandbox)
		require.NotErrorIs(t, err, tether.ErrRuntimePinned)
		rawLog, rerr := os.ReadFile(logPath)
		require.NoError(t, rerr)
		require.Contains(t, string(rawLog), "--runtime=runc")
	})
}

func TestDocumentedAttemptCommandUsesDefaultRunsc(t *testing.T) {
	for _, doc := range []string{"README.md", "docs/quickstart.md"} {
		t.Run(doc, func(t *testing.T) { testDocumentedAttemptCommand(t, doc) })
	}
}

func testDocumentedAttemptCommand(t *testing.T, doc string) {
	t.Helper()
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(doc)))
	require.NoError(t, err)
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")

	// Extract the first ```sh block under "## Run one attempt".
	sectionIdx := strings.Index(content, "## Run one attempt\n")
	require.NotEqual(t, -1, sectionIdx, "%s must contain a Run one attempt section", doc)
	section := content[sectionIdx:]
	blockStart := strings.Index(section, "```sh\n")
	require.NotEqual(t, -1, blockStart, "Run one attempt section must contain a shell code block")
	blockBody := section[blockStart+len("```sh\n"):]
	blockEnd := strings.Index(blockBody, "\n```")
	require.NotEqual(t, -1, blockEnd, "Run one attempt shell code block must be closed")
	snippet := blockBody[:blockEnd]

	// Split command lines (joining trailing backslashes) from the JSON heredoc body.
	lines := strings.Split(snippet, "\n")
	var cmdParts []string
	var inputLines []string
	inHeredoc := false
	for _, line := range lines {
		if inHeredoc {
			if strings.TrimSpace(line) == "JSON" {
				break
			}
			inputLines = append(inputLines, line)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, "\\") {
			cmdParts = append(cmdParts, strings.TrimSpace(strings.TrimSuffix(trimmed, "\\")))
			continue
		}
		if before, ok := strings.CutSuffix(trimmed, "<<'JSON'"); ok {
			cmdParts = append(cmdParts, strings.TrimSpace(before))
			inHeredoc = true
			continue
		}
		cmdParts = append(cmdParts, trimmed)
	}
	require.True(t, inHeredoc, "expected JSON heredoc in documented attempt command")
	require.NotEmpty(t, inputLines, "expected JSON payload in documented attempt command")

	tokens := strings.Fields(strings.Join(cmdParts, " "))
	require.NotEmpty(t, tokens)
	require.Equal(t, "agent-tether", tokens[0])

	image := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	args := make([]string, 0, len(tokens)-1)
	for _, tok := range tokens[1:] {
		tok = strings.Trim(tok, `"`)
		tok = strings.ReplaceAll(tok, "$TETHER_IMAGE_claude", image)
		tok = strings.ReplaceAll(tok, "$PWD", repo)
		args = append(args, tok)
	}

	// Execute the documented CLI flags and JSON payload against a fake Docker CLI
	// with runsc (--oci-seccomp) registered; it must not fail with ErrRuntimePinned
	// and must launch under the default runsc runtime.
	logPath := filepath.Join(t.TempDir(), "docker.log")
	buildCLIFakeDocker(t, logPath)
	t.Setenv("CLI_FAKE_RUNTIMES", `{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp"]}}`)

	var out bytes.Buffer
	err = execute(t.Context(), args, strings.NewReader(strings.Join(inputLines, "\n")), &out)
	require.NotErrorIs(t, err, tether.ErrRuntimePinned, "documented attempt command must not fail with ErrRuntimePinned")
	require.NotErrorIs(t, err, tether.ErrConfig, "documented attempt command must be valid configuration")
	require.ErrorIs(t, err, tether.ErrSandbox)

	rawLog, rerr := os.ReadFile(logPath)
	require.NoError(t, rerr)
	require.Contains(t, string(rawLog), "--runtime=runsc", "documented attempt command must use default gVisor (runsc)")

	// Guard the class across the documents: no fenced shell snippet may invoke
	// agent-tether with -runtime runc unless it also passes -allow-runc.
	rest := content
	docs, err := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	require.NoError(t, err)
	require.NotEmpty(t, docs)
	for _, doc := range docs {
		raw, err := os.ReadFile(doc)
		require.NoError(t, err)
		rest += "\n" + string(raw)
	}
	for {
		idx := strings.Index(rest, "```sh\n")
		if idx == -1 {
			break
		}
		rest = rest[idx+len("```sh\n"):]
		end := strings.Index(rest, "\n```")
		if end == -1 {
			break
		}
		block := rest[:end]
		rest = rest[end+len("\n```"):]
		if strings.Contains(block, "agent-tether") && strings.Contains(block, "-runtime runc") {
			require.Contains(t, block, "-allow-runc", "documented agent-tether command using -runtime runc must also pass -allow-runc")
		}
	}
}

// B7: CLI model callback delivers host-owned attachment bytes to the provider
// endpoint without exposing bytes in sandbox Start frames.
func TestCLIModelCallbackDeliversAttachmentBytes(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), tether.MaxFrame)
	att, err := tether.NewAttachment("img-1", tether.AttachmentImage, "image/png", "diagram.png", largePNG)
	require.NoError(t, err)

	in := tether.Input{
		Instructions: "Describe the image.",
		Parts:        []string{"What is shown?"},
		Attachments:  []tether.Attachment{att},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    1024,
		MaxTurns:     2,
	}

	// Sandbox Start frame must still omit raw attachment bytes and stay < MaxFrame.
	startWire, err := json.Marshal(tether.Start{
		Kind:        "start",
		Protocol:    tether.ProtocolVersion,
		Profile:     "claude",
		Policy:      "sha256:" + strings.Repeat("a", 64),
		Runtime:     "runsc",
		Memory:      1 << 30,
		Input:       in,
		LeaseMillis: 5000,
	})
	require.NoError(t, err)
	require.Less(t, len(startWire), tether.MaxFrame)
	require.NotContains(t, string(startWire), base64.StdEncoding.EncodeToString(largePNG[:64]))

	var gotPayload struct {
		Input struct {
			Instructions string   `json:"instructions"`
			Parts        []string `json:"parts"`
			Attachments  []struct {
				ID        string `json:"id"`
				Kind      string `json:"kind"`
				MediaType string `json:"media_type"`
				Filename  string `json:"filename"`
				SHA256    string `json:"sha256"`
				Size      int64  `json:"size"`
				Data      []byte `json:"data"`
			} `json:"attachments"`
		} `json:"Input"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		require.NoError(t, readErr)
		require.NoError(t, json.Unmarshal(body, &gotPayload))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Text":"A colorful diagram."}`)
	}))
	defer server.Close()

	c := callbacks{endpoint: server.URL}
	ans, fault := c.model(t.Context(), tether.Conversation{Input: in})
	require.NoError(t, fault.Independent)
	require.False(t, fault.Interrupted)
	require.Equal(t, "A colorful diagram.", ans.Text)
	require.Len(t, gotPayload.Input.Attachments, 1)
	gotAtt := gotPayload.Input.Attachments[0]
	require.Equal(t, "img-1", gotAtt.ID)
	require.Equal(t, "image", gotAtt.Kind)
	require.Equal(t, "image/png", gotAtt.MediaType)
	require.Equal(t, "diagram.png", gotAtt.Filename)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(largePNG)), gotAtt.SHA256)
	require.Equal(t, int64(len(largePNG)), gotAtt.Size)
	require.Equal(t, largePNG, gotAtt.Data)
}

// B7: CLI input ingestion accepts host-only attachment bytes via inline base64
// data by default, and host file paths only when explicitly allowlisted via
// -attachment-dir.
func TestCLIExecuteIngestsAttachments(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), tether.MaxFrame)
	allowDir := t.TempDir()
	pngPath := filepath.Join(allowDir, "diagram.png")
	require.NoError(t, os.WriteFile(pngPath, largePNG, 0600))
	wantSHA := fmt.Sprintf("%x", sha256.Sum256(largePNG))

	for _, tc := range []struct {
		name      string
		extraArgs []string
		json      string
	}{
		{
			name: "inline_base64_exceeding_maxframe",
			json: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","filename":"diagram.png","data":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
				base64.StdEncoding.EncodeToString(largePNG)),
		},
		{
			name:      "host_file_path_allowlisted_exceeding_maxframe",
			extraArgs: []string{"-attachment-dir", allowDir},
			json: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","filename":"diagram.png","sha256":%q,"size":%d,"path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
				wantSHA, len(largePNG), pngPath),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Supply an invalid profile after input parsing so execute stops at
			// Builtin (ErrConfig) only if input ingestion succeeded.
			var out bytes.Buffer
			args := append([]string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
			}, tc.extraArgs...)
			err := execute(t.Context(), args, strings.NewReader(tc.json), &out)
			require.ErrorIs(t, err, tether.ErrConfig, "input ingestion should succeed and reach profile lookup")
		})
	}
}

// stdin JSON cannot read arbitrary host files without an explicit
// host-controlled -attachment-dir allowlist, and cannot escape that allowlist
// via parent traversal or symlinks.
func TestCLIAttachmentPathAllowlist(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), tether.MaxFrame)
	allowDir := t.TempDir()
	subDir := filepath.Join(allowDir, "nested")
	require.NoError(t, os.MkdirAll(subDir, 0700))
	allowedFile := filepath.Join(subDir, "ok.png")
	require.NoError(t, os.WriteFile(allowedFile, largePNG, 0600))

	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "credentials.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("SECRET_API_KEY=do-not-exfiltrate\n"), 0600))

	absLink := filepath.Join(allowDir, "abs-escape.txt")
	require.NoError(t, os.Symlink(secretFile, absLink))

	relTarget, err := filepath.Rel(allowDir, secretFile)
	require.NoError(t, err)
	relLink := filepath.Join(allowDir, "rel-escape.txt")
	require.NoError(t, os.Symlink(relTarget, relLink))

	traversalPath := allowDir + string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(outsideDir) + string(os.PathSeparator) + "credentials.txt"

	makePayload := func(path string) string {
		return fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"doc-1","kind":"document","media_type":"text/plain","path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, path)
	}

	// Default (no -attachment-dir): any host file path is refused with ErrInput.
	t.Run("default_disables_path_ingestion", func(t *testing.T) {
		var out bytes.Buffer
		err := execute(t.Context(), []string{
			"-profile", "nonexistent",
			"-image", "sha256:" + strings.Repeat("a", 64),
			"-endpoint", "http://127.0.0.1:8080/model",
		}, strings.NewReader(makePayload(secretFile)), &out)
		require.ErrorIs(t, err, tether.ErrInput)
	})

	// Explicit -attachment-dir refuses files outside the allowlist, traversal, and escaping symlinks.
	for _, tc := range []struct {
		name string
		path string
	}{
		{"outside_allowlist", secretFile},
		{"parent_traversal", traversalPath},
		{"absolute_symlink_escape", absLink},
		{"relative_symlink_escape", relLink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := execute(t.Context(), []string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-attachment-dir", allowDir,
			}, strings.NewReader(makePayload(tc.path)), &out)
			require.ErrorIs(t, err, tether.ErrInput)
		})
	}

	// Valid file nested inside -attachment-dir succeeds and reaches profile lookup.
	t.Run("nested_allowed_file_succeeds", func(t *testing.T) {
		var out bytes.Buffer
		payload := fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, allowedFile)
		err := execute(t.Context(), []string{
			"-profile", "nonexistent",
			"-image", "sha256:" + strings.Repeat("a", 64),
			"-endpoint", "http://127.0.0.1:8080/model",
			"-attachment-dir", allowDir,
		}, strings.NewReader(payload), &out)
		require.ErrorIs(t, err, tether.ErrConfig)
	})

	// Invalid -attachment-dir configuration fails with ErrConfig.
	for _, tc := range []struct {
		name string
		dir  string
	}{
		{"relative_dir", "relative/dir"},
		{"file_not_dir", secretFile},
		{"missing_dir", filepath.Join(outsideDir, "does-not-exist")},
	} {
		t.Run("bad_flag_"+tc.name, func(t *testing.T) {
			var out bytes.Buffer
			plain := `{"instructions":"Hi","parts":["Hello"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
			err := execute(t.Context(), []string{
				"-profile", "claude",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-attachment-dir", tc.dir,
			}, strings.NewReader(plain), &out)
			require.ErrorIs(t, err, tether.ErrConfig)
		})
	}
}

func TestReadCLIInputValidationAndParity(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), tether.MaxFrame)
	dir := t.TempDir()
	allowlist, err := openAttachmentAllowlist(t.Context(), []string{dir})
	require.NoError(t, err)
	defer allowlist.Close()
	pngPath := filepath.Join(dir, "diagram.png")
	require.NoError(t, os.WriteFile(pngPath, largePNG, 0600))
	emptyPath := filepath.Join(dir, "empty.png")
	require.NoError(t, os.WriteFile(emptyPath, nil, 0600))
	b64 := base64.StdEncoding.EncodeToString(largePNG)

	// No-attachment input remains compatible and marshals identically to tether.Conversation.
	plainJSON := `{"instructions":"Summarize.","parts":["Hello"],"model":"claude-sonnet-4-6","max_tokens":256,"max_turns":2,"tools":[]}`
	plainIn, err := readCLIInput(t.Context(), strings.NewReader(plainJSON), nil)
	require.NoError(t, err)
	require.Empty(t, plainIn.Attachments)
	conv := tether.Conversation{Input: plainIn}
	wantConv, err := json.Marshal(conv)
	require.NoError(t, err)
	gotConv, err := marshalHostConversation(conv)
	require.NoError(t, err)
	require.Equal(t, string(wantConv), string(gotConv))

	// Invalid cases are rejected.
	cases := []struct {
		name string
		body string
		want error
	}{
		{
			name: "missing_data_and_path",
			body: `{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
			want: tether.ErrInput,
		},
		{
			name: "both_data_and_path",
			body: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","data":%q,"path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, b64, pngPath),
			want: tether.ErrInput,
		},
		{
			name: "relative_path",
			body: `{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","path":"relative.png"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
			want: tether.ErrInput,
		},
		{
			name: "directory_path",
			body: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, dir),
			want: tether.ErrInput,
		},
		{
			name: "empty_file",
			body: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, emptyPath),
			want: tether.ErrInput,
		},
		{
			name: "invalid_base64",
			body: `{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","data":"!!!not-base64!!!"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
			want: tether.ErrInput,
		},
		{
			name: "base64_with_newline",
			body: `{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","data":"YQ==\n"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
			want: tether.ErrInput,
		},
		{
			name: "sha256_mismatch",
			body: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","sha256":%q,"path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, strings.Repeat("0", 64), pngPath),
			want: tether.ErrInput,
		},
		{
			name: "size_mismatch",
			body: fmt.Sprintf(`{"instructions":"Describe","parts":["What?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","size":123,"path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, pngPath),
			want: tether.ErrInput,
		},
		{
			name: "oversized_non_attachment_input",
			body: fmt.Sprintf(`{"instructions":%q,"parts":["Hi"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`, strings.Repeat("x", tether.MaxFrame+1)),
			want: tether.ErrSize,
		},
		{
			name: "unknown_field",
			body: `{"instructions":"Hi","parts":["Hi"],"extra":1,"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
			want: tether.ErrUnknown,
		},
		{
			name: "duplicate_key",
			body: `{"instructions":"Hi","instructions":"Again","parts":["Hi"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":1}`,
			want: tether.ErrDuplicate,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readCLIInput(t.Context(), strings.NewReader(tc.body), allowlist)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// CLI ingestion enforces count and cumulative attachment byte budgets
// before loading repeated file references or decoding oversized payloads.
func TestCLIReadInputEnforcesAggregateAttachmentBudget(t *testing.T) {
	allowDir := t.TempDir()
	allowlist, err := openAttachmentAllowlist(t.Context(), []string{allowDir})
	require.NoError(t, err)
	defer allowlist.Close()

	// Create a 12 MiB file; three references exceed the 32 MiB cumulative budget.
	chunk := bytes.Repeat([]byte("x"), 12<<20)
	bigPath := filepath.Join(allowDir, "chunk.txt")
	require.NoError(t, os.WriteFile(bigPath, chunk, 0600))

	t.Run("repeated_file_references_exceed_cumulative_budget", func(t *testing.T) {
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[
			{"id":"doc-1","kind":"document","media_type":"text/plain","path":%q},
			{"id":"doc-2","kind":"document","media_type":"text/plain","path":%q},
			{"id":"doc-3","kind":"document","media_type":"text/plain","path":%q}
		],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, bigPath, bigPath, bigPath)
		_, err := readCLIInput(t.Context(), strings.NewReader(body), allowlist)
		require.ErrorIs(t, err, tether.ErrAttachmentTotalSize)
		require.NotErrorIs(t, err, tether.ErrSize)
	})

	t.Run("too_many_attachments_rejected_before_loading", func(t *testing.T) {
		// Point entries at a nonexistent path: count check must reject with ErrAttachmentCount
		// before attempting to open any file.
		missing := filepath.Join(allowDir, "does-not-exist.txt")
		var items []string
		for i := range tether.MaxAttachments + 1 {
			items = append(items, fmt.Sprintf(`{"id":"doc-%d","kind":"document","media_type":"text/plain","path":%q}`, i, missing))
		}
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[%s],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, strings.Join(items, ","))
		_, err := readCLIInput(t.Context(), strings.NewReader(body), allowlist)
		require.ErrorIs(t, err, tether.ErrAttachmentCount)
		require.NotErrorIs(t, err, tether.ErrSize)
	})

	t.Run("duplicate_id_rejected_before_loading_files", func(t *testing.T) {
		missing := filepath.Join(allowDir, "does-not-exist.txt")
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[
			{"id":"dup","kind":"document","media_type":"text/plain","path":%q},
			{"id":"dup","kind":"document","media_type":"text/plain","path":%q}
		],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, bigPath, missing)
		_, err := readCLIInput(t.Context(), strings.NewReader(body), allowlist)
		require.ErrorIs(t, err, tether.ErrInput)
	})

	t.Run("single_file_exceeding_max_attachment_bytes", func(t *testing.T) {
		tooBigPath := filepath.Join(allowDir, "over16m.txt")
		f, err := os.Create(tooBigPath)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(tether.MaxAttachmentBytes+1))
		require.NoError(t, f.Close())
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[
			{"id":"big-1","kind":"document","media_type":"text/plain","path":%q}
		],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, tooBigPath)
		_, err = readCLIInput(t.Context(), strings.NewReader(body), allowlist)
		require.ErrorIs(t, err, tether.ErrAttachmentSize)
		require.NotErrorIs(t, err, tether.ErrSize)
	})

	t.Run("exact_aggregate_boundary_inline_base64_accepted", func(t *testing.T) {
		// Two 16 MiB inline base64 attachments total exact MaxTotalAttachmentBytes
		// (32 MiB raw, ~42.67 MiB base64 on stdin) and must be accepted.
		half := bytes.Repeat([]byte("a"), tether.MaxAttachmentBytes)
		b64 := base64.StdEncoding.EncodeToString(half)
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[
			{"id":"doc-1","kind":"document","media_type":"text/plain","data":%q},
			{"id":"doc-2","kind":"document","media_type":"text/plain","data":%q}
		],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, b64, b64)
		in, err := readCLIInput(t.Context(), strings.NewReader(body), nil)
		require.NoError(t, err)
		require.Len(t, in.Attachments, 2)
		require.Equal(t, int64(tether.MaxTotalAttachmentBytes), in.Attachments[0].Size+in.Attachments[1].Size)
	})

	t.Run("exact_aggregate_boundary_max_count_padding_inline_base64_accepted", func(t *testing.T) {
		// 14 x 1-byte (max base64 padding overhead) + (16 MiB - 14) + 16 MiB =
		// exact MaxTotalAttachmentBytes across MaxAttachments entries.
		var items []string
		oneB64 := base64.StdEncoding.EncodeToString([]byte("x"))
		for i := range tether.MaxAttachments - 2 {
			items = append(items, fmt.Sprintf(`{"id":"small-%d","kind":"document","media_type":"text/plain","data":%q}`, i, oneB64))
		}
		remA := bytes.Repeat([]byte("b"), tether.MaxAttachmentBytes-(tether.MaxAttachments-2))
		remB := bytes.Repeat([]byte("c"), tether.MaxAttachmentBytes)
		items = append(items,
			fmt.Sprintf(`{"id":"big-a","kind":"document","media_type":"text/plain","data":%q}`, base64.StdEncoding.EncodeToString(remA)),
			fmt.Sprintf(`{"id":"big-b","kind":"document","media_type":"text/plain","data":%q}`, base64.StdEncoding.EncodeToString(remB)),
		)
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[%s],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, strings.Join(items, ","))
		in, err := readCLIInput(t.Context(), strings.NewReader(body), nil)
		require.NoError(t, err)
		require.Len(t, in.Attachments, tether.MaxAttachments)
		var total int64
		for _, a := range in.Attachments {
			total += a.Size
		}
		require.Equal(t, int64(tether.MaxTotalAttachmentBytes), total)
	})

	t.Run("one_byte_over_aggregate_boundary_inline_base64_rejected", func(t *testing.T) {
		half := bytes.Repeat([]byte("a"), tether.MaxAttachmentBytes)
		b64 := base64.StdEncoding.EncodeToString(half)
		extra := base64.StdEncoding.EncodeToString([]byte("z"))
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[
			{"id":"doc-1","kind":"document","media_type":"text/plain","data":%q},
			{"id":"doc-2","kind":"document","media_type":"text/plain","data":%q},
			{"id":"doc-3","kind":"document","media_type":"text/plain","data":%q}
		],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, b64, b64, extra)
		_, err := readCLIInput(t.Context(), strings.NewReader(body), nil)
		require.ErrorIs(t, err, tether.ErrAttachmentTotalSize)
		require.NotErrorIs(t, err, tether.ErrSize)
	})

	t.Run("oversized_envelope_without_inline_data_rejected", func(t *testing.T) {
		// Padding whitespace beyond the non-data JSON envelope ceiling must fail
		// even when total bytes stay below maxCLIInputBytes.
		body := strings.Repeat(" ", tether.MaxFrame+1) + `{"instructions":"Read","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`
		_, err := readCLIInput(t.Context(), strings.NewReader(body), nil)
		require.ErrorIs(t, err, tether.ErrSize)
		require.NotErrorIs(t, err, tether.ErrAttachmentTotalSize)
	})

	t.Run("single_inline_base64_exceeding_max_attachment_bytes", func(t *testing.T) {
		over := bytes.Repeat([]byte("z"), tether.MaxAttachmentBytes+1)
		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[
			{"id":"big-inline","kind":"document","media_type":"text/plain","data":%q}
		],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, base64.StdEncoding.EncodeToString(over))
		_, err := readCLIInput(t.Context(), strings.NewReader(body), nil)
		require.ErrorIs(t, err, tether.ErrAttachmentSize)
		require.NotErrorIs(t, err, tether.ErrSize)
	})
}

// stdin and attachment ingestion must honor the attempt timeout and parent
// cancellation with interruptible readers and guaranteed worker termination.
func TestCLICancellationAwareIngestion(t *testing.T) {
	t.Run("stalled_stdin_honors_attempt_timeout", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		tracked := &readTrackingDeadliner{f: pr, readEntered: make(chan struct{})}
		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			done <- execute(t.Context(), []string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-timeout", "80ms",
			}, tracked, &out)
		}()

		select {
		case err := <-done:
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.False(t, tracked.inRead.Load(), "execute returned while stdin Read was still blocked")
			require.True(t, tracked.readCompleted.Load(), "stdin Read must terminate before execute returns")
		case <-time.After(500 * time.Millisecond):
			_ = pw.Close()
			t.Fatal("execute ignored -timeout while reading stalled stdin")
		}
	})

	t.Run("stalled_stdin_honors_parent_cancellation", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()

		tracked := &trackingOwnedPipe{ReadCloser: pr, readEntered: make(chan struct{})}
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			done <- execute(ctx, []string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-timeout", "5s",
			}, ownReadCloser(tracked), &out)
		}()

		select {
		case <-tracked.readEntered:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("timed out waiting for execute to begin reading stdin")
		}
		cancel(tether.ErrLease)

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrLease)
			require.False(t, tracked.inRead.Load(), "execute returned while owned stdin Read was still blocked")
			require.True(t, tracked.readCompleted.Load(), "owned stdin Read must terminate before execute returns")
			require.True(t, tracked.closed.Load(), "owned stdin pipe must be closed on cancellation")
		case <-time.After(500 * time.Millisecond):
			_ = pw.Close()
			t.Fatal("execute ignored parent cancellation while reading stalled stdin")
		}
	})

	t.Run("stalled_file_read_honors_cancellation", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pr.Close()
		defer pw.Close()

		tracked := &readTrackingDeadliner{f: pr, readEntered: make(chan struct{})}
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		done := make(chan error, 1)
		go func() {
			_, rErr := readAllContext(ctx, tracked, 1024)
			done <- rErr
		}()

		select {
		case <-tracked.readEntered:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("timed out waiting for readAllContext to begin reading")
		}
		cancel(tether.ErrLease)

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrLease)
			require.False(t, tracked.inRead.Load(), "readAllContext returned while Read was still blocked")
			require.True(t, tracked.readCompleted.Load(), "Read must terminate before readAllContext returns")
		case <-time.After(300 * time.Millisecond):
			_ = pw.Close()
			t.Fatal("readAllContext blocked past context cancellation on stalled read")
		}
	})

	for _, mode := range []string{"cancel", "timeout"} {
		t.Run("stalled_attachment_read_honors_"+mode+"_and_terminates_worker", func(t *testing.T) {
			allowDir := t.TempDir()
			targetPath := filepath.Join(allowDir, "stalled.txt")
			require.NoError(t, os.WriteFile(targetPath, []byte("ok"), 0600))
			realInfo, err := os.Stat(targetPath)
			require.NoError(t, err)

			allowlist, err := openAttachmentAllowlist(t.Context(), []string{allowDir})
			require.NoError(t, err)
			defer allowlist.Close()

			bf := newInterruptibleAttachmentFile(realInfo)
			allowlist.openFile = func(*os.Root, string) (attachmentFile, error) {
				return bf, nil
			}

			body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"doc-1","kind":"document","media_type":"text/plain","path":%q}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, targetPath)

			var ctx context.Context
			var stop func()
			var wantErr error
			if mode == "cancel" {
				c, cancel := context.WithCancelCause(t.Context())
				ctx = c
				stop = func() { cancel(nil) }
				wantErr = tether.ErrLease
				go func() {
					<-bf.readEntered
					cancel(tether.ErrLease)
				}()
			} else {
				c, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				ctx = c
				stop = cancel
				wantErr = context.DeadlineExceeded
			}
			defer stop()

			done := make(chan error, 1)
			go func() {
				_, rErr := readCLIInput(ctx, strings.NewReader(body), allowlist)
				done <- rErr
			}()

			select {
			case err := <-done:
				require.ErrorIs(t, err, wantErr)
			case <-time.After(400 * time.Millisecond):
				_ = bf.Close()
				t.Fatalf("readCLIInput blocked past %s during stalled read", mode)
			}

			// Verify both Read termination and Close completion BEFORE returning.
			require.False(t, bf.inRead.Load(), "readCLIInput returned while attachment Read was still active")
			require.True(t, bf.readCompleted.Load(), "attachment Read must terminate before readCLIInput returns")
			require.True(t, bf.closed.Load(), "attachment file must be closed before readCLIInput returns")
		})
	}

	t.Run("attachment_canceled_before_stat_closes_file_synchronously", func(t *testing.T) {
		allowDir := t.TempDir()
		targetPath := filepath.Join(allowDir, "stalled.txt")
		require.NoError(t, os.WriteFile(targetPath, []byte("ok"), 0600))
		realInfo, err := os.Stat(targetPath)
		require.NoError(t, err)

		allowlist, err := openAttachmentAllowlist(t.Context(), []string{allowDir})
		require.NoError(t, err)
		defer allowlist.Close()

		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		bf := newInterruptibleAttachmentFile(realInfo)
		allowlist.openFile = func(*os.Root, string) (attachmentFile, error) {
			cancel(tether.ErrLease)
			return bf, nil
		}

		body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"doc-1","kind":"document","media_type":"text/plain","path":%q}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, targetPath)
		_, rErr := readCLIInput(ctx, strings.NewReader(body), allowlist)
		require.ErrorIs(t, rErr, tether.ErrLease)
		require.True(t, bf.closed.Load(), "opened attachment file must be closed when canceled before Stat")
		require.False(t, bf.statCalled.Load(), "Stat must not run after cancellation during open")
	})
}

type trackingOwnedPipe struct {
	io.ReadCloser
	inRead        atomic.Bool
	readCompleted atomic.Bool
	closed        atomic.Bool
	readEntered   chan struct{}
	enterOnce     sync.Once
}

func (p *trackingOwnedPipe) Read(b []byte) (int, error) {
	p.inRead.Store(true)
	p.enterOnce.Do(func() { close(p.readEntered) })
	n, err := p.ReadCloser.Read(b)
	p.inRead.Store(false)
	p.readCompleted.Store(true)
	return n, err
}

func (p *trackingOwnedPipe) Close() error {
	p.closed.Store(true)
	return p.ReadCloser.Close()
}

type interruptibleAttachmentFile struct {
	info          os.FileInfo
	readEntered   chan struct{}
	closedCh      chan struct{}
	enterOnce     sync.Once
	closeOnce     sync.Once
	inRead        atomic.Bool
	readCompleted atomic.Bool
	statCalled    atomic.Bool
	closed        atomic.Bool
}

func newInterruptibleAttachmentFile(info os.FileInfo) *interruptibleAttachmentFile {
	return &interruptibleAttachmentFile{
		info:        info,
		readEntered: make(chan struct{}),
		closedCh:    make(chan struct{}),
	}
}

func (f *interruptibleAttachmentFile) Stat() (os.FileInfo, error) {
	f.statCalled.Store(true)
	return f.info, nil
}

func (f *interruptibleAttachmentFile) Read([]byte) (int, error) {
	f.inRead.Store(true)
	f.enterOnce.Do(func() { close(f.readEntered) })
	<-f.closedCh
	f.inRead.Store(false)
	f.readCompleted.Store(true)
	return 0, os.ErrClosed
}

func (f *interruptibleAttachmentFile) Close() error {
	f.closeOnce.Do(func() {
		f.closed.Store(true)
		close(f.closedCh)
	})
	return nil
}

// omitted optional attachment fields (sha256, size, filename, unused
// data/path) are accepted, while explicitly supplied invalid values ("", 0,
// null) are rejected rather than bypassing validation.
func TestCLIOptionalAttachmentFieldsPresenceVsInvalidValues(t *testing.T) {
	allowDir := t.TempDir()
	allowlist, err := openAttachmentAllowlist(t.Context(), []string{allowDir})
	require.NoError(t, err)
	defer allowlist.Close()

	payloadBytes := []byte("hello attachment")
	filePath := filepath.Join(allowDir, "note.txt")
	require.NoError(t, os.WriteFile(filePath, payloadBytes, 0600))
	b64 := base64.StdEncoding.EncodeToString(payloadBytes)
	wantSHA := fmt.Sprintf("%x", sha256.Sum256(payloadBytes))

	// Omitted optional fields succeed for both inline data and allowlisted path.
	for _, tc := range []struct {
		name string
		att  string
	}{
		{
			name: "omitted_optional_fields_data",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","data":%q}`, b64),
		},
		{
			name: "omitted_optional_fields_path",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","path":%q}`, filePath),
		},
		{
			name: "valid_explicit_sha256_size_filename",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","filename":"note.txt","sha256":%q,"size":%d,"data":%q}`, wantSHA, len(payloadBytes), b64),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[%s],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, tc.att)
			in, err := readCLIInput(t.Context(), strings.NewReader(body), allowlist)
			require.NoError(t, err)
			require.Len(t, in.Attachments, 1)
			require.Equal(t, wantSHA, in.Attachments[0].SHA256)
			require.Equal(t, int64(len(payloadBytes)), in.Attachments[0].Size)
		})
	}

	// Explicitly supplied empty, zero, or null values must be rejected.
	invalid := []struct {
		name string
		att  string
	}{
		{
			name: "explicit_empty_sha256",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","sha256":"","data":%q}`, b64),
		},
		{
			name: "explicit_null_sha256",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","sha256":null,"data":%q}`, b64),
		},
		{
			name: "explicit_zero_size",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","size":0,"data":%q}`, b64),
		},
		{
			name: "explicit_null_size",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","size":null,"data":%q}`, b64),
		},
		{
			name: "explicit_empty_sha256_with_path",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","sha256":"","path":%q}`, filePath),
		},
		{
			name: "explicit_zero_size_with_path",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","size":0,"path":%q}`, filePath),
		},
		{
			name: "explicit_empty_data_alongside_path",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","data":"","path":%q}`, filePath),
		},
		{
			name: "explicit_null_data_alongside_path",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","data":null,"path":%q}`, filePath),
		},
		{
			name: "explicit_empty_path_alongside_data",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","data":%q,"path":""}`, b64),
		},
		{
			name: "explicit_null_path_alongside_data",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","data":%q,"path":null}`, b64),
		},
		{
			name: "explicit_empty_filename",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","filename":"","data":%q}`, b64),
		},
		{
			name: "explicit_null_filename",
			att:  fmt.Sprintf(`{"id":"doc-1","kind":"document","media_type":"text/plain","filename":null,"data":%q}`, b64),
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"instructions":"Read","parts":["Go"],"attachments":[%s],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`, tc.att)
			_, err := readCLIInput(t.Context(), strings.NewReader(body), allowlist)
			require.ErrorIs(t, err, tether.ErrInput)
		})
	}
}

// connInstance adapts one end of a net.Pipe as a sandbox instance.
type connInstance struct{ net.Conn }

func (connInstance) Name() string                                 { return "cli-b7-fixture" }
func (connInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type pipeStarter struct{ peer chan net.Conn }

func (s pipeStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	s.peer <- b
	return connInstance{a}, nil
}

type refCodec struct{}

func (refCodec) ToolName(name string) string                     { return name }
func (refCodec) Encode(a tether.Answer) (json.RawMessage, error) { return encodeAnswerString(a) }
func (refCodec) Verify(route, query string, body json.RawMessage, want tether.Conversation) error {
	var m map[string]string
	if tether.StrictDecode(body, &m) != nil || len(want.Input.Attachments) != 1 || m["ref"] != want.Input.Attachments[0].Reference() {
		return tether.ErrRequest
	}
	return nil
}

// B7: end-to-end CLI host ingestion -> Host.Run -> sandbox reference-only Start
// frame (< MaxFrame, zero raw bytes) -> provider HTTP delivery with intact PNG.
func TestCLIHostEndToEndAttachmentRoundTrip(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), tether.MaxFrame)
	allowDir := t.TempDir()
	allowlist, err := openAttachmentAllowlist(t.Context(), []string{allowDir})
	require.NoError(t, err)
	defer allowlist.Close()
	pngPath := filepath.Join(allowDir, "diagram.png")
	require.NoError(t, os.WriteFile(pngPath, largePNG, 0600))

	inputJSON := fmt.Sprintf(`{"instructions":"Describe","parts":["What is shown?"],"attachments":[{"id":"img-1","kind":"image","media_type":"image/png","filename":"diagram.png","path":%q}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}`, pngPath)
	in, err := readCLIInput(t.Context(), strings.NewReader(inputJSON), allowlist)
	require.NoError(t, err)

	var providerGotBytes []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Input struct {
				Attachments []struct {
					Data []byte `json:"data"`
				} `json:"attachments"`
			} `json:"Input"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		require.Len(t, payload.Input.Attachments, 1)
		providerGotBytes = payload.Input.Attachments[0].Data
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Text":"Decoded 320x320 PNG."}`)
	}))
	defer server.Close()

	digest := "sha256:" + strings.Repeat("a", 64)
	starter := pipeStarter{peer: make(chan net.Conn, 1)}
	c := callbacks{endpoint: server.URL}
	h := tether.Host{
		Profile: tether.Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  tether.Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Codec:   refCodec{},
			Starter: starter,
		},
		Authority: &localAuthority{},
		Model:     c.model,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type outcome struct {
		res tether.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		r, e := h.Run(ctx, in)
		done <- outcome{r, e}
	}()

	conn := <-starter.peer
	defer conn.Close()

	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))
	require.Len(t, start.Input.Attachments, 1)
	require.Nil(t, start.Input.Attachments[0].Data, "sandbox Start frame must not receive raw attachment bytes")
	require.NoError(t, start.Input.ValidateReference())

	refBody, err := json.Marshal(map[string]string{"ref": start.Input.Attachments[0].Reference()})
	require.NoError(t, err)
	_, err = fmt.Fprintf(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":%s}`+"\n", refBody)
	require.NoError(t, err)

	var resp tether.Response
	require.NoError(t, dec.Decode(&resp))
	require.Equal(t, "reply", resp.Kind)
	require.True(t, resp.Final)

	code := 0
	sent := false
	exited, err := json.Marshal(tether.Event{
		Kind:     "exited",
		Reason:   "cli_exit",
		Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent},
		Late:     new(uint64),
	})
	require.NoError(t, err)
	_, err = conn.Write(append(exited, '\n'))
	require.NoError(t, err)

	got := <-done
	require.NoError(t, got.err)
	require.Equal(t, "Decoded 320x320 PNG.", got.res.Text)
	require.Equal(t, largePNG, providerGotBytes)
	decodedImg, err := png.Decode(bytes.NewReader(providerGotBytes))
	require.NoError(t, err)
	require.Equal(t, image.Rect(0, 0, 320, 320), decodedImg.Bounds())
}

// Golden regression test: default attempt-mode CLI stdout JSON and tether.Result
// JSON serialization must match the v0.1.0-rc.3 output contract plus the
// session-mode LeaseRenewals and C5 Usage totals (no ToolCalls field).
func TestCLIDefaultAttemptOutputContractGolden(t *testing.T) {
	code := 0
	sent := false
	finalResult := tether.Result{
		Text:       "Example summary.",
		Stopped:    false,
		Calls:      3,
		ModelCalls: 2,
		ToolCalls:  1,
		Reason:     "cli_exit",
		Evidence:   &tether.ExitEvidence{Code: &code, Sent: &sent},
		Late:       0,
		Egress:     0,
	}
	const wantFinal = `{"Text":"Example summary.","Stopped":false,"Calls":3,"ModelCalls":2,"LeaseRenewals":0,"Reason":"cli_exit","Evidence":{"code":0,"sent":false},"Late":0,"Egress":0,"Usage":{}}` + "\n"

	var rawBuf bytes.Buffer
	require.NoError(t, json.NewEncoder(&rawBuf).Encode(finalResult))
	require.Equal(t, wantFinal, rawBuf.String())

	stoppedResult := tether.Result{
		Text:       "",
		Stopped:    true,
		Calls:      2,
		ModelCalls: 1,
		ToolCalls:  1,
		Reason:     "",
		Evidence:   nil,
		Late:       0,
		Egress:     0,
	}
	const wantStopped = `{"Text":"","Stopped":true,"Calls":2,"ModelCalls":1,"LeaseRenewals":0,"Reason":"","Evidence":null,"Late":0,"Egress":0,"Usage":{}}` + "\n"

	rawBuf.Reset()
	require.NoError(t, json.NewEncoder(&rawBuf).Encode(stoppedResult))
	require.Equal(t, wantStopped, rawBuf.String())

	// Also verify full executeWithOptions stdout JSON end-to-end
	// across a model + tool + final attempt with telemetry disabled.

	turns := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		turns++
		w.Header().Set("Content-Type", "application/json")
		if turns == 1 {
			_, _ = io.WriteString(w, `{"Call":{"id":"call_1","name":"lookup","arguments":{"topic":"go"}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"Text":"Example summary."}`)
	}))
	defer server.Close()

	toolPath := filepath.Join(t.TempDir(), "lookup")
	require.NoError(t, os.WriteFile(toolPath, []byte("#!/bin/sh\ncat >/dev/null\necho '{\"Text\":\"Example facts.\",\"Stop\":false}'\n"), 0700))

	digest := "sha256:" + strings.Repeat("a", 64)
	starter := pipeStarter{peer: make(chan net.Conn, 1)}
	var stdout bytes.Buffer
	done := make(chan error, 1)
	stdinJSON := `{"instructions":"Summarize.","parts":["Example"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":3,"tools":[{"name":"lookup","description":"Look up.","schema":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}}]}`
	go func() {
		done <- executeWithOptions(t.Context(), []string{
			"-profile", "fixture",
			"-image", digest,
			"-runtime", "runsc",
			"-endpoint", server.URL,
			"-tool", toolPath,
			"-timeout", "25s",
		}, strings.NewReader(stdinJSON), &stdout, runOptions{profileLoader: func(id string, runtime tether.AdmittedRuntime, _ string, cfg tether.Config) (tether.Profile, error) {
			// Keep the golden attempt's heartbeat beyond -timeout so slow tool
			// startup on a busy machine cannot interleave a heartbeat frame or
			// bump LeaseRenewals above the golden contract's 0.
			cfg.Lease = 30 * time.Second
			cfg.Heartbeat = 29 * time.Second
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   plainTestCodec{},
				Starter: starter,
			}, nil
		}})
	}()

	conn := <-starter.peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))

	_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"turn":1}}`)
	require.NoError(t, err)
	var resp tether.Response
	require.NoError(t, dec.Decode(&resp))
	require.Equal(t, "reply", resp.Kind)

	_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{"topic":"go"}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&resp))
	require.Equal(t, "reply", resp.Kind)

	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"turn":2}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&resp))
	require.Equal(t, "reply", resp.Kind)
	require.True(t, resp.Final)

	exited, err := json.Marshal(tether.Event{
		Kind:     "exited",
		Reason:   "cli_exit",
		Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent},
		Late:     new(uint64),
	})
	require.NoError(t, err)
	_, err = conn.Write(append(exited, '\n'))
	require.NoError(t, err)

	require.NoError(t, <-done)
	// A launched attempt also reports the runner-verified policy digest.
	wantLaunched := strings.TrimSuffix(wantFinal, "}\n") + `,"Policy":"` + digest + `"}` + "\n"
	require.Equal(t, wantLaunched, stdout.String())
}

type plainTestCodec struct{}

func (plainTestCodec) ToolName(name string) string                     { return name }
func (plainTestCodec) Encode(a tether.Answer) (json.RawMessage, error) { return encodeAnswerString(a) }
func (plainTestCodec) Verify(route, query string, _ json.RawMessage, _ tether.Conversation) error {
	if route != "inference" || query != "none" {
		return tether.ErrAuxiliary
	}
	return nil
}

type countingReader struct {
	r         io.Reader
	bytesRead atomic.Int64
	onRead    func(total int64)
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		total := c.bytesRead.Add(int64(n))
		if c.onRead != nil {
			c.onRead(total)
		}
	}
	return n, err
}

func (c *countingReader) SetReadDeadline(time.Time) error {
	return nil
}

// CLI stdin ingestion must enforce envelope and collection limits during
// context-aware streaming parsing rather than buffering up to maxCLIInputBytes
// before structural validation.
func TestCLIReadInputEnforcesEnvelopeAndCollectionLimitsDuringStreaming(t *testing.T) {
	t.Run("attempt_mode_envelope_below_MaxFrame_allows_more_than_16384_values", func(t *testing.T) {
		const count = 20000
		var buf bytes.Buffer
		buf.WriteString(`{"instructions":"Read","parts":[`)
		for i := range count {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(`"a"`)
		}
		buf.WriteString(`],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)
		require.Less(t, buf.Len(), tether.MaxFrame)

		in, err := readCLIInput(t.Context(), bytes.NewReader(buf.Bytes()), nil)
		require.NoError(t, err)
		require.Len(t, in.Parts, count)
	})

	t.Run("huge_non_data_parts_array_stops_at_envelope_budget", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString(`{"instructions":"Read","parts":[`)
		for i := range 2_000_000 {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(`"a"`)
		}
		buf.WriteString(`],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)

		cr := &countingReader{r: bytes.NewReader(buf.Bytes())}
		_, err := readCLIInput(t.Context(), cr, nil)
		require.ErrorIs(t, err, tether.ErrSize)
		require.Less(t, cr.bytesRead.Load(), int64(tether.MaxFrame+(256<<10)),
			"non-data array must be rejected at envelope budget instead of buffering megabytes")
	})

	t.Run("huge_attachments_array_stops_at_max_attachments", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString(`{"instructions":"Read","parts":["Go"],"attachments":[`)
		for i := range 100_000 {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(`{}`)
		}
		buf.WriteString(`],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)

		cr := &countingReader{r: bytes.NewReader(buf.Bytes())}
		_, err := readCLIInput(t.Context(), cr, nil)
		require.ErrorIs(t, err, tether.ErrAttachmentCount)
		require.Less(t, cr.bytesRead.Load(), int64(256<<10),
			"excess attachment array elements must stop at MaxAttachments without reading the full stream")
	})

	t.Run("non_string_attachment_data_array_rejected_before_reading_megabytes", func(t *testing.T) {
		var buf bytes.Buffer
		buf.WriteString(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"a1","kind":"document","media_type":"text/plain","data":[`)
		for i := range 1_000_000 {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteByte('0')
		}
		buf.WriteString(`]}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)

		cr := &countingReader{r: bytes.NewReader(buf.Bytes())}
		_, err := readCLIInput(t.Context(), cr, nil)
		require.ErrorIs(t, err, tether.ErrInput)
		require.Less(t, cr.bytesRead.Load(), int64(256<<10),
			"non-string attachment data array must not consume the expanded base64 budget")
	})

	t.Run("oversized_single_inline_data_stops_before_reading_aggregate_budget", func(t *testing.T) {
		// 35 MiB of base64 in one attachment is below maxCLIInputBytes (~45 MiB)
		// but far above maxCLISingleEncodedAttachmentBytes (~22.37 MiB).
		var buf bytes.Buffer
		buf.WriteString(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"big","kind":"document","media_type":"text/plain","data":"`)
		buf.Write(bytes.Repeat([]byte("A"), 35<<20))
		buf.WriteString(`"}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)

		cr := &countingReader{r: bytes.NewReader(buf.Bytes())}
		_, err := readCLIInput(t.Context(), cr, nil)
		require.ErrorIs(t, err, tether.ErrAttachmentSize)
		require.Less(t, cr.bytesRead.Load(), int64(maxCLISingleEncodedAttachmentBytes+(512<<10)),
			"oversized single inline data string must stop promptly at single-attachment budget")
	})

	t.Run("duplicate_attachments_key_and_escaped_data_keys", func(t *testing.T) {
		_, err := readCLIInput(t.Context(), strings.NewReader(`{"instructions":"Read","parts":["Go"],"attachments":[],"attachments":[],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`), nil)
		require.ErrorIs(t, err, tether.ErrDuplicate)

		_, err = readCLIInput(t.Context(), strings.NewReader(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"a1","kind":"document","media_type":"text/plain","data":"YQ==","\u0064ata":"YQ=="}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`), nil)
		require.ErrorIs(t, err, tether.ErrDuplicate)

		in, err := readCLIInput(t.Context(), strings.NewReader(`{"instructions":"Read","parts":["Go"],"\u0061ttachments":[{"id":"a1","kind":"document","media_type":"text/plain","\u0064ata":"YQ=="}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`), nil)
		require.NoError(t, err)
		require.Len(t, in.Attachments, 1)
		require.Equal(t, []byte("a"), in.Attachments[0].Data)

		_, err = readCLIInput(t.Context(), strings.NewReader(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"a1","kind":"document","media_type":"text/plain","data":"\ud800"}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`), nil)
		require.ErrorIs(t, err, tether.ErrUnicode)

		_, err = readCLIInput(t.Context(), strings.NewReader(`{"instructions":"Read","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}{}`), nil)
		require.ErrorIs(t, err, tether.ErrTrailing)

		_, err = readCLIInput(t.Context(), strings.NewReader(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"a1","kind":"document","media_type":"text/plain","data":"YQ=="},],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`), nil)
		require.Error(t, err)
	})

	t.Run("cancellation_during_large_inline_data_stops_promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		var buf bytes.Buffer
		buf.WriteString(`{"instructions":"Read","parts":["Go"],"attachments":[{"id":"big","kind":"document","media_type":"text/plain","data":"`)
		buf.Write(bytes.Repeat([]byte("A"), 8<<20))
		buf.WriteString(`"}],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`)

		cr := &countingReader{
			r: bytes.NewReader(buf.Bytes()),
			onRead: func(total int64) {
				if total >= 64<<10 {
					cancel(tether.ErrLease)
				}
			},
		}
		_, err := readCLIInput(ctx, cr, nil)
		require.ErrorIs(t, err, tether.ErrLease)
		require.Less(t, cr.bytesRead.Load(), int64(1<<20),
			"cancellation during large inline data must abort reading promptly")
	})
}

type deadlineTrackingReader struct {
	r              io.Reader
	deadlineCalls  atomic.Int32
	onRead         func()
	onSetDeadline  func(time.Time)
	deadlineActive atomic.Bool
}

func (d *deadlineTrackingReader) Read(p []byte) (int, error) {
	if d.onRead != nil {
		d.onRead()
	}
	return d.r.Read(p)
}

func (d *deadlineTrackingReader) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		if rd, ok := d.r.(readDeadliner); ok {
			return rd.SetReadDeadline(t)
		}
		return nil
	}
	d.deadlineCalls.Add(1)
	d.deadlineActive.Store(true)
	defer d.deadlineActive.Store(false)
	if d.onSetDeadline != nil {
		d.onSetDeadline(t)
	}
	return nil
}

func TestReaderDeadlineCleanupOrderAndSynchronization(t *testing.T) {
	const validJSON = `{"instructions":"Read","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":128,"max_turns":1}`

	t.Run("normal_cleanup_does_not_expire_read_deadline", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			ctx, cancel := context.WithCancel(t.Context())
			dr := &deadlineTrackingReader{r: strings.NewReader(validJSON)}
			in, err := readCLIInput(ctx, dr, nil)
			// Give any erroneously scheduled AfterFunc goroutine a chance to run.
			time.Sleep(2 * time.Millisecond)
			cancel()
			require.NoError(t, err)
			require.Equal(t, "claude-sonnet-4-6", in.Model)
			require.Equal(t, int32(0), dr.deadlineCalls.Load(),
				"normal reader cleanup must unregister deadline callback before cancelling")
		}
	})

	t.Run("ctxReader_close_synchronizes_running_deadline_callback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		started := make(chan struct{})
		release := make(chan struct{})
		var finished atomic.Bool
		var startOnce sync.Once

		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		dr := &deadlineTrackingReader{
			r: pr,
			onSetDeadline: func(deadline time.Time) {
				startOnce.Do(func() { close(started) })
				<-release
				_ = pr.SetReadDeadline(deadline)
				finished.Store(true)
			},
		}

		cr, err := newCtxReader(ctx, dr)
		require.NoError(t, err)
		cancel()

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SetReadDeadline callback to start")
		}

		closed := make(chan struct{})
		go func() {
			cr.Close()
			close(closed)
		}()

		select {
		case <-closed:
			close(release)
			t.Fatal("ctxReader.Close returned while SetReadDeadline callback was still running")
		case <-time.After(50 * time.Millisecond):
		}

		close(release)
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for ctxReader.Close after SetReadDeadline finished")
		}
		require.True(t, finished.Load())
		require.False(t, dr.deadlineActive.Load())

		// Calling Close a second time must remain idempotent and not deadlock.
		cr.Close()
	})

	t.Run("readAllContext_synchronizes_running_deadline_callback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		readStarted := make(chan struct{})
		started := make(chan struct{})
		release := make(chan struct{})
		var finished atomic.Bool
		var readOnce, startOnce sync.Once

		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		dr := &deadlineTrackingReader{
			r: pr,
			onRead: func() {
				readOnce.Do(func() { close(readStarted) })
			},
			onSetDeadline: func(deadline time.Time) {
				startOnce.Do(func() { close(started) })
				_ = pr.SetReadDeadline(deadline)
				<-release
				finished.Store(true)
			},
		}

		done := make(chan error, 1)
		go func() {
			_, err := readAllContext(ctx, dr, 1024)
			done <- err
		}()

		select {
		case <-readStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for readAllContext to begin reading")
		}

		cancel()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SetReadDeadline callback to start")
		}

		select {
		case <-done:
			close(release)
			t.Fatal("readAllContext returned while SetReadDeadline callback was still running")
		case <-time.After(50 * time.Millisecond):
		}

		close(release)
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for readAllContext after SetReadDeadline finished")
		}
		require.True(t, finished.Load())
		require.False(t, dr.deadlineActive.Load())
	})

	t.Run("readAllContext_uncancelable_context_does_not_block_or_expire_deadline", func(t *testing.T) {
		dr := &deadlineTrackingReader{r: strings.NewReader("hello")}
		data, err := readAllContext(context.Background(), dr, 1024)
		require.NoError(t, err)
		require.Equal(t, []byte("hello"), data)
		require.Equal(t, int32(0), dr.deadlineCalls.Load())
	})
}

type readTrackingDeadliner struct {
	f             *os.File
	inRead        atomic.Bool
	readCompleted atomic.Bool
	readEntered   chan struct{}
	enterOnce     sync.Once
	postErrDelay  time.Duration
}

func (r *readTrackingDeadliner) Read(p []byte) (int, error) {
	r.inRead.Store(true)
	r.enterOnce.Do(func() { close(r.readEntered) })
	n, err := r.f.Read(p)
	if err != nil && r.postErrDelay > 0 {
		time.Sleep(r.postErrDelay)
	}
	r.inRead.Store(false)
	r.readCompleted.Store(true)
	return n, err
}

func (r *readTrackingDeadliner) SetReadDeadline(t time.Time) error {
	return r.f.SetReadDeadline(t)
}

func TestReaderWorkerTerminationAndEarlyRejection(t *testing.T) {
	t.Run("early_scanner_rejection_leaves_no_blocked_read_on_live_pipe", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		tracked := &readTrackingDeadliner{
			f:           pr,
			readEntered: make(chan struct{}),
		}

		// Write an oversized envelope without closing pw so any read-ahead
		// goroutine blocks on the next Read unless properly interrupted or avoided.
		writeDone := make(chan error, 1)
		go func() {
			payload := `{"instructions":"` + strings.Repeat("a", tether.MaxFrame+64)
			_, wErr := io.WriteString(pw, payload)
			writeDone <- wErr
		}()

		_, err = readCLIInput(t.Context(), tracked, nil)
		require.ErrorIs(t, err, tether.ErrSize)
		// Give any leaked read-ahead goroutine time to enter a second blocking Read.
		time.Sleep(25 * time.Millisecond)
		require.False(t, tracked.inRead.Load(), "early scanner rejection must not leave a reader goroutine blocked on live pipe")
		_ = pw.Close()
		<-writeDone
	})

	t.Run("cancellation_guarantees_read_terminated_before_return_scanCLIInput", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		tracked := &readTrackingDeadliner{
			f:            pr,
			readEntered:  make(chan struct{}),
			postErrDelay: 80 * time.Millisecond,
		}

		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		done := make(chan error, 1)
		go func() {
			_, rErr := readCLIInput(ctx, tracked, nil)
			done <- rErr
		}()

		select {
		case <-tracked.readEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for scanCLIInput to enter Read")
		}

		cancel(tether.ErrLease)

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrLease)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for readCLIInput cancellation")
		}

		require.False(t, tracked.inRead.Load(), "readCLIInput returned while reader was still inside Read")
		require.True(t, tracked.readCompleted.Load(), "readCLIInput returned before blocked Read exited")
	})

	t.Run("cancellation_guarantees_read_terminated_before_return_readAllContext", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		tracked := &readTrackingDeadliner{
			f:            pr,
			readEntered:  make(chan struct{}),
			postErrDelay: 80 * time.Millisecond,
		}

		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		done := make(chan error, 1)
		go func() {
			_, rErr := readAllContext(ctx, tracked, 1024)
			done <- rErr
		}()

		select {
		case <-tracked.readEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for readAllContext to enter Read")
		}

		cancel(tether.ErrLease)

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrLease)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for readAllContext cancellation")
		}

		require.False(t, tracked.inRead.Load(), "readAllContext returned while reader was still inside Read")
		require.True(t, tracked.readCompleted.Load(), "readAllContext returned before blocked Read exited")
	})

	t.Run("borrowed_reader_uses_deadline_and_never_calls_Close", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		defer pw.Close()
		defer pr.Close()

		tracked := &borrowedCloseTrackingDeadliner{
			readTrackingDeadliner: readTrackingDeadliner{
				f:           pr,
				readEntered: make(chan struct{}),
			},
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)

		done := make(chan error, 1)
		go func() {
			_, rErr := readAllContext(ctx, tracked, 1024)
			done <- rErr
		}()

		<-tracked.readEntered
		cancel(tether.ErrLease)

		require.ErrorIs(t, <-done, tether.ErrLease)
		require.False(t, tracked.inRead.Load())
		require.True(t, tracked.readCompleted.Load())
		require.False(t, tracked.closed.Load(), "borrowed reader without explicit ownership must not be closed on cancel")
	})
}

type borrowedCloseTrackingDeadliner struct {
	readTrackingDeadliner
	closed atomic.Bool
}

func (b *borrowedCloseTrackingDeadliner) Close() error {
	b.closed.Store(true)
	return b.f.Close()
}

type blockingNonDeadliner struct {
	readCalled atomic.Bool
	unblock    chan struct{}
}

func (b *blockingNonDeadliner) Read([]byte) (int, error) {
	b.readCalled.Store(true)
	<-b.unblock
	return 0, io.EOF
}

type noDeadlineBlockingReader struct {
	blockingNonDeadliner
}

func (*noDeadlineBlockingReader) SetReadDeadline(time.Time) error {
	return os.ErrNoDeadline
}

func TestUnsupportedNonInterruptibleReadersRejected(t *testing.T) {
	t.Run("non_deadliner_borrowed_reader_rejected_before_read", func(t *testing.T) {
		r := &blockingNonDeadliner{unblock: make(chan struct{})}
		defer close(r.unblock)

		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			done <- execute(t.Context(), []string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-timeout", "80ms",
			}, r, &out)
		}()

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrConfig)
			require.False(t, r.readCalled.Load(), "unsupported reader must be rejected before calling Read")
		case <-time.After(500 * time.Millisecond):
			t.Fatal("execute blocked on unsupported non-deadliner reader despite -timeout")
		}

		_, err := readAllContext(t.Context(), r, 1024)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.False(t, r.readCalled.Load())
	})

	t.Run("deadliner_returning_ErrNoDeadline_rejected_before_read", func(t *testing.T) {
		r := &noDeadlineBlockingReader{blockingNonDeadliner: blockingNonDeadliner{unblock: make(chan struct{})}}
		defer close(r.unblock)

		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			done <- execute(t.Context(), []string{
				"-profile", "nonexistent",
				"-image", "sha256:" + strings.Repeat("a", 64),
				"-endpoint", "http://127.0.0.1:8080/model",
				"-timeout", "80ms",
			}, r, &out)
		}()

		select {
		case err := <-done:
			require.ErrorIs(t, err, tether.ErrConfig)
			require.ErrorIs(t, err, os.ErrNoDeadline)
			require.False(t, r.readCalled.Load(), "reader with unsupported deadlines must be rejected before calling Read")
		case <-time.After(500 * time.Millisecond):
			t.Fatal("execute blocked on reader returning os.ErrNoDeadline despite -timeout")
		}

		_, err := readAllContext(t.Context(), r, 1024)
		require.ErrorIs(t, err, tether.ErrConfig)
		require.ErrorIs(t, err, os.ErrNoDeadline)
		require.False(t, r.readCalled.Load())
	})

	t.Run("nil_reader_rejected", func(t *testing.T) {
		_, err := readCLIInput(t.Context(), nil, nil)
		require.ErrorIs(t, err, tether.ErrConfig)
		_, err = readAllContext(t.Context(), nil, 1024)
		require.ErrorIs(t, err, tether.ErrConfig)
	})
}

// A1: CLI JSON output retains the verified policy digest from Result.
func TestExecuteOutputsVerifiedPolicyDigest(t *testing.T) {
	_, wantDigest, err := tether.LoadPolicy("claude")
	require.NoError(t, err)

	modelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Text":"cli-final-answer"}`)
	}))
	defer modelServer.Close()

	var sawStartPolicy string
	opts := runOptions{
		profileLoader: func(id string, runtime tether.AdmittedRuntime, label string, cfg tether.Config) (tether.Profile, error) {
			p, perr := tether.Builtin(id, runtime, label, cfg)
			if perr != nil {
				return p, perr
			}
			p.Codec = testCodec{}
			p.Starter = testStarter{wantPolicy: wantDigest, gotPolicy: &sawStartPolicy}
			return p, nil
		},
	}

	inputJSON := `{"instructions":"Summarize.","parts":["Hello"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}`
	var out bytes.Buffer
	err = executeWithOptions(t.Context(), []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", modelServer.URL,
	}, strings.NewReader(inputJSON), &out, opts)
	require.NoError(t, err)
	require.Equal(t, wantDigest, sawStartPolicy)

	var decoded tether.Result
	require.NoError(t, json.Unmarshal(out.Bytes(), &decoded))
	require.Equal(t, "cli-final-answer", decoded.Text)
	require.Equal(t, wantDigest, decoded.Policy)

	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(out.Bytes(), &rawMap))
	require.Equal(t, wantDigest, rawMap["Policy"])

	// When the runner rejects the policy digest at startup, CLI execution fails
	// and writes only the coded terminal error, with no model answer.
	mismatchOpts := runOptions{
		profileLoader: func(id string, runtime tether.AdmittedRuntime, label string, cfg tether.Config) (tether.Profile, error) {
			p, perr := tether.Builtin(id, runtime, label, cfg)
			if perr != nil {
				return p, perr
			}
			p.Codec = testCodec{}
			p.Starter = testStarter{wantPolicy: "sha256:" + strings.Repeat("0", 64)}
			return p, nil
		},
	}
	var errOut bytes.Buffer
	err = executeWithOptions(t.Context(), []string{
		"-profile", "claude",
		"-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc",
		"-allow-runc",
		"-endpoint", modelServer.URL,
	}, strings.NewReader(inputJSON), &errOut, mismatchOpts)
	require.ErrorIs(t, err, tether.ErrStart)
	var failed terminalOutput
	require.NoError(t, json.Unmarshal(errOut.Bytes(), &failed))
	require.Empty(t, failed.Text)
	require.NotEmpty(t, failed.ErrorCode)
}

// encodeAnswerString wraps the answer's JSON in a JSON string: every codec's
// Encode output must be a non-null JSON string (PROTOCOL.md reply frame).
func encodeAnswerString(a tether.Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}

// signalOnClose delivers SIGTERM while the host tears the instance down, and
// goes on once the command has acted on it.
type signalOnClose struct {
	*pipeInstance
	once    sync.Once
	signals chan<- os.Signal
	handled <-chan struct{}
}

func (s *signalOnClose) Close() error {
	s.once.Do(func() {
		s.signals <- syscall.SIGTERM
		<-s.handled
	})
	return s.pipeInstance.Close()
}

// PROTOCOL.md, HOST-3: a teardown interruption does not replace the initiating
// error. A SIGTERM during the teardown of a failed attempt leaves its code.
func TestCommandSIGTERMDuringTeardownKeepsTheInitiatingError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	sigCh := make(chan os.Signal, 1)
	handled := make(chan struct{})
	inst := &signalOnClose{pipeInstance: newPipeInstance("late-sigterm"), signals: sigCh, handled: handled}
	starter := funcStarter(func(context.Context, tether.Isolation) (tether.Instance, error) {
		go func() {
			scan := bufio.NewScanner(inst.guestR)
			if !scan.Scan() {
				return
			}
			_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
			for scan.Scan() {
				var resp tether.Response
				if json.Unmarshal(scan.Bytes(), &resp) == nil && resp.Kind == "refuse" {
					_, _ = io.WriteString(inst.guestW, `{"kind":"failure","reason":"refused"}`+"\n")
				}
			}
		}()
		return inst, nil
	})
	var stdout bytes.Buffer
	err := executeWithOptions(t.Context(), []string{
		"-profile", "claude", "-image", "sha256:" + strings.Repeat("b", 64),
		"-runtime", "runc", "-allow-runc", "-endpoint", server.URL, "-timeout", "10s",
	}, strings.NewReader(`{"instructions":"Test","parts":["hello"],"model":"test-model","max_tokens":1024,"max_turns":2}`), &stdout, runOptions{
		profileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
			return testFakeProfile(t, starter), nil
		},
		signals:         sigCh,
		onSignalHandled: func() { close(handled) },
	})
	require.ErrorIs(t, err, tether.ErrProvider)
	require.NotErrorIs(t, err, tether.ErrRevoked)
	var term terminalOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &term), "stdout=%q", stdout.String())
	require.Equal(t, tether.ErrorCodeModelError, term.ErrorCode)
	require.False(t, term.Revoked)
}

// PROTOCOL.md, "Stable error codes" (C7): a reply that cannot be decoded is the
// callback's failure and not a mistake in the configuration, and one that is
// too large keeps its limit.
func TestAnUndecodableReplyIsTheCallbacksFailure(t *testing.T) {
	var answer tether.Answer
	for kind, code := range map[error]tether.ErrorCode{
		tether.ErrResponse: tether.ErrorCodeModelError,
		tether.ErrOutput:   tether.ErrorCodeToolRefused,
	} {
		for _, reply := range []string{"{", `{"nope":1}`, `{"Text":"a","Text":"b"}`} {
			err := badReply(kind, readJSON(strings.NewReader(reply), &answer))
			require.Equal(t, code, tether.ErrorCodeOf(err), reply)
		}
		large := strings.NewReader(`"` + strings.Repeat("x", tether.MaxFrame) + `"`)
		require.Equal(t, tether.ErrorCodeLimitExceeded, tether.ErrorCodeOf(badReply(kind, readJSON(large, &answer))))
	}
	require.NoError(t, badReply(tether.ErrOutput, nil))
}
