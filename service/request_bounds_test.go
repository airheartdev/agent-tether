package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// A millisecond field that is negative or too large for a duration is refused
// instead of wrapping into a different, valid-looking duration.
func TestMillisecondFieldsRefuseOutOfRangeValues(t *testing.T) {
	d, err := msDuration("lease_ms", maxDurationMS)
	require.NoError(t, err)
	require.Equal(t, time.Duration(maxDurationMS)*time.Millisecond, d)
	// 18446744088710 ms wraps to roughly 15 s when multiplied unchecked.
	for _, ms := range []int64{-1, maxDurationMS + 1, 18446744088710, math.MaxInt64, math.MinInt64} {
		_, err := msDuration("lease_ms", ms)
		require.ErrorIs(t, err, ErrDurationRange, "%d", ms)
		require.ErrorIs(t, err, tether.ErrConfig, "%d", ms)
	}

	for _, field := range []string{"heartbeat", "lease", "grace", "ceiling", "pause"} {
		args := map[string]int64{"heartbeat": 0, "lease": 0, "grace": 0, "ceiling": 0, "pause": 0}
		args[field] = 18446744088710
		_, err := buildConfig("img", args["heartbeat"], args["lease"], args["grace"], args["ceiling"], args["pause"], tether.Limits{})
		require.ErrorIs(t, err, ErrDurationRange, field)
	}
	cfg, err := buildConfig("img", 0, 0, 0, 0, 0, tether.Limits{})
	require.NoError(t, err)
	require.Equal(t, tether.Config{Image: "img", Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}, cfg)

	// Both creation endpoints refuse the request before loading a profile.
	sock := shortTempSocket(t, "bounds.sock")
	var loaderCalls atomic.Int32
	srv, err := New(Options{SocketPath: sock, ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
		loaderCalls.Add(1)
		return tether.Profile{}, tether.ErrConfig
	}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	client := unixHTTPClient(sock)
	for _, path := range []string{"/v1/attempts", "/v1/sessions"} {
		for _, field := range []string{"timeout_ms", "lease_ms", "heartbeat_ms", "grace_ms", "lease_ceiling_ms"} {
			resp := postJSON(t, client, "http://unix"+path, map[string]any{"profile": "claude", "image": "sha256:" + strings.Repeat("a", 64), field: int64(18446744088710)})
			_ = resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%s %s", path, field)
		}
	}
	require.Zero(t, loaderCalls.Load())
}

// Close does not return while a connection that never finishes its request is
// still open: after the graceful window it forces the connection shut.
func TestCloseForcesStalledConnectionsShut(t *testing.T) {
	sock := shortTempSocket(t, "stall.sock")
	srv, err := New(Options{SocketPath: sock})
	require.NoError(t, err)

	conn, err := net.Dial("unix", sock)
	require.NoError(t, err)
	defer conn.Close()
	// A valid header that promises a body, then silence.
	_, err = conn.Write([]byte("POST /v1/attempts HTTP/1.1\r\nHost: unix\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{"))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)

	require.NoError(t, srv.Close())
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 1024)
	for {
		_, err = conn.Read(buf)
		if err != nil {
			break
		}
	}
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the stalled connection must be closed by Close, got %v", err)
}

// Close revokes a session whose sandbox is still starting, so the launch does
// not keep running after the service has shut down.
func TestCloseRevokesSessionStillLaunching(t *testing.T) {
	sock := shortTempSocket(t, "launch.sock")
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			p, err := tether.Builtin(id, runtime, model, cfg)
			if err != nil {
				return tether.Profile{}, err
			}
			p.Starter = starterFunc(func(ctx context.Context, _ tether.Isolation) (tether.Instance, error) {
				close(entered)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			})
			return p, nil
		},
	})
	require.NoError(t, err)

	status := make(chan int, 1)
	go func() {
		resp, err := unixHTTPClient(sock).Post("http://unix/v1/sessions", "application/json", strings.NewReader(
			`{"profile":"claude","runtime":"runc","image":"sha256:`+strings.Repeat("b", 64)+`","heartbeat_ms":100,"lease_ms":5000,"grace_ms":300,`+
				`"input":{"instructions":"Help.","parts":["hello"],"model":"claude-sonnet-4-6","allowed_models":["claude-sonnet-4-6"],"max_tokens":512}}`))
		if err != nil {
			status <- 0
			return
		}
		_ = resp.Body.Close()
		status <- resp.StatusCode
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the session launch never reached the starter")
	}

	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("Close did not revoke the launching session")
	}
	require.NoError(t, <-closed)
	require.NotEqual(t, http.StatusCreated, <-status)
}

// A session model reply is its session_response, passed on whole, so a raw
// body together with a structured answer or calls reaches the session and is
// refused there as ambiguous (tether.ErrResponse); the service drops nothing.
func TestSessionReplyIsItsSessionResponseWhole(t *testing.T) {
	raw := json.RawMessage(`{"id":"msg_1"}`)
	answer := &tether.Answer{Text: "hi"}
	calls := []tether.Call{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}
	one := 1
	usage := &tether.Usage{Input: &one}

	whole := tether.SessionModelResponse{RawBody: raw, Answer: answer, Calls: calls, Usage: usage}
	resp, ok := sessionResponseFromReply(CallbackReplyRequest{SessionResponse: &whole})
	require.True(t, ok)
	require.Equal(t, whole, resp)

	nullRaw, ok := sessionResponseFromReply(CallbackReplyRequest{SessionResponse: &tether.SessionModelResponse{RawBody: json.RawMessage(` null `), Calls: calls}})
	require.True(t, ok)
	require.Empty(t, nullRaw.RawBody)

	_, ok = sessionResponseFromReply(CallbackReplyRequest{})
	require.False(t, ok)
	_, ok = sessionResponseFromReply(CallbackReplyRequest{Answer: answer})
	require.False(t, ok, "an attempt answer is not a session response")

	failed, ok := sessionResponseFromReply(CallbackReplyRequest{SessionResponse: &tether.SessionModelResponse{Usage: usage}, Error: &CallbackErrorPayload{Code: tether.ErrorCodeModelError}})
	require.True(t, ok)
	require.Equal(t, usage, failed.Usage, "a failed reply keeps the usage it states")
}

// Each part of a callback reply has one place on the wire. A reply that states
// usage or a raw body at the top level, or carries two of answer,
// session_response and tool_result, is refused instead of reconciled.
func TestCallbackReplyStatesEachPartInOnePlace(t *testing.T) {
	answer := &tether.Answer{Text: "hi"}
	sr := &tether.SessionModelResponse{Answer: answer}
	tr := &tether.ToolResult{Text: "ok"}
	for name, reply := range map[string]CallbackReplyRequest{
		"top-level usage":                 {Answer: answer, Usage: json.RawMessage(`{"input_tokens":1}`)},
		"top-level usage beside an error": {Error: &CallbackErrorPayload{Code: tether.ErrorCodeModelError}, Usage: json.RawMessage(`{"input_tokens":1}`)},
		"top-level raw body":              {SessionResponse: sr, RawBody: json.RawMessage(`{"id":"msg_1"}`)},
		"answer and session response":     {Answer: answer, SessionResponse: sr},
		"answer and tool result":          {Answer: answer, ToolResult: tr},
		"session response and tool":       {SessionResponse: sr, ToolResult: tr},
	} {
		require.ErrorIs(t, validateCallbackReply(&reply), tether.ErrInput, name)
	}
	for name, reply := range map[string]CallbackReplyRequest{
		"answer":           {Answer: answer},
		"session response": {SessionResponse: sr},
		"tool result":      {ToolResult: tr},
		"error with usage": {Answer: &tether.Answer{Usage: tether.Usage{}}, Error: &CallbackErrorPayload{Code: tether.ErrorCodeModelError}},
		"empty":            {},
	} {
		require.NoError(t, validateCallbackReply(&reply), name)
	}

	one := 1
	failed, stated := attemptAnswerFromReply(CallbackReplyRequest{Answer: &tether.Answer{Usage: tether.Usage{Input: &one}}, Error: &CallbackErrorPayload{}})
	require.True(t, stated)
	require.Equal(t, 1, *failed.Usage.Input, "a failed attempt reply keeps the usage inside its answer")
	_, stated = attemptAnswerFromReply(CallbackReplyRequest{SessionResponse: sr})
	require.False(t, stated, "a session response is not an attempt answer")
}

// A null option is not an unset option: the service refuses it instead of
// applying its default, so no client has to guard its own encoder.
func TestNullOptionIsRefusedNotDefaulted(t *testing.T) {
	for _, body := range []string{
		`{"profile":"claude","timeout_ms":null}`,
		`{"profile":"claude","limits":null}`,
		`{"profile":"claude","limits":{"MaxFrame":null}}`,
		`{"answer":null}`,
	} {
		require.ErrorIs(t, refuseNullOptions([]byte(body)), tether.ErrInput, body)
	}
	for _, body := range []string{
		`{"profile":"claude","timeout_ms":1000,"limits":{"MaxFrame":262144}}`,
		`{"input":{"tools":[{"schema":{"default":null}}]}}`,
		`[]`,
	} {
		require.NoError(t, refuseNullOptions([]byte(body)), body)
	}
}

// C1: a profile that cannot be resolved because the sandbox is unavailable is
// the service's condition (503), not a fault in the request (400).
func TestUnavailableSandboxAtProfileLoadIsServiceUnavailable(t *testing.T) {
	sock := shortTempSocket(t, "sandbox.sock")
	srv, err := New(Options{SocketPath: sock, AllowRunc: true, ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
		return tether.Profile{}, tether.ErrSandbox
	}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	client := unixHTTPClient(sock)
	inputs := map[string]map[string]any{
		"/v1/attempts": {"instructions": "Help.", "parts": []string{"hello"}, "model": "claude-sonnet-4-6", "max_tokens": 512, "max_turns": 2},
		"/v1/sessions": {"instructions": "Help.", "parts": []string{"hello"}, "model": "claude-sonnet-4-6", "allowed_models": []string{"claude-sonnet-4-6"}, "max_tokens": 512},
	}
	for _, path := range []string{"/v1/attempts", "/v1/sessions"} {
		resp := postJSON(t, client, "http://unix"+path, map[string]any{
			"profile": "claude", "runtime": "runc", "image": "sha256:" + strings.Repeat("a", 64),
			"input": inputs[path],
		})
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "%s: %s", path, body)
	}
}

// C1: a profile loader that never returns cannot keep an active-run slot. The
// run is refused when its startup window ends and the slot is free again.
func TestStuckProfileLoaderDoesNotKeepARunSlot(t *testing.T) {
	sock := shortTempSocket(t, "stuck.sock")
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	var calls atomic.Int32
	srv, err := New(Options{SocketPath: sock, AllowRunc: true, MaxActiveRuns: 1, ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
		if calls.Add(1) == 1 {
			<-stuck
		}
		return tether.Profile{}, tether.ErrConfig
	}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	client := unixHTTPClient(sock)
	body := map[string]any{
		"profile": "claude", "runtime": "runc", "image": "sha256:" + strings.Repeat("a", 64),
		"heartbeat_ms": 100, "lease_ms": 300, "grace_ms": 100,
		"input": map[string]any{"instructions": "Help.", "parts": []string{"hello"}, "model": "claude-sonnet-4-6", "max_tokens": 512, "max_turns": 2},
	}
	started := time.Now()
	resp := postJSON(t, client, "http://unix/v1/attempts", body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.Less(t, time.Since(started), 5*time.Second)

	// The slot is free: the next run reaches the loader instead of 429.
	resp = postJSON(t, client, "http://unix/v1/attempts", body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Equal(t, int32(2), calls.Load())
}

// C1: a run whose creating request ends before it was answered is revoked,
// because that client never learns the id it would need to stream, answer or
// revoke it. A request that was answered leaves the run alone.
func TestRunIsRevokedWhenItsCreatorLeavesUnanswered(t *testing.T) {
	sock := shortTempSocket(t, "leave.sock")
	srv, err := New(Options{SocketPath: sock})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	for _, leaves := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		req := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil).WithContext(ctx)
		entry := srv.newRunEntry("session", "ses", func(error) {}, false)
		stop := revokeIfCreatorLeaves(req, entry)
		if !leaves {
			stop()
		}
		cancel()
		if leaves {
			require.Eventually(t, entry.auth.isRevoked, 2*time.Second, 5*time.Millisecond)
			continue
		}
		time.Sleep(50 * time.Millisecond)
		require.False(t, entry.auth.isRevoked())
	}
}

// hangUpOnFlush is a client that ends its request the moment the response has
// been sent, while the handler is still running.
type hangUpOnFlush struct {
	*httptest.ResponseRecorder
	hangUp context.CancelFunc
}

func (w hangUpOnFlush) FlushError() error {
	w.hangUp()
	time.Sleep(50 * time.Millisecond) // time for a wrongly live watch to revoke
	return nil
}

// C1: a client that hangs up as soon as it has read the run's id keeps its
// run: it can stream, answer or revoke it over another connection.
func TestRunSurvivesItsCreatorHangingUpAfterTheAnswer(t *testing.T) {
	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: shortTempSocket(t, "hangup.sock"),
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			p, err := tether.Builtin(id, runtime, model, cfg)
			p.Starter = starterFunc(func(context.Context, tether.Isolation) (tether.Instance, error) {
				inst := newMemPipeInstance("hangup")
				go func() {
					scan := bufio.NewScanner(inst.guestR)
					if scan.Scan() {
						_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`+"\n")
					}
					for scan.Scan() {
					}
				}()
				return inst, nil
			})
			return p, err
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	run := `"profile":"claude","runtime":"runc","image":"sha256:` + strings.Repeat("a", 64) + `","timeout_ms":10000,"heartbeat_ms":500,"lease_ms":5000,"grace_ms":200,`
	for kind, tc := range map[string]struct {
		handle http.HandlerFunc
		body   string
	}{
		"attempt": {srv.handleAttempts, `{` + run + `"input":{"instructions":"Help.","parts":["Go"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`},
		"session": {srv.handleSessions, `{` + run + `"input":{"instructions":"Help.","model":"claude-sonnet-4-6","allowed_models":["claude-sonnet-4-6"],"max_tokens":1024}}`},
	} {
		ctx, hangUp := context.WithCancel(t.Context())
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/"+kind+"s", strings.NewReader(tc.body)).WithContext(ctx)
		tc.handle(hangUpOnFlush{rec, hangUp}, req)
		require.Equal(t, http.StatusCreated, rec.Code, "%s: %s", kind, rec.Body.String())
		var created CreateResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
		srv.mu.Lock()
		entry := srv.runs[created.ID]
		srv.mu.Unlock()
		require.NotNil(t, entry, kind)
		require.False(t, entry.auth.isRevoked(), kind)
	}
}

type failingResponseWriter struct{ header http.Header }

func (w *failingResponseWriter) Header() http.Header       { return w.header }
func (w *failingResponseWriter) WriteHeader(int)           {}
func (w *failingResponseWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type unflushableResponseWriter struct{ *httptest.ResponseRecorder }

func (w unflushableResponseWriter) FlushError() error { return io.ErrClosedPipe }

// C1: a creation response that cannot be written or sent revokes the run,
// because its client never learns the id. One that is sent leaves it alone.
func TestRunIsRevokedWhenItsCreationResponseCannotBeSent(t *testing.T) {
	sock := shortTempSocket(t, "resp.sock")
	srv, err := New(Options{SocketPath: sock})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	for name, w := range map[string]http.ResponseWriter{
		"write fails": &failingResponseWriter{header: http.Header{}},
		"flush fails": unflushableResponseWriter{httptest.NewRecorder()},
	} {
		entry := srv.newRunEntry("attempt", "att", func(error) {}, false)
		writeCreated(w, entry)
		require.True(t, entry.auth.isRevoked(), name)
	}
	entry := srv.newRunEntry("attempt", "att", func(error) {}, false)
	rec := httptest.NewRecorder()
	writeCreated(rec, entry)
	require.False(t, entry.auth.isRevoked())
	require.Equal(t, http.StatusCreated, rec.Code)
}

// SECURITY.md, "Runtime admission": the operator allows a runtime and the client names
// one. A profile loader cannot answer a gVisor request with a runc profile.
func TestProfileLoaderCannotChangeTheRequestedRuntime(t *testing.T) {
	runc, err := tether.RuntimePolicy{AllowRunc: true}.Admit(tether.RuntimeRunc)
	require.NoError(t, err)
	srv, err := New(Options{SocketPath: shortTempSocket(t, "swap.sock"), AllowRunc: true, ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
		return tether.Profile{Runtime: runc}, nil
	}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	cfg := tether.Config{Lease: time.Minute}
	_, err = srv.resolveProfile(t.Context(), "claude", "", "m", cfg)
	require.ErrorIs(t, err, tether.ErrRuntimePinned)
	require.ErrorIs(t, err, tether.ErrConfig)
	_, err = srv.resolveProfile(t.Context(), "claude", tether.RuntimeRunc, "m", cfg)
	require.NoError(t, err)
}

// C1: cancelling a create request during profile resolution is the caller's
// revocation (HTTP 400, code "revoked", not_sent=true), not an unavailable
// sandbox (503). A startup window that expires while resolving keeps 503 with
// code "timeout" and not_sent=true.
func TestResolveProfileCancellationAndDeadlinePublicBehaviour(t *testing.T) {
	inputs := map[string]map[string]any{
		"/v1/attempts": {"instructions": "Help.", "parts": []string{"hello"}, "model": "claude-sonnet-4-6", "max_tokens": 512, "max_turns": 2},
		"/v1/sessions": {"instructions": "Help.", "parts": []string{"hello"}, "model": "claude-sonnet-4-6", "allowed_models": []string{"claude-sonnet-4-6"}, "max_tokens": 512},
	}

	for _, path := range []string{"/v1/attempts", "/v1/sessions"} {
		t.Run("caller-cancels-"+strings.TrimPrefix(path, "/v1/"), func(t *testing.T) {
			entered := make(chan struct{}, 2)
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			var calls atomic.Int32
			srv, err := New(Options{
				SocketPath:    shortTempSocket(t, "cancel-prof.sock"),
				AllowRunc:     true,
				MaxActiveRuns: 1,
				ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
					if calls.Add(1) == 1 {
						entered <- struct{}{}
						<-release
					}
					return tether.Profile{}, tether.ErrConfig
				},
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = srv.Close() })

			payload, err := json.Marshal(map[string]any{
				"profile": "claude", "runtime": "runc", "image": "sha256:" + strings.Repeat("a", 64),
				"heartbeat_ms": 100, "lease_ms": 5000, "grace_ms": 100,
				"input": inputs[path],
			})
			require.NoError(t, err)

			reqCtx, cancel := context.WithCancel(t.Context())
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(payload))).WithContext(reqCtx)
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.httpSrv.Handler.ServeHTTP(rec, req)
			}()

			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s did not reach profile loader", path)
			}
			cancel()

			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s did not return after caller cancel", path)
			}
			require.Equal(t, http.StatusBadRequest, rec.Code, "body=%s", rec.Body.String())
			var er ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &er))
			require.Equal(t, tether.ErrorCodeRevoked, er.Error.Code)
			require.True(t, er.Error.NotSent, "cancelled profile load must advise retry is safe (not_sent=true)")

			// Active-run slot is released immediately: next request reaches the loader instead of 429.
			nextReq := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(payload)))
			nextRec := httptest.NewRecorder()
			srv.httpSrv.Handler.ServeHTTP(nextRec, nextReq)
			require.Equal(t, http.StatusBadRequest, nextRec.Code)
			require.Equal(t, int32(2), calls.Load())
		})

		t.Run("deadline-expires-"+strings.TrimPrefix(path, "/v1/"), func(t *testing.T) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			srv, err := New(Options{
				SocketPath: shortTempSocket(t, "exp-prof.sock"),
				AllowRunc:  true,
				ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
					<-release
					return tether.Profile{}, nil
				},
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = srv.Close() })

			resp := postJSON(t, unixHTTPClient(srv.SocketPath()), "http://unix"+path, map[string]any{
				"profile": "claude", "runtime": "runc", "image": "sha256:" + strings.Repeat("a", 64),
				"heartbeat_ms": 100, "lease_ms": 200, "grace_ms": 100,
				"input": inputs[path],
			})
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "body=%s", string(raw))
			var er ErrorResponse
			require.NoError(t, json.Unmarshal(raw, &er))
			require.Equal(t, tether.ErrorCodeTimeout, er.Error.Code)
			require.True(t, er.Error.NotSent)
		})
	}

	t.Run("resolveProfile-direct-cancel-vs-deadline", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		srv, err := New(Options{
			SocketPath: shortTempSocket(t, "dir-prof.sock"),
			AllowRunc:  true,
			ProfileLoader: func(string, tether.AdmittedRuntime, string, tether.Config) (tether.Profile, error) {
				<-release
				return tether.Profile{}, nil
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Close() })

		plainCtx, cancelPlain := context.WithCancel(t.Context())
		cancelPlain()
		_, err = srv.resolveProfile(plainCtx, "claude", tether.RuntimeRunc, "m", tether.Config{Lease: time.Minute})
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, tether.ErrSandbox)
		require.Equal(t, http.StatusBadRequest, profileLoadStatus(err))
		coded := tether.ClassifyError(err, 0)
		require.Equal(t, tether.ErrorCodeRevoked, coded.Code)
		require.True(t, coded.NotSent)

		customCause := errors.New("caller stopped profile load")
		causeCtx, cancelCustom := context.WithCancelCause(t.Context())
		cancelCustom(customCause)
		_, err = srv.resolveProfile(causeCtx, "claude", tether.RuntimeRunc, "m", tether.Config{Lease: time.Minute})
		require.ErrorIs(t, err, customCause)
		require.NotErrorIs(t, err, tether.ErrSandbox)
		require.Equal(t, http.StatusBadRequest, profileLoadStatus(err))
		coded = tether.ClassifyError(err, 0)
		require.NotEqual(t, tether.ErrorCodeSandbox, coded.Code)
		require.True(t, coded.NotSent)

		_, err = srv.resolveProfile(t.Context(), "claude", tether.RuntimeRunc, "m", tether.Config{Lease: 100 * time.Millisecond})
		require.ErrorIs(t, err, tether.ErrSandbox)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, http.StatusServiceUnavailable, profileLoadStatus(err))
		coded = tether.ClassifyError(err, 0)
		require.Equal(t, tether.ErrorCodeTimeout, coded.Code)
		require.True(t, coded.NotSent)
	})
}
