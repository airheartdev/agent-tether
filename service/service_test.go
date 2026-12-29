package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type stubAttemptCodec struct{}

func (stubAttemptCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	return nil
}
func (stubAttemptCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	return json.Marshal(a.Text)
}
func (stubAttemptCodec) ToolName(name string) string { return name }

type memPipeInstance struct {
	name      string
	hostR     *io.PipeReader
	hostW     *io.PipeWriter
	guestR    *io.PipeReader
	guestW    *io.PipeWriter
	closeOnce sync.Once
	closed    chan struct{}
}

func newMemPipeInstance(name string) *memPipeInstance {
	hr, gw := io.Pipe()
	gr, hw := io.Pipe()
	return &memPipeInstance{
		name:   name,
		hostR:  hr,
		hostW:  hw,
		guestR: gr,
		guestW: gw,
		closed: make(chan struct{}),
	}
}

func (p *memPipeInstance) Read(b []byte) (int, error)                   { return p.hostR.Read(b) }
func (p *memPipeInstance) Write(b []byte) (int, error)                  { return p.hostW.Write(b) }
func (p *memPipeInstance) Name() string                                 { return p.name }
func (p *memPipeInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }
func (p *memPipeInstance) Close() error {
	p.closeOnce.Do(func() {
		close(p.closed)
		_ = p.hostR.Close()
		_ = p.hostW.Close()
		_ = p.guestR.Close()
		_ = p.guestW.Close()
	})
	return nil
}

type starterFunc func(context.Context, tether.Isolation) (tether.Instance, error)

func (f starterFunc) Start(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
	return f(ctx, iso)
}

func unixHTTPClient(sock string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func postJSON(t *testing.T, client *http.Client, url string, body any) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		r = bytes.NewReader(b)
	}
	resp, err := client.Post(url, "application/json", r)
	require.NoError(t, err)
	return resp
}

// neverRevokedForTest is the explicit revocation test of a run stream built
// without a run: nothing can revoke it.
func neverRevokedForTest() bool { return false }

// anyKindFitsForTest accepts a callback answer whatever the callback's kind.
func anyKindFitsForTest(string) error { return nil }

func shortTempSocket(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "at-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestServiceAttemptLifecycleUsageAndRevoke(t *testing.T) {
	sock := shortTempSocket(t, "a.sock")
	digest := "sha256:" + strings.Repeat("a", 64)

	var mode atomic.Int32 // 0 = normal tool+final, 1 = wait for revoke
	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("svc-attempt")
					m := mode.Load()
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						if m == 1 {
							for scan.Scan() {
							}
							return
						}
						step := 0
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) != nil {
								continue
							}
							if r.Kind == "heartbeat" {
								_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+json.Number(string(rune('0'+r.ID))).String()+"}\n")
								continue
							}
							if r.Kind == "reply" {
								step++
								switch step {
								case 1:
									_, _ = io.WriteString(inst.guestW, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"alpha"}}`+"\n")
								case 2:
									_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":3,"route":"/v1/messages","query":"none","body":{}}`+"\n")
								case 3:
									_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
									return
								}
							}
						}
					}()
					return inst, nil
				}),
			}, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)

	// Health check.
	hResp, err := client.Get("http://unix/v1/health")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, hResp.StatusCode)
	_ = hResp.Body.Close()

	// Normal attempt with tool call and C5 usage accounting.
	createResp := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Find alpha"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     3,
			Tools:        []tether.Definition{{Name: "lookup", Description: "Look up", Schema: json.RawMessage(`{"type":"object"}`)}},
		},
	})
	require.Equal(t, http.StatusCreated, createResp.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	_ = createResp.Body.Close()
	require.NotEmpty(t, created.ID)

	evResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()
	require.Equal(t, http.StatusOK, evResp.StatusCode)

	inTok, outTok, cacheRead := 100, 25, 60
	turn := 0
	var terminal StreamEvent
	scan := bufio.NewScanner(evResp.Body)
	for scan.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		switch ev.Type {
		case "model_callback":
			turn++
			var cbReq CallbackReplyRequest
			if turn == 1 {
				cbReq.Answer = &tether.Answer{
					Call:  &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"alpha"}`)},
					Usage: tether.Usage{Input: &inTok, Output: &outTok, CacheRead: &cacheRead, Model: "claude-sonnet-4-6"},
				}
			} else {
				cbReq.Answer = &tether.Answer{
					Text:  "alpha ready",
					Usage: tether.Usage{Input: &inTok, Output: &outTok, Model: "claude-sonnet-4-6"},
				}
			}
			r := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+ev.CallbackID, cbReq)
			require.Equal(t, http.StatusOK, r.StatusCode)
			_ = r.Body.Close()
		case "tool_callback":
			require.Equal(t, "lookup", ev.Call.Name)
			r := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				ToolResult: &tether.ToolResult{Text: "sunny"},
			})
			require.Equal(t, http.StatusOK, r.StatusCode)
			_ = r.Body.Close()
		case "completed", "failed":
			terminal = ev
		}
	}
	require.NoError(t, scan.Err())
	require.Equal(t, "completed", terminal.Type, "error=%+v result=%+v", terminal.Error, terminal.SessionResult)
	require.NotNil(t, terminal.AttemptResult)
	require.Equal(t, "alpha ready", terminal.AttemptResult.Text)
	require.Equal(t, 200, *terminal.AttemptResult.Usage.Input)
	require.Equal(t, 50, *terminal.AttemptResult.Usage.Output)
	require.Equal(t, 60, *terminal.AttemptResult.Usage.CacheRead)
	require.Nil(t, terminal.AttemptResult.Usage.CacheWrite)

	// Revoke an active attempt via POST /v1/attempts/{id}/revoke.
	mode.Store(1)
	revCreate := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Wait"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, revCreate.StatusCode)
	var revCreated CreateResponse
	require.NoError(t, json.NewDecoder(revCreate.Body).Decode(&revCreated))
	_ = revCreate.Body.Close()

	evResp2, err := client.Get("http://unix/v1/attempts/" + revCreated.ID + "/events")
	require.NoError(t, err)
	defer evResp2.Body.Close()
	scan2 := bufio.NewScanner(evResp2.Body)
	var revTerminal StreamEvent
	for scan2.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(scan2.Bytes(), &ev))
		if ev.Type == "model_callback" {
			rr := postJSON(t, client, "http://unix/v1/attempts/"+revCreated.ID+"/revoke", nil)
			require.Equal(t, http.StatusOK, rr.StatusCode)
			_ = rr.Body.Close()
		}
		if ev.Type == "failed" || ev.Type == "completed" {
			revTerminal = ev
		}
	}
	require.Equal(t, "failed", revTerminal.Type)
	require.NotNil(t, revTerminal.Error)
	require.Equal(t, tether.ErrorCodeRevoked, revTerminal.Error.Code)

	// Truncated B1 seed refused before launch with C7 error code "config" and not_sent=true.
	badSeed := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   5000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Next"},
			Seed: []tether.SeedMessage{
				{Role: tether.SeedRoleAssistant, ToolCalls: []tether.SeedToolCall{{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}},
			},
			Model:     "claude-sonnet-4-6",
			MaxTokens: 1024,
			MaxTurns:  2,
		},
	})
	require.Equal(t, http.StatusBadRequest, badSeed.StatusCode)
	var badBody ErrorResponse
	require.NoError(t, json.NewDecoder(badSeed.Body).Decode(&badBody))
	_ = badSeed.Body.Close()
	require.Equal(t, tether.ErrorCodeConfig, badBody.Error.Code)
	require.True(t, badBody.Error.NotSent)
}

func TestServiceSessionPauseResumeTerminateRevokeAndNoCancelEndpoint(t *testing.T) {
	sock := shortTempSocket(t, "s.sock")
	digest := "sha256:" + strings.Repeat("b", 64)

	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			p, err := tether.Builtin(id, runtime, model, cfg)
			if err != nil {
				return tether.Profile{}, err
			}
			p.Starter = starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
				inst := newMemPipeInstance("svc-session")
				go func() {
					scan := bufio.NewScanner(inst.guestR)
					if !scan.Scan() {
						return
					}
					_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"hi"}]}}`+"\n")
					for scan.Scan() {
						var r tether.Response
						if json.Unmarshal(scan.Bytes(), &r) != nil {
							continue
						}
						switch r.Kind {
						case "heartbeat":
							_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+strconv.Itoa(r.ID)+"}\n")
						case "reply":
							if r.ID == 1 {
								_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`+"\n")
							} else if r.ID == 2 {
								_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":1,"active":0,"status":"completed"}`+"\n")
							}
						case "message":
							_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":2,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"follow-up"}]}}`+"\n")
						case "shutdown":
							_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
							return
						}
					}
				}()
				return inst, nil
			})
			return p, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)

	createResp := postJSON(t, client, "http://unix/v1/sessions", CreateSessionRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   15000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     300,
		Input: tether.SessionInput{
			Instructions:  "Help.",
			Parts:         []string{"hello"},
			Model:         "claude-sonnet-4-6",
			AllowedModels: []string{"claude-sonnet-4-6"},
			MaxTokens:     1024,
		},
	})
	require.Equal(t, http.StatusCreated, createResp.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	_ = createResp.Body.Close()

	// Session mode has no cancel endpoint: stop is host-only pause and end is clean shutdown.
	cancelResp := postJSON(t, client, "http://unix/v1/sessions/"+created.ID+"/cancel", nil)
	require.Equal(t, http.StatusNotFound, cancelResp.StatusCode)
	_ = cancelResp.Body.Close()

	evResp, err := client.Get("http://unix/v1/sessions/" + created.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()

	idleCount := 0
	var terminal StreamEvent
	scan := bufio.NewScanner(evResp.Body)
	for scan.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		switch ev.Type {
		case "model_callback":
			inTok, outTok := 40, 10
			r := postJSON(t, client, "http://unix/v1/sessions/"+created.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				SessionResponse: &tether.SessionModelResponse{
					Answer: &tether.Answer{
						Text:  "reply",
						Usage: tether.Usage{Input: &inTok, Output: &outTok, Model: "claude-sonnet-4-6"},
					},
				},
			})
			require.Equal(t, http.StatusOK, r.StatusCode)
			_ = r.Body.Close()
		case "idle":
			idleCount++
			if idleCount == 1 {
				// Pause, send a message while paused (it queues), then resume!
				pr := postJSON(t, client, "http://unix/v1/sessions/"+created.ID+"/pause", nil)
				require.Equal(t, http.StatusOK, pr.StatusCode)
				_ = pr.Body.Close()

				msgDone := make(chan int, 1)
				go func() {
					mr := postJSON(t, client, "http://unix/v1/sessions/"+created.ID+"/messages", SendMessageRequest{
						Parts:             []string{"follow-up"},
						CleanTurnBoundary: true,
					})
					defer mr.Body.Close()
					var mres SendMessageResponse
					_ = json.NewDecoder(mr.Body).Decode(&mres)
					msgDone <- mres.MessageID
				}()
				time.Sleep(50 * time.Millisecond)

				rr := postJSON(t, client, "http://unix/v1/sessions/"+created.ID+"/resume", nil)
				require.Equal(t, http.StatusOK, rr.StatusCode)
				_ = rr.Body.Close()
				require.Equal(t, 1, <-msgDone)
			} else if idleCount == 2 {
				go func() {
					tr := postJSON(t, client, "http://unix/v1/sessions/"+created.ID+"/terminate", TerminateRequest{
						Reason: tether.ShutdownCompleted,
					})
					_ = tr.Body.Close()
				}()
			}
		case "completed", "failed":
			terminal = ev
		}
	}
	require.Equal(t, "completed", terminal.Type, "error=%+v result=%+v", terminal.Error, terminal.SessionResult)
	require.NotNil(t, terminal.SessionResult)
	require.Equal(t, tether.ShutdownCompleted, terminal.SessionResult.ShutdownReason)
	require.Equal(t, 2, terminal.SessionResult.ModelCalls)
	require.Equal(t, 80, *terminal.SessionResult.Usage.Input)
	require.Equal(t, 20, *terminal.SessionResult.Usage.Output)
}

func TestServiceCallbackSanitizedFailureCodes(t *testing.T) {
	sock := shortTempSocket(t, "cb.sock")
	digest := "sha256:" + strings.Repeat("c", 64)

	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("svc-cb-code")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) != nil {
								continue
							}
							if r.Kind == "refuse" {
								_, _ = io.WriteString(inst.guestW, `{"kind":"failure","reason":"refused"}`+"\n")
								return
							}
						}
					}()
					return inst, nil
				}),
			}, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)
	createResp := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Trigger callback error"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, createResp.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	_ = createResp.Body.Close()

	evResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()

	var terminal StreamEvent
	scan := bufio.NewScanner(evResp.Body)
	for scan.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
		if ev.Type == "model_callback" {
			// Valid sanitized failure code + not_sent propagates cleanly without arbitrary text.
			okResp := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				Error: &CallbackErrorPayload{
					Code:    tether.ErrorCodeTimeout,
					NotSent: true,
				},
			})
			require.Equal(t, http.StatusOK, okResp.StatusCode)
			_ = okResp.Body.Close()
		}
		if ev.Type == "failed" || ev.Type == "completed" {
			terminal = ev
		}
	}
	require.NoError(t, scan.Err())
	require.Equal(t, "failed", terminal.Type)
	require.NotNil(t, terminal.Error)
	require.Equal(t, tether.ErrorCodeTimeout, terminal.Error.Code)
	require.True(t, terminal.Error.NotSent)
}

func readAllStreamEvents(t *testing.T, resp *http.Response) []StreamEvent {
	t.Helper()
	defer resp.Body.Close()
	var out []StreamEvent
	scan := bufio.NewScanner(resp.Body)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" {
			continue
		}
		var ev StreamEvent
		require.NoError(t, json.Unmarshal([]byte(line), &ev))
		out = append(out, ev)
	}
	require.NoError(t, scan.Err())
	return out
}

func TestServiceLiveCallbacksNeverReplayedAndSingleConsumer(t *testing.T) {
	sock := shortTempSocket(t, "stream.sock")
	digest := "sha256:" + strings.Repeat("d", 64)

	var mode atomic.Int32 // 0 = attempt tool+final, 1 = attempt revoke, 2 = session
	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			if mode.Load() == 2 {
				p, err := tether.Builtin(id, runtime, model, cfg)
				if err != nil {
					return tether.Profile{}, err
				}
				p.Starter = starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("svc-stream-sess")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"hi"}]}}`+"\n")
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) != nil {
								continue
							}
							switch r.Kind {
							case "heartbeat":
								_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+strconv.Itoa(r.ID)+"}\n")
							case "reply":
								_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"completed"}`+"\n")
							case "shutdown":
								_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
								return
							}
						}
					}()
					return inst, nil
				})
				return p, nil
			}
			m := mode.Load()
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("svc-stream-att")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						if m == 1 {
							for scan.Scan() {
							}
							return
						}
						step := 0
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) != nil {
								continue
							}
							if r.Kind == "heartbeat" {
								_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+strconv.Itoa(r.ID)+"}\n")
								continue
							}
							if r.Kind == "reply" {
								step++
								switch step {
								case 1:
									_, _ = io.WriteString(inst.guestW, `{"kind":"tool","id":2,"name":"lookup","body":{"q":"alpha"}}`+"\n")
								case 2:
									_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":3,"route":"/v1/messages","query":"none","body":{}}`+"\n")
								case 3:
									_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
									return
								}
							}
						}
					}()
					return inst, nil
				}),
			}, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)

	// 1. Attempt mode: single consumer enforcement, evidence stream, reconnect no-replay, and post-completion no-replay.
	createResp := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Find alpha"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     3,
			Tools:        []tether.Definition{{Name: "lookup", Description: "Look up", Schema: json.RawMessage(`{"type":"object"}`)}},
		},
	})
	require.Equal(t, http.StatusCreated, createResp.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	_ = createResp.Body.Close()

	// Consumer #1 attaches to live /events and receives model_callback #1.
	ev1Resp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, ev1Resp.StatusCode)
	scan1 := bufio.NewScanner(ev1Resp.Body)
	require.True(t, scan1.Scan())
	var cb1 StreamEvent
	require.NoError(t, json.Unmarshal(scan1.Bytes(), &cb1))
	require.Equal(t, "model_callback", cb1.Type)

	// Second concurrent /events subscriber must be refused with 409 Conflict.
	dupResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, dupResp.StatusCode)
	var dupErr ErrorResponse
	require.NoError(t, json.NewDecoder(dupResp.Body).Decode(&dupErr))
	_ = dupResp.Body.Close()
	require.Equal(t, tether.ErrorCodeCheckFailed, dupErr.Error.Code)

	// Concurrent read-only /evidence stream succeeds while consumer #1 holds /events.
	evidenceDone := make(chan []StreamEvent, 1)
	go func() {
		er, err := client.Get("http://unix/v1/attempts/" + created.ID + "/evidence")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, er.StatusCode)
		evidenceDone <- readAllStreamEvents(t, er)
	}()

	// Consumer #1 disconnects before cb1 is answered.
	_ = ev1Resp.Body.Close()

	// Wait briefly for server to notice disconnect and release consumer slot, then connect Consumer #2.
	var ev2Resp *http.Response
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
		require.NoError(t, err)
		if r.StatusCode == http.StatusOK {
			ev2Resp = r
			break
		}
		_ = r.Body.Close()
		time.Sleep(15 * time.Millisecond)
	}
	require.NotNil(t, ev2Resp, "consumer #2 should attach after consumer #1 disconnects")
	defer ev2Resp.Body.Close()

	// Answer cb1 externally; consumer #2 must NOT receive cb1 again, and MUST receive fresh tool_callback + model_callback #2 + completed.
	r1 := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+cb1.CallbackID, CallbackReplyRequest{
		Answer: &tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{"q":"alpha"}`)}},
	})
	require.Equal(t, http.StatusOK, r1.StatusCode)
	_ = r1.Body.Close()

	var seen2 []StreamEvent
	scan2 := bufio.NewScanner(ev2Resp.Body)
	for scan2.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(scan2.Bytes(), &ev))
		seen2 = append(seen2, ev)
		require.NotEqual(t, cb1.CallbackID, ev.CallbackID, "already-delivered callback must never be replayed on reconnect")
		switch ev.Type {
		case "tool_callback":
			rt := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				ToolResult: &tether.ToolResult{Text: "sunny"},
			})
			require.Equal(t, http.StatusOK, rt.StatusCode)
			_ = rt.Body.Close()
		case "model_callback":
			rm := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				Answer: &tether.Answer{Text: "done"},
			})
			require.Equal(t, http.StatusOK, rm.StatusCode)
			_ = rm.Body.Close()
		}
	}
	require.NoError(t, scan2.Err())
	require.NotEmpty(t, seen2)
	require.Equal(t, "completed", seen2[len(seen2)-1].Type)

	// Concurrent /evidence observer must have seen ZERO executable callbacks and the terminal completed event.
	evObs := <-evidenceDone
	require.Len(t, evObs, 1)
	require.Equal(t, "completed", evObs[0].Type)

	// Re-subscribing to /events after completion must replay ZERO callbacks (only completed evidence).
	postResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, postResp.StatusCode)
	postEvents := readAllStreamEvents(t, postResp)
	require.Len(t, postEvents, 1)
	require.Equal(t, "completed", postEvents[0].Type)

	// 2. Revoked attempt: pending callback before revoke must never be replayed to late subscribers.
	mode.Store(1)
	revCreate := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Wait"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, revCreate.StatusCode)
	var revCreated CreateResponse
	require.NoError(t, json.NewDecoder(revCreate.Body).Decode(&revCreated))
	_ = revCreate.Body.Close()

	// Wait briefly so model_callback is pending, then revoke BEFORE any subscriber connects.
	time.Sleep(50 * time.Millisecond)
	rr := postJSON(t, client, "http://unix/v1/attempts/"+revCreated.ID+"/revoke", nil)
	require.Equal(t, http.StatusOK, rr.StatusCode)
	_ = rr.Body.Close()

	lateRevResp, err := client.Get("http://unix/v1/attempts/" + revCreated.ID + "/events")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, lateRevResp.StatusCode)
	lateRevEvents := readAllStreamEvents(t, lateRevResp)
	for _, ev := range lateRevEvents {
		require.NotEqual(t, "model_callback", ev.Type)
		require.NotEqual(t, "tool_callback", ev.Type)
	}
	require.Equal(t, "failed", lateRevEvents[len(lateRevEvents)-1].Type)
	require.Equal(t, tether.ErrorCodeRevoked, lateRevEvents[len(lateRevEvents)-1].Error.Code)

	// 3. Session mode: /events?mode=evidence and post-completion /events replay idle + completed with ZERO callbacks.
	mode.Store(2)
	sCreate := postJSON(t, client, "http://unix/v1/sessions", CreateSessionRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.SessionInput{
			Instructions:  "Help.",
			Parts:         []string{"hi"},
			Model:         "claude-sonnet-4-6",
			AllowedModels: []string{"claude-sonnet-4-6"},
			MaxTokens:     1024,
		},
	})
	require.Equal(t, http.StatusCreated, sCreate.StatusCode)
	var sCreated CreateResponse
	require.NoError(t, json.NewDecoder(sCreate.Body).Decode(&sCreated))
	_ = sCreate.Body.Close()

	sEvResp, err := client.Get("http://unix/v1/sessions/" + sCreated.ID + "/events")
	require.NoError(t, err)
	defer sEvResp.Body.Close()

	// Second concurrent /events on session must return 409.
	sDupResp, err := client.Get("http://unix/v1/sessions/" + sCreated.ID + "/events")
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, sDupResp.StatusCode)
	_ = sDupResp.Body.Close()

	sScan := bufio.NewScanner(sEvResp.Body)
	for sScan.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(sScan.Bytes(), &ev))
		switch ev.Type {
		case "model_callback":
			rm := postJSON(t, client, "http://unix/v1/sessions/"+sCreated.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				SessionResponse: &tether.SessionModelResponse{Answer: &tether.Answer{Text: "ok"}},
			})
			require.Equal(t, http.StatusOK, rm.StatusCode)
			_ = rm.Body.Close()
		case "idle":
			go func() {
				tr := postJSON(t, client, "http://unix/v1/sessions/"+sCreated.ID+"/terminate", TerminateRequest{Reason: tether.ShutdownCompleted})
				_ = tr.Body.Close()
			}()
		}
	}
	require.NoError(t, sScan.Err())

	sReplayResp, err := client.Get("http://unix/v1/sessions/" + sCreated.ID + "/events?mode=evidence")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, sReplayResp.StatusCode)
	sReplay := readAllStreamEvents(t, sReplayResp)
	require.Len(t, sReplay, 2)
	require.Equal(t, "idle", sReplay[0].Type)
	require.Equal(t, "completed", sReplay[1].Type)

	sPostResp, err := client.Get("http://unix/v1/sessions/" + sCreated.ID + "/events")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, sPostResp.StatusCode)
	sPost := readAllStreamEvents(t, sPostResp)
	require.Len(t, sPost, 2)
	require.Equal(t, "idle", sPost[0].Type)
	require.Equal(t, "completed", sPost[1].Type)
}

func TestServiceBoundedEvidenceAndCompletedRunEviction(t *testing.T) {
	// 1. Direct runStream entry and byte bounds.
	rs := newRunStreamWithLimits(3, MinMaxEventBytes, neverRevokedForTest)
	for i := 1; i <= 20; i++ {
		rs.appendEvidence(StreamEvent{
			Type: "idle",
			Idle: &IdleEventDTO{LastMessageID: i, Status: tether.TurnCompleted},
		}, false)
		rs.mu.Lock()
		require.LessOrEqual(t, len(rs.evidence), 3)
		require.LessOrEqual(t, rs.evidenceBytes, MinMaxEventBytes)
		rs.mu.Unlock()
	}
	rs.appendEvidence(StreamEvent{Type: "completed"}, true)
	rs.mu.Lock()
	require.NotNil(t, rs.terminalEv)
	require.LessOrEqual(t, len(rs.evidence)+1, 3)
	require.LessOrEqual(t, rs.evidenceBytes, MinMaxEventBytes)
	// Retained non-terminal events must be the latest ones (oldest evicted).
	if len(rs.evidence) > 0 {
		var latest StreamEvent
		require.NoError(t, json.Unmarshal(rs.evidence[len(rs.evidence)-1].raw, &latest))
		require.Equal(t, 20, latest.Idle.LastMessageID)
	}
	rs.mu.Unlock()

	// 1b. Direct runStream byte-cap eviction (more items than fit in MinMaxEventBytes).
	rsBytes := newRunStreamWithLimits(64, MinMaxEventBytes, neverRevokedForTest)
	for i := 1; i <= 30; i++ {
		rsBytes.appendEvidence(StreamEvent{
			Type: "idle",
			Idle: &IdleEventDTO{LastMessageID: i, Status: tether.TurnCompleted},
		}, false)
		rsBytes.mu.Lock()
		require.LessOrEqual(t, rsBytes.evidenceBytes, MinMaxEventBytes)
		rsBytes.mu.Unlock()
	}
	rsBytes.mu.Lock()
	require.Less(t, len(rsBytes.evidence), 30, "byte cap must evict oldest idle events")
	var latestByBytes StreamEvent
	require.NoError(t, json.Unmarshal(rsBytes.evidence[len(rsBytes.evidence)-1].raw, &latestByBytes))
	require.Equal(t, 30, latestByBytes.Idle.LastMessageID)
	rsBytes.mu.Unlock()

	// 2. Negative option values rejected with ErrConfig.
	_, err := New(Options{SocketPath: shortTempSocket(t, "bad.sock"), MaxCompletedRuns: -1})
	require.ErrorIs(t, err, tether.ErrConfig)

	// 3. Completed run count cap + shared eviction across attempts and sessions.
	sock := shortTempSocket(t, "evict.sock")
	digest := "sha256:" + strings.Repeat("e", 64)
	var blockRun atomic.Bool
	var loaderCalls atomic.Int32

	srv, err := New(Options{
		AllowRunc:        true,
		SocketPath:       sock,
		MaxEventItems:    4,
		MaxEventBytes:    MinMaxEventBytes,
		MaxCompletedRuns: 2,
		CompletedRunTTL:  10 * time.Second,
		MaxActiveRuns:    2,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			loaderCalls.Add(1)
			p, err := tether.Builtin(id, runtime, model, cfg)
			if err != nil {
				return tether.Profile{}, err
			}
			if runtime.Name() == "runc" && model == "attempt-stub" {
				return tether.Profile{
					ID:      id,
					Policy:  digest,
					Runtime: runtime,
					Config:  cfg,
					Codec:   stubAttemptCodec{},
					Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
						inst := newMemPipeInstance("evict-att")
						block := blockRun.Load()
						go func() {
							scan := bufio.NewScanner(inst.guestR)
							if !scan.Scan() {
								return
							}
							_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
							if block {
								for scan.Scan() {
								}
								return
							}
							for scan.Scan() {
								var r tether.Response
								if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "reply" {
									_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
									return
								}
							}
						}()
						return inst, nil
					}),
				}, nil
			}
			p.Starter = starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
				inst := newMemPipeInstance("evict-sess")
				go func() {
					scan := bufio.NewScanner(inst.guestR)
					if !scan.Scan() {
						return
					}
					_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`+"\n")
					for scan.Scan() {
						var r tether.Response
						if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "shutdown" {
							_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
							return
						}
					}
				}()
				return inst, nil
			})
			return p, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)
	runOneAttempt := func() string {
		cr := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
			Profile:     "claude",
			Runtime:     "runc",
			Image:       digest,
			TimeoutMS:   10000,
			HeartbeatMS: 100,
			LeaseMS:     2000,
			GraceMS:     200,
			Input: tether.Input{
				Instructions: "Help.",
				Parts:        []string{"Quick"},
				Model:        "attempt-stub",
				MaxTokens:    1024,
				MaxTurns:     2,
			},
		})
		require.Equal(t, http.StatusCreated, cr.StatusCode)
		var c CreateResponse
		require.NoError(t, json.NewDecoder(cr.Body).Decode(&c))
		_ = cr.Body.Close()

		er, err := client.Get("http://unix/v1/attempts/" + c.ID + "/events")
		require.NoError(t, err)
		defer er.Body.Close()
		scan := bufio.NewScanner(er.Body)
		for scan.Scan() {
			var ev StreamEvent
			require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
			if ev.Type == "model_callback" {
				pr := postJSON(t, client, "http://unix/v1/attempts/"+c.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
					Answer: &tether.Answer{Text: "ok"},
				})
				require.Equal(t, http.StatusOK, pr.StatusCode)
				_ = pr.Body.Close()
			}
		}
		require.NoError(t, scan.Err())
		return c.ID
	}

	attIDs := []string{runOneAttempt(), runOneAttempt(), runOneAttempt(), runOneAttempt()}
	// Wait briefly for goroutine completion cleanup to record into completed queue.
	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.retainedRuns("attempt") == 2
	}, 2*time.Second, 10*time.Millisecond)

	// Oldest two attempts must be evicted (404), newest two retained (200).
	for _, oldID := range attIDs[:2] {
		resp, err := client.Get("http://unix/v1/attempts/" + oldID)
		require.NoError(t, err)
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		_ = resp.Body.Close()
	}
	for _, keepID := range attIDs[2:] {
		resp, err := client.Get("http://unix/v1/attempts/" + keepID)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		_ = resp.Body.Close()
	}

	// Completing 2 sessions evicts the remaining 2 completed attempts under shared MaxCompletedRuns=2.
	for i := 0; i < 2; i++ {
		sr := postJSON(t, client, "http://unix/v1/sessions", CreateSessionRequest{
			Profile:     "claude",
			Runtime:     "runc",
			Image:       digest,
			TimeoutMS:   10000,
			HeartbeatMS: 100,
			LeaseMS:     2000,
			GraceMS:     200,
			Input: tether.SessionInput{
				Instructions:  "Help.",
				Model:         "claude-sonnet-4-6",
				AllowedModels: []string{"claude-sonnet-4-6"},
				MaxTokens:     1024,
			},
		})
		require.Equal(t, http.StatusCreated, sr.StatusCode)
		var sc CreateResponse
		require.NoError(t, json.NewDecoder(sr.Body).Decode(&sc))
		_ = sr.Body.Close()
		tr := postJSON(t, client, "http://unix/v1/sessions/"+sc.ID+"/terminate", TerminateRequest{Reason: tether.ShutdownCompleted})
		require.Equal(t, http.StatusOK, tr.StatusCode)
		_ = tr.Body.Close()
	}
	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.retainedRuns("attempt") == 0 && srv.retainedRuns("session") == 2
	}, 2*time.Second, 10*time.Millisecond)

	// 4. MaxActiveRuns enforcement (cap = 2): 3rd concurrent run returns 429 queue_full not_sent=true.
	blockRun.Store(true)
	var activeIDs []string
	for i := 0; i < 2; i++ {
		cr := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
			Profile:     "claude",
			Runtime:     "runc",
			Image:       digest,
			TimeoutMS:   10000,
			HeartbeatMS: 100,
			LeaseMS:     2000,
			GraceMS:     200,
			Input: tether.Input{
				Instructions: "Block.",
				Parts:        []string{"Wait"},
				Model:        "attempt-stub",
				MaxTokens:    1024,
				MaxTurns:     2,
			},
		})
		require.Equal(t, http.StatusCreated, cr.StatusCode)
		var c CreateResponse
		require.NoError(t, json.NewDecoder(cr.Body).Decode(&c))
		_ = cr.Body.Close()
		activeIDs = append(activeIDs, c.ID)
	}
	resolvedBefore := loaderCalls.Load()
	overAtt := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Over.",
			Parts:        []string{"Wait"},
			Model:        "attempt-stub",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusTooManyRequests, overAtt.StatusCode)
	// A full service refuses before it resolves a profile, which may ask the
	// Docker daemon.
	require.Equal(t, resolvedBefore, loaderCalls.Load())
	var overErr ErrorResponse
	require.NoError(t, json.NewDecoder(overAtt.Body).Decode(&overErr))
	_ = overAtt.Body.Close()
	require.Equal(t, tether.ErrorCodeQueueFull, overErr.Error.Code)
	require.True(t, overErr.Error.NotSent)

	for _, id := range activeIDs {
		rr := postJSON(t, client, "http://unix/v1/attempts/"+id+"/revoke", nil)
		require.Equal(t, http.StatusOK, rr.StatusCode)
		_ = rr.Body.Close()
	}

	// 5. TTL eviction janitor evicts completed runs while server sits idle.
	ttlSock := shortTempSocket(t, "ttl.sock")
	ttlSrv, err := New(Options{
		AllowRunc:       true,
		SocketPath:      ttlSock,
		CompletedRunTTL: 60 * time.Millisecond,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("ttl-att")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "reply" {
								_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
								return
							}
						}
					}()
					return inst, nil
				}),
			}, nil
		},
	})
	require.NoError(t, err)
	defer ttlSrv.Close()

	ttlClient := unixHTTPClient(ttlSock)
	cr := postJSON(t, ttlClient, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "TTL.",
			Parts:        []string{"Quick"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, cr.StatusCode)
	var tc CreateResponse
	require.NoError(t, json.NewDecoder(cr.Body).Decode(&tc))
	_ = cr.Body.Close()

	ter, err := ttlClient.Get("http://unix/v1/attempts/" + tc.ID + "/events")
	require.NoError(t, err)
	tscan := bufio.NewScanner(ter.Body)
	for tscan.Scan() {
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(tscan.Bytes(), &ev))
		if ev.Type == "model_callback" {
			pr := postJSON(t, ttlClient, "http://unix/v1/attempts/"+tc.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				Answer: &tether.Answer{Text: "ok"},
			})
			_ = pr.Body.Close()
		}
	}
	_ = ter.Body.Close()

	// Without sending any new requests, background janitor evicts the completed run after TTL.
	require.Eventually(t, func() bool {
		ttlSrv.mu.Lock()
		defer ttlSrv.mu.Unlock()
		return ttlSrv.retainedRuns("attempt") == 0
	}, 2*time.Second, 20*time.Millisecond)

	goneResp, err := ttlClient.Get("http://unix/v1/attempts/" + tc.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, goneResp.StatusCode)
	_ = goneResp.Body.Close()
}

func TestServiceExistingRunErrorsTrackDispatchState(t *testing.T) {
	sock := shortTempSocket(t, "notsent.sock")
	digest := "sha256:" + strings.Repeat("f", 64)

	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			if model == "attempt-stub" {
				return tether.Profile{
					ID:      id,
					Policy:  digest,
					Runtime: runtime,
					Config:  cfg,
					Codec:   stubAttemptCodec{},
					Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
						inst := newMemPipeInstance("ns-att")
						go func() {
							scan := bufio.NewScanner(inst.guestR)
							if !scan.Scan() {
								return
							}
							_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
							for scan.Scan() {
								var r tether.Response
								if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "reply" {
									_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
									return
								}
							}
						}()
						return inst, nil
					}),
				}, nil
			}
			p, err := tether.Builtin(id, runtime, model, cfg)
			if err != nil {
				return tether.Profile{}, err
			}
			p.Starter = starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
				inst := newMemPipeInstance("ns-sess")
				go func() {
					scan := bufio.NewScanner(inst.guestR)
					if !scan.Scan() {
						return
					}
					_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`+"\n")
					for scan.Scan() {
						var r tether.Response
						if json.Unmarshal(scan.Bytes(), &r) != nil {
							continue
						}
						switch r.Kind {
						case "heartbeat":
							_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+strconv.Itoa(r.ID)+"}\n")
						case "message":
							_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"go"}]}}`+"\n")
						case "reply":
							_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":1,"active":0,"status":"completed"}`+"\n")
						case "shutdown":
							_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
							return
						}
					}
				}()
				return inst, nil
			})
			return p, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)
	postRaw := func(url, body string) *http.Response {
		resp, err := client.Post(url, "application/json", strings.NewReader(body))
		require.NoError(t, err)
		return resp
	}
	decodeErr := func(resp *http.Response, expectedStatus int) ErrorResponse {
		defer resp.Body.Close()
		require.Equal(t, expectedStatus, resp.StatusCode)
		var out ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out
	}

	// 1. Attempt mode: after model_callback is dispatched, existing-run errors must report not_sent=false.
	attCreate := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Dispatch"},
			Model:        "attempt-stub",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, attCreate.StatusCode)
	var att CreateResponse
	require.NoError(t, json.NewDecoder(attCreate.Body).Decode(&att))
	_ = attCreate.Body.Close()

	evResp, err := client.Get("http://unix/v1/attempts/" + att.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()
	scan := bufio.NewScanner(evResp.Body)
	require.True(t, scan.Scan())
	var cbEv StreamEvent
	require.NoError(t, json.Unmarshal(scan.Bytes(), &cbEv))
	require.Equal(t, "model_callback", cbEv.Type)

	// Malformed callback JSON after dispatch -> not_sent=false.
	e := decodeErr(postRaw("http://unix/v1/attempts/"+att.ID+"/callbacks/"+"cb_missing", "{bad"), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	// Invalid callback error code after dispatch -> not_sent=false.
	e = decodeErr(postRaw("http://unix/v1/attempts/"+att.ID+"/callbacks/"+"cb_missing", `{"error":{"code":"unknown"}}`), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	// Unknown callback ID after dispatch -> not_sent=false.
	e = decodeErr(postJSON(t, client, "http://unix/v1/attempts/"+att.ID+"/callbacks/cb_missing", CallbackReplyRequest{Answer: &tether.Answer{Text: "x"}}), http.StatusConflict)
	require.Equal(t, tether.ErrorCodeSessionClosed, e.Error.Code)
	require.False(t, e.Error.NotSent)

	// Duplicate live consumer and invalid events mode after dispatch -> not_sent=false.
	dupResp, err := client.Get("http://unix/v1/attempts/" + att.ID + "/events")
	require.NoError(t, err)
	e = decodeErr(dupResp, http.StatusConflict)
	require.Equal(t, tether.ErrorCodeCheckFailed, e.Error.Code)
	require.False(t, e.Error.NotSent)

	badModeResp, err := client.Get("http://unix/v1/attempts/" + att.ID + "/events?mode=bogus")
	require.NoError(t, err)
	e = decodeErr(badModeResp, http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	// Finish attempt.
	okCB := postJSON(t, client, "http://unix/v1/attempts/"+att.ID+"/callbacks/"+cbEv.CallbackID, CallbackReplyRequest{Answer: &tether.Answer{Text: "done"}})
	require.Equal(t, http.StatusOK, okCB.StatusCode)
	_ = okCB.Body.Close()
	for scan.Scan() {
	}

	// 2. Session mode: before dispatch -> not_sent=true; after dispatch -> not_sent=false across every route.
	sCreate := postJSON(t, client, "http://unix/v1/sessions", CreateSessionRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.SessionInput{
			Instructions:  "Help.",
			Model:         "claude-sonnet-4-6",
			AllowedModels: []string{"claude-sonnet-4-6"},
			MaxTokens:     1024,
		},
	})
	require.Equal(t, http.StatusCreated, sCreate.StatusCode)
	var ses CreateResponse
	require.NoError(t, json.NewDecoder(sCreate.Body).Decode(&ses))
	_ = sCreate.Body.Close()

	sEvResp, err := client.Get("http://unix/v1/sessions/" + ses.ID + "/events")
	require.NoError(t, err)
	defer sEvResp.Body.Close()
	sScan := bufio.NewScanner(sEvResp.Body)
	require.True(t, sScan.Scan())
	var readyEv StreamEvent
	require.NoError(t, json.Unmarshal(sScan.Bytes(), &readyEv))
	require.Equal(t, "idle", readyEv.Type)

	// Before any model call: malformed message & invalid terminate reason report not_sent=true.
	e = decodeErr(postRaw("http://unix/v1/sessions/"+ses.ID+"/messages", "{bad"), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.True(t, e.Error.NotSent)

	e = decodeErr(postRaw("http://unix/v1/sessions/"+ses.ID+"/terminate", `{"reason":"bogus"}`), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.True(t, e.Error.NotSent)

	// Send a message to trigger provider dispatch (model_callback).
	msgResp := postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/messages", SendMessageRequest{Parts: []string{"go"}})
	require.Equal(t, http.StatusOK, msgResp.StatusCode)
	_ = msgResp.Body.Close()

	require.True(t, sScan.Scan())
	var sCB StreamEvent
	require.NoError(t, json.Unmarshal(sScan.Bytes(), &sCB))
	require.Equal(t, "model_callback", sCB.Type)

	// After dispatch: malformed /messages, invalid /messages (empty parts), malformed /terminate,
	// invalid /terminate reason, malformed /callbacks, stale /callbacks all report not_sent=false.
	e = decodeErr(postRaw("http://unix/v1/sessions/"+ses.ID+"/messages", "{bad"), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/messages", SendMessageRequest{Parts: []string{}}), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postRaw("http://unix/v1/sessions/"+ses.ID+"/terminate", "{bad"), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postRaw("http://unix/v1/sessions/"+ses.ID+"/terminate", `{"reason":"bogus"}`), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postRaw("http://unix/v1/sessions/"+ses.ID+"/callbacks/cb_missing", "{bad"), http.StatusBadRequest)
	require.Equal(t, tether.ErrorCodeConfig, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/callbacks/cb_missing", CallbackReplyRequest{}), http.StatusConflict)
	require.Equal(t, tether.ErrorCodeSessionClosed, e.Error.Code)
	require.False(t, e.Error.NotSent)

	// Answer callback, complete turn, and terminate cleanly.
	sOK := postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/callbacks/"+sCB.CallbackID, CallbackReplyRequest{
		SessionResponse: &tether.SessionModelResponse{Answer: &tether.Answer{Text: "ok"}},
	})
	require.Equal(t, http.StatusOK, sOK.StatusCode)
	_ = sOK.Body.Close()

	require.True(t, sScan.Scan()) // idle
	tResp := postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/terminate", TerminateRequest{Reason: tether.ShutdownCompleted})
	require.Equal(t, http.StatusOK, tResp.StatusCode)
	_ = tResp.Body.Close()
	for sScan.Scan() {
	}

	// Post-close /messages, /pause, /resume, /callbacks must report not_sent=false.
	e = decodeErr(postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/messages", SendMessageRequest{Parts: []string{"late"}}), http.StatusConflict)
	require.Equal(t, tether.ErrorCodeSessionClosed, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/pause", nil), http.StatusConflict)
	require.Equal(t, tether.ErrorCodeSessionClosed, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/resume", nil), http.StatusConflict)
	require.Equal(t, tether.ErrorCodeSessionClosed, e.Error.Code)
	require.False(t, e.Error.NotSent)

	e = decodeErr(postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/callbacks/cb_1", CallbackReplyRequest{}), http.StatusConflict)
	require.Equal(t, tether.ErrorCodeSessionClosed, e.Error.Code)
	require.False(t, e.Error.NotSent)
}

func TestServiceStrictJSONDecoding(t *testing.T) {
	// MaxBodyBytes exceeding HardMaxFrame is rejected with ErrConfig.
	_, err := New(Options{
		AllowRunc:    true,
		SocketPath:   shortTempSocket(t, "bad-body.sock"),
		MaxBodyBytes: int64(tether.HardMaxFrame) + 1,
	})
	require.ErrorIs(t, err, tether.ErrConfig)

	sock := shortTempSocket(t, "strict.sock")
	digest := "sha256:" + strings.Repeat("a", 64)
	var loaderCalls atomic.Int32

	srv, err := New(Options{
		AllowRunc:    true,
		SocketPath:   sock,
		MaxBodyBytes: 8192,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			loaderCalls.Add(1)
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("strict-att")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "reply" {
								_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
								return
							}
						}
					}()
					return inst, nil
				}),
			}, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)
	postBytes := func(url string, raw []byte) (int, ErrorResponse) {
		resp, err := client.Post(url, "application/json", bytes.NewReader(raw))
		require.NoError(t, err)
		defer resp.Body.Close()
		var er ErrorResponse
		_ = json.NewDecoder(resp.Body).Decode(&er)
		return resp.StatusCode, er
	}

	attemptCases := []struct {
		name string
		body []byte
	}{
		{
			name: "duplicate top-level key",
			body: []byte(`{"profile":"claude","profile":"codex","image":"` + digest + `","input":{"instructions":"hi","parts":["go"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`),
		},
		{
			name: "duplicate field in structured seed",
			body: []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"hi","parts":["go"],"seed":[{"role":"user","text":"first","text":"second"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`),
		},
		{
			name: "duplicate key in seeded tool arguments",
			body: []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"hi","parts":["go"],"seed":[{"role":"user","text":"q"},{"role":"assistant","tool_calls":[{"id":"s1","name":"lookup","arguments":{"q":"a","q":"b"}}]},{"role":"tool","tool_results":[{"call_id":"s1","text":"ok"}]}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`),
		},
		{
			name: "unpaired utf16 surrogate in structured seed",
			body: []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"hi","parts":["go"],"seed":[{"role":"user","text":"bad \ud800 surrogate"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`),
		},
		{
			name: "invalid raw utf8 in structured seed",
			body: append([]byte(`{"profile":"claude","image":"`+digest+`","input":{"instructions":"hi","parts":["go"],"seed":[{"role":"user","text":"bad `), append([]byte{0xff}, []byte(`"}],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`)...)...),
		},
		{
			name: "unknown field",
			body: []byte(`{"profile":"claude","image":"` + digest + `","unexpected":true,"input":{"instructions":"hi","parts":["go"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`),
		},
		{
			name: "case-mismatched field",
			body: []byte(`{"Profile":"claude","image":"` + digest + `","input":{"instructions":"hi","parts":["go"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`),
		},
		{
			name: "trailing JSON token",
			body: []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"hi","parts":["go"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}} {}`),
		},
	}

	for _, tc := range attemptCases {
		status, er := postBytes("http://unix/v1/attempts", tc.body)
		require.Equal(t, http.StatusBadRequest, status, "attempt case %s", tc.name)
		require.Equal(t, tether.ErrorCodeConfig, er.Error.Code, "attempt case %s", tc.name)
		require.True(t, er.Error.NotSent, "attempt case %s", tc.name)
	}

	// Same strict seed checks apply to POST /v1/sessions before launch.
	sessionDupSeed := []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"hi","seed":[{"role":"user","text":"a","text":"b"}],"model":"claude-sonnet-4-6","max_tokens":1024}}`)
	status, er := postBytes("http://unix/v1/sessions", sessionDupSeed)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, tether.ErrorCodeConfig, er.Error.Code)
	require.True(t, er.Error.NotSent)

	sessionSurrogateSeed := []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"hi","seed":[{"role":"user","text":"bad \udc00"}],"model":"claude-sonnet-4-6","max_tokens":1024}}`)
	status, er = postBytes("http://unix/v1/sessions", sessionSurrogateSeed)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, tether.ErrorCodeConfig, er.Error.Code)
	require.True(t, er.Error.NotSent)

	// Oversized request body returns limit_exceeded.
	oversized := []byte(`{"profile":"claude","image":"` + digest + `","input":{"instructions":"` + strings.Repeat("x", 9000) + `","parts":["go"],"model":"claude-sonnet-4-6","max_tokens":1024,"max_turns":2}}`)
	status, er = postBytes("http://unix/v1/attempts", oversized)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, tether.ErrorCodeLimitExceeded, er.Error.Code)
	require.True(t, er.Error.NotSent)

	// None of the rejected pre-launch requests invoked profile loader.
	require.Equal(t, int32(0), loaderCalls.Load())

	// Callback reply with removed free-form "message" field is also rejected by strict decoding.
	cr := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Go"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, cr.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(cr.Body).Decode(&created))
	_ = cr.Body.Close()

	evResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()
	scan := bufio.NewScanner(evResp.Body)
	require.True(t, scan.Scan())
	var cb StreamEvent
	require.NoError(t, json.Unmarshal(scan.Bytes(), &cb))

	status, er = postBytes("http://unix/v1/attempts/"+created.ID+"/callbacks/"+"cb_missing", []byte(`{"error":{"message":"Bearer sk-secret"}}`))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, tether.ErrorCodeConfig, er.Error.Code)
	require.False(t, er.Error.NotSent)

	// Finish cleanly.
	okResp := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+cb.CallbackID, CallbackReplyRequest{Answer: &tether.Answer{Text: "ok"}})
	require.Equal(t, http.StatusOK, okResp.StatusCode)
	_ = okResp.Body.Close()
	for scan.Scan() {
	}
}

func TestServiceCodedJSONForAll404And405(t *testing.T) {
	sock := shortTempSocket(t, "coded404.sock")
	digest := "sha256:" + strings.Repeat("a", 64)

	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			if model == "attempt-stub" {
				return tether.Profile{
					ID:      id,
					Policy:  digest,
					Runtime: runtime,
					Config:  cfg,
					Codec:   stubAttemptCodec{},
					Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
						inst := newMemPipeInstance("c404-att")
						go func() {
							scan := bufio.NewScanner(inst.guestR)
							if !scan.Scan() {
								return
							}
							_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
							for scan.Scan() {
								var r tether.Response
								if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "reply" {
									_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
									return
								}
							}
						}()
						return inst, nil
					}),
				}, nil
			}
			p, err := tether.Builtin(id, runtime, model, cfg)
			if err != nil {
				return tether.Profile{}, err
			}
			p.Starter = starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
				inst := newMemPipeInstance("c404-sess")
				go func() {
					scan := bufio.NewScanner(inst.guestR)
					if !scan.Scan() {
						return
					}
					_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":0,"active":0,"status":"ready"}`+"\n")
					for scan.Scan() {
						var r tether.Response
						if json.Unmarshal(scan.Bytes(), &r) != nil {
							continue
						}
						switch r.Kind {
						case "heartbeat":
							_, _ = io.WriteString(inst.guestW, `{"kind":"ack","id":`+strconv.Itoa(r.ID)+"}\n")
						case "message":
							_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"hi"}]}}`+"\n")
						case "reply":
							_, _ = io.WriteString(inst.guestW, `{"kind":"turn_idle","last_message_id":1,"active":0,"status":"completed"}`+"\n")
						case "shutdown":
							_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
							return
						}
					}
				}()
				return inst, nil
			})
			return p, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)
	checkCoded := func(method, path string, wantStatus int, wantAllow string, wantNotSent bool) {
		t.Helper()
		req, err := http.NewRequest(method, "http://unix"+path, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, wantStatus, resp.StatusCode, "%s %s", method, path)
		require.Equal(t, "application/json", resp.Header.Get("Content-Type"), "%s %s", method, path)
		if wantAllow != "" {
			require.Equal(t, wantAllow, resp.Header.Get("Allow"), "%s %s", method, path)
		}
		var er ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&er), "%s %s must return C7 JSON envelope", method, path)
		require.True(t, tether.ValidErrorCode(er.Error.Code), "%s %s code=%q", method, path, er.Error.Code)
		require.Equal(t, tether.ErrorCodeConfig, er.Error.Code, "%s %s", method, path)
		require.Equal(t, wantNotSent, er.Error.NotSent, "%s %s", method, path)
	}

	// Top-level, collection, and empty-ID 404/405 paths -> not_sent=true.
	checkCoded(http.MethodGet, "/v1/does-not-exist", http.StatusNotFound, "", true)
	checkCoded(http.MethodPost, "/v1/health", http.StatusMethodNotAllowed, http.MethodGet, true)
	checkCoded(http.MethodGet, "/v1/attempts", http.StatusMethodNotAllowed, http.MethodPost, true)
	checkCoded(http.MethodGet, "/v1/sessions", http.StatusMethodNotAllowed, http.MethodPost, true)
	checkCoded(http.MethodGet, "/v1/attempts/", http.StatusNotFound, "", true)
	checkCoded(http.MethodGet, "/v1/sessions/", http.StatusNotFound, "", true)

	// Missing/unknown (possibly evicted) run IDs -> conservative not_sent=false.
	checkCoded(http.MethodGet, "/v1/attempts/att_missing", http.StatusNotFound, "", false)
	checkCoded(http.MethodPost, "/v1/sessions/ses_missing/revoke", http.StatusNotFound, "", false)

	// Existing attempt after model dispatch -> every 404/405 returns coded JSON with not_sent=false.
	attCreate := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Go"},
			Model:        "attempt-stub",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, attCreate.StatusCode)
	var att CreateResponse
	require.NoError(t, json.NewDecoder(attCreate.Body).Decode(&att))
	_ = attCreate.Body.Close()

	evResp, err := client.Get("http://unix/v1/attempts/" + att.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()
	scan := bufio.NewScanner(evResp.Body)
	require.True(t, scan.Scan()) // model_callback dispatched
	var cb StreamEvent
	require.NoError(t, json.Unmarshal(scan.Bytes(), &cb))

	checkCoded(http.MethodPost, "/v1/attempts/"+att.ID, http.StatusMethodNotAllowed, http.MethodGet, false)
	checkCoded(http.MethodPost, "/v1/attempts/"+att.ID+"/events", http.StatusMethodNotAllowed, http.MethodGet, false)
	checkCoded(http.MethodPost, "/v1/attempts/"+att.ID+"/evidence", http.StatusMethodNotAllowed, http.MethodGet, false)
	checkCoded(http.MethodGet, "/v1/attempts/"+att.ID+"/revoke", http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodGet, "/v1/attempts/"+att.ID+"/callbacks/"+cb.CallbackID, http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodPost, "/v1/attempts/"+att.ID+"/unknown", http.StatusNotFound, "", false)
	checkCoded(http.MethodPost, "/v1/attempts/"+att.ID+"/callbacks/", http.StatusNotFound, "", false)
	checkCoded(http.MethodPost, "/v1/attempts/"+att.ID+"/wrong/x", http.StatusNotFound, "", false)
	checkCoded(http.MethodGet, "/v1/attempts/"+att.ID+"/a/b/c", http.StatusNotFound, "", false)

	okCB := postJSON(t, client, "http://unix/v1/attempts/"+att.ID+"/callbacks/"+cb.CallbackID, CallbackReplyRequest{Answer: &tether.Answer{Text: "ok"}})
	_ = okCB.Body.Close()
	for scan.Scan() {
	}

	// Existing session before and after model dispatch.
	sCreate := postJSON(t, client, "http://unix/v1/sessions", CreateSessionRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.SessionInput{
			Instructions:  "Help.",
			Model:         "claude-sonnet-4-6",
			AllowedModels: []string{"claude-sonnet-4-6"},
			MaxTokens:     1024,
		},
	})
	require.Equal(t, http.StatusCreated, sCreate.StatusCode)
	var ses CreateResponse
	require.NoError(t, json.NewDecoder(sCreate.Body).Decode(&ses))
	_ = sCreate.Body.Close()

	sEvResp, err := client.Get("http://unix/v1/sessions/" + ses.ID + "/events")
	require.NoError(t, err)
	defer sEvResp.Body.Close()
	sScan := bufio.NewScanner(sEvResp.Body)
	require.True(t, sScan.Scan()) // ready idle, 0 model calls

	checkCoded(http.MethodPost, "/v1/sessions/"+ses.ID+"/cancel", http.StatusNotFound, "", true)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/messages", http.StatusMethodNotAllowed, http.MethodPost, true)

	// Trigger provider dispatch.
	mr := postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/messages", SendMessageRequest{Parts: []string{"hi"}})
	require.Equal(t, http.StatusOK, mr.StatusCode)
	_ = mr.Body.Close()
	require.True(t, sScan.Scan()) // model_callback
	var sCB StreamEvent
	require.NoError(t, json.Unmarshal(sScan.Bytes(), &sCB))

	checkCoded(http.MethodPost, "/v1/sessions/"+ses.ID, http.StatusMethodNotAllowed, http.MethodGet, false)
	checkCoded(http.MethodPost, "/v1/sessions/"+ses.ID+"/events", http.StatusMethodNotAllowed, http.MethodGet, false)
	checkCoded(http.MethodPost, "/v1/sessions/"+ses.ID+"/evidence", http.StatusMethodNotAllowed, http.MethodGet, false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/messages", http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/pause", http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/resume", http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/terminate", http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/revoke", http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/callbacks/"+sCB.CallbackID, http.StatusMethodNotAllowed, http.MethodPost, false)
	checkCoded(http.MethodPost, "/v1/sessions/"+ses.ID+"/cancel", http.StatusNotFound, "", false)
	checkCoded(http.MethodPost, "/v1/sessions/"+ses.ID+"/callbacks/", http.StatusNotFound, "", false)
	checkCoded(http.MethodGet, "/v1/sessions/"+ses.ID+"/a/b/c", http.StatusNotFound, "", false)

	// Cleanly revoke and finish.
	rr := postJSON(t, client, "http://unix/v1/sessions/"+ses.ID+"/revoke", nil)
	_ = rr.Body.Close()
	for sScan.Scan() {
	}
}

func TestServiceSocketPathOwnershipAndSafeCleanup(t *testing.T) {
	// 1. Existing regular file at SocketPath must be refused and preserved untouched.
	regPath := shortTempSocket(t, "keep.txt")
	require.NoError(t, os.WriteFile(regPath, []byte("precious-data"), 0600))
	srv, err := New(Options{SocketPath: regPath})
	require.Error(t, err)
	require.Nil(t, srv)
	got, err := os.ReadFile(regPath)
	require.NoError(t, err)
	require.Equal(t, "precious-data", string(got))

	// 2. Existing symlink (dangling and valid) at SocketPath must be refused and preserved.
	targetPath := shortTempSocket(t, "target.txt")
	require.NoError(t, os.WriteFile(targetPath, []byte("target-data"), 0600))
	linkPath := shortTempSocket(t, "link.sock")
	require.NoError(t, os.Symlink(targetPath, linkPath))
	srv, err = New(Options{SocketPath: linkPath})
	require.Error(t, err)
	require.Nil(t, srv)
	fi, err := os.Lstat(linkPath)
	require.NoError(t, err)
	require.NotZero(t, fi.Mode()&os.ModeSymlink)
	got, err = os.ReadFile(targetPath)
	require.NoError(t, err)
	require.Equal(t, "target-data", string(got))

	danglingPath := shortTempSocket(t, "dangling.sock")
	require.NoError(t, os.Symlink(filepath.Join(filepath.Dir(danglingPath), "missing"), danglingPath))
	srv, err = New(Options{SocketPath: danglingPath})
	require.Error(t, err)
	require.Nil(t, srv)
	fi, err = os.Lstat(danglingPath)
	require.NoError(t, err)
	require.NotZero(t, fi.Mode()&os.ModeSymlink)

	// 3. Existing directory at SocketPath must be refused and preserved.
	dirPath := shortTempSocket(t, "dir.sock")
	require.NoError(t, os.Mkdir(dirPath, 0700))
	srv, err = New(Options{SocketPath: dirPath})
	require.Error(t, err)
	require.Nil(t, srv)
	fi, err = os.Lstat(dirPath)
	require.NoError(t, err)
	require.True(t, fi.IsDir())

	// 4. Active running service at SocketPath must refuse a second server and keep serving.
	activeSock := shortTempSocket(t, "active.sock")
	srv1, err := New(Options{SocketPath: activeSock})
	require.NoError(t, err)
	defer srv1.Close()

	srv2, err := New(Options{SocketPath: activeSock})
	require.Error(t, err)
	require.Nil(t, srv2)

	client := unixHTTPClient(activeSock)
	hResp, err := client.Get("http://unix/v1/health")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, hResp.StatusCode)
	_ = hResp.Body.Close()

	// Normal Close removes the socket owned by this listener.
	require.NoError(t, srv1.Close())
	_, err = os.Lstat(activeSock)
	require.True(t, os.IsNotExist(err), "owned socket should be removed on Close")

	// 5. Stale Unix socket file at SocketPath must also be refused without removing it.
	staleSock := shortTempSocket(t, "stale.sock")
	staleLn, err := net.Listen("unix", staleSock)
	require.NoError(t, err)
	if uln, ok := staleLn.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	require.NoError(t, staleLn.Close())
	srv, err = New(Options{SocketPath: staleSock})
	require.Error(t, err)
	require.Nil(t, srv)
	fi, err = os.Lstat(staleSock)
	require.NoError(t, err)
	require.NotZero(t, fi.Mode()&os.ModeSocket)

	// 6. Close() must NOT remove an unrelated regular file that replaced our socket path.
	replacedFileSock := shortTempSocket(t, "replaced-file.sock")
	srvRepFile, err := New(Options{SocketPath: replacedFileSock})
	require.NoError(t, err)
	require.NoError(t, os.Remove(replacedFileSock))
	require.NoError(t, os.WriteFile(replacedFileSock, []byte("unrelated-replacement"), 0600))
	require.NoError(t, srvRepFile.Close())
	got, err = os.ReadFile(replacedFileSock)
	require.NoError(t, err, "Close must not delete a replacement regular file")
	require.Equal(t, "unrelated-replacement", string(got))

	// 7. Close() must NOT remove another running server's socket that replaced our socket path.
	replacedSrvSock := shortTempSocket(t, "replaced-srv.sock")
	srvOld, err := New(Options{SocketPath: replacedSrvSock})
	require.NoError(t, err)
	require.NoError(t, os.Remove(replacedSrvSock))
	srvNew, err := New(Options{SocketPath: replacedSrvSock})
	require.NoError(t, err)
	defer srvNew.Close()

	require.NoError(t, srvOld.Close())
	// Replacement server must still have its socket and continue serving /v1/health.
	_, err = os.Lstat(replacedSrvSock)
	require.NoError(t, err, "Close of old server must not remove replacement server's socket")
	newClient := unixHTTPClient(replacedSrvSock)
	hResp2, err := newClient.Get("http://unix/v1/health")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, hResp2.StatusCode)
	_ = hResp2.Body.Close()
}

func TestServiceBoundedOversizedTerminalEvidence(t *testing.T) {
	// 1. Sub-minimum MaxEventBytes is rejected with ErrConfig.
	_, err := New(Options{SocketPath: shortTempSocket(t, "tiny.sock"), MaxEventBytes: MinMaxEventBytes - 1})
	require.ErrorIs(t, err, tether.ErrConfig)

	// 2. Direct runStream: oversized attempt completed event (huge UTF-8 Text + many CallUsage entries)
	// must stay within maxEvidenceBytes while preserving terminal status, G9 Evidence, counters, and C5 Usage totals.
	inTok, outTok, cacheRead := 500, 120, 300
	code0 := 0
	sentFalse := false
	hugeCallUsage := make([]tether.CallUsage, 200)
	for i := range hugeCallUsage {
		hugeCallUsage[i] = tether.CallUsage{
			RequestID: i + 1,
			Usage:     tether.Usage{Input: &inTok, Output: &outTok, Model: "claude-sonnet-4-6"},
		}
	}
	rsAtt := newRunStreamWithLimits(4, MinMaxEventBytes, neverRevokedForTest)
	rsAtt.appendEvidence(StreamEvent{Type: "idle", Idle: &IdleEventDTO{LastMessageID: 1, Status: tether.TurnCompleted}}, false)
	rsAtt.appendEvidence(StreamEvent{
		Type: "completed",
		AttemptResult: &tether.Result{
			Text:       strings.Repeat("日本語テスト", 500),
			Calls:      200,
			ModelCalls: 200,
			Reason:     "cli_exit",
			Evidence:   &tether.ExitEvidence{Code: &code0, Sent: &sentFalse},
			Usage:      tether.UsageTotals{Input: &inTok, Output: &outTok, CacheRead: &cacheRead},
			CallUsage:  hugeCallUsage,
		},
	}, true)
	require.LessOrEqual(t, rsAtt.retainedBytes(), int64(MinMaxEventBytes))
	rsAtt.mu.Lock()
	require.NotNil(t, rsAtt.terminalEv)
	require.LessOrEqual(t, len(rsAtt.terminalEv.raw), MinMaxEventBytes)
	var attTerm StreamEvent
	require.NoError(t, json.Unmarshal(rsAtt.terminalEv.raw, &attTerm))
	rsAtt.mu.Unlock()
	require.Equal(t, "completed", attTerm.Type)
	require.True(t, attTerm.Truncated)
	require.NotNil(t, attTerm.AttemptResult)
	require.True(t, utf8.ValidString(attTerm.AttemptResult.Text))
	require.Equal(t, 200, attTerm.AttemptResult.ModelCalls)
	require.Equal(t, "cli_exit", attTerm.AttemptResult.Reason)
	require.NotNil(t, attTerm.AttemptResult.Evidence)
	require.Equal(t, 0, *attTerm.AttemptResult.Evidence.Code)
	require.Equal(t, 500, *attTerm.AttemptResult.Usage.Input)
	require.Equal(t, 120, *attTerm.AttemptResult.Usage.Output)
	require.Equal(t, 300, *attTerm.AttemptResult.Usage.CacheRead)

	// 3. Direct runStream: oversized failed event with OOM G9 evidence preserves Error and OOM evidence.
	sig9 := 9
	oomBefore, oomAfter := uint64(3), uint64(4)
	rsFail := newRunStreamWithLimits(4, MinMaxEventBytes, neverRevokedForTest)
	rsFail.appendEvidence(StreamEvent{
		Type: "failed",
		AttemptResult: &tether.Result{
			Text:       strings.Repeat("x", 10000),
			Calls:      5,
			ModelCalls: 3,
			Reason:     "oom",
			Evidence:   &tether.ExitEvidence{Signal: &sig9, Sent: &sentFalse, Before: &oomBefore, After: &oomAfter},
			Usage:      tether.UsageTotals{Input: &inTok, Output: &outTok},
			CallUsage:  hugeCallUsage,
		},
		Error: &tether.CodedError{Code: tether.ErrorCodeOOM, NotSent: false},
	}, true)
	require.LessOrEqual(t, rsFail.retainedBytes(), int64(MinMaxEventBytes))
	rsFail.mu.Lock()
	var failTerm StreamEvent
	require.NoError(t, json.Unmarshal(rsFail.terminalEv.raw, &failTerm))
	rsFail.mu.Unlock()
	require.Equal(t, "failed", failTerm.Type)
	require.True(t, failTerm.Truncated)
	require.NotNil(t, failTerm.Error)
	require.Equal(t, tether.ErrorCodeOOM, failTerm.Error.Code)
	require.NotNil(t, failTerm.AttemptResult)
	require.NotNil(t, failTerm.AttemptResult.Evidence)
	require.Equal(t, 9, *failTerm.AttemptResult.Evidence.Signal)
	require.Equal(t, uint64(3), *failTerm.AttemptResult.Evidence.Before)
	require.Equal(t, uint64(4), *failTerm.AttemptResult.Evidence.After)

	// 4. Direct runStream: oversized session terminal event drops detail slices while preserving
	// ShutdownReason, G9 Evidence, counters, Usage totals, and Error.
	reqErrs := make([]tether.RequestErrorRecord, 50)
	lateFaults := make([]error, 50)
	for i := range reqErrs {
		reqErrs[i] = tether.RequestErrorRecord{RequestID: i + 1, Category: "provider", Status: 500, Cause: errors.New("boom")}
		lateFaults[i] = errors.New("late fault")
	}
	rsSess := newRunStreamWithLimits(4, MinMaxEventBytes, neverRevokedForTest)
	rsSess.appendEvidence(StreamEvent{
		Type: "completed",
		SessionResult: &tether.SessionResult{
			ShutdownReason: tether.ShutdownCompleted,
			Calls:          200,
			ModelCalls:     150,
			ToolCalls:      50,
			MessagesSent:   12,
			Reason:         "cli_exit",
			Evidence:       &tether.ExitEvidence{Code: &code0, Sent: &sentFalse},
			Usage:          tether.UsageTotals{Input: &inTok, Output: &outTok},
			CallUsage:      hugeCallUsage,
			RequestErrors:  reqErrs,
			LateFaults:     lateFaults,
		},
	}, true)
	require.LessOrEqual(t, rsSess.retainedBytes(), int64(MinMaxEventBytes))
	rsSess.mu.Lock()
	var sessTerm StreamEvent
	require.NoError(t, json.Unmarshal(rsSess.terminalEv.raw, &sessTerm))
	rsSess.mu.Unlock()
	require.Equal(t, "completed", sessTerm.Type)
	require.True(t, sessTerm.Truncated)
	require.NotNil(t, sessTerm.SessionResult)
	require.Equal(t, tether.ShutdownCompleted, sessTerm.SessionResult.ShutdownReason)
	require.Equal(t, 150, sessTerm.SessionResult.ModelCalls)
	require.NotNil(t, sessTerm.SessionResult.Evidence)
	require.Equal(t, 0, *sessTerm.SessionResult.Evidence.Code)
	require.Equal(t, 500, *sessTerm.SessionResult.Usage.Input)

	// 5. Direct runStream with sub-minimum budget (200 bytes) clamps to MinMaxEventBytes
	// and preserves AttemptResult, G9 Evidence, C5 Usage totals, and C7 Error.
	rsTiny := newRunStreamWithLimits(2, 200, neverRevokedForTest)
	rsTiny.appendEvidence(StreamEvent{
		Type: "failed",
		AttemptResult: &tether.Result{
			Text:     strings.Repeat("z", 5000),
			Reason:   "cli_exit",
			Evidence: &tether.ExitEvidence{Code: &code0, Sent: &sentFalse},
			Usage:    tether.UsageTotals{Input: &inTok, Output: &outTok},
		},
		Error: &tether.CodedError{Code: tether.ErrorCodeRevoked, NotSent: false},
	}, true)
	require.LessOrEqual(t, rsTiny.retainedBytes(), int64(MinMaxEventBytes))
	rsTiny.mu.Lock()
	var tinyTerm StreamEvent
	require.NoError(t, json.Unmarshal(rsTiny.terminalEv.raw, &tinyTerm))
	rsTiny.mu.Unlock()
	require.Equal(t, "failed", tinyTerm.Type)
	require.True(t, tinyTerm.Truncated)
	require.NotNil(t, tinyTerm.Error)
	require.Equal(t, tether.ErrorCodeRevoked, tinyTerm.Error.Code)
	require.NotNil(t, tinyTerm.AttemptResult)
	require.NotNil(t, tinyTerm.AttemptResult.Evidence)
	require.Equal(t, 0, *tinyTerm.AttemptResult.Evidence.Code)
	require.Equal(t, 500, *tinyTerm.AttemptResult.Usage.Input)

	// 6. End-to-end Server test: attempt with oversized final Text stays <= MaxEventBytes in both
	// /events, /evidence, and retained StatusResponse.
	sock := shortTempSocket(t, "bound-term.sock")
	digest := "sha256:" + strings.Repeat("a", 64)
	srv, err := New(Options{
		AllowRunc:        true,
		SocketPath:       sock,
		MaxEventBytes:    MinMaxEventBytes,
		MaxRetainedBytes: 2 * MinMaxEventBytes,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return tether.Profile{
				ID:      id,
				Policy:  digest,
				Runtime: runtime,
				Config:  cfg,
				Codec:   stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("bound-term")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "reply" {
								_, _ = io.WriteString(inst.guestW, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`+"\n")
								return
							}
						}
					}()
					return inst, nil
				}),
			}, nil
		},
	})
	require.NoError(t, err)
	defer srv.Close()

	client := unixHTTPClient(sock)
	cr := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile:     "claude",
		Runtime:     "runc",
		Image:       digest,
		TimeoutMS:   10000,
		HeartbeatMS: 100,
		LeaseMS:     2000,
		GraceMS:     200,
		Input: tether.Input{
			Instructions: "Help.",
			Parts:        []string{"Big"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     2,
		},
	})
	require.Equal(t, http.StatusCreated, cr.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(cr.Body).Decode(&created))
	_ = cr.Body.Close()

	evResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/events")
	require.NoError(t, err)
	defer evResp.Body.Close()
	scan := bufio.NewScanner(evResp.Body)
	var termLine []byte
	for scan.Scan() {
		line := append([]byte(nil), scan.Bytes()...)
		var ev StreamEvent
		require.NoError(t, json.Unmarshal(line, &ev))
		if ev.Type == "model_callback" {
			pr := postJSON(t, client, "http://unix/v1/attempts/"+created.ID+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{
				Answer: &tether.Answer{
					Text:  strings.Repeat("alpha-β-", 400),
					Usage: tether.Usage{Input: &inTok, Output: &outTok, Model: "claude-sonnet-4-6"},
				},
			})
			require.Equal(t, http.StatusOK, pr.StatusCode)
			_ = pr.Body.Close()
		} else if ev.Type == "completed" {
			termLine = line
		}
	}
	require.NoError(t, scan.Err())
	require.NotEmpty(t, termLine)
	require.LessOrEqual(t, len(termLine), MinMaxEventBytes)

	var e2eTerm StreamEvent
	require.NoError(t, json.Unmarshal(termLine, &e2eTerm))
	require.True(t, e2eTerm.Truncated)
	require.NotNil(t, e2eTerm.AttemptResult)
	require.True(t, utf8.ValidString(e2eTerm.AttemptResult.Text))
	require.Equal(t, "cli_exit", e2eTerm.AttemptResult.Reason)
	require.NotNil(t, e2eTerm.AttemptResult.Evidence)
	require.Equal(t, 0, *e2eTerm.AttemptResult.Evidence.Code)
	require.Equal(t, 500, *e2eTerm.AttemptResult.Usage.Input)

	// Retained StatusResponse also stays bounded and consistent with /events,
	// including propagating Truncated=true.
	stResp, err := client.Get("http://unix/v1/attempts/" + created.ID)
	require.NoError(t, err)
	defer stResp.Body.Close()
	require.Equal(t, http.StatusOK, stResp.StatusCode)
	var st StatusResponse
	require.NoError(t, json.NewDecoder(stResp.Body).Decode(&st))
	require.Equal(t, "completed", st.Status)
	require.True(t, st.Truncated, "retained StatusResponse must propagate Truncated=true")
	require.NotNil(t, st.AttemptResult)
	require.Equal(t, e2eTerm.AttemptResult.Text, st.AttemptResult.Text)

	// Replay /evidence delivers the exact same bounded terminal event.
	repResp, err := client.Get("http://unix/v1/attempts/" + created.ID + "/evidence")
	require.NoError(t, err)
	repEvents := readAllStreamEvents(t, repResp)
	require.Len(t, repEvents, 1)
	require.Equal(t, "completed", repEvents[0].Type)
	require.True(t, repEvents[0].Truncated)

	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return len(srv.completed) == 1 && srv.completedBytes <= MinMaxEventBytes
	}, 2*time.Second, 10*time.Millisecond)
}

func TestFitUTF8StringEndOfStringBoundary(t *testing.T) {
	// 1. Direct fitUTF8String when orig fits maxBytes by itself, but enclosing
	// serialized payload exceeds maxBytes (triggers hi == len(orig)).
	shortASCII := strings.Repeat("a", 120)
	prefix := strings.Repeat("p", 420)
	got, raw, ok := fitUTF8String(shortASCII, 512, func(s string) ([]byte, error) {
		return json.Marshal(struct {
			Prefix string `json:"prefix"`
			Text   string `json:"text"`
		}{Prefix: prefix, Text: s})
	})
	require.True(t, ok)
	require.LessOrEqual(t, len(raw), 512)
	require.True(t, utf8.ValidString(got))
	require.NotEmpty(t, got)
	require.Less(t, len(got), len(shortASCII))

	// 2. Direct fitUTF8String when full orig DOES fit inside maxBytes, forcing
	// binary search to inspect cand == len(orig) on both ASCII and multi-byte UTF-8.
	for _, s := range []string{"", "x", "ab", "日本語", "a日b"} {
		gotFull, rawFull, okFull := fitUTF8String(s, 512, func(v string) ([]byte, error) {
			return json.Marshal(v)
		})
		require.True(t, okFull, "input %q", s)
		require.Equal(t, s, gotFull)
		require.LessOrEqual(t, len(rawFull), 512)
	}

	// 3. Multi-byte UTF-8 string shorter than maxBytes where enclosing envelope overflows.
	shortUTF8 := strings.Repeat("日", 50) // 150 bytes < 512
	gotUTF8, rawUTF8, okUTF8 := fitUTF8String(shortUTF8, 512, func(s string) ([]byte, error) {
		return json.Marshal(struct {
			Prefix string `json:"prefix"`
			Text   string `json:"text"`
		}{Prefix: strings.Repeat("p", 400), Text: s})
	})
	require.True(t, okUTF8)
	require.LessOrEqual(t, len(rawUTF8), 512)
	require.True(t, utf8.ValidString(gotUTF8))
	require.NotEmpty(t, gotUTF8)

	// 4. End-to-end compactTerminalEvent where AttemptResult.Text is shorter than
	// maxBytes, yet the full StreamEvent exceeds maxBytes.
	inTok, outTok, cacheRead, cacheWrite := 500, 120, 300, 100
	code0 := 0
	sentFalse := false
	ev := StreamEvent{
		Seq:  1,
		Type: "completed",
		AttemptResult: &tether.Result{
			Text:       strings.Repeat("hello-日本-", 70), // 840 bytes < MinMaxEventBytes (1024), total > 1024
			Calls:      2,
			ModelCalls: 2,
			Reason:     "cli_exit",
			Evidence:   &tether.ExitEvidence{Code: &code0, Sent: &sentFalse},
			Usage:      tether.UsageTotals{Input: &inTok, Output: &outTok, CacheRead: &cacheRead, CacheWrite: &cacheWrite},
		},
	}
	compacted, compRaw, err := compactTerminalEvent(ev, MinMaxEventBytes)
	require.NoError(t, err)
	require.LessOrEqual(t, len(compRaw), MinMaxEventBytes)
	require.True(t, compacted.Truncated)
	require.NotNil(t, compacted.AttemptResult)
	require.True(t, utf8.ValidString(compacted.AttemptResult.Text))
	require.Less(t, len(compacted.AttemptResult.Text), len(ev.AttemptResult.Text))

	// 5. truncateUTF8Prefix edge cases including non-positive maxBytes.
	require.Equal(t, "", truncateUTF8Prefix("hello", 0))
	require.Equal(t, "", truncateUTF8Prefix("hello", -5))
	require.Equal(t, "日", truncateUTF8Prefix("日本語", 4))
	require.Equal(t, "日本語", truncateUTF8Prefix("日本語", 9))
}

func TestTerminalCompactionPreservesAllMandatoryEvidenceAtMinEnvelope(t *testing.T) {
	// 512 bytes is too small to preserve worst-case C5 totals + G9 OOM evidence + C7 error.
	require.GreaterOrEqual(t, MinMaxEventBytes, 1024)
	_, err := New(Options{SocketPath: shortTempSocket(t, "sub512.sock"), MaxEventBytes: 512})
	require.ErrorIs(t, err, tether.ErrConfig)

	maxI64 := int(^uint(0) >> 1)
	maxU64 := ^uint64(0)
	sig64 := 64
	sentFalse := false
	hugeCallUsage := make([]tether.CallUsage, 50)
	for i := range hugeCallUsage {
		hugeCallUsage[i] = tether.CallUsage{
			RequestID: i + 1,
			Usage:     tether.Usage{Input: &maxI64, Output: &maxI64, Model: "claude-sonnet-4-6"},
		}
	}

	// Worst-case failed SessionResult with all 5 C5 UsageTotals, full G9 OOM ExitEvidence,
	// longest ShutdownReason, max counters, and longest C7 ErrorCode must fit in MinMaxEventBytes
	// without dropping Usage, SessionResult, Evidence, or Error.
	sessEv := StreamEvent{
		Seq:  maxI64,
		Type: "failed",
		SessionResult: &tether.SessionResult{
			ShutdownReason: tether.ShutdownNoLongerNeeded,
			Calls:          maxI64,
			ModelCalls:     maxI64,
			ToolCalls:      maxI64,
			MessagesSent:   maxI64,
			LeaseRenewals:  maxI64,
			Reason:         "oom",
			Evidence:       &tether.ExitEvidence{Signal: &sig64, Sent: &sentFalse, Before: &maxU64, After: &maxU64},
			Late:           maxU64,
			Egress:         maxU64,
			Usage: tether.UsageTotals{
				Input:      &maxI64,
				Output:     &maxI64,
				CacheRead:  &maxI64,
				CacheWrite: &maxI64,
				Thinking:   &maxI64,
			},
			CallUsage:     hugeCallUsage,
			RequestErrors: []tether.RequestErrorRecord{{RequestID: 1, Category: "provider", Status: 500, Cause: errors.New("boom")}},
			LateFaults:    []error{errors.New("late")},
		},
		Error: &tether.CodedError{Code: tether.ErrorCodeLimitExceeded, NotSent: false},
	}

	// Even when a sub-minimum budget (e.g. 200 or 512) is passed directly, compaction clamps
	// to MinMaxEventBytes and never discards mandatory C5 totals, G9 evidence, or C7 errors.
	for _, budget := range []int{200, 512, MinMaxEventBytes} {
		comp, raw, err := compactTerminalEvent(sessEv, budget)
		require.NoError(t, err)
		require.LessOrEqual(t, len(raw), max(budget, MinMaxEventBytes))
		require.True(t, comp.Truncated)
		require.NotNil(t, comp.Error)
		require.Equal(t, tether.ErrorCodeLimitExceeded, comp.Error.Code)
		require.NotNil(t, comp.SessionResult)
		require.Equal(t, tether.ShutdownNoLongerNeeded, comp.SessionResult.ShutdownReason)
		require.Equal(t, "oom", comp.SessionResult.Reason)
		require.NotNil(t, comp.SessionResult.Evidence)
		require.Equal(t, 64, *comp.SessionResult.Evidence.Signal)
		require.Equal(t, maxU64, *comp.SessionResult.Evidence.Before)
		require.Equal(t, maxU64, *comp.SessionResult.Evidence.After)
		require.NotNil(t, comp.SessionResult.Usage.Input)
		require.Equal(t, maxI64, *comp.SessionResult.Usage.Input)
		require.NotNil(t, comp.SessionResult.Usage.Output)
		require.Equal(t, maxI64, *comp.SessionResult.Usage.Output)
		require.NotNil(t, comp.SessionResult.Usage.CacheRead)
		require.Equal(t, maxI64, *comp.SessionResult.Usage.CacheRead)
		require.NotNil(t, comp.SessionResult.Usage.CacheWrite)
		require.Equal(t, maxI64, *comp.SessionResult.Usage.CacheWrite)
		require.NotNil(t, comp.SessionResult.Usage.Thinking)
		require.Equal(t, maxI64, *comp.SessionResult.Usage.Thinking)
		require.Empty(t, comp.SessionResult.CallUsage)
		require.Empty(t, comp.SessionResult.RequestErrors)
		require.Empty(t, comp.SessionResult.LateFaults)
	}

	// Worst-case failed AttemptResult preserves all mandatory evidence at MinMaxEventBytes.
	attEv := StreamEvent{
		Seq:  maxI64,
		Type: "failed",
		AttemptResult: &tether.Result{
			Text:          strings.Repeat("日本語abc", 1000),
			Stopped:       true,
			Calls:         maxI64,
			ModelCalls:    maxI64,
			LeaseRenewals: maxI64,
			Reason:        "oom",
			Evidence:      &tether.ExitEvidence{Signal: &sig64, Sent: &sentFalse, Before: &maxU64, After: &maxU64},
			Late:          maxU64,
			Egress:        maxU64,
			Usage: tether.UsageTotals{
				Input:      &maxI64,
				Output:     &maxI64,
				CacheRead:  &maxI64,
				CacheWrite: &maxI64,
				Thinking:   &maxI64,
			},
			CallUsage: hugeCallUsage,
		},
		Error: &tether.CodedError{Code: tether.ErrorCodeOOM, NotSent: false},
	}
	compAtt, rawAtt, err := compactTerminalEvent(attEv, MinMaxEventBytes)
	require.NoError(t, err)
	require.LessOrEqual(t, len(rawAtt), MinMaxEventBytes)
	require.True(t, compAtt.Truncated)
	require.NotNil(t, compAtt.Error)
	require.Equal(t, tether.ErrorCodeOOM, compAtt.Error.Code)
	require.NotNil(t, compAtt.AttemptResult)
	require.True(t, utf8.ValidString(compAtt.AttemptResult.Text))
	require.NotNil(t, compAtt.AttemptResult.Evidence)
	require.Equal(t, 64, *compAtt.AttemptResult.Evidence.Signal)
	require.Equal(t, maxI64, *compAtt.AttemptResult.Usage.Input)
	require.Equal(t, maxI64, *compAtt.AttemptResult.Usage.Thinking)
	require.Empty(t, compAtt.AttemptResult.CallUsage)
}

// retainedRuns counts live and retained runs of one kind; the caller holds s.mu.
func (s *Server) retainedRuns(kind string) int {
	n := 0
	for _, e := range s.runs {
		if e.kind == kind {
			n++
		}
	}
	return n
}

// G5: a callback is claimable and answerable only after the live consumer
// received it, and one whose tether context has ended is never claimable,
// answerable or delivered, even before the bridge has removed its entry, so a client cannot
// start a handler for a callback whose authority is gone. See ROADMAP.md.
func TestServiceCallbackClaimRefusedOnceItsContextEnded(t *testing.T) {
	rs := newRunStreamWithLimits(4, MinMaxEventBytes, neverRevokedForTest)

	ctx, cancel := context.WithCancel(t.Context())
	deliver := func() bool {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		cb, ok := rs.peekUndeliveredCallbackLocked()
		if ok {
			cb.delivered = true
		}
		return ok
	}
	id, _, ok := rs.registerCallback(ctx, "model", StreamEvent{Type: "model_callback"}, nil)
	require.True(t, ok)
	require.ErrorIs(t, rs.claimCallback(id), tether.ErrSessionClosed, "an undelivered callback is not claimable")
	require.ErrorIs(t, rs.answerCallback(id, CallbackReplyRequest{}, anyKindFitsForTest), tether.ErrSessionClosed, "an undelivered callback is not answerable")
	require.True(t, deliver())
	cancel()
	require.ErrorIs(t, rs.claimCallback(id), tether.ErrSessionClosed)
	require.ErrorIs(t, rs.answerCallback(id, CallbackReplyRequest{}, anyKindFitsForTest), tether.ErrSessionClosed, "an ended callback is not answerable")
	require.False(t, deliver())

	_, _, ok = rs.registerCallback(ctx, "tool", StreamEvent{Type: "tool_callback"}, nil)
	require.False(t, ok, "an ended context registers nothing")

	live, reply, ok := rs.registerCallback(t.Context(), "tool", StreamEvent{Type: "tool_callback"}, nil)
	require.True(t, ok)
	require.True(t, deliver())
	require.NoError(t, rs.claimCallback(live))
	require.ErrorIs(t, rs.claimCallback(live), tether.ErrSessionClosed, "a callback is claimed once")
	require.NoError(t, rs.answerCallback(live, CallbackReplyRequest{}, anyKindFitsForTest))
	require.Len(t, reply, 1)
	require.ErrorIs(t, rs.answerCallback(live, CallbackReplyRequest{}, anyKindFitsForTest), tether.ErrSessionClosed, "a callback is answered once")

	// A reply that carries another callback's part fails the callback.
	misfit, reply, ok := rs.registerCallback(t.Context(), "tool", StreamEvent{Type: "tool_callback"}, nil)
	require.True(t, ok)
	require.True(t, deliver())
	require.NoError(t, rs.claimCallback(misfit))
	wrong := CallbackReplyRequest{Answer: &tether.Answer{Text: "not a tool result"}}
	err := rs.answerCallback(misfit, wrong, func(kind string) error { return replyFitsCallback("attempt", kind, &wrong) })
	require.ErrorIs(t, err, tether.ErrInput)
	got := <-reply
	require.NotNil(t, got.Error)
	require.Nil(t, got.Answer)
	for _, c := range []struct {
		run, kind string
		req       CallbackReplyRequest
		fits      bool
	}{
		{"attempt", "model", CallbackReplyRequest{Answer: &tether.Answer{}}, true},
		{"attempt", "model", CallbackReplyRequest{SessionResponse: &tether.SessionModelResponse{}}, false},
		{"session", "model", CallbackReplyRequest{SessionResponse: &tether.SessionModelResponse{}}, true},
		{"session", "model", CallbackReplyRequest{Answer: &tether.Answer{}}, false},
		{"session", "tool", CallbackReplyRequest{ToolResult: &tether.ToolResult{}}, true},
		{"attempt", "tool", CallbackReplyRequest{SessionResponse: &tether.SessionModelResponse{}}, false},
		{"attempt", "model", CallbackReplyRequest{Error: &CallbackErrorPayload{}}, true},
	} {
		require.Equal(t, c.fits, replyFitsCallback(c.run, c.kind, &c.req) == nil, "%s %s %+v", c.run, c.kind, c.req)
	}
}

// brokenStreamWriter fails either the write or, like a buffered HTTP
// response whose reader has gone, only the flush that follows it.
type brokenStreamWriter struct {
	header    http.Header
	failFlush bool
	wrote     bool
}

func (w *brokenStreamWriter) Header() http.Header { return w.header }
func (w *brokenStreamWriter) WriteHeader(int)     {}
func (w *brokenStreamWriter) Write(p []byte) (int, error) {
	if w.failFlush {
		w.wrote = true
		return len(p), nil
	}
	return 0, io.ErrClosedPipe
}
func (w *brokenStreamWriter) Flush() {}
func (w *brokenStreamWriter) FlushError() error {
	if w.failFlush && w.wrote {
		return io.ErrClosedPipe
	}
	return nil
}

// A live callback is delivered at most once, so one whose stream write failed
// is failed at once instead of leaving its tether call waiting for the lease.
// See PROTOCOL.md, C1 service mode.
func TestServiceCallbackFailsWhenItsDeliveryWriteFails(t *testing.T) {
	for _, failFlush := range []bool{false, true} {
		rs := newRunStreamWithLimits(4, MinMaxEventBytes, neverRevokedForTest)
		id, reply, ok := rs.registerCallback(t.Context(), "model", StreamEvent{Type: "model_callback"}, nil)
		require.True(t, ok)

		r := httptest.NewRequest(http.MethodGet, "/v1/attempts/a/events", nil)
		require.NoError(t, rs.stream(&brokenStreamWriter{header: http.Header{}, failFlush: failFlush}, r, true))

		select {
		case got := <-reply:
			require.NotNil(t, got.Error, "the undeliverable callback is failed")
		default:
			t.Fatalf("the undeliverable callback was left waiting (failFlush=%v)", failFlush)
		}
		require.ErrorIs(t, rs.claimCallback(id), tether.ErrSessionClosed)
	}
}

// C5: a model callback is counted as dispatched before any consumer can see
// it, so a client that claims it and fails is never told the call was not
// sent. A callback that is not published is not counted.
func TestModelCallbackIsCountedBeforeItIsVisible(t *testing.T) {
	rs := newRunStreamWithLimits(4, MinMaxEventBytes, neverRevokedForTest)
	counted := 0
	_, _, ok := rs.registerCallback(t.Context(), "model", StreamEvent{Type: "model_callback"}, func() {
		// The stream lock is held here: no consumer has been woken yet.
		require.False(t, rs.mu.TryLock())
		counted++
	})
	require.True(t, ok)
	require.Equal(t, 1, counted)

	gone, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, ok = rs.registerCallback(gone, "model", StreamEvent{Type: "model_callback"}, func() { counted++ })
	require.False(t, ok)
	require.Equal(t, 1, counted)
}
