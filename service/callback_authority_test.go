package service

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

// newToolAttemptServer serves attempts whose guest asks the model, calls the
// lookup tool with toolBody, asks the model again and exits.
func newToolAttemptServer(t *testing.T, name, toolBody string) (*http.Client, string) {
	t.Helper()
	sock := shortTempSocket(t, name)
	digest := "sha256:" + strings.Repeat("d", 64)
	srv, err := New(Options{
		AllowRunc:  true,
		SocketPath: sock,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return tether.Profile{
				ID: id, Policy: digest, Runtime: runtime, Config: cfg, Codec: stubAttemptCodec{},
				Starter: starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
					inst := newMemPipeInstance("svc-authority")
					go func() {
						scan := bufio.NewScanner(inst.guestR)
						if !scan.Scan() {
							return
						}
						_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":1,"route":"/v1/messages","query":"none","body":{}}`+"\n")
						step := 0
						for scan.Scan() {
							var r tether.Response
							if json.Unmarshal(scan.Bytes(), &r) != nil || r.Kind != "reply" {
								continue
							}
							step++
							switch step {
							case 1:
								_, _ = io.WriteString(inst.guestW, `{"kind":"tool","id":2,"name":"lookup","body":`+toolBody+`}`+"\n")
							case 2:
								_, _ = io.WriteString(inst.guestW, `{"kind":"infer","id":3,"route":"/v1/messages","query":"none","body":{}}`+"\n")
							case 3:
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
	t.Cleanup(func() { _ = srv.Close() })
	return unixHTTPClient(sock), digest
}

func createToolAttempt(t *testing.T, client *http.Client, digest string, ijson bool) string {
	t.Helper()
	resp := postJSON(t, client, "http://unix/v1/attempts", CreateAttemptRequest{
		Profile: "claude", Runtime: "runc", Image: digest,
		TimeoutMS: 10000, HeartbeatMS: 100, LeaseMS: 2000, GraceMS: 200,
		IJSONToolArguments: ijson,
		Input: tether.Input{
			Instructions: "Help.", Parts: []string{"Go"}, Model: "claude-sonnet-4-6",
			MaxTokens: 1024, MaxTurns: 3,
			Tools: []tether.Definition{{Name: "lookup", Description: "Look up", Schema: json.RawMessage(`{"type":"object"}`)}},
		},
	})
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created CreateResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	return created.ID
}

func postStatus(t *testing.T, client *http.Client, url string, body any) (int, ErrorResponse) {
	t.Helper()
	resp := postJSON(t, client, url, body)
	defer resp.Body.Close()
	var e ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&e)
	return resp.StatusCode, e
}

// The service, not the client, decides whether a host callback may start (G5):
// a callback is claimed once, and never after revocation.
func TestServiceCallbackClaimIsSingleUseAndRefusedAfterRevoke(t *testing.T) {
	client, digest := newToolAttemptServer(t, "claim.sock", `{"q":"x"}`)

	for _, revokeFirst := range []bool{false, true} {
		id := createToolAttempt(t, client, digest, false)
		base := "http://unix/v1/attempts/" + id
		evResp, err := client.Get(base + "/events")
		require.NoError(t, err)
		scan := bufio.NewScanner(evResp.Body)
		var terminal StreamEvent
		for scan.Scan() {
			var ev StreamEvent
			require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
			if ev.Type == "model_callback" {
				claim := base + "/callbacks/" + ev.CallbackID + "/claim"
				if revokeFirst {
					code, _ := postStatus(t, client, base+"/revoke", nil)
					require.Equal(t, http.StatusOK, code)
					code, body := postStatus(t, client, claim, nil)
					require.Equal(t, http.StatusConflict, code)
					require.Equal(t, tether.ErrorCodeRevoked, body.Error.Code)
					continue
				}
				code, _ := postStatus(t, client, claim, nil)
				require.Equal(t, http.StatusOK, code)
				code, body := postStatus(t, client, claim, nil)
				require.Equal(t, http.StatusConflict, code)
				require.Equal(t, tether.ErrorCodeSessionClosed, body.Error.Code)
				code, _ = postStatus(t, client, base+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{Answer: &tether.Answer{Text: "done"}})
				require.Equal(t, http.StatusOK, code)
			}
			if ev.Type == "completed" || ev.Type == "failed" {
				terminal = ev
			}
		}
		_ = evResp.Body.Close()
		if revokeFirst {
			require.Equal(t, "failed", terminal.Type)
			require.Equal(t, tether.ErrorCodeRevoked, terminal.Error.Code)
		} else {
			require.NotEmpty(t, terminal.Type)
		}
		code, _ := postStatus(t, client, base+"/callbacks/cb_1/claim", nil)
		require.Equal(t, http.StatusConflict, code, "a terminal run refuses claims")
	}
}

// A rejected callback submission fails the callback in the service; the run
// ends as a failed model or tool callback without any client-side revoke.
func TestServiceRejectedCallbackSubmissionFailsRun(t *testing.T) {
	client, digest := newToolAttemptServer(t, "rej.sock", `{"q":"x"}`)
	for _, body := range []any{
		map[string]any{"error": map[string]any{"code": "bogus_code"}},
		map[string]any{"unknown_field": true},
	} {
		id := createToolAttempt(t, client, digest, false)
		base := "http://unix/v1/attempts/" + id
		evResp, err := client.Get(base + "/events")
		require.NoError(t, err)
		scan := bufio.NewScanner(evResp.Body)
		var terminal StreamEvent
		for scan.Scan() {
			var ev StreamEvent
			require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
			if ev.Type == "model_callback" {
				code, _ := postStatus(t, client, base+"/callbacks/"+ev.CallbackID, body)
				require.Equal(t, http.StatusBadRequest, code)
			}
			if ev.Type == "completed" || ev.Type == "failed" {
				terminal = ev
			}
		}
		_ = evResp.Body.Close()
		require.Equal(t, "failed", terminal.Type)
		require.NotNil(t, terminal.Error)
		require.Equal(t, tether.ErrorCodeModelError, terminal.Error.Code)
	}
}

// G3: a client that parses JSON numbers as float64 must never run a tool with
// arguments different from the ones Go authorized. With ijson_tool_arguments
// the service refuses lossy arguments before dispatch.
func TestServiceIJSONToolArgumentsRefusedBeforeDispatch(t *testing.T) {
	const lossy = `{"q":9007199254740993}`
	client, digest := newToolAttemptServer(t, "ijson.sock", lossy)
	for _, ijson := range []bool{true, false} {
		id := createToolAttempt(t, client, digest, ijson)
		base := "http://unix/v1/attempts/" + id
		evResp, err := client.Get(base + "/events")
		require.NoError(t, err)
		scan := bufio.NewScanner(evResp.Body)
		var terminal StreamEvent
		turn, toolCallbacks := 0, 0
		var toolText string
		for scan.Scan() {
			var ev StreamEvent
			require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
			switch ev.Type {
			case "model_callback":
				turn++
				ans := tether.Answer{Text: "done"}
				if turn == 1 {
					ans = tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(lossy)}}
				} else {
					raw, _ := json.Marshal(ev.Conversation)
					toolText = string(raw)
				}
				code, _ := postStatus(t, client, base+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{Answer: &ans})
				require.Equal(t, http.StatusOK, code)
			case "tool_callback":
				toolCallbacks++
				require.JSONEq(t, lossy, string(ev.Call.Arguments))
				require.Contains(t, string(scan.Bytes()), "9007199254740993")
				code, _ := postStatus(t, client, base+"/callbacks/"+ev.CallbackID, CallbackReplyRequest{ToolResult: &tether.ToolResult{Text: "ran"}})
				require.Equal(t, http.StatusOK, code)
			case "completed", "failed":
				terminal = ev
			}
		}
		_ = evResp.Body.Close()
		require.Equal(t, "completed", terminal.Type, "error=%+v", terminal.Error)
		if ijson {
			require.Zero(t, toolCallbacks, "lossy arguments must not reach the client")
			require.Contains(t, toolText, lossyArgumentsRefusal)
			require.Contains(t, toolText, `"IsError":true`, "a refused call must reach the model as a tool error")
		} else {
			require.Equal(t, 1, toolCallbacks)
			require.Contains(t, toolText, "ran")
			require.NotContains(t, toolText, `"IsError":true`)
		}
	}
}

func TestLossyJSONNumbers(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"a":1,"b":[0.1,-2.5e3,"9007199254740993"],"c":9007199254740991}`: false,
		`{"a":-9007199254740991}`:         false,
		`1e21`:                            false,
		`{"a":9007199254740993}`:          true,
		`{"a":[{"b":-9007199254740993}]}`: true,
		`1152921504606846976`:             true,
		`1000000000000000100`:             true,
		`{"a":[1000000000000000100]}`:     true,
		`4503599627370496`:                false,
		`1e23`:                            true,
		`0.10000000000000000001`:          true,
		`1e400`:                           true,
		`1e-400`:                          true,
		`{"a":`:                           true,
	} {
		require.Equal(t, want, hasLossyJSONNumber(json.RawMessage(raw)), raw)
	}
}

// A model chooses how many digits a number has, so checking one takes time in
// proportion to its length.
func TestLossyJSONNumberCheckIsLinear(t *testing.T) {
	// Compare factor calls of size N against one call of size factor*N (same
	// total bytes). Linear work has ratio ~1 regardless of machine speed or
	// -race overhead; O(n^2) conversion or big.Rat GCD scales by ~factor (32x)
	// and O(n^1.585) scales by ~7.6x.
	const (
		small  = 16 << 10
		factor = 32
		large  = small * factor
	)
	smallFrac := json.RawMessage("1." + strings.Repeat("7", small))
	smallZero := json.RawMessage("0." + strings.Repeat("0", small) + "1")
	largeFrac := json.RawMessage("1." + strings.Repeat("7", large))
	largeZero := json.RawMessage("0." + strings.Repeat("0", large) + "1")

	measure := func(reps int, a, b json.RawMessage) time.Duration {
		start := time.Now()
		for range reps {
			require.True(t, hasLossyJSONNumber(a))
			require.True(t, hasLossyJSONNumber(b))
		}
		return time.Since(start)
	}
	measure(1, smallFrac, smallZero)
	var minSmall, minLarge time.Duration
	for i := range 3 {
		s := measure(factor, smallFrac, smallZero)
		l := measure(1, largeFrac, largeZero)
		if i == 0 || s < minSmall {
			minSmall = s
		}
		if i == 0 || l < minLarge {
			minLarge = l
		}
	}
	require.Less(t, minLarge, 4*minSmall,
		"%dx input should scale linearly (min %dx*%dB=%v, min 1x*%dB=%v)",
		factor, factor, small, minSmall, large, minLarge)
}

// C5: a model callback that fails after the provider was called still reports
// its usage, and the attempt's terminal result accounts it.
func TestServiceFailedModelCallbackUsageIsAccounted(t *testing.T) {
	client, digest := newToolAttemptServer(t, "usage.sock", `{"q":"x"}`)
	for name, body := range map[string]any{
		"usage inside the answer": map[string]any{
			"error":  map[string]any{"code": "model_error"},
			"answer": map[string]any{"Usage": map[string]any{"input_tokens": 7, "output_tokens": 3}},
		},
	} {
		id := createToolAttempt(t, client, digest, false)
		base := "http://unix/v1/attempts/" + id
		evResp, err := client.Get(base + "/events")
		require.NoError(t, err)
		scan := bufio.NewScanner(evResp.Body)
		var terminal StreamEvent
		for scan.Scan() {
			var ev StreamEvent
			require.NoError(t, json.Unmarshal(scan.Bytes(), &ev))
			if ev.Type == "model_callback" {
				code, _ := postStatus(t, client, base+"/callbacks/"+ev.CallbackID+"/claim", nil)
				require.Equal(t, http.StatusOK, code, name)
				code, _ = postStatus(t, client, base+"/callbacks/"+ev.CallbackID, body)
				require.Equal(t, http.StatusOK, code, name)
			}
			if ev.Type == "completed" || ev.Type == "failed" {
				terminal = ev
			}
		}
		_ = evResp.Body.Close()
		require.Equal(t, "failed", terminal.Type, name)
		require.NotNil(t, terminal.AttemptResult, name)
		require.NotNil(t, terminal.AttemptResult.Usage.Input, name)
		require.Equal(t, 7, *terminal.AttemptResult.Usage.Input, name)
		require.Equal(t, 3, *terminal.AttemptResult.Usage.Output, name)
	}
}
