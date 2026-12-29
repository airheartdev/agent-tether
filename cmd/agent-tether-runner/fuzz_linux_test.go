package main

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
	"runtime"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

const (
	runnerFuzzAllocPerByte = 512
	runnerFuzzAllocBase    = 16 << 20
)

func requireRunnerBoundedAlloc(t *testing.T, inputBytes int, what string, fn func()) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	limit := uint64(runnerFuzzAllocPerByte)*uint64(inputBytes) + runnerFuzzAllocBase
	if got := after.TotalAlloc - before.TotalAlloc; got > limit {
		t.Fatalf("%s allocated %d bytes for %d input bytes (limit %d)", what, got, inputBytes, limit)
	}
}

type runnerMemConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *runnerMemConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *runnerMemConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *runnerMemConn) Close() error                     { return nil }
func (c *runnerMemConn) LocalAddr() net.Addr              { return runnerMemAddr("local") }
func (c *runnerMemConn) RemoteAddr() net.Addr             { return runnerMemAddr("remote") }
func (c *runnerMemConn) SetDeadline(time.Time) error      { return nil }
func (c *runnerMemConn) SetReadDeadline(time.Time) error  { return nil }
func (c *runnerMemConn) SetWriteDeadline(time.Time) error { return nil }

type runnerMemAddr string

func (a runnerMemAddr) Network() string { return "mem" }
func (a runnerMemAddr) String() string  { return string(a) }

type runnerFailingReader struct {
	data []byte
	err  error
}

func (f *runnerFailingReader) Read(p []byte) (int, error) {
	if len(f.data) > 0 {
		n := copy(p, f.data)
		f.data = f.data[n:]
		return n, nil
	}
	return 0, f.err
}

func freshRunnerHTTPBody(body []byte, bodyErr error) io.ReadCloser {
	if bodyErr != nil {
		return io.NopCloser(&runnerFailingReader{data: bytes.Clone(body), err: bodyErr})
	}
	return io.NopCloser(bytes.NewReader(body))
}

func validRunnerListenerCategory(v string) bool {
	switch v {
	case "method", "route", "query", "host", "credential", "encoding", "upgrade", "size", "body", "auxiliary":
		return true
	}
	return false
}

func expectedRunnerHTTPFault(r *http.Request, addr string, p tether.Policy, body []byte, bodyErr error) string {
	if r.Method != "POST" {
		return "method"
	}
	if r.Host != addr || r.URL.IsAbs() {
		return "host"
	}
	if r.URL.EscapedPath() != p.Path {
		return "auxiliary"
	}
	if r.URL.RawQuery != p.Query || r.URL.ForceQuery {
		return "query"
	}
	if len(r.Header.Values("Upgrade")) != 0 || strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Connection"), ",")), "upgrade") {
		return "upgrade"
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Api-Key"} {
		values := r.Header.Values(name)
		if name == p.Credential {
			if len(values) != 1 || values[0] != p.Value {
				return "credential"
			}
		} else if len(values) > 0 {
			return "credential"
		}
	}
	if v := r.Header.Values("Content-Encoding"); len(v) > 1 || len(v) == 1 && !strings.EqualFold(v[0], "identity") {
		return "encoding"
	}
	if bodyErr != nil {
		return "body"
	}
	if len(body) > tether.MaxFrame {
		return "size"
	}
	if !json.Valid(body) {
		return "body"
	}
	return ""
}

func checkRunnerListenerInspect(t *testing.T, policies []tether.Policy, rawHTTP []byte, profileIdx uint8, denied bool) {
	t.Helper()
	const addr = "127.0.0.1:18080"
	if len(rawHTTP) > 2*tether.MaxFrame {
		rawHTTP = rawHTTP[:2*tether.MaxFrame]
	}
	p := policies[int(profileIdx)%len(policies)]
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawHTTP)))
	if err != nil {
		return
	}
	body, bodyErr := io.ReadAll(io.LimitReader(req.Body, tether.MaxFrame+1))
	_ = req.Body.Close()

	req.Body = freshRunnerHTTPBody(body, bodyErr)
	var ev tether.Event
	var fault string
	requireRunnerBoundedAlloc(t, len(rawHTTP), "inspect", func() {
		ev, fault = inspect(req, addr, p, tether.DefaultMaxFrame, false)
	})

	wantFault := expectedRunnerHTTPFault(req, addr, p, body, bodyErr)
	if fault != wantFault {
		t.Fatalf("inspect fault=%q want %q", fault, wantFault)
	}
	wantQueryKind := "none"
	if p.Query != "" {
		wantQueryKind = "beta"
	}
	if fault != "" {
		if !validRunnerListenerCategory(fault) {
			t.Fatalf("fault %q outside closed listener categories", fault)
		}
		if ev.Kind != "" || ev.Route != "" || ev.Query != "" || ev.Body != nil {
			t.Fatalf("rejected HTTP request produced non-empty event: %+v", ev)
		}
	} else {
		if ev.Kind != "infer" || ev.Route != p.Path || ev.Query != wantQueryKind || !bytes.Equal(ev.Body, body) {
			t.Fatalf("accepted HTTP event mismatch: got %+v", ev)
		}
		if len(ev.Body) > tether.MaxFrame || !json.Valid(ev.Body) {
			t.Fatalf("accepted HTTP event body invalid or oversized (%d bytes)", len(ev.Body))
		}
	}

	// Verify listener handler forwarding and HTTP status/content-type invariants.
	req.Body = freshRunnerHTTPBody(body, bodyErr)
	requests := make(chan request, 1)
	handler := listener(context.Background(), addr, p, tether.DefaultMaxFrame, false, tether.BoxInferenceLimit{}, requests)
	rec := httptest.NewRecorder()
	replyDenied := fault != "" || denied
	replyBody := "data: ok\n\n"
	if replyDenied {
		replyBody = refusal
	}
	delivered := make(chan error, 1)
	var gotReq request
	gotCount := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		gotReq = <-requests
		gotCount++
		gotReq.Reply <- response{Body: replyBody, Denied: replyDenied, Delivered: delivered}
	}()
	handler.ServeHTTP(rec, req)
	<-done
	if gotCount != 1 {
		t.Fatalf("listener forwarded %d requests, want 1", gotCount)
	}
	if gotReq.Fault != fault || gotReq.Event.Kind != ev.Kind || gotReq.Event.Route != ev.Route || gotReq.Event.Query != ev.Query || !bytes.Equal(gotReq.Event.Body, ev.Body) {
		t.Fatalf("listener forwarded mismatched request: got (%+v, %q) want (%+v, %q)", gotReq.Event, gotReq.Fault, ev, fault)
	}
	if derr := <-delivered; derr != nil {
		t.Fatalf("listener delivery error: %v", derr)
	}
	if replyDenied {
		if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != "application/json" || rec.Body.String() != replyBody {
			t.Fatalf("denied response mismatch: code=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	} else {
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" || rec.Body.String() != replyBody {
			t.Fatalf("accepted response mismatch: code=%d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	}
}

func loadRunnerFuzzPolicies(tb testing.TB) []tether.Policy {
	tb.Helper()
	claude, _, err := tether.LoadPolicy("claude")
	if err != nil {
		tb.Fatalf("load claude policy: %v", err)
	}
	codex, _, err := tether.LoadPolicy("codex")
	if err != nil {
		tb.Fatalf("load codex policy: %v", err)
	}
	return []tether.Policy{claude, codex}
}

// B5 / G1: the in-box loopback HTTP listener enforces method, host, exact
// path, query, upgrade, single placeholder credential, content-encoding, size,
// and JSON body checks before forwarding an infer frame.
func FuzzListenerInspect(f *testing.F) {
	policies := loadRunnerFuzzPolicies(f)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Length: 15\r\n\r\n{\"stream\":true}"), uint8(0), false)
	f.Add([]byte("POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nAuthorization: Bearer placeholder\r\nContent-Length: 2\r\n\r\n{}"), uint8(1), false)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("GET /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\n\r\n"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: evil.example\r\nX-Api-Key: placeholder\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST http://127.0.0.1:18080/v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages%2fextra?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/responses? HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nAuthorization: Bearer placeholder\r\nContent-Length: 2\r\n\r\n{}"), uint8(1), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nConnection: keep-alive, Upgrade\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nAuthorization: Bearer real-secret\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nX-Api-Key: placeholder\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Length: 3\r\n\r\n{no"), uint8(0), true)

	f.Fuzz(func(t *testing.T, rawHTTP []byte, profileIdx uint8, denied bool) {
		checkRunnerListenerInspect(t, policies, rawHTTP, profileIdx, denied)
	})
}

func checkRunnerRelayHandleTool(t *testing.T, tools []tether.Definition, wire []byte, replyBody string, denied bool) {
	t.Helper()
	if len(wire) > 2*tether.MaxFrame {
		wire = wire[:2*tether.MaxFrame]
	}
	if len(replyBody) > tether.MaxFrame+64 {
		replyBody = replyBody[:tether.MaxFrame+64]
	}
	conn := &runnerMemConn{r: bytes.NewReader(wire)}
	reqs := make(chan request, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var forwarded []request
	delivered := make(chan error, 1)
	responderDone := make(chan struct{})
	go func() {
		defer close(responderDone)
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-reqs:
				forwarded = append(forwarded, r)
				r.Reply <- response{Body: replyBody, Denied: denied, Delivered: delivered}
			}
		}
	}()

	requireRunnerBoundedAlloc(t, len(wire)+len(replyBody), "serveToolRPC", func() {
		tether.ServeBoxToolRPC(ctx, conn, bufio.NewReaderSize(conn, tether.DefaultMaxFrame+1), tools, tether.DefaultMaxFrame, reqs)
	})
	cancel()
	<-responderDone

	line, rerr := bufio.NewReaderSize(bytes.NewReader(wire), tether.MaxFrame+1).ReadSlice('\n')
	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	validRPC := rerr == nil && tether.StrictDecode(line, &rpc) == nil && rpc.JSONRPC == "2.0" && len(rpc.ID) > 0 && len(rpc.ID) <= 128 && string(rpc.ID) != "null"
	if !validRPC {
		if len(forwarded) != 0 {
			t.Fatalf("invalid MCP line forwarded %d requests", len(forwarded))
		}
		if conn.w.Len() != 0 {
			t.Fatalf("invalid MCP line wrote %d bytes: %q", conn.w.Len(), conn.w.Bytes())
		}
		return
	}

	if rpc.Method != "tools/call" {
		if len(forwarded) != 0 {
			t.Fatalf("non-call method %q forwarded %d requests", rpc.Method, len(forwarded))
		}
		if conn.w.Len() == 0 || conn.w.Len() > tether.MaxFrame {
			t.Fatalf("method %q wrote %d bytes", rpc.Method, conn.w.Len())
		}
		var resp map[string]json.RawMessage
		if tether.StrictDecode(conn.w.Bytes(), &resp) != nil {
			t.Fatalf("method %q wrote invalid strict JSON: %q", rpc.Method, conn.w.Bytes())
		}
		if !tether.Equivalent(resp["jsonrpc"], json.RawMessage(`"2.0"`)) || !tether.Equivalent(resp["id"], rpc.ID) {
			t.Fatalf("method %q response header mismatch: %q", rpc.Method, conn.w.Bytes())
		}
		switch rpc.Method {
		case "initialize", "tools/list":
			if resp["result"] == nil || resp["error"] != nil {
				t.Fatalf("method %q did not return result: %q", rpc.Method, conn.w.Bytes())
			}
		default:
			var rpcErr struct {
				Code int `json:"code"`
			}
			if resp["error"] == nil || json.Unmarshal(resp["error"], &rpcErr) != nil || rpcErr.Code != -32601 {
				t.Fatalf("unknown method %q did not return -32601: %q", rpc.Method, conn.w.Bytes())
			}
		}
		return
	}

	if len(forwarded) != 1 {
		t.Fatalf("tools/call forwarded %d requests, want 1", len(forwarded))
	}
	got := forwarded[0]
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Meta      json.RawMessage `json:"_meta"`
	}
	wantFault := ""
	wantArgs := json.RawMessage("{}")
	if tether.StrictDecode(rpc.Params, &params) != nil || params.Name == "" {
		wantFault = "body"
	} else if params.Arguments != nil {
		if params.Arguments[0] != '{' {
			wantFault = "body"
		} else {
			wantArgs = params.Arguments
		}
	}
	if got.Fault != wantFault {
		t.Fatalf("tools/call fault=%q want %q (params=%q)", got.Fault, wantFault, rpc.Params)
	}
	if wantFault == "" {
		if got.Event.Kind != "tool" || got.Event.Name != params.Name || len(got.Event.Body) == 0 || got.Event.Body[0] != '{' || !tether.Equivalent(got.Event.Body, wantArgs) {
			t.Fatalf("tools/call event mismatch: got %+v want name=%q args=%s", got.Event, params.Name, wantArgs)
		}
	}

	expectedOut := map[string]any{"jsonrpc": "2.0", "id": rpc.ID}
	if denied {
		expectedOut["error"] = map[string]any{"code": -32000, "message": "Request refused."}
	} else {
		expectedOut["result"] = map[string]any{"content": []map[string]string{{"type": "text", "text": replyBody}}}
	}
	expectedPayload, err := json.Marshal(expectedOut)
	if err != nil {
		t.Fatalf("marshal expected MCP response: %v", err)
	}
	derr := <-delivered
	if len(expectedPayload) > tether.MaxFrame {
		if !errors.Is(derr, tether.ErrSize) {
			t.Fatalf("oversized tools/call response (%d bytes) delivered %v, want ErrSize", len(expectedPayload), derr)
		}
		if conn.w.Len() != 0 {
			t.Fatalf("oversized tools/call response wrote %d bytes", conn.w.Len())
		}
	} else {
		if derr != nil {
			t.Fatalf("tools/call delivery error: %v", derr)
		}
		if conn.w.Len() > tether.MaxFrame || !bytes.Equal(conn.w.Bytes(), expectedPayload) {
			t.Fatalf("tools/call response mismatch:\ngot:  %q\nwant: %q", conn.w.Bytes(), expectedPayload)
		}
	}
}

// B5 / G3: the in-box MCP relay handler (after token authentication) strictly decodes single-line
// JSON-RPC 2.0 requests, silently drops malformed/notification/oversized
// frames without forwarding, serves initialize/tools/list/unknown methods
// locally, forwards only tools/call requests with validated object arguments
// or a "body" fault, and refuses to write responses exceeding MaxFrame.
func FuzzRelayHandleTool(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"), "ok", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":"req-2","method":"tools/list"}`+"\n"), "ok", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"a"}}}`+"\n"), "found", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"a"},"_meta":{"progressToken":1}}}`+"\n"), "denied", true)
	f.Add([]byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lookup"}}`+"\n"), "default-empty-args", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"lookup","arguments":[1,2]}}`+"\n"), "", true)
	f.Add([]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"","arguments":{}}}`+"\n"), "", true)
	f.Add([]byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lookup","extra":1}}`+"\n"), "", true)
	f.Add([]byte(`{"jsonrpc":"2.0","id":9,"method":"resources/list"}`+"\n"), "", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"lookup"}}`+"\n"), "", false)
	f.Add([]byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"lookup"}}`+"\n"), "", false)
	f.Add([]byte(`{"jsonrpc":"1.0","id":1,"method":"initialize"}`+"\n"), "", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"id":2,"method":"initialize"}`+"\n"), "", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), "", false)
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`+"\n"), strings.Repeat("<", tether.MaxFrame/4), false)

	tools := []tether.Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)}}

	f.Fuzz(func(t *testing.T, wire []byte, replyBody string, denied bool) {
		checkRunnerRelayHandleTool(t, tools, wire, replyBody, denied)
	})
}

func TestRunnerHTTPAndMCPTrustBoundaries(t *testing.T) {
	policies := loadRunnerFuzzPolicies(t)
	oversizedBody := `"` + strings.Repeat("a", tether.MaxFrame-1) + `"`
	rawOversized := "POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Length: " +
		strings.TrimSpace(string(mustMarshalInt(len(oversizedBody)))) + "\r\n\r\n" + oversizedBody
	checkRunnerListenerInspect(t, policies, []byte(rawOversized), 0, true)

	tools := []tether.Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object"}`)}}
	checkRunnerRelayHandleTool(t, tools, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`+"\n"), strings.Repeat("<", tether.MaxFrame/4), false)
}

func mustMarshalInt(n int) []byte {
	b, _ := json.Marshal(n)
	return b
}
