package agenttether

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// InferenceRoute is one path and exact query string the loopback inference
// listener accepts.
type InferenceRoute struct {
	Path  string
	Query string
}

// InspectInferenceRequest is the single check the loopback inference listener
// applies to a CLI request, in the box runner and in insecure-dev alike. It
// accepts only a POST to addr on one of routes that carries exactly one
// credential header, credHeader with credValue, and a JSON body within
// maxFrame. It returns the infer event to forward, or the fault that names the
// first rule the request broke.
func InspectInferenceRequest(r *http.Request, addr string, routes []InferenceRoute, credHeader, credValue string, maxFrame int) (Event, string) {
	if r.Method != http.MethodPost {
		return Event{}, "method"
	}
	if r.Host != addr || r.URL.IsAbs() {
		return Event{}, "host"
	}
	route := r.URL.EscapedPath()
	var expectedQuery string
	known := false
	for _, candidate := range routes {
		if candidate.Path == route {
			expectedQuery, known = candidate.Query, true
			break
		}
	}
	if !known {
		return Event{}, "auxiliary"
	}
	if r.URL.RawQuery != expectedQuery || r.URL.ForceQuery {
		return Event{}, "query"
	}
	if len(r.Header.Values("Upgrade")) != 0 || strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Connection"), ",")), "upgrade") {
		return Event{}, "upgrade"
	}
	if !validCredential(credHeader, credValue) {
		return Event{}, "credential"
	}
	matched := 0
	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Api-Key"} {
		values := r.Header.Values(name)
		if name == credHeader {
			if len(values) != 1 || values[0] != credValue {
				return Event{}, "credential"
			}
			matched++
		} else if len(values) > 0 {
			return Event{}, "credential"
		}
	}
	if matched != 1 {
		return Event{}, "credential"
	}
	if v := r.Header.Values("Content-Encoding"); len(v) > 1 || len(v) == 1 && !strings.EqualFold(v[0], "identity") {
		return Event{}, "encoding"
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(maxFrame)+1))
	if err != nil {
		return Event{}, "body"
	}
	if len(data) > maxFrame {
		return Event{}, "size"
	}
	if !json.Valid(data) {
		return Event{}, "body"
	}
	query := "none"
	if expectedQuery != "" {
		query = "beta"
	}
	return Event{Kind: "infer", Route: route, Query: query, Body: data}, ""
}

// ToolRPCAnswer is the loop's answer to one relayed tools/call request.
type ToolRPCAnswer struct {
	// Body is the tool result text.
	Body string
	// Refused answers with a JSON-RPC error instead of a result. RefusalMessage
	// replaces the default refusal text when set.
	Refused        bool
	RefusalMessage string
	// IsError marks a result the host tool reported as failed.
	IsError bool
	// Delivered, when set, receives the outcome of writing the answer.
	Delivered chan<- error
}

// ServeToolRPC is the single MCP tool server behind the loopback relay, in the
// box runner and in insecure-dev alike. It strictly decodes one
// newline-terminated JSON-RPC request from reader, answers initialize and
// tools/list itself, hands a tools/call to call as a tool event (with fault
// set when the call is malformed) and writes the reply to conn. call reports
// false when the wait was abandoned, and then nothing is written.
func ServeToolRPC(conn net.Conn, reader *bufio.Reader, tools []Definition, maxFrame int, call func(event Event, fault string) (ToolRPCAnswer, bool)) {
	raw, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	// The newline ends the frame and is not part of it, so a request of
	// exactly maxFrame bytes is within the limit.
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if StrictDecodeWithLimit(raw, &rpc, maxFrame) != nil || rpc.JSONRPC != "2.0" || len(rpc.ID) == 0 || len(rpc.ID) > 128 || string(rpc.ID) == "null" {
		return
	}
	out := map[string]any{"jsonrpc": "2.0", "id": rpc.ID}
	var delivery chan<- error
	switch rpc.Method {
	case "initialize":
		out["result"] = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": struct{}{}}, "serverInfo": map[string]string{"name": "tools", "version": "1.0.0"}}
	case "tools/list":
		definitions := make([]map[string]any, 0, len(tools))
		for _, d := range tools {
			definitions = append(definitions, map[string]any{"name": d.Name, "description": d.Description, "inputSchema": d.Schema})
		}
		out["result"] = map[string]any{"tools": definitions}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      json.RawMessage `json:"_meta"`
		}
		fault := ""
		if StrictDecodeWithLimit(rpc.Params, &params, maxFrame) != nil || params.Name == "" {
			fault = "body"
		} else if params.Arguments == nil {
			params.Arguments = json.RawMessage("{}")
		} else if params.Arguments[0] != '{' {
			fault = "body"
		}
		answer, ok := call(Event{Kind: "tool", Name: params.Name, Body: params.Arguments}, fault)
		if !ok {
			return
		}
		delivery = answer.Delivered
		if answer.Refused {
			msg := "Request refused."
			if answer.RefusalMessage != "" {
				msg = answer.RefusalMessage
			}
			out["error"] = map[string]any{"code": -32000, "message": msg}
		} else {
			res := map[string]any{"content": []map[string]string{{"type": "text", "text": answer.Body}}}
			if answer.IsError {
				res["isError"] = true
			}
			out["result"] = res
		}
	default:
		out["error"] = map[string]any{"code": -32601, "message": "Unknown method."}
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		if delivery != nil {
			delivery <- err
		}
		return
	}
	payload, err := json.Marshal(out)
	if err == nil && len(payload) > maxFrame {
		err = ErrSize
	}
	if err == nil {
		_, err = conn.Write(payload)
	}
	if delivery != nil {
		delivery <- err
	}
}
