package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

const socket = "/tmp/tools.sock"

func relay() int {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 8192), tether.MaxFrame+1)
	for scanner.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(scanner.Bytes(), &req) != nil {
			return 125
		}
		if req.ID == nil || string(req.ID) == "null" {
			continue
		}
		conn, err := net.DialTimeout("unix", socket, time.Second)
		if err != nil {
			return 125
		}
		if _, err = conn.Write(append(scanner.Bytes(), '\n')); err != nil {
			conn.Close()
			return 125
		}
		raw, err := io.ReadAll(io.LimitReader(conn, tether.MaxFrame+1))
		conn.Close()
		if err != nil || len(raw) > tether.MaxFrame || !json.Valid(raw) {
			return 125
		}
		if _, err = os.Stdout.Write(append(raw, '\n')); err != nil {
			return 125
		}
	}
	if scanner.Err() != nil {
		return 125
	}
	return 0
}

type request struct {
	event tether.Event
	fault string
	reply chan response
}
type response struct {
	body      string
	denied    bool
	delivered chan error
}

func serveTools(listener net.Listener, tools []tether.Definition, requests chan<- request) {
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); handleTool(conn, tools, requests) }()
		default:
			conn.Close()
		}
	}
}

func handleTool(conn net.Conn, tools []tether.Definition, requests chan<- request) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(conn, tether.MaxFrame+1)
	raw, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if tether.StrictDecode(raw, &rpc) != nil || rpc.JSONRPC != "2.0" || len(rpc.ID) == 0 || len(rpc.ID) > 128 || string(rpc.ID) == "null" {
		return
	}
	out := map[string]any{"jsonrpc": "2.0", "id": rpc.ID}
	var delivery chan error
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
		r := request{reply: make(chan response, 1)}
		if tether.StrictDecode(rpc.Params, &params) != nil || params.Name == "" {
			r.fault = "body"
		} else if params.Arguments == nil {
			params.Arguments = json.RawMessage("{}")
		} else if params.Arguments[0] != '{' {
			r.fault = "body"
		}
		r.event = tether.Event{Kind: "tool", Name: params.Name, Body: params.Arguments}
		requests <- r
		answer := <-r.reply
		delivery = answer.delivered
		if answer.denied {
			out["error"] = map[string]any{"code": -32000, "message": "Request refused."}
		} else {
			out["result"] = map[string]any{"content": []map[string]string{{"type": "text", "text": answer.body}}}
		}
	default:
		out["error"] = map[string]any{"code": -32601, "message": "Unknown method."}
	}
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	payload, err := json.Marshal(out)
	if err == nil && len(payload) > tether.MaxFrame {
		err = tether.ErrSize
	}
	if err == nil {
		_, err = conn.Write(payload)
	}
	if delivery != nil {
		delivery <- err
	}
}
