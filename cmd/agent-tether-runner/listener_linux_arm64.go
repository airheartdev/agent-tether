package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	tether "github.com/airheartdev/agent-tether"
)

func inspect(r *http.Request, addr string, p tether.Policy) (tether.Event, string) {
	if r.Method != "POST" {
		return tether.Event{}, "method"
	}
	if r.Host != addr || r.URL.IsAbs() {
		return tether.Event{}, "host"
	}
	if r.URL.EscapedPath() != p.Path {
		return tether.Event{}, "auxiliary"
	}
	if r.URL.RawQuery != p.Query || r.URL.ForceQuery {
		return tether.Event{}, "query"
	}
	if len(r.Header.Values("Upgrade")) != 0 || strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Connection"), ",")), "upgrade") {
		return tether.Event{}, "upgrade"
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Api-Key"} {
		values := r.Header.Values(name)
		if name == p.Credential {
			if len(values) != 1 || values[0] != p.Value {
				return tether.Event{}, "credential"
			}
		} else if len(values) > 0 {
			return tether.Event{}, "credential"
		}
	}
	if v := r.Header.Values("Content-Encoding"); len(v) > 1 || len(v) == 1 && !strings.EqualFold(v[0], "identity") {
		return tether.Event{}, "encoding"
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, tether.MaxFrame+1))
	if err != nil {
		return tether.Event{}, "body"
	}
	if len(data) > tether.MaxFrame {
		return tether.Event{}, "size"
	}
	if !json.Valid(data) {
		return tether.Event{}, "body"
	}
	query := "none"
	if p.Query != "" {
		query = "beta"
	}
	return tether.Event{Kind: "infer", Route: p.Path, Query: query, Body: data}, ""
}

func listener(addr string, p tether.Policy, requests chan<- request) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		event, fault := inspect(r, addr, p)
		req := request{event: event, fault: fault, reply: make(chan response, 1)}
		requests <- req
		result := <-req.reply
		if result.denied {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.Header().Set("Content-Type", "text/event-stream")
		}
		_, err := io.WriteString(w, result.body)
		if err == nil {
			err = http.NewResponseController(w).Flush()
		}
		if result.delivered != nil {
			result.delivered <- err
		}
	}
}
