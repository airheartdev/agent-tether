package agenttether

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ProtocolVersion is checked for equality before the CLI can start.
const ProtocolVersion = 1

type Start struct {
	Kind        string `json:"kind"`
	Protocol    int    `json:"protocol"`
	Profile     string `json:"profile"`
	Policy      string `json:"policy"`
	Runtime     string `json:"runtime"`
	Memory      int64  `json:"memory"`
	Input       Input  `json:"input"`
	LeaseMillis int64  `json:"lease_ms"`
}

type ExitEvidence struct {
	Code   *int    `json:"code,omitempty"`
	Signal *int    `json:"signal,omitempty"`
	Sent   *bool   `json:"sent"`
	Before *uint64 `json:"before,omitempty"`
	After  *uint64 `json:"after,omitempty"`
}

func (e ExitEvidence) Reason() (string, error) {
	if e.Sent == nil || (e.Code == nil) == (e.Signal == nil) || (e.Before == nil) != (e.After == nil) {
		return "", ErrFrame
	}
	if e.Code != nil && (*e.Code < 0 || *e.Code > 255 || *e.Sent) {
		return "", ErrFrame
	}
	if e.Signal != nil && (*e.Signal < 1 || *e.Signal > 64) {
		return "", ErrFrame
	}
	if e.After != nil && *e.After < *e.Before {
		return "", ErrFrame
	}
	if e.Signal != nil && *e.Signal == 9 && !*e.Sent && e.After != nil && *e.After > *e.Before {
		return "oom", nil
	}
	return "cli_exit", nil
}

type Event struct {
	Kind     string          `json:"kind"`
	ID       int             `json:"id,omitempty"`
	Name     string          `json:"name,omitempty"`
	Body     json.RawMessage `json:"body,omitempty"`
	Route    string          `json:"route,omitempty"`
	Query    string          `json:"query,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	Category string          `json:"category,omitempty"`
	Evidence *ExitEvidence   `json:"evidence,omitempty"`
	Late     *uint64         `json:"late,omitempty"`
	Count    uint64          `json:"count,omitempty"`
}

type Response struct {
	Kind     string          `json:"kind"`
	ID       int             `json:"id"`
	Body     json.RawMessage `json:"body,omitempty"`
	Final    bool            `json:"final,omitempty"`
	Stop     bool            `json:"stop,omitempty"`
	Category string          `json:"category,omitempty"`
}

func exactKeys(raw []byte, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if v, ok := fields[name]; !ok || bytes.Equal(v, []byte("null")) {
			return false
		}
	}
	return true
}

func validListenerCategory(v string) bool {
	switch v {
	case "method", "route", "query", "host", "credential", "encoding", "upgrade", "size", "body", "auxiliary":
		return true
	}
	return false
}

func (m Event) validEnvelope(raw []byte) bool {
	object := len(m.Body) > 0 && m.Body[0] == '{'
	switch m.Kind {
	case "ack":
		return m.ID > 0 && len(raw) <= 64 && exactKeys(raw, "kind", "id")
	case "egress":
		return m.Count > 0 && len(raw) <= 64 && exactKeys(raw, "kind", "count")
	case "infer":
		return m.ID > 0 && object && m.Route != "" && m.Query != "" && exactKeys(raw, "kind", "id", "route", "query", "body")
	case "tool":
		return m.ID > 0 && object && m.Name != "" && exactKeys(raw, "kind", "id", "name", "body")
	case "stopped":
		return exactKeys(raw, "kind")
	case "failure", "exited":
		if m.Kind == "exited" || m.Reason == "oom" || m.Reason == "cli_exit" {
			if m.Evidence == nil {
				return false
			}
			reason, err := m.Evidence.Reason()
			if err != nil || reason != m.Reason {
				return false
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				return false
			}
			names := []string{"sent"}
			if m.Evidence.Code != nil {
				names = append(names, "code")
			} else {
				names = append(names, "signal")
			}
			if m.Evidence.Before != nil {
				names = append(names, "before", "after")
			}
			if !exactKeys(fields["evidence"], names...) {
				return false
			}
			if m.Kind == "exited" {
				return m.Late != nil && exactKeys(raw, "kind", "reason", "evidence", "late")
			}
			return exactKeys(raw, "kind", "reason", "evidence")
		}
		switch m.Reason {
		case "listener":
			return validListenerCategory(m.Category) && exactKeys(raw, "kind", "reason", "category")
		case "start", "sandbox", "protocol", "concurrency", "refused":
			return exactKeys(raw, "kind", "reason")
		}
	}
	return false
}

func DecodeResponse(raw []byte) (Response, error) {
	var m Response
	if err := StrictDecode(raw, &m); err != nil {
		return Response{}, fmt.Errorf("decode response: %w: %w", ErrFrame, err)
	}
	if m.ID < 1 {
		return Response{}, ErrFrame
	}
	switch m.Kind {
	case "heartbeat":
		if len(raw) <= 64 && exactKeys(raw, "kind", "id") {
			return m, nil
		}
	case "reply":
		if m.Stop && exactKeys(raw, "kind", "id", "stop") {
			return m, nil
		}
		if m.Final && exactKeys(raw, "kind", "id", "body", "final") {
			return m, nil
		}
		if exactKeys(raw, "kind", "id", "body") {
			return m, nil
		}
	case "refuse":
		if exactKeys(raw, "kind", "id", "category") {
			switch m.Category {
			case "request", "response", "tool", "output", "provider", "limit", "compaction", "auxiliary", "size":
				return m, nil
			}
		}
	}
	return Response{}, ErrFrame
}

func refusalCategory(err error) string {
	for _, pair := range []struct {
		err  error
		name string
	}{{ErrCompaction, "compaction"}, {ErrAuxiliary, "auxiliary"}, {ErrLimit, "limit"}, {ErrProvider, "provider"}, {ErrOutput, "output"}, {ErrTool, "tool"}, {ErrResponse, "response"}, {ErrSize, "size"}} {
		if errors.Is(err, pair.err) {
			return pair.name
		}
	}
	return "request"
}
