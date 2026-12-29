package agenttether

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ProtocolVersion is checked for equality before the CLI can start.
const ProtocolVersion = 1

// MaxPublicErrorMessage is the hard byte bound for any public request_error
// message forwarded across the host-to-sandbox wire boundary.
const MaxPublicErrorMessage = 256

type SessionStart struct {
	Mode                 string        `json:"mode"`
	AllowedModels        []string      `json:"allowed_models"`
	MaxConcurrency       int           `json:"max_concurrency"`
	MaxModelCalls        int           `json:"max_model_calls"`
	RequestTimeoutMillis int64         `json:"request_timeout_ms,omitempty"`
	NativeFeatures       bool          `json:"native_features,omitempty"`
	Instructions         string        `json:"instructions"`
	Parts                []string      `json:"parts,omitempty"`
	Seed                 []SeedMessage `json:"seed,omitempty"`
	Model                string        `json:"model"`
	MaxTokens            int           `json:"max_tokens"`
	Tools                []Definition  `json:"tools,omitempty"`
}

type Start struct {
	Kind           string `json:"kind"`
	Protocol       int    `json:"protocol"`
	Profile        string `json:"profile"`
	Policy         string `json:"policy"`
	Runtime        string `json:"runtime"`
	Memory         int64  `json:"memory"`
	Input          Input  `json:"input"`
	LeaseMillis    int64  `json:"lease_ms"`
	DeadlineMillis int64  `json:"deadline_ms,omitempty"`
	MaxFrame       int    `json:"max_frame,omitempty"`
	MaxPIDs        int    `json:"max_pids,omitempty"`
	TmpfsBytes     int64  `json:"tmpfs_bytes,omitempty"`
	// LocalTools names the sandbox-local code tools this attempt runs in the
	// box. It is absent unless the attempt runs in code mode; the runner
	// prepares for exactly these and runs no other tool locally.
	LocalTools      []string      `json:"local_tools,omitempty"`
	MaxModelCalls   int           `json:"max_model_calls,omitempty"`
	MaxOutputTokens int           `json:"max_output_tokens,omitempty"`
	Session         *SessionStart `json:"session,omitempty"`
	ModelNeutral    bool          `json:"model_neutral,omitempty"`
	WireModel       string        `json:"wire_model,omitempty"`
}

// DecodeStart strictly decodes a protocol start frame (JSON-1) and performs
// presence-aware validation on optional deadline_ms: when present, deadline_ms
// must be a positive integer (rejecting explicit null, 0, negative values,
// non-integers, non-numbers, and duplicate keys).
func DecodeStart(raw []byte) (Start, bool, error) {
	return DecodeStartWithLimit(raw, MaxFrame)
}

// DecodeStartWithLimit is DecodeStart bounded by a negotiated maximum frame size.
func DecodeStartWithLimit(raw []byte, maxFrame int) (Start, bool, error) {
	start, _, hasDeadline, err := decodeStartWithFieldsLimit(raw, maxFrame)
	if err != nil {
		return Start{}, false, err
	}
	return start, hasDeadline, nil
}

func decodeStartWithFields(raw []byte) (Start, map[string]json.RawMessage, bool, error) {
	return decodeStartWithFieldsLimit(raw, MaxFrame)
}

func decodeStartWithFieldsLimit(raw []byte, maxFrame int) (Start, map[string]json.RawMessage, bool, error) {
	if len(raw) > maxFrame {
		return Start{}, nil, false, ErrSize
	}
	var fields map[string]json.RawMessage
	if err := StrictDecodeWithLimit(raw, &fields, maxFrame); err != nil {
		if errors.Is(err, ErrSize) {
			return Start{}, nil, false, err
		}
		return Start{}, nil, false, fmt.Errorf("decode start: %w: %w", ErrFrame, err)
	}
	if fields == nil {
		return Start{}, nil, false, ErrFrame
	}
	var start Start
	if err := StrictDecodeWithLimit(raw, &start, maxFrame); err != nil {
		if errors.Is(err, ErrSize) {
			return Start{}, nil, false, err
		}
		return Start{}, nil, false, fmt.Errorf("decode start: %w: %w", ErrFrame, err)
	}
	if start.Kind != "start" {
		return Start{}, nil, false, ErrFrame
	}
	if err := ValidateLocalTools(start.LocalTools); err != nil {
		return Start{}, nil, false, fmt.Errorf("decode start: %w: %w", ErrFrame, err)
	}
	rawDeadline, hasDeadline := fields["deadline_ms"]
	if hasDeadline {
		trimmed := bytes.TrimSpace(rawDeadline)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || start.DeadlineMillis <= 0 {
			return Start{}, nil, false, ErrFrame
		}
	}
	return start, fields, hasDeadline, nil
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

// TurnStatus classifies the idle reason reported in turn_idle: startup
// readiness (no turn ran) or the outcome of a completed CLI turn.
type TurnStatus string

const (
	TurnReady       TurnStatus = "ready"
	TurnCompleted   TurnStatus = "completed"
	TurnFailed      TurnStatus = "failed"
	TurnInterrupted TurnStatus = "interrupted"
)

func validTurnStatus(s string) bool {
	switch TurnStatus(s) {
	case TurnReady, TurnCompleted, TurnFailed, TurnInterrupted:
		return true
	}
	return false
}

type Event struct {
	Kind          string          `json:"kind"`
	ID            int             `json:"id,omitempty"`
	Seq           int             `json:"seq,omitempty"`
	Stream        string          `json:"stream,omitempty"`
	Encoding      string          `json:"encoding,omitempty"`
	Data          string          `json:"data,omitempty"`
	Name          string          `json:"name,omitempty"`
	Body          json.RawMessage `json:"body,omitempty"`
	Provenance    *ToolProvenance `json:"provenance,omitempty"`
	Route         string          `json:"route,omitempty"`
	Query         string          `json:"query,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	Category      string          `json:"category,omitempty"`
	Evidence      *ExitEvidence   `json:"evidence,omitempty"`
	Late          *uint64         `json:"late,omitempty"`
	Count         uint64          `json:"count,omitempty"`
	LastMessageID *int            `json:"last_message_id,omitempty"`
	Active        *int            `json:"active,omitempty"`
	Status        string          `json:"status,omitempty"`
}

type Response struct {
	Kind              string          `json:"kind"`
	ID                int             `json:"id,omitempty"`
	Body              json.RawMessage `json:"body,omitempty"`
	Final             bool            `json:"final,omitempty"`
	Stop              bool            `json:"stop,omitempty"`
	Local             bool            `json:"local,omitempty"`
	IsError           bool            `json:"is_error,omitempty"`
	Category          string          `json:"category,omitempty"`
	Parts             []string        `json:"parts,omitempty"`
	CleanTurnBoundary bool            `json:"clean_turn_boundary,omitempty"`
	Reason            string          `json:"reason,omitempty"`
	Status            int             `json:"status,omitempty"`
	Message           string          `json:"message,omitempty"`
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
		if m.Provenance != nil {
			if m.ID <= 0 || !object || m.Name == "" || m.Provenance.ModelCallID == "" || m.Provenance.ProgramID == "" {
				return false
			}
			if !exactKeys(raw, "kind", "id", "name", "body", "provenance") {
				return false
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				return false
			}
			return exactKeys(fields["provenance"], "model_call_id", "program_id")
		}
		return m.ID > 0 && object && m.Name != "" && exactKeys(raw, "kind", "id", "name", "body")
	case "local_audit":
		return m.ID > 0 && object && m.Name != "" && exactKeys(raw, "kind", "id", "name", "body")
	case "local_exit":
		return m.ID > 0 && exactKeys(raw, "kind", "id")
	case "local_output":
		if m.ID <= 0 || m.Seq <= 0 || (m.Stream != "stdout" && m.Stream != "stderr") || m.Data == "" {
			return false
		}
		if m.Encoding == "" {
			return exactKeys(raw, "kind", "id", "seq", "stream", "data")
		}
		if m.Encoding == OutputEncodingBase64 {
			return exactKeys(raw, "kind", "id", "seq", "stream", "encoding", "data")
		}
		return false
	case "stopped":
		return exactKeys(raw, "kind")
	case "turn_idle":
		if m.LastMessageID == nil || *m.LastMessageID < 0 || m.Active == nil || *m.Active != 0 {
			return false
		}
		if m.Status != "" {
			return validTurnStatus(m.Status) && exactKeys(raw, "kind", "last_message_id", "active", "status")
		}
		return exactKeys(raw, "kind", "last_message_id", "active")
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

func validFaultCategory(c string) bool {
	switch c {
	case "request", "response", "tool", "tools", "output", "provider", "limit", "compaction", "auxiliary", "size", "model", "tokens", "stateful", "server_tool", "media":
		return true
	}
	return false
}

// PublicFaultMessage returns a fixed, bounded, sandbox-safe public message for
// a closed fault category without exposing host-side error text.
func PublicFaultMessage(category string) string {
	switch category {
	case "model":
		return "model not allowed"
	case "tokens":
		return "invalid max tokens"
	case "stateful":
		return "stateful request parameters are not allowed"
	case "server_tool":
		return "server-side tools are not allowed"
	case "tools":
		return "invalid tool definition or choice"
	case "media":
		return "media inputs are not allowed"
	case "auxiliary":
		return "auxiliary route not allowed"
	case "request":
		return "invalid request"
	case "size":
		return "request exceeds size limit"
	case "limit":
		return "request limit exceeded"
	case "compaction":
		return "context compaction is not allowed"
	case "provider":
		return "provider request failed"
	case "tool":
		return "tool call refused"
	case "response":
		return "invalid model response"
	case "output":
		return "invalid tool output"
	default:
		return "request rejected"
	}
}

// ValidPublicErrorMessage reports whether msg is a non-empty, bounded,
// single-line printable UTF-8 message safe to carry in a request_error frame.
func ValidPublicErrorMessage(msg string) bool {
	if msg == "" || len(msg) > MaxPublicErrorMessage || !utf8.ValidString(msg) {
		return false
	}
	for _, r := range msg {
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// SanitizePublicErrorMessage returns msg when it is an explicitly public,
// bounded, single-line printable string, or falls back to PublicFaultMessage.
func SanitizePublicErrorMessage(msg, category string) string {
	msg = strings.TrimSpace(msg)
	if !ValidPublicErrorMessage(msg) {
		return PublicFaultMessage(category)
	}
	return msg
}

func validShutdownReason(r string) bool { return ShutdownReason(r).Valid() }

// Valid reports whether r is one of the reasons Session.Shutdown accepts.
func (r ShutdownReason) Valid() bool {
	switch r {
	case ShutdownIdle, ShutdownCompleted, ShutdownNoLongerNeeded, ShutdownForceDrain, ShutdownCapacity:
		return true
	}
	return false
}

func DecodeResponse(raw []byte) (Response, error) {
	return DecodeResponseWithLimit(raw, MaxFrame)
}

func DecodeResponseWithLimit(raw []byte, maxFrame int) (Response, error) {
	var m Response
	if err := StrictDecodeWithLimit(raw, &m, maxFrame); err != nil {
		return Response{}, fmt.Errorf("decode response: %w: %w", ErrFrame, err)
	}
	switch m.Kind {
	case "shutdown":
		if m.ID == 0 && validShutdownReason(m.Reason) && exactKeys(raw, "kind", "reason") {
			return m, nil
		}
		return Response{}, ErrFrame
	case "heartbeat":
		if m.ID >= 1 && len(raw) <= 64 && exactKeys(raw, "kind", "id") {
			return m, nil
		}
	case "reply":
		if m.ID < 1 {
			return Response{}, ErrFrame
		}
		if m.Stop && exactKeys(raw, "kind", "id", "stop") {
			return m, nil
		}
		// A local reply carries the code-mode execution spec object; every
		// other reply body is the encoded wire body, a non-null JSON string.
		if m.Local {
			if len(m.Body) > 0 && exactKeys(raw, "kind", "id", "local", "body") {
				return m, nil
			}
			return Response{}, ErrFrame
		}
		var body *string
		if json.Unmarshal(m.Body, &body) != nil || body == nil {
			return Response{}, ErrFrame
		}
		if m.Final && exactKeys(raw, "kind", "id", "body", "final") {
			return m, nil
		}
		if m.IsError && exactKeys(raw, "kind", "id", "body", "is_error") {
			return m, nil
		}
		if exactKeys(raw, "kind", "id", "body") {
			return m, nil
		}
	case "refuse":
		if m.ID >= 1 && exactKeys(raw, "kind", "id", "category") && validFaultCategory(m.Category) {
			return m, nil
		}
	case "message":
		if m.ID < 1 || len(m.Parts) == 0 {
			return Response{}, ErrFrame
		}
		if m.CleanTurnBoundary {
			if exactKeys(raw, "kind", "id", "parts", "clean_turn_boundary") {
				return m, nil
			}
		} else if exactKeys(raw, "kind", "id", "parts") {
			return m, nil
		}
	case "request_error":
		if m.ID < 1 || !validFaultCategory(m.Category) {
			return Response{}, ErrFrame
		}
		keys := []string{"kind", "id", "category"}
		if m.Status != 0 {
			if m.Status < 400 || m.Status > 599 {
				return Response{}, ErrFrame
			}
			keys = append(keys, "status")
		}
		if m.Message != "" {
			if !ValidPublicErrorMessage(m.Message) {
				return Response{}, ErrFrame
			}
			keys = append(keys, "message")
		}
		if exactKeys(raw, keys...) {
			return m, nil
		}
	}
	return Response{}, ErrFrame
}

func refusalCategory(err error) string {
	cause := initiatingCause(err)
	for _, pair := range []struct {
		err  error
		name string
	}{{ErrCompaction, "compaction"}, {ErrAuxiliary, "auxiliary"}, {ErrLimit, "limit"}, {ErrProvider, "provider"}, {ErrOutput, "output"}, {ErrTool, "tool"}, {ErrResponse, "response"}, {ErrSize, "size"}} {
		if errors.Is(cause, pair.err) {
			return pair.name
		}
	}
	return "request"
}
