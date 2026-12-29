package agenttether

// Native Go fuzz targets for every place the host parses data that crossed
// the box boundary. Static seeds live in testdata/fuzz/<Target>/; seeds that
// are built from accepted request fixtures are added in code. Each target
// asserts invariants, not only the absence of a panic. Run one target with:
//
//	go test -run '^$' -fuzz '^FuzzReadWorker$' -fuzztime 60s .
//
// SECURITY-REVIEW.md lists the targets and what each one checks.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// The allocation budget catches superlinear growth such as exponent
// expansion or quadratic copies, not ordinary decoding overhead.
const (
	fuzzAllocPerByte = 512
	fuzzAllocBase    = 16 << 20
)

func requireBoundedAllocActual(t *testing.T, what string, fn func() int) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	inputBytes := fn()
	runtime.ReadMemStats(&after)
	limit := uint64(fuzzAllocPerByte)*uint64(inputBytes) + fuzzAllocBase
	if got := after.TotalAlloc - before.TotalAlloc; got > limit {
		t.Fatalf("%s allocated %d bytes for %d processed bytes (limit %d)", what, got, inputBytes, limit)
	}
}

func requireBoundedAlloc(t *testing.T, inputBytes int, what string, fn func()) {
	t.Helper()
	requireBoundedAllocActual(t, what, func() int {
		fn()
		return inputBytes
	})
}

// jsonShape walks a JSON value independently of the strict decoder and reports its
// nesting depth and whether any object repeats a member name.
func jsonShape(data []byte) (depth int, duplicate bool, ok bool) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool
	}
	var stack []*frame
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return depth, duplicate, len(stack) == 0
		}
		if err != nil {
			return depth, duplicate, false
		}
		top := (*frame)(nil)
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && !top.key {
			if name, isKey := tok.(string); isKey {
				if top.keys[name] {
					duplicate = true
				}
				top.keys[name] = true
				top.key = true
				continue
			}
		}
		if top != nil && top.object {
			top.key = false
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, keys: map[string]bool{}})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
			continue
		default:
			continue
		}
		if len(stack) > depth {
			depth = len(stack)
		}
	}
}

func jsonTags(v any) map[string]bool {
	tags := map[string]bool{}
	typ := reflect.TypeOf(v)
	for i := 0; i < typ.NumField(); i++ {
		tags[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	return tags
}

// JSON-1: strict decoding accepts only bounded, valid UTF-8, unique-member
// JSON within 128 levels, and every accepted value survives a re-encode
// unchanged. Typed frame decoding never admits a member the type lacks.
// See PROTOCOL.md §JSON values.
func checkStrictDecode(t *testing.T, eventTags map[string]bool, data []byte) {
	t.Helper()
	var generic any
	var err error
	requireBoundedAlloc(t, len(data), "StrictDecode", func() { err = StrictDecode(data, &generic) })
	if len(data) > MaxFrame {
		if !errors.Is(err, ErrSize) {
			t.Fatalf("oversized input (%d bytes) returned %v, want ErrSize", len(data), err)
		}
		return
	}
	if !utf8.Valid(data) && !errors.Is(err, ErrUnicode) {
		t.Fatalf("invalid UTF-8 returned %v, want ErrUnicode", err)
	}
	if err != nil {
		return
	}
	depth, duplicate, ok := jsonShape(data)
	if !ok || !json.Valid(data) || duplicate || depth > 128 {
		t.Fatalf("accepted value with ok=%v valid=%v duplicate=%v depth=%d", ok, json.Valid(data), duplicate, depth)
	}
	out, merr := json.Marshal(generic)
	if merr != nil {
		t.Fatalf("accepted value does not re-encode: %v", merr)
	}
	var again any
	err = StrictDecode(out, &again)
	if len(out) > MaxFrame {
		if !errors.Is(err, ErrSize) {
			t.Fatalf("oversized re-encoded value (%d bytes) returned %v, want ErrSize", len(out), err)
		}
		d := json.NewDecoder(bytes.NewReader(out))
		d.UseNumber()
		if derr := d.Decode(&again); derr != nil {
			t.Fatalf("oversized re-encoded value is not valid JSON: %v", derr)
		}
		if !reflect.DeepEqual(normalizeExactJSONValue(generic), normalizeExactJSONValue(again)) {
			t.Fatalf("oversized re-encoded value changed semantics")
		}
	} else if err != nil || !Equivalent(data, out) {
		t.Fatalf("accepted value changed on re-encode: err=%v\nin:  %q\nout: %q", err, data, out)
	}

	var ev Event
	if StrictDecode(data, &ev) == nil {
		var members map[string]json.RawMessage
		if json.Unmarshal(data, &members) == nil {
			for name := range members {
				if !eventTags[name] {
					t.Fatalf("Event decode admitted unknown member %q", name)
				}
			}
		}
	}
}

func FuzzStrictDecode(f *testing.F) {
	f.Add([]byte(strings.Repeat("[", 128) + strings.Repeat("]", 128)))
	f.Add([]byte(strings.Repeat("[", 129) + strings.Repeat("]", 129)))
	f.Add([]byte(strings.Repeat(`{"a":`, 128) + "1" + strings.Repeat("}", 128)))
	f.Add(bytes.Repeat([]byte(" "), MaxFrame+1))
	eventTags := jsonTags(Event{})
	f.Fuzz(func(t *testing.T, data []byte) {
		checkStrictDecode(t, eventTags, data)
	})
}

// exactRational parses a JSON number token into an exact rational when its
// exponent is small enough to expand safely.
func exactRational(s string) (*big.Rat, bool) {
	if len(s) > 128 || !json.Valid([]byte(s)) {
		return nil, false
	}
	var n json.Number
	if json.Unmarshal([]byte(s), &n) != nil || n.String() != s {
		return nil, false
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp, err := strconv.ParseInt(strings.TrimPrefix(s[i+1:], "+"), 10, 32)
		if err != nil || exp > 400 || exp < -400 {
			return nil, false
		}
	}
	r, ok := new(big.Rat).SetString(s)
	return r, ok
}

// JSON-2: numeric arguments compare as exact decimals. Equivalent is
// symmetric, only valid values compare equal, number equality matches exact
// rational equality, and canonical numbers are idempotent and never expand
// an exponent. See PROTOCOL.md §JSON values.
func checkEquivalent(t *testing.T, a, b []byte) {
	t.Helper()
	var ab bool
	requireBoundedAlloc(t, len(a)+len(b), "Equivalent", func() { ab = Equivalent(a, b) })
	if ab != Equivalent(b, a) {
		t.Fatalf("Equivalent is not symmetric for %q and %q", a, b)
	}
	if ab && (!Equivalent(a, a) || !Equivalent(b, b)) {
		t.Fatalf("Equivalent(%q, %q) held for an invalid value", a, b)
	}
	if ra, ok := exactRational(string(a)); ok {
		if rb, ok := exactRational(string(b)); ok && (ra.Cmp(rb) == 0) != ab {
			t.Fatalf("Equivalent(%s, %s) = %v, exact rational equality = %v", a, b, ab, ra.Cmp(rb) == 0)
		}
	}
	for _, s := range []string{string(a), string(b)} {
		var n json.Number
		if json.Unmarshal([]byte(s), &n) != nil || n.String() != s {
			continue
		}
		var c string
		var ok bool
		requireBoundedAlloc(t, len(s), "canonicalNumber", func() { c, ok = canonicalNumber(s) })
		if !ok {
			t.Fatalf("canonicalNumber rejected the valid number %q", s)
		}
		if again, ok := canonicalNumber(c); !ok || again != c {
			t.Fatalf("canonicalNumber is not idempotent: %q -> %q -> %q", s, c, again)
		}
		if len(c) > len(s)+32 {
			t.Fatalf("canonicalNumber expanded %d bytes to %d", len(s), len(c))
		}
		if len(s) > MaxFrame || len(c) > MaxFrame {
			if Equivalent([]byte(s), []byte(c)) {
				t.Fatalf("Equivalent accepted oversized number (%d vs %d bytes)", len(s), len(c))
			}
		} else if !Equivalent([]byte(s), []byte(c)) {
			t.Fatalf("canonical form %q is not equivalent to %q", c, s)
		}
	}
}

func FuzzEquivalent(f *testing.F) {
	f.Fuzz(func(t *testing.T, a, b []byte) {
		checkEquivalent(t, a, b)
	})
}

func marshalFrame(t *testing.T, v any) []byte {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("re-encode %T: %v", v, err)
	}
	return out
}

// FRAME-1 and JSON-1: runner-to-host frames use a closed set of kinds and
// failure reasons, exact member sets, and size bounds, and every accepted
// frame re-encodes to a frame the host accepts identically (reject or
// round-trip). Host-to-runner frames and Docker termination reports obey the
// same rule. See PROTOCOL.md §Transport and lifecycle.
func checkFrameParsing(t *testing.T, raw []byte) {
	t.Helper()
	var ev Event
	accepted := false
	requireBoundedAlloc(t, len(raw), "event decode", func() {
		accepted = StrictDecode(raw, &ev) == nil && ev.validEnvelope(raw)
	})
	if accepted {
		switch ev.Kind {
		case "ack", "egress":
			if len(raw) > 64 {
				t.Fatalf("accepted %d-byte %s", len(raw), ev.Kind)
			}
		case "infer":
			if ev.ID < 1 || ev.Route == "" || ev.Query == "" || len(ev.Body) == 0 || ev.Body[0] != '{' {
				t.Fatalf("accepted malformed infer: %+v", ev)
			}
		case "tool":
			if ev.ID < 1 || ev.Name == "" || len(ev.Body) == 0 || ev.Body[0] != '{' {
				t.Fatalf("accepted malformed tool: %+v", ev)
			}
		case "stopped":
		case "exited", "failure":
			if ev.Kind == "exited" && ev.Late == nil {
				t.Fatal("accepted exited without a late count")
			}
			if ev.Evidence != nil {
				if reason, err := ev.Evidence.Reason(); err != nil || reason != ev.Reason {
					t.Fatalf("accepted %s whose evidence says %q (%v) but reason is %q", ev.Kind, reason, err, ev.Reason)
				}
			}
			switch ev.Reason {
			case "oom", "cli_exit", "listener", "start", "sandbox", "protocol", "concurrency", "refused":
			default:
				t.Fatalf("accepted failure reason %q outside the closed set", ev.Reason)
			}
		default:
			t.Fatalf("accepted unknown kind %q", ev.Kind)
		}
		out := marshalFrame(t, ev)
		var back Event
		if len(out) > MaxFrame {
			if err := StrictDecode(out, &back); !errors.Is(err, ErrSize) {
				t.Fatalf("oversized re-encoded event (%d bytes) returned %v, want ErrSize", len(out), err)
			}
		} else if StrictDecode(out, &back) != nil || !back.validEnvelope(out) || !bytes.Equal(marshalFrame(t, back), out) {
			t.Fatalf("accepted event does not round-trip:\nin:  %q\nout: %q", raw, out)
		}
	}

	if resp, err := DecodeResponse(raw); err == nil {
		if resp.ID < 1 || (resp.Kind != "heartbeat" && resp.Kind != "reply" && resp.Kind != "refuse") {
			t.Fatalf("DecodeResponse accepted %+v", resp)
		}
		if resp.Kind == "heartbeat" && len(raw) > 64 {
			t.Fatalf("DecodeResponse accepted a %d-byte heartbeat", len(raw))
		}
		rawOut := marshalFrame(t, resp)
		out, err := encodeFrame(resp)
		if len(rawOut) > MaxFrame {
			if !errors.Is(err, ErrSize) {
				t.Fatalf("oversized re-encoded response (%d bytes) returned %v, want ErrSize", len(rawOut), err)
			}
			if _, derr := DecodeResponse(rawOut); !errors.Is(derr, ErrSize) {
				t.Fatalf("DecodeResponse on oversized re-encoded response (%d bytes) returned %v, want ErrSize", len(rawOut), derr)
			}
		} else {
			if err != nil {
				t.Fatalf("accepted response does not encode: %v", err)
			}
			back, err := DecodeResponse(out)
			if err != nil || !bytes.Equal(marshalFrame(t, back), out) {
				t.Fatalf("accepted response does not round-trip (%v):\nin:  %q\nout: %q", err, raw, out)
			}
		}
	}

	if start, hasDeadline, err := DecodeStart(raw); err == nil {
		if start.Kind != "start" || hasDeadline != (start.DeadlineMillis > 0) {
			t.Fatalf("DecodeStart accepted %+v (deadline present %v)", start, hasDeadline)
		}
		rawOut := marshalFrame(t, start)
		out, err := encodeFrame(start)
		if len(rawOut) > MaxFrame {
			if !errors.Is(err, ErrSize) {
				t.Fatalf("oversized re-encoded start (%d bytes) returned %v, want ErrSize", len(rawOut), err)
			}
			if _, _, derr := DecodeStart(rawOut); !errors.Is(derr, ErrSize) {
				t.Fatalf("DecodeStart on oversized re-encoded start (%d bytes) returned %v, want ErrSize", len(rawOut), derr)
			}
		} else {
			if err != nil {
				t.Fatalf("accepted start does not encode: %v", err)
			}
			back, backDeadline, err := DecodeStart(out)
			if err != nil || backDeadline != hasDeadline || !bytes.Equal(marshalFrame(t, back), out) {
				t.Fatalf("accepted start does not round-trip (%v):\nin:  %q\nout: %q", err, raw, out)
			}
		}
	}

	const name = "tether-fuzz"
	if oom, code, err := termination(raw, name); err == nil {
		found := false
		sawOOM := false
		for line := range bytes.Lines(raw) {
			fields := bytes.Fields(line)
			if len(fields) < 2 || string(fields[0]) != name {
				continue
			}
			if string(fields[1]) == "oom" {
				sawOOM = true
			}
			if string(fields[1]) == "die" {
				if len(fields) != 3 {
					t.Fatalf("termination accepted a malformed die line %q", line)
				}
				want, aerr := strconv.Atoi(string(fields[2]))
				if aerr != nil || want != code || oom != sawOOM {
					t.Fatalf("termination = (%v, %d), first die line %q", oom, code, line)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("termination succeeded without a die line for %s", name)
		}
	}
}

func FuzzFrameParsing(f *testing.F) {
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkFrameParsing(t, raw)
	})
}

func isTerminalKind(kind string) bool {
	return kind == "exited" || kind == "failure" || kind == "stopped"
}

// FRAME-1: the host frame reader never invents, reorders or skips data
// frames, never delivers a frame that follows an invalid line, spends at most
// its data-frame budget, ends only after a terminal frame, and counts no more
// egress than valid egress frames reported. See PROTOCOL.md §Transport and
// lifecycle.
func FuzzReadWorker(f *testing.F) {
	const budget = 4
	f.Fuzz(func(t *testing.T, stream []byte) {
		if len(stream) > 2*MaxFrame {
			stream = stream[:2*MaxFrame]
		}
		ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		ctx, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)
		sent := &heartbeatSequence{n: 8}
		var egress atomic.Uint64
		frames := make(chan Event, budget+1)
		var err error
		requireBoundedAlloc(t, len(stream), "readWorker", func() {
			err = readWorker(ctx, bytes.NewReader(stream), frames, sent, 5*time.Minute, budget, cancel, func() {}, &egress, nil)
		})
		close(frames)
		var delivered []Event
		for ev := range frames {
			delivered = append(delivered, ev)
		}

		var valid []Event
		egressCeiling := new(big.Int)
		scan := bufio.NewScanner(bytes.NewReader(stream))
		scan.Buffer(make([]byte, 8192), MaxFrame+1)
		for scan.Scan() {
			var ev Event
			if StrictDecode(scan.Bytes(), &ev) != nil || !ev.validEnvelope(scan.Bytes()) {
				break
			}
			switch ev.Kind {
			case "egress":
				egressCeiling.Add(egressCeiling, new(big.Int).SetUint64(ev.Count))
			case "ack":
			default:
				valid = append(valid, ev)
			}
			if isTerminalKind(ev.Kind) {
				break
			}
		}

		if len(delivered) > budget || len(delivered) > len(valid) {
			t.Fatalf("delivered %d frames from %d valid with budget %d", len(delivered), len(valid), budget)
		}
		for i, ev := range delivered {
			if !bytes.Equal(marshalFrame(t, ev), marshalFrame(t, valid[i])) {
				t.Fatalf("frame %d differs from input order: got %+v want %+v", i, ev, valid[i])
			}
			if isTerminalKind(ev.Kind) && i != len(delivered)-1 {
				t.Fatalf("frame delivered after terminal frame %d", i)
			}
		}
		if err == nil {
			if len(delivered) == 0 || !isTerminalKind(delivered[len(delivered)-1].Kind) {
				t.Fatalf("reader ended cleanly without a terminal frame: %+v", delivered)
			}
		} else if len(delivered) > 0 && isTerminalKind(delivered[len(delivered)-1].Kind) {
			t.Fatalf("reader returned %v after delivering a terminal frame", err)
		}
		if new(big.Int).SetUint64(egress.Load()).Cmp(egressCeiling) > 0 {
			t.Fatalf("egress total %d exceeds the reported %s", egress.Load(), egressCeiling)
		}
	})
}

// HOST-2 and G3: a runner tool frame runs the host tool only when its name
// and arguments match the outstanding model call, the callback receives the
// model's original arguments rather than the runner's spelling, and a call
// runs at most once. See PROTOCOL.md §Canonical exchange.
func FuzzToolAuthorization(f *testing.F) {
	hostArgs := json.RawMessage(`{"n":9007199254740993.0,"q":"topic"}`)
	f.Add("lookup", []byte(`{"q":"topic","n":9007199254740993}`))
	f.Add("lookup", []byte(`{"q":"topic","n":9007199254740992}`))
	f.Add("lookup", []byte(`{"q":"topic","n":9007199254740993,"q":"topic"}`))
	f.Add("mcp__tools__lookup", []byte(hostArgs))
	f.Fuzz(func(t *testing.T, name string, args []byte) {
		model := func(context.Context, Conversation) (Answer, CallbackError) {
			return Answer{Call: &Call{ID: "call_1", Name: "lookup", Arguments: append(json.RawMessage(nil), hostArgs...)}}, CallbackError{}
		}
		var received []json.RawMessage
		tool := func(_ context.Context, c Call) (ToolResult, CallbackError) {
			received = append(received, append(json.RawMessage(nil), c.Arguments...))
			return ToolResult{Text: "found"}, CallbackError{}
		}
		loop, err := newLoop(sample(), model, tool, syntheticCodec{"mcp__tools__"})
		require.NoError(t, err)
		_, err = loop.inferWithHook(context.Background(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
		require.NoError(t, err)

		requireBoundedAlloc(t, len(name)+len(args), "invoke", func() { _, err = loop.invokeWithHook(context.Background(), name, args, nil) })
		authorized := name == "lookup" && Equivalent(args, hostArgs)
		if authorized != (err == nil) || authorized != (len(received) == 1) {
			t.Fatalf("invoke(%q, %q): authorized=%v err=%v calls=%d", name, args, authorized, err, len(received))
		}
		if !authorized && !errors.Is(err, ErrTool) {
			t.Fatalf("unauthorized tool frame returned %v, want ErrTool", err)
		}
		if authorized && !bytes.Equal(received[0], hostArgs) {
			t.Fatalf("tool received %q, want the model's original %q", received[0], hostArgs)
		}
		if _, err := loop.invokeWithHook(context.Background(), name, args, nil); err == nil || len(received) > 1 {
			t.Fatalf("a repeated tool frame ran again: err=%v calls=%d", err, len(received))
		}
	})
}

// knownVerifyError reports whether err belongs to the codec's closed set of
// verification failures, so callers can always classify a rejection.
func knownVerifyError(err error) bool {
	var fault *RequestFault
	return errors.Is(err, ErrAuxiliary) || errors.Is(err, ErrRequest) || errors.Is(err, ErrCompaction) || errors.Is(err, ErrInput) || errors.As(err, &fault)
}

// fuzzCodecConversation is the host conversation both codec fuzzers verify
// against: one completed tool exchange whose arguments need exact decimals.
func fuzzCodecConversation() Conversation {
	return Conversation{
		Input: Input{
			Instructions: "Do research.",
			Parts:        []string{"Research"},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    8192,
			MaxTurns:     3,
			Tools:        []Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)}},
		},
		History: []Exchange{{
			Answer: Answer{Text: "Checking now.", Call: &Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"query":"topic","n":9007199254740993}`)}},
			Result: ToolResult{Text: "found"},
		}},
	}
}

func mustJSON(tb testing.TB, v any) []byte {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// claudeFuzzBody returns a Claude Messages request fuzzCodec's codec
// accepts for fuzzCodecConversation.
func claudeFuzzBody(tb testing.TB) []byte {
	env := syntheticClaudeEnv("/tmp/cli", "linux", "bash", "Linux 6.12.0-fuzz")
	return mustJSON(tb, map[string]any{
		"model":      "claude-sonnet-4-6",
		"max_tokens": 8192,
		"stream":     true,
		"thinking":   map[string]any{"type": "disabled"},
		"system": []map[string]any{
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".ede; cc_entrypoint=sdk-cli;"},
			{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
			{"type": "text", "text": "Do research."},
		},
		"tools": []map[string]any{{
			"name":         "mcp__tools__lookup",
			"description":  "Look up a value.",
			"input_schema": json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
		}},
		"messages": []map[string]any{
			{"role": "user", "content": []map[string]any{
				{"type": "text", "text": env},
				{"type": "text", "text": "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"},
				{"type": "text", "text": "<system-reminder>\n<total_tokens>15000000 tokens left</total_tokens>\n</system-reminder>"},
				{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-21.\n</system-reminder>\n"},
				{"type": "text", "text": "Research"},
			}},
			{"role": "assistant", "content": []map[string]any{
				{"type": "text", "text": "Checking now."},
				{"type": "tool_use", "id": "call_1", "name": "mcp__tools__lookup", "input": json.RawMessage(`{"n":9007199254740993.0,"query":"topic"}`)},
			}},
			{"role": "user", "content": []map[string]any{{
				"type": "tool_result", "tool_use_id": "call_1",
				"content": []map[string]any{
					{"type": "text", "text": "found\n"},
					{"type": "text", "text": "<system-reminder>\n<total_tokens>14990000 tokens left</total_tokens>\n</system-reminder>"},
				},
			}}},
		},
	})
}

// codexFuzzBody returns a Codex Responses request fuzzCodec's codec
// accepts for fuzzCodecConversation.
func codexFuzzBody(tb testing.TB) []byte {
	skills := syntheticCodexSkills("/tmp/cli/skills/.system")
	perms := syntheticCodexPermissions
	env := "<environment_context>\n  <cwd>/tmp/cli</cwd>\n  <shell>bash</shell>\n  <current_date>2026-12-21</current_date>\n  <timezone>Etc/UTC</timezone>\n  <filesystem><workspace_roots><root>/tmp/cli</root></workspace_roots><permission_profile type=\"managed\"><file_system type=\"restricted\"><entry access=\"read\"><special>:root</special></entry></file_system></permission_profile></filesystem>\n</environment_context>"
	return mustJSON(tb, map[string]any{
		"model":        "gpt-4.1",
		"instructions": "Do research.",
		"store":        false,
		"stream":       true,
		"tools": []map[string]any{{
			"type":        "namespace",
			"name":        "mcp__tools",
			"description": "Tools in the mcp__tools namespace.",
			"tools": []map[string]any{{
				"type":        "function",
				"name":        "lookup",
				"description": "Look up a value.",
				"parameters":  json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`),
				"strict":      false,
			}},
		}},
		"input": []map[string]any{
			{"type": "message", "role": "developer", "content": []map[string]any{
				{"type": "input_text", "text": skills},
				{"type": "input_text", "text": perms},
			}},
			{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": env}}},
			{"type": "message", "role": "user", "content": []map[string]any{{"type": "input_text", "text": "Research\n"}}},
			{"type": "message", "role": "assistant", "content": []map[string]any{{"type": "output_text", "text": "Checking now."}}},
			{"type": "function_call", "namespace": "mcp__tools", "name": "lookup", "call_id": "call_1", "arguments": `{"n":9007199254740993.0,"query":"topic"}`},
			{"type": "function_call_output", "call_id": "call_1", "output": []map[string]any{
				{"type": "input_text", "text": "Wall time: 0.4 seconds\nOutput:"},
				{"type": "input_text", "text": "found"},
			}},
		},
	})
}

func fuzzCodec(tb testing.TB, id string) *wireCodec {
	tb.Helper()
	p, err := Builtin(id, runscForTest, "claude-sonnet-4-6", Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second})
	if err != nil {
		tb.Fatal(err)
	}
	return withSyntheticVendorText(p)
}

// HOST-1 and G2: the codec fuzzers start from requests the codec
// accepts, and changing a past tool call, its result or the decimal value of
// an argument makes the codec reject them. See PROTOCOL.md §Canonical exchange.
func TestCodecFuzzSeedsAccepted(t *testing.T) {
	conv := fuzzCodecConversation()
	claude, codex := fuzzCodec(t, "claude"), fuzzCodec(t, "codex")
	claudeBody, codexBody := claudeFuzzBody(t), codexFuzzBody(t)
	require.NoError(t, claude.Verify("/v1/messages", "beta", claudeBody, conv))
	require.NoError(t, codex.Verify("/v1/responses", "none", codexBody, conv))
	for _, tamper := range [][2]string{{`9007199254740993.0`, `9007199254740992.0`}, {`"found\n"`, `"forged\n"`}, {`"call_1"`, `"call_2"`}} {
		require.Error(t, claude.Verify("/v1/messages", "beta", bytes.Replace(claudeBody, []byte(tamper[0]), []byte(tamper[1]), 1), conv), tamper[0])
	}
	for _, tamper := range [][2]string{{`9007199254740993.0`, `9007199254740992.0`}, {`"text":"found"`, `"text":"forged"`}, {`"call_1"`, `"call_2"`}, {`"store":false`, `"store":true`}} {
		require.Error(t, codex.Verify("/v1/responses", "none", bytes.Replace(codexBody, []byte(tamper[0]), []byte(tamper[1]), 1), conv), tamper[0])
	}
}

// requireHistoryMatches checks that every past tool call the CLI reports
// carries the host's own arguments, compared as exact JSON values.
func requireHistoryMatches(t *testing.T, calls []json.RawMessage, conv Conversation) {
	t.Helper()
	if len(calls) != len(conv.History) {
		t.Fatalf("accepted %d past tool calls, host history has %d", len(calls), len(conv.History))
	}
	for i, args := range calls {
		if !Equivalent(args, conv.History[i].Answer.Call.Arguments) {
			t.Fatalf("accepted past call %d with arguments %s, host has %s", i, args, conv.History[i].Answer.Call.Arguments)
		}
	}
}

func checkWireCodecVerify(t *testing.T, codec *wireCodec, conv Conversation, route, query, gotRoute, gotQuery string, gotBody []byte, pastCalls func(*testing.T, []byte) []json.RawMessage) {
	t.Helper()
	var err error
	requireBoundedAlloc(t, len(gotBody), "Verify", func() { err = codec.Verify(gotRoute, gotQuery, gotBody, conv) })
	if (gotRoute != route || gotQuery != query) && !errors.Is(err, ErrAuxiliary) {
		t.Fatalf("route %q query %q returned %v, want ErrAuxiliary", gotRoute, gotQuery, err)
	}
	if err != nil {
		if !knownVerifyError(err) {
			t.Fatalf("rejection outside the closed error set: %v", err)
		}
		return
	}
	var x map[string]json.RawMessage
	if StrictDecode(gotBody, &x) != nil || !eqWithLimit(x["stream"], true, DefaultMaxFrame) {
		t.Fatalf("accepted a body that is not a strict streaming request: %q", gotBody)
	}
	requireHistoryMatches(t, pastCalls(t, gotBody), conv)
	// Acceptance depends on JSON values only, never on their spelling.
	var generic any
	if StrictDecode(gotBody, &generic) != nil {
		t.Fatal("accepted body failed strict decoding")
	}
	reencoded := marshalFrame(t, generic)
	err = codec.Verify(gotRoute, gotQuery, reencoded, conv)
	if len(reencoded) > MaxFrame {
		if !errors.Is(err, ErrRequest) || !errors.Is(err, ErrSize) {
			t.Fatalf("oversized re-encoded body (%d bytes) returned %v, want ErrRequest+ErrSize", len(reencoded), err)
		}
	} else if err != nil {
		t.Fatalf("re-encoded accepted body was rejected: %v", err)
	}
}

func fuzzVerify(f *testing.F, id, route, query string, body []byte, pastCalls func(*testing.T, []byte) []json.RawMessage) {
	codec := fuzzCodec(f, id)
	conv := fuzzCodecConversation()
	if err := codec.Verify(route, query, body, conv); err != nil {
		f.Fatalf("%s seed rejected: %v", id, err)
	}
	f.Add(route, query, body)
	f.Add(route+"/", query, body)
	f.Add(route, query, bytes.Replace(body, []byte(`9007199254740993.0`), []byte(`9007199254740993e0`), 1))
	f.Add(route, query, bytes.Replace(body, []byte(`"stream":true`), []byte(`"stream":true,"stream":true`), 1))
	f.Fuzz(func(t *testing.T, gotRoute, gotQuery string, gotBody []byte) {
		checkWireCodecVerify(t, codec, conv, route, query, gotRoute, gotQuery, gotBody, pastCalls)
	})
}

func claudePastCalls(_ *testing.T, body []byte) []json.RawMessage {
	var x map[string]json.RawMessage
	_ = json.Unmarshal(body, &x)
	var calls []json.RawMessage
	for _, m := range rows(x["messages"]) {
		for _, b := range rows(m["content"]) {
			if str(b["type"]) == "tool_use" {
				calls = append(calls, b["input"])
			}
		}
	}
	return calls
}

func codexPastCalls(_ *testing.T, body []byte) []json.RawMessage {
	var x map[string]json.RawMessage
	_ = json.Unmarshal(body, &x)
	var calls []json.RawMessage
	for _, item := range rows(x["input"]) {
		if str(item["type"]) == "function_call" {
			calls = append(calls, json.RawMessage(str(item["arguments"])))
		}
	}
	return calls
}

// HOST-1, HOST-2 and G2: the Claude verifier accepts a runner request only
// when it reproduces the host conversation exactly, including every past tool
// call's arguments, and classifies every rejection. See PROTOCOL.md
// §Canonical exchange.
func FuzzWireCodecClaude(f *testing.F) {
	fuzzVerify(f, "claude", "/v1/messages", "beta", claudeFuzzBody(f), claudePastCalls)
}

// HOST-1, HOST-2 and G2: the Codex verifier accepts a runner request only
// when it reproduces the host conversation exactly, including every past tool
// call's arguments, and classifies every rejection. See PROTOCOL.md
// §Canonical exchange.
func FuzzWireCodecCodex(f *testing.F) {
	fuzzVerify(f, "codex", "/v1/responses", "none", codexFuzzBody(f), codexPastCalls)
}

func checkRuntimeReport(t *testing.T, raw []byte) {
	t.Helper()
	var err error
	requireBoundedAlloc(t, len(raw), "verifyRuntimeReport", func() { err = verifyRuntimeReport(raw, "runsc") })
	if err != nil {
		if !errors.Is(err, ErrSandbox) || !(errors.Is(err, ErrRuntimeUnavailable) || errors.Is(err, ErrRuntimeSeccomp)) {
			t.Fatalf("refusal outside the closed error set: %v", err)
		}
		return
	}
	var runtimes map[string]daemonRuntime
	if len(raw) > maxRuntimeReport || json.Unmarshal(raw, &runtimes) != nil {
		t.Fatalf("accepted an unreadable or oversized report: %q", raw)
	}
	rt, ok := runtimes["runsc"]
	if !ok || !ociSeccompEnabled(rt.Args) {
		t.Fatalf("accepted runsc without OCI seccomp: %+v", rt)
	}
	for _, arg := range rt.Args {
		if arg == "--" || len(arg) < 2 || arg[0] != '-' {
			// Flag parsing stops here, so a flag appended later is never read.
			return
		}
	}
	rt.Args = append(rt.Args, "--oci-seccomp=false")
	runtimes["runsc"] = rt
	mutated := marshalFrame(t, runtimes)
	err = verifyRuntimeReport(mutated, "runsc")
	if len(mutated) > maxRuntimeReport {
		if !errors.Is(err, ErrSandbox) || !errors.Is(err, ErrRuntimeUnavailable) {
			t.Fatalf("oversized mutated report (%d bytes) returned %v, want ErrSandbox+ErrRuntimeUnavailable", len(mutated), err)
		}
		if ociSeccompEnabled(rt.Args) {
			t.Fatalf("a later --oci-seccomp=false left ociSeccompEnabled true: %+v", rt.Args)
		}
		if minimal := marshalFrame(t, map[string]daemonRuntime{"runsc": rt}); len(minimal) <= maxRuntimeReport {
			if merr := verifyRuntimeReport(minimal, "runsc"); !errors.Is(merr, ErrSandbox) || !errors.Is(merr, ErrRuntimeSeccomp) {
				t.Fatalf("minimal mutated report returned %v, want ErrSandbox+ErrRuntimeSeccomp", merr)
			}
		}
	} else if !errors.Is(err, ErrSandbox) || !errors.Is(err, ErrRuntimeSeccomp) {
		t.Fatalf("a later --oci-seccomp=false did not disable seccomp: %v", err)
	}
}

// G7: the daemon runtime report admits runsc only when it is registered with
// OCI seccomp enforcement, a later disabling flag always wins, and every
// refusal is a sandbox error with a named cause. See SECURITY-REVIEW.md.
func FuzzRuntimeReport(f *testing.F) {
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkRuntimeReport(t, raw)
	})
}

func marshalNoHTML(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	require.NoError(t, enc.Encode(v))
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// TestFuzzNearLimitSerializationGrowth exercises every fuzz invariant with
// valid near-limit inputs whose re-encoding or mutation grows past the size
// ceiling (MaxFrame or maxRuntimeReport).
func TestFuzzNearLimitSerializationGrowth(t *testing.T) {
	t.Run("strict-decode-html-escaping", func(t *testing.T) {
		raw := []byte(`"` + strings.Repeat("<", MaxFrame-2) + `"`)
		require.Len(t, raw, MaxFrame)
		checkStrictDecode(t, jsonTags(Event{}), raw)
	})

	t.Run("equivalent-canonical-number-growth-and-oversized", func(t *testing.T) {
		nearLimit := []byte(strings.Repeat("1", MaxFrame))
		oversized := []byte(strings.Repeat("1", MaxFrame+1))
		checkEquivalent(t, nearLimit, nearLimit)
		checkEquivalent(t, oversized, []byte("1"))
	})

	t.Run("frame-parsing-event-escaping", func(t *testing.T) {
		prefix := `{"kind":"infer","id":1,"route":"/v1/messages","query":"beta","body":{"x":"`
		suffix := `"}}`
		raw := []byte(prefix + strings.Repeat("<", MaxFrame-len(prefix)-len(suffix)) + suffix)
		require.Len(t, raw, MaxFrame)
		checkFrameParsing(t, raw)
	})

	t.Run("frame-parsing-response-escaping", func(t *testing.T) {
		prefix := `{"kind":"reply","id":1,"body":"`
		suffix := `"}`
		raw := []byte(prefix + strings.Repeat("<", MaxFrame-len(prefix)-len(suffix)) + suffix)
		require.Len(t, raw, MaxFrame)
		checkFrameParsing(t, raw)
	})

	t.Run("frame-parsing-start-escaping-and-zero-fields", func(t *testing.T) {
		prefix := `{"kind":"start","profile":"`
		suffix := `"}`
		raw := []byte(prefix + strings.Repeat("a", MaxFrame-len(prefix)-len(suffix)) + suffix)
		require.Len(t, raw, MaxFrame)
		checkFrameParsing(t, raw)
	})

	t.Run("wire-codec-claude-escaping", func(t *testing.T) {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(claudeFuzzBody(t)))
		dec.UseNumber()
		require.NoError(t, dec.Decode(&m))
		m["metadata"] = ""
		base := marshalNoHTML(t, m)
		pad := MaxFrame - len(base)
		require.Greater(t, pad, 100)
		m["metadata"] = strings.Repeat("<", pad)
		body := marshalNoHTML(t, m)
		require.Len(t, body, MaxFrame)
		codec := fuzzCodec(t, "claude")
		conv := fuzzCodecConversation()
		require.NoError(t, codec.Verify("/v1/messages", "beta", body, conv))
		checkWireCodecVerify(t, codec, conv, "/v1/messages", "beta", "/v1/messages", "beta", body, claudePastCalls)
	})

	t.Run("wire-codec-codex-escaping", func(t *testing.T) {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(codexFuzzBody(t)))
		dec.UseNumber()
		require.NoError(t, dec.Decode(&m))
		m["client_metadata"] = ""
		base := marshalNoHTML(t, m)
		pad := MaxFrame - len(base)
		require.Greater(t, pad, 100)
		m["client_metadata"] = strings.Repeat("<", pad)
		body := marshalNoHTML(t, m)
		require.Len(t, body, MaxFrame)
		codec := fuzzCodec(t, "codex")
		conv := fuzzCodecConversation()
		require.NoError(t, codec.Verify("/v1/responses", "none", body, conv))
		checkWireCodecVerify(t, codec, conv, "/v1/responses", "none", "/v1/responses", "none", body, codexPastCalls)
	})

	t.Run("runtime-report-mutation-growth", func(t *testing.T) {
		prefix := `{"runsc":{"path":"`
		suffix := `","runtimeArgs":["--oci-seccomp"]}}`
		raw := []byte(prefix + strings.Repeat("a", maxRuntimeReport-len(prefix)-len(suffix)) + suffix)
		require.Len(t, raw, maxRuntimeReport)
		require.NoError(t, verifyRuntimeReport(raw, "runsc"))
		checkRuntimeReport(t, raw)
	})

	t.Run("runtime-report-escaping-growth", func(t *testing.T) {
		prefix := `{"runsc":{"path":"`
		suffix := `","runtimeArgs":["--oci-seccomp"]}}`
		raw := []byte(prefix + strings.Repeat("<", maxRuntimeReport-len(prefix)-len(suffix)-100) + suffix)
		require.Less(t, len(raw), maxRuntimeReport)
		require.NoError(t, verifyRuntimeReport(raw, "runsc"))
		checkRuntimeReport(t, raw)
	})

	t.Run("runtime-report-sibling-entry-growth", func(t *testing.T) {
		prefix := `{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--oci-seccomp"]},"other":{"path":"`
		suffix := `"}}`
		raw := []byte(prefix + strings.Repeat("a", maxRuntimeReport-len(prefix)-len(suffix)) + suffix)
		require.Len(t, raw, maxRuntimeReport)
		require.NoError(t, verifyRuntimeReport(raw, "runsc"))
		checkRuntimeReport(t, raw)
	})
}

func TestRunDevRelayRejectsOversizedEOFLineWithoutDialing(t *testing.T) {
	prefix := `{"jsonrpc":"2.0","id":1,"method":"tools/list","pad":"`
	suffix := `"}`
	// Exact MaxFrame+1 bytes with no trailing newline fits bufio.Scanner's MaxFrame+1
	// buffer, so RunDevRelay must reject it before dialing the tool listener.
	oversized := prefix + strings.Repeat("a", MaxFrame+1-len(prefix)-len(suffix)) + suffix
	require.Len(t, oversized, MaxFrame+1)

	var out bytes.Buffer
	err := RunDevRelay("tcp4", "127.0.0.1:1", strings.NewReader(oversized), &out)
	require.ErrorIs(t, err, ErrSize)
	require.Empty(t, out.Bytes())
}

func TestRunDevRelayConfigAndSocketForwarding(t *testing.T) {
	var out bytes.Buffer
	require.ErrorIs(t, RunDevRelay("", "", strings.NewReader(""), &out), ErrConfig)
	require.ErrorIs(t, RunDevRelay("tcp4", "", strings.NewReader(""), &out), ErrConfig)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	tools := []Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object"}`)}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reqs := make(chan BoxRequest, 4)
	go devServeTools(ctx, ln, tools, reqs)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-reqs:
				r.Reply <- BoxReply{Body: "ok", Denied: r.Fault != ""}
			}
		}
	}()

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled"}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":"call-3","method":"tools/call","params":{"name":"lookup","arguments":{"q":"topic"}}}`,
	}, "\n") + "\n"
	out.Reset()
	require.NoError(t, RunDevRelay("tcp4", ln.Addr().String(), strings.NewReader(in), &out))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	require.Len(t, lines, 3)
	for _, line := range lines {
		require.True(t, json.Valid([]byte(line)), line)
	}
	require.Contains(t, lines[0], `"protocolVersion":"2025-06-18"`)
	require.Contains(t, lines[1], `"name":"lookup"`)
	require.Contains(t, lines[2], `"text":"ok"`)
}

// memConn is an in-memory net.Conn for deterministic, zero-blocking fuzzing of
// MCP tool socket handlers and the stdio relay.
type memConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *memConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *memConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *memConn) Close() error                     { return nil }
func (c *memConn) LocalAddr() net.Addr              { return memAddr("local") }
func (c *memConn) RemoteAddr() net.Addr             { return memAddr("remote") }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

type failingReader struct {
	data []byte
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if len(f.data) > 0 {
		n := copy(p, f.data)
		f.data = f.data[n:]
		return n, nil
	}
	return 0, f.err
}

func expectedHTTPFault(r *http.Request, addr, route, expectedQuery, credHeader, credValue string, body []byte, bodyErr error) string {
	if r.Method != http.MethodPost {
		return "method"
	}
	if r.Host != addr || r.URL.IsAbs() {
		return "host"
	}
	if r.URL.EscapedPath() != route {
		return "auxiliary"
	}
	if r.URL.RawQuery != expectedQuery || r.URL.ForceQuery {
		return "query"
	}
	if len(r.Header.Values("Upgrade")) != 0 || strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Connection"), ",")), "upgrade") {
		return "upgrade"
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Api-Key"} {
		values := r.Header.Values(name)
		if name == credHeader {
			if len(values) != 1 || values[0] != credValue {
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
	if len(body) > MaxFrame {
		return "size"
	}
	if !json.Valid(body) {
		return "body"
	}
	return ""
}

func freshHTTPBody(body []byte, bodyErr error) io.ReadCloser {
	if bodyErr != nil {
		return io.NopCloser(&failingReader{data: bytes.Clone(body), err: bodyErr})
	}
	return io.NopCloser(bytes.NewReader(body))
}

// B5 / G1: devInspectHTTP and devHTTPHandler enforce method, host, exact path,
// query, upgrade, single placeholder credential, content-encoding, size, and
// JSON body authorization before forwarding an infer event. Every rejection
// maps to a closed listener category and yields an empty event; every accepted
// request preserves the exact body and headers/status on reply or denial.
func FuzzDevInspectHTTP(f *testing.F) {
	const addr = "127.0.0.1:18080"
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
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nProxy-Authorization: Basic abc\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}"), uint8(0), true)
	f.Add([]byte("POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nX-Api-Key: placeholder\r\nContent-Length: 3\r\n\r\n{no"), uint8(0), true)

	policies := []struct {
		route, query, credHeader, credValue, queryKind string
	}{
		{"/v1/messages", "beta=true", "X-Api-Key", "placeholder", "beta"},
		{"/v1/responses", "", "Authorization", "Bearer placeholder", "none"},
	}

	f.Fuzz(func(t *testing.T, rawHTTP []byte, profileIdx uint8, denied bool) {
		if len(rawHTTP) > 2*MaxFrame {
			rawHTTP = rawHTTP[:2*MaxFrame]
		}
		p := policies[int(profileIdx)%len(policies)]
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawHTTP)))
		if err != nil {
			return
		}
		body, bodyErr := io.ReadAll(io.LimitReader(req.Body, MaxFrame+1))
		_ = req.Body.Close()

		req.Body = freshHTTPBody(body, bodyErr)
		var ev Event
		var fault string
		requireBoundedAlloc(t, len(rawHTTP), "devInspectHTTP", func() {
			ev, fault = devInspectHTTP(req, addr, p.route, p.query, p.credHeader, p.credValue)
		})

		wantFault := expectedHTTPFault(req, addr, p.route, p.query, p.credHeader, p.credValue, body, bodyErr)
		if fault != wantFault {
			t.Fatalf("devInspectHTTP fault=%q want %q", fault, wantFault)
		}
		if fault != "" {
			if !validListenerCategory(fault) {
				t.Fatalf("fault %q outside closed listener categories", fault)
			}
			if ev.Kind != "" || ev.Route != "" || ev.Query != "" || ev.Body != nil {
				t.Fatalf("rejected HTTP request produced non-empty event: %+v", ev)
			}
		} else {
			if ev.Kind != "infer" || ev.Route != p.route || ev.Query != p.queryKind || !bytes.Equal(ev.Body, body) {
				t.Fatalf("accepted HTTP event mismatch: got %+v", ev)
			}
			if len(ev.Body) > MaxFrame || !json.Valid(ev.Body) {
				t.Fatalf("accepted HTTP event body invalid or oversized (%d bytes)", len(ev.Body))
			}
		}

		// Verify handler forwarding and response status/content-type invariants.
		req.Body = freshHTTPBody(body, bodyErr)
		requests := make(chan BoxRequest, 1)
		handler := devHTTPHandler(context.Background(), addr, p.route, p.query, p.credHeader, p.credValue, requests)
		rec := httptest.NewRecorder()
		replyDenied := fault != "" || denied
		replyBody := "data: ok\n\n"
		if replyDenied {
			replyBody = BoxRefusal
		}
		delivered := make(chan error, 1)
		var gotReq BoxRequest
		gotCount := 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			gotReq = <-requests
			gotCount++
			gotReq.Reply <- BoxReply{Body: replyBody, Denied: replyDenied, Delivered: delivered}
		}()
		handler.ServeHTTP(rec, req)
		<-done
		if gotCount != 1 {
			t.Fatalf("handler forwarded %d requests, want 1", gotCount)
		}
		if gotReq.Fault != fault || gotReq.Event.Kind != ev.Kind || gotReq.Event.Route != ev.Route || gotReq.Event.Query != ev.Query || !bytes.Equal(gotReq.Event.Body, ev.Body) {
			t.Fatalf("handler forwarded mismatched request: got (%+v, %q) want (%+v, %q)", gotReq.Event, gotReq.Fault, ev, fault)
		}
		if derr := <-delivered; derr != nil {
			t.Fatalf("handler delivery error: %v", derr)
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
	})
}

// B5 / G3: serveBoxTool strictly decodes single-line MCP JSON-RPC 2.0
// requests, drops malformed/notification/oversized frames silently without
// forwarding, handles initialize/tools/list/unknown methods locally, forwards
// only tools/call requests with validated object arguments or a "body" fault,
// and refuses to emit responses exceeding MaxFrame.
func FuzzDevHandleTool(f *testing.F) {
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
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), "", false) // no newline
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`+"\n"), strings.Repeat("<", MaxFrame/4), false)

	tools := []Definition{{Name: "lookup", Description: "Look up a value.", Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)}}

	f.Fuzz(func(t *testing.T, wire []byte, replyBody string, denied bool) {
		if len(wire) > 2*MaxFrame {
			wire = wire[:2*MaxFrame]
		}
		if len(replyBody) > MaxFrame+64 {
			replyBody = replyBody[:MaxFrame+64]
		}
		conn := &memConn{r: bytes.NewReader(wire)}
		reqs := make(chan BoxRequest, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var forwarded []BoxRequest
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
					r.Reply <- BoxReply{Body: replyBody, Denied: denied, Delivered: delivered}
				}
			}
		}()

		requireBoundedAlloc(t, len(wire)+len(replyBody), "serveBoxTool", func() {
			serveBoxTool(ctx, conn, BoxToolRelay{Unauthenticated: true, Tools: tools, MaxFrame: MaxFrame}, reqs)
		})
		cancel()
		<-responderDone

		// Independent oracle mirroring ReadSlice('\n') + StrictDecode + JSON-RPC 2.0 contract.
		line, rerr := bufio.NewReaderSize(bytes.NewReader(wire), MaxFrame+1).ReadSlice('\n')
		var rpc struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		validRPC := rerr == nil && StrictDecode(line, &rpc) == nil && rpc.JSONRPC == "2.0" && len(rpc.ID) > 0 && len(rpc.ID) <= 128 && string(rpc.ID) != "null"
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
			if conn.w.Len() == 0 || conn.w.Len() > MaxFrame {
				t.Fatalf("method %q wrote %d bytes", rpc.Method, conn.w.Len())
			}
			var resp map[string]json.RawMessage
			if StrictDecode(conn.w.Bytes(), &resp) != nil {
				t.Fatalf("method %q wrote invalid strict JSON: %q", rpc.Method, conn.w.Bytes())
			}
			if !eqWithLimit(resp["jsonrpc"], "2.0", DefaultMaxFrame) || !Equivalent(resp["id"], rpc.ID) {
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

		// Method is "tools/call": must forward exactly one request.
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
		if StrictDecode(rpc.Params, &params) != nil || params.Name == "" {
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
			if got.Event.Kind != "tool" || got.Event.Name != params.Name || len(got.Event.Body) == 0 || got.Event.Body[0] != '{' || !Equivalent(got.Event.Body, wantArgs) {
				t.Fatalf("tools/call event mismatch: got %+v want name=%q args=%s", got.Event, params.Name, wantArgs)
			}
		}

		expectedOut := map[string]any{"jsonrpc": "2.0", "id": rpc.ID}
		if denied {
			expectedOut["error"] = map[string]any{"code": -32000, "message": "Request refused."}
		} else {
			expectedOut["result"] = map[string]any{"content": []map[string]string{{"type": "text", "text": replyBody}}}
		}
		expectedPayload := marshalFrame(t, expectedOut)
		derr := <-delivered
		if len(expectedPayload) > MaxFrame {
			if !errors.Is(derr, ErrSize) {
				t.Fatalf("oversized tools/call response (%d bytes) delivered %v, want ErrSize", len(expectedPayload), derr)
			}
			if conn.w.Len() != 0 {
				t.Fatalf("oversized tools/call response wrote %d bytes", conn.w.Len())
			}
		} else {
			if derr != nil {
				t.Fatalf("tools/call delivery error: %v", derr)
			}
			if conn.w.Len() > MaxFrame || !bytes.Equal(conn.w.Bytes(), expectedPayload) {
				t.Fatalf("tools/call response mismatch:\ngot:  %q\nwant: %q", conn.w.Bytes(), expectedPayload)
			}
		}
	})
}

// B5 / G3: RunDevRelay rejects malformed or oversized stdio lines without
// dialing, drops JSON-RPC notifications (omitted or null id) without dialing,
// forwards every request line verbatim with a trailing newline, rejects
// malformed or oversized backend replies with ErrFrame, and never emits
// unauthorized responses when composed with serveBoxTool.
func FuzzRunDevRelay(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"), []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"+`{"jsonrpc":"2.0","id":null,"method":"x"}`+"\n"+`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n"), []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`+"\n"), []byte(`not json`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`+"\n"), bytes.Repeat([]byte(" "), MaxFrame+1))
	f.Add([]byte("not-json\n"+`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"), []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"id":2,"method":"initialize"}`+"\n"), []byte(`{"jsonrpc":"2.0","id":2,"result":{}}`))

	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}

	f.Fuzz(func(t *testing.T, stdin []byte, backendResp []byte) {
		checkRunDevRelay(t, tools, stdin, backendResp)
	})
}

const (
	// maxRelayFuzzRespBytes bounds cumulative backend response bytes replayed
	// across repeated requests in FuzzRunDevRelay so valid multi-request inputs
	// cannot exhaust CI memory.
	maxRelayFuzzRespBytes = 4 * MaxFrame
	// maxRelayFuzzE2EDials bounds composed serveBoxTool invocations per fuzz
	// input in Pass 2 of FuzzRunDevRelay.
	maxRelayFuzzE2EDials = 64
)

var errRelayFuzzRespLimit = errors.New("fuzz cumulative response byte limit")

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func checkRunDevRelay(t *testing.T, tools []Definition, stdin []byte, backendResp []byte) {
	t.Helper()
	if len(stdin) > 2*MaxFrame {
		stdin = stdin[:2*MaxFrame]
	}
	if len(backendResp) > MaxFrame+64 {
		backendResp = backendResp[:MaxFrame+64]
	}

	// Pass 1: controlled backend verifying exact forwarding, notification
	// suppression, size limits, cumulative response byte bounding, and
	// stop-on-error semantics, budgeting actual processed stdin + response bytes.
	var dialed [][]byte
	var out bytes.Buffer
	var err error
	stdinReader := &countingReader{r: bytes.NewReader(stdin)}
	replayedRespBytes := 0
	respBytesRead := 0
	requireBoundedAllocActual(t, "runDevRelay", func() int {
		err = runDevRelay(stdinReader, &out, func() (net.Conn, error) {
			nextRespBytes := len(backendResp) + 1
			if replayedRespBytes > 0 && replayedRespBytes+nextRespBytes > maxRelayFuzzRespBytes {
				return nil, errRelayFuzzRespLimit
			}
			replayedRespBytes += nextRespBytes
			c := &relaySpyConn{
				resp: bytes.NewReader(backendResp),
				onRead: func(n int) {
					respBytesRead += n
				},
				onWrite: func(b []byte) {
					dialed = append(dialed, bytes.Clone(b))
				},
			}
			return c, nil
		})
		return stdinReader.n + respBytesRead
	})

	var wantDialed [][]byte
	var wantOut bytes.Buffer
	var wantErr error
	wantRespBytes := 0
	scan := bufio.NewScanner(bytes.NewReader(stdin))
	scan.Buffer(make([]byte, 8192), MaxFrame+1)
	for scan.Scan() {
		line := scan.Bytes()
		if len(line) > MaxFrame {
			wantErr = ErrSize
			break
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(line, &req) != nil {
			wantErr = ErrFrame
			break
		}
		if req.ID == nil || string(req.ID) == "null" {
			continue
		}
		nextRespBytes := len(backendResp) + 1
		if wantRespBytes > 0 && wantRespBytes+nextRespBytes > maxRelayFuzzRespBytes {
			wantErr = errRelayFuzzRespLimit
			break
		}
		wantRespBytes += nextRespBytes
		wantDialed = append(wantDialed, append(bytes.Clone(line), '\n'))
		if len(backendResp) > MaxFrame || !json.Valid(backendResp) {
			wantErr = ErrFrame
			break
		}
		wantOut.Write(backendResp)
		wantOut.WriteByte('\n')
	}
	if wantErr == nil && scan.Err() != nil {
		if errors.Is(scan.Err(), bufio.ErrTooLong) {
			wantErr = ErrSize
		} else {
			wantErr = scan.Err()
		}
	}
	if (wantErr == nil) != (err == nil) || (wantErr != nil && !errors.Is(err, wantErr)) {
		t.Fatalf("runDevRelay err=%v want %v", err, wantErr)
	}
	if len(dialed) != len(wantDialed) {
		t.Fatalf("runDevRelay dialed %d times, want %d", len(dialed), len(wantDialed))
	}
	for i := range dialed {
		if !bytes.Equal(dialed[i], wantDialed[i]) {
			t.Fatalf("dial %d payload mismatch:\ngot:  %q\nwant: %q", i, dialed[i], wantDialed[i])
		}
	}
	if out.Len() > maxRelayFuzzRespBytes {
		t.Fatalf("runDevRelay output exceeded cumulative response bound: %d > %d", out.Len(), maxRelayFuzzRespBytes)
	}
	if !bytes.Equal(out.Bytes(), wantOut.Bytes()) {
		t.Fatalf("runDevRelay output mismatch:\ngot:  %q\nwant: %q", out.Bytes(), wantOut.Bytes())
	}

	// Pass 2: composed end-to-end with serveBoxTool so strict JSON-RPC
	// rejections inside the listener always cause RunDevRelay to fail closed.
	var e2eOut bytes.Buffer
	reqs := make(chan BoxRequest, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var toolReqs []BoxRequest
	responderDone := make(chan struct{})
	go func() {
		defer close(responderDone)
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-reqs:
				toolReqs = append(toolReqs, r)
				r.Reply <- BoxReply{Body: "ok", Denied: r.Fault != ""}
			}
		}
	}()
	e2eDials := 0
	_ = runDevRelay(bytes.NewReader(stdin), &e2eOut, func() (net.Conn, error) {
		if e2eDials >= maxRelayFuzzE2EDials || e2eOut.Len() >= maxRelayFuzzRespBytes {
			return nil, errRelayFuzzRespLimit
		}
		e2eDials++
		return &toolBridgeConn{ctx: ctx, tools: tools, reqs: reqs}, nil
	})
	cancel()
	<-responderDone
	for _, r := range toolReqs {
		if r.Fault == "" && (r.Event.Kind != "tool" || r.Event.Name == "" || len(r.Event.Body) == 0 || r.Event.Body[0] != '{') {
			t.Fatalf("composed relay forwarded invalid tool event: %+v", r.Event)
		}
	}
	for line := range bytes.Lines(e2eOut.Bytes()) {
		trimmed := bytes.TrimSuffix(line, []byte("\n"))
		if len(trimmed) > MaxFrame {
			t.Fatalf("composed relay emitted oversized response (%d bytes)", len(trimmed))
		}
		var msg map[string]json.RawMessage
		if StrictDecode(trimmed, &msg) != nil || !eqWithLimit(msg["jsonrpc"], "2.0", DefaultMaxFrame) {
			t.Fatalf("composed relay emitted invalid JSON-RPC line: %q", trimmed)
		}
	}
}

func TestRunDevRelayFuzzRepeatedRequestsBounded(t *testing.T) {
	tools := []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}}
	largeValidResp := append(append([]byte(`"`), bytes.Repeat([]byte("a"), MaxFrame-2)...), '"')
	repeatedSmallReqs := bytes.Repeat([]byte(`{"id":1}`+"\n"), 1200)
	checkRunDevRelay(t, tools, repeatedSmallReqs, largeValidResp)

	repeatedToolsList := bytes.Repeat([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), 500)
	checkRunDevRelay(t, tools, repeatedToolsList, []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
}

type relaySpyConn struct {
	resp    *bytes.Reader
	onRead  func(int)
	onWrite func([]byte)
}

func (c *relaySpyConn) Read(p []byte) (int, error) {
	n, err := c.resp.Read(p)
	if c.onRead != nil && n > 0 {
		c.onRead(n)
	}
	return n, err
}
func (c *relaySpyConn) Write(p []byte) (int, error)      { c.onWrite(p); return len(p), nil }
func (c *relaySpyConn) Close() error                     { return nil }
func (c *relaySpyConn) LocalAddr() net.Addr              { return memAddr("local") }
func (c *relaySpyConn) RemoteAddr() net.Addr             { return memAddr("remote") }
func (c *relaySpyConn) SetDeadline(time.Time) error      { return nil }
func (c *relaySpyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *relaySpyConn) SetWriteDeadline(time.Time) error { return nil }

// toolBridgeConn runs serveBoxTool synchronously on the first Write and
// exposes its written bytes to Read, modeling one relay-to-listener exchange.
type toolBridgeConn struct {
	ctx   context.Context
	tools []Definition
	reqs  chan<- BoxRequest
	resp  *bytes.Reader
}

func (c *toolBridgeConn) Write(p []byte) (int, error) {
	mc := &memConn{r: bytes.NewReader(bytes.Clone(p))}
	serveBoxTool(c.ctx, mc, BoxToolRelay{Unauthenticated: true, Tools: c.tools, MaxFrame: MaxFrame}, c.reqs)
	c.resp = bytes.NewReader(mc.w.Bytes())
	return len(p), nil
}
func (c *toolBridgeConn) Read(p []byte) (int, error) {
	if c.resp == nil {
		return 0, io.EOF
	}
	return c.resp.Read(p)
}
func (c *toolBridgeConn) Close() error                     { return nil }
func (c *toolBridgeConn) LocalAddr() net.Addr              { return memAddr("local") }
func (c *toolBridgeConn) RemoteAddr() net.Addr             { return memAddr("remote") }
func (c *toolBridgeConn) SetDeadline(time.Time) error      { return nil }
func (c *toolBridgeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *toolBridgeConn) SetWriteDeadline(time.Time) error { return nil }

func TestContinuousFuzzingCICoverage(t *testing.T) {
	scriptPath := filepath.Join("scripts", "fuzz.sh")
	scriptRaw, err := os.ReadFile(scriptPath)
	require.NoError(t, err, "scripts/fuzz.sh must exist")
	script := string(scriptRaw)
	require.Contains(t, script, "-fuzz")
	require.Contains(t, script, "-fuzztime")

	// Verify scripts/fuzz.sh --list discovers every root fuzz target across all
	// packages (including packages with zero fuzz targets).
	out, err := exec.Command("bash", scriptPath, "--list").CombinedOutput()
	require.NoError(t, err, string(out))
	listed := string(out)
	for _, target := range []string{
		"FuzzStrictDecode",
		"FuzzEquivalent",
		"FuzzFrameParsing",
		"FuzzReadWorker",
		"FuzzToolAuthorization",
		"FuzzWireCodecClaude",
		"FuzzWireCodecCodex",
		"FuzzRuntimeReport",
		"FuzzDevInspectHTTP",
		"FuzzDevHandleTool",
		"FuzzRunDevRelay",
	} {
		require.Contains(t, listed, target, "scripts/fuzz.sh must discover %s", target)
	}

	// Verify Linux runner fuzz targets are defined for Linux CI discovery.
	runnerFuzzRaw, err := os.ReadFile(filepath.Join("cmd", "agent-tether-runner", "fuzz_linux_test.go"))
	require.NoError(t, err)
	runnerFuzz := string(runnerFuzzRaw)
	require.Contains(t, runnerFuzz, "func FuzzListenerInspect(")
	require.Contains(t, runnerFuzz, "func FuzzRelayHandleTool(")

	// Verify CI runs bounded native fuzzing on Linux (covering both root and
	// Linux runner targets) on push/PR as well as on a schedule.
	wfRaw, err := os.ReadFile(filepath.Join(".github", "workflows", "verify.yml"))
	require.NoError(t, err)
	wf := string(wfRaw)
	require.Contains(t, wf, "schedule:")
	require.Contains(t, wf, "fuzz:")
	require.Contains(t, wf, "scripts/fuzz.sh")
	require.Contains(t, wf, "FUZZ_TIME")

	// Verify SECURITY-REVIEW.md reflects the continuous fuzzing job.
	reviewRaw, err := os.ReadFile("SECURITY-REVIEW.md")
	require.NoError(t, err)
	review := string(reviewRaw)
	require.NotContains(t, review, "There is no continuous fuzzing job yet.")
	require.Contains(t, review, "scripts/fuzz.sh")
}

// FuzzWireCodecClaudeEncode exercises Claude Messages SSE response encoding
// and exchange-loop response validation across malformed answers, tool
// arguments, SSE delimiter payloads and MaxFrame boundaries.
func FuzzWireCodecClaudeEncode(f *testing.F) {
	fuzzWireCodecEncode(f, "claude")
}

// FuzzWireCodecCodexEncode exercises Codex Responses SSE response encoding
// and exchange-loop response validation across malformed answers, tool
// arguments, SSE delimiter payloads and MaxFrame boundaries.
func FuzzWireCodecCodexEncode(f *testing.F) {
	fuzzWireCodecEncode(f, "codex")
}

func fuzzWireCodecEncode(f *testing.F, profileID string) {
	pol, _, err := LoadPolicy(profileID)
	if err != nil {
		f.Fatalf("LoadPolicy(%q): %v", profileID, err)
	}
	modelLabel := "claude-sonnet-4-6"
	if profileID == "codex" {
		modelLabel = "gpt-4.1"
	}
	codec := &wireCodec{policy: pol, label: modelLabel, maxFrame: DefaultMaxFrame}

	// Seeds covering valid final text, tool calls, malformed answers, bad tool
	// arguments, SSE injection attempts, negative usage and frame-size boundaries.
	f.Add("Final answer.", false, "", "", []byte(nil), true, 12, true, 5)
	f.Add("Checking tool.", true, "call_1", "lookup", []byte(`{"topic":"go","n":9007199254740993}`), true, 10, true, 4)
	f.Add("", true, "call_2", "lookup", []byte(`{}`), false, 0, false, 0)
	f.Add("", false, "", "", []byte(nil), false, 0, false, 0)
	f.Add("\xff\xfe", false, "", "", []byte(nil), false, 0, false, 0)
	f.Add("line1\n\nevent: forged\ndata: {\"type\":\"forged\"}\n\n", false, "", "", []byte(nil), true, 1, true, 1)
	f.Add("bad args", true, "call_3", "lookup", []byte(`{"a":1,"a":2}`), false, 0, false, 0)
	f.Add("bad args", true, "call_4", "lookup", []byte(`[1,2,3]`), false, 0, false, 0)
	f.Add("bad args", true, "call_5", "lookup", []byte(`{not-json`), false, 0, false, 0)
	f.Add("bad args", true, "call_6", "lookup", []byte(`{"s":"\ud800"}`), false, 0, false, 0)
	f.Add("bad tool", true, "call_7", "undeclared", []byte(`{}`), false, 0, false, 0)
	f.Add("empty id", true, "", "lookup", []byte(`{}`), false, 0, false, 0)
	f.Add("neg usage", false, "", "", []byte(nil), true, -1, true, 0)
	f.Add(strings.Repeat("a", MaxFrame-2048), false, "", "", []byte(nil), false, 0, false, 0)
	f.Add(strings.Repeat("b", MaxFrame), false, "", "", []byte(nil), false, 0, false, 0)
	f.Add("", true, "call_big", "lookup", []byte(`{"payload":"`+strings.Repeat("c", MaxFrame-1024)+`"}`), false, 0, false, 0)

	in := Input{
		Instructions: "Answer concisely.",
		Parts:        []string{"Hello"},
		Model:        modelLabel,
		MaxTokens:    1024,
		MaxTurns:     2,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}

	f.Fuzz(func(t *testing.T, text string, hasCall bool, callID, callName string, callArgs []byte, hasInTok bool, inTok int, hasOutTok bool, outTok int) {
		const maxFuzzPayload = MaxFrame + 4096
		if len(text) > maxFuzzPayload {
			text = text[:maxFuzzPayload]
		}
		if len(callID) > 512 {
			callID = callID[:512]
		}
		if len(callName) > 512 {
			callName = callName[:512]
		}
		if len(callArgs) > maxFuzzPayload {
			callArgs = callArgs[:maxFuzzPayload]
		}

		ans := Answer{Text: text}
		if hasCall {
			ans.Call = &Call{ID: callID, Name: callName, Arguments: json.RawMessage(callArgs)}
		}
		if hasInTok {
			v := inTok
			ans.Usage.Input = &v
		}
		if hasOutTok {
			v := outTok
			ans.Usage.Output = &v
		}

		wire, encErr := codec.Encode(ans)
		if encErr == nil {
			var sse string
			if err := json.Unmarshal(wire, &sse); err != nil {
				t.Fatalf("Encode(%s) returned non-string JSON: %v", profileID, err)
			}
			blocks := strings.Split(strings.TrimSuffix(sse, "\n\n"), "\n\n")
			if len(blocks) == 0 {
				t.Fatalf("Encode(%s) produced empty SSE stream", profileID)
			}
			seq := 0
			for i, blk := range blocks {
				lines := strings.Split(blk, "\n")
				if len(lines) != 2 {
					t.Fatalf("Encode(%s) SSE block %d has %d lines (possible framing break): %q", profileID, i, len(lines), blk)
				}
				kind, okE := strings.CutPrefix(lines[0], "event: ")
				dataStr, okD := strings.CutPrefix(lines[1], "data: ")
				if !okE || !okD || kind == "" {
					t.Fatalf("Encode(%s) malformed SSE block %d: %q", profileID, i, blk)
				}
				var obj map[string]any
				if err := json.Unmarshal([]byte(dataStr), &obj); err != nil {
					t.Fatalf("Encode(%s) invalid JSON in SSE block %d: %v", profileID, i, err)
				}
				if gotType, _ := obj["type"].(string); gotType != kind {
					t.Fatalf("Encode(%s) SSE block %d type %q != event %q", profileID, i, gotType, kind)
				}
				if profileID == "codex" && strings.HasPrefix(kind, "response.") {
					gotSeq, ok := obj["sequence_number"].(float64)
					if !ok || int(gotSeq) != seq {
						t.Fatalf("Encode(codex) block %d sequence_number=%v, want %d", i, obj["sequence_number"], seq)
					}
					seq++
				}
			}
			if profileID == "claude" {
				if !strings.HasPrefix(blocks[0], "event: message_start\n") || !strings.HasPrefix(blocks[len(blocks)-1], "event: message_stop\n") {
					t.Fatalf("Encode(claude) missing start/stop envelope")
				}
			} else {
				if !strings.HasPrefix(blocks[0], "event: response.created\n") || !strings.HasPrefix(blocks[len(blocks)-1], "event: response.completed\n") {
					t.Fatalf("Encode(codex) missing created/completed envelope")
				}
			}

			frame, frameErr := encodeFrame(Response{Kind: "reply", ID: 1, Body: wire, Final: ans.Call == nil})
			if len(wire) > MaxFrame {
				if !errors.Is(frameErr, ErrSize) {
					t.Fatalf("oversized encoded reply (%d bytes) returned %v, want ErrSize", len(wire), frameErr)
				}
			} else if frameErr == nil {
				if len(frame) > MaxFrame {
					t.Fatalf("encodeFrame succeeded with %d > MaxFrame", len(frame))
				}
				var decoded Response
				if err := StrictDecode(frame, &decoded); err != nil {
					t.Fatalf("encoded reply frame rejected by StrictDecode: %v", err)
				}
			}
		}

		// Also exercise exchangeLoop.inferWithHook response validation and frame-size
		// enforcement using an accepting codec wrapper around the real wireCodec.Encode.
		loop, err := newLoop(in, func(context.Context, Conversation) (Answer, CallbackError) {
			return ans, CallbackError{}
		}, func(context.Context, Call) (ToolResult, CallbackError) {
			return ToolResult{Text: "ok"}, CallbackError{}
		}, encodeOnlyCodec{wire: codec})
		if err != nil {
			t.Fatalf("newLoop: %v", err)
		}
		gotWire, loopErr := loop.inferWithHook(context.Background(), "inference", "none", json.RawMessage(`{}`), nil)
		validArgs := !hasCall || objectWithLimit(json.RawMessage(callArgs), DefaultMaxFrame) == nil
		malformed := !utf8.ValidString(text) ||
			(hasInTok && inTok < 0) ||
			(hasOutTok && outTok < 0) ||
			(!hasCall && text == "") ||
			(hasCall && (callID == "" || !utf8.ValidString(callID) || callName != "lookup" || !validArgs))
		if malformed && loopErr == nil {
			t.Fatalf("inferWithHook accepted malformed answer (hasCall=%v callID=%q callName=%q)", hasCall, callID, callName)
		}
		if loopErr == nil {
			if len(gotWire) > MaxFrame {
				t.Fatalf("inferWithHook returned %d bytes > MaxFrame", len(gotWire))
			}
			var decoded any
			if err := StrictDecode(gotWire, &decoded); err != nil {
				t.Fatalf("inferWithHook output failed StrictDecode: %v", err)
			}
		}
	})
}

type encodeOnlyCodec struct{ wire *wireCodec }

func (c encodeOnlyCodec) Verify(string, string, json.RawMessage, Conversation) error { return nil }
func (c encodeOnlyCodec) Encode(a Answer) (json.RawMessage, error)                   { return c.wire.Encode(a) }
func (c encodeOnlyCodec) ToolName(name string) string                                { return c.wire.ToolName(name) }
