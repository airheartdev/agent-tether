// Command c1harness runs a local C1 Unix-socket HTTP+JSON service backed by
// AgentTether's real Host, SessionHost, wireCodec, callLedger, Seed, Usage,
// and C7 error classification with an in-memory Protocol 1 guest simulator for
// cross-language (Python / TypeScript) conformance testing without Docker.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/service"
)

type harnessAttemptCodec struct{}

func (harnessAttemptCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	if route != "/v1/messages" {
		return tether.ErrAuxiliary
	}
	return nil
}

func (harnessAttemptCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}

func (harnessAttemptCodec) ToolName(name string) string { return name }

type pipeInst struct {
	name      string
	hostR     *io.PipeReader
	hostW     *io.PipeWriter
	guestR    *io.PipeReader
	guestW    *io.PipeWriter
	closeOnce sync.Once
}

func newPipeInst(name string) *pipeInst {
	hr, gw := io.Pipe()
	gr, hw := io.Pipe()
	return &pipeInst{name: name, hostR: hr, hostW: hw, guestR: gr, guestW: gw}
}

func (p *pipeInst) Read(b []byte) (int, error)                   { return p.hostR.Read(b) }
func (p *pipeInst) Write(b []byte) (int, error)                  { return p.hostW.Write(b) }
func (p *pipeInst) Name() string                                 { return p.name }
func (p *pipeInst) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }
func (p *pipeInst) Close() error {
	p.closeOnce.Do(func() {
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

func writeEvent(w io.Writer, ev tether.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = w.Write(append(b, '\n'))
}

func runAttemptGuest(inst *pipeInst, scan *bufio.Scanner, start tether.Start) {

	if start.Input.Instructions == "ATTEMPT_REPLAY_SEEDED_TOOL" {
		for _, m := range start.Input.Seed {
			if len(m.ToolCalls) > 0 {
				tc := m.ToolCalls[0]
				writeEvent(inst.guestW, tether.Event{Kind: "tool", ID: 1, Name: tc.Name, Body: tc.Arguments})
				for scan.Scan() {
					var r tether.Response
					if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "refuse" {
						writeEvent(inst.guestW, tether.Event{Kind: "failure", Reason: "refused"})
						return
					}
				}
				return
			}
		}
	}

	reqID := 1
	writeEvent(inst.guestW, tether.Event{
		Kind:  "infer",
		ID:    reqID,
		Route: "/v1/messages",
		Query: "none",
		Body:  json.RawMessage(`{}`),
	})

	for scan.Scan() {
		var r tether.Response
		if json.Unmarshal(scan.Bytes(), &r) != nil {
			continue
		}
		switch r.Kind {
		case "heartbeat":
			writeEvent(inst.guestW, tether.Event{Kind: "ack", ID: r.ID})
		case "refuse":
			writeEvent(inst.guestW, tether.Event{Kind: "failure", Reason: "refused"})
			return
		case "reply":
			if r.Stop {
				writeEvent(inst.guestW, tether.Event{Kind: "stopped"})
				return
			}
			if r.Final {
				code := 0
				sent := false
				late := uint64(0)
				writeEvent(inst.guestW, tether.Event{
					Kind:     "exited",
					Reason:   "cli_exit",
					Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent},
					Late:     &late,
				})
				return
			}
			var inner string
			if json.Unmarshal(r.Body, &inner) != nil {
				continue
			}
			var ans tether.Answer
			if json.Unmarshal([]byte(inner), &ans) == nil && ans.Call != nil {
				reqID++
				writeEvent(inst.guestW, tether.Event{
					Kind: "tool",
					ID:   reqID,
					Name: ans.Call.Name,
					Body: ans.Call.Arguments,
				})
			} else {
				reqID++
				writeEvent(inst.guestW, tether.Event{
					Kind:  "infer",
					ID:    reqID,
					Route: "/v1/messages",
					Query: "none",
					Body:  json.RawMessage(`{}`),
				})
			}
		}
	}
}

func makeClaudeSessionBody(model string, maxTokens int, userText string) json.RawMessage {
	body := map[string]any{
		"model":      model,
		"max_tokens": maxTokens,
		"system": []map[string]any{
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.346.abc123; cc_entrypoint=sdk-cli;"},
		},
		"messages": []map[string]any{
			{"role": "user", "content": userText},
		},
	}
	b, _ := json.Marshal(body)
	return b
}

func runSessionGuest(inst *pipeInst, scan *bufio.Scanner, start tether.Start, sc tether.SessionCodec) {
	s := start.Session

	if s.Instructions == "SESSION_REPLAY_SEEDED_TOOL" {
		for _, m := range s.Seed {
			if len(m.ToolCalls) > 0 {
				tc := m.ToolCalls[0]
				writeEvent(inst.guestW, tether.Event{Kind: "tool", ID: 1, Name: tc.Name, Body: tc.Arguments})
				for scan.Scan() {
					var r tether.Response
					if json.Unmarshal(scan.Bytes(), &r) == nil && r.Kind == "refuse" {
						writeEvent(inst.guestW, tether.Event{Kind: "failure", Reason: "refused"})
						return
					}
				}
				return
			}
		}
	}

	reqID := 0
	lastMsgID := 0
	pendingTools := 0
	pendingKind := map[int]string{}
	history := []string{}
	if len(s.Seed) > 0 {
		history = append(history, tether.RenderSeed(s.Seed))
	}

	sendInfer := func(text string) {
		reqID++
		history = append(history, text)
		pendingKind[reqID] = "infer"
		writeEvent(inst.guestW, tether.Event{
			Kind:  "infer",
			ID:    reqID,
			Route: "/v1/messages",
			Query: "beta",
			Body:  makeClaudeSessionBody(s.Model, s.MaxTokens, strings.Join(history, "\n")),
		})
	}

	if len(s.Parts) > 0 {
		sendInfer(strings.Join(s.Parts, "\n"))
	} else {
		zero := 0
		writeEvent(inst.guestW, tether.Event{Kind: "turn_idle", LastMessageID: &zero, Active: &zero, Status: string(tether.TurnReady)})
	}

	for scan.Scan() {
		var r tether.Response
		if json.Unmarshal(scan.Bytes(), &r) != nil {
			continue
		}
		switch r.Kind {
		case "heartbeat":
			writeEvent(inst.guestW, tether.Event{Kind: "ack", ID: r.ID})
		case "refuse":
			writeEvent(inst.guestW, tether.Event{Kind: "failure", Reason: "refused"})
			return
		case "shutdown":
			code := 0
			sent := false
			late := uint64(0)
			writeEvent(inst.guestW, tether.Event{
				Kind:     "exited",
				Reason:   "cli_exit",
				Evidence: &tether.ExitEvidence{Code: &code, Sent: &sent},
				Late:     &late,
			})
			return
		case "message":
			lastMsgID = r.ID
			sendInfer(strings.Join(r.Parts, "\n"))
		case "request_error":
			delete(pendingKind, r.ID)
			zero := 0
			mid := lastMsgID
			writeEvent(inst.guestW, tether.Event{Kind: "turn_idle", LastMessageID: &mid, Active: &zero, Status: string(tether.TurnFailed)})
		case "reply":
			kind := pendingKind[r.ID]
			delete(pendingKind, r.ID)
			if kind == "infer" {
				calls, err := sc.ExtractToolCalls(r.Body, s.Tools)
				if err == nil && len(calls) > 0 {
					pendingTools = len(calls)
					for _, c := range calls {
						reqID++
						pendingKind[reqID] = "tool"
						writeEvent(inst.guestW, tether.Event{
							Kind: "tool",
							ID:   reqID,
							Name: c.Name,
							Body: c.Arguments,
						})
					}
					continue
				}
				zero := 0
				mid := lastMsgID
				writeEvent(inst.guestW, tether.Event{Kind: "turn_idle", LastMessageID: &mid, Active: &zero, Status: string(tether.TurnCompleted)})
			} else if kind == "tool" {
				var out string
				_ = json.Unmarshal(r.Body, &out)
				pendingTools--
				if pendingTools <= 0 {
					sendInfer("tool_result:" + out)
				}
			}
		}
	}
}

func main() {
	socketPath := flag.String("socket", "", "Unix socket path")
	maxEventBytes := flag.Int("max-event-bytes", 0, "optional MaxEventBytes bound")
	flag.Parse()
	if *socketPath == "" {
		fmt.Fprintln(os.Stderr, "missing -socket")
		os.Exit(2)
	}

	srv, err := service.New(service.Options{
		SocketPath:    *socketPath,
		MaxEventBytes: *maxEventBytes,
		ProfileLoader: func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			p, err := tether.Builtin(id, runtime, model, cfg)
			if err != nil {
				return tether.Profile{}, err
			}
			realSC, _ := p.Codec.(tether.SessionCodec)
			// Wrap codec so attempt mode uses harnessAttemptCodec while session mode uses real wireCodec!
			p.Codec = &dualCodec{attempt: harnessAttemptCodec{}, session: realSC}
			p.Starter = starterFunc(func(ctx context.Context, iso tether.Isolation) (tether.Instance, error) {
				inst := newPipeInst("c1-harness")
				go func() {
					scan := bufio.NewScanner(inst.guestR)
					scan.Buffer(make([]byte, 8192), tether.HardMaxFrame+1024)
					if !scan.Scan() {
						return
					}
					var start tether.Start
					if json.Unmarshal(scan.Bytes(), &start) != nil {
						return
					}
					if start.Session != nil {
						runSessionGuest(inst, scan, start, realSC)
					} else {
						runAttemptGuest(inst, scan, start)
					}
				}()
				return inst, nil
			})
			return p, nil
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start harness: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()

	fmt.Println("READY")
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
}

type dualCodec struct {
	attempt tether.Codec
	session tether.SessionCodec
}

func (d *dualCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	return d.attempt.Verify(route, query, body, expected)
}
func (d *dualCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	return d.attempt.Encode(a)
}
func (d *dualCodec) ToolName(name string) string {
	return d.attempt.ToolName(name)
}
func (d *dualCodec) VerifySession(route, query string, body json.RawMessage, in tether.SessionInput) (tether.VerifiedRequest, error) {
	return d.session.VerifySession(route, query, body, in)
}
func (d *dualCodec) EncodeSession(resp tether.SessionModelResponse) (json.RawMessage, error) {
	return d.session.EncodeSession(resp)
}
func (d *dualCodec) ExtractToolCalls(rawBody json.RawMessage, tools []tether.Definition) ([]tether.Call, error) {
	return d.session.ExtractToolCalls(rawBody, tools)
}
func (d *dualCodec) ExtractUsage(rawBody json.RawMessage, maxFrame int) (tether.Usage, bool) {
	if u, ok := d.session.(tether.UsageExtractor); ok {
		return u.ExtractUsage(rawBody, maxFrame)
	}
	return tether.Usage{}, false
}
