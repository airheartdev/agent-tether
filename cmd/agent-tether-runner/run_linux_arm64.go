package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

func emit(event tether.Event) bool {
	raw, e := json.Marshal(event)
	if e != nil || len(raw) > tether.MaxFrame {
		return false
	}
	_, e = os.Stdout.Write(append(raw, '\n'))
	return e == nil
}
func failure(reason, category string) int {
	emit(tether.Event{Kind: "failure", Reason: reason, Category: category})
	return 1
}

func oomCount(runtime string) *uint64 {
	if runtime != "runc" {
		return nil
	}
	raw, e := os.ReadFile("/sys/fs/cgroup/memory.events")
	if e != nil {
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if s, ok := strings.CutPrefix(line, "oom_kill "); ok {
			if n, err := strconv.ParseUint(s, 10, 64); err == nil {
				return &n
			}
		}
	}
	return nil
}

func deliver(pending request, body string, deny bool) error {
	done := make(chan error, 1)
	pending.reply <- response{body, deny, done}
	select {
	case e := <-done:
		return e
	case <-time.After(time.Second):
		return tether.ErrTransport
	}
}

const refusal = `{"type":"error","error":{"type":"permission_error","message":"Request refused."}}`

func run(lease string) int {
	frames := readLines(os.Stdin)
	first, ok := <-frames
	var start tether.Start
	if !ok || first.err != nil || tether.StrictDecode(first.raw, &start) != nil || start.Kind != "start" || start.Protocol != tether.ProtocolVersion || start.Memory != 1<<30 || strconv.FormatInt(start.LeaseMillis, 10) != lease || start.Input.Validate() != nil {
		return failure("start", "")
	}
	p, digest, e := tether.LoadPolicy(start.Profile)
	if e != nil || digest != start.Policy {
		return failure("start", "")
	}
	if preflight(start.Runtime) != nil || os.Mkdir("/tmp/cli", 0700) != nil {
		return failure("sandbox", "")
	}
	httpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return failure("sandbox", "")
	}
	defer httpListener.Close()
	relayListener, err := net.Listen("unix", socket)
	if err != nil {
		return failure("sandbox", "")
	}
	defer relayListener.Close()
	requests := make(chan request)
	addr := httpListener.Addr().String()
	srv := &http.Server{Handler: listener(addr, p, requests), ReadTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	defer srv.Close()
	go srv.Serve(httpListener)
	go serveTools(relayListener, start.Input.Tools, requests)
	cmd, err := command(start, p, "http://"+addr)
	if err != nil {
		return failure("start", "")
	}
	before := oomCount(start.Runtime)
	if start.Runtime == "runc" && before == nil {
		return failure("sandbox", "")
	}
	if cmd.Start() != nil {
		return failure("sandbox", "")
	}
	exited := make(chan syscall.WaitStatus, 1)
	go func() { _ = cmd.Wait(); exited <- cmd.ProcessState.Sys().(syscall.WaitStatus) }()
	sent := false
	kill := func() {
		if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) == nil {
			sent = true
		}
	}
	defer kill()
	var pending *request
	var grace <-chan time.Time
	var late uint64
	closing := false
	wantTool := false
	id := 0
	for {
		select {
		case <-grace:
			grace = nil
			kill()
		case status := <-exited:
			if id == 0 && status.ExitStatus() == 126 {
				return failure("sandbox", "")
			}
			evidence := tether.ExitEvidence{Sent: &sent, Before: before, After: oomCount(start.Runtime)}
			if evidence.After == nil {
				evidence.Before = nil
			}
			if status.Signaled() {
				n := int(status.Signal())
				evidence.Signal = &n
			} else {
				n := status.ExitStatus()
				evidence.Code = &n
				sent = false
			}
			reason, err := evidence.Reason()
			if err != nil {
				return failure("protocol", "")
			}
			event := tether.Event{Kind: "failure", Reason: reason, Evidence: &evidence}
			if closing {
				event.Kind = "exited"
				event.Late = &late
			}
			if !emit(event) || !closing {
				return 1
			}
			return 0
		case req := <-requests:
			if closing {
				late++
				req.reply <- response{body: refusal, denied: true}
				continue
			}
			if pending != nil {
				_ = deliver(req, refusal, true)
				return failure("concurrency", "")
			}
			if req.fault != "" {
				_ = deliver(req, refusal, true)
				return failure("listener", req.fault)
			}
			if wantTool != (req.event.Kind == "tool") {
				_ = deliver(req, refusal, true)
				return failure("protocol", "")
			}
			id++
			req.event.ID = id
			if !emit(req.event) {
				return failure("listener", "size")
			}
			pending = &req
		case line, ok := <-frames:
			if !ok || line.err != nil {
				return failure("protocol", "")
			}
			reply, err := tether.DecodeResponse(line.raw)
			if err != nil {
				return failure("protocol", "")
			}
			if reply.Kind == "heartbeat" {
				if !emit(tether.Event{Kind: "ack", ID: reply.ID}) {
					return 1
				}
				continue
			}
			if pending == nil || reply.ID != id {
				return failure("protocol", "")
			}
			if reply.Kind == "refuse" {
				if deliver(*pending, refusal, true) != nil {
					return failure("protocol", "")
				}
				return failure("refused", "")
			}
			tool := pending.event.Kind == "tool"
			if reply.Stop {
				if !tool {
					return failure("protocol", "")
				}
				kill()
				if !emit(tether.Event{Kind: "stopped"}) {
					return 1
				}
				return 0
			}
			if tool && reply.Final {
				return failure("protocol", "")
			}
			var body string
			if json.Unmarshal(reply.Body, &body) != nil || bytes.Equal(reply.Body, []byte("null")) {
				return failure("protocol", "")
			}
			closing = reply.Final
			wantTool = !tool && !closing
			if closing {
				grace = time.After(750 * time.Millisecond)
			}
			if err := deliver(*pending, body, false); err != nil && !closing {
				return failure("protocol", "")
			}
			pending = nil
		}
	}
}
