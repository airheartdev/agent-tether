// Package agenttether supervises a single isolated agent turn. Domain adapters
// authorize inputs, validate the protocol and own all effects.
package agenttether

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strconv"

	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrConfig      = errors.New("worker requires a pinned image, deadline and finite lease")
	ErrSandbox     = errors.New("isolated worker unavailable")
	ErrLease       = errors.New("worker heartbeat expired")
	ErrFrame       = errors.New("invalid worker frame")
	errWorkerWrite = fmt.Errorf("%w: worker input write failed", ErrSandbox)
	ErrSize        = errors.New("worker payload exceeds its bound")
	ErrOOM         = errors.New("worker container terminated after memory exhaustion")
	ErrWorker      = errors.New("worker failed")
	ErrCompaction  = errors.New("worker attempted context reduction")
	ErrInput       = errors.New("unsupported agent input")
	ErrRequest     = errors.New("agent request differs from authorized context")
	ErrResponse    = errors.New("unsupported agent model response")
	ErrTool        = errors.New("unapproved agent tool invocation")
	ErrOutput      = errors.New("invalid agent tool projection")

	ErrLimit = errors.New("worker turn limit exceeded")
)

// MaxTurns is the absolute bound for any domain in an isolated attempt.
const MaxTurns = 32

const MaxFrame = 256 << 10

var pinnedImage = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type pipe struct {
	mu    sync.Mutex
	stdin io.WriteCloser
}

func encodeFrame(frame any) ([]byte, error) {
	raw, err := json.Marshal(frame)
	if err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrFrame, err)
	}
	if len(raw) > MaxFrame {
		return nil, ErrSize
	}
	return raw, nil
}
func (p *pipe) send(frame any) error {
	raw, err := encodeFrame(frame)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n, err := p.stdin.Write(append(raw, '\n'))
	if err == nil && n != len(raw)+1 {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errWorkerWrite, err)
	}
	return nil
}

func workerInput(cmd *exec.Cmd, grace time.Duration) (io.WriteCloser, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: stdin: %w", ErrSandbox, err)
	}
	// Close the host stream on cancellation even while a
	// responder is blocked. Killing the Docker client first can leave stdin
	// open in the container. WaitDelay bounds an unresponsive client.
	cmd.Cancel = func() error {
		err := stdin.Close()
		if errors.Is(err, os.ErrClosed) {
			return nil
		}
		return err
	}
	cmd.WaitDelay = grace
	return stdin, nil
}

// Config identifies a prebuilt, immutable worker. The caller must supply a deadline.
type Config struct {
	Image                   string
	Heartbeat, Lease, Grace time.Duration
}

// Equivalent rejects malformed frames before comparing JSON values.
func Equivalent(a, b json.RawMessage) bool {
	var x, y any
	return StrictDecode(a, &x) == nil && StrictDecode(b, &y) == nil && reflect.DeepEqual(normalizeExactJSONValue(x), normalizeExactJSONValue(y))
}

type Authority interface {
	Check(context.Context) error
	CheckLease(context.Context) error
}

// Validate checks the immutable image and process limits before registration.
func (cfg Config) Validate() error {
	if !pinnedImage.MatchString(cfg.Image) || cfg.Heartbeat < time.Millisecond || cfg.Heartbeat >= cfg.Lease || cfg.Lease > 5*time.Minute || cfg.Grace < time.Millisecond || cfg.Grace > cfg.Lease {
		return ErrConfig
	}
	return nil
}

// readWorker keeps reading acknowledgements while a host call is in flight.
// Only a fresh response to an issued heartbeat renews the lease. Data frames
// have a separate cap so heartbeat cadence does not consume inference budget.
func readWorker(ctx context.Context, src io.Reader, frames chan<- Event, sent *heartbeatSequence, lease time.Duration, remaining int, cancel context.CancelCauseFunc, stopBeats context.CancelFunc, egress *atomic.Uint64) error {
	// Before the worker answers, a stalled Docker startup is indistinguishable
	// from a missing worker. Only a running worker can lose its lease.
	var ready atomic.Bool
	watchdog := time.AfterFunc(lease, func() {
		if ctx.Err() != nil {
			return
		}
		if !ready.Load() {
			cancel(ErrSandbox)
			return
		}
		cancel(ErrLease)
	})
	var timerMu sync.Mutex
	stopWatch := context.AfterFunc(ctx, func() {
		timerMu.Lock()
		defer timerMu.Unlock()
		watchdog.Stop()
	})
	defer stopWatch()
	defer watchdog.Stop()
	scan := bufio.NewScanner(src)
	scan.Buffer(make([]byte, 8192), MaxFrame+1)
	ack := 0
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(lease)
	}
	egressBudget := int64((time.Until(deadline)-1)/time.Second) + 3
	for scan.Scan() {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		var msg Event
		if StrictDecode(scan.Bytes(), &msg) != nil || !msg.validEnvelope(scan.Bytes()) {
			return ErrFrame
		}
		if msg.Kind == "egress" {
			egressBudget--
			if egressBudget < 0 || egress == nil || msg.Count > ^uint64(0)-egress.Load() {
				return ErrFrame
			}
			egress.Add(msg.Count)
			continue
		}
		if msg.Kind == "ack" {
			if msg.ID != ack+1 || int64(msg.ID) > sent.Load() || len(scan.Bytes()) > 64 || msg.Name != "" || msg.Reason != "" || msg.Body != nil {
				return ErrFrame
			}
			ack = msg.ID
			ready.Store(true)
			timerMu.Lock()
			if ctx.Err() == nil {
				watchdog.Reset(lease)
			}
			timerMu.Unlock()
			continue
		}
		if remaining <= 0 {
			return ErrSize
		}
		remaining--
		terminal := msg.Kind == "exited" || msg.Kind == "failure" || msg.Kind == "stopped"
		if terminal {
			// The worker can close stdin immediately after a terminal frame.
			// Stop sends before exposing that frame to the host.
			stopBeats()
		}
		ready.Store(true)
		select {
		case frames <- msg:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		if terminal {
			return nil
		}
	}
	if e := scan.Err(); e != nil {
		if errors.Is(e, bufio.ErrTooLong) {
			return ErrSize
		}
		return fmt.Errorf("%w: read: %w", ErrFrame, e)
	}
	return ErrTransport
}

// The generated container name is unique to this attempt.
// Missing or expired daemon history leaves the interruption unattributed.
func confirmedOOM(parent context.Context, name string, started time.Time, grace time.Duration) (bool, int, error) {
	ctx, cancel := context.WithTimeout(parent, grace)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "events",
		"--since", started.Format(time.RFC3339Nano), "--until", time.Now().UTC().Format(time.RFC3339Nano),
		"--filter", "container="+name, "--filter", "event=oom", "--filter", "event=die",
		"--format", "{{.Actor.Attributes.name}} {{.Action}} {{.Actor.Attributes.exitCode}}").Output()
	if err != nil {
		return false, 0, fmt.Errorf("read Docker events for %s: %w", name, err)
	}
	return termination(out, name)
}

func oomTermination(events []byte, name string) bool {
	oom, code, err := termination(events, name)
	return err == nil && oom && code == 137
}
func termination(events []byte, name string) (bool, int, error) {
	oom := false
	for line := range bytes.Lines(events) {
		fields := bytes.Fields(line)
		if len(fields) < 2 || string(fields[0]) != name {
			continue
		}
		switch string(fields[1]) {
		case "oom":
			oom = true
		case "die":
			if len(fields) != 3 {
				return false, 0, ErrFrame
			}
			code, err := strconv.Atoi(string(fields[2]))
			if err != nil {
				return false, 0, fmt.Errorf("decode exit status for %s: %w", name, err)
			}
			return oom, code, nil
		}
	}
	return false, 0, nil
}

// Serialize acknowledgement validation with the completion of a heartbeat write.
type heartbeatSequence struct {
	mu sync.Mutex
	n  int64
}

func (s *heartbeatSequence) Load() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.n }
func (s *heartbeatSequence) send(channel *pipe) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := channel.send(Response{Kind: "heartbeat", ID: int(s.n + 1)}); err != nil {
		return err
	}
	s.n++
	return nil
}
