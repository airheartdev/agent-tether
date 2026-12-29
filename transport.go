package agenttether

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// This file holds what attempt mode and session mode share below their own
// loops: the start frame's common fields, the launch, the frame scanner, the
// heartbeat ack rule, the failure-frame mapping and OOM attribution.

// startFrame fills the fields every start frame carries. The caller adds the
// attempt input or the session block.
func startFrame(p Profile, limits Limits) Start {
	start := Start{
		Kind:        "start",
		Protocol:    ProtocolVersion,
		Profile:     p.ID,
		Policy:      p.Policy,
		Runtime:     p.Runtime.Name(),
		Memory:      limits.MemoryBytes,
		LeaseMillis: p.Config.Lease.Milliseconds(),
	}
	if limits.MaxFrame != DefaultMaxFrame {
		start.MaxFrame = limits.MaxFrame
	}
	if limits.MaxPIDs != DefaultPIDs {
		start.MaxPIDs = limits.MaxPIDs
	}
	// The runner checks its /tmp mount against the size the starter was told
	// to provision, so a configured size is stated in the start frame.
	if limits.TmpfsBytes != DefaultTmpfs {
		start.TmpfsBytes = limits.TmpfsBytes
	}
	return start
}

// launch starts the profile's sandbox, bounded by the earliest of ctx, the
// guard deadline and the initial lease.
// launch starts the sandbox for p. codeMode is nil unless the attempt runs
// local code tools.
func launch(ctx context.Context, p Profile, guardDeadline, initialLeaseDeadline time.Time, codeMode *IsolationCodeMode) (Instance, error) {
	instance, err := startInstanceBounded(ctx, p.Starter, Isolation{
		Runtime:  p.Runtime,
		Image:    p.Config.Image,
		Lease:    p.Config.Lease,
		Grace:    p.Config.Grace,
		Deadline: guardDeadline,
		Limits:   p.Config.Limits,
		CodeMode: codeMode,
	}, initialLeaseDeadline)
	if err != nil {
		return nil, fmt.Errorf("launch profile %q: %w", p.ID, sandboxStartError(ctx, err))
	}
	return instance, nil
}

// attributeOOM asks the sandbox whether an unexplained transport loss was an
// out-of-memory kill. It only asks when the run itself was not cancelled.
func attributeOOM(parent, runCtx context.Context, instance Instance, grace time.Duration, err error) error {
	if !errors.Is(initiatingCause(err), ErrTransport) || runCtx.Err() != nil {
		return err
	}
	ctx, stop := context.WithTimeout(context.WithoutCancel(parent), grace)
	defer stop()
	killed, code, queryErr := instance.OOMKilled(ctx)
	if queryErr != nil {
		err = joinSecondary(err, fmt.Errorf("inspect OOM for %s: %w", instance.Name(), queryErr))
	}
	if killed && code == 137 {
		err = errors.Join(ErrOOM, err)
	}
	return err
}

// scanFrames reads newline-delimited runner frames, strictly decoded and
// bounded by maxFrame, and hands each to handle with its encoded size. It
// returns nil when handle reports the terminal frame, handle's error, ErrSize
// for an oversized frame, ErrFrame for an invalid one, and ErrTransport when
// the stream ends first.
func scanFrames(ctx context.Context, src io.Reader, maxFrame int, handle func(msg Event, size int) (terminal bool, err error)) error {
	scan := bufio.NewScanner(src)
	scan.Buffer(make([]byte, 8192), maxFrame+1)
	for scan.Scan() {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		raw := scan.Bytes()
		// The scanner's buffer starts above the smallest frame limit, so a
		// frame can exceed the limit without exhausting it.
		if len(raw) > maxFrame {
			return ErrSize
		}
		var msg Event
		if StrictDecodeWithLimit(raw, &msg, maxFrame) != nil || !msg.validEnvelope(raw) {
			return ErrFrame
		}
		terminal, err := handle(msg, len(raw))
		if err != nil {
			return err
		}
		if terminal {
			return nil
		}
	}
	if e := scan.Err(); e != nil {
		if errors.Is(e, bufio.ErrTooLong) {
			return ErrSize
		}
		return fmt.Errorf("%w: read: %w", ErrTransport, e)
	}
	return ErrTransport
}

// validAck reports whether m acknowledges the next heartbeat in sequence, one
// the host has sent, and carries nothing else.
func validAck(m Event, size, acked, sent int) bool {
	return m.ID == acked+1 && m.ID <= sent && size <= 64 && m.Name == "" && m.Reason == "" && m.Body == nil
}

// terminalFailure maps a runner failure frame to the host error. starting is
// true until the runner's first data frame; refusing is true while the host
// waits for the runner to confirm a refusal; localActive is true while a
// local code tool runs, when a sandbox failure is the sandbox's own.
func terminalFailure(event Event, starting, refusing, localActive bool, refusal error) error {
	switch event.Reason {
	case "start":
		if starting {
			return ErrStart
		}
	case "sandbox":
		if starting || localActive {
			return ErrSandbox
		}
	case "refused":
		if refusing {
			return refusal
		}
	case "protocol":
		return ErrFrame
	case "concurrency":
		return ErrConcurrent
	case "listener":
		if event.Category == "auxiliary" {
			return errors.Join(ErrListener, ErrAuxiliary)
		}
		return fmt.Errorf("%w: %s", ErrListener, event.Category)
	case "oom":
		return ErrOOM
	case "cli_exit":
		return ErrCLIExit
	}
	return ErrFrame
}

// gvisorReportsCgroupCounters reports a frame that carries cgroup memory
// counters from a gVisor run. gVisor has no guest memory counters, so such a
// frame is malformed in both modes.
func gvisorReportsCgroupCounters(m Event, runtime string) bool {
	return m.Evidence != nil && runtime == RuntimeRunsc && m.Evidence.Before != nil
}

// keepsExitEvidence reports whether a failure frame's exit evidence belongs in
// the result: only a CLI exit and an out-of-memory kill carry evidence the
// caller can act on.
func keepsExitEvidence(m Event, failErr error) bool {
	return m.Evidence != nil && (errors.Is(failErr, ErrCLIExit) || errors.Is(failErr, ErrOOM))
}
