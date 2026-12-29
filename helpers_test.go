package agenttether

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Helpers only tests use: default-limit shorthands for production
// constructors and a direct, unqueued frame writer.

func newCallLedger() *callLedger {
	return newCallLedgerWithLimits(defaultMaxLedgerPendingEntries, max(4*DefaultMaxFrame, 1<<20), defaultMaxLedgerSeenIDs)
}

func claimLedgerRaw(l *callLedger, name string, args json.RawMessage, maxFrame int) (Call, ToolClaimMismatch, bool) {
	reqObj, argsHash, err := decodeCanonicalObject(args, maxFrame)
	if err != nil {
		return Call{}, ToolMismatchInvalidBody, false
	}
	return l.claim(name, reqObj, argsHash, maxFrame)
}

func (l *callLedger) outstandingCount() int {
	if l == nil {
		return 0
	}
	return l.pendingEntries
}

func (f *callbackFence) snapshotLateFaults() []error {
	return f.lateFaultsOr(nil)
}

func newLoop(in Input, model Model, tool Tool, codec Codec) (*exchangeLoop, error) {
	return newLoopWithLimits(in, model, tool, codec, Limits{})
}

type pipe struct {
	mu       sync.Mutex
	stdin    io.WriteCloser
	maxFrame int
}

func (p *pipe) limit() int {
	if p.maxFrame > 0 {
		return p.maxFrame
	}
	return MaxFrame
}

func (p *pipe) send(frame any) error {
	raw, err := encodeFrameWithLimit(frame, p.limit())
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

func readWorker(ctx context.Context, src io.Reader, frames chan<- Event, sent *heartbeatSequence, lease time.Duration, remaining int, cancel context.CancelCauseFunc, stopBeats context.CancelFunc, egress *atomic.Uint64, launched *atomic.Bool) error {
	return readWorkerWithOutputBudget(ctx, src, frames, sent, lease, remaining, 0, MaxFrame, cancel, stopBeats, egress, launched, nil, time.Now)
}

// dispatchAuthorityForTest builds the controller-backed authority a dispatch
// takes, for a test that calls dispatch or a code-mode tool call directly
// instead of through supervise. The host is named by the test; the lease is
// long enough not to expire in it.
func dispatchAuthorityForTest(t testing.TB, host Authority) dispatchAuthority {
	t.Helper()
	return dispatchAuthority{leaseControllerForTest(t, host)}
}

// leaseControllerForTest builds the lease controller a session owner or a
// dispatch always has in production, for a test that assembles one by hand.
// The host is named by the test; the lease outlasts it.
func leaseControllerForTest(t testing.TB, host Authority) *leaseController {
	t.Helper()
	lc := newLeaseController(host, time.Minute, time.Time{}, time.Now(), func(error) {})
	t.Cleanup(lc.stop)
	return lc
}

// Runtimes for in-package tests. Production code gets a runtime other than
// gVisor only from RuntimePolicy.Admit; these skip admission so a test can
// build a box description without the process environment mattering.
var (
	runscForTest       = AdmittedRuntime{}
	runcForTest        = AdmittedRuntime{kind: runtimeHostKernel}
	insecureDevForTest = AdmittedRuntime{kind: runtimeUnisolated}
)

// runtimeForTest maps a runtime name to its admitted value without asking
// admission, so a test can describe a box the production rule would refuse.
func runtimeForTest(name string) AdmittedRuntime {
	switch name {
	case RuntimeRunc:
		return runcForTest
	case RuntimeInsecureDev:
		return insecureDevForTest
	default:
		return runscForTest
	}
}
