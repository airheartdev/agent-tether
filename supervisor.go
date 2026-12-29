// Package agenttether supervises a single isolated agent turn. Domain adapters
// authorize inputs, validate the protocol and own all effects.
package agenttether

import (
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
	ErrConfig              = errors.New("worker requires a pinned image, deadline and finite lease")
	ErrSandbox             = errors.New("isolated worker unavailable")
	ErrLease               = errors.New("worker heartbeat expired")
	ErrLeaseCeiling        = fmt.Errorf("%w: lease renewal ceiling reached", ErrLease)
	ErrRevoked             = fmt.Errorf("%w: authority revoked", ErrLease)
	ErrFrame               = errors.New("invalid worker frame")
	errWorkerWrite         = fmt.Errorf("%w: worker input write failed", ErrSandbox)
	ErrSize                = errors.New("worker payload exceeds its bound")
	ErrOOM                 = errors.New("worker container terminated after memory exhaustion")
	ErrTerminationEvidence = errors.New("container termination evidence missing")
	ErrWorker              = errors.New("worker failed")
	ErrCompaction          = errors.New("worker attempted context reduction")
	ErrInput               = errors.New("unsupported agent input")
	ErrRequest             = errors.New("agent request differs from authorized context")
	ErrResponse            = errors.New("unsupported agent model response")
	ErrTool                = errors.New("unapproved agent tool invocation")
	ErrOutput              = errors.New("invalid agent tool projection")

	ErrLimit = errors.New("worker turn limit exceeded")
)

// MaxTurns is the default maximum model-call bound for an isolated attempt
// when Config.Limits.MaxModelCalls is zero. Configurable limits may raise or
// lower the bound up to HardMaxModelCalls (10000).
const MaxTurns = 32

// MaxFrame is the default maximum JSON frame size in bytes (256 KiB) when
// Config.Limits.MaxFrame is zero. Configurable limits allow HardMinFrame to
// HardMaxFrame (4 KiB to 16 MiB).
const MaxFrame = 256 << 10

var pinnedImage = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func encodeFrameWithLimit(frame any, maxBytes int) ([]byte, error) {
	if maxBytes < HardMinFrame || maxBytes > HardMaxFrame {
		return nil, ErrConfig
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrFrame, err)
	}
	if len(raw) > maxBytes {
		return nil, ErrSize
	}
	return raw, nil
}

// encodeFrame encodes a frame within the default MaxFrame.
func encodeFrame(frame any) ([]byte, error) {
	return encodeFrameWithLimit(frame, MaxFrame)
}

// EncodeEvent marshals a runner-to-host Event and verifies that the encoded
// JSON frame stays strictly within MaxFrame.
func EncodeEvent(event Event) ([]byte, error) {
	return encodeFrame(event)
}

const defaultWriteQueueCap = 64

// frameWriter serializes outbound wire frames onto one bounded FIFO written by
// one goroutine in order. Encode/size errors return synchronously at choice.
// No individual write is cancelled; only closing dst interrupts a blocked Write.
type frameWriter struct {
	dst      io.WriteCloser
	maxFrame int
	queue    chan []byte
	stop     chan struct{}
	closed   bool
	onFail   func(error)
	// failed holds the first write failure from before onFail is called.
	failed atomic.Pointer[error]
	// settled is closed once no write runs and none will start.
	settled chan struct{}
}

// writeSettleWait bounds how long the end of a box's output waits for the write
// that was running at that moment (frameWriter.settle).
const writeSettleWait = time.Second

func newFrameWriter(dst io.WriteCloser, maxFrame int, queueCap int, onFail func(error)) *frameWriter {
	if maxFrame <= 0 {
		maxFrame = MaxFrame
	}
	if queueCap < 1 {
		queueCap = defaultWriteQueueCap
	}
	w := &frameWriter{
		dst:      dst,
		maxFrame: maxFrame,
		queue:    make(chan []byte, queueCap),
		stop:     make(chan struct{}),
		onFail:   onFail,
		settled:  make(chan struct{}),
	}
	go w.loop()
	return w
}

func (w *frameWriter) loop() {
	err := w.writeAll()
	if err != nil {
		w.failed.Store(&err)
	}
	close(w.settled)
	if err != nil && w.onFail != nil {
		w.onFail(err)
	}
}

// writeAll writes queued frames until the writer is stopped, which returns nil,
// or a write fails.
func (w *frameWriter) writeAll() error {
	for {
		select {
		case <-w.stop:
			return nil
		default:
		}
		select {
		case <-w.stop:
			return nil
		case payload := <-w.queue:
			n, err := w.dst.Write(payload)
			if err == nil && n != len(payload) {
				err = io.ErrShortWrite
			}
			if err != nil {
				return fmt.Errorf("%w: %w", errWorkerWrite, err)
			}
		}
	}
}

// failure returns why a write failed, or nil if none has. Any goroutine may
// call it.
func (w *frameWriter) failure() error {
	if err := w.failed.Load(); err != nil {
		return *err
	}
	return nil
}

// settle stops the writer and returns why its last write failed, if it did. A
// box that goes away ends its output and fails the write that is running, in
// either order, so settle first lets that write end: until ctx ends, and for
// grace or writeSettleWait at most, whichever is shorter. Call it before the
// box is closed from this side, because a write failing on that says nothing.
func (w *frameWriter) settle(ctx context.Context, grace time.Duration) error {
	w.close()
	limit := time.NewTimer(min(grace, writeSettleWait))
	defer limit.Stop()
	select {
	case <-w.settled:
	case <-ctx.Done():
	case <-limit.C:
	}
	return w.failure()
}

func (w *frameWriter) enqueue(frame any) error {
	raw, err := encodeFrameWithLimit(frame, w.maxFrame)
	if err != nil {
		return err
	}
	// After a failed write nothing reads the queue.
	if w.closed || w.failure() != nil {
		return errWorkerWrite
	}
	payload := append(raw, '\n')
	select {
	case w.queue <- payload:
		return nil
	default:
		return errWorkerWrite
	}
}

func (w *frameWriter) close() {
	if !w.closed {
		w.closed = true
		close(w.stop)
	}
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
	// LeaseCeiling bounds cumulative lease renewals (D7). Zero keeps the
	// attempt deadline as the sole ceiling in attempt mode; session mode
	// defaults to Limits.MaxLifetime when zero.
	LeaseCeiling time.Duration
	// MaxPause bounds how long a session may remain paused before ending
	// cleanly with ShutdownIdle (default DefaultMaxPause, 30 minutes).
	MaxPause time.Duration
	Limits   Limits
}

// Equivalent rejects malformed frames before comparing JSON values.
func Equivalent(a, b json.RawMessage) bool {
	return EquivalentWithLimit(a, b, MaxFrame)
}

// EquivalentWithLimit rejects malformed frames above maxBytes before comparing
// JSON values using exact decimal equality.
func EquivalentWithLimit(a, b json.RawMessage, maxBytes int) bool {
	var x any
	if StrictDecodeWithLimit(a, &x, maxBytes) != nil {
		return false
	}
	return equivalentNormalizedWithLimit(normalizeExactJSONValue(x), b, maxBytes)
}

func equivalentNormalizedWithLimit(normA any, rawB json.RawMessage, maxBytes int) bool {
	var y any
	return StrictDecodeWithLimit(rawB, &y, maxBytes) == nil && reflect.DeepEqual(normA, normalizeExactJSONValue(y))
}

// Authority is the host's say over a run. A non-nil error from any call is a
// refusal and is final: nothing is dispatched and the lease is not extended
// afterwards. The one exception is a call the run itself cancelled through its
// context (a session Pause does this): its error is a refusal only when it is
// ErrRevoked or another ErrLease, so a host may return its transport's own
// cancellation error from a cancelled call without ending the session.
type Authority interface {
	Check(context.Context) error
	CheckLease(context.Context) error
}

// LeaseRenewer is an optional extension of Authority for lease renewal up to
// an operator-set ceiling (D7). Returning a non-nil error or non-future expiry
// revokes authority immediately.
type LeaseRenewer interface {
	RenewLease(context.Context, time.Duration) (time.Time, error)
}

type leaseController struct {
	host    Authority
	lease   time.Duration
	ceiling time.Time
	cancel  context.CancelCauseFunc

	mu       sync.Mutex
	expiry   time.Time
	gen      uint64
	timer    *time.Timer
	stopped  bool
	renewals int
	// renewSeq numbers renewal calls as they start; appliedSeq is the newest
	// one whose grant set expiry.
	renewSeq, appliedSeq uint64
	// refusal is the host's first refusal of authority, whether a lease call
	// or a full check was refused. No later answer, such as a grant from a
	// renewal that started before it, extends the expiry again, and every
	// later call fails with it, so its reason (ErrRevoked) is not lost.
	refusal error
}

func newLeaseController(host Authority, lease time.Duration, ceiling time.Time, start time.Time, cancel context.CancelCauseFunc) *leaseController {
	expiry := start.Add(lease)
	if !ceiling.IsZero() && ceiling.Before(expiry) {
		expiry = ceiling
	}
	l := &leaseController{
		host:    host,
		lease:   lease,
		ceiling: ceiling,
		cancel:  cancel,
		expiry:  expiry,
	}
	l.mu.Lock()
	l.armLocked()
	l.mu.Unlock()
	return l
}

func (l *leaseController) armLocked() {
	if l.stopped {
		return
	}
	l.gen++
	gen := l.gen
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if l.expiry.IsZero() && l.ceiling.IsZero() {
		return
	}
	deadline := l.expiry
	if !l.ceiling.IsZero() && (deadline.IsZero() || l.ceiling.Before(deadline)) {
		deadline = l.ceiling
	}
	l.timer = time.AfterFunc(max(time.Until(deadline), 0), func() {
		l.onWatchdog(gen)
	})
}

func (l *leaseController) onWatchdog(gen uint64) {
	l.mu.Lock()
	if l.stopped || l.gen != gen {
		l.mu.Unlock()
		return
	}
	cause := l.checkExpiredAtLocked(time.Now())
	if cause == nil {
		l.armLocked()
		l.mu.Unlock()
		return
	}
	cancel := l.cancel
	l.mu.Unlock()
	if cancel != nil {
		cancel(cause)
	}
}

func (l *leaseController) stop() {
	l.mu.Lock()
	l.stopped = true
	l.gen++
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	l.mu.Unlock()
}

func (l *leaseController) renewalCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.renewals
}

func (l *leaseController) checkExpiredAtLocked(now time.Time) error {
	if !l.ceiling.IsZero() && !l.ceiling.After(now) {
		return ErrLeaseCeiling
	}
	if !l.expiry.IsZero() && !l.expiry.After(now) {
		return ErrLease
	}
	return nil
}

func (l *leaseController) checkExpiredAt(now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkExpiredAtLocked(now)
}

func (l *leaseController) boundedContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}
	l.mu.Lock()
	err := l.checkExpiredAtLocked(time.Now())
	expiry := l.expiry
	l.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	var bound time.Time
	var cause error
	if !expiry.IsZero() {
		bound = expiry
		cause = ErrLease
	}
	if !l.ceiling.IsZero() && (bound.IsZero() || !l.ceiling.After(bound)) {
		bound = l.ceiling
		cause = ErrLeaseCeiling
	}
	if bound.IsZero() {
		callCtx, cancel := context.WithCancel(ctx)
		return callCtx, cancel, nil
	}
	callCtx, cancel := context.WithDeadlineCause(ctx, bound, cause)
	return callCtx, cancel, nil
}

// runAuthorityCall executes an Authority method in a separate goroutine so
// cancellation and grant/ceiling deadlines are enforced independently even if
// the implementation ignores ctx.Done().
func runAuthorityCall[T any](ctx context.Context, fn func(context.Context) (T, error)) (T, error, bool) {
	return runAuthorityCallWithAbort(ctx, ctx, fn)
}

// runAuthorityCallWithAbort runs fn(callCtx) in a separate goroutine and waits
// until either fn returns or abortCtx is done. Separating callCtx from abortCtx
// lets cooperative implementations abort promptly on non-fatal invalidation
// (such as pause or teardown cancellation of a background check) while keeping
// the caller's authorization slot occupied until uncooperative implementations
// actually return or the session/grant/ceiling abortCtx ends.
func runAuthorityCallWithAbort[T any](callCtx, abortCtx context.Context, fn func(context.Context) (T, error)) (T, error, bool) {
	if cause := context.Cause(abortCtx); cause != nil {
		var zero T
		return zero, cause, true
	}
	if cause := context.Cause(callCtx); cause != nil {
		var zero T
		return zero, cause, false
	}
	type outcome struct {
		val T
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		v, err := fn(callCtx)
		done <- outcome{val: v, err: err}
	}()
	select {
	case res := <-done:
		return res.val, res.err, false
	case <-abortCtx.Done():
		var zero T
		return zero, context.Cause(abortCtx), true
	}
}

func bridgeCancelContext(boundCtx, abortParent, cancelCtx context.Context) (context.Context, func(), error, bool) {
	if cause := context.Cause(boundCtx); cause != nil {
		return nil, func() {}, cause, true
	}
	if cancelCtx == nil || cancelCtx == abortParent {
		return boundCtx, func() {}, nil, false
	}
	if cause := context.Cause(cancelCtx); cause != nil {
		return nil, func() {}, cause, false
	}
	derived, stopDerived := context.WithCancelCause(boundCtx)
	stopBridge := context.AfterFunc(cancelCtx, func() {
		stopDerived(context.Cause(cancelCtx))
	})
	cleanup := func() {
		stopBridge()
		stopDerived(nil)
	}
	if cause := context.Cause(boundCtx); cause != nil {
		cleanup()
		return nil, func() {}, cause, true
	}
	if cause := context.Cause(cancelCtx); cause != nil {
		cleanup()
		return nil, func() {}, cause, false
	}
	return derived, cleanup, nil, false
}

func checkAuthorityBoundedAt(parent context.Context, host Authority, deadline time.Time) error {
	if cause := context.Cause(parent); cause != nil {
		return cause
	}
	callCtx := parent
	cancel := func() {}
	if d, ok := parent.Deadline(); !ok || deadline.Before(d) {
		if !deadline.After(time.Now()) {
			return ErrLease
		}
		callCtx, cancel = context.WithDeadlineCause(parent, deadline, ErrLease)
	}
	defer cancel()
	if cause := context.Cause(callCtx); cause != nil {
		return cause
	}
	_, err, canceled := runAuthorityCall(callCtx, func(c context.Context) (struct{}, error) {
		return struct{}{}, host.Check(c)
	})
	if canceled {
		return err
	}
	after := time.Now()
	if cause := context.Cause(parent); cause != nil {
		return withRefusal(cause, err)
	}
	if d, ok := parent.Deadline(); ok && !d.After(after) && !d.After(deadline) {
		// The parent's own deadline came first, or with the lease, and its
		// cause says which bound it was.
		if cause := contextSpent(parent); err != nil {
			return endedGrant(cause, err)
		} else {
			return cause
		}
	}
	if err != nil {
		if !deadline.After(after) {
			return endedGrant(ErrLease, err)
		}
		return errors.Join(ErrLease, err)
	}
	if !deadline.After(after) {
		return ErrLease
	}
	return context.Cause(parent)
}

// contextSpent returns why ctx can no longer be used: its cause once it has ended,
// and also once its deadline has passed even if the timer that ends it has not
// run yet. A result that arrives after the deadline is late whichever
// goroutine the scheduler ran first.
func contextSpent(ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		<-ctx.Done()
	}
	return context.Cause(ctx)
}

// startInstanceBounded runs starter.Start under a startup context bounded by
// the earliest of runCtx's deadline and initialLeaseDeadline, and enforces that
// bound even if a custom Starter ignores context cancellation.
func startInstanceBounded(runCtx context.Context, starter Starter, iso Isolation, initialLeaseDeadline time.Time) (Instance, error) {
	startupCtx := runCtx
	stopStartup := func() {}
	if d, ok := runCtx.Deadline(); !ok || initialLeaseDeadline.Before(d) {
		startupCtx, stopStartup = context.WithDeadlineCause(runCtx, initialLeaseDeadline, ErrLease)
	}
	defer stopStartup()

	if cause := context.Cause(startupCtx); cause != nil {
		return nil, cause
	}

	type startOutcome struct {
		instance Instance
		err      error
	}
	done := make(chan startOutcome, 1)
	go func() {
		inst, err := starter.Start(startupCtx, iso)
		done <- startOutcome{instance: inst, err: err}
	}()

	res, returned := resultBefore(startupCtx, done)
	if !returned {
		go func() {
			res := <-done
			if res.instance != nil {
				_ = res.instance.Close()
			}
		}()
		return nil, context.Cause(startupCtx)
	}
	// Removing a rejected instance may take until the startup deadline, which
	// is then not why the start failed.
	cause := context.Cause(startupCtx)
	inst, err := acceptInstance(startupCtx, res.instance, res.err)
	if err != nil {
		if cause != nil && !errors.Is(res.err, cause) {
			return nil, errors.Join(cause, err)
		}
		return nil, err
	}
	if cause := contextSpent(startupCtx); cause != nil {
		return nil, joinSecondary(cause, discardInstance(startupCtx, inst))
	}
	return inst, nil
}

// acceptInstance applies the Starter contract to what Start returned: an
// instance returned with an error is removed, and no instance without an error
// is a failure. The supervisor and the warm pool both take instances through
// it. closeCtx bounds the wait for the removal (see discardInstance).
func acceptInstance(closeCtx context.Context, inst Instance, err error) (Instance, error) {
	if err != nil {
		return nil, joinSecondary(err, discardInstance(closeCtx, inst))
	}
	if inst == nil {
		return nil, fmt.Errorf("starter returned neither an instance nor an error: %w", ErrSandbox)
	}
	return inst, nil
}

// resultBefore waits for a result on done until ctx ends. A result that is
// there by then is returned even if ctx has ended too: select picks either of
// two ready channels.
func resultBefore[T any](ctx context.Context, done <-chan T) (T, bool) {
	select {
	case res := <-done:
		return res, true
	case <-ctx.Done():
	}
	select {
	case res := <-done:
		return res, true
	default:
		var none T
		return none, false
	}
}

// errDiscardInstance reports that an instance startup rejected could not be
// removed. It is joined to the reason for the rejection.
var errDiscardInstance = errors.New("close rejected sandbox")

// discardInstance removes an instance that startup rejected: one returned
// with an error, or after the startup deadline. No caller receives a rejected
// instance, so it is closed here, and on its own goroutine so that a Close
// which blocks cannot hold startup past its deadline.
//
// A Close that fails before startupCtx ends is returned, for the caller to
// join to the reason for the rejection. Once startupCtx has ended the caller
// is not held any longer, and the result of a Close that finishes later has
// nowhere to go: startup has no reporting path that outlives its return.
func discardInstance(startupCtx context.Context, inst Instance) error {
	if inst == nil {
		return nil
	}
	closed := make(chan error, 1)
	go func() { closed <- inst.Close() }()
	if err, _ := resultBefore(startupCtx, closed); err != nil {
		return fmt.Errorf("%w %s: %w", errDiscardInstance, inst.Name(), err)
	}
	return nil
}

// dispatchAuthority is the Authority an attempt's dispatches ask. Its Check
// goes through the controller like every other authority call, so it is
// bounded by the grant and the ceiling and stops at a refusal the host has
// already given, and a host answer that arrives after the grant expired is
// not a grant.
type dispatchAuthority struct{ l *leaseController }

func (a dispatchAuthority) Check(ctx context.Context) error { return a.l.check(ctx, false) }

func (a dispatchAuthority) CheckLease(ctx context.Context) error { return a.l.check(ctx, true) }

// check is where an attempt consumes an authority answer, so it ends with the
// same test the session owner applies when it consumes one (live).
func (l *leaseController) check(ctx context.Context, leaseOnly bool) error {
	err, _ := l.checkCancellable(ctx, ctx, leaseOnly)
	if err == nil {
		err = l.live(time.Now())
	}
	return err
}

// authorityCall runs one Authority method bounded by the current grant and the
// ceiling. cancelCtx lets the caller withdraw the call without ending the
// session; aborted reports that abortParent, the grant or the ceiling ended
// instead. ran is false when the call never started.
func (l *leaseController) authorityCall(abortParent, cancelCtx context.Context, fn func(context.Context) (time.Time, error)) (until, after time.Time, err error, aborted, ran bool) {
	// A refusal is final. Once the host has refused any call, no later check
	// or renewal asks again or succeeds, whatever became of the call that was
	// refused (its caller may have withdrawn it and dropped the answer).
	if lost := l.refused(); lost != nil {
		return time.Time{}, time.Time{}, lost, false, false
	}
	boundCtx, stopBound, err := l.boundedContext(abortParent)
	if err != nil {
		return time.Time{}, time.Time{}, err, true, false
	}
	defer stopBound()
	callCtx, cleanup, err, aborted := bridgeCancelContext(boundCtx, abortParent, cancelCtx)
	if err != nil {
		return time.Time{}, time.Time{}, err, aborted, false
	}
	defer cleanup()
	// The host's answer is judged in the goroutine that receives it, before
	// any other goroutine can act on a grant: an error from a call nobody
	// cancelled is a refusal, and so is one that states the loss of authority
	// (ErrRevoked or another ErrLease) whoever cancelled the call. From that
	// moment no call succeeds and no renewal installs a grant.
	until, err, aborted = runAuthorityCallWithAbort(callCtx, boundCtx, func(c context.Context) (time.Time, error) {
		granted, callErr := fn(c)
		if callErr != nil && (errors.Is(callErr, ErrLease) || c.Err() == nil) {
			lost := callErr
			if !errors.Is(lost, ErrLease) {
				lost = errors.Join(ErrLease, lost)
			}
			l.refuse(lost)
		}
		return granted, callErr
	})
	if aborted {
		return time.Time{}, time.Time{}, l.verdict(err), true, true
	}
	after = time.Now()
	// A call that was already running when another call was refused does
	// not succeed either: its answer is older than the refusal.
	if err == nil {
		err = l.refused()
	}
	if cause := context.Cause(abortParent); cause != nil {
		return time.Time{}, after, l.verdict(cause), true, true
	}
	return until, after, err, false, true
}

// denied classifies a failed authority call. The refusal itself is latched
// where the host's answer is received (authorityCall); it is latched here too
// for a failure the controller derives itself.
// A call that failed because the grant or ceiling ran out is an abort with
// that cause; any other failure is lost authority.
func (l *leaseController) denied(err error, after time.Time) (error, bool) {
	lost, aborted := errors.Join(ErrLease, err), false
	if exp := l.checkExpiredAt(after); exp != nil {
		lost, aborted = endedGrant(exp, err), true
	}
	l.refuse(lost)
	return lost, aborted
}

// endedGrant returns why a grant ended (exp) with the answer err the host gave
// as it did. An answer that is exp itself, or says no more than that the time
// ran out, is left out. A revocation always says more, so it is never read as
// an expiry.
func endedGrant(exp, err error) error {
	timedOut := errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, ErrRevoked)
	if timedOut || err == exp || (err == ErrLease && errors.Is(exp, ErrLease)) {
		return exp
	}
	return errors.Join(exp, err)
}

// withRefusal returns why a run was cancelled, with the answer err of an
// authority call that returned as it was if that answer states a refusal.
func withRefusal(cause, err error) error {
	if errors.Is(err, ErrLease) {
		return endedGrant(cause, err)
	}
	return cause
}

// ended returns why ctx was cancelled, or nil while it was not. A refusal the
// host gave before the cancellation is part of the answer, also when the call
// that carried it has not been taken yet.
func (l *leaseController) ended(ctx context.Context) error {
	cause := context.Cause(ctx)
	if cause == nil {
		return nil
	}
	return l.verdict(cause)
}

// verdict returns err with the refusal the host has given, if any. It is the
// one rule for that: every exit of an attempt and of a session goes through it,
// so a run that failed after the host had refused it says so, whichever of its
// other ends was noticed first. It adds nothing to a clean end or to an error
// whose own cause states the same loss; a callback's failure beside that cause
// does not count.
func (l *leaseController) verdict(err error) error {
	lost := l.refused()
	if err == nil || lost == nil {
		return err
	}
	cause := initiatingCause(err)
	if errors.Is(cause, lost) || errors.Is(cause, ErrRevoked) || (errors.Is(cause, ErrLease) && !errors.Is(lost, ErrRevoked)) {
		return err
	}
	return errors.Join(err, lost)
}

// refuse latches the first refusal.
func (l *leaseController) refuse(lost error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.refusal == nil {
		l.refusal = lost
	}
}

// live reports whether the run still holds authority at now: the host has
// refused nothing and the grant and ceiling have not run out. It is the one
// test applied wherever an authority answer is consumed.
func (l *leaseController) live(now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.refusal != nil {
		return l.refusal
	}
	return l.checkExpiredAtLocked(now)
}

// refused returns the host's first refusal of any authority call, or nil.
func (l *leaseController) refused() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refusal
}

// withdrawnWithoutVerdict reports whether the caller withdrew the call (its
// cancelCtx ended while the session went on) and the result is not the host's
// verdict. A host told to stop may return anything: its own transport's
// cancellation error as readily as the context's. So a withdrawn call is a
// refusal only when the host states the loss of authority in this module's
// terms, with ErrRevoked or another ErrLease, alone or joined to the
// cancellation. Any other result of a withdrawn call is dropped, and the host
// is asked again before anything is dispatched.
func withdrawnWithoutVerdict(abortParent, cancelCtx context.Context, err error) bool {
	if cancelCtx == nil || cancelCtx == abortParent || cancelCtx.Err() == nil {
		return false
	}
	return !errors.Is(err, ErrLease)
}

func (l *leaseController) checkCancellable(abortParent, cancelCtx context.Context, leaseOnly bool) (error, bool) {
	_, after, err, aborted, ran := l.authorityCall(abortParent, cancelCtx, func(c context.Context) (time.Time, error) {
		if leaseOnly {
			return time.Time{}, l.host.CheckLease(c)
		}
		return time.Time{}, l.host.Check(c)
	})
	if !ran || aborted {
		return err, aborted
	}
	if err != nil {
		// A withdrawn call carries the host's verdict only when it says so
		// with ErrRevoked or another ErrLease (withdrawnWithoutVerdict).
		if withdrawnWithoutVerdict(abortParent, cancelCtx, err) {
			if exp := l.checkExpiredAt(after); exp != nil {
				return exp, true
			}
			return context.Cause(cancelCtx), false
		}
		return l.denied(err, after)
	}
	if exp := l.checkExpiredAt(after); exp != nil {
		return exp, true
	}
	if cause := context.Cause(abortParent); cause != nil {
		return cause, true
	}
	return nil, false
}

// renewalAnswer reads a LeaseRenewer's answer where it is received. A grant
// that does not reach into the future is the host revoking, so it is a
// refusal like any other and is latched with the rest (authorityCall).
func renewalAnswer(until time.Time, err error) (time.Time, error) {
	if err == nil && !until.After(time.Now()) {
		return until, ErrLease
	}
	return until, err
}

func (l *leaseController) renew(ctx context.Context) error {
	err, _ := l.renewCancellable(ctx, ctx)
	if err == nil {
		err = l.live(time.Now())
	}
	return err
}

// renewCancellable asks the host for a new grant: RenewLease when the host
// implements LeaseRenewer, otherwise CheckLease for one more lease period. The
// grant is capped at one lease period and at the ceiling and replaces the
// current expiry, shorter or longer. Renewals apply in the order they started,
// so a slow answer to an older call never replaces a newer grant, and once the
// host has refused the lease no answer extends it again.
func (l *leaseController) renewCancellable(abortParent, cancelCtx context.Context) (error, bool) {
	dur := l.lease
	if !l.ceiling.IsZero() {
		if rem := time.Until(l.ceiling); rem < dur {
			dur = rem
		}
	}
	l.mu.Lock()
	l.renewSeq++
	seq := l.renewSeq
	l.mu.Unlock()
	renewer, _ := l.host.(LeaseRenewer)
	until, after, err, aborted, ran := l.authorityCall(abortParent, cancelCtx, func(c context.Context) (time.Time, error) {
		if renewer != nil {
			return renewalAnswer(renewer.RenewLease(c, dur))
		}
		return time.Time{}, l.host.CheckLease(c)
	})
	if !ran || aborted {
		return err, aborted
	}
	// A withdrawn renewal installs nothing. A grant, or a failure that does
	// not state a revocation, is dropped; a stated revocation still latches
	// below.
	if withdrawnWithoutVerdict(abortParent, cancelCtx, err) {
		if exp := l.checkExpiredAt(after); exp != nil {
			return exp, true
		}
		return context.Cause(cancelCtx), false
	}
	if err != nil {
		return l.denied(err, after)
	}
	if renewer == nil {
		until = after.Add(l.lease)
	}
	// Recheck the previous grant and the ceiling now that the call has returned,
	// so a slow renewal cannot revive an already-expired grant. The clock is
	// read again under the lock: the time the call returned can be older than
	// the previous grant's expiry by the time this goroutine installs the new
	// grant, and installing it would then silence the overdue watchdog.
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		cause := context.Cause(abortParent)
		return cause, cause != nil
	}
	now := time.Now()
	if exp := l.checkExpiredAtLocked(now); exp != nil {
		return exp, true
	}
	granted := until
	if maxGrant := after.Add(l.lease); granted.After(maxGrant) {
		granted = maxGrant
	}
	if !l.ceiling.IsZero() && granted.After(l.ceiling) {
		granted = l.ceiling
	}
	if l.refusal == nil && !granted.After(now) {
		l.refusal = ErrLease
	}
	if l.refusal != nil {
		return l.refusal, false
	}
	l.renewals++
	if seq < l.appliedSeq {
		// A renewal that started later has already been applied; this older
		// answer must not replace its grant.
		return nil, false
	}
	l.appliedSeq = seq
	l.expiry = granted
	l.armLocked()
	if cause := context.Cause(abortParent); cause != nil {
		return cause, true
	}
	return nil, false
}

// maxPause is the one place the pause ceiling default is resolved.
func (cfg Config) maxPause() time.Duration {
	if cfg.MaxPause <= 0 {
		return DefaultMaxPause
	}
	return cfg.MaxPause
}

// Validate checks the immutable image and process limits before registration.
func (cfg Config) Validate() error {
	if !pinnedImage.MatchString(cfg.Image) || cfg.Heartbeat < time.Millisecond || cfg.Heartbeat >= cfg.Lease || cfg.Lease > HardMaxLease || cfg.Grace < time.Millisecond || cfg.Grace > cfg.Lease {
		return ErrConfig
	}
	if cfg.LeaseCeiling < 0 || (cfg.LeaseCeiling > 0 && (cfg.LeaseCeiling < cfg.Lease || cfg.LeaseCeiling > HardMaxLeaseCeiling)) {
		return ErrConfig
	}
	if cfg.MaxPause < 0 || cfg.MaxPause > HardMaxPause {
		return ErrConfig
	}
	return cfg.Limits.Validate()
}

type workerLeaseOp uint8

const (
	workerLeaseCheck workerLeaseOp = iota
	workerLeaseReady
	workerLeaseRenew
)

type workerLeaseReq struct {
	op    workerLeaseOp
	reply chan error
}

// workerLease owns a single worker's lease deadline on one dedicated goroutine.
// It selects on renewal/state requests, its own timer, and shutdown, samples
// time inside the owning goroutine, resets timers against absolute expiry, and
// cancels the attempt independently of I/O with no callbacks or shared mutable
// deadline state.
type workerLease struct {
	ctx         context.Context
	cancel      context.CancelCauseFunc
	lease       time.Duration
	now         func() time.Time
	reqCh       chan workerLeaseReq
	stopCh      chan struct{}
	done        chan struct{}
	stopOnce    sync.Once
	expireCause error // written only by the owning goroutine before closing done
}

func newWorkerLease(ctx context.Context, cancel context.CancelCauseFunc, lease time.Duration, nowFn func() time.Time) *workerLease {
	if nowFn == nil {
		nowFn = time.Now
	}
	w := &workerLease{
		ctx:    ctx,
		cancel: cancel,
		lease:  lease,
		now:    nowFn,
		reqCh:  make(chan workerLeaseReq),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	if ctx.Err() != nil {
		close(w.done)
		return w
	}
	if lease <= 0 {
		cancel(ErrSandbox)
		w.expireCause = context.Cause(ctx)
		close(w.done)
		return w
	}
	initialNow := nowFn()
	leaseExpiry := initialNow.Add(lease)
	timer := time.NewTimer(leaseExpiry.Sub(initialNow))
	go w.run(leaseExpiry, timer)
	return w
}

func (w *workerLease) run(leaseExpiry time.Time, timer *time.Timer) {
	defer close(w.done)
	defer timer.Stop()
	ready := false

	expire := func() error {
		timer.Stop()
		if w.ctx.Err() != nil {
			w.expireCause = context.Cause(w.ctx)
			return w.expireCause
		}
		cause := ErrSandbox
		if ready {
			cause = ErrLease
		}
		w.cancel(cause)
		w.expireCause = context.Cause(w.ctx)
		return w.expireCause
	}

	for {
		select {
		case <-w.stopCh:
			return
		case <-w.ctx.Done():
			return
		case <-timer.C:
			expire()
			return
		case req := <-w.reqCh:
			if w.ctx.Err() != nil {
				req.reply <- context.Cause(w.ctx)
				return
			}
			select {
			case <-timer.C:
				req.reply <- expire()
				return
			default:
			}
			current := w.now()
			if !current.Before(leaseExpiry) {
				req.reply <- expire()
				return
			}
			switch req.op {
			case workerLeaseCheck:
				req.reply <- nil
			case workerLeaseReady:
				ready = true
				req.reply <- nil
			case workerLeaseRenew:
				nextExpiry := current.Add(w.lease)
				rem := nextExpiry.Sub(current)
				if rem <= 0 || !timer.Stop() {
					req.reply <- expire()
					return
				}
				ready = true
				leaseExpiry = nextExpiry
				timer.Reset(rem)
				req.reply <- nil
			}
		}
	}
}

func (w *workerLease) send(op workerLeaseOp) error {
	req := workerLeaseReq{op: op, reply: make(chan error, 1)}
	select {
	case <-w.done:
		if w.expireCause != nil {
			return w.expireCause
		}
		return context.Cause(w.ctx)
	case w.reqCh <- req:
		return <-req.reply
	}
}

func (w *workerLease) check() error     { return w.send(workerLeaseCheck) }
func (w *workerLease) markReady() error { return w.send(workerLeaseReady) }
func (w *workerLease) renew() error     { return w.send(workerLeaseRenew) }

func (w *workerLease) close() {
	w.stopOnce.Do(func() {
		close(w.stopCh)
	})
	<-w.done
}

// readWorkerWithLimit keeps reading acknowledgements while a host call is in flight.
// Only a fresh response to an issued heartbeat renews the lease. Data frames
// have a separate cap so heartbeat cadence does not consume inference budget.
func readWorkerWithLimit(ctx context.Context, src io.Reader, frames chan<- Event, sent *heartbeatSequence, lease time.Duration, remaining int, maxFrame int, cancel context.CancelCauseFunc, stopBeats context.CancelFunc, egress *atomic.Uint64) error {
	return readWorkerWithClock(ctx, src, frames, sent, lease, remaining, maxFrame, cancel, stopBeats, egress, time.Now)
}

func readWorkerWithClock(ctx context.Context, src io.Reader, frames chan<- Event, sent *heartbeatSequence, lease time.Duration, remaining int, maxFrame int, cancel context.CancelCauseFunc, stopBeats context.CancelFunc, egress *atomic.Uint64, nowFn func() time.Time) error {
	return readWorkerWithOutputBudget(ctx, src, frames, sent, lease, remaining, 0, maxFrame, cancel, stopBeats, egress, nil, nil, nowFn)
}

// readWorkerWithOutputBudget is readWorkerWithClock plus code mode: a separate
// local_output frame budget (when outputRemaining > 0) and an onLocalExit hook
// run as soon as a local_exit frame is read. launched, when non-nil, is set
// once the worker proves it is running (an ack or egress frame), so the host
// can report the applied policy.
func readWorkerWithOutputBudget(ctx context.Context, src io.Reader, frames chan<- Event, sent *heartbeatSequence, lease time.Duration, remaining int, outputRemaining int64, maxFrame int, cancel context.CancelCauseFunc, stopBeats context.CancelFunc, egress *atomic.Uint64, launched *atomic.Bool, onLocalExit func(int), nowFn func() time.Time) error {
	if maxFrame == 0 {
		maxFrame = MaxFrame
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	// Before the worker answers, a stalled Docker startup is indistinguishable
	// from a missing worker. Only a running worker can lose its lease.
	watchdog := newWorkerLease(ctx, cancel, lease, nowFn)
	defer watchdog.close()
	ack := 0
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = nowFn().Add(lease)
	}
	egressBudget := int64((deadline.Sub(nowFn())-1)/time.Second) + 3
	hasOutputBudget := outputRemaining > 0
	err := scanFrames(ctx, src, maxFrame, func(msg Event, size int) (bool, error) {
		if err := watchdog.check(); err != nil {
			return false, err
		}
		if msg.Kind == "egress" {
			egressBudget--
			if egressBudget < 0 || egress == nil || msg.Count > ^uint64(0)-egress.Load() {
				return false, ErrFrame
			}
			egress.Add(msg.Count)
			if launched != nil {
				launched.Store(true)
			}
			return false, nil
		}
		if msg.Kind == "ack" {
			if !validAck(msg, size, ack, int(sent.Load())) {
				return false, ErrFrame
			}
			ack = msg.ID
			if launched != nil {
				launched.Store(true)
			}
			if err := watchdog.renew(); err != nil {
				return false, err
			}
			return false, nil
		}
		if msg.Kind == "local_output" && hasOutputBudget {
			if outputRemaining <= 0 {
				return false, ErrSize
			}
			outputRemaining--
		} else {
			if remaining <= 0 {
				return false, ErrSize
			}
			remaining--
		}
		if msg.Kind == "local_exit" && onLocalExit != nil {
			// Immediately invalidate active program authority as soon as the
			// runner's termination frame is read from the pipe, before waiting
			// for supervise to dequeue frames, so queued nested dispatches
			// cannot invoke Host.Tool after interpreter exit.
			onLocalExit(msg.ID)
		}
		if err := watchdog.markReady(); err != nil {
			return false, err
		}
		terminal := msg.Kind == "exited" || msg.Kind == "failure" || msg.Kind == "stopped"
		if terminal {
			// The worker can close stdin immediately after a terminal frame.
			// Stop sends before exposing that frame to the host.
			stopBeats()
		}
		select {
		case frames <- msg:
		case <-ctx.Done():
			return false, context.Cause(ctx)
		}
		return terminal, nil
	})
	if errors.Is(err, ErrTransport) {
		// The stream ended. An expired lease explains that better than a lost
		// transport does.
		if leaseErr := watchdog.check(); leaseErr != nil {
			return leaseErr
		}
	}
	return err
}

// The generated container name is unique to this attempt.
// Missing or expired daemon history returns ErrTerminationEvidence so callers
// can retry after container teardown or surface unattributed termination.
// The query goes only to the verified local daemon socket with an isolated
// client config, like every other docker call for this box.
func confirmedOOM(parent context.Context, name string, started time.Time, grace time.Duration, localSocket string) (bool, int, error) {
	ctx, cancel := context.WithTimeout(parent, grace)
	defer cancel()
	configDir, err := createIsolatedDockerConfig()
	if err != nil {
		return false, 0, err
	}
	defer os.RemoveAll(configDir)
	since, until := completedEventWindow(started)
	out, err := dockerCommand(ctx, localSocket, configDir, "events",
		"--since", since, "--until", until,
		"--filter", "container="+name, "--filter", "event=oom", "--filter", "event=die",
		"--format", "{{.Actor.Attributes.name}} {{.Action}} {{.Actor.Attributes.exitCode}}").Output()
	if err != nil {
		return false, 0, fmt.Errorf("read Docker events for %s: %w", name, withContextCause(ctx, err))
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
	if oom {
		return false, 0, fmt.Errorf("%w: %s reported oom without die event", ErrTerminationEvidence, name)
	}
	return false, 0, fmt.Errorf("%w: no die event for %s", ErrTerminationEvidence, name)
}

// Track issued heartbeat ids safely between the owner and frame reader.
type heartbeatSequence struct {
	mu sync.Mutex
	n  int64
}

func (s *heartbeatSequence) Load() int64 { s.mu.Lock(); defer s.mu.Unlock(); return s.n }

// issue hands queue the next id and counts it only if queue took it, so an ack
// for a heartbeat that was never queued is refused. queue must not block: a
// reader that has the ack waits here until the id is counted.
func (s *heartbeatSequence) issue(queue func(id int) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := queue(int(s.n + 1)); err != nil {
		return err
	}
	s.n++
	return nil
}
