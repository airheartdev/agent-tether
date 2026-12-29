package agenttether

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"sync"
	"time"

	"github.com/airheartdev/agent-tether/internal/telqueue"
)

type telemetryValuesContext struct {
	host   context.Context
	values context.Context
}

func (c telemetryValuesContext) Deadline() (time.Time, bool) {
	hd, hok := c.host.Deadline()
	if c.values == nil {
		return hd, hok
	}
	td, tok := c.values.Deadline()
	if !hok {
		return td, tok
	}
	if tok && td.Before(hd) {
		return td, true
	}
	return hd, true
}

func (telemetryValuesContext) Done() <-chan struct{} { return nil }
func (telemetryValuesContext) Err() error            { return nil }

func (c telemetryValuesContext) Value(key any) any {
	if c.values != nil {
		if v := c.values.Value(key); v != nil {
			return v
		}
	}
	return c.host.Value(key)
}

type hostBoundContext struct {
	telemetryValuesContext
}

func (c *hostBoundContext) Done() <-chan struct{} { return c.host.Done() }
func (c *hostBoundContext) Err() error            { return c.host.Err() }

type syncMergedContext struct {
	host   context.Context
	tel    context.Context
	merged context.Context
	cancel context.CancelCauseFunc

	mu     sync.Mutex
	done   chan struct{}
	closed bool
	err    error
}

func (c *syncMergedContext) finish(err, cause error) {
	if err == nil {
		err = context.Canceled
	}
	c.mu.Lock()
	if !c.closed {
		c.err = err
		c.cancel(cause)
		close(c.done)
		c.closed = true
	}
	c.mu.Unlock()
}

func (c *syncMergedContext) sync() {
	if cause := context.Cause(c.host); cause != nil {
		c.finish(c.host.Err(), cause)
		return
	}
	if cause := context.Cause(c.tel); cause != nil {
		c.finish(c.tel.Err(), cause)
	}
}

func (c *syncMergedContext) Deadline() (time.Time, bool) { return c.merged.Deadline() }
func (c *syncMergedContext) Done() <-chan struct{}       { c.sync(); return c.done }
func (c *syncMergedContext) Err() error {
	c.sync()
	c.mu.Lock()
	err := c.err
	c.mu.Unlock()
	return err
}
func (c *syncMergedContext) Value(key any) any { c.sync(); return c.merged.Value(key) }

func safeEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == b
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	return va.Type() == vb.Type() && va.Comparable() && vb.Comparable() && a == b
}

// bindHostContext preserves hostCtx's cancellation, cause and deadline
// independently of any detached or longer-deadline context returned by a
// telemetry hook, while exposing values (such as trace spans) and any stricter
// cancellation or deadline from telCtx.
func bindHostContext(hostCtx, telCtx context.Context) (context.Context, func()) {
	if telCtx == nil || safeEqual(hostCtx, telCtx) {
		return hostCtx, func() {}
	}
	// When telCtx has no independent Done channel (the standard OTel
	// context.WithValue case, context.Background(), or context.WithoutCancel),
	// bind directly to hostCtx.Done()/Err() with zero async cancellation lag.
	if telCtx.Done() == nil || telCtx.Done() == hostCtx.Done() {
		return &hostBoundContext{telemetryValuesContext: telemetryValuesContext{host: hostCtx, values: telCtx}}, func() {}
	}
	merged, cancel := context.WithCancelCause(telemetryValuesContext{host: hostCtx, values: telCtx})
	ctx := &syncMergedContext{
		host:   hostCtx,
		tel:    telCtx,
		merged: merged,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	if cause := context.Cause(hostCtx); cause != nil {
		ctx.finish(hostCtx.Err(), cause)
		return ctx, func() {}
	}
	if cause := context.Cause(telCtx); cause != nil {
		ctx.finish(telCtx.Err(), cause)
		return ctx, func() {}
	}
	stopHost := context.AfterFunc(hostCtx, func() {
		ctx.finish(hostCtx.Err(), context.Cause(hostCtx))
	})
	stopTel := context.AfterFunc(telCtx, func() {
		ctx.finish(telCtx.Err(), context.Cause(telCtx))
	})
	return ctx, func() {
		stopHost()
		stopTel()
		ctx.sync()
		ctx.finish(context.Canceled, nil)
	}
}

type telemetryMetadataKey struct{}
type traceparentKey struct{}

// WithTraceparent attaches a host-supplied W3C traceparent header value
// (version-traceid-parentid-flags) to ctx so telemetry spans join the host's
// trace. The traceparent stays strictly on the host and is never sent into the
// sandbox.
func WithTraceparent(ctx context.Context, traceparent string) context.Context {
	if traceparent == "" {
		return ctx
	}
	return context.WithValue(ctx, traceparentKey{}, traceparent)
}

// Traceparent returns any W3C traceparent attached to ctx via WithTraceparent.
func Traceparent(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tp, _ := ctx.Value(traceparentKey{}).(string)
	return tp
}

// WithTelemetryMetadata attaches opaque host-side attempt metadata (for example
// tenant, session, request_id or labels) to ctx for telemetry spans and metrics.
// Metadata stays strictly on the host and is never sent into the sandbox.
func WithTelemetryMetadata(ctx context.Context, meta map[string]string) context.Context {
	if len(meta) == 0 {
		return ctx
	}
	merged := TelemetryMetadata(ctx)
	if merged == nil {
		merged = make(map[string]string, len(meta))
	}
	maps.Copy(merged, meta)
	return context.WithValue(ctx, telemetryMetadataKey{}, merged)
}

// TelemetryMetadata returns a defensive copy of any host-side metadata attached
// to ctx via WithTelemetryMetadata.
func TelemetryMetadata(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	meta, _ := ctx.Value(telemetryMetadataKey{}).(map[string]string)
	if len(meta) == 0 {
		return nil
	}
	return maps.Clone(meta)
}

// AttemptStart describes an attempt when telemetry starts recording it.
// Every field is host-owned.
type AttemptStart struct {
	Profile     string
	Runtime     string
	Model       string
	Tools       []string
	Metadata    map[string]string
	Traceparent string
}

// StartupOutcome describes the content-free completion of sandbox startup.
// ErrorCategory is empty on success and otherwise a closed-set category string.
// EndedAt records the host timestamp when startup reached readiness or failed
// (captured before sandbox teardown, reader draining and OOM inspection).
type StartupOutcome struct {
	ErrorCategory string
	EndedAt       time.Time
}

// ModelCallInfo describes a dispatched model callback execution using only
// host-owned or host-validated metadata. Pre-callback refusals do not invoke
// StartModelCall.
type ModelCallInfo struct {
	ID    int
	Turn  int
	Model string
}

// ModelCallOutcome describes the result of a single model inference request.
// Aborted is true when dispatch failed or was cancelled before invoking the
// model callback. EndedAt records the host timestamp when the model call
// finished (captured before post-call refusal/limit telemetry callbacks).
// Content-derived values (including token counts) and raw error messages are
// intentionally omitted so telemetry remains content-free.
type ModelCallOutcome struct {
	Aborted         bool
	Final           bool
	HasToolCall     bool
	RefusalCategory string
	ErrorCategory   string
	EndedAt         time.Time
}

// ToolCallInfo describes a dispatched tool callback execution using the
// host-validated pending tool name. Pre-callback refusals (including
// unapproved tool names) do not invoke StartToolCall; AttemptRecorder
// implementations may still independently validate Name against
// AttemptStart.Tools.
type ToolCallInfo struct {
	ID   int
	Name string
}

func toolNames(defs []Definition) []string {
	if len(defs) == 0 {
		return nil
	}
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.Name
	}
	return out
}

// ToolCallOutcome describes the result of a single tool invocation request.
// Aborted is true when dispatch failed or was cancelled before invoking the
// tool callback. EndedAt records the host timestamp when the tool call
// finished (captured before post-call refusal/limit telemetry callbacks).
// Raw error messages are intentionally omitted so telemetry remains content-free.
type ToolCallOutcome struct {
	Aborted         bool
	Stop            bool
	RefusalCategory string
	ErrorCategory   string
	EndedAt         time.Time
}

// AttemptOutcome describes the content-free, immutable terminal summary of an
// attempt for telemetry recording. EndedAt records the host terminal timestamp
// captured before terminal telemetry callbacks (startup finish, refusals,
// limit hits and span export). It omits model text (Result.Text) and mutable
// exit-evidence pointers (Result.Evidence) so instrumentation cannot observe
// protected content or mutate terminal evidence returned to the host caller.
type AttemptOutcome struct {
	Stopped    bool
	Calls      int
	ModelCalls int
	ToolCalls  int
	Reason     string
	Late       uint64
	Egress     uint64
	EndedAt    time.Time
}

func attemptOutcome(r Result, endedAt time.Time) AttemptOutcome {
	return AttemptOutcome{
		Stopped:    r.Stopped,
		Calls:      r.Calls,
		ModelCalls: r.ModelCalls,
		ToolCalls:  r.ToolCalls,
		Reason:     r.Reason,
		Late:       r.Late,
		Egress:     r.Egress,
		EndedAt:    endedAt,
	}
}

// Telemetry is an optional instrumentation seam wired into Host.
// When Host.Telemetry is nil, telemetry is completely disabled.
type Telemetry interface {
	StartAttempt(ctx context.Context, info AttemptStart) (context.Context, AttemptRecorder)
}

// AttemptRecorder records spans and metrics for a single attempt.
// StartStartup spans from sandbox launch until the runner reaches readiness
// (first valid request leaving the starting phase) or fails during startup.
// RecordRefusal records refusal decisions across preflight, dispatch, listener
// and concurrency checks rather than confirmed wire deliveries to the sandbox.
// All failure indicators passed to AttemptRecorder hooks are closed-set error
// category strings; raw errors and exception messages are never exposed.
type AttemptRecorder interface {
	StartStartup(ctx context.Context) (context.Context, func(StartupOutcome))
	StartModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome))
	StartToolCall(ctx context.Context, info ToolCallInfo) (context.Context, func(ToolCallOutcome))
	RecordRefusal(ctx context.Context, kind, category string)
	RecordLimitHit(ctx context.Context, limit string)
	End(ctx context.Context, outcome AttemptOutcome, errorCategory string)
}

const (
	defaultTelemetryStartTimeout    = time.Second
	maxTelemetryStartTimeout        = 2 * time.Second
	defaultTelemetryShutdownTimeout = 2 * time.Second
	maxTelemetryShutdownTimeout     = 5 * time.Second
	maxTelemetryAbandonTimeout      = 100 * time.Millisecond
	maxTelemetryQueueLen            = 512
	defaultMaxTelemetryWorkers      = 8
)

var (
	hostTelemetryStartPool   = telqueue.NewPool(defaultMaxTelemetryWorkers)
	hostTelemetryEndPool     = telqueue.NewPool(defaultMaxTelemetryWorkers)
	hostTelemetryCleanupPool = telqueue.NewPool(defaultMaxTelemetryWorkers)
)

func telemetryStartTimeout(grace time.Duration) time.Duration {
	if grace <= 0 {
		return defaultTelemetryStartTimeout
	}
	if grace > maxTelemetryStartTimeout {
		return maxTelemetryStartTimeout
	}
	return grace
}

func telemetryShutdownTimeout(grace time.Duration) time.Duration {
	if grace <= 0 {
		return defaultTelemetryShutdownTimeout
	}
	if grace > maxTelemetryShutdownTimeout {
		return maxTelemetryShutdownTimeout
	}
	return grace
}

func telemetryAbandonTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout > maxTelemetryAbandonTimeout {
		return maxTelemetryAbandonTimeout
	}
	return timeout
}

func abandonRecorderAsync(rec AttemptRecorder, cleanupSlot *telqueue.Reservation) {
	ab, ok := rec.(telqueue.Abandoner)
	if !ok {
		cleanupSlot.Release()
		return
	}
	cleanupSlot.Submit(ab.AbandonTelemetry)
}

func abandonRecorder(rec AttemptRecorder, cleanupSlot *telqueue.Reservation, wait time.Duration) {
	ab, ok := rec.(telqueue.Abandoner)
	if !ok {
		cleanupSlot.Release()
		return
	}
	done := make(chan struct{})
	if !cleanupSlot.Submit(func() {
		defer close(done)
		ab.AbandonTelemetry()
	}) {
		return
	}
	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

type attemptStartResult struct {
	ctx context.Context
	rec AttemptRecorder
}

func startAttemptHook(tel Telemetry, ctx context.Context, info AttemptStart, timeout time.Duration) (context.Context, AttemptRecorder, *telqueue.Reservation, bool) {
	if tel == nil {
		return ctx, nil, nil, false
	}
	cleanupSlot, reserved := hostTelemetryCleanupPool.Reserve()
	if !reserved {
		return ctx, nil, nil, false
	}
	res, ok := telqueue.CallWithCancel(hostTelemetryStartPool, timeout, func() attemptStartResult {
		c, rec := tel.StartAttempt(ctx, info)
		return attemptStartResult{ctx: c, rec: rec}
	}, func(late attemptStartResult) {
		abandonRecorderAsync(late.rec, cleanupSlot)
	}, func() {
		cleanupSlot.Release()
	})
	if !ok {
		return ctx, nil, nil, false
	}
	if res.rec == nil {
		cleanupSlot.Release()
		return res.ctx, nil, nil, true
	}
	if _, ok := res.rec.(telqueue.Abandoner); !ok {
		cleanupSlot.Release()
		cleanupSlot = nil
	}
	return res.ctx, res.rec, cleanupSlot, true
}

type attemptTelemetry struct {
	rec          AttemptRecorder
	startTimeout time.Duration
	cleanupSlot  *telqueue.Reservation
	mu           sync.Mutex
	refusals     map[string]bool
	limits       map[string]bool
	queue        *telqueue.Queue
}

func newAttemptTelemetry(rec AttemptRecorder) *attemptTelemetry {
	var cleanupSlot *telqueue.Reservation
	if _, ok := rec.(telqueue.Abandoner); ok {
		var reserved bool
		cleanupSlot, reserved = hostTelemetryCleanupPool.Reserve()
		if !reserved {
			return nil
		}
	}
	return newAttemptTelemetryWithTimeout(rec, defaultTelemetryStartTimeout, cleanupSlot)
}

func newAttemptTelemetryWithTimeout(rec AttemptRecorder, startTimeout time.Duration, cleanupSlot *telqueue.Reservation) *attemptTelemetry {
	if rec == nil {
		cleanupSlot.Release()
		return nil
	}
	if _, ok := rec.(telqueue.Abandoner); !ok {
		cleanupSlot.Release()
		cleanupSlot = nil
	}
	if startTimeout <= 0 {
		startTimeout = defaultTelemetryStartTimeout
	}
	return &attemptTelemetry{
		rec:          rec,
		startTimeout: startTimeout,
		cleanupSlot:  cleanupSlot,
		refusals:     make(map[string]bool),
		limits:       make(map[string]bool),
		queue:        telqueue.NewQueue(hostTelemetryEndPool, maxTelemetryQueueLen),
	}
}

type startupStartResult struct {
	ctx context.Context
	end func(StartupOutcome)
}

func (t *attemptTelemetry) startStartup(ctx context.Context) (context.Context, func(StartupOutcome), bool) {
	if t == nil {
		return ctx, nil, false
	}
	res, ok := telqueue.Call(hostTelemetryStartPool, t.startTimeout, func() startupStartResult {
		c, end := t.rec.StartStartup(ctx)
		return startupStartResult{ctx: c, end: end}
	}, nil)
	if !ok {
		return ctx, nil, false
	}
	return res.ctx, res.end, true
}

type modelCallStartResult struct {
	ctx context.Context
	end func(ModelCallOutcome)
}

func (t *attemptTelemetry) startModelCall(ctx context.Context, info ModelCallInfo) (context.Context, func(ModelCallOutcome), bool) {
	if t == nil {
		return ctx, nil, false
	}
	res, ok := telqueue.Call(hostTelemetryStartPool, t.startTimeout, func() modelCallStartResult {
		c, end := t.rec.StartModelCall(ctx, info)
		return modelCallStartResult{ctx: c, end: end}
	}, nil)
	if !ok {
		return ctx, nil, false
	}
	return res.ctx, res.end, true
}

type toolCallStartResult struct {
	ctx context.Context
	end func(ToolCallOutcome)
}

func (t *attemptTelemetry) startToolCall(ctx context.Context, info ToolCallInfo) (context.Context, func(ToolCallOutcome), bool) {
	if t == nil {
		return ctx, nil, false
	}
	res, ok := telqueue.Call(hostTelemetryStartPool, t.startTimeout, func() toolCallStartResult {
		c, end := t.rec.StartToolCall(ctx, info)
		return toolCallStartResult{ctx: c, end: end}
	}, nil)
	if !ok {
		return ctx, nil, false
	}
	return res.ctx, res.end, true
}

func (t *attemptTelemetry) enqueue(fn func()) {
	if t == nil {
		return
	}
	t.queue.Enqueue(fn)
}

func (t *attemptTelemetry) closeAndWait(timeout time.Duration) {
	t.closeAndWaitFinal(nil, timeout, nil)
}

func (t *attemptTelemetry) closeAndWaitFinal(ctx context.Context, timeout time.Duration, final func()) {
	if t == nil {
		return
	}
	if t.queue.CloseAndWait(ctx, timeout, final) {
		t.cleanupSlot.Release()
		return
	}
	abandonRecorder(t.rec, t.cleanupSlot, telemetryAbandonTimeout(timeout))
}

func (t *attemptTelemetry) recordRefusalOnce(ctx context.Context, kind, category string) {
	if t == nil {
		return
	}
	key := kind + ":" + category
	t.mu.Lock()
	if t.refusals[key] {
		t.mu.Unlock()
		return
	}
	t.refusals[key] = true
	t.mu.Unlock()
	bgCtx := context.WithoutCancel(ctx)
	t.enqueue(func() {
		t.rec.RecordRefusal(bgCtx, kind, category)
	})
}

func (t *attemptTelemetry) recordLimitOnce(ctx context.Context, limit string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.limits[limit] {
		t.mu.Unlock()
		return
	}
	t.limits[limit] = true
	t.mu.Unlock()
	bgCtx := context.WithoutCancel(ctx)
	t.enqueue(func() {
		t.rec.RecordLimitHit(bgCtx, limit)
	})
}

func dispatchRefusalCategory(err error) string {
	cause := initiatingCause(err)
	switch {
	case errors.Is(cause, ErrLease):
		return "lease"
	case errors.Is(cause, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(cause, context.Canceled):
		return "canceled"
	case errors.Is(cause, ErrTeardown):
		return "other"
	default:
		return refusalCategory(err)
	}
}

func (t *attemptTelemetry) recordDispatchRefusal(ctx context.Context, kind string, err error) string {
	cat := dispatchRefusalCategory(err)
	if t == nil {
		return cat
	}
	t.recordRefusalOnce(ctx, kind, cat)
	t.recordErrorLimits(ctx, err)
	return cat
}

func preflightRefusalCategory(err error) string {
	cause := initiatingCause(err)
	switch {
	case cause == nil:
		return "other"
	case errors.Is(cause, ErrConfig):
		return "config"
	case errors.Is(cause, ErrInput),
		errors.Is(cause, ErrToolName),
		errors.Is(cause, ErrDuplicateTool),
		errors.Is(cause, ErrToolSchema),
		errors.Is(cause, ErrUnicode):
		return "input"
	case errors.Is(cause, ErrAttachmentCount):
		return "attachment_count"
	case errors.Is(cause, ErrAttachmentSize):
		return "attachment_size"
	case errors.Is(cause, ErrAttachmentTotalSize):
		return "attachment_total_size"
	case errors.Is(cause, ErrSize):
		return "size"
	case errors.Is(cause, ErrLease):
		return "lease"
	case errors.Is(cause, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(cause, context.Canceled):
		return "canceled"
	case errors.Is(cause, ErrFrame),
		errors.Is(cause, ErrValues):
		return "frame"
	default:
		return "other"
	}
}

func (t *attemptTelemetry) recordPreflightRefusal(ctx context.Context, err error) {
	if t == nil || err == nil {
		return
	}
	t.recordRefusalOnce(ctx, "preflight", preflightRefusalCategory(err))
	t.recordErrorLimits(ctx, err)
}

func safePreflightRuntime(runtime string) string {
	if runtime == "runc" || runtime == "runsc" {
		return runtime
	}
	return ""
}

func (t *attemptTelemetry) recordTerminalFailure(ctx context.Context, event Event, err error) {
	if t == nil {
		return
	}
	switch {
	case event.Reason == "listener" && errors.Is(err, ErrListener):
		t.recordRefusalOnce(ctx, "listener", event.Category)
		if event.Category == "size" {
			t.recordLimitOnce(ctx, "frame_size")
		}
	case event.Reason == "concurrency" && errors.Is(err, ErrConcurrent):
		t.recordRefusalOnce(ctx, "concurrency", "concurrency")
		t.recordLimitOnce(ctx, "concurrency")
	}
}

type causeWrapper struct {
	outer error
	inner error
}

func (e causeWrapper) Error() string { return "" }
func (e causeWrapper) Unwrap() error { return e.inner }
func (e causeWrapper) Is(target error) bool {
	if target == nil {
		return false
	}
	if x, ok := e.outer.(interface{ Is(error) bool }); ok && x.Is(target) {
		return true
	}
	return safeEqual(e.outer, target)
}

// initiatingCause returns an internal error view of err that excludes
// AttemptError.Callback branches and secondary failures while preserving
// sentinel matching on initiating host/supervisor causes. It is strictly
// internal and must never be passed to telemetry hooks; hooks receive only
// closed-set error categories.
func initiatingCause(err error) error {
	cause, _ := pruneError(err, func(e error) (error, bool) {
		switch e := e.(type) {
		case *AttemptError:
			return initiatingCause(e.Cause), true
		case *secondaryError:
			return nil, true
		}
		return nil, false
	})
	return cause
}

// errorCategory maps an arbitrary error to a closed-set telemetry category
// without ever reading err.Error() so credentials, prompts, wrapped messages
// and payloads cannot leak into recorder hooks or exported telemetry.
// Independent callback errors on AttemptError.Callback are excluded so
// provider/tool failures are not misclassified as host errors.
func errorCategory(err error) string {
	if err == nil {
		return ""
	}
	cause := initiatingCause(err)
	switch {
	case cause == nil:
		return "internal"
	case errors.Is(cause, ErrConfig):
		return "config"
	case errors.Is(cause, ErrInput),
		errors.Is(cause, ErrToolName),
		errors.Is(cause, ErrDuplicateTool),
		errors.Is(cause, ErrToolSchema):
		return "input"
	case errors.Is(cause, ErrOOM):
		return "oom"
	case errors.Is(cause, ErrLease):
		return "lease"
	case errors.Is(cause, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(cause, context.Canceled):
		return "canceled"
	case errors.Is(cause, ErrSandbox):
		return "sandbox"
	case errors.Is(cause, ErrStart):
		return "start"
	case errors.Is(cause, ErrCompaction):
		return "compaction"
	case errors.Is(cause, ErrAuxiliary):
		return "auxiliary"
	case errors.Is(cause, ErrLimit):
		return "limit"
	case errors.Is(cause, ErrAttachmentCount):
		return "attachment_count"
	case errors.Is(cause, ErrAttachmentSize):
		return "attachment_size"
	case errors.Is(cause, ErrAttachmentTotalSize):
		return "attachment_total_size"
	case errors.Is(cause, ErrSize):
		return "size"
	case errors.Is(cause, ErrProvider):
		return "provider"
	case errors.Is(cause, ErrResponse):
		return "response"
	case errors.Is(cause, ErrTool):
		return "tool"
	case errors.Is(cause, ErrOutput):
		return "output"
	case errors.Is(cause, ErrRequest):
		return "request"
	case errors.Is(cause, ErrListener):
		return "listener"
	case errors.Is(cause, ErrConcurrent):
		return "concurrency"
	case errors.Is(cause, ErrFrame),
		errors.Is(cause, ErrUnicode),
		errors.Is(cause, ErrDepth),
		errors.Is(cause, ErrValues),
		errors.Is(cause, ErrTrailing),
		errors.Is(cause, ErrDuplicate),
		errors.Is(cause, ErrUnknown),
		errors.Is(cause, ErrAmbiguous),
		errors.Is(cause, ErrDelimiter):
		return "frame"
	case errors.Is(cause, ErrCLIExit):
		return "cli_exit"
	case errors.Is(cause, ErrTransport):
		return "transport"
	case errors.Is(cause, ErrTeardown):
		return "teardown"
	case errors.Is(cause, ErrCallback):
		return "callback"
	case errors.Is(cause, ErrWorker):
		return "worker"
	default:
		return "internal"
	}
}

func startupErrorCategory(err error) string {
	cat := errorCategory(err)
	if cat == "internal" {
		return "sandbox"
	}
	return cat
}

func (t *attemptTelemetry) recordErrorLimits(ctx context.Context, err error) {
	if t == nil || err == nil {
		return
	}
	cause := initiatingCause(err)
	if cause == nil {
		return
	}
	if errors.Is(cause, ErrLimit) {
		t.recordLimitOnce(ctx, "turns")
	}
	if errors.Is(cause, ErrSize) {
		t.recordLimitOnce(ctx, "frame_size")
	}
	if errors.Is(cause, ErrAttachmentCount) {
		t.recordLimitOnce(ctx, "attachment_count")
	}
	if errors.Is(cause, ErrAttachmentSize) {
		t.recordLimitOnce(ctx, "attachment_size")
	}
	if errors.Is(cause, ErrAttachmentTotalSize) {
		t.recordLimitOnce(ctx, "attachment_total_size")
	}
	if errors.Is(cause, ErrConcurrent) {
		t.recordLimitOnce(ctx, "concurrency")
	}
	if errors.Is(cause, ErrOOM) {
		t.recordLimitOnce(ctx, "oom")
	}
	if errors.Is(cause, ErrLease) {
		t.recordLimitOnce(ctx, "lease")
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		t.recordLimitOnce(ctx, "deadline")
	}
}

func (t *attemptTelemetry) recordTerminal(ctx context.Context, outcome AttemptOutcome, err error) {
	if t == nil {
		return
	}
	t.recordErrorLimits(ctx, err)
	if outcome.Reason == "oom" {
		t.recordLimitOnce(ctx, "oom")
	}
	if outcome.Egress > 0 {
		t.recordLimitOnce(ctx, "egress")
	}
}
