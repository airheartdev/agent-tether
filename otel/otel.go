// Package otel provides opt-in OpenTelemetry tracing and metrics for AgentTether.
// Telemetry is disabled by default unless a Telemetry instance from this package
// is wired into agenttether.Host.Telemetry.
package otel

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/internal/telqueue"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// ErrInvalidTraceparent reports a malformed W3C traceparent header value.
var ErrInvalidTraceparent = errors.New("invalid W3C traceparent")

// ContextWithTraceparent parses a W3C traceparent header value and returns a
// context carrying the extracted remote SpanContext so AgentTether spans parent
// under the caller's trace.
func ContextWithTraceparent(ctx context.Context, traceparent string) (context.Context, error) {
	trimmed := strings.TrimSpace(traceparent)
	if trimmed == "" {
		return ctx, ErrInvalidTraceparent
	}
	extracted := propagation.TraceContext{}.Extract(context.Background(), propagation.MapCarrier{
		"traceparent": trimmed,
	})
	sc := trace.SpanContextFromContext(extracted)
	if !sc.IsValid() {
		return ctx, ErrInvalidTraceparent
	}
	return trace.ContextWithRemoteSpanContext(ctx, sc), nil
}

const (
	instrumentationName    = "github.com/airheartdev/agent-tether/otel"
	maxDefaultMetaKeys     = 16
	defaultStartTimeout    = time.Second
	defaultShutdownTimeout = 2 * time.Second
	maxSpanEndQueueLen     = 512
	defaultMaxStartWorkers = 8
	defaultMaxEndWorkers   = 8
)

var (
	defaultOtelStartPool = telqueue.NewPool(defaultMaxStartWorkers)
	defaultOtelEndPool   = telqueue.NewPool(defaultMaxEndWorkers)
)

type options struct {
	tracerProvider    trace.TracerProvider
	meterProvider     metric.MeterProvider
	metadata          map[string]string
	metricMetaKeysSet bool
	metricMetaKeys    map[string]struct{}
	startTimeout      time.Duration
	shutdownTimeout   time.Duration
}

// Option configures a Telemetry instance.
type Option func(*options)

// WithTracerProvider sets the OpenTelemetry TracerProvider used for attempt and call spans.
func WithTracerProvider(tp trace.TracerProvider) Option {
	return func(o *options) { o.tracerProvider = tp }
}

// WithMeterProvider sets the OpenTelemetry MeterProvider used for attempt and call metrics.
func WithMeterProvider(mp metric.MeterProvider) Option {
	return func(o *options) { o.meterProvider = mp }
}

// WithMetadata attaches static host-side metadata to every recorded attempt.
// Per-attempt metadata attached via agenttether.WithTelemetryMetadata overrides matching keys.
func WithMetadata(meta map[string]string) Option {
	return func(o *options) {
		if len(meta) == 0 {
			return
		}
		if o.metadata == nil {
			o.metadata = make(map[string]string, len(meta))
		}
		maps.Copy(o.metadata, meta)
	}
}

// WithMetricMetadataKeys restricts which metadata keys are emitted as metric
// attributes (to bound metric cardinality). Calling WithMetricMetadataKeys()
// with no keys omits metadata from metrics while keeping it on trace spans.
func WithMetricMetadataKeys(keys ...string) Option {
	return func(o *options) {
		o.metricMetaKeysSet = true
		o.metricMetaKeys = make(map[string]struct{}, len(keys))
		for _, k := range keys {
			if k != "" {
				o.metricMetaKeys[k] = struct{}{}
			}
		}
	}
}

// WithStartTimeout bounds how long StartAttempt, StartStartup, StartModelCall
// and StartToolCall wait for Tracer.Start (including synchronous SpanProcessor
// OnStart hooks) before falling back to a no-op span. When StartAttempt times
// out, child span creation for that attempt is suppressed while metrics
// continue to be recorded. Non-positive durations use the default (1s).
func WithStartTimeout(d time.Duration) Option {
	return func(o *options) { o.startTimeout = d }
}

// WithShutdownTimeout bounds how long AttemptRecorder.End waits for
// asynchronously queued span exports to complete before returning.
// Non-positive durations use the default (2s).
func WithShutdownTimeout(d time.Duration) Option {
	return func(o *options) { o.shutdownTimeout = d }
}

// Telemetry implements agenttether.Telemetry using OpenTelemetry traces and metrics.
type Telemetry struct {
	tracer            trace.Tracer
	attempts          metric.Int64Counter
	attemptDuration   metric.Float64Histogram
	startupDuration   metric.Float64Histogram
	modelCalls        metric.Int64Counter
	modelCallDuration metric.Float64Histogram
	toolCalls         metric.Int64Counter
	toolCallDuration  metric.Float64Histogram
	limitHits         metric.Int64Counter
	refusals          metric.Int64Counter
	staticMeta        map[string]string
	metricMetaKeysSet bool
	metricMetaKeys    map[string]struct{}
	startTimeout      time.Duration
	shutdownTimeout   time.Duration
	startPool         *telqueue.Pool
	endPool           *telqueue.Pool
}

// New creates a new OpenTelemetry instrumentation adapter for AgentTether.
func New(opts ...Option) (*Telemetry, error) {
	var cfg options
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	tp := cfg.tracerProvider
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	mp := cfg.meterProvider
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	startTimeout := cfg.startTimeout
	if startTimeout <= 0 {
		startTimeout = defaultStartTimeout
	}
	shutdownTimeout := cfg.shutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultShutdownTimeout
	}

	m := mp.Meter(instrumentationName)
	t := &Telemetry{
		tracer:            tp.Tracer(instrumentationName),
		staticMeta:        maps.Clone(cfg.metadata),
		metricMetaKeysSet: cfg.metricMetaKeysSet,
		metricMetaKeys:    cfg.metricMetaKeys,
		startTimeout:      startTimeout,
		shutdownTimeout:   shutdownTimeout,
		startPool:         defaultOtelStartPool,
		endPool:           defaultOtelEndPool,
	}

	var err error
	if t.attempts, err = m.Int64Counter("agent_tether.attempts",
		metric.WithDescription("Total AgentTether attempts by profile, runtime and outcome."),
		metric.WithUnit("{attempt}"),
	); err != nil {
		return nil, err
	}
	if t.attemptDuration, err = m.Float64Histogram("agent_tether.attempt.duration",
		metric.WithDescription("Duration of AgentTether attempts."),
		metric.WithUnit("s"),
	); err != nil {
		return nil, err
	}
	if t.startupDuration, err = m.Float64Histogram("agent_tether.startup.duration",
		metric.WithDescription("Sandbox startup duration for AgentTether attempts."),
		metric.WithUnit("s"),
	); err != nil {
		return nil, err
	}
	if t.modelCalls, err = m.Int64Counter("agent_tether.model_calls",
		metric.WithDescription("Total AgentTether model calls by profile, model and outcome."),
		metric.WithUnit("{call}"),
	); err != nil {
		return nil, err
	}
	if t.modelCallDuration, err = m.Float64Histogram("agent_tether.model_call.duration",
		metric.WithDescription("Duration of AgentTether model calls."),
		metric.WithUnit("s"),
	); err != nil {
		return nil, err
	}
	if t.toolCalls, err = m.Int64Counter("agent_tether.tool_calls",
		metric.WithDescription("Total AgentTether tool calls by profile, tool and outcome."),
		metric.WithUnit("{call}"),
	); err != nil {
		return nil, err
	}
	if t.toolCallDuration, err = m.Float64Histogram("agent_tether.tool_call.duration",
		metric.WithDescription("Duration of AgentTether tool calls."),
		metric.WithUnit("s"),
	); err != nil {
		return nil, err
	}
	if t.limitHits, err = m.Int64Counter("agent_tether.limit_hits",
		metric.WithDescription("Total AgentTether limit hits by profile and limit category."),
		metric.WithUnit("{hit}"),
	); err != nil {
		return nil, err
	}
	if t.refusals, err = m.Int64Counter("agent_tether.refusals",
		metric.WithDescription("Total AgentTether refusal decisions recorded across preflight, dispatch, listener and concurrency checks by kind and category."),
		metric.WithUnit("{refusal}"),
	); err != nil {
		return nil, err
	}
	return t, nil
}

type managedSpan struct {
	span    trace.Span
	endSlot *telqueue.Reservation
	ended   atomic.Bool
}

func (m *managedSpan) end(ended time.Time) {
	if m == nil {
		return
	}
	if !m.ended.CompareAndSwap(false, true) {
		return
	}
	m.endSlot.Release()
	if m.span != nil {
		m.span.End(trace.WithTimestamp(ended))
	}
}

type spanStartResult struct {
	ctx  context.Context
	span trace.Span
}

func (t *Telemetry) endSpanAsync(span trace.Span, endSlot *telqueue.Reservation, ended time.Time) {
	if t == nil || span == nil {
		endSlot.Release()
		return
	}
	if endSlot == nil {
		return
	}
	endSlot.Submit(func() {
		span.End(trace.WithTimestamp(ended))
	})
}

func (t *Telemetry) endManagedSpanAsync(ms *managedSpan, ended time.Time) {
	if t == nil || ms == nil || ms.ended.Load() || ms.endSlot == nil {
		return
	}
	ms.endSlot.Submit(func() {
		ms.end(ended)
	})
}

func (t *Telemetry) startSpan(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span, *telqueue.Reservation, bool) {
	endSlot, reserved := t.endPool.Reserve()
	if !reserved {
		return ctx, trace.SpanFromContext(context.Background()), nil, false
	}
	res, ok := telqueue.CallWithCancel(t.startPool, t.startTimeout, func() spanStartResult {
		c, sp := t.tracer.Start(ctx, name, opts...)
		return spanStartResult{ctx: c, span: sp}
	}, func(late spanStartResult) {
		t.endSpanAsync(late.span, endSlot, time.Now())
	}, func() {
		endSlot.Release()
	})
	if !ok {
		return ctx, trace.SpanFromContext(context.Background()), nil, false
	}
	if res.span == nil {
		endSlot.Release()
		return ctx, trace.SpanFromContext(context.Background()), nil, false
	}
	return res.ctx, res.span, endSlot, true
}

// StartAttempt begins the root span for an attempt and returns an AttemptRecorder.
// If info.Traceparent carries a valid W3C traceparent header, the attempt span
// is parented under that remote trace and span ID.
func (t *Telemetry) StartAttempt(ctx context.Context, info tether.AttemptStart) (context.Context, tether.AttemptRecorder) {
	origCtx := ctx
	if info.Traceparent != "" {
		if extracted, err := ContextWithTraceparent(ctx, info.Traceparent); err == nil {
			ctx = extracted
		}
	}
	merged := mergeMetadata(t.staticMeta, info.Metadata)
	spanMeta := metadataAttrs(merged, false, nil)
	spanAttrs := make([]attribute.KeyValue, 0, 3+len(spanMeta))
	spanAttrs = append(spanAttrs,
		attribute.String("agent_tether.profile", info.Profile),
		attribute.String("agent_tether.runtime", info.Runtime),
		attribute.String("agent_tether.model", info.Model),
	)
	spanAttrs = append(spanAttrs, spanMeta...)

	metricMeta := metadataAttrs(merged, t.metricMetaKeysSet, t.metricMetaKeys)
	allowedTools := make(map[string]struct{}, len(info.Tools))
	for _, name := range info.Tools {
		if name != "" {
			allowedTools[name] = struct{}{}
		}
	}
	rec := &attemptRecorder{
		tel:          t,
		info:         info,
		started:      time.Now(),
		spanMeta:     spanMeta,
		metricMeta:   metricMeta,
		allowedTools: allowedTools,
		endQueue:     telqueue.NewQueue(t.endPool, maxSpanEndQueueLen),
	}
	spanCtx, span, endSlot, ok := t.startSpan(ctx, "agent_tether.attempt",
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(spanAttrs...),
	)
	if !ok {
		spanCtx = origCtx
	} else {
		rec.attemptSpan = &managedSpan{span: span, endSlot: endSlot}
	}
	rec.span = span
	rec.spanRecorded = ok
	return spanCtx, rec
}

type attemptRecorder struct {
	tel          *Telemetry
	info         tether.AttemptStart
	span         trace.Span
	attemptSpan  *managedSpan
	spanRecorded bool
	started      time.Time
	spanMeta     []attribute.KeyValue
	metricMeta   []attribute.KeyValue
	allowedTools map[string]struct{}
	endQueue     *telqueue.Queue

	mu          sync.Mutex
	closed      bool
	abandoned   bool
	openSpans   map[*managedSpan]struct{}
	pendingEnds map[*managedSpan]time.Time
}

func (r *attemptRecorder) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

func (r *attemptRecorder) registerSpan(span trace.Span, endSlot *telqueue.Reservation) (*managedSpan, bool) {
	if span == nil {
		endSlot.Release()
		return nil, false
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.tel.endSpanAsync(span, endSlot, time.Now())
		return nil, false
	}
	ms := &managedSpan{span: span, endSlot: endSlot}
	if r.openSpans == nil {
		r.openSpans = make(map[*managedSpan]struct{})
	}
	r.openSpans[ms] = struct{}{}
	r.mu.Unlock()
	return ms, true
}

func (r *attemptRecorder) untrackSpan(ms *managedSpan) {
	if ms == nil {
		return
	}
	r.mu.Lock()
	delete(r.openSpans, ms)
	r.mu.Unlock()
}

func (r *attemptRecorder) detachOpenSpansLocked() []*managedSpan {
	if len(r.openSpans) == 0 {
		return nil
	}
	orphans := make([]*managedSpan, 0, len(r.openSpans))
	for ms := range r.openSpans {
		orphans = append(orphans, ms)
	}
	clear(r.openSpans)
	return orphans
}

type pendingEnd struct {
	ms    *managedSpan
	ended time.Time
}

func (r *attemptRecorder) detachPendingEndsLocked() []pendingEnd {
	if len(r.pendingEnds) == 0 {
		return nil
	}
	out := make([]pendingEnd, 0, len(r.pendingEnds))
	for ms, ended := range r.pendingEnds {
		out = append(out, pendingEnd{ms: ms, ended: ended})
	}
	clear(r.pendingEnds)
	return out
}

func (r *attemptRecorder) enqueueEnd(ms *managedSpan, ended time.Time) {
	if ms == nil || ms.ended.Load() {
		return
	}
	r.mu.Lock()
	if r.abandoned {
		r.mu.Unlock()
		r.tel.endManagedSpanAsync(ms, ended)
		return
	}
	if r.pendingEnds == nil {
		r.pendingEnds = make(map[*managedSpan]time.Time)
	}
	r.pendingEnds[ms] = ended
	r.mu.Unlock()

	if !r.endQueue.Enqueue(func() {
		r.mu.Lock()
		delete(r.pendingEnds, ms)
		r.mu.Unlock()
		ms.end(ended)
	}) {
		r.mu.Lock()
		delete(r.pendingEnds, ms)
		r.mu.Unlock()
		r.tel.endManagedSpanAsync(ms, ended)
	}
}

func (r *attemptRecorder) AbandonTelemetry() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	r.abandoned = true
	r.mu.Unlock()

	r.endQueue.Abandon()

	r.mu.Lock()
	orphans := r.detachOpenSpansLocked()
	pending := r.detachPendingEndsLocked()
	r.mu.Unlock()

	now := time.Now()
	for _, p := range pending {
		r.tel.endManagedSpanAsync(p.ms, p.ended)
	}
	for _, ms := range orphans {
		r.tel.endManagedSpanAsync(ms, now)
	}
	if r.spanRecorded && r.attemptSpan != nil {
		r.tel.endManagedSpanAsync(r.attemptSpan, now)
	}
}

func (r *attemptRecorder) closeAndWait(ctx context.Context, timeout time.Duration, final func()) bool {
	return r.endQueue.CloseAndWait(ctx, timeout, final)
}

func clampEndTime(started, ended time.Time) time.Time {
	if ended.IsZero() {
		ended = time.Now()
	}
	if ended.Before(started) {
		return started
	}
	return ended
}

func (r *attemptRecorder) StartStartup(ctx context.Context) (context.Context, func(tether.StartupOutcome)) {
	started := time.Now()
	var (
		span     trace.Span
		ms       *managedSpan
		recorded bool
	)
	if r.spanRecorded && !r.isClosed() {
		if spanCtx, sp, endSlot, ok := r.tel.startSpan(ctx, "agent_tether.startup",
			trace.WithSpanKind(trace.SpanKindInternal),
			trace.WithAttributes(r.spanAttrs(
				attribute.String("agent_tether.profile", r.info.Profile),
				attribute.String("agent_tether.runtime", r.info.Runtime),
			)...),
		); ok {
			if ms, recorded = r.registerSpan(sp, endSlot); recorded {
				ctx = spanCtx
				span = sp
			}
		}
	}
	return ctx, func(out tether.StartupOutcome) {
		ended := clampEndTime(started, out.EndedAt)
		elapsed := ended.Sub(started)
		outcome := "ok"
		if out.ErrorCategory != "" {
			outcome = "error"
			if recorded {
				cat := safeStartupErrorCategory(out.ErrorCategory)
				span.SetAttributes(attribute.String("agent_tether.error.category", cat))
				span.SetStatus(codes.Error, cat)
			}
		} else if recorded {
			span.SetStatus(codes.Ok, "")
		}
		attrs := r.metricAttrs(
			attribute.String("agent_tether.profile", r.info.Profile),
			attribute.String("agent_tether.runtime", r.info.Runtime),
			attribute.String("agent_tether.outcome", outcome),
		)
		r.tel.startupDuration.Record(ctx, elapsed.Seconds(), metric.WithAttributes(attrs...))
		if recorded {
			r.untrackSpan(ms)
			r.enqueueEnd(ms, ended)
		}
	}
}

func (r *attemptRecorder) StartModelCall(ctx context.Context, info tether.ModelCallInfo) (context.Context, func(tether.ModelCallOutcome)) {
	started := time.Now()
	model := r.info.Model
	if model == "" {
		model = info.Model
	}
	var (
		span     trace.Span
		ms       *managedSpan
		recorded bool
	)
	if r.spanRecorded && !r.isClosed() {
		if spanCtx, sp, endSlot, ok := r.tel.startSpan(ctx, "agent_tether.model_call",
			trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(r.spanAttrs(
				attribute.Int("agent_tether.call.id", info.ID),
				attribute.Int("agent_tether.turn", info.Turn),
				attribute.String("agent_tether.model", model),
			)...),
		); ok {
			if ms, recorded = r.registerSpan(sp, endSlot); recorded {
				ctx = spanCtx
				span = sp
			}
		}
	}
	return ctx, func(out tether.ModelCallOutcome) {
		ended := clampEndTime(started, out.EndedAt)
		elapsed := ended.Sub(started)
		if out.Aborted {
			if recorded {
				attrs := []attribute.KeyValue{
					attribute.Bool("agent_tether.aborted", true),
					attribute.String("agent_tether.outcome", "aborted"),
				}
				if out.RefusalCategory != "" {
					attrs = append(attrs, attribute.String("agent_tether.refusal.category", safeRefusalCategory(out.RefusalCategory)))
				}
				cat := "aborted"
				if out.ErrorCategory != "" {
					cat = safeErrorCategory(out.ErrorCategory)
					attrs = append(attrs, attribute.String("agent_tether.error.category", cat))
				}
				span.SetAttributes(attrs...)
				span.SetStatus(codes.Error, cat)
				r.untrackSpan(ms)
				r.enqueueEnd(ms, ended)
			}
			return
		}

		outcome := "ok"
		if out.ErrorCategory != "" {
			outcome = "error"
		}
		if recorded {
			attrs := []attribute.KeyValue{
				attribute.Bool("agent_tether.aborted", false),
				attribute.String("agent_tether.outcome", outcome),
				attribute.Bool("agent_tether.final", out.Final),
				attribute.Bool("agent_tether.has_tool_call", out.HasToolCall),
			}
			if out.RefusalCategory != "" {
				attrs = append(attrs, attribute.String("agent_tether.refusal.category", safeRefusalCategory(out.RefusalCategory)))
			}
			if out.ErrorCategory != "" {
				cat := safeErrorCategory(out.ErrorCategory)
				attrs = append(attrs, attribute.String("agent_tether.error.category", cat))
				span.SetStatus(codes.Error, cat)
			} else {
				span.SetStatus(codes.Ok, "")
			}
			span.SetAttributes(attrs...)
		}

		mAttrs := r.metricAttrs(
			attribute.String("agent_tether.profile", r.info.Profile),
			attribute.String("agent_tether.model", model),
			attribute.String("agent_tether.outcome", outcome),
		)
		r.tel.modelCalls.Add(ctx, 1, metric.WithAttributes(mAttrs...))
		r.tel.modelCallDuration.Record(ctx, elapsed.Seconds(), metric.WithAttributes(mAttrs...))
		if recorded {
			r.untrackSpan(ms)
			r.enqueueEnd(ms, ended)
		}
	}
}

func (r *attemptRecorder) StartToolCall(ctx context.Context, info tether.ToolCallInfo) (context.Context, func(tether.ToolCallOutcome)) {
	started := time.Now()
	toolName := r.safeToolName(info.Name)
	var (
		span     trace.Span
		ms       *managedSpan
		recorded bool
	)
	if r.spanRecorded && !r.isClosed() {
		startAttrs := r.spanAttrs(
			attribute.Int("agent_tether.call.id", info.ID),
			attribute.String("agent_tether.tool.name", toolName),
		)
		if spanCtx, sp, endSlot, ok := r.tel.startSpan(ctx, "agent_tether.tool_call",
			trace.WithSpanKind(trace.SpanKindInternal),
			trace.WithAttributes(startAttrs...),
		); ok {
			if ms, recorded = r.registerSpan(sp, endSlot); recorded {
				ctx = spanCtx
				span = sp
			}
		}
	}
	return ctx, func(out tether.ToolCallOutcome) {
		ended := clampEndTime(started, out.EndedAt)
		elapsed := ended.Sub(started)
		if out.Aborted {
			if recorded {
				endAttrs := []attribute.KeyValue{
					attribute.Bool("agent_tether.aborted", true),
					attribute.String("agent_tether.outcome", "aborted"),
				}
				if out.RefusalCategory != "" {
					endAttrs = append(endAttrs, attribute.String("agent_tether.refusal.category", safeRefusalCategory(out.RefusalCategory)))
				}
				cat := "aborted"
				if out.ErrorCategory != "" {
					cat = safeErrorCategory(out.ErrorCategory)
					endAttrs = append(endAttrs, attribute.String("agent_tether.error.category", cat))
				}
				span.SetAttributes(endAttrs...)
				span.SetStatus(codes.Error, cat)
				r.untrackSpan(ms)
				r.enqueueEnd(ms, ended)
			}
			return
		}

		outcome := "ok"
		if out.ErrorCategory != "" {
			outcome = "error"
		} else if out.Stop {
			outcome = "stopped"
		}
		if recorded {
			endAttrs := []attribute.KeyValue{
				attribute.Bool("agent_tether.aborted", false),
				attribute.String("agent_tether.outcome", outcome),
				attribute.Bool("agent_tether.stop", out.Stop),
			}
			if out.RefusalCategory != "" {
				endAttrs = append(endAttrs, attribute.String("agent_tether.refusal.category", safeRefusalCategory(out.RefusalCategory)))
			}
			if out.ErrorCategory != "" {
				cat := safeErrorCategory(out.ErrorCategory)
				endAttrs = append(endAttrs, attribute.String("agent_tether.error.category", cat))
				span.SetStatus(codes.Error, cat)
			} else {
				span.SetStatus(codes.Ok, "")
			}
			span.SetAttributes(endAttrs...)
		}

		mAttrs := r.metricAttrs(
			attribute.String("agent_tether.profile", r.info.Profile),
			attribute.String("agent_tether.tool.name", toolName),
			attribute.String("agent_tether.outcome", outcome),
		)
		r.tel.toolCalls.Add(ctx, 1, metric.WithAttributes(mAttrs...))
		r.tel.toolCallDuration.Record(ctx, elapsed.Seconds(), metric.WithAttributes(mAttrs...))
		if recorded {
			r.untrackSpan(ms)
			r.enqueueEnd(ms, ended)
		}
	}
}

func (r *attemptRecorder) RecordRefusal(ctx context.Context, kind, category string) {
	safeKind := safeRefusalKind(kind)
	safeCat := safeRefusalCategory(category)
	if r.spanRecorded {
		r.span.AddEvent("agent_tether.refusal", trace.WithAttributes(
			attribute.String("agent_tether.refusal.kind", safeKind),
			attribute.String("agent_tether.refusal.category", safeCat),
		))
	}
	mAttrs := r.metricAttrs(
		attribute.String("agent_tether.profile", r.info.Profile),
		attribute.String("agent_tether.refusal.kind", safeKind),
		attribute.String("agent_tether.refusal.category", safeCat),
	)
	r.tel.refusals.Add(ctx, 1, metric.WithAttributes(mAttrs...))
}

func (r *attemptRecorder) RecordLimitHit(ctx context.Context, limit string) {
	safeLim := safeLimitName(limit)
	if r.spanRecorded {
		r.span.AddEvent("agent_tether.limit_hit", trace.WithAttributes(
			attribute.String("agent_tether.limit", safeLim),
		))
	}
	mAttrs := r.metricAttrs(
		attribute.String("agent_tether.profile", r.info.Profile),
		attribute.String("agent_tether.limit", safeLim),
	)
	r.tel.limitHits.Add(ctx, 1, metric.WithAttributes(mAttrs...))
}

func (r *attemptRecorder) End(ctx context.Context, outcome tether.AttemptOutcome, errorCategory string) {
	ended := clampEndTime(r.started, outcome.EndedAt)
	elapsed := ended.Sub(r.started)
	status := "completed"
	var errCat string
	if errorCategory != "" {
		status = "error"
		errCat = safeErrorCategory(errorCategory)
	} else if outcome.Stopped {
		status = "stopped"
	}
	if r.spanRecorded {
		if errCat != "" {
			r.span.SetStatus(codes.Error, errCat)
		} else {
			r.span.SetStatus(codes.Ok, "")
		}
		endAttrs := []attribute.KeyValue{
			attribute.String("agent_tether.outcome", status),
			attribute.Int("agent_tether.model_calls", outcome.ModelCalls),
			attribute.Int("agent_tether.tool_calls", outcome.ToolCalls),
			attribute.Int64("agent_tether.egress", int64(outcome.Egress)),
			attribute.Bool("agent_tether.stopped", outcome.Stopped),
			attribute.Int64("agent_tether.late", int64(outcome.Late)),
		}
		if errCat != "" {
			endAttrs = append(endAttrs, attribute.String("agent_tether.error.category", errCat))
		}
		if reason := safeEndReason(outcome.Reason); reason != "" {
			endAttrs = append(endAttrs, attribute.String("agent_tether.reason", reason))
		}
		r.span.SetAttributes(endAttrs...)
	}

	mAttrs := r.metricAttrs(
		attribute.String("agent_tether.profile", r.info.Profile),
		attribute.String("agent_tether.runtime", r.info.Runtime),
		attribute.String("agent_tether.outcome", status),
	)
	r.tel.attempts.Add(ctx, 1, metric.WithAttributes(mAttrs...))
	r.tel.attemptDuration.Record(ctx, elapsed.Seconds(), metric.WithAttributes(mAttrs...))

	r.mu.Lock()
	r.closed = true
	orphans := r.detachOpenSpansLocked()
	r.mu.Unlock()
	for _, ms := range orphans {
		r.enqueueEnd(ms, ended)
	}

	var finalEnd func()
	if r.spanRecorded && r.attemptSpan != nil {
		finalEnd = func() {
			r.attemptSpan.end(ended)
		}
	}
	if !r.closeAndWait(ctx, r.tel.shutdownTimeout, finalEnd) {
		r.mu.Lock()
		r.abandoned = true
		pending := r.detachPendingEndsLocked()
		r.mu.Unlock()
		for _, p := range pending {
			r.tel.endManagedSpanAsync(p.ms, p.ended)
		}
		for _, ms := range orphans {
			r.tel.endManagedSpanAsync(ms, ended)
		}
		if r.spanRecorded && r.attemptSpan != nil {
			r.tel.endManagedSpanAsync(r.attemptSpan, ended)
		}
	}
}

func (r *attemptRecorder) spanAttrs(base ...attribute.KeyValue) []attribute.KeyValue {
	if len(r.spanMeta) == 0 {
		return base
	}
	out := make([]attribute.KeyValue, 0, len(base)+len(r.spanMeta))
	out = append(out, base...)
	out = append(out, r.spanMeta...)
	return out
}

func (r *attemptRecorder) metricAttrs(base ...attribute.KeyValue) []attribute.KeyValue {
	if len(r.metricMeta) == 0 {
		return base
	}
	out := make([]attribute.KeyValue, 0, len(base)+len(r.metricMeta))
	out = append(out, base...)
	out = append(out, r.metricMeta...)
	return out
}

func mergeMetadata(staticMeta, attemptMeta map[string]string) map[string]string {
	if len(staticMeta) == 0 && len(attemptMeta) == 0 {
		return nil
	}
	merged := make(map[string]string, len(staticMeta)+len(attemptMeta))
	maps.Copy(merged, staticMeta)
	maps.Copy(merged, attemptMeta)
	return merged
}

func metadataAttrs(meta map[string]string, filtered bool, allow map[string]struct{}) []attribute.KeyValue {
	if len(meta) == 0 {
		return nil
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		if k == "" {
			continue
		}
		if filtered {
			if _, ok := allow[k]; !ok {
				continue
			}
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !filtered && len(keys) > maxDefaultMetaKeys {
		keys = keys[:maxDefaultMetaKeys]
	}
	attrs := make([]attribute.KeyValue, 0, len(keys))
	for _, k := range keys {
		attrs = append(attrs, attribute.String("agent_tether.meta."+k, meta[k]))
	}
	return attrs
}

// safeErrorCategory validates an incoming error category against the closed
// telemetry set so direct AttemptRecorder callers cannot inject arbitrary
// text into span status descriptions, events or attributes.
func safeErrorCategory(cat string) string {
	switch cat {
	case "":
		return ""
	case "config", "input", "oom", "lease", "deadline", "canceled", "sandbox",
		"start", "compaction", "auxiliary", "limit",
		"attachment_count", "attachment_size", "attachment_total_size", "size",
		"provider", "response", "tool", "output", "request",
		"listener", "concurrency", "frame", "cli_exit",
		"transport", "teardown", "callback", "worker", "internal":
		return cat
	default:
		return "internal"
	}
}

func safeStartupErrorCategory(cat string) string {
	safe := safeErrorCategory(cat)
	if safe == "internal" {
		return "sandbox"
	}
	return safe
}

func safeEndReason(reason string) string {
	switch reason {
	case "cli_exit", "oom":
		return reason
	default:
		return ""
	}
}

func (r *attemptRecorder) safeToolName(name string) string {
	if _, ok := r.allowedTools[name]; ok {
		return name
	}
	return "unapproved"
}

func safeRefusalKind(kind string) string {
	switch kind {
	case "preflight", "infer", "tool", "listener", "concurrency":
		return kind
	default:
		return "other"
	}
}

func safeRefusalCategory(cat string) string {
	switch cat {
	case "config", "input", "lease", "deadline", "canceled", "frame",
		"attachment_count", "attachment_size", "attachment_total_size",
		"request", "response", "tool", "output", "provider", "limit", "compaction", "auxiliary", "size",
		"method", "route", "query", "host", "credential", "encoding", "upgrade", "body", "concurrency":
		return cat
	default:
		return "other"
	}
}

func safeLimitName(limit string) string {
	switch limit {
	case "turns", "frame_size", "attachment_count", "attachment_size", "attachment_total_size", "concurrency", "oom", "lease", "deadline", "egress":
		return limit
	default:
		return "other"
	}
}
