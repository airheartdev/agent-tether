package otel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	tetherotel "github.com/airheartdev/agent-tether/otel"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type pipeInstance struct{ net.Conn }

func (pipeInstance) Name() string                                 { return "otel-fixture" }
func (pipeInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type pipeStarter struct{ peer chan net.Conn }

func (s pipeStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	s.peer <- b
	return pipeInstance{a}, nil
}

type noopAuthority struct{}

func (noopAuthority) Check(context.Context) error      { return nil }
func (noopAuthority) CheckLease(context.Context) error { return nil }

type fixtureCodec struct{}

func (fixtureCodec) ToolName(name string) string { return name }
func (fixtureCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}
func (fixtureCodec) Verify(route, query string, body json.RawMessage, _ tether.Conversation) error {
	if route != "inference" || query != "none" || !tether.Equivalent(body, json.RawMessage(`{"valid":true}`)) {
		return tether.ErrAuxiliary
	}
	return nil
}

func fixtureInput() tether.Input {
	return tether.Input{
		Instructions: "SECRET-INSTRUCTIONS-DO-NOT-LOG",
		Parts:        []string{"SECRET-USER-PROMPT"},
		Model:        "host-model",
		MaxTokens:    256,
		MaxTurns:     3,
		Tools:        []tether.Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
}

func newTestHost(starter tether.Starter, tel tether.Telemetry, model tether.Model, tool tether.Tool) tether.Host {
	digest := "sha256:" + strings.Repeat("a", 64)
	return tether.Host{
		Profile: tether.Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: tether.AdmittedRuntime{},
			Config:  tether.Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter: starter,
			Codec:   fixtureCodec{},
		},
		Authority: noopAuthority{},
		Telemetry: tel,
		Model:     model,
		Tool:      tool,
	}
}

func waitPeer(t *testing.T, peer <-chan net.Conn, done <-chan error) net.Conn {
	t.Helper()
	select {
	case conn := <-peer:
		return conn
	case err := <-done:
		t.Fatalf("Host.Run returned before starting instance: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for sandbox peer")
	}
	return nil
}

// F3: telemetry is off by default, even when global OTel providers are installed.
func TestTelemetryOffByDefault(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})

	s := pipeStarter{peer: make(chan net.Conn, 1)}
	h := newTestHost(s, nil, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
		return tether.Answer{Text: "ok"}, tether.CallbackError{}
	}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
		return tether.ToolResult{}, tether.CallbackError{Independent: tether.ErrTool}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := h.Run(ctx, fixtureInput())
		done <- err
	}()

	conn := waitPeer(t, s.peer, done)
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))
	_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	var reply tether.Response
	require.NoError(t, dec.Decode(&reply))
	_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	require.NoError(t, err)
	require.NoError(t, <-done)

	require.Empty(t, exporter.GetSpans(), "no spans must be emitted when Host.Telemetry is nil")
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	require.Empty(t, rm.ScopeMetrics, "no metrics must be emitted when Host.Telemetry is nil")
}

// F3: an attempt appears as one trace with child spans per call, carrying C2
// metadata on spans and metrics while never leaking prompts or arguments.
func TestAttemptSingleTraceAndMetrics(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	tel, err := tetherotel.New(
		tetherotel.WithTracerProvider(tp),
		tetherotel.WithMeterProvider(mp),
		tetherotel.WithMetadata(map[string]string{"env": "test"}),
	)
	require.NoError(t, err)

	inTok, outTok := 120, 45
	s := pipeStarter{peer: make(chan net.Conn, 1)}
	var callbackTraceID trace.TraceID
	h := newTestHost(s, tel, func(ctx context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
		callbackTraceID = trace.SpanContextFromContext(ctx).TraceID()
		if len(c.History) == 0 {
			return tether.Answer{
				Call:  &tether.Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"secret":"DO-NOT-EXPORT"}`)},
				Usage: tether.Usage{Input: &inTok, Output: &outTok},
			}, tether.CallbackError{}
		}
		return tether.Answer{Text: "SECRET-MODEL-OUTPUT", Usage: tether.Usage{Input: &inTok, Output: &outTok}}, tether.CallbackError{}
	}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
		return tether.ToolResult{Text: "SECRET-TOOL-OUTPUT"}, tether.CallbackError{}
	})

	ctx := tether.WithTelemetryMetadata(t.Context(), map[string]string{
		"tenant":     "tenant-7",
		"session":    "sess-9",
		"request_id": "req-3",
	})
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		res, err := h.Run(ctx, fixtureInput())
		if err == nil && res.Text != "SECRET-MODEL-OUTPUT" {
			err = errors.New("unexpected result text")
		}
		done <- err
	}()

	conn := waitPeer(t, s.peer, done)
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))

	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	var r1, r2, r3 tether.Response
	require.NoError(t, dec.Decode(&r1))
	_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{"secret":"DO-NOT-EXPORT"}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&r2))
	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&r3))
	require.True(t, r3.Final)
	_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	require.NoError(t, err)
	require.NoError(t, <-done)

	spans := exporter.GetSpans()
	// Expect: startup, model_call #1, tool_call #1, model_call #2, attempt (root).
	require.Len(t, spans, 5)

	var root tracetest.SpanStub
	byName := map[string][]tracetest.SpanStub{}
	for _, sp := range spans {
		byName[sp.Name] = append(byName[sp.Name], sp)
		if sp.Name == "agent_tether.attempt" {
			root = sp
		}
		// Never leak prompts, tool arguments, tool output, model output, or content-derived token counts into attributes.
		for _, kv := range sp.Attributes {
			key := string(kv.Key)
			val := kv.Value.Emit()
			require.False(t, strings.HasPrefix(key, "agent_tether.usage."), "span %s must not emit content-derived usage attribute %q", sp.Name, key)
			require.NotContains(t, val, "SECRET-")
			require.NotContains(t, val, "DO-NOT-EXPORT")
		}
	}
	require.True(t, root.SpanContext.IsValid())
	require.Equal(t, root.SpanContext.TraceID(), callbackTraceID)
	require.Len(t, byName["agent_tether.startup"], 1)
	require.Len(t, byName["agent_tether.model_call"], 2)
	require.Len(t, byName["agent_tether.tool_call"], 1)

	// Every child span shares the root TraceID and has root as its parent.
	for _, sp := range spans {
		require.Equal(t, root.SpanContext.TraceID(), sp.SpanContext.TraceID())
		if sp.Name != "agent_tether.attempt" {
			require.Equal(t, root.SpanContext.SpanID(), sp.Parent.SpanID())
		}
	}

	// Root and every child span (startup, model_call, tool_call) carry C2 metadata.
	rootAttrs := attrMap(root.Attributes)
	require.Equal(t, "completed", rootAttrs["agent_tether.outcome"])
	for _, sp := range spans {
		spAttrs := attrMap(sp.Attributes)
		require.Equal(t, "tenant-7", spAttrs["agent_tether.meta.tenant"], "span %s missing tenant metadata", sp.Name)
		require.Equal(t, "sess-9", spAttrs["agent_tether.meta.session"], "span %s missing session metadata", sp.Name)
		require.Equal(t, "req-3", spAttrs["agent_tether.meta.request_id"], "span %s missing request_id metadata", sp.Name)
		require.Equal(t, "test", spAttrs["agent_tether.meta.env"], "span %s missing static env metadata", sp.Name)
	}

	// Metrics include attempts, attempt duration, startup duration, model calls, tool calls.
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	metrics := metricNames(rm)
	for _, want := range []string{
		"agent_tether.attempts",
		"agent_tether.attempt.duration",
		"agent_tether.startup.duration",
		"agent_tether.model_calls",
		"agent_tether.model_call.duration",
		"agent_tether.tool_calls",
		"agent_tether.tool_call.duration",
	} {
		require.Contains(t, metrics, want)
	}
}

// F3: limit hits and refusals are recorded in both trace events and metrics.
func TestRefusalAndLimitHitMetrics(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	tel, err := tetherotel.New(
		tetherotel.WithTracerProvider(tp),
		tetherotel.WithMeterProvider(mp),
		tetherotel.WithMetricMetadataKeys("tenant"),
	)
	require.NoError(t, err)

	s := pipeStarter{peer: make(chan net.Conn, 1)}
	in := fixtureInput()
	in.MaxTurns = 1
	h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
		return tether.Answer{Call: &tether.Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
	}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
		return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
	})

	ctx := tether.WithTelemetryMetadata(t.Context(), map[string]string{"tenant": "t1", "request_id": "high-cardinality"})
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := h.Run(ctx, in)
		done <- err
	}()

	conn := waitPeer(t, s.peer, done)
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))

	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	var r1, r2, r3 tether.Response
	require.NoError(t, dec.Decode(&r1))
	_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&r2))
	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&r3))
	require.Equal(t, "refuse", r3.Kind)
	_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
	require.NoError(t, err)
	require.ErrorIs(t, <-done, tether.ErrLimit)

	// Refused second inference must not inflate tool_calls (1 model call, 1 tool call).
	// All spans (root and children) keep full metadata even when metric metadata keys are filtered.
	var root tracetest.SpanStub
	spans := exporter.GetSpans()
	require.Len(t, spans, 4) // startup, model_call #1, tool_call #1, attempt
	for _, sp := range spans {
		spAttrs := attrMap(sp.Attributes)
		require.Equal(t, "t1", spAttrs["agent_tether.meta.tenant"], "span %s missing tenant metadata", sp.Name)
		require.Equal(t, "high-cardinality", spAttrs["agent_tether.meta.request_id"], "span %s missing request_id metadata", sp.Name)
		if sp.Name == "agent_tether.attempt" {
			root = sp
		}
	}
	rootAttrs := attrMap(root.Attributes)
	require.Equal(t, "1", rootAttrs["agent_tether.model_calls"])
	require.Equal(t, "1", rootAttrs["agent_tether.tool_calls"])

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	names := metricNames(rm)
	require.Contains(t, names, "agent_tether.refusals")
	require.Contains(t, names, "agent_tether.limit_hits")

	// WithMetricMetadataKeys("tenant") keeps tenant on metrics and drops request_id.
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, dp := range sum.DataPoints {
					am := attrMap(dp.Attributes.ToSlice())
					require.Equal(t, "t1", am["agent_tether.meta.tenant"])
					require.NotContains(t, am, "agent_tether.meta.request_id")
				}
			}
		}
	}
}

func attrMap(attrs []attribute.KeyValue) map[string]string {
	out := make(map[string]string, len(attrs))
	for _, kv := range attrs {
		out[string(kv.Key)] = kv.Value.Emit()
	}
	return out
}

func metricNames(rm metricdata.ResourceMetrics) []string {
	var names []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			names = append(names, m.Name)
		}
	}
	return names
}

type failingStarter struct{ err error }

func (s failingStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	return nil, s.err
}

// F3: raw exceptions must never enter span events or status descriptions;
// only closed-set error categories may be recorded.
func TestErrorsUseFixedCategoriesNoRawExceptions(t *testing.T) {
	const (
		startupSecret = "SECRET-STARTUP-CRED-sk-live-001"
		modelSecret   = "SECRET-MODEL-CRED-Bearer-002"
		toolSecret    = "SECRET-TOOL-CRED-token-003"
	)

	t.Run("startup_error", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp))
		require.NoError(t, err)

		h := newTestHost(failingStarter{err: errors.New(startupSecret)}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err = h.Run(ctx, fixtureInput())
		require.ErrorIs(t, err, tether.ErrSandbox)

		spans := exporter.GetSpans()
		require.Len(t, spans, 2) // startup + attempt
		for _, sp := range spans {
			require.Equal(t, codes.Error, sp.Status.Code)
			require.Equal(t, "sandbox", sp.Status.Description)
			require.NotContains(t, sp.Status.Description, startupSecret)
			for _, ev := range sp.Events {
				require.NotEqual(t, "exception", ev.Name, "span %s must not record raw exception event", sp.Name)
			}
			attrs := attrMap(sp.Attributes)
			require.Equal(t, "sandbox", attrs["agent_tether.error.category"])
		}
	})

	t.Run("model_and_tool_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			secret   string
			wantCat  string
			failTool bool
		}{
			{"model_callback_error", modelSecret, "provider", false},
			{"tool_callback_error", toolSecret, "tool", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				exporter := tracetest.NewInMemoryExporter()
				tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
				t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
				tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp))
				require.NoError(t, err)

				s := pipeStarter{peer: make(chan net.Conn, 1)}
				h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					if !tc.failTool {
						return tether.Answer{}, tether.CallbackError{Independent: errors.New(tc.secret)}
					}
					return tether.Answer{Call: &tether.Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{}, tether.CallbackError{Independent: errors.New(tc.secret)}
				})

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				done := make(chan error, 1)
				go func() {
					_, err := h.Run(ctx, fixtureInput())
					done <- err
				}()

				conn := waitPeer(t, s.peer, done)
				defer conn.Close()
				dec := json.NewDecoder(conn)
				var start tether.Start
				require.NoError(t, dec.Decode(&start))
				_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
				require.NoError(t, err)
				var r1 tether.Response
				require.NoError(t, dec.Decode(&r1))
				if tc.failTool {
					_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
					require.NoError(t, err)
					var r2 tether.Response
					require.NoError(t, dec.Decode(&r2))
					require.Equal(t, "refuse", r2.Kind)
				} else {
					require.Equal(t, "refuse", r1.Kind)
				}
				_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
				require.NoError(t, err)
				require.Error(t, <-done)

				spans := exporter.GetSpans()
				var errSpans int
				for _, sp := range spans {
					require.NotContains(t, sp.Status.Description, tc.secret)
					for _, ev := range sp.Events {
						require.NotEqual(t, "exception", ev.Name)
						for _, kv := range ev.Attributes {
							require.NotContains(t, kv.Value.Emit(), tc.secret)
						}
					}
					if sp.Status.Code == codes.Error {
						errSpans++
						require.Equal(t, tc.wantCat, sp.Status.Description)
						require.Equal(t, tc.wantCat, attrMap(sp.Attributes)["agent_tether.error.category"])
					}
				}
				require.Equal(t, 2, errSpans, "expected error status on both failing call span and root attempt span")
			})
		}
	})
}

// F3: unverified runner routes, queries, tool names and model-generated call IDs
// must never reach exported spans or metrics.
func TestTelemetryRejectsUnverifiedRunnerLabelsAndModelCallID(t *testing.T) {
	const (
		badRoute  = "/exfil/SECRET-RUNNER-ROUTE"
		badQuery  = "SECRET-RUNNER-QUERY"
		badTool   = "SECRET-UNAPPROVED-TOOL"
		modelCall = "SECRET-MODEL-CALL-ID"
	)

	t.Run("unverified_infer_route_and_query", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintf(conn, `{"kind":"infer","id":1,"route":%q,"query":%q,"body":{"valid":true}}`+"\n", badRoute, badQuery)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		require.Equal(t, "refuse", r1.Kind)
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrAuxiliary)

		for _, sp := range exporter.GetSpans() {
			attrs := attrMap(sp.Attributes)
			require.NotContains(t, attrs, "agent_tether.route")
			require.NotContains(t, attrs, "agent_tether.query")
			for _, kv := range sp.Attributes {
				require.NotContains(t, kv.Value.Emit(), badRoute)
				require.NotContains(t, kv.Value.Emit(), badQuery)
			}
		}
	})

	t.Run("unapproved_tool_name_and_model_call_id", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Call: &tether.Call{ID: modelCall, Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1, r2 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintf(conn, `{"kind":"tool","id":2,"name":%q,"body":{}}`+"\n", badTool)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r2))
		require.Equal(t, "refuse", r2.Kind)
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrTool)

		for _, sp := range exporter.GetSpans() {
			attrs := attrMap(sp.Attributes)
			require.NotContains(t, attrs, "agent_tether.tool.call_id")
			require.NotEqual(t, "agent_tether.tool_call", sp.Name, "refused tool request must not emit tool_call span")
			for _, kv := range sp.Attributes {
				require.NotContains(t, kv.Value.Emit(), badTool)
				require.NotContains(t, kv.Value.Emit(), modelCall)
			}
		}

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				require.NotEqual(t, "agent_tether.tool_calls", m.Name, "refused tool request must not increment tool_calls metric")
				require.NotEqual(t, "agent_tether.tool_call.duration", m.Name, "refused tool request must not record tool_call.duration")
				switch d := m.Data.(type) {
				case metricdata.Sum[int64]:
					for _, dp := range d.DataPoints {
						for _, kv := range dp.Attributes.ToSlice() {
							require.NotContains(t, kv.Value.Emit(), badTool)
							require.NotContains(t, kv.Value.Emit(), modelCall)
						}
					}
				case metricdata.Histogram[float64]:
					for _, dp := range d.DataPoints {
						for _, kv := range dp.Attributes.ToSlice() {
							require.NotContains(t, kv.Value.Emit(), badTool)
							require.NotContains(t, kv.Value.Emit(), modelCall)
						}
					}
				}
			}
		}
	})

	t.Run("direct_recorder_sanitizes_unapproved_tool_name", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
			Profile: "fixture",
			Runtime: "runsc",
			Model:   "host-model",
			Tools:   []string{"lookup"},
		})
		_, endTool := rec.StartToolCall(ctx, tether.ToolCallInfo{ID: 1, Name: badTool})
		endTool(tether.ToolCallOutcome{ErrorCategory: "tool"})
		rec.End(ctx, tether.AttemptOutcome{}, "tool")

		var sawToolSpan bool
		for _, sp := range exporter.GetSpans() {
			for _, kv := range sp.Attributes {
				require.NotContains(t, kv.Value.Emit(), badTool)
			}
			if sp.Name == "agent_tether.tool_call" {
				sawToolSpan = true
				require.Equal(t, "unapproved", attrMap(sp.Attributes)["agent_tether.tool.name"])
			}
		}
		require.True(t, sawToolSpan)

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "agent_tether.tool_calls" {
					sum, ok := m.Data.(metricdata.Sum[int64])
					require.True(t, ok)
					require.Len(t, sum.DataPoints, 1)
					require.Equal(t, "unapproved", attrMap(sum.DataPoints[0].Attributes.ToSlice())["agent_tether.tool.name"])
				}
			}
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type errOOMInstance struct {
	net.Conn
	oomErr error
}

func (errOOMInstance) Name() string                                   { return "otel-oom-fixture" }
func (i errOOMInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, i.oomErr }

type errOOMStarter struct {
	peer   chan net.Conn
	oomErr error
}

func (s errOOMStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	s.peer <- b
	return errOOMInstance{Conn: a, oomErr: s.oomErr}, nil
}

type failingAuthority struct {
	fail atomic.Bool
	err  error
}

func (a *failingAuthority) Check(context.Context) error {
	if a.fail.Load() {
		return a.err
	}
	return nil
}
func (a *failingAuthority) CheckLease(context.Context) error {
	if a.fail.Load() {
		return a.err
	}
	return nil
}

// F3 content-free acceptance test: inject distinct sentinel markers through
// every content and exception path, then scan every exported span field (name,
// attributes, status description, events, links, trace state, scope, resource),
// every exported metric field, and all captured logs (log, slog, OTel error
// handler) asserting zero hits.
func TestContentFreeAcceptance(t *testing.T) {
	const (
		mInstructions = "MARKER-INSTRUCTIONS-101"
		mPromptPart   = "MARKER-PROMPT-PART-102"
		mAttachBytes  = "MARKER-ATTACH-BYTES-103"
		mAttachFile   = "MARKER-ATTACH-FILE-104.png"
		mToolDesc     = "MARKER-TOOL-DESC-105"
		mToolSchema   = "MARKER-TOOL-SCHEMA-106"
		mModelText    = "MARKER-MODEL-TEXT-107"
		mModelCallID  = "MARKER-MODEL-CALL-ID-108"
		mToolArgs     = "MARKER-TOOL-ARGS-109"
		mToolResult   = "MARKER-TOOL-RESULT-110"
		mRunnerRoute  = "/MARKER-RUNNER-ROUTE-111"
		mRunnerQuery  = "MARKER-RUNNER-QUERY-112"
		mRunnerTool   = "MARKER-RUNNER-TOOL-113"
		mExcStartup   = "MARKER-EXC-STARTUP-114"
		mExcModel     = "MARKER-EXC-MODEL-115"
		mExcTool      = "MARKER-EXC-TOOL-116"
		mExcAuth      = "MARKER-EXC-AUTHORITY-117"
		mExcOOMQuery  = "MARKER-EXC-OOMQUERY-118"
		mInputTokens  = 918273
		mOutputTokens = 465738
	)
	markers := []string{
		mInstructions, mPromptPart, mAttachBytes, mAttachFile,
		mToolDesc, mToolSchema, mModelText, mModelCallID,
		mToolArgs, mToolResult, mRunnerRoute, mRunnerQuery,
		mRunnerTool, mExcStartup, mExcModel, mExcTool,
		mExcAuth, mExcOOMQuery, "918273", "465738",
	}

	// Capture standard log, slog, and OTel internal error handler output.
	var logBuf, slogBuf, otelErrBuf syncBuffer
	prevLogOut := log.Default().Writer()
	log.Default().SetOutput(&logBuf)
	t.Cleanup(func() { log.Default().SetOutput(prevLogOut) })

	prevSlog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prevSlog) })

	prevOtelErr := otel.GetErrorHandler()
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		if err != nil {
			_, _ = fmt.Fprintln(&otelErrBuf, err.Error())
		}
	}))
	t.Cleanup(func() { otel.SetErrorHandler(prevOtelErr) })

	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
	require.NoError(t, err)

	att, err := tether.NewAttachment("att-1", tether.AttachmentImage, "image/png", mAttachFile, []byte(mAttachBytes))
	require.NoError(t, err)
	markedInput := tether.Input{
		Instructions: mInstructions,
		Parts:        []string{mPromptPart},
		Attachments:  []tether.Attachment{att},
		Model:        "host-model",
		MaxTokens:    256,
		MaxTurns:     3,
		Tools: []tether.Definition{{
			Name:        "lookup",
			Description: mToolDesc,
			Schema:      json.RawMessage(fmt.Sprintf(`{"type":"object","description":%q}`, mToolSchema)),
		}},
	}

	// 1. Happy path covering instructions, prompt, attachment, tool call/result, usage tokens, and final text.
	{
		inTok, outTok := mInputTokens, mOutputTokens
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
			if len(c.History) == 0 {
				return tether.Answer{
					Text:  mModelText,
					Call:  &tether.Call{ID: mModelCallID, Name: "lookup", Arguments: json.RawMessage(fmt.Sprintf(`{"q":%q}`, mToolArgs))},
					Usage: tether.Usage{Input: &inTok, Output: &outTok},
				}, tether.CallbackError{}
			}
			return tether.Answer{Text: mModelText, Usage: tether.Usage{Input: &inTok, Output: &outTok}}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1, r2, r3 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintf(conn, `{"kind":"tool","id":2,"name":"lookup","body":{"q":%q}}`+"\n", mToolArgs)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r2))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r3))
		_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		require.NoError(t, err)
		require.NoError(t, <-done)
		conn.Close()
		cancel()
	}

	// 2. Unverified runner route & query refusal.
	{
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: mModelText}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintf(conn, `{"kind":"infer","id":1,"route":%q,"query":%q,"body":{"valid":true}}`+"\n", mRunnerRoute, mRunnerQuery)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrAuxiliary)
		conn.Close()
		cancel()
	}

	// 3. Unverified runner tool name refusal.
	{
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Call: &tether.Call{ID: mModelCallID, Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1, r2 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintf(conn, `{"kind":"tool","id":2,"name":%q,"body":{}}`+"\n", mRunnerTool)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r2))
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrTool)
		conn.Close()
		cancel()
	}

	// 4. Startup error exception path.
	{
		h := newTestHost(failingStarter{err: errors.New(mExcStartup)}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: mModelText}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		_, err := h.Run(ctx, markedInput)
		require.ErrorIs(t, err, tether.ErrSandbox)
		cancel()
	}

	// 5. Model callback exception path.
	{
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{}, tether.CallbackError{Independent: errors.New(mExcModel)}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrProvider)
		conn.Close()
		cancel()
	}

	// 6. Tool callback exception path.
	{
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Call: &tether.Call{ID: mModelCallID, Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{}, tether.CallbackError{Independent: errors.New(mExcTool)}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1, r2 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r2))
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrTool)
		conn.Close()
		cancel()
	}

	// 7. Authority mid-attempt error exception path.
	{
		auth := &failingAuthority{err: errors.New(mExcAuth)}
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: mModelText}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		h.Authority = auth
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		auth.fail.Store(true)
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrLease)
		conn.Close()
		cancel()
	}

	// 8. Transport EOF + OOMKilled query exception path.
	{
		s := errOOMStarter{peer: make(chan net.Conn, 1), oomErr: errors.New(mExcOOMQuery)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: mModelText}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: mToolResult}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, markedInput); done <- err }()
		conn := waitPeer(t, s.peer, done)
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		conn.Close() // abrupt EOF triggers OOMKilled inspection
		require.ErrorIs(t, <-done, tether.ErrTransport)
		cancel()
	}

	// Scan EVERY exported span field, metric field and captured log line.
	spans := exporter.GetSpans()
	require.NotEmpty(t, spans)

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	require.NotEmpty(t, rm.ScopeMetrics)

	var surfaces []struct {
		where string
		text  string
	}
	for i, sp := range spans {
		prefix := fmt.Sprintf("span[%d](%s)", i, sp.Name)
		surfaces = append(surfaces,
			struct{ where, text string }{prefix + ".name", sp.Name},
			struct{ where, text string }{prefix + ".status.description", sp.Status.Description},
			struct{ where, text string }{prefix + ".trace_state", sp.SpanContext.TraceState().String()},
			struct{ where, text string }{prefix + ".parent.trace_state", sp.Parent.TraceState().String()},
			struct{ where, text string }{prefix + ".scope.name", sp.InstrumentationScope.Name},
			struct{ where, text string }{prefix + ".scope.version", sp.InstrumentationScope.Version},
			struct{ where, text string }{prefix + ".scope.schema", sp.InstrumentationScope.SchemaURL},
		)
		for _, kv := range sp.Resource.Attributes() {
			surfaces = append(surfaces, struct{ where, text string }{prefix + ".resource." + string(kv.Key), string(kv.Key) + "=" + kv.Value.Emit()})
		}
		for _, kv := range sp.Attributes {
			require.False(t, strings.HasPrefix(string(kv.Key), "agent_tether.usage."), "content-free violation: %s emitted usage attribute %q", prefix, kv.Key)
			surfaces = append(surfaces, struct{ where, text string }{prefix + ".attr." + string(kv.Key), string(kv.Key) + "=" + kv.Value.Emit()})
		}
		for j, ev := range sp.Events {
			evPrefix := fmt.Sprintf("%s.event[%d]", prefix, j)
			surfaces = append(surfaces, struct{ where, text string }{evPrefix + ".name", ev.Name})
			for _, kv := range ev.Attributes {
				surfaces = append(surfaces, struct{ where, text string }{evPrefix + ".attr." + string(kv.Key), string(kv.Key) + "=" + kv.Value.Emit()})
			}
		}
		for j, lnk := range sp.Links {
			lnkPrefix := fmt.Sprintf("%s.link[%d]", prefix, j)
			surfaces = append(surfaces, struct{ where, text string }{lnkPrefix + ".trace_state", lnk.SpanContext.TraceState().String()})
			for _, kv := range lnk.Attributes {
				surfaces = append(surfaces, struct{ where, text string }{lnkPrefix + ".attr." + string(kv.Key), string(kv.Key) + "=" + kv.Value.Emit()})
			}
		}
	}
	for _, sm := range rm.ScopeMetrics {
		surfaces = append(surfaces, struct{ where, text string }{"metric.scope", sm.Scope.Name})
		for _, m := range sm.Metrics {
			surfaces = append(surfaces,
				struct{ where, text string }{"metric.name", m.Name},
				struct{ where, text string }{"metric.desc", m.Description},
				struct{ where, text string }{"metric.unit", m.Unit},
			)
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range d.DataPoints {
					for _, kv := range dp.Attributes.ToSlice() {
						surfaces = append(surfaces, struct{ where, text string }{"metric." + m.Name + ".attr", string(kv.Key) + "=" + kv.Value.Emit()})
					}
				}
			case metricdata.Histogram[float64]:
				for _, dp := range d.DataPoints {
					for _, kv := range dp.Attributes.ToSlice() {
						surfaces = append(surfaces, struct{ where, text string }{"metric." + m.Name + ".attr", string(kv.Key) + "=" + kv.Value.Emit()})
					}
				}
			}
		}
	}
	surfaces = append(surfaces,
		struct{ where, text string }{"log.Default", logBuf.String()},
		struct{ where, text string }{"slog.Default", slogBuf.String()},
		struct{ where, text string }{"otel.ErrorHandler", otelErrBuf.String()},
	)

	for _, s := range surfaces {
		for _, marker := range markers {
			require.NotContains(t, s.text, marker, "content-free violation: %s leaked marker %q", s.where, marker)
		}
	}
}

// F3: W3C traceparent ingestion parents the attempt span under the host's
// remote trace and span IDs while keeping all child spans in the same trace.
func TestW3CTraceparentInheritance(t *testing.T) {
	const (
		wantTraceID  = "4bf92f3577b34da6a3ce929d0e0e4736"
		wantParentID = "00f067aa0ba902b7"
		traceparent  = "00-" + wantTraceID + "-" + wantParentID + "-01"
	)

	t.Run("via_WithTraceparent", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp))
		require.NoError(t, err)

		var modelTraceID, toolTraceID string
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(ctx context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
			modelTraceID = trace.SpanContextFromContext(ctx).TraceID().String()
			if len(c.History) == 0 {
				return tether.Answer{Call: &tether.Call{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
			}
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(ctx context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			toolTraceID = trace.SpanContextFromContext(ctx).TraceID().String()
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})

		ctx := tether.WithTraceparent(t.Context(), traceparent)
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1, r2, r3 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r2))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r3))
		_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		require.NoError(t, err)
		require.NoError(t, <-done)

		spans := exporter.GetSpans()
		require.Len(t, spans, 5)
		var root tracetest.SpanStub
		for _, sp := range spans {
			require.Equal(t, wantTraceID, sp.SpanContext.TraceID().String())
			if sp.Name == "agent_tether.attempt" {
				root = sp
			}
		}
		require.True(t, root.SpanContext.IsValid())
		require.True(t, root.Parent.IsValid())
		require.True(t, root.Parent.IsRemote())
		require.Equal(t, wantTraceID, root.Parent.TraceID().String())
		require.Equal(t, wantParentID, root.Parent.SpanID().String())
		require.Equal(t, wantTraceID, modelTraceID)
		require.Equal(t, wantTraceID, toolTraceID)
		for _, sp := range spans {
			if sp.Name != "agent_tether.attempt" {
				require.Equal(t, root.SpanContext.SpanID(), sp.Parent.SpanID())
				require.False(t, sp.Parent.IsRemote())
			}
		}
	})

	t.Run("via_ContextWithTraceparent", func(t *testing.T) {
		const (
			otherTrace  = "0af7651916cd43dd8448eb211c80319c"
			otherParent = "b7ad6b7169203331"
		)
		_, err := tetherotel.ContextWithTraceparent(t.Context(), "invalid-traceparent")
		require.Error(t, err)

		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp))
		require.NoError(t, err)

		ctx, err := tetherotel.ContextWithTraceparent(t.Context(), "00-"+otherTrace+"-"+otherParent+"-01")
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		require.NoError(t, err)
		require.NoError(t, <-done)

		var root tracetest.SpanStub
		for _, sp := range exporter.GetSpans() {
			require.Equal(t, otherTrace, sp.SpanContext.TraceID().String())
			if sp.Name == "agent_tether.attempt" {
				root = sp
			}
		}
		require.True(t, root.Parent.IsRemote())
		require.Equal(t, otherParent, root.Parent.SpanID().String())
	})

	t.Run("invalid_traceparent_ignored_without_leak", func(t *testing.T) {
		const badMarker = "INVALID-MARKER-TRACEPARENT-999"
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp))
		require.NoError(t, err)

		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(tether.WithTraceparent(t.Context(), badMarker), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		require.NoError(t, err)
		require.NoError(t, <-done)

		for _, sp := range exporter.GetSpans() {
			require.NotContains(t, sp.Status.Description, badMarker)
			for _, kv := range sp.Attributes {
				require.NotContains(t, kv.Value.Emit(), badMarker)
			}
			if sp.Name == "agent_tether.attempt" {
				require.True(t, sp.SpanContext.IsValid())
				require.False(t, sp.Parent.IsValid())
			}
		}
	})
}

func TestListenerAndConcurrencyTelemetryMetrics(t *testing.T) {
	for _, tc := range []struct {
		name        string
		frame       string
		wantErr     error
		wantRefKind string
		wantRefCat  string
		wantLimit   string
	}{
		{
			name:        "listener_size",
			frame:       `{"kind":"failure","reason":"listener","category":"size"}`,
			wantErr:     tether.ErrListener,
			wantRefKind: "listener",
			wantRefCat:  "size",
			wantLimit:   "frame_size",
		},
		{
			name:        "concurrency",
			frame:       `{"kind":"failure","reason":"concurrency"}`,
			wantErr:     tether.ErrConcurrent,
			wantRefKind: "concurrency",
			wantRefCat:  "concurrency",
			wantLimit:   "concurrency",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
				return tether.Answer{Text: "ok"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			var start tether.Start
			require.NoError(t, json.NewDecoder(conn).Decode(&start))
			_, err = fmt.Fprintln(conn, tc.frame)
			require.NoError(t, err)
			require.ErrorIs(t, <-done, tc.wantErr)

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			var refusalCount, limitCount int64
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					sum, ok := m.Data.(metricdata.Sum[int64])
					if !ok {
						continue
					}
					for _, dp := range sum.DataPoints {
						am := attrMap(dp.Attributes.ToSlice())
						if m.Name == "agent_tether.refusals" {
							refusalCount += dp.Value
							require.Equal(t, tc.wantRefKind, am["agent_tether.refusal.kind"])
							require.Equal(t, tc.wantRefCat, am["agent_tether.refusal.category"])
						}
						if m.Name == "agent_tether.limit_hits" {
							limitCount += dp.Value
							require.Equal(t, tc.wantLimit, am["agent_tether.limit"])
						}
					}
				}
			}
			require.EqualValues(t, 1, refusalCount)
			require.EqualValues(t, 1, limitCount)
		})
	}
}

func metricInt64Sum(rm metricdata.ResourceMetrics, name string) int64 {
	var total int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, dp := range sum.DataPoints {
					total += dp.Value
				}
			}
		}
	}
	return total
}

func metricHistCount(rm metricdata.ResourceMetrics, name string) uint64 {
	var total uint64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			if hist, ok := m.Data.(metricdata.Histogram[float64]); ok {
				for _, dp := range hist.DataPoints {
					total += dp.Count
				}
			}
		}
	}
	return total
}

// F3: OTel model_calls / tool_calls counters, duration histograms and call spans
// must instrument actual callback executions and agree exactly with Result and Observer.
func TestTelemetryCallCountersAgreeWithResultAndObserver(t *testing.T) {
	type step struct {
		send       string
		wantRefuse bool
	}
	for _, tc := range []struct {
		name           string
		maxTurns       int
		modelErr       error
		toolErr        error
		steps          []step
		wantErr        error
		wantModelCalls int
		wantToolCalls  int
	}{
		{
			name:     "rejected_first_infer_zero_callbacks",
			maxTurns: 3,
			steps: []step{
				{send: `{"kind":"infer","id":1,"route":"wrong","query":"none","body":{"valid":true}}`, wantRefuse: true},
			},
			wantErr:        tether.ErrAuxiliary,
			wantModelCalls: 0,
			wantToolCalls:  0,
		},
		{
			name:     "max_turns_rejected_infer_counts_only_executed",
			maxTurns: 1,
			steps: []step{
				{send: `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`},
				{send: `{"kind":"tool","id":2,"name":"lookup","body":{}}`},
				{send: `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`, wantRefuse: true},
			},
			wantErr:        tether.ErrLimit,
			wantModelCalls: 1,
			wantToolCalls:  1,
		},
		{
			name:     "rejected_unapproved_tool_zero_tool_callbacks",
			maxTurns: 3,
			steps: []step{
				{send: `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`},
				{send: `{"kind":"tool","id":2,"name":"unapproved_tool","body":{}}`, wantRefuse: true},
			},
			wantErr:        tether.ErrTool,
			wantModelCalls: 1,
			wantToolCalls:  0,
		},
		{
			name:     "rejected_mismatched_tool_args_zero_tool_callbacks",
			maxTurns: 3,
			steps: []step{
				{send: `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`},
				{send: `{"kind":"tool","id":2,"name":"lookup","body":{"wrong":true}}`, wantRefuse: true},
			},
			wantErr:        tether.ErrTool,
			wantModelCalls: 1,
			wantToolCalls:  0,
		},
		{
			name:     "executed_model_callback_error_counted",
			maxTurns: 3,
			modelErr: errors.New("provider-503"),
			steps: []step{
				{send: `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`, wantRefuse: true},
			},
			wantErr:        tether.ErrProvider,
			wantModelCalls: 1,
			wantToolCalls:  0,
		},
		{
			name:     "executed_tool_callback_error_counted",
			maxTurns: 3,
			toolErr:  errors.New("tool-boom"),
			steps: []step{
				{send: `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`},
				{send: `{"kind":"tool","id":2,"name":"lookup","body":{}}`, wantRefuse: true},
			},
			wantErr:        tether.ErrTool,
			wantModelCalls: 1,
			wantToolCalls:  1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			var obs tether.Observation
			var modelExecs, toolExecs int
			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
				modelExecs++
				if tc.modelErr != nil {
					return tether.Answer{}, tether.CallbackError{Independent: tc.modelErr}
				}
				return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				toolExecs++
				if tc.toolErr != nil {
					return tether.ToolResult{}, tether.CallbackError{Independent: tc.toolErr}
				}
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			h.Observer = func(o tether.Observation) { obs = o }

			in := fixtureInput()
			in.MaxTurns = tc.maxTurns
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			type runOut struct {
				res tether.Result
				err error
			}
			done := make(chan runOut, 1)
			go func() {
				res, err := h.Run(ctx, in)
				done <- runOut{res, err}
			}()

			conn := waitPeer(t, s.peer, make(chan error, 1))
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))
			for _, st := range tc.steps {
				_, err = fmt.Fprintln(conn, st.send)
				require.NoError(t, err)
				var resp tether.Response
				require.NoError(t, dec.Decode(&resp))
				if st.wantRefuse {
					require.Equal(t, "refuse", resp.Kind)
				} else {
					require.Equal(t, "reply", resp.Kind)
				}
			}
			_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
			require.NoError(t, err)

			out := <-done
			require.ErrorIs(t, out.err, tc.wantErr)

			// Result, Observer and actual callback executions all agree.
			require.Equal(t, tc.wantModelCalls, modelExecs)
			require.Equal(t, tc.wantToolCalls, toolExecs)
			require.Equal(t, tc.wantModelCalls, out.res.ModelCalls)
			require.Equal(t, tc.wantToolCalls, out.res.ToolCalls)
			require.Equal(t, tc.wantModelCalls, obs.ModelCalls)
			require.Equal(t, tc.wantToolCalls, obs.ToolCalls)

			// Spans and root span attributes agree.
			var modelSpans, toolSpans int
			var root tracetest.SpanStub
			for _, sp := range exporter.GetSpans() {
				switch sp.Name {
				case "agent_tether.attempt":
					root = sp
				case "agent_tether.model_call":
					modelSpans++
				case "agent_tether.tool_call":
					toolSpans++
				}
			}
			require.Equal(t, tc.wantModelCalls, modelSpans)
			require.Equal(t, tc.wantToolCalls, toolSpans)
			rootAttrs := attrMap(root.Attributes)
			require.Equal(t, fmt.Sprintf("%d", tc.wantModelCalls), rootAttrs["agent_tether.model_calls"])
			require.Equal(t, fmt.Sprintf("%d", tc.wantToolCalls), rootAttrs["agent_tether.tool_calls"])

			// OTel counter sums and duration histogram counts agree.
			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			require.EqualValues(t, tc.wantModelCalls, metricInt64Sum(rm, "agent_tether.model_calls"))
			require.EqualValues(t, tc.wantModelCalls, metricHistCount(rm, "agent_tether.model_call.duration"))
			require.EqualValues(t, tc.wantToolCalls, metricInt64Sum(rm, "agent_tether.tool_calls"))
			require.EqualValues(t, tc.wantToolCalls, metricHistCount(rm, "agent_tether.tool_call.duration"))
		})
	}
}

// F3: startup span and startup.duration must span container launch through
// runner validation, confinement and CLI launch, ending on readiness or failure.
func TestStartupTelemetryEndsOnReadinessOrStartupFailure(t *testing.T) {
	for _, tc := range []struct {
		name        string
		frame       string
		wantErr     error
		wantCat     string
		wantOutcome string
	}{
		{
			name:        "runner_start_failure",
			frame:       `{"kind":"failure","reason":"start"}`,
			wantErr:     tether.ErrStart,
			wantCat:     "start",
			wantOutcome: "error",
		},
		{
			name:        "runner_sandbox_failure",
			frame:       `{"kind":"failure","reason":"sandbox"}`,
			wantErr:     tether.ErrSandbox,
			wantCat:     "sandbox",
			wantOutcome: "error",
		},
		{
			name:        "eof_before_readiness",
			frame:       "",
			wantErr:     tether.ErrTransport,
			wantCat:     "transport",
			wantOutcome: "error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
				return tether.Answer{Text: "ok"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

			conn := waitPeer(t, s.peer, done)
			var start tether.Start
			require.NoError(t, json.NewDecoder(conn).Decode(&start))
			if tc.frame != "" {
				_, err = fmt.Fprintln(conn, tc.frame)
				require.NoError(t, err)
			}
			conn.Close()
			require.ErrorIs(t, <-done, tc.wantErr)

			var startup tracetest.SpanStub
			var sawStartup bool
			for _, sp := range exporter.GetSpans() {
				if sp.Name == "agent_tether.startup" {
					startup = sp
					sawStartup = true
				}
			}
			require.True(t, sawStartup)
			require.Equal(t, codes.Error, startup.Status.Code)
			require.Equal(t, tc.wantCat, startup.Status.Description)
			require.Equal(t, tc.wantCat, attrMap(startup.Attributes)["agent_tether.error.category"])

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			require.EqualValues(t, 1, metricHistCount(rm, "agent_tether.startup.duration"))
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					if m.Name == "agent_tether.startup.duration" {
						hist := m.Data.(metricdata.Histogram[float64])
						require.Len(t, hist.DataPoints, 1)
						require.Equal(t, tc.wantOutcome, attrMap(hist.DataPoints[0].Attributes.ToSlice())["agent_tether.outcome"])
					}
				}
			}
		})
	}

	t.Run("readiness_includes_runner_boot_and_precedes_model_call", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{}, tether.CallbackError{Independent: errors.New("provider failure")}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		// Simulate runner preflight, confinement and CLI boot time after start frame.
		time.Sleep(30 * time.Millisecond)
		bootDone := time.Now()
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		require.Equal(t, "refuse", r1.Kind)
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrProvider)

		var startup, modelCall tracetest.SpanStub
		for _, sp := range exporter.GetSpans() {
			switch sp.Name {
			case "agent_tether.startup":
				startup = sp
			case "agent_tether.model_call":
				modelCall = sp
			}
		}
		require.Equal(t, codes.Ok, startup.Status.Code)
		require.False(t, startup.EndTime.Before(bootDone), "startup span must include runner boot time")
		require.False(t, modelCall.StartTime.Before(startup.EndTime), "startup span must end before model_call starts")

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		require.EqualValues(t, 1, metricHistCount(rm, "agent_tether.startup.duration"))
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "agent_tether.startup.duration" {
					hist := m.Data.(metricdata.Histogram[float64])
					require.Len(t, hist.DataPoints, 1)
					require.Equal(t, "ok", attrMap(hist.DataPoints[0].Attributes.ToSlice())["agent_tether.outcome"])
				}
			}
		}
	})
}

func TestWrappedCallbackErrorsDoNotMisclassifySpansOrLimits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failTool bool
		cbErr    error
		wantCat  string
	}{
		{"model_deadline_exceeded", false, fmt.Errorf("upstream timeout: %w", context.DeadlineExceeded), "provider"},
		{"model_limit_err", false, fmt.Errorf("upstream rate limit: %w", tether.ErrLimit), "provider"},
		{"model_oom_err", false, fmt.Errorf("upstream oom: %w", tether.ErrOOM), "provider"},
		{"tool_deadline_exceeded", true, fmt.Errorf("tool timeout: %w", context.DeadlineExceeded), "tool"},
		{"tool_lease_err", true, fmt.Errorf("tool lease: %w", tether.ErrLease), "tool"},
		{"tool_size_err", true, fmt.Errorf("tool size: %w", tether.ErrSize), "tool"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
				if !tc.failTool {
					return tether.Answer{}, tether.CallbackError{Independent: tc.cbErr}
				}
				return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{}, tether.CallbackError{Independent: tc.cbErr}
			})

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))
			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			var r1 tether.Response
			require.NoError(t, dec.Decode(&r1))
			if tc.failTool {
				_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
				require.NoError(t, err)
				var r2 tether.Response
				require.NoError(t, dec.Decode(&r2))
				require.Equal(t, "refuse", r2.Kind)
				require.Equal(t, "tool", r2.Category)
			} else {
				require.Equal(t, "refuse", r1.Kind)
				require.Equal(t, "provider", r1.Category)
			}
			_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
			require.NoError(t, err)
			require.Error(t, <-done)

			var errSpans int
			for _, sp := range exporter.GetSpans() {
				for _, ev := range sp.Events {
					require.NotEqual(t, "agent_tether.limit_hit", ev.Name, "wrapped callback error must not emit limit_hit event")
				}
				if sp.Status.Code == codes.Error {
					errSpans++
					require.Equal(t, tc.wantCat, sp.Status.Description)
					require.Equal(t, tc.wantCat, attrMap(sp.Attributes)["agent_tether.error.category"])
				}
			}
			require.Equal(t, 2, errSpans)

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			require.EqualValues(t, 0, metricInt64Sum(rm, "agent_tether.limit_hits"))
			require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.refusals"))
		})
	}
}

type hookBlockingTelemetry struct {
	inner   tether.Telemetry
	onModel func(context.Context)
	onTool  func(context.Context)
}

func (h *hookBlockingTelemetry) StartAttempt(ctx context.Context, info tether.AttemptStart) (context.Context, tether.AttemptRecorder) {
	c, rec := h.inner.StartAttempt(ctx, info)
	return c, &hookBlockingRecorder{inner: rec, onModel: h.onModel, onTool: h.onTool}
}

type hookBlockingRecorder struct {
	inner   tether.AttemptRecorder
	onModel func(context.Context)
	onTool  func(context.Context)
}

func (r *hookBlockingRecorder) StartStartup(ctx context.Context) (context.Context, func(tether.StartupOutcome)) {
	return r.inner.StartStartup(ctx)
}

func (r *hookBlockingRecorder) StartModelCall(ctx context.Context, info tether.ModelCallInfo) (context.Context, func(tether.ModelCallOutcome)) {
	c, end := r.inner.StartModelCall(ctx, info)
	if r.onModel != nil {
		r.onModel(c)
	}
	return c, end
}

func (r *hookBlockingRecorder) StartToolCall(ctx context.Context, info tether.ToolCallInfo) (context.Context, func(tether.ToolCallOutcome)) {
	c, end := r.inner.StartToolCall(ctx, info)
	if r.onTool != nil {
		r.onTool(c)
	}
	return c, end
}

func (r *hookBlockingRecorder) RecordRefusal(ctx context.Context, kind, category string) {
	r.inner.RecordRefusal(ctx, kind, category)
}

func (r *hookBlockingRecorder) RecordLimitHit(ctx context.Context, limit string) {
	r.inner.RecordLimitHit(ctx, limit)
}

func (r *hookBlockingRecorder) End(ctx context.Context, result tether.AttemptOutcome, errCat string) {
	r.inner.End(ctx, result, errCat)
}

func metricHistogramCount(rm metricdata.ResourceMetrics, name string) uint64 {
	var total uint64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			if h, ok := m.Data.(metricdata.Histogram[float64]); ok {
				for _, dp := range h.DataPoints {
					total += dp.Count
				}
			}
		}
	}
	return total
}

// Cancellation during telemetry startup (StartModelCall / StartToolCall)
// must distinguish aborted dispatch from executed callbacks in spans and must
// not increment executed call counters or durations, agreeing with Result and
// Observer.
func TestAbortedTelemetryStartupDoesNotRecordExecutedCalls(t *testing.T) {
	t.Run("aborted_model_dispatch", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		baseTel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		entered := make(chan struct{})
		release := make(chan struct{})
		tel := &hookBlockingTelemetry{
			inner: baseTel,
			onModel: func(context.Context) {
				close(entered)
				<-release
			},
		}

		var obs tether.Observation
		var modelExecs int
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			modelExecs++
			return tether.Answer{Text: "must-not-run"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		h.Observer = func(o tether.Observation) { obs = o }

		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		type resErr struct {
			res tether.Result
			err error
		}
		done := make(chan resErr, 1)
		go func() {
			r, e := h.Run(ctx, fixtureInput())
			done <- resErr{r, e}
		}()

		conn := <-s.peer
		defer conn.Close()
		var start tether.Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)

		<-entered
		cancel(tether.ErrLease)
		<-ctx.Done()
		close(release)

		got := <-done
		require.ErrorIs(t, got.err, tether.ErrLease)
		require.Equal(t, 0, modelExecs)
		require.Equal(t, 0, got.res.ModelCalls)
		require.Equal(t, 0, obs.ModelCalls)

		var sawModelSpan bool
		for _, sp := range exporter.GetSpans() {
			attrs := attrMap(sp.Attributes)
			if sp.Name == "agent_tether.attempt" {
				require.Equal(t, "0", attrs["agent_tether.model_calls"])
			}
			if sp.Name == "agent_tether.model_call" {
				sawModelSpan = true
				require.Equal(t, "true", attrs["agent_tether.aborted"])
				require.Equal(t, "aborted", attrs["agent_tether.outcome"])
				require.Equal(t, "lease", attrs["agent_tether.refusal.category"])
				require.Equal(t, codes.Error, sp.Status.Code)
				require.Equal(t, "lease", attrs["agent_tether.error.category"])
			}
		}
		require.True(t, sawModelSpan, "aborted model dispatch span must still be ended and marked aborted")

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		require.EqualValues(t, 0, metricInt64Sum(rm, "agent_tether.model_calls"), "aborted dispatch must not increment model_calls counter")
		require.EqualValues(t, 0, metricHistogramCount(rm, "agent_tether.model_call.duration"), "aborted dispatch must not record model_call.duration")
		require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.refusals"), "aborted dispatch must record refusal decision")
	})

	t.Run("aborted_tool_dispatch", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		baseTel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		entered := make(chan struct{})
		release := make(chan struct{})
		tel := &hookBlockingTelemetry{
			inner: baseTel,
			onTool: func(context.Context) {
				close(entered)
				<-release
			},
		}

		var obs tether.Observation
		var toolExecs int
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			toolExecs++
			return tether.ToolResult{Text: "must-not-run"}, tether.CallbackError{}
		})
		h.Observer = func(o tether.Observation) { obs = o }

		ctx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()

		type resErr struct {
			res tether.Result
			err error
		}
		done := make(chan resErr, 1)
		go func() {
			r, e := h.Run(ctx, fixtureInput())
			done <- resErr{r, e}
		}()

		conn := <-s.peer
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, err)

		<-entered
		cancel(tether.ErrLease)
		<-ctx.Done()
		close(release)

		got := <-done
		require.ErrorIs(t, got.err, tether.ErrLease)
		require.Equal(t, 0, toolExecs)
		require.Equal(t, 1, got.res.ModelCalls)
		require.Equal(t, 1, obs.ModelCalls)
		require.Equal(t, 0, got.res.ToolCalls)
		require.Equal(t, 0, obs.ToolCalls)

		var sawModelSpan, sawToolSpan bool
		for _, sp := range exporter.GetSpans() {
			attrs := attrMap(sp.Attributes)
			switch sp.Name {
			case "agent_tether.attempt":
				require.Equal(t, "1", attrs["agent_tether.model_calls"])
				require.Equal(t, "0", attrs["agent_tether.tool_calls"])
			case "agent_tether.model_call":
				sawModelSpan = true
				require.Equal(t, "false", attrs["agent_tether.aborted"])
				require.Equal(t, "ok", attrs["agent_tether.outcome"])
			case "agent_tether.tool_call":
				sawToolSpan = true
				require.Equal(t, "true", attrs["agent_tether.aborted"])
				require.Equal(t, "aborted", attrs["agent_tether.outcome"])
				require.Equal(t, "lease", attrs["agent_tether.refusal.category"])
				require.Equal(t, codes.Error, sp.Status.Code)
				require.Equal(t, "lease", attrs["agent_tether.error.category"])
			}
		}
		require.True(t, sawModelSpan)
		require.True(t, sawToolSpan, "aborted tool dispatch span must still be ended and marked aborted")

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.model_calls"))
		require.EqualValues(t, 0, metricInt64Sum(rm, "agent_tether.tool_calls"), "aborted dispatch must not increment tool_calls counter")
		require.EqualValues(t, 0, metricHistogramCount(rm, "agent_tether.tool_call.duration"), "aborted dispatch must not record tool_call.duration")
		require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.refusals"), "aborted dispatch must record refusal decision")
	})
}

// otel receives closed-set error categories from the root package rather
// than raw errors or duplicating InitiatingCause/causeWrapper/stripCallbackErrors.
func TestOtelReceivesClosedSetCategoriesWithoutRawErrors(t *testing.T) {
	src, err := os.ReadFile("otel.go")
	require.NoError(t, err)
	text := string(src)
	require.NotContains(t, text, "type causeWrapper")
	require.NotContains(t, text, "func initiatingCause")
	require.NotContains(t, text, "func stripCallbackErrors")
	require.NotContains(t, text, "tether.InitiatingCause(")
	require.Contains(t, text, "func safeErrorCategory(")
}

type blockingSpanExporter struct {
	mu      sync.Mutex
	spans   []sdktrace.ReadOnlySpan
	onBlock func(name string)
}

func (e *blockingSpanExporter) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	for _, sp := range spans {
		if e.onBlock != nil {
			e.onBlock(sp.Name())
		}
	}
	e.mu.Lock()
	e.spans = append(e.spans, spans...)
	e.mu.Unlock()
	return nil
}

func (e *blockingSpanExporter) Shutdown(context.Context) error { return nil }

func (e *blockingSpanExporter) snapshot() []sdktrace.ReadOnlySpan {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]sdktrace.ReadOnlySpan, len(e.spans))
	copy(out, e.spans)
	return out
}

// A synchronous OTel SpanExporter blocking on agent_tether.startup must not
// block the supervisor's heartbeats or authority checks and expire the lease.
func TestBlockedOTelStartupSpanExporterDoesNotExpireLease(t *testing.T) {
	exportStarted := make(chan struct{})
	releaseExport := make(chan struct{})
	modelEntered := make(chan struct{})
	releaseModel := make(chan struct{})
	var once, releaseOnce, modelOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseExport) }) }
	releaseM := func() { modelOnce.Do(func() { close(releaseModel) }) }
	exporter := &blockingSpanExporter{
		onBlock: func(name string) {
			if name == "agent_tether.startup" {
				once.Do(func() { close(exportStarted) })
				<-releaseExport
			}
		},
	}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	t.Cleanup(release)
	t.Cleanup(releaseM)
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
	require.NoError(t, err)

	s := pipeStarter{peer: make(chan net.Conn, 1)}
	h := newTestHost(s, tel, func(ctx context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
		close(modelEntered)
		select {
		case <-releaseModel:
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		case <-ctx.Done():
			return tether.Answer{}, tether.CallbackError{Interrupted: true}
		}
	}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
		return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
	})
	h.Profile.Config.Heartbeat = 20 * time.Millisecond
	h.Profile.Config.Lease = 80 * time.Millisecond
	h.Profile.Config.Grace = 50 * time.Millisecond

	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, runErr := h.Run(ctx, fixtureInput())
		done <- runErr
	}()

	conn := waitPeer(t, s.peer, done)
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))

	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	select {
	case <-exportStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for startup span export")
	}
	select {
	case <-modelEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked startup span export prevented model callback dispatch")
	}

	// Receive and ack 4 heartbeats (> Lease) while startup span export is blocked.
	for wantID := 1; wantID <= 4; wantID++ {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
		var resp tether.Response
		require.NoError(t, dec.Decode(&resp), "expected heartbeat %d while startup span export is blocked", wantID)
		require.Equal(t, "heartbeat", resp.Kind)
		require.Equal(t, wantID, resp.ID)
		_, err = fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
		require.NoError(t, err)
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	releaseM()

	for {
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
		var resp tether.Response
		require.NoError(t, dec.Decode(&resp))
		if resp.Kind == "heartbeat" {
			_, err = fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
			require.NoError(t, err)
			continue
		}
		require.Equal(t, "reply", resp.Kind)
		require.True(t, resp.Final)
		break
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	release()
	_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	require.NoError(t, err)
	require.NoError(t, <-done)
	require.Len(t, exporter.snapshot(), 3)
}

func metricHistogramSum(rm metricdata.ResourceMetrics, name string) float64 {
	var total float64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			if h, ok := m.Data.(metricdata.Histogram[float64]); ok {
				for _, dp := range h.DataPoints {
					total += dp.Sum
				}
			}
		}
	}
	return total
}

// Duration histograms and Observation.Elapsed must capture elapsed time
// before ending spans or synchronously exporting telemetry.
func TestDurationHistogramsExcludeSynchronousExportLatency(t *testing.T) {
	const exportDelay = 120 * time.Millisecond
	const maxExpected = 80 * time.Millisecond

	cases := []struct {
		spanName   string
		metricName string
		checkObs   bool
	}{
		{spanName: "agent_tether.startup", metricName: "agent_tether.startup.duration"},
		{spanName: "agent_tether.model_call", metricName: "agent_tether.model_call.duration"},
		{spanName: "agent_tether.tool_call", metricName: "agent_tether.tool_call.duration"},
		{spanName: "agent_tether.attempt", metricName: "agent_tether.attempt.duration", checkObs: true},
	}

	for _, tc := range cases {
		t.Run(tc.spanName, func(t *testing.T) {
			exporter := &blockingSpanExporter{
				onBlock: func(name string) {
					if name == tc.spanName {
						time.Sleep(exportDelay)
					}
				},
			}
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			var obs tether.Observation
			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
				if len(c.History) == 0 {
					return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}
				return tether.Answer{Text: "done"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			h.Observer = func(o tether.Observation) { obs = o }

			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() {
				_, runErr := h.Run(ctx, fixtureInput())
				done <- runErr
			}()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))
			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			var r1, r2, r3 tether.Response
			require.NoError(t, dec.Decode(&r1))
			_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			require.NoError(t, err)
			require.NoError(t, dec.Decode(&r2))
			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			require.NoError(t, dec.Decode(&r3))
			_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			require.NoError(t, err)
			require.NoError(t, <-done)

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			gotSum := metricHistogramSum(rm, tc.metricName)
			require.Less(t, gotSum, maxExpected.Seconds(), "%s included synchronous span export latency (%fs)", tc.metricName, gotSum)

			for _, sp := range exporter.snapshot() {
				if sp.Name() == tc.spanName {
					require.Less(t, sp.EndTime().Sub(sp.StartTime()), maxExpected, "span %s duration included export latency", tc.spanName)
				}
			}
			if tc.checkObs {
				require.Less(t, obs.Elapsed, maxExpected, "Observation.Elapsed included synchronous attempt export latency")
			}
		})
	}
}

type slowHookTelemetry struct {
	inner        tether.Telemetry
	refusalDelay time.Duration
	limitDelay   time.Duration
}

func (s slowHookTelemetry) StartAttempt(ctx context.Context, info tether.AttemptStart) (context.Context, tether.AttemptRecorder) {
	ctx, rec := s.inner.StartAttempt(ctx, info)
	return ctx, slowHookRecorder{AttemptRecorder: rec, refusalDelay: s.refusalDelay, limitDelay: s.limitDelay}
}

type slowHookRecorder struct {
	tether.AttemptRecorder
	refusalDelay time.Duration
	limitDelay   time.Duration
}

func (r slowHookRecorder) RecordRefusal(ctx context.Context, kind, category string) {
	if r.refusalDelay > 0 {
		time.Sleep(r.refusalDelay)
	}
	r.AttemptRecorder.RecordRefusal(ctx, kind, category)
}

func (r slowHookRecorder) RecordLimitHit(ctx context.Context, limit string) {
	if r.limitDelay > 0 {
		time.Sleep(r.limitDelay)
	}
	r.AttemptRecorder.RecordLimitHit(ctx, limit)
}

// Attempt, model_call and tool_call durations (both spans and histograms,
// plus Observation.Elapsed) must capture their terminal timestamps before
// preceding synchronous telemetry callbacks (startup export, refusals, limits).
func TestDurationsExcludePrecedingSynchronousTelemetryWork(t *testing.T) {
	const delay = 120 * time.Millisecond
	const maxExpected = 80 * time.Millisecond

	t.Run("failed_startup_export_excluded_from_attempt_duration", func(t *testing.T) {
		exporter := &blockingSpanExporter{
			onBlock: func(name string) {
				if name == "agent_tether.startup" {
					time.Sleep(delay)
				}
			},
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)

		var obs tether.Observation
		h := newTestHost(failingStarter{err: errors.New("boom")}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		h.Observer = func(o tether.Observation) { obs = o }

		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		_, err = h.Run(ctx, fixtureInput())
		require.ErrorIs(t, err, tether.ErrSandbox)

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		gotSum := metricHistogramSum(rm, "agent_tether.attempt.duration")
		require.Less(t, gotSum, maxExpected.Seconds(), "attempt.duration histogram included failed startup export latency (%fs)", gotSum)

		var sawAttempt bool
		for _, sp := range exporter.snapshot() {
			if sp.Name() == "agent_tether.attempt" {
				sawAttempt = true
				require.Less(t, sp.EndTime().Sub(sp.StartTime()), maxExpected, "attempt span duration included failed startup export latency")
			}
		}
		require.True(t, sawAttempt)
		require.Less(t, obs.Elapsed, maxExpected)
	})

	t.Run("terminal_refusal_and_limit_callbacks_excluded_from_attempt_duration", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		baseTel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
		require.NoError(t, err)
		tel := slowHookTelemetry{inner: baseTel, refusalDelay: delay, limitDelay: delay}

		var obs tether.Observation
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			return tether.Answer{Text: "ok"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		h.Observer = func(o tether.Observation) { obs = o }

		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		var start tether.Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"listener","category":"size"}`)
		require.NoError(t, err)
		require.ErrorIs(t, <-done, tether.ErrListener)

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		gotSum := metricHistogramSum(rm, "agent_tether.attempt.duration")
		require.Less(t, gotSum, maxExpected.Seconds(), "attempt.duration histogram included terminal refusal/limit latency (%fs)", gotSum)

		var sawAttempt bool
		for _, sp := range exporter.GetSpans() {
			if sp.Name == "agent_tether.attempt" {
				sawAttempt = true
				require.Less(t, sp.EndTime.Sub(sp.StartTime), maxExpected, "attempt span duration included terminal refusal/limit latency")
			}
		}
		require.True(t, sawAttempt)
		require.Less(t, obs.Elapsed, maxExpected, "Observation.Elapsed included terminal refusal/limit latency")
	})

	t.Run("dispatch_refusal_excluded_from_model_and_tool_call_durations", func(t *testing.T) {
		for _, failTool := range []bool{false, true} {
			name := "model_call"
			spanName := "agent_tether.model_call"
			metricName := "agent_tether.model_call.duration"
			if failTool {
				name = "tool_call"
				spanName = "agent_tether.tool_call"
				metricName = "agent_tether.tool_call.duration"
			}
			t.Run(name, func(t *testing.T) {
				exporter := tracetest.NewInMemoryExporter()
				tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
				t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
				reader := sdkmetric.NewManualReader()
				mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
				t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

				baseTel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
				require.NoError(t, err)
				tel := slowHookTelemetry{inner: baseTel, refusalDelay: delay}

				s := pipeStarter{peer: make(chan net.Conn, 1)}
				h := newTestHost(s, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					if !failTool {
						return tether.Answer{}, tether.CallbackError{Independent: errors.New("provider failed")}
					}
					return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{}, tether.CallbackError{Independent: errors.New("tool failed")}
				})

				ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
				defer stop()
				done := make(chan error, 1)
				go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

				conn := waitPeer(t, s.peer, done)
				defer conn.Close()
				dec := json.NewDecoder(conn)
				var start tether.Start
				require.NoError(t, dec.Decode(&start))
				_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
				require.NoError(t, err)
				var r1 tether.Response
				require.NoError(t, dec.Decode(&r1))
				if failTool {
					_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
					require.NoError(t, err)
					var r2 tether.Response
					require.NoError(t, dec.Decode(&r2))
					require.Equal(t, "refuse", r2.Kind)
				} else {
					require.Equal(t, "refuse", r1.Kind)
				}
				_, err = fmt.Fprintln(conn, `{"kind":"failure","reason":"refused"}`)
				require.NoError(t, err)
				require.Error(t, <-done)

				var rm metricdata.ResourceMetrics
				require.NoError(t, reader.Collect(context.Background(), &rm))
				gotSum := metricHistogramSum(rm, metricName)
				require.Less(t, gotSum, maxExpected.Seconds(), "%s histogram included dispatch refusal telemetry latency (%fs)", metricName, gotSum)

				var sawSpan bool
				for _, sp := range exporter.GetSpans() {
					if sp.Name == spanName {
						sawSpan = true
						require.Less(t, sp.EndTime.Sub(sp.StartTime), maxExpected, "%s span duration included dispatch refusal telemetry latency", spanName)
					}
				}
				require.True(t, sawSpan)
			})
		}
	})
}

// Preflight input, authority and frame-size failures must emit sanitized
// OTel spans, refusal events/counters and limit-hit counters without leaking
// untrusted input or exception strings.
func TestPreflightRejectionsEmitSanitizedOTelTelemetry(t *testing.T) {
	const (
		secretModel = "MARKER-PREFLIGHT-MODEL-901"
		secretTool  = "MARKER-PREFLIGHT-TOOL-902!"
		secretAuth  = "MARKER-PREFLIGHT-AUTH-903"
		secretPad   = "MARKER-PREFLIGHT-FRAME-904"
		traceID     = "4bf92f3577b34da6a3ce929d0e0e4736"
		parentID    = "00f067aa0ba902b7"
		tpHeader    = "00-" + traceID + "-" + parentID + "-01"
	)

	makeEnvelopeOversizedInput := func(t *testing.T) tether.Input {
		t.Helper()
		in := tether.Input{
			Instructions: "ok",
			Parts:        []string{""},
			Model:        "host-model",
			MaxTokens:    64,
			MaxTurns:     1,
		}
		base, err := json.Marshal(in)
		require.NoError(t, err)
		pad := tether.MaxFrame - len(base) - 16
		require.Greater(t, pad, len(secretPad))
		in.Parts[0] = secretPad + strings.Repeat("p", pad-len(secretPad))
		require.NoError(t, in.Validate())
		return in
	}

	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input)
		wantErr     error
		wantErrCat  string
		wantRefCat  string
		wantLimit   string
		secretCheck string
	}{
		{
			name: "invalid_tool_name_and_untrusted_model",
			setup: func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input) {
				h := newTestHost(failingStarter{err: errors.New("must-not-start")}, tel, nil, nil)
				in := fixtureInput()
				in.Model = secretModel
				in.Tools = []tether.Definition{{Name: secretTool, Description: "bad", Schema: json.RawMessage(`{"type":"object"}`)}}
				ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), tpHeader), 5*time.Second)
				t.Cleanup(stop)
				return ctx, h, in
			},
			wantErr:     tether.ErrToolName,
			wantErrCat:  "input",
			wantRefCat:  "input",
			secretCheck: secretTool,
		},
		{
			name: "preflight_authority_denied",
			setup: func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input) {
				auth := &failingAuthority{err: errors.New(secretAuth)}
				auth.fail.Store(true)
				h := newTestHost(failingStarter{err: errors.New("must-not-start")}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "ok"}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
				})
				h.Authority = auth
				ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), tpHeader), 5*time.Second)
				t.Cleanup(stop)
				return ctx, h, fixtureInput()
			},
			wantErr:     tether.ErrLease,
			wantErrCat:  "lease",
			wantRefCat:  "lease",
			wantLimit:   "lease",
			secretCheck: secretAuth,
		},
		{
			name: "start_frame_size_exceeded",
			setup: func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input) {
				h := newTestHost(failingStarter{err: errors.New("must-not-start")}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "ok"}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
				})
				ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), tpHeader), 5*time.Second)
				t.Cleanup(stop)
				return ctx, h, makeEnvelopeOversizedInput(t)
			},
			wantErr:     tether.ErrSize,
			wantErrCat:  "size",
			wantRefCat:  "size",
			wantLimit:   "frame_size",
			secretCheck: secretPad,
		},
		{
			name: "attachment_count_exceeded",
			setup: func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input) {
				h := newTestHost(failingStarter{err: errors.New("must-not-start")}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "ok"}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
				})
				in := fixtureInput()
				atts := make([]tether.Attachment, tether.MaxAttachments+1)
				for i := range atts {
					a, aErr := tether.NewAttachment(fmt.Sprintf("doc-%d", i), tether.AttachmentDocument, "text/plain", "", []byte("ok"))
					require.NoError(t, aErr)
					atts[i] = a
				}
				in.Attachments = atts
				ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), tpHeader), 5*time.Second)
				t.Cleanup(stop)
				return ctx, h, in
			},
			wantErr:     tether.ErrAttachmentCount,
			wantErrCat:  "attachment_count",
			wantRefCat:  "attachment_count",
			wantLimit:   "attachment_count",
			secretCheck: secretPad,
		},
		{
			name: "attachment_single_size_exceeded",
			setup: func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input) {
				h := newTestHost(failingStarter{err: errors.New("must-not-start")}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "ok"}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
				})
				in := fixtureInput()
				in.Attachments = []tether.Attachment{{
					ID:        "big-1",
					Kind:      tether.AttachmentDocument,
					MediaType: "text/plain",
					SHA256:    strings.Repeat("a", 64),
					Size:      tether.MaxAttachmentBytes + 1,
					Data:      []byte("x"),
				}}
				ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), tpHeader), 5*time.Second)
				t.Cleanup(stop)
				return ctx, h, in
			},
			wantErr:     tether.ErrAttachmentSize,
			wantErrCat:  "attachment_size",
			wantRefCat:  "attachment_size",
			wantLimit:   "attachment_size",
			secretCheck: secretPad,
		},
		{
			name: "attachment_total_size_exceeded",
			setup: func(t *testing.T, tel tether.Telemetry) (context.Context, tether.Host, tether.Input) {
				h := newTestHost(failingStarter{err: errors.New("must-not-start")}, tel, func(_ context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
					return tether.Answer{Text: "ok"}, tether.CallbackError{}
				}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
					return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
				})
				in := fixtureInput()
				chunk := bytes.Repeat([]byte("a"), tether.MaxAttachmentBytes-1024)
				a1, aErr := tether.NewAttachment("doc-1", tether.AttachmentDocument, "text/plain", "", chunk)
				require.NoError(t, aErr)
				a2, aErr := tether.NewAttachment("doc-2", tether.AttachmentDocument, "text/plain", "", chunk)
				require.NoError(t, aErr)
				a3, aErr := tether.NewAttachment("doc-3", tether.AttachmentDocument, "text/plain", "", chunk)
				require.NoError(t, aErr)
				in.Attachments = []tether.Attachment{a1, a2, a3}
				ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), tpHeader), 5*time.Second)
				t.Cleanup(stop)
				return ctx, h, in
			},
			wantErr:     tether.ErrAttachmentTotalSize,
			wantErrCat:  "attachment_total_size",
			wantRefCat:  "attachment_total_size",
			wantLimit:   "attachment_total_size",
			secretCheck: secretPad,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			ctx, h, in := tc.setup(t, tel)
			_, err = h.Run(ctx, in)
			require.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != tether.ErrSize {
				require.NotErrorIs(t, err, tether.ErrSize)
			}

			spans := exporter.GetSpans()
			require.Len(t, spans, 1, "preflight rejection must emit only the root attempt span")
			root := spans[0]
			require.Equal(t, "agent_tether.attempt", root.Name)
			require.Equal(t, traceID, root.SpanContext.TraceID().String())
			require.Equal(t, parentID, root.Parent.SpanID().String())
			require.Equal(t, codes.Error, root.Status.Code)
			require.Equal(t, tc.wantErrCat, root.Status.Description)
			attrs := attrMap(root.Attributes)
			require.Equal(t, tc.wantErrCat, attrs["agent_tether.error.category"])
			require.Equal(t, "error", attrs["agent_tether.outcome"])
			require.Empty(t, attrs["agent_tether.model"])

			// Verify zero marker leakage on span attributes, status and events.
			for _, bad := range []string{tc.secretCheck, secretModel, secretTool, secretAuth, secretPad} {
				require.NotContains(t, root.Status.Description, bad)
				for _, kv := range root.Attributes {
					require.NotContains(t, kv.Value.Emit(), bad)
				}
				for _, ev := range root.Events {
					for _, kv := range ev.Attributes {
						require.NotContains(t, kv.Value.Emit(), bad)
					}
				}
			}

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.attempts"))
			require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.refusals"))
			if tc.wantLimit != "" {
				require.EqualValues(t, 1, metricInt64Sum(rm, "agent_tether.limit_hits"))
			} else {
				require.EqualValues(t, 0, metricInt64Sum(rm, "agent_tether.limit_hits"))
			}

			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					sum, ok := m.Data.(metricdata.Sum[int64])
					if !ok {
						continue
					}
					for _, dp := range sum.DataPoints {
						am := attrMap(dp.Attributes.ToSlice())
						if m.Name == "agent_tether.refusals" {
							require.Equal(t, "preflight", am["agent_tether.refusal.kind"])
							require.Equal(t, tc.wantRefCat, am["agent_tether.refusal.category"])
						}
						if m.Name == "agent_tether.limit_hits" && tc.wantLimit != "" {
							require.Equal(t, tc.wantLimit, am["agent_tether.limit"])
						}
					}
				}
			}
		})
	}
}

// agent_tether.refusals counts refusal decisions across preflight,
// dispatch, listener and concurrency checks without requiring confirmed wire
// delivery, so its metric description must describe refusal decisions rather
// than claiming refusals were sent to the sandbox.
func TestRefusalCounterDescriptionReflectsRefusalDecisions(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
	require.NoError(t, err)

	ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
		Profile: "fixture",
		Runtime: "runsc",
		Model:   "host-model",
	})
	rec.RecordRefusal(ctx, "preflight", "config")
	rec.RecordRefusal(ctx, "infer", "request")
	rec.RecordRefusal(ctx, "listener", "route")
	rec.RecordRefusal(ctx, "concurrency", "concurrency")
	rec.End(ctx, tether.AttemptOutcome{}, "config")

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	var desc string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "agent_tether.refusals" {
				desc = m.Description
			}
		}
	}
	require.NotEmpty(t, desc)
	lower := strings.ToLower(desc)
	require.NotContains(t, lower, "sent to the sandbox")
	require.Contains(t, lower, "refusal decisions")
	for _, kind := range []string{"preflight", "dispatch", "listener", "concurrency"} {
		require.Contains(t, lower, kind)
	}
}

func TestOtelSanitizesDirectErrorCategoryInputs(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
	require.NoError(t, err)

	ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
		Profile: "fixture",
		Runtime: "runsc",
		Model:   "host-model",
	})
	_, endStartup := rec.StartStartup(ctx)
	endStartup(tether.StartupOutcome{ErrorCategory: "secret-startup-leak"})
	_, endModel := rec.StartModelCall(ctx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
	endModel(tether.ModelCallOutcome{ErrorCategory: "secret-model-leak"})
	rec.End(ctx, tether.AttemptOutcome{}, "secret-end-leak")

	spans := exporter.GetSpans()
	require.Len(t, spans, 3)
	for _, sp := range spans {
		require.NotContains(t, sp.Status.Description, "secret-")
		for _, kv := range sp.Attributes {
			require.NotContains(t, kv.Value.Emit(), "secret-")
		}
		attrs := attrMap(sp.Attributes)
		switch sp.Name {
		case "agent_tether.startup":
			require.Equal(t, "sandbox", attrs["agent_tether.error.category"])
			require.Equal(t, "sandbox", sp.Status.Description)
		case "agent_tether.model_call":
			require.Equal(t, "internal", attrs["agent_tether.error.category"])
			require.Equal(t, "internal", sp.Status.Description)
		case "agent_tether.attempt":
			require.Equal(t, "internal", attrs["agent_tether.error.category"])
			require.Equal(t, "internal", sp.Status.Description)
		}
	}
}

type delayedTeardownInstance struct {
	net.Conn
	closeDelay time.Duration
	drainDelay time.Duration
	oomDelay   time.Duration
	oomKilled  bool
	oomCode    int
	closeOnce  sync.Once
}

func (d *delayedTeardownInstance) Name() string { return "delayed-teardown-box" }

func (d *delayedTeardownInstance) Read(p []byte) (int, error) {
	n, err := d.Conn.Read(p)
	if err != nil && d.drainDelay > 0 {
		time.Sleep(d.drainDelay)
	}
	return n, err
}

func (d *delayedTeardownInstance) Close() error {
	var err error
	d.closeOnce.Do(func() {
		if d.closeDelay > 0 {
			time.Sleep(d.closeDelay)
		}
		err = d.Conn.Close()
	})
	return err
}

func (d *delayedTeardownInstance) OOMKilled(context.Context) (bool, int, error) {
	if d.oomDelay > 0 {
		time.Sleep(d.oomDelay)
	}
	return d.oomKilled, d.oomCode, nil
}

type delayedTeardownStarter struct {
	peer       chan net.Conn
	closeDelay time.Duration
	drainDelay time.Duration
	oomDelay   time.Duration
	oomKilled  bool
	oomCode    int
}

func (s delayedTeardownStarter) Start(context.Context, tether.Isolation) (tether.Instance, error) {
	a, b := net.Pipe()
	s.peer <- b
	return &delayedTeardownInstance{
		Conn:       a,
		closeDelay: s.closeDelay,
		drainDelay: s.drainDelay,
		oomDelay:   s.oomDelay,
		oomKilled:  s.oomKilled,
		oomCode:    s.oomCode,
	}, nil
}

func TestFailedStartupSpanExcludesDelayedTeardownAndDrain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sendFrame  string
		cancelRun  bool
		closeDelay time.Duration
		drainDelay time.Duration
		oomDelay   time.Duration
		oomKilled  bool
		oomCode    int
		wantErr    error
		wantCat    string
	}{
		{
			name:       "start_failure_excludes_close_and_readDone_drain",
			sendFrame:  `{"kind":"failure","reason":"start"}`,
			closeDelay: 150 * time.Millisecond,
			drainDelay: 100 * time.Millisecond,
			wantErr:    tether.ErrStart,
			wantCat:    "start",
		},
		{
			name:       "context_cancel_during_startup_excludes_close_and_readDone_drain",
			cancelRun:  true,
			closeDelay: 120 * time.Millisecond,
			drainDelay: 100 * time.Millisecond,
			wantErr:    context.Canceled,
			wantCat:    "canceled",
		},
		{
			name:       "startup_transport_oom_excludes_close_drain_and_oom_query",
			closeDelay: 120 * time.Millisecond,
			drainDelay: 80 * time.Millisecond,
			oomDelay:   100 * time.Millisecond,
			oomKilled:  true,
			oomCode:    137,
			wantErr:    tether.ErrOOM,
			wantCat:    "oom",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

			tel, err := tetherotel.New(tetherotel.WithTracerProvider(tp), tetherotel.WithMeterProvider(mp))
			require.NoError(t, err)

			starter := delayedTeardownStarter{
				peer:       make(chan net.Conn, 1),
				closeDelay: tc.closeDelay,
				drainDelay: tc.drainDelay,
				oomDelay:   tc.oomDelay,
				oomKilled:  tc.oomKilled,
				oomCode:    tc.oomCode,
			}
			h := newTestHost(starter, tel, func(context.Context, tether.Conversation) (tether.Answer, tether.CallbackError) {
				return tether.Answer{Text: "ok"}, tether.CallbackError{}
			}, func(context.Context, tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{}, tether.CallbackError{}
			})

			runCtx, cancelRun := context.WithCancel(t.Context())
			defer cancelRun()
			ctx, stop := context.WithTimeout(runCtx, 5*time.Second)
			defer stop()

			done := make(chan error, 1)
			go func() {
				_, runErr := h.Run(ctx, fixtureInput())
				done <- runErr
			}()

			conn := <-starter.peer
			var start tether.Start
			require.NoError(t, json.NewDecoder(conn).Decode(&start))
			switch {
			case tc.cancelRun:
				cancelRun()
			case tc.sendFrame != "":
				_, err = fmt.Fprintln(conn, tc.sendFrame)
				require.NoError(t, err)
			default:
				require.NoError(t, conn.Close())
			}

			runErr := <-done
			_ = conn.Close()
			require.ErrorIs(t, runErr, tc.wantErr)

			var startupSpan, attemptSpan *tracetest.SpanStub
			for i := range exporter.GetSpans() {
				sp := exporter.GetSpans()[i]
				switch sp.Name {
				case "agent_tether.startup":
					s := sp
					startupSpan = &s
				case "agent_tether.attempt":
					s := sp
					attemptSpan = &s
				}
			}
			require.NotNil(t, startupSpan)
			require.NotNil(t, attemptSpan)
			require.Equal(t, tc.wantCat, attrMap(startupSpan.Attributes)["agent_tether.error.category"])
			require.Equal(t, tc.wantCat, startupSpan.Status.Description)

			startupDur := startupSpan.EndTime.Sub(startupSpan.StartTime)
			attemptDur := attemptSpan.EndTime.Sub(attemptSpan.StartTime)
			require.GreaterOrEqual(t, attemptDur, tc.closeDelay,
				"attempt duration must reflect delayed teardown so test actually exercised cleanup delay")
			require.Less(t, startupDur, tc.closeDelay,
				"failed startup span duration (%v) must exclude delayed teardown/drain (%v)", startupDur, tc.closeDelay)

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			startupMetricDur := time.Duration(metricHistogramSum(rm, "agent_tether.startup.duration") * float64(time.Second))
			require.Less(t, startupMetricDur, tc.closeDelay,
				"failed startup duration metric (%v) must exclude delayed teardown/drain (%v)", startupMetricDur, tc.closeDelay)
		})
	}
}

// A permanently blocked synchronous SpanExporter must never prevent
// callback dispatch, delay replies to the sandbox, suppress metrics, or
// indefinitely block teardown after completion or cancellation.
func TestPermanentlyBlockedSpanExporterDoesNotBlockDispatchRepliesOrTeardown(t *testing.T) {
	newBlockedSetup := func(t *testing.T, blockOn string, grace time.Duration) (*tetherotel.Telemetry, *sdkmetric.ManualReader, chan struct{}) {
		t.Helper()
		blocked := make(chan struct{})
		releaseCh := make(chan struct{})
		var blockOnce, releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
		exporter := &blockingSpanExporter{
			onBlock: func(name string) {
				if blockOn == "" || name == blockOn {
					blockOnce.Do(func() { close(blocked) })
					<-releaseCh
				}
			},
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		// LIFO cleanup: release runs BEFORE tp.Shutdown so test cleanup never hangs.
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		t.Cleanup(release)
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithShutdownTimeout(grace),
		)
		require.NoError(t, err)
		return tel, reader, blocked
	}

	for _, blockSpan := range []string{"agent_tether.startup", "agent_tether.model_call", "agent_tether.tool_call", "agent_tether.attempt"} {
		t.Run("completion_with_permanently_blocked_"+blockSpan, func(t *testing.T) {
			tel, reader, blocked := newBlockedSetup(t, blockSpan, 80*time.Millisecond)
			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
				if len(c.History) == 0 {
					return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}
				return tether.Answer{Text: "done"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			h.Profile.Config.Grace = 80 * time.Millisecond

			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			done := make(chan error, 1)
			go func() {
				res, runErr := h.Run(ctx, fixtureInput())
				if runErr == nil && res.Text != "done" {
					runErr = errors.New("unexpected text")
				}
				done <- runErr
			}()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))

			readReply := func() tether.Response {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(500*time.Millisecond)))
				defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
				for {
					var resp tether.Response
					require.NoError(t, dec.Decode(&resp))
					if resp.Kind == "heartbeat" {
						_, _ = fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
						continue
					}
					return resp
				}
			}

			_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			r1 := readReply()
			require.Equal(t, "reply", r1.Kind)
			require.False(t, r1.Final)

			_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			require.NoError(t, err)
			r2 := readReply()
			require.Equal(t, "reply", r2.Kind)

			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			r3 := readReply()
			require.Equal(t, "reply", r3.Kind)
			require.True(t, r3.Final)

			_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			require.NoError(t, err)

			select {
			case runErr := <-done:
				require.NoError(t, runErr)
			case <-time.After(1500 * time.Millisecond):
				t.Fatalf("Host.Run hung indefinitely when %s exporter was permanently blocked", blockSpan)
			}

			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected exporter to block on %s", blockSpan)
			}

			// Metrics must still be recorded even though span export is blocked.
			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			names := metricNames(rm)
			require.Contains(t, names, "agent_tether.startup.duration")
			require.Contains(t, names, "agent_tether.model_calls")
			require.Contains(t, names, "agent_tether.tool_calls")
			require.Contains(t, names, "agent_tether.attempts")
		})
	}

	t.Run("cancellation_teardown_bounded_when_exporter_permanently_blocked", func(t *testing.T) {
		tel, _, blocked := newBlockedSetup(t, "agent_tether.startup", 80*time.Millisecond)
		modelEntered := make(chan struct{})
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(ctx context.Context, _ tether.Conversation) (tether.Answer, tether.CallbackError) {
			close(modelEntered)
			<-ctx.Done()
			return tether.Answer{}, tether.CallbackError{Interrupted: true}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		h.Profile.Config.Grace = 80 * time.Millisecond

		runCtx, cancel := context.WithCancelCause(t.Context())
		ctx, stop := context.WithTimeout(runCtx, 5*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		var start tether.Start
		require.NoError(t, json.NewDecoder(conn).Decode(&start))
		_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)

		select {
		case <-blocked:
		case <-time.After(time.Second):
			t.Fatal("expected startup exporter to block")
		}
		select {
		case <-modelEntered:
		case <-time.After(time.Second):
			t.Fatal("permanently blocked startup exporter prevented model callback dispatch")
		}

		cancel(tether.ErrLease)

		select {
		case runErr := <-done:
			require.ErrorIs(t, runErr, tether.ErrLease)
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("Host.Run teardown blocked indefinitely after cancellation with permanently blocked exporter")
		}
	})

	t.Run("preflight_failure_bounded_when_exporter_permanently_blocked", func(t *testing.T) {
		tel, _, _ := newBlockedSetup(t, "agent_tether.attempt", 80*time.Millisecond)
		h := newTestHost(pipeStarter{peer: make(chan net.Conn, 1)}, tel, nil, nil)
		h.Profile.Config.Grace = 80 * time.Millisecond
		h.Profile.ID = "" // triggers ErrConfig preflight failure

		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

		select {
		case runErr := <-done:
			require.ErrorIs(t, runErr, tether.ErrConfig)
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("preflight failure hung indefinitely with permanently blocked exporter")
		}
	})

	t.Run("direct_recorder_decouples_end_and_bounds_shutdown", func(t *testing.T) {
		tel, _, blocked := newBlockedSetup(t, "", 80*time.Millisecond)
		ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
			Profile: "fixture",
			Runtime: "runsc",
			Model:   "host-model",
			Tools:   []string{"lookup"},
		})
		_, endStartup := rec.StartStartup(ctx)
		_, endModel := rec.StartModelCall(ctx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
		_, endTool := rec.StartToolCall(ctx, tether.ToolCallInfo{ID: 2, Name: "lookup"})

		t0 := time.Now()
		endStartup(tether.StartupOutcome{EndedAt: time.Now()})
		endModel(tether.ModelCallOutcome{HasToolCall: true, EndedAt: time.Now()})
		endTool(tether.ToolCallOutcome{EndedAt: time.Now()})
		require.Less(t, time.Since(t0), 100*time.Millisecond, "child span end callbacks must not block on synchronous exporter")

		select {
		case <-blocked:
		case <-time.After(time.Second):
			t.Fatal("expected exporter to be invoked asynchronously")
		}

		endDone := make(chan struct{})
		go func() {
			rec.End(ctx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
			close(endDone)
		}()
		select {
		case <-endDone:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("AttemptRecorder.End blocked indefinitely with permanently blocked exporter")
		}
	})
}

type blockingRefusalWrapper struct {
	inner   tether.Telemetry
	release chan struct{}
}

func (w *blockingRefusalWrapper) StartAttempt(ctx context.Context, info tether.AttemptStart) (context.Context, tether.AttemptRecorder) {
	c, rec := w.inner.StartAttempt(ctx, info)
	return c, &blockingRefusalRecorder{AttemptRecorder: rec, release: w.release}
}

type blockingRefusalRecorder struct {
	tether.AttemptRecorder
	release chan struct{}
}

func (r *blockingRefusalRecorder) RecordRefusal(ctx context.Context, kind, category string) {
	<-r.release
	r.AttemptRecorder.RecordRefusal(ctx, kind, category)
}

// Blocked OTel exporters must not accumulate worker goroutines across
// attempts, and abandoning queued End (or omitting End) must never strand
// inner otel worker goroutines.
func TestOtelWorkerLifetimeBoundedAndIndependentCleanup(t *testing.T) {
	t.Run("blocked_exporter_workers_bounded_across_attempts", func(t *testing.T) {
		const attempts = 36
		release := make(chan struct{})
		exp := &blockingSpanExporter{
			onBlock: func(string) { <-release },
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
		// LIFO: release before tp.Shutdown.
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		t.Cleanup(func() {
			close(release)
			time.Sleep(30 * time.Millisecond)
		})
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithShutdownTimeout(10*time.Millisecond),
		)
		require.NoError(t, err)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		for i := 0; i < attempts; i++ {
			ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
			})
			_, endStartup := rec.StartStartup(ctx)
			endStartup(tether.StartupOutcome{EndedAt: time.Now()})
			rec.End(ctx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
		}

		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 20, "blocked OTel exporter leaked unbounded workers across %d attempts (before=%d after=%d growth=%d)", attempts, before, after, growth)
	})

	t.Run("missing_End_does_not_strand_inner_worker", func(t *testing.T) {
		const attempts = 30
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
		)
		require.NoError(t, err)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		for i := 0; i < attempts; i++ {
			ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
			})
			_, endStartup := rec.StartStartup(ctx)
			endStartup(tether.StartupOutcome{EndedAt: time.Now()})
			// Intentionally do NOT call rec.End to simulate abandoned outer End.
		}

		require.Eventually(t, func() bool {
			return len(exporter.GetSpans()) == attempts
		}, 2*time.Second, 5*time.Millisecond)

		runtime.GC()
		time.Sleep(30 * time.Millisecond)
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 4, "omitting rec.End stranded inner otel workers (before=%d after=%d growth=%d)", before, after, growth)
	})

	t.Run("abandoned_outer_End_with_blocked_otel_exporter_bounds_all_workers", func(t *testing.T) {
		const attempts = 24
		outerRelease := make(chan struct{})
		innerRelease := make(chan struct{})

		exp := &blockingSpanExporter{
			onBlock: func(string) { <-innerRelease },
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		t.Cleanup(func() {
			close(outerRelease)
			close(innerRelease)
			time.Sleep(30 * time.Millisecond)
		})
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		baseTel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithShutdownTimeout(15*time.Millisecond),
		)
		require.NoError(t, err)
		wrapped := &blockingRefusalWrapper{inner: baseTel, release: outerRelease}

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		for i := 0; i < attempts; i++ {
			h := newTestHost(pipeStarter{peer: make(chan net.Conn, 1)}, wrapped, nil, nil)
			h.Profile.Config.Grace = 15 * time.Millisecond
			h.Profile.ID = "" // triggers preflight refusal (blocks in outer wrapper before rec.End)
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			_, runErr := h.Run(ctx, fixtureInput())
			stop()
			require.ErrorIs(t, runErr, tether.ErrConfig)
		}

		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 20, "abandoned outer queue with blocked inner exporter leaked unbounded workers (before=%d after=%d growth=%d)", before, after, growth)
	})
}

type blockingStartSpanProcessor struct {
	blockSpan string
	blocked   chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (p *blockingStartSpanProcessor) OnStart(_ context.Context, s sdktrace.ReadWriteSpan) {
	if p.blockSpan == "" || s.Name() == p.blockSpan {
		p.once.Do(func() {
			if p.blocked != nil {
				close(p.blocked)
			}
		})
		<-p.release
	}
}

func (p *blockingStartSpanProcessor) OnEnd(sdktrace.ReadOnlySpan)      {}
func (p *blockingStartSpanProcessor) Shutdown(context.Context) error   { return nil }
func (p *blockingStartSpanProcessor) ForceFlush(context.Context) error { return nil }

// Permanently blocked tracer.Start (SpanProcessor.OnStart) hooks must be
// bounded independently of the attempt deadline for both direct OTel usage and
// Host.Run, keep metrics working, and bound worker goroutines across attempts.
func TestPermanentlyBlockedTracerStartBounded(t *testing.T) {
	newBlockedStartSetup := func(t *testing.T, blockSpan string, startTimeout time.Duration) (*tetherotel.Telemetry, *sdkmetric.ManualReader, chan struct{}) {
		t.Helper()
		blocked := make(chan struct{})
		releaseCh := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
		sp := &blockingStartSpanProcessor{
			blockSpan: blockSpan,
			blocked:   blocked,
			release:   releaseCh,
		}
		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sp))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		t.Cleanup(release)
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(startTimeout),
			tetherotel.WithShutdownTimeout(startTimeout),
		)
		require.NoError(t, err)
		return tel, reader, blocked
	}

	for _, blockSpan := range []string{"agent_tether.attempt", "agent_tether.startup", "agent_tether.model_call", "agent_tether.tool_call"} {
		t.Run("direct_blocked_on_"+blockSpan, func(t *testing.T) {
			tel, reader, blocked := newBlockedStartSetup(t, blockSpan, 50*time.Millisecond)
			ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
			defer stop()

			done := make(chan struct{})
			go func() {
				defer close(done)
				aCtx, rec := tel.StartAttempt(ctx, tether.AttemptStart{
					Profile: "fixture",
					Runtime: "runsc",
					Model:   "host-model",
					Tools:   []string{"lookup"},
				})
				_, endStartup := rec.StartStartup(aCtx)
				endStartup(tether.StartupOutcome{EndedAt: time.Now()})
				_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
				endModel(tether.ModelCallOutcome{HasToolCall: true, EndedAt: time.Now()})
				_, endTool := rec.StartToolCall(aCtx, tether.ToolCallInfo{ID: 2, Name: "lookup"})
				endTool(tether.ToolCallOutcome{EndedAt: time.Now()})
				rec.End(aCtx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
			}()

			select {
			case <-done:
			case <-time.After(1200 * time.Millisecond):
				t.Fatalf("direct otel calls hung on permanently blocked OnStart for %s", blockSpan)
			}
			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected OnStart to block on %s", blockSpan)
			}

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			names := metricNames(rm)
			require.Contains(t, names, "agent_tether.startup.duration")
			require.Contains(t, names, "agent_tether.model_calls")
			require.Contains(t, names, "agent_tether.tool_calls")
			require.Contains(t, names, "agent_tether.attempts")
		})

		t.Run("host_run_blocked_on_"+blockSpan, func(t *testing.T) {
			tel, reader, blocked := newBlockedStartSetup(t, blockSpan, 50*time.Millisecond)
			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
				if len(c.History) == 0 {
					return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}
				return tether.Answer{Text: "done"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			h.Profile.Config.Grace = 120 * time.Millisecond

			ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
			defer stop()

			done := make(chan error, 1)
			go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))

			readReply := func() tether.Response {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
				defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
				for {
					var resp tether.Response
					require.NoError(t, dec.Decode(&resp))
					if resp.Kind == "heartbeat" {
						_, err := fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
						require.NoError(t, err)
						continue
					}
					return resp
				}
			}

			_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			r1 := readReply()
			require.Equal(t, "reply", r1.Kind)

			_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			require.NoError(t, err)
			r2 := readReply()
			require.Equal(t, "reply", r2.Kind)

			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			r3 := readReply()
			require.Equal(t, "reply", r3.Kind)
			require.True(t, r3.Final)

			_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			require.NoError(t, err)

			select {
			case runErr := <-done:
				require.NoError(t, runErr)
			case <-time.After(1500 * time.Millisecond):
				t.Fatalf("Host.Run hung when OnStart blocked on %s", blockSpan)
			}
			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected OnStart to block on %s", blockSpan)
			}

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			names := metricNames(rm)
			require.Contains(t, names, "agent_tether.attempts")
		})
	}

	t.Run("blocked_tracer_start_bounds_workers_across_attempts", func(t *testing.T) {
		const attempts = 36
		tel, _, _ := newBlockedStartSetup(t, "", 10*time.Millisecond)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		for i := 0; i < attempts; i++ {
			ctx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
			})
			rec.End(ctx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
		}

		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 20, "blocked tracer.Start leaked unbounded workers across %d attempts (before=%d after=%d growth=%d)", attempts, before, after, growth)
	})
}

// F3: an attempt-span start timeout must suppress child tracing (no
// independent root spans or sibling spans under a host traceparent/parent)
// while retaining all attempt, startup, call, refusal and limit metrics.
// When the attempt span starts and only a child span times out, remaining
// child spans must still parent under the attempt span.
func TestAttemptStartTimeoutSuppressesChildTracingRetainsMetricsAndParentage(t *testing.T) {
	const (
		hostTraceID      = "4bf92f3577b34da6a3ce929d0e0e4736"
		hostParentSpanID = "00f067aa0ba902b7"
		hostTraceparent  = "00-" + hostTraceID + "-" + hostParentSpanID + "-01"
	)

	newSetup := func(t *testing.T, blockSpan string, startTimeout time.Duration) (*tetherotel.Telemetry, *tracetest.InMemoryExporter, *sdkmetric.ManualReader, *sdktrace.TracerProvider, chan struct{}) {
		t.Helper()
		blocked := make(chan struct{})
		releaseCh := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseCh) }) }

		exporter := tracetest.NewInMemoryExporter()
		sp := &blockingStartSpanProcessor{
			blockSpan: blockSpan,
			blocked:   blocked,
			release:   releaseCh,
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithSpanProcessor(sp),
			sdktrace.WithSyncer(exporter),
		)
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		t.Cleanup(release)

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(startTimeout),
			tetherotel.WithShutdownTimeout(200*time.Millisecond),
		)
		require.NoError(t, err)
		return tel, exporter, reader, tp, blocked
	}

	for _, tc := range []struct {
		name               string
		withTraceparent    bool
		withCtxTraceparent bool
		withLocalParent    bool
	}{
		{name: "direct_no_parent"},
		{name: "direct_with_traceparent", withTraceparent: true},
		{name: "direct_with_context_traceparent", withCtxTraceparent: true},
		{name: "direct_with_local_parent_span", withLocalParent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tel, exporter, reader, tp, blocked := newSetup(t, "agent_tether.attempt", 40*time.Millisecond)
			ctx := t.Context()
			var localHostSpan trace.Span
			if tc.withCtxTraceparent {
				var err error
				ctx, err = tetherotel.ContextWithTraceparent(ctx, hostTraceparent)
				require.NoError(t, err)
			}
			if tc.withLocalParent {
				ctx, localHostSpan = tp.Tracer("host-app").Start(ctx, "host.request")
			}

			info := tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
				Tools:   []string{"lookup"},
			}
			if tc.withTraceparent {
				info.Traceparent = hostTraceparent
			}

			aCtx, rec := tel.StartAttempt(ctx, info)
			if tc.withTraceparent {
				require.False(t, trace.SpanContextFromContext(aCtx).IsValid(),
					"failed attempt start must not leak extracted remote traceparent onto returned context")
			}

			_, endStartup := rec.StartStartup(aCtx)
			endStartup(tether.StartupOutcome{EndedAt: time.Now()})
			_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
			endModel(tether.ModelCallOutcome{HasToolCall: true, EndedAt: time.Now()})
			_, endTool := rec.StartToolCall(aCtx, tether.ToolCallInfo{ID: 2, Name: "lookup"})
			endTool(tether.ToolCallOutcome{EndedAt: time.Now()})
			rec.RecordRefusal(aCtx, "infer", "limit")
			rec.RecordLimitHit(aCtx, "turns")
			rec.End(aCtx, tether.AttemptOutcome{ModelCalls: 1, ToolCalls: 1, EndedAt: time.Now()}, "")

			if localHostSpan != nil {
				localHostSpan.End()
			}

			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatal("expected attempt OnStart to block")
			}

			for _, sp := range exporter.GetSpans() {
				require.NotEqual(t, "agent_tether.startup", sp.Name, "child startup span must be suppressed when attempt span failed to start")
				require.NotEqual(t, "agent_tether.model_call", sp.Name, "child model_call span must be suppressed when attempt span failed to start")
				require.NotEqual(t, "agent_tether.tool_call", sp.Name, "child tool_call span must be suppressed when attempt span failed to start")
			}

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			names := metricNames(rm)
			for _, want := range []string{
				"agent_tether.startup.duration",
				"agent_tether.model_calls",
				"agent_tether.model_call.duration",
				"agent_tether.tool_calls",
				"agent_tether.tool_call.duration",
				"agent_tether.refusals",
				"agent_tether.limit_hits",
				"agent_tether.attempts",
				"agent_tether.attempt.duration",
			} {
				require.Contains(t, names, want)
			}
		})
	}

	for _, withTP := range []bool{false, true} {
		name := "host_run_attempt_timeout_no_traceparent"
		if withTP {
			name = "host_run_attempt_timeout_with_traceparent"
		}
		t.Run(name, func(t *testing.T) {
			tel, exporter, reader, _, blocked := newSetup(t, "agent_tether.attempt", 40*time.Millisecond)
			s := pipeStarter{peer: make(chan net.Conn, 1)}
			var modelSpanValid bool
			h := newTestHost(s, tel, func(ctx context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
				if trace.SpanContextFromContext(ctx).IsValid() {
					modelSpanValid = true
				}
				if len(c.History) == 0 {
					return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}
				return tether.Answer{Text: "done"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			h.Profile.Config.Grace = 200 * time.Millisecond

			baseCtx := t.Context()
			if withTP {
				baseCtx = tether.WithTraceparent(baseCtx, hostTraceparent)
			}
			ctx, stop := context.WithTimeout(baseCtx, 10*time.Second)
			defer stop()

			done := make(chan error, 1)
			go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))

			readReply := func() tether.Response {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
				defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
				for {
					var resp tether.Response
					require.NoError(t, dec.Decode(&resp))
					if resp.Kind == "heartbeat" {
						_, err := fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
						require.NoError(t, err)
						continue
					}
					return resp
				}
			}

			_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			require.Equal(t, "reply", readReply().Kind)
			_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			require.NoError(t, err)
			require.Equal(t, "reply", readReply().Kind)
			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			r3 := readReply()
			require.Equal(t, "reply", r3.Kind)
			require.True(t, r3.Final)
			_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			require.NoError(t, err)
			require.NoError(t, <-done)

			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatal("expected attempt OnStart to block")
			}

			require.False(t, modelSpanValid, "model callback must not observe an active or orphan span when attempt start timed out")
			require.Empty(t, exporter.GetSpans(), "no child spans may be exported when attempt span failed to start")

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			names := metricNames(rm)
			for _, want := range []string{
				"agent_tether.startup.duration",
				"agent_tether.model_calls",
				"agent_tether.model_call.duration",
				"agent_tether.tool_calls",
				"agent_tether.tool_call.duration",
				"agent_tether.attempts",
				"agent_tether.attempt.duration",
			} {
				require.Contains(t, names, want)
			}
		})
	}

	t.Run("host_run_child_timeout_preserves_attempt_parentage_for_other_children", func(t *testing.T) {
		tel, exporter, reader, _, blocked := newSetup(t, "agent_tether.startup", 40*time.Millisecond)
		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, tel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
			if len(c.History) == 0 {
				return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
			}
			return tether.Answer{Text: "done"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})
		h.Profile.Config.Grace = 200 * time.Millisecond

		ctx, stop := context.WithTimeout(tether.WithTraceparent(t.Context(), hostTraceparent), 10*time.Second)
		defer stop()

		done := make(chan error, 1)
		go func() { _, err := h.Run(ctx, fixtureInput()); done <- err }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))

		readReply := func() tether.Response {
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
			defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
			for {
				var resp tether.Response
				require.NoError(t, dec.Decode(&resp))
				if resp.Kind == "heartbeat" {
					_, err := fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
					require.NoError(t, err)
					continue
				}
				return resp
			}
		}

		_, err := fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		require.Equal(t, "reply", readReply().Kind)
		_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, err)
		require.Equal(t, "reply", readReply().Kind)
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		require.Equal(t, "reply", readReply().Kind)
		_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		require.NoError(t, err)
		require.NoError(t, <-done)

		select {
		case <-blocked:
		case <-time.After(time.Second):
			t.Fatal("expected startup OnStart to block")
		}

		spans := exporter.GetSpans()
		// Expect: 2 model_call + 1 tool_call + 1 attempt (startup timed out).
		require.Len(t, spans, 4)
		var attemptSpan tracetest.SpanStub
		for _, sp := range spans {
			require.Equal(t, hostTraceID, sp.SpanContext.TraceID().String())
			if sp.Name == "agent_tether.attempt" {
				attemptSpan = sp
			}
		}
		require.True(t, attemptSpan.SpanContext.IsValid())
		require.Equal(t, hostParentSpanID, attemptSpan.Parent.SpanID().String())
		for _, sp := range spans {
			if sp.Name != "agent_tether.attempt" {
				require.Equal(t, attemptSpan.SpanContext.SpanID(), sp.Parent.SpanID(),
					"child span %s must parent under attempt span", sp.Name)
			}
		}

		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		names := metricNames(rm)
		require.Contains(t, names, "agent_tether.startup.duration")
		require.Contains(t, names, "agent_tether.model_calls")
		require.Contains(t, names, "agent_tether.tool_calls")
		require.Contains(t, names, "agent_tether.attempts")
	})
}

type trackingStartEndProcessor struct {
	blockSpan string
	blocked   chan struct{}
	release   chan struct{}
	once      sync.Once

	mu           sync.Mutex
	endedByName  map[string]int
	onEndBlockCh chan struct{}
}

func newTrackingStartEndProcessor(blockSpan string) *trackingStartEndProcessor {
	return &trackingStartEndProcessor{
		blockSpan:   blockSpan,
		blocked:     make(chan struct{}),
		release:     make(chan struct{}),
		endedByName: make(map[string]int),
	}
}

func (p *trackingStartEndProcessor) OnStart(_ context.Context, s sdktrace.ReadWriteSpan) {
	if p.blockSpan == "" || s.Name() == p.blockSpan {
		p.once.Do(func() { close(p.blocked) })
		<-p.release
	}
}

func (p *trackingStartEndProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	if p.onEndBlockCh != nil {
		<-p.onEndBlockCh
	}
	p.mu.Lock()
	p.endedByName[s.Name()]++
	p.mu.Unlock()
}

func (p *trackingStartEndProcessor) endedCount(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.endedByName[name]
}

func (p *trackingStartEndProcessor) Shutdown(context.Context) error   { return nil }
func (p *trackingStartEndProcessor) ForceFlush(context.Context) error { return nil }

// Late-starting spans whose Tracer.Start unblocks AFTER attempt teardown
// (when the attempt's endQueue is already closed/abandoned) must still have
// End invoked via bounded cleanup independent of the closed attempt queue.
// This covers both OTel-level start timeouts and host-level start timeouts
// where Grace < otel.WithStartTimeout.
func TestLateStartingSpansReleasedAfterTeardown(t *testing.T) {
	for _, blockSpan := range []string{
		"agent_tether.attempt",
		"agent_tether.startup",
		"agent_tether.model_call",
		"agent_tether.tool_call",
	} {
		t.Run("direct_release_after_teardown_"+blockSpan, func(t *testing.T) {
			proc := newTrackingStartEndProcessor(blockSpan)
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(proc.release) }) }

			tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(proc))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			t.Cleanup(release)

			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

			tel, err := tetherotel.New(
				tetherotel.WithTracerProvider(tp),
				tetherotel.WithMeterProvider(mp),
				tetherotel.WithStartTimeout(40*time.Millisecond),
				tetherotel.WithShutdownTimeout(200*time.Millisecond),
			)
			require.NoError(t, err)

			aCtx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
				Tools:   []string{"lookup"},
			})
			_, endStartup := rec.StartStartup(aCtx)
			endStartup(tether.StartupOutcome{EndedAt: time.Now()})
			_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
			endModel(tether.ModelCallOutcome{HasToolCall: true, EndedAt: time.Now()})
			_, endTool := rec.StartToolCall(aCtx, tether.ToolCallInfo{ID: 2, Name: "lookup"})
			endTool(tether.ToolCallOutcome{EndedAt: time.Now()})
			rec.End(aCtx, tether.AttemptOutcome{ModelCalls: 1, ToolCalls: 1, EndedAt: time.Now()}, "")

			select {
			case <-proc.blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected OnStart to block on %s", blockSpan)
			}
			require.Equal(t, 0, proc.endedCount(blockSpan), "blocked span %s must not have ended before release", blockSpan)

			// Release OnStart strictly AFTER rec.End has closed the attempt queue.
			release()

			require.Eventually(t, func() bool {
				return proc.endedCount(blockSpan) == 1
			}, 2*time.Second, 5*time.Millisecond,
				"late-starting span %s must still be ended after teardown closes the attempt queue", blockSpan)
		})

		t.Run("host_run_shorter_grace_release_after_teardown_"+blockSpan, func(t *testing.T) {
			proc := newTrackingStartEndProcessor(blockSpan)
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(proc.release) }) }

			tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(proc))
			t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
			t.Cleanup(release)

			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

			// OTel startTimeout (2s) is much longer than Host Grace (40ms), so
			// Host's start hook times out first while OTel's Tracer.Start still
			// completes once OnStart unblocks after Host.Run finishes.
			tel, err := tetherotel.New(
				tetherotel.WithTracerProvider(tp),
				tetherotel.WithMeterProvider(mp),
				tetherotel.WithStartTimeout(2*time.Second),
				tetherotel.WithShutdownTimeout(200*time.Millisecond),
			)
			require.NoError(t, err)

			s := pipeStarter{peer: make(chan net.Conn, 1)}
			h := newTestHost(s, tel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
				if len(c.History) == 0 {
					return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
				}
				return tether.Answer{Text: "done"}, tether.CallbackError{}
			}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
				return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
			})
			h.Profile.Config.Grace = 40 * time.Millisecond

			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()

			done := make(chan error, 1)
			go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

			conn := waitPeer(t, s.peer, done)
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start tether.Start
			require.NoError(t, dec.Decode(&start))

			readReply := func() tether.Response {
				require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
				defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
				for {
					var resp tether.Response
					require.NoError(t, dec.Decode(&resp))
					if resp.Kind == "heartbeat" {
						_, err := fmt.Fprintf(conn, `{"kind":"ack","id":%d}`+"\n", resp.ID)
						require.NoError(t, err)
						continue
					}
					return resp
				}
			}

			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			require.Equal(t, "reply", readReply().Kind)
			_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
			require.NoError(t, err)
			require.Equal(t, "reply", readReply().Kind)
			_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
			require.NoError(t, err)
			require.Equal(t, "reply", readReply().Kind)
			_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
			require.NoError(t, err)
			require.NoError(t, <-done)

			select {
			case <-proc.blocked:
			case <-time.After(time.Second):
				t.Fatalf("expected OnStart to block on %s", blockSpan)
			}

			// Release after Host.Run teardown has completed.
			release()

			wantEnded := 1
			if blockSpan == "agent_tether.model_call" {
				// Two model calls happen; both may start and eventually end.
				require.Eventually(t, func() bool {
					return proc.endedCount(blockSpan) >= 1
				}, 2*time.Second, 5*time.Millisecond,
					"late-starting span %s must still be ended after Host.Run teardown", blockSpan)
				return
			}
			require.Eventually(t, func() bool {
				return proc.endedCount(blockSpan) == wantEnded
			}, 2*time.Second, 5*time.Millisecond,
				"late-starting span %s must still be ended after Host.Run teardown", blockSpan)
		})
	}

	t.Run("late_cleanup_bounds_workers_when_OnEnd_also_blocks", func(t *testing.T) {
		const attempts = 24
		proc := newTrackingStartEndProcessor("agent_tether.attempt")
		proc.onEndBlockCh = make(chan struct{})
		var releaseStartOnce, releaseEndOnce sync.Once
		releaseStart := func() { releaseStartOnce.Do(func() { close(proc.release) }) }
		releaseEnd := func() { releaseEndOnce.Do(func() { close(proc.onEndBlockCh) }) }

		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(proc))
		t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
		t.Cleanup(func() {
			releaseStart()
			releaseEnd()
			time.Sleep(30 * time.Millisecond)
		})

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithStartTimeout(10*time.Millisecond),
			tetherotel.WithShutdownTimeout(20*time.Millisecond),
		)
		require.NoError(t, err)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		before := runtime.NumGoroutine()

		for i := 0; i < attempts; i++ {
			aCtx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
			})
			rec.End(aCtx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
		}

		// Unblock OnStart after all attempt queues are closed while OnEnd stays blocked.
		releaseStart()
		time.Sleep(30 * time.Millisecond)

		runtime.GC()
		after := runtime.NumGoroutine()
		growth := after - before
		require.LessOrEqual(t, growth, 20,
			"late span cleanup must stay bounded even when OnEnd blocks (before=%d after=%d growth=%d)", before, after, growth)

		releaseEnd()
		require.Eventually(t, func() bool {
			return proc.endedCount("agent_tether.attempt") >= 1
		}, 2*time.Second, 5*time.Millisecond)
	})
}

type saturationSpanProcessor struct {
	blockStartSpan string
	blockStartCh   chan struct{}
	startBlocked   atomic.Int32
	startReleased  atomic.Int32
	blockEndCh     chan struct{}

	mu            sync.Mutex
	startedByName map[string]int
	endedByName   map[string]int
	startedTotal  int
	endedTotal    int
}

func newSaturationSpanProcessor(blockStartSpan string) *saturationSpanProcessor {
	p := &saturationSpanProcessor{
		blockStartSpan: blockStartSpan,
		blockEndCh:     make(chan struct{}),
		startedByName:  make(map[string]int),
		endedByName:    make(map[string]int),
	}
	if blockStartSpan != "" {
		p.blockStartCh = make(chan struct{})
	}
	return p
}

func (p *saturationSpanProcessor) OnStart(_ context.Context, s sdktrace.ReadWriteSpan) {
	p.mu.Lock()
	p.startedByName[s.Name()]++
	p.startedTotal++
	p.mu.Unlock()
	if p.blockStartSpan != "" && s.Name() == p.blockStartSpan {
		p.startBlocked.Add(1)
		<-p.blockStartCh
		p.startReleased.Add(1)
	}
}

func (p *saturationSpanProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	<-p.blockEndCh
	p.mu.Lock()
	p.endedByName[s.Name()]++
	p.endedTotal++
	p.mu.Unlock()
}

func (p *saturationSpanProcessor) counts() (started, ended int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.startedTotal, p.endedTotal
}

func (p *saturationSpanProcessor) countsFor(name string) (started, ended int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.startedByName[name], p.endedByName[name]
}

func (p *saturationSpanProcessor) Shutdown(context.Context) error   { return nil }
func (p *saturationSpanProcessor) ForceFlush(context.Context) error { return nil }

// Reserving bounded cleanup capacity before starting spans ensures that
// end-pool saturation never loses any started span (normal, abandoned, or
// late-starting), keeps metrics recording, bounds workers, and recovers full
// tracing once OnEnd drains.
func TestEndPoolSaturationNeverLosesStartedSpansAndRecovers(t *testing.T) {
	t.Run("direct_end_pool_saturation_no_lost_spans_and_recovery", func(t *testing.T) {
		proc := newSaturationSpanProcessor("")
		var releaseEndOnce sync.Once
		releaseEnd := func() { releaseEndOnce.Do(func() { close(proc.blockEndCh) }) }

		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithSpanProcessor(proc),
			sdktrace.WithSyncer(exporter),
		)
		t.Cleanup(func() {
			releaseEnd()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				s, e := proc.counts()
				if s == e {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			_ = tp.Shutdown(context.Background())
		})

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(500*time.Millisecond),
			tetherotel.WithShutdownTimeout(time.Nanosecond),
		)
		require.NoError(t, err)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		beforeGoroutines := runtime.NumGoroutine()

		const attempts = 600 // 600 * 4 = 2400 spans > default end-pool capacity (1024)
		for i := 0; i < attempts; i++ {
			aCtx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
				Tools:   []string{"lookup"},
			})
			_, endStartup := rec.StartStartup(aCtx)
			endStartup(tether.StartupOutcome{EndedAt: time.Now()})
			_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
			endModel(tether.ModelCallOutcome{HasToolCall: true, EndedAt: time.Now()})
			_, endTool := rec.StartToolCall(aCtx, tether.ToolCallInfo{ID: 2, Name: "lookup"})
			endTool(tether.ToolCallOutcome{EndedAt: time.Now()})
			rec.End(aCtx, tether.AttemptOutcome{ModelCalls: 1, ToolCalls: 1, EndedAt: time.Now()}, "")
		}

		startedBeforeRelease, endedBeforeRelease := proc.counts()
		require.Greater(t, startedBeforeRelease, 0, "expected spans to start before saturation")
		require.Less(t, startedBeforeRelease, attempts*4,
			"end-pool saturation must refuse starting new spans beyond bounded cleanup capacity (started=%d)", startedBeforeRelease)
		require.Equal(t, 0, endedBeforeRelease)

		runtime.GC()
		time.Sleep(10 * time.Millisecond)
		growth := runtime.NumGoroutine() - beforeGoroutines
		require.LessOrEqual(t, growth, 24,
			"saturated end pool must keep worker goroutines bounded (growth=%d)", growth)

		// Metrics must still be recorded for all attempts even while spans were shed.
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		var attemptSum int64
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "agent_tether.attempts" {
					if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
						for _, dp := range sum.DataPoints {
							attemptSum += dp.Value
						}
					}
				}
			}
		}
		require.Equal(t, int64(attempts), attemptSum)

		// Unblock OnEnd: every single span that started MUST end (zero lost spans)
		// and finish exporting to the synchronous exporter before we reset it.
		releaseEnd()
		require.Eventually(t, func() bool {
			s, e := proc.counts()
			return s == startedBeforeRelease && e == startedBeforeRelease && len(exporter.GetSpans()) == startedBeforeRelease
		}, 3*time.Second, 5*time.Millisecond,
			"every started span must be ended once OnEnd unblocks (started=%d)", startedBeforeRelease)

		// Saturation recovery: a subsequent attempt exports a full, properly parented trace.
		exporter.Reset()
		recoveryTel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(500*time.Millisecond),
			tetherotel.WithShutdownTimeout(time.Second),
		)
		require.NoError(t, err)

		aCtx, rec := recoveryTel.StartAttempt(t.Context(), tether.AttemptStart{
			Profile: "fixture",
			Runtime: "runsc",
			Model:   "host-model",
			Tools:   []string{"lookup"},
		})
		_, endStartup := rec.StartStartup(aCtx)
		endStartup(tether.StartupOutcome{EndedAt: time.Now()})
		_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
		endModel(tether.ModelCallOutcome{HasToolCall: true, EndedAt: time.Now()})
		_, endTool := rec.StartToolCall(aCtx, tether.ToolCallInfo{ID: 2, Name: "lookup"})
		endTool(tether.ToolCallOutcome{EndedAt: time.Now()})
		rec.End(aCtx, tether.AttemptOutcome{ModelCalls: 1, ToolCalls: 1, EndedAt: time.Now()}, "")

		recovered := exporter.GetSpans()
		require.Len(t, recovered, 4, "post-recovery attempt must export all 4 spans")
		var root tracetest.SpanStub
		for _, sp := range recovered {
			if sp.Name == "agent_tether.attempt" {
				root = sp
			}
		}
		require.True(t, root.SpanContext.IsValid())
		for _, sp := range recovered {
			require.Equal(t, root.SpanContext.TraceID(), sp.SpanContext.TraceID())
			if sp.Name != "agent_tether.attempt" {
				require.Equal(t, root.SpanContext.SpanID(), sp.Parent.SpanID())
			}
		}
		s, e := proc.counts()
		require.Equal(t, startedBeforeRelease+4, s)
		require.Equal(t, s, e)
	})

	t.Run("late_starting_spans_under_end_pool_saturation_and_recovery", func(t *testing.T) {
		proc := newSaturationSpanProcessor("agent_tether.model_call")
		var releaseStartOnce, releaseEndOnce sync.Once
		releaseStart := func() { releaseStartOnce.Do(func() { close(proc.blockStartCh) }) }
		releaseEnd := func() { releaseEndOnce.Do(func() { close(proc.blockEndCh) }) }

		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithSpanProcessor(proc),
			sdktrace.WithSyncer(exporter),
		)
		t.Cleanup(func() {
			releaseStart()
			releaseEnd()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				s, e := proc.counts()
				if s == e {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			_ = tp.Shutdown(context.Background())
		})

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(100*time.Millisecond),
			tetherotel.WithShutdownTimeout(time.Nanosecond),
		)
		require.NoError(t, err)
		satTel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(500*time.Millisecond),
			tetherotel.WithShutdownTimeout(time.Nanosecond),
		)
		require.NoError(t, err)

		// Launch 3 attempts whose model_call OnStart blocks and times out.
		for i := 0; i < 3; i++ {
			aCtx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
				Tools:   []string{"lookup"},
			})
			_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
			endModel(tether.ModelCallOutcome{EndedAt: time.Now()})
			rec.End(aCtx, tether.AttemptOutcome{ModelCalls: 1, EndedAt: time.Now()}, "")
		}
		require.Eventually(t, func() bool {
			return proc.startBlocked.Load() == 3
		}, time.Second, 2*time.Millisecond, "expected 3 model_call spans blocked in OnStart")

		// Now saturate the end pool completely with attempt + startup spans while
		// the 3 model_call spans remain blocked in OnStart and OnEnd stays blocked.
		for i := 0; i < 700; i++ {
			aCtx, rec := satTel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
			})
			_, endStartup := rec.StartStartup(aCtx)
			endStartup(tether.StartupOutcome{EndedAt: time.Now()})
			rec.End(aCtx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
		}

		// Confirm end pool is saturated: a probe attempt cannot start a new span.
		beforeProbe, _ := proc.counts()
		probeCtx, probeRec := satTel.StartAttempt(t.Context(), tether.AttemptStart{
			Profile: "fixture",
			Runtime: "runsc",
			Model:   "host-model",
		})
		probeRec.End(probeCtx, tether.AttemptOutcome{EndedAt: time.Now()}, "")
		afterProbe, _ := proc.counts()
		require.Equal(t, beforeProbe, afterProbe, "expected end pool to be saturated before releasing late OnStart")

		// Release OnStart WHILE OnEnd is STILL blocked (end pool is saturated!).
		releaseStart()
		require.Eventually(t, func() bool {
			return proc.startReleased.Load() == 3
		}, time.Second, 2*time.Millisecond)
		// Let onLate run while OnEnd is still blocked.
		time.Sleep(20 * time.Millisecond)

		// Now unblock OnEnd: every started span, including all 3 late-starting
		// model_call spans, must be ended and exported before we reset exporter.
		releaseEnd()
		startedFinal, _ := proc.counts()
		require.Eventually(t, func() bool {
			s, e := proc.counts()
			return s == startedFinal && e == startedFinal && len(exporter.GetSpans()) == startedFinal
		}, 3*time.Second, 5*time.Millisecond)

		mcStarted, mcEnded := proc.countsFor("agent_tether.model_call")
		require.Equal(t, 3, mcStarted)
		require.Equal(t, 3, mcEnded, "late-starting model_call spans must not be lost under end-pool saturation")

		// Verify full Host.Run tracing recovers cleanly after saturation drains.
		exporter.Reset()
		recoveryTel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithMeterProvider(mp),
			tetherotel.WithStartTimeout(500*time.Millisecond),
			tetherotel.WithShutdownTimeout(time.Second),
		)
		require.NoError(t, err)

		s := pipeStarter{peer: make(chan net.Conn, 1)}
		h := newTestHost(s, recoveryTel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
			if len(c.History) == 0 {
				return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
			}
			return tether.Answer{Text: "done"}, tether.CallbackError{}
		}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
			return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

		conn := waitPeer(t, s.peer, done)
		defer conn.Close()
		dec := json.NewDecoder(conn)
		var start tether.Start
		require.NoError(t, dec.Decode(&start))

		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		var r1, r2, r3 tether.Response
		require.NoError(t, dec.Decode(&r1))
		_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r2))
		_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
		require.NoError(t, err)
		require.NoError(t, dec.Decode(&r3))
		require.True(t, r3.Final)
		_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		require.NoError(t, err)
		require.NoError(t, <-done)

		spans := exporter.GetSpans()
		require.Len(t, spans, 5, "post-recovery Host.Run must export all 5 spans")
	})

	t.Run("abandon_telemetry_under_end_pool_saturation_and_recovery", func(t *testing.T) {
		proc := newSaturationSpanProcessor("")
		var releaseEndOnce sync.Once
		releaseEnd := func() { releaseEndOnce.Do(func() { close(proc.blockEndCh) }) }

		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(proc))
		t.Cleanup(func() {
			releaseEnd()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				s, e := proc.counts()
				if s == e {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			_ = tp.Shutdown(context.Background())
		})

		tel, err := tetherotel.New(
			tetherotel.WithTracerProvider(tp),
			tetherotel.WithStartTimeout(500*time.Millisecond),
			tetherotel.WithShutdownTimeout(time.Nanosecond),
		)
		require.NoError(t, err)

		// Start one attempt with open child spans BEFORE saturating the pool.
		aCtx, rec := tel.StartAttempt(t.Context(), tether.AttemptStart{
			Profile: "fixture",
			Runtime: "runsc",
			Model:   "host-model",
			Tools:   []string{"lookup"},
		})
		_, _ = rec.StartStartup(aCtx)
		_, endModel := rec.StartModelCall(aCtx, tether.ModelCallInfo{ID: 1, Turn: 1, Model: "host-model"})
		endModel(tether.ModelCallOutcome{EndedAt: time.Now()})

		// Saturate the end pool while rec still has open + pending spans.
		for i := 0; i < 700; i++ {
			c, r := tel.StartAttempt(t.Context(), tether.AttemptStart{
				Profile: "fixture",
				Runtime: "runsc",
				Model:   "host-model",
			})
			_, endS := r.StartStartup(c)
			endS(tether.StartupOutcome{EndedAt: time.Now()})
			r.End(c, tether.AttemptOutcome{EndedAt: time.Now()}, "")
		}

		// Abandon rec while end pool is saturated.
		type abandoner interface{ AbandonTelemetry() }
		ab, ok := rec.(abandoner)
		require.True(t, ok)
		ab.AbandonTelemetry()

		startedBeforeRelease, _ := proc.counts()
		releaseEnd()
		require.Eventually(t, func() bool {
			s, e := proc.counts()
			return s == startedBeforeRelease && e == startedBeforeRelease
		}, 3*time.Second, 5*time.Millisecond,
			"abandoned attempt spans must not be lost under end-pool saturation")
	})
}

type cleanupBlockingTelemetry struct {
	hookRelease    chan struct{}
	abandonRelease chan struct{}
	started        *atomic.Int32
	abandoned      *atomic.Int32
}

func (c *cleanupBlockingTelemetry) StartAttempt(ctx context.Context, _ tether.AttemptStart) (context.Context, tether.AttemptRecorder) {
	if c.started != nil {
		c.started.Add(1)
	}
	return ctx, c
}

func (c *cleanupBlockingTelemetry) StartStartup(ctx context.Context) (context.Context, func(tether.StartupOutcome)) {
	return ctx, func(tether.StartupOutcome) {}
}

func (c *cleanupBlockingTelemetry) StartModelCall(ctx context.Context, _ tether.ModelCallInfo) (context.Context, func(tether.ModelCallOutcome)) {
	return ctx, func(tether.ModelCallOutcome) {}
}

func (c *cleanupBlockingTelemetry) StartToolCall(ctx context.Context, _ tether.ToolCallInfo) (context.Context, func(tether.ToolCallOutcome)) {
	return ctx, func(tether.ToolCallOutcome) {}
}

func (c *cleanupBlockingTelemetry) RecordRefusal(context.Context, string, string) {
	<-c.hookRelease
}

func (c *cleanupBlockingTelemetry) RecordLimitHit(context.Context, string) {}

func (c *cleanupBlockingTelemetry) End(context.Context, tether.AttemptOutcome, string) {}

func (c *cleanupBlockingTelemetry) AbandonTelemetry() {
	if c.abandoned != nil {
		c.abandoned.Add(1)
	}
	<-c.abandonRelease
}

// When hostTelemetryCleanupPool saturates, Host.Run must refuse starting
// new OTel recorders instead of starting them and dropping AbandonTelemetry,
// which would permanently leak defaultOtelEndPool span reservations and disable
// tracing even after cleanup drains.
func TestCleanupPoolSaturationNeverLeaksOtelSpanReservationsAndRecovers(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	hookRelease := make(chan struct{})
	abandonRelease := make(chan struct{})
	proc := newSaturationSpanProcessor("")

	var releaseOnce sync.Once
	releaseAll := func() {
		releaseOnce.Do(func() {
			close(hookRelease)
			close(abandonRelease)
			close(proc.blockEndCh)
		})
	}

	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(proc),
		sdktrace.WithSyncer(exporter),
	)
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() {
		releaseAll()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			s, e := proc.counts()
			if s == e {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	})

	tel, err := tetherotel.New(
		tetherotel.WithTracerProvider(tp),
		tetherotel.WithMeterProvider(mp),
		tetherotel.WithStartTimeout(50*time.Millisecond),
		tetherotel.WithShutdownTimeout(time.Nanosecond),
	)
	require.NoError(t, err)

	shortCfg := tether.Config{Image: digest, Heartbeat: 10 * time.Millisecond, Lease: 100 * time.Millisecond, Grace: 10 * time.Millisecond}

	// Block all workers in hostTelemetryEndPool and hostTelemetryCleanupPool.
	var blockerStarted, blockerAbandoned atomic.Int32
	for i := 0; i < 8; i++ {
		h := tether.Host{
			Profile: tether.Profile{ID: "", Policy: digest, Runtime: tether.AdmittedRuntime{}, Config: shortCfg},
			Telemetry: &cleanupBlockingTelemetry{
				hookRelease:    hookRelease,
				abandonRelease: abandonRelease,
				started:        &blockerStarted,
				abandoned:      &blockerAbandoned,
			},
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		_, runErr := h.Run(ctx, fixtureInput())
		stop()
		require.ErrorIs(t, runErr, tether.ErrConfig)
	}

	// Start 3 OTel attempts BEFORE the cleanup pool saturates. Their End hooks
	// cannot run while hostTelemetryEndPool is blocked, so teardown queues
	// AbandonTelemetry on hostTelemetryCleanupPool.
	for i := 0; i < 3; i++ {
		h := tether.Host{
			Profile:   tether.Profile{ID: "", Policy: digest, Runtime: tether.AdmittedRuntime{}, Config: shortCfg},
			Telemetry: tel,
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		_, runErr := h.Run(ctx, fixtureInput())
		stop()
		require.ErrorIs(t, runErr, tether.ErrConfig)
	}
	preSatStarted, _ := proc.counts()
	require.Equal(t, 3, preSatStarted, "expected 3 pre-saturation OTel attempt spans to start")

	// Saturate hostTelemetryCleanupPool completely with blocked abandoners.
	const fillerAttempts = 1200
	const concurrency = 64
	jobs := make(chan struct{}, fillerAttempts)
	for i := 0; i < fillerAttempts; i++ {
		jobs <- struct{}{}
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				h := tether.Host{
					Profile: tether.Profile{ID: "", Policy: digest, Runtime: tether.AdmittedRuntime{}, Config: shortCfg},
					Telemetry: &cleanupBlockingTelemetry{
						hookRelease:    hookRelease,
						abandonRelease: abandonRelease,
						started:        &blockerStarted,
						abandoned:      &blockerAbandoned,
					},
				}
				ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
				_, runErr := h.Run(ctx, fixtureInput())
				stop()
				require.ErrorIs(t, runErr, tether.ErrConfig)
			}
		}()
	}
	wg.Wait()

	// On a slow machine a start can time out after the burst, which frees its
	// place in the pool. Fill up again until attempts are refused in a row.
	for refused := 0; refused < 50; {
		before := blockerStarted.Load()
		h := tether.Host{
			Profile: tether.Profile{ID: "", Policy: digest, Runtime: tether.AdmittedRuntime{}, Config: shortCfg},
			Telemetry: &cleanupBlockingTelemetry{
				hookRelease:    hookRelease,
				abandonRelease: abandonRelease,
				started:        &blockerStarted,
				abandoned:      &blockerAbandoned,
			},
		}
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		_, runErr := h.Run(ctx, fixtureInput())
		stop()
		require.ErrorIs(t, runErr, tether.ErrConfig)
		if blockerStarted.Load() == before {
			refused++
		} else {
			refused = 0
		}
	}

	// While hostTelemetryCleanupPool is saturated, run >1024 Host.Run attempts
	// using real OTel Telemetry. Without pre-reserved cleanup capacity, these
	// would start >1024 OTel spans, drop AbandonTelemetry, and permanently leak
	// every defaultOtelEndPool span reservation, disabling tracing forever.
	const saturatedOtelAttempts = 1100
	otelJobs := make(chan struct{}, saturatedOtelAttempts)
	for i := 0; i < saturatedOtelAttempts; i++ {
		otelJobs <- struct{}{}
	}
	close(otelJobs)
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range otelJobs {
				h := tether.Host{
					Profile:   tether.Profile{ID: "", Policy: digest, Runtime: tether.AdmittedRuntime{}, Config: shortCfg},
					Telemetry: tel,
				}
				ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
				_, runErr := h.Run(ctx, fixtureInput())
				stop()
				require.ErrorIs(t, runErr, tether.ErrConfig)
			}
		}()
	}
	wg.Wait()

	startedBeforeRelease, endedBeforeRelease := proc.counts()
	require.Equal(t, preSatStarted, startedBeforeRelease,
		"saturated cleanup pool must refuse starting new OTel recorders (started=%d want=%d)", startedBeforeRelease, preSatStarted)
	require.Equal(t, 0, endedBeforeRelease)

	// Unblock cleanup, end hooks and OnEnd: every started OTel span and every
	// started blocker must complete cleanup with zero leaked reservations.
	releaseAll()
	blockerStartedCount := blockerStarted.Load()
	require.Eventually(t, func() bool {
		s, e := proc.counts()
		return s == startedBeforeRelease && e == startedBeforeRelease && len(exporter.GetSpans()) == startedBeforeRelease && blockerAbandoned.Load() == blockerStartedCount
	}, 3*time.Second, 5*time.Millisecond,
		"all started OTel spans must be ended once cleanup drains (started=%d)", startedBeforeRelease)

	// Recovery: a full Host.Run attempt with OTel Telemetry must export all 5
	// properly parented spans (proving defaultOtelEndPool reservations were not leaked).
	exporter.Reset()
	recoveryTel, err := tetherotel.New(
		tetherotel.WithTracerProvider(tp),
		tetherotel.WithMeterProvider(mp),
		tetherotel.WithStartTimeout(500*time.Millisecond),
		tetherotel.WithShutdownTimeout(time.Second),
	)
	require.NoError(t, err)

	s := pipeStarter{peer: make(chan net.Conn, 1)}
	h := newTestHost(s, recoveryTel, func(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
		if len(c.History) == 0 {
			return tether.Answer{Call: &tether.Call{ID: "c1", Name: "lookup", Arguments: json.RawMessage(`{}`)}}, tether.CallbackError{}
		}
		return tether.Answer{Text: "done"}, tether.CallbackError{}
	}, func(_ context.Context, _ tether.Call) (tether.ToolResult, tether.CallbackError) {
		return tether.ToolResult{Text: "ok"}, tether.CallbackError{}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, runErr := h.Run(ctx, fixtureInput()); done <- runErr }()

	conn := waitPeer(t, s.peer, done)
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start tether.Start
	require.NoError(t, dec.Decode(&start))

	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":1,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	var r1, r2, r3 tether.Response
	require.NoError(t, dec.Decode(&r1))
	_, err = fmt.Fprintln(conn, `{"kind":"tool","id":2,"name":"lookup","body":{}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&r2))
	_, err = fmt.Fprintln(conn, `{"kind":"infer","id":3,"route":"inference","query":"none","body":{"valid":true}}`)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(&r3))
	require.True(t, r3.Final)
	_, err = fmt.Fprintln(conn, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
	require.NoError(t, err)
	require.NoError(t, <-done)

	spans := exporter.GetSpans()
	require.Len(t, spans, 5, "post-recovery Host.Run must export all 5 spans")
	var root tracetest.SpanStub
	for _, sp := range spans {
		if sp.Name == "agent_tether.attempt" {
			root = sp
		}
	}
	require.True(t, root.SpanContext.IsValid())
	for _, sp := range spans {
		require.Equal(t, root.SpanContext.TraceID(), sp.SpanContext.TraceID())
		if sp.Name != "agent_tether.attempt" {
			require.Equal(t, root.SpanContext.SpanID(), sp.Parent.SpanID())
		}
	}
}
