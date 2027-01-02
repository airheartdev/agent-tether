# Telemetry

Export traces and metrics with OpenTelemetry. It is off by default and never records prompts, model text or tool arguments.

## Turn it on

```go
telemetry, err := otel.New(
	otel.WithTracerProvider(tracerProvider),
	otel.WithMeterProvider(meterProvider),
)
if err != nil {
	return err
}
host.Telemetry = telemetry
```

Import `github.com/airheartdev/agent-tether/otel`. With `Host.Telemetry` left empty, nothing is recorded.

This covers attempts you run from Go. Sessions, the command line and the local service do not export telemetry yet.

## What you get

Each attempt makes one trace:

- `agent_tether.attempt`
  - `agent_tether.startup`
  - `agent_tether.model_call`
  - `agent_tether.tool_call`

Counters and histograms cover attempts, startup time, model calls, tool calls, limit hits and refusals. Refusals include configuration, input, authority, attachment and frame-size errors found before launch.

A limit hit has one of these names: `turns`, `frame_size`, `attachment_count`, `attachment_size`, `attachment_total_size`, `concurrency`, `oom`, `lease`, `deadline` or `egress`.

## Add your own context

```go
ctx = tether.WithTelemetryMetadata(ctx, map[string]string{"tenant": "acme", "request_id": id})
ctx = tether.WithTraceparent(ctx, traceparent) // join a trace that is already running
```

These values stay on the host and never enter the sandbox. `otel.ContextWithTraceparent` also joins a trace, and returns an error if the value is not valid.

## What is never recorded

- prompts and model text
- token counts derived from content
- tool arguments and tool outputs
- call IDs that the model made up
- labels from the runner that were not verified
- raw exception messages
- credentials

## If your exporter hangs

A slow or blocked exporter cannot hang a run. Starting spans, exporting them and abandoning recorders each run on their own bounded worker pool, apart from the attempt's deadline. Set the waits with `otel.WithStartTimeout` and `otel.WithShutdownTimeout`.

- If the attempt's span does not start in time, its child spans are skipped. Metrics are kept.
- If the cleanup pools fill up, new recorders and spans are dropped. Ones that already started are never lost or leaked. Each reserves its place in cleanup before it starts.
- Tracing recovers once cleanup and exports drain.
