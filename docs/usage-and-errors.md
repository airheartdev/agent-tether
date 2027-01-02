# Usage and errors

Every run reports the tokens it used. A run that fails also gives one stable error code, and says whether it is safe to retry.

## Token usage

`Result` and `SessionResult` both have:

- **`Usage`:** the totals for the run.
- **`CallUsage`:** the usage of each model call.

| Field | Counts |
|---|---|
| `Input` | input tokens |
| `Output` | output tokens |
| `CacheRead` | tokens read from the provider's cache |
| `CacheWrite` | tokens written to the provider's cache |
| `Thinking` | thinking tokens |

Each call's usage also has `Model`. A field the provider did not report is absent, not zero.

AgentTether reads usage from Claude and Codex provider responses, or from the answer you return. A run that fails or is revoked keeps the usage it had so far.

## Error codes

```go
result, err := host.Run(ctx, input)
if err != nil {
	failure := tether.ClassifyError(err, result.ModelCalls)
	if failure.NotSent {
		// No model call reached the provider, so a retry cannot bill twice.
	}
	log.Printf("code=%s", failure.Code)
}
```

Use `ErrorCodeOf(err)` if you need only the code. Every failure has exactly one:

| Code | Cause |
|---|---|
| `config` | The profile, input, seed or tool definition is not valid. |
| `revoked` | Your program stopped the run. |
| `lease_expired` | The lease ran out. |
| `timeout` | The deadline passed. |
| `check_failed` | A request from the sandbox did not match what your program expected. |
| `tool_refused` | A tool call was refused, or its callback failed. |
| `model_error` | The provider or your model function failed. |
| `limit_exceeded` | The run passed a size or count limit. |
| `oom` | The sandbox ran out of memory. |
| `sandbox` | The sandbox did not start, failed a check or stopped early. |
| `session_closed` | The session has already ended. |
| `queue_full` | The session's message queue is full. |
| `internal` | Anything else. |

## From the command line

When an attempt fails, `agent-tether` writes JSON to stdout with `ErrorCode`, `NotSent`, `Usage`, `CallUsage` and how the container exited. It also writes `code=... not_sent=...` to stderr.
