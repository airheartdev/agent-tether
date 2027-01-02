# Usage and errors

What a run reports: tokens used, and why it failed.

## Token usage

`Usage` carries optional `Input`, `Output`, `CacheRead`, `CacheWrite`, `Thinking`, and `Model` per model call (unreported fields stay absent in JSON, not zero). Both `Result` and `SessionResult` include cumulative `Usage` (`UsageTotals`) and per-call `CallUsage`, extracted automatically from native Claude/Codex provider responses or structured answers and preserved on partial failures or revocations.

The `agent-tether` CLI emits the terminal JSON frame with partial `Usage`, `CallUsage`, exit evidence, and C7 `ErrorCode`/`NotSent` on stdout for every failed attempt, not only `SIGTERM` revocations.

## Error codes

Use `ClassifyError(err, modelCalls)` or `ErrorCodeOf(err)` to map any failure to one of the documented closed C7 error codes (`config`, `revoked`, `lease_expired`, `check_failed`, `tool_refused`, `model_error`, `oom`, `timeout`, `limit_exceeded`, `sandbox`, `session_closed`, `queue_full`, `internal`) along with `NotSent`. On failure, the `agent-tether` CLI writes `ErrorCode` and `NotSent` in the stdout JSON frame and `code=... not_sent=...` on stderr.
