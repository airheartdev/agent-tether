# Service internals

The exact rules between the local service and its clients. Read this when you write a client or need to explain an edge case. Start with [Python and TypeScript](service-and-clients.md).

Both clients keep raw callback exceptions host-side (exposed via `__cause__`/`callback_error` in Python and `cause`/`callbackError` in TypeScript) and transmit only sanitized C7 failure codes to the service. In service mode, `GET .../events` enforces a single active live callback consumer and never replays completed, revoked, or already-delivered callbacks, while `GET .../evidence` (`GET .../events?mode=evidence`) lets observers replay non-executable lifecycle evidence.

Retained evidence is bounded in entries and bytes, active runs are capped, and completed attempts and sessions are evicted by count, retained bytes, and TTL (G10).

`service.New` refuses to bind over an already-occupied `SocketPath`, creates the socket with mode `0600` under any umask and only unlinks the Unix socket created by that listener on `Server.Close`.

The service, not the client, decides whether a callback may run and what a submission means. Both clients claim each callback (`POST .../callbacks/{callback_id}/claim`) immediately before running its handler, and the service refuses the claim once the run is revoked or over, so a queued callback never starts after `revoke()`.

A submission the service rejects fails that callback in the service and the terminal event reports it; the clients keep no closing or submission state. A handler error in `on_idle` / `onIdle`, or a callback request the service never answered, revokes the run and is surfaced from `wait()` as the cause.

That failure is the cause even when an earlier handler error, one the run survived, is already kept on the handle. In both clients a request fails if the service has not answered it completely within the client timeout (`timeoutMs` in TypeScript, `timeout` in Python, 30 s by default); the event stream has no limit.

That holds while the run is active: `wait()` does not wait for idle handlers, so a handler that fails after the run has already ended cannot change the result `wait()` returned; its error is kept on the handle (`callback_error` in Python, `callbackError` in TypeScript).

The TypeScript client starts every run with `ijson_tool_arguments: true`: the service then refuses, before dispatch, a tool call whose arguments contain a number `JSON.parse` would alter (such as an integer beyond ±(2^53-1)), and the model is told to send it as a string.

The Python client sets it by default too: `json.loads` keeps integers exact but reads a decimal such as `9007199254740993.0` as a float. Pass `ijson_tool_arguments=False` only if your tools need integers beyond ±(2^53-1) and never receive such decimals.

Oversized terminal `completed`/`failed` events are compacted within `MaxEventBytes` (minimum `MinMaxEventBytes`, 1024 bytes; `truncated: true`) without ever discarding terminal status, C7 `Error`, G9 `ExitEvidence`, counters, or C5 `Usage` totals, and the `truncated` indicator is propagated across stream events, `StatusResponse`, `terminate()`, and Python/TypeScript `AttemptResult`/`SessionResult` objects.
