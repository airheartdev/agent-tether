# Session internals

How a session orders, cancels and accounts for work. Read this when you change the session code or need to explain an edge case; you do not need it to run a session. Start with [Sessions](sessions.md).

### Completion-only codec extraction, bounded ledger, and bounded startup/teardown

- Stream framing from the vendor API over TLS is trusted (`SECURITY.md`);
- Claude and Codex response extractors validate successful turn completion and G3 tool-call integrity (exact-case JSON decoding, non-empty unique call IDs checked before host-tool filtering, non-empty host tool arguments with explicit `{}` retained, and closed Claude `tool_use` blocks with unique indexes) without enforcing vendor SSE transition tables or substream framing checks.

The G3 call ledger enforces aggregate entry, byte, and hashed replay-ID bounds before delivery, runner reply delivery is bounded and asynchronous under a shared teardown deadline, and sandbox startup is bounded by the earliest applicable lifetime, lease, or lease-ceiling deadline.

### Initial-lease continuity and Codex RPC correlation

Custom starters are bounded by the initial lease grant and preserve its deadline through supervision in both modes, and Codex `app-server` binds active turns only from correlated `turn/start` RPC responses.

### Lifetime-bounded initial authority checks and FIFO Codex fallback turns

- Pre-launch `Authority.Check` runs under the resolved `Limits.MaxLifetime` and `Config.LeaseCeiling` contexts in both attempt and session modes;
- multiple failed Codex `turn/steer` RPCs execute as successive FIFO `turn/start` fallback turns through completion before publishing idle or releasing boundary messages;
- and attempt `MaxTurns` (32) is the default model-call bound under `HardMaxModelCalls` (10000).

### Bounded session startup and Starting-phase shutdown priority

Heartbeat `ack` frames never renew leases or satisfy startup readiness while a session is `Starting`, and calling `Shutdown` before open immediately rejects queued and new `SendMessage` calls and prioritizes `shutdown` on open.

### `SendMessage` and `Shutdown` acceptance, cancellation, and reentrant limits

Both `SendMessage` and `Shutdown` check caller `ctx.Err()` before submission and once at `sessionOwner` receipt so already-cancelled requests are never taken. Once taken, `SendMessage` keeps its outbox slot, byte budget, and prospective message ID until it is committed or abandoned, commits synchronously when queued on `frameWriter`, and returns the owner's outcome.

- Once taken, `Shutdown` receives immediate owner acceptance (preventing new admissions, cancelling in-flight callbacks, dropping queued idle notifications, and failing queued messages without waiting for callbacks) and then waits for session termination and the external completion fence or caller `ctx`, whichever ends first;
- calling `Shutdown` or `Terminate` reentrantly from inside an active `Model`, `Tool`, or `OnIdle` callback initiates shutdown on the owner and then waits on the external fence for its own callback until caller `ctx` expires (pass a bounded `ctx`, or call `Wait()` inside `OnIdle`).

### Diagnostic late faults on clean shutdown

Faults and `NotSent` evidence from callbacks cancelled during a clean `shutdown -> exited` are recorded diagnostically on `SessionResult.LateFaults` without turning the clean result into an error, while independent callback failures and `NotSent` evidence on fatal session errors remain retained on `*AttemptError`.

On a failed session the error also carries the independent causes and `NotSent` evidence of replies that were abandoned and of callbacks that returned after the owner exited; a fault a callback reports as `Interrupted` stays on `LateFaults`.

`Wait` returns when the session has ended and does not wait for callbacks, so it includes what a callback left only if that callback has already returned. `Shutdown` and `Terminate` wait for every callback, bounded by `ctx`, also on a session that has already ended, so their result is complete.

### Grace-bounded teardown and lock-free single-owner session core

Session `Closing`, `RefusalPending`, and `Draining` (plus attempt `refusalPending`) enforce `Config.Grace` via one teardown deadline (`enterTeardown`).

`session.go` holds all mutable session state — including active callback tracking and pre-exit late faults — on one non-blocking `sessionOwner` goroutine with zero locks or atomics, routes `SendMessage`, `Pause`, `Resume`, `Shutdown`, and `Terminate` on one `ops` channel, serializes outbound writes through one bounded-FIFO `frameWriter`, drops queued `OnIdle` notifications synchronously on shutdown, acknowledges `Shutdown` immediately on owner receipt, and seals remaining tracked callbacks into an external completion notification (`callbackFence`) on owner exit.

Attempt `draining` is bounded by `Config.Grace` too: a failed write to the box neither cancels a refusal's deadline nor replaces the refusal with a transport error.

### Dispatch-starts-callback and independent idle accounting

Callback admission, cancellation (on `Shutdown`, revocation, or refusal), accounting, and drainage live on `sessionOwner` while actual callback invocation runs off-owner in worker goroutines for S3 concurrency, mid-flight cancellation, heartbeats/renewals, and reentrant `OnIdle`.

A callback counts as started when dispatched on the owner (no startup rendezvous, no pre-invocation skip, no rollback): post-dispatch cancellation cancels its context, lets it run to completion, discards its normal result, and retains independent `HOST-3` faults, while owner idle accounting never waits for `OnIdle` to return.

### Bounded active-request concurrency, message reservation, and O(1) shutdown handling (G10)

Every admitted `reqActive` request (including requests and replies waiting in the outbox) counts toward `Limits.MaxConcurrency` until settlement, the owner runs at most one outbox authority check at a time, `SendMessage` admission counts every message until it is committed or abandoned (`64` items / `max(4*MaxFrame, 1 MiB)`), outbound writes flow through one bounded-FIFO `frameWriter`, and `Session.Shutdown` receives immediate O(1) owner acceptance before awaiting session termination and the external completion fence bounded by caller `ctx`.

### Starvation-free session owner scheduling

`sessionOwner.run` bounds priority host-op processing per iteration and guarantees servicing of context cancellation, grace, max-pause, and lease deadlines, liveness watchdogs, transport EOF, heartbeat ticks, and runner frames under continuous host traffic.

### Single-writer FIFO, commit-at-choice, one teardown grace deadline, and external completion fence

- Both session and attempt modes serialize host-to-worker writes through one bounded-FIFO writer goroutine (`frameWriter`) with synchronous frame encoding (`ErrSize` returned at choice) and no per-write cancellation;
- only closing the transport interrupts a blocked write, and any write error or queue overflow runs one `Draining` transition (clearing the G3 ledger and failing unwritten queued messages).

Appending a frame commits its outcome in the same owner step (request state, `SendMessage` id/reply/`MessagesSent`, G3 authorizations, `heartbeatsSent`, outbox progress, and `Closing`/`RefusalPending`).

- One `enterTeardown` function arms `Config.Grace` once across `Closing`/`RefusalPending`/`Draining` and nothing stops or re-arms it until owner exit;
- the owner never waits for workers on exit, late callback results are dropped by request id (with faults from cancelled callbacks after a clean shutdown recorded on `SessionResult.LateFaults` for diagnosis without failing the clean result), active callback tracking lives lock-free on `sessionOwner` and seals into the external `callbackFence` on owner exit so `Shutdown` receives immediate owner acceptance and then awaits session end and the fence (bounded by caller `ctx`, with reentrant callback shutdown requiring a bounded `ctx`), and `sessionOwner.run` checks deadlines before channel receives rather than between receive and handle.

### One outbox, one gate (S5 kind priority)

Every reply, `request_error`, session-fatal refusal, request dispatch, `SendMessage` message and `OnIdle` notification is stamped with its arrival order at `sessionOwner` and waits in one outbox (`outbox`). One predicate (`gateOpen`: Open, not paused, opening lease renewal finished, no shutdown) decides whether the queue drains, and one function (`pump`) starts work from it.

With the gate open the owner authorizes and commits one item at a time by kind priority — replies first, then requests, then messages, then `OnIdle` notifications (skipping `OnIdle` while an `OnIdle` callback is active) — in FIFO arrival order within each kind.

- An item keeps its arrival-order place within its kind while its authority check runs;
- if the gate closes before the check returns, the item stays in place and is authorized again in kind-priority order when the gate reopens, so no reply, request, message or `OnIdle` notification can be dispatched across a pause or reordered within its kind.

Lifecycle frames (`start`, `heartbeat`, `shutdown`) do not pass through the outbox, so a pause never holds them. `OnIdle` notifications queued while the gate is closed drain in FIFO order after higher-priority wire items when the gate reopens and drop on teardown (`model/SessionStateMachine.tla`, `SM33`–`SM34`, `SM41`–`SM45`).

### Off-owner container cleanup on owner exit

`superviseSession` publishes `ownerExited` and seals the external `callbackFence` before awaiting off-owner `Instance.Close()` cleanup, so `Pause()`, `Resume()`, and `SendMessage()` immediately return `ErrSessionClosed` instead of blocking on an unserviced `ops` channel during container teardown.

### Strict terminal Claude `stop_reason` validation

Claude session response extraction accepts only `"end_turn"`, `"tool_use"`, and `"stop_sequence"` across both JSON and SSE transports, failing closed with `ErrResponse` on unfinished `"pause_turn"` turns without authorizing host tools.

### Serialized authority checks across pause/resume and teardown (S5/G10)

`Session.Pause()` cancels the in-flight outbox `Authority.Check` context and marks the slot stale while keeping it occupied until the underlying `Authority.Check` returns (or the session/lease/ceiling context ends), discarding stale results before reauthorizing on `Session.Resume()` so repeated pause/resume cycles never accumulate concurrent authority checks (and teardown likewise keeps `beatPending` occupied until an in-flight heartbeat check returns or teardown bounds expire).

### Authority-authorized `OnIdle` dispatch (G5/S5)

`OnIdle` notifications pass through `sessionOwner.authorize` (`Authority.Check`) before dispatch and commit only after successful authorization, preventing callback dispatch after revocation on fresh, queued-after-pause, and pause-invalidated notifications (`model/SessionStateMachine.tla`, `IdleAuthorized`, `SM43`).

## Session controls

The exact rules behind the calls in [Sessions](sessions.md).

### Messaging and clean shutdown

Call `SendMessage` to deliver host messages while the session runs and `Shutdown(ctx, reason)` (`ShutdownIdle`, `ShutdownCompleted`, `ShutdownNoLongerNeeded`, `ShutdownForceDrain`, `ShutdownCapacity`) for a clean `shutdown -> exited` end. Ended sessions never reattach; start a fresh session instead.

### Concurrent requests and G3 tool matching

Configure `Config.Limits` under the library's hard ceilings (`HardMaxFrame`, `HardMaxConcurrency`, `HardMaxLifetime`, `HardMaxModelCalls`, `HardMaxMemory`, `HardMaxTmpfs`, `HardMaxPIDs`, `HardMaxCPUs`). Each `SessionModelRequest` carries `Attribution` (main agent vs. subagent) and a host tool executes only when it matches an unconsumed call returned in a host model response.

### Native CLI features

Set `SessionInput.NativeFeatures = true` to opt into the CLI's own context management and local built-in tools while keeping network built-ins and provider server-side tools disabled.

### Turn completion outcome reporting

`IdleEvent.Status` (`TurnCompleted`, `TurnFailed`, `TurnInterrupted`) distinguishes successful, failed, and interrupted CLI turns across both Claude and Codex sessions rather than collapsing unsuccessful turns into generic idle notifications.

### Startup readiness vs. completed turn status (`TurnReady`)

Empty-session readiness emits `turn_idle` with `status: "ready"` (`IdleEvent.Status == TurnReady`) for both Claude and Codex sessions (and statusless `turn_idle` defaults to `TurnReady`) rather than coercing readiness to `TurnCompleted`.

### Host-only pause/resume and terminate (S5)

Session mode uses host-only `Session.Pause()`, `Session.Resume()`, and `Session.Terminate(ctx)` with no `cancel`/`cancelled` wire frames or runner interrupt code.

- `Pause()` (idempotent) stops dispatching while already-dispatched callbacks complete with replies held and new `infer`/`tool` requests and `SendMessage` messages queue in arrival order;
- `Resume()` (idempotent no-op when not paused) writes held replies, dispatches queued requests, and delivers queued messages in order without dropping or refusing work. Heartbeats, lease renewals, deadlines, and runner frames continue while paused.

A pause exceeding `Config.MaxPause` (default 30 minutes) ends cleanly with `shutdown` (`ShutdownIdle`), `Terminate(ctx)` performs clean `shutdown` abandoning in-flight work, each request id has one owner-fixed terminal state (`active -> replied | errored`), and each profile's generated CLI request timeout is configured above `MaxPause` (`SessionStart.request_timeout_ms`).
