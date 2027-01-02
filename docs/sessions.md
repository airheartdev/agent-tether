# Sessions

A session keeps one agent running so your program can send it more messages. Use it when one attempt is not enough. In session mode, your model function returns replies in the Anthropic Messages or OpenAI Responses format.

Attempt mode (`Host.Run`) stays the default and unchanged. To run a long-lived session, construct a `SessionHost` with a `Profile`, `Authority` (optionally implementing `LeaseRenewer` with `Config.LeaseCeiling`), `Model` (`SessionModel`), `Tool` (`SessionTool`) and optional `OnIdle` callback, then call `Start(ctx, SessionInput)`.

## What you can do

- **Messaging and clean shutdown:** call `SendMessage` to deliver host messages while the session runs and `Shutdown(ctx, reason)` (`ShutdownIdle`, `ShutdownCompleted`, `ShutdownNoLongerNeeded`, `ShutdownForceDrain`, `ShutdownCapacity`) for a clean `shutdown -> exited` end. Ended sessions never reattach; start a fresh session instead.
- **Concurrent requests and G3 tool matching:** configure `Config.Limits` under the library's hard ceilings (`HardMaxFrame`, `HardMaxConcurrency`, `HardMaxLifetime`, `HardMaxModelCalls`, `HardMaxMemory`, `HardMaxTmpfs`, `HardMaxPIDs`, `HardMaxCPUs`). Each `SessionModelRequest` carries `Attribution` (main agent vs. subagent) and a host tool executes only when it matches an unconsumed call returned in a host model response.
- **Native CLI features:** set `SessionInput.NativeFeatures = true` to opt into the CLI's own context management and local built-in tools while keeping network built-ins and provider server-side tools disabled.
- **Turn completion outcome reporting:** `IdleEvent.Status` (`TurnCompleted`, `TurnFailed`, `TurnInterrupted`) distinguishes successful, failed, and interrupted CLI turns across both Claude and Codex sessions rather than collapsing unsuccessful turns into generic idle notifications.
- **Startup readiness vs. completed turn status (`TurnReady`):** Empty-session readiness emits `turn_idle` with `status: "ready"` (`IdleEvent.Status == TurnReady`) for both Claude and Codex sessions (and statusless `turn_idle` defaults to `TurnReady`) rather than coercing readiness to `TurnCompleted`.
- **Host-only pause/resume and terminate (S5):** Session mode uses host-only `Session.Pause()`, `Session.Resume()`, and `Session.Terminate(ctx)` with no `cancel`/`cancelled` wire frames or runner interrupt code. `Pause()` (idempotent) stops dispatching while already-dispatched callbacks complete with replies held and new `infer`/`tool` requests and `SendMessage` messages queue in arrival order; `Resume()` (idempotent no-op when not paused) writes held replies, dispatches queued requests, and delivers queued messages in order without dropping or refusing work. Heartbeats, lease renewals, deadlines, and runner frames continue while paused. A pause exceeding `Config.MaxPause` (default 30 minutes) ends cleanly with `shutdown` (`ShutdownIdle`), `Terminate(ctx)` performs clean `shutdown` abandoning in-flight work, each request id has one owner-fixed terminal state (`active -> replied | errored`), and each profile's generated CLI request timeout is configured above `MaxPause` (`SessionStart.request_timeout_ms`).

## Keep Codex tool results short

In session mode, Codex shortens a tool result of about 12,000 bytes or more, and your program is not told. The model sees `…N tokens truncated…` in place of the missing part, and N can be far too low. Keep tool results under 10 KiB with Codex.

## Start from an earlier conversation

Pass `Input.Seed` (attempt mode) or `SessionInput.Seed` (session mode) as an ordered list of `SeedMessage` entries (`user`, `assistant` with optional `tool_calls`, and `tool` with matching `tool_results` carrying `text` or structured JSON `content` and `is_error`). Cutting the slice at any complete message boundary forks the conversation without writing conversation files into the sandbox; seeded tool calls are never re-executed, and malformed or truncated seeds fail before launch with `ErrSeed`.

`RenderSeed` serializes the seed as HTML-escaped canonical JSON inside `<prior_conversation format="agent-tether-seed-v1">`, preserving all role, message, argument, and result boundaries unambiguously.
