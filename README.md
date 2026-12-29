# AgentTether

AgentTether runs a coding agent's own CLI (Claude Code or Codex) inside a container that has no network and no credentials, while your Go program makes every model call and runs every tool. Use it when you want the agent's own loop but cannot give it your API key, the internet or a free hand on the host.

It is a prerelease: `go get github.com/airheartdev/agent-tether@v0.1.0-rc.4`. Its automated checks run on GitHub's hosted Linux runners (arm64 and amd64, with and without gVisor). It has not been tested on a production server, and no release is supported for production use.

The host owns credentials, application policy and side effects. The sandbox receives synthetic credentials for a local listener. No release includes a container image: adopters build their own from vendor distributions and must comply with each CLI's [terms](docs/vendor-terms.md).

See the [security policy](SECURITY.md) before reporting a vulnerability.

## Local builds

Build on a Linux Docker host (arm64 or amd64), or on macOS with Docker Desktop, with Go 1.26.12 or later, Bash, curl, OpenSSL, Python 3 and tar. The build downloads a vendor archive and validates its SHA-512 checksum before extracting a single binary. The runner checks its SHA-256 digest before execution. The runtime images contain no Node installation. Running the module natively on Windows is unsupported for now (see [Developer mode](#developer-mode-on-macos-d6)).

Get the source at the release tag:

```sh
git clone --branch v0.1.0-rc.4 https://github.com/airheartdev/agent-tether
cd agent-tether
```

Build both images. Each command prints an image ID, which the later steps use:

```sh
TETHER_IMAGE_claude=$(make image PROFILE=claude)
TETHER_IMAGE_codex=$(make image PROFILE=codex)
test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex" && export TETHER_IMAGE_claude TETHER_IMAGE_codex
```

Then, in the same shell, check them and run the tests:

```sh
(
  set -eu
  test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex"
  export TETHER_TEST_IMAGE="$TETHER_IMAGE_claude"
  bash images/check.sh "$TETHER_IMAGE_claude" "$TETHER_IMAGE_codex"
  TETHER_RUNTIME=runc go test -race -count=1 ./...
)
```

On a Linux host with gVisor, also run `TETHER_RUNTIME=runsc go test -count=1 -run TestProfileTurns .` (Docker Desktop has no gVisor, so this fails there).

Use `RUNNER=/absolute/path/to/static/binary` to supply a runner built from an adopter's Go module graph. The gVisor test requires the Docker runtime named runsc configured with OCI seccomp enforcement. The pinned release is release-20261214.0. The runc profile requires a private read-only cgroup v2 hierarchy and Landlock.

See the [protocol](PROTOCOL.md) for the trust boundary and message types. These profiles have only been exercised with synthetic callbacks. Do not use production credentials or enable live traffic.

## Run one attempt

Install the command with `go install ./cmd/agent-tether` from a verified checkout, and put it on your path with `export PATH="$PATH:$(go env GOPATH)/bin"`. This example uses a stand-in model endpoint and tool from [examples/first-attempt](examples/first-attempt), so it needs no API key. Start the endpoint in another terminal with `python3 examples/first-attempt/model.py`. Then, in the shell that built the images:

```sh
agent-tether -profile claude -image "$TETHER_IMAGE_claude" \
  -endpoint http://127.0.0.1:18080/model -tool "$PWD/examples/first-attempt/lookup" <<'JSON'
{"instructions":"Summarize the lookup.","parts":["Example"],"model":"claude-sonnet-4-6","max_tokens":8192,"max_turns":3,"tools":[{"name":"lookup","description":"Look up a topic.","schema":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}}]}
JSON
```

The command runs the box under gVisor, which needs a Linux host set up as in [Production runtime](#production-runtime-gvisor-f4). Docker Desktop on macOS or Windows does not have gVisor. To try the example there, add `-runtime runc -allow-runc` after the image. That is weaker isolation, for development only.

The command reads a single JSON input, POSTs the host's conversation to a trusted model endpoint and writes the result to stdout. Keep authentication at the endpoint. Use HTTPS or a numeric loopback HTTP address. A redirect ends the attempt.

The endpoint receives `Input` and `History`. Return an answer such as `{"Text":"Example summary."}` or `{"Call":{"id":"call_1","name":"lookup","arguments":{"topic":"Example"}}}`. A tool executable receives that call on stdin and returns a JSON object such as `{"Text":"Example facts.","Stop":false}`. The executable runs on the host with the operator's permissions. It must authorize the requested tool, validate arguments and enforce spending limits before doing work. Never construct a shell command from model output.

For a Go integration, construct a profile with `Builtin`, supply your `Authority`, `Model` and `Tool` to `Host`, and call `Run` with a deadline. The [container test](container_test.go) demonstrates the complete exchange. The [domain test](domain_test.go) demonstrates a custom codec and starter on an in-memory transport. These test doubles do not provide isolation.

## Session mode (opt-in)

Attempt mode (`Host.Run`) stays the default and unchanged. To run a long-lived session, construct a `SessionHost` with a `Profile`, `Authority` (optionally implementing `LeaseRenewer` with `Config.LeaseCeiling`), `Model` (`SessionModel`), `Tool` (`SessionTool`) and optional `OnIdle` callback, then call `Start(ctx, SessionInput)`.

- **Messaging and clean shutdown:** call `SendMessage` to deliver host messages while the session runs and `Shutdown(ctx, reason)` (`ShutdownIdle`, `ShutdownCompleted`, `ShutdownNoLongerNeeded`, `ShutdownForceDrain`, `ShutdownCapacity`) for a clean `shutdown -> exited` end. Ended sessions never reattach; start a fresh session instead.
- **Concurrent requests and G3 tool matching:** configure `Config.Limits` under the library's hard ceilings (`HardMaxFrame`, `HardMaxConcurrency`, `HardMaxLifetime`, `HardMaxModelCalls`, `HardMaxMemory`, `HardMaxTmpfs`, `HardMaxPIDs`, `HardMaxCPUs`). Each `SessionModelRequest` carries `Attribution` (main agent vs. subagent) and a host tool executes only when it matches an unconsumed call returned in a host model response.
- **Native CLI features:** set `SessionInput.NativeFeatures = true` to opt into the CLI's own context management and local built-in tools while keeping network built-ins and provider server-side tools disabled.
- **Completion-only codec extraction, bounded ledger, and bounded startup/teardown:** stream framing from the vendor API over TLS is trusted (`SECURITY.md`); Claude and Codex response extractors validate successful turn completion and G3 tool-call integrity (exact-case JSON decoding, non-empty unique call IDs checked before host-tool filtering, non-empty host tool arguments with explicit `{}` retained, and closed Claude `tool_use` blocks with unique indexes) without enforcing vendor SSE transition tables or substream framing checks. The G3 call ledger enforces aggregate entry, byte, and hashed replay-ID bounds before delivery, runner reply delivery is bounded and asynchronous under a shared teardown deadline, and sandbox startup is bounded by the earliest applicable lifetime, lease, or lease-ceiling deadline.
- **Initial-lease continuity and Codex RPC correlation:** custom starters are bounded by the initial lease grant and preserve its deadline through supervision in both modes, and Codex `app-server` binds active turns only from correlated `turn/start` RPC responses.
- **Lifetime-bounded initial authority checks and FIFO Codex fallback turns:** pre-launch `Authority.Check` runs under the resolved `Limits.MaxLifetime` and `Config.LeaseCeiling` contexts in both attempt and session modes; multiple failed Codex `turn/steer` RPCs execute as successive FIFO `turn/start` fallback turns through completion before publishing idle or releasing boundary messages; and attempt `MaxTurns` (32) is the default model-call bound under `HardMaxModelCalls` (10000).
- **Bounded session startup and Starting-phase shutdown priority:** heartbeat `ack` frames never renew leases or satisfy startup readiness while a session is `Starting`, and calling `Shutdown` before open immediately rejects queued and new `SendMessage` calls and prioritizes `shutdown` on open.
- **`SendMessage` and `Shutdown` acceptance, cancellation, and reentrant limits:** Both `SendMessage` and `Shutdown` check caller `ctx.Err()` before submission and once at `sessionOwner` receipt so already-cancelled requests are never taken. Once taken, `SendMessage` keeps its outbox slot, byte budget, and prospective message ID until it is committed or abandoned, commits synchronously when queued on `frameWriter`, and returns the owner's outcome. Once taken, `Shutdown` receives immediate owner acceptance (preventing new admissions, cancelling in-flight callbacks, dropping queued idle notifications, and failing queued messages without waiting for callbacks) and then waits for session termination and the external completion fence or caller `ctx`, whichever ends first; calling `Shutdown` or `Terminate` reentrantly from inside an active `Model`, `Tool`, or `OnIdle` callback initiates shutdown on the owner and then waits on the external fence for its own callback until caller `ctx` expires (pass a bounded `ctx`, or call `Wait()` inside `OnIdle`).
- **Diagnostic late faults on clean shutdown:** faults and `NotSent` evidence from callbacks cancelled during a clean `shutdown -> exited` are recorded diagnostically on `SessionResult.LateFaults` without turning the clean result into an error, while independent callback failures and `NotSent` evidence on fatal session errors remain retained on `*AttemptError`. On a failed session the error also carries the independent causes and `NotSent` evidence of replies that were abandoned and of callbacks that returned after the owner exited; a fault a callback reports as `Interrupted` stays on `LateFaults`.
- **Turn completion outcome reporting:** `IdleEvent.Status` (`TurnCompleted`, `TurnFailed`, `TurnInterrupted`) distinguishes successful, failed, and interrupted CLI turns across both Claude and Codex sessions rather than collapsing unsuccessful turns into generic idle notifications.
- **Grace-bounded teardown and lock-free single-owner session core:** Session `Closing`, `RefusalPending`, and `Draining` (plus attempt `refusalPending`) enforce `Config.Grace` via one teardown deadline (`enterTeardown`). `session.go` holds all mutable session state — including active callback tracking and pre-exit late faults — on one non-blocking `sessionOwner` goroutine with zero locks or atomics, routes `SendMessage`, `Pause`, `Resume`, `Shutdown`, and `Terminate` on one `ops` channel, serializes outbound writes through one bounded-FIFO `frameWriter`, drops queued `OnIdle` notifications synchronously on shutdown, acknowledges `Shutdown` immediately on owner receipt, and seals remaining tracked callbacks into an external completion notification (`callbackFence`) on owner exit. Attempt `draining` is bounded by `Config.Grace` too: a failed write to the box neither cancels a refusal's deadline nor replaces the refusal with a transport error.
- **Dispatch-starts-callback and independent idle accounting:** Callback admission, cancellation (on `Shutdown`, revocation, or refusal), accounting, and drainage live on `sessionOwner` while actual callback invocation runs off-owner in worker goroutines for S3 concurrency, mid-flight cancellation, heartbeats/renewals, and reentrant `OnIdle`. A callback counts as started when dispatched on the owner (no startup rendezvous, no pre-invocation skip, no rollback): post-dispatch cancellation cancels its context, lets it run to completion, discards its normal result, and retains independent `HOST-3` faults, while owner idle accounting never waits for `OnIdle` to return.
- **Bounded active-request concurrency, message reservation, and O(1) shutdown handling (G10):** Every admitted `reqActive` request (including requests and replies waiting in the outbox) counts toward `Limits.MaxConcurrency` until settlement, the owner runs at most one outbox authority check at a time, `SendMessage` admission counts every message until it is committed or abandoned (`64` items / `max(4*MaxFrame, 1 MiB)`), outbound writes flow through one bounded-FIFO `frameWriter`, and `Session.Shutdown` receives immediate O(1) owner acceptance before awaiting session termination and the external completion fence bounded by caller `ctx`.
- **Startup readiness vs. completed turn status (`TurnReady`):** Empty-session readiness emits `turn_idle` with `status: "ready"` (`IdleEvent.Status == TurnReady`) for both Claude and Codex sessions (and statusless `turn_idle` defaults to `TurnReady`) rather than coercing readiness to `TurnCompleted`.
- **Starvation-free session owner scheduling:** `sessionOwner.run` bounds priority host-op processing per iteration and guarantees servicing of context cancellation, grace, max-pause, and lease deadlines, liveness watchdogs, transport EOF, heartbeat ticks, and runner frames under continuous host traffic.
- **Host-only pause/resume and terminate (S5):** Session mode uses host-only `Session.Pause()`, `Session.Resume()`, and `Session.Terminate(ctx)` with no `cancel`/`cancelled` wire frames or runner interrupt code. `Pause()` (idempotent) stops dispatching while already-dispatched callbacks complete with replies held and new `infer`/`tool` requests and `SendMessage` messages queue in arrival order; `Resume()` (idempotent no-op when not paused) writes held replies, dispatches queued requests, and delivers queued messages in order without dropping or refusing work. Heartbeats, lease renewals, deadlines, and runner frames continue while paused. A pause exceeding `Config.MaxPause` (default 30 minutes) ends cleanly with `shutdown` (`ShutdownIdle`), `Terminate(ctx)` performs clean `shutdown` abandoning in-flight work, each request id has one owner-fixed terminal state (`active -> replied | errored`), and each profile's generated CLI request timeout is configured above `MaxPause` (`SessionStart.request_timeout_ms`).
- **Single-writer FIFO, commit-at-choice, one teardown grace deadline, and external completion fence:** Both session and attempt modes serialize host-to-worker writes through one bounded-FIFO writer goroutine (`frameWriter`) with synchronous frame encoding (`ErrSize` returned at choice) and no per-write cancellation; only closing the transport interrupts a blocked write, and any write error or queue overflow runs one `Draining` transition (clearing the G3 ledger and failing unwritten queued messages). Appending a frame commits its outcome in the same owner step (request state, `SendMessage` id/reply/`MessagesSent`, G3 authorizations, `heartbeatsSent`, outbox progress, and `Closing`/`RefusalPending`). One `enterTeardown` function arms `Config.Grace` once across `Closing`/`RefusalPending`/`Draining` and nothing stops or re-arms it until owner exit; the owner never waits for workers on exit, late callback results are dropped by request id (with faults from cancelled callbacks after a clean shutdown recorded on `SessionResult.LateFaults` for diagnosis without failing the clean result), active callback tracking lives lock-free on `sessionOwner` and seals into the external `callbackFence` on owner exit so `Shutdown` receives immediate owner acceptance and then awaits session end and the fence (bounded by caller `ctx`, with reentrant callback shutdown requiring a bounded `ctx`), and `sessionOwner.run` checks deadlines before channel receives rather than between receive and handle.
- **One outbox, one gate (S5 kind priority):** every reply, `request_error`, session-fatal refusal, request dispatch, `SendMessage` message and `OnIdle` notification is stamped with its arrival order at `sessionOwner` and waits in one outbox (`outbox`). One predicate (`gateOpen`: Open, not paused, opening lease renewal finished, no shutdown) decides whether the queue drains, and one function (`pump`) starts work from it. With the gate open the owner authorizes and commits one item at a time by kind priority — replies first, then requests, then messages, then `OnIdle` notifications (skipping `OnIdle` while an `OnIdle` callback is active) — in FIFO arrival order within each kind. An item keeps its arrival-order place within its kind while its authority check runs; if the gate closes before the check returns, the item stays in place and is authorized again in kind-priority order when the gate reopens, so no reply, request, message or `OnIdle` notification can be dispatched across a pause or reordered within its kind. Lifecycle frames (`start`, `heartbeat`, `shutdown`) do not pass through the outbox, so a pause never holds them. `OnIdle` notifications queued while the gate is closed drain in FIFO order after higher-priority wire items when the gate reopens and drop on teardown (`model/SessionStateMachine.tla`, `SM33`–`SM34`, `SM41`–`SM45`).
- **Off-owner container cleanup on owner exit:** `superviseSession` publishes `ownerExited` and seals the external `callbackFence` before awaiting off-owner `Instance.Close()` cleanup, so `Pause()`, `Resume()`, and `SendMessage()` immediately return `ErrSessionClosed` instead of blocking on an unserviced `ops` channel during container teardown.
- **Strict terminal Claude `stop_reason` validation:** Claude session response extraction accepts only `"end_turn"`, `"tool_use"`, and `"stop_sequence"` across both JSON and SSE transports, failing closed with `ErrResponse` on unfinished `"pause_turn"` turns without authorizing host tools.
- **Serialized authority checks across pause/resume and teardown (S5/G10):** `Session.Pause()` cancels the in-flight outbox `Authority.Check` context and marks the slot stale while keeping it occupied until the underlying `Authority.Check` returns (or the session/lease/ceiling context ends), discarding stale results before reauthorizing on `Session.Resume()` so repeated pause/resume cycles never accumulate concurrent authority checks (and teardown likewise keeps `beatPending` occupied until an in-flight heartbeat check returns or teardown bounds expire).
- **Authority-authorized `OnIdle` dispatch (G5/S5):** `OnIdle` notifications pass through `sessionOwner.authorize` (`Authority.Check`) before dispatch and commit only after successful authorization, preventing callback dispatch after revocation on fresh, queued-after-pause, and pause-invalidated notifications (`model/SessionStateMachine.tla`, `IdleAuthorized`, `SM43`).

## Verification

Run `make test` and the container checks above. For the state machines (both attempt mode and session mode), supply `JAVA` and `TLA_JAR` pointing to Java and TLC 1.7.4, then run `bash model/run.sh` (also run by the `model` job in `.github/workflows/verify.yml`). The script verifies the jar digest before execution. The session model checks the same phases the host keeps in `sessionPhase`, the single outbox authorization slot and the opening lease renewal. CI builds images locally on disposable runners and does not publish them.

## Qualifying a profile

The [container tests](container_test.go) use the reusable `conformance.Profile` suite. Pass a registered profile, its model label and an inspection function. Use `conformance.Docker` for Docker or supply an equivalent external inspector for a custom starter. The inspector must check the running instance before any prompt is sent. The suite then runs a synthetic provider, verifies the tool exchange and returns the canonical turns for parity comparisons. Run the watchdog and negative codec tests alongside this suite.

### Session-mode container conformance

`TestSessionProfileE2E` in [container_test.go](container_test.go) exercises `conformance.SessionProfile` for both pinned CLIs (`claude` and `codex`) under `TETHER_RUNTIME=runc` (Docker) and `TETHER_RUNTIME=runsc` (gVisor), covering external isolation inspection, multi-turn non-native sessions with host MCP tool dispatch and `SendMessage`, and opt-in `NativeFeatures` local tool permissions and confinement. Run:

```sh
(
  set -eu
  test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex"
  export TETHER_IMAGE_claude TETHER_IMAGE_codex
  bash images/check.sh "$TETHER_IMAGE_claude" "$TETHER_IMAGE_codex"
  TETHER_RUNTIME=runc go test -race -count=1 -run 'TestProfileTurns|TestSessionProfileE2E' .
  TETHER_RUNTIME=runsc go test -race -count=1 -run 'TestProfileTurns|TestSessionProfileE2E' .
)
```


## Command revoke via SIGTERM

Sending `SIGTERM` to `agent-tether` revokes authority (`ErrRevoked`), prevents any further tool or model dispatch, tears down the container cleanly, writes the terminal JSON frame with revoke evidence to stdout, and exits non-zero.

Signal handling and `-timeout` are active before reading stdin JSON or loading the profile, so incomplete stdin input never blocks revocation or startup cancellation.


## Structured conversation seed (B1)

Pass `Input.Seed` (attempt mode) or `SessionInput.Seed` (session mode) as an ordered list of `SeedMessage` entries (`user`, `assistant` with optional `tool_calls`, and `tool` with matching `tool_results` carrying `text` or structured JSON `content` and `is_error`). Cutting the slice at any complete message boundary forks the conversation without writing conversation files into the sandbox; seeded tool calls are never re-executed, and malformed or truncated seeds fail before launch with `ErrSeed`.

`RenderSeed` serializes the seed as HTML-escaped canonical JSON inside `<prior_conversation format="agent-tether-seed-v1">`, preserving all role, message, argument, and result boundaries unambiguously.


## Usage accounting with cache tokens (C5)

`Usage` carries optional `Input`, `Output`, `CacheRead`, `CacheWrite`, `Thinking`, and `Model` per model call (unreported fields stay absent in JSON, not zero). Both `Result` and `SessionResult` include cumulative `Usage` (`UsageTotals`) and per-call `CallUsage`, extracted automatically from native Claude/Codex provider responses or structured answers and preserved on partial failures or revocations.

The `agent-tether` CLI emits the terminal JSON frame with partial `Usage`, `CallUsage`, exit evidence, and C7 `ErrorCode`/`NotSent` on stdout for every failed attempt, not only `SIGTERM` revocations.


## Stable error codes (C7)

Use `ClassifyError(err, modelCalls)` or `ErrorCodeOf(err)` to map any failure to one of the documented closed C7 error codes (`config`, `revoked`, `lease_expired`, `check_failed`, `tool_refused`, `model_error`, `oom`, `timeout`, `limit_exceeded`, `sandbox`, `session_closed`, `queue_full`, `internal`) along with `NotSent`. On failure, the `agent-tether` CLI writes `ErrorCode` and `NotSent` in the stdout JSON frame and `code=... not_sent=...` on stderr.


## Service mode (C1) and Python client

Start the local Unix-socket HTTP+JSON service with:

```sh
agent-tether serve -socket /tmp/agent-tether.sock
```

The zero-dependency Python client lives in [clients/python](clients/python) (`pip install ./clients/python` from a checkout). It is not on PyPI: the package named `agent-tether` there belongs to an unrelated project, so do not run `pip install agent-tether`. It connects over the Unix socket and supports attempt mode (`run_attempt`, `start_attempt`, `revoke`) and session mode (`start_session`, `send_message`, `pause`, `resume`, `terminate`, `revoke`) with Python callables for model and tool execution, B1 structured seeds, C5 usage totals, and C7 `TetherError(code, not_sent)`. Run its conformance suite with:

```sh
python3 -m unittest discover -s clients/python/tests -v
```


## TypeScript client (C1)

The zero-dependency TypeScript client lives in [clients/typescript](clients/typescript) (`@airheartdev/agent-tether`). It is not on npm, where the package named `agent-tether` belongs to an unrelated project; install it from a checkout with `npm install ./clients/typescript`. It connects over the C1 Unix domain socket using `node:http` and supports attempt mode (`runAttempt`, `startAttempt`, `revoke`), session mode (`startSession`, `sendMessage`, `pause`, `resume`, `terminate`, `revoke`), B1 structured seeds, C5 cache usage totals, and C7 `TetherError`. Run its suites (Node 22.18 or later, which strips types without a flag) and its typecheck (the only step that needs `npm install`, for the TypeScript compiler) with:

```sh
node --test clients/typescript/test/conformance.test.ts clients/typescript/test/transport.test.ts
npm --prefix clients/typescript install && npm --prefix clients/typescript run typecheck
```

Both clients keep raw callback exceptions host-side (exposed via `__cause__`/`callback_error` in Python and `cause`/`callbackError` in TypeScript) and transmit only sanitized C7 failure codes to the service. In service mode, `GET .../events` enforces a single active live callback consumer and never replays completed, revoked, or already-delivered callbacks, while `GET .../evidence` (`GET .../events?mode=evidence`) lets observers replay non-executable lifecycle evidence. Retained evidence is bounded in entries and bytes, active runs are capped, and completed attempts and sessions are evicted by count, retained bytes, and TTL (G10).

`service.New` refuses to bind over an already-occupied `SocketPath`, creates the socket with mode `0600` under any umask and only unlinks the Unix socket created by that listener on `Server.Close`.

The service, not the client, decides whether a callback may run and what a submission means. Both clients claim each callback (`POST .../callbacks/{callback_id}/claim`) immediately before running its handler, and the service refuses the claim once the run is revoked or over, so a queued callback never starts after `revoke()`. A submission the service rejects fails that callback in the service and the terminal event reports it; the clients keep no closing or submission state. A handler error in `on_idle` / `onIdle`, or a callback request the service never answered, revokes the run and is surfaced from `wait()` as the cause. That failure is the cause even when an earlier handler error, one the run survived, is already kept on the handle. In both clients a request fails if the service has not answered it completely within the client timeout (`timeoutMs` in TypeScript, `timeout` in Python, 30 s by default); the event stream has no limit. That holds while the run is active: `wait()` does not wait for idle handlers, so a handler that fails after the run has already ended cannot change the result `wait()` returned; its error is kept on the handle (`callback_error` in Python, `callbackError` in TypeScript).

The TypeScript client starts every run with `ijson_tool_arguments: true`: the service then refuses, before dispatch, a tool call whose arguments contain a number `JSON.parse` would alter (such as an integer beyond ±(2^53-1)), and the model is told to send it as a string. The Python client sets it by default too: `json.loads` keeps integers exact but reads a decimal such as `9007199254740993.0` as a float. Pass `ijson_tool_arguments=False` only if your tools need integers beyond ±(2^53-1) and never receive such decimals.

Oversized terminal `completed`/`failed` events are compacted within `MaxEventBytes` (minimum `MinMaxEventBytes`, 1024 bytes; `truncated: true`) without ever discarding terminal status, C7 `Error`, G9 `ExitEvidence`, counters, or C5 `Usage` totals, and the `truncated` indicator is propagated across stream events, `StatusResponse`, `terminate()`, and Python/TypeScript `AttemptResult`/`SessionResult` objects.

## Linux amd64 builds (D1)

`make image` and `scripts/build-runner.sh` derive the default target architecture from `GOARCH`, then the Docker daemon, then `go env GOARCH` / `uname -m`. Set `ARCH=amd64` or `ARCH=arm64` to override explicitly:

```sh
TETHER_IMAGE_claude=$(make image PROFILE=claude ARCH=amd64)
TETHER_IMAGE_codex=$(make image PROFILE=codex ARCH=amd64)
test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex" && export TETHER_IMAGE_claude TETHER_IMAGE_codex
```

`images/build.sh` verifies the `linux/amd64` npm archives by SHA-512, and the runner verifies the extracted CLI binary against `sha256_by_arch.amd64` in the embedded profile policy. CI is set up to run the `runc` and `runsc` conformance matrices on `linux/arm64` and `linux/amd64`. Code mode is the exception: it supports `linux/arm64` only (see [Code mode](#code-mode-opt-in)).

## Developer mode on macOS (D6)

**Running the module natively on Windows is unsupported for now.** The Docker CLI starter reaches its daemon only through a local unix socket, which Docker Desktop on Windows does not offer, so `Docker.Start`, `DockerArch` and `BuiltinForDocker` refuse there with `ErrDockerHostUnsupported`. The code that `insecure-dev` and the service have for Windows remains, but CI does not build or test it, and no Windows behavior is promised.

Developer mode is for local development only. Production requires gVisor (`runsc`) on a Linux host. Developers on macOS can run attempts in two ways:

1. **Docker Desktop (recommended):** The host runs on macOS and drives the Docker CLI starter (`Docker`); the runner always runs in a Linux container inside the Docker Desktop VM, with the same flags, seccomp policy and runner checks as on a Linux host. No isolation flag changes in this mode. To set it up:
   - Build images with `make image PROFILE=claude` from a Bash shell. Without `ARCH`, the build targets the Docker daemon's native architecture, not the host's.
   - Bind the policy with `BuiltinForDocker(ctx, id, rt, label, cfg)`, where `rt` comes from `RuntimePolicy{AllowRunc: true}.Admit(RuntimeRunc)`, (or `Registry.DockerProfile`), which binds it to the Docker daemon's architecture. The `agent-tether` command, its `serve` mode and `record` do this for you. Do not use `Builtin` here, because it binds the policy to the host's `runtime.GOARCH`, which can differ from the VM (for example, an amd64 Go toolchain under Rosetta).
   - Use `runc`. Docker Desktop ships no `runsc` runtime, so gVisor runs only on a Linux host.

   Every `Docker.Start` checks that the daemon is `linux/arm64` or `linux/amd64` and that the image has the same platform. Docker only warns before it runs an image under emulation, so the starter refuses that case with `ErrPlatform` (a `*PlatformError` naming both platforms) before it creates a container. If the VM kernel lacks Landlock ABI 5, a private read-only cgroup v2 hierarchy or the memory controller, the runner refuses to start the CLI and the attempt fails with `ErrSandbox`. G9 OOM evidence comes from the daemon's `oom` and `die` events, which Docker Desktop reports the same way a Linux daemon does. Colima, Lima, OrbStack and Rancher Desktop expose the same Docker CLI; `DetectLinuxVM()` finds their sockets, but only Docker Desktop on macOS has been exercised.
2. **`insecure-dev` local runtime (insecure: no sandbox, refused in production):** Construct `NewInsecureDevStarter(InsecureDevOptions{ConfirmInsecureDev: true, ...})`, admit the runtime with `RuntimePolicy{AllowInsecureDev: true}.Admit(RuntimeInsecureDev)` and pass the admitted value to `InsecureDevProfile` (or pass `-runtime insecure-dev -allow-insecure-dev -dev-executable /path/to/cli -image sha256:<cli-digest>` to `agent-tether`). `insecure-dev` prints a loud warning, strips ambient provider credentials from the child environment (allowing only allowlisted non-secret `Env` overrides), provisions a native cross-platform MCP stdio relay (`RunDevRelay` / `agent-tether -dev-relay`) plus full local provider and instructions configuration for both `claude` and `codex` profiles, and is always refused by `Builtin`, `Docker`, a `RuntimePolicy` without `AllowInsecureDev`, and any environment where `AGENT_TETHER_PRODUCTION` is set. Because no Linux container or cgroup is used, G7 (container/network/seccomp/Landlock isolation), G9 OOM attribution (`OOMKilled` returns `ErrOOMEvidenceUnavailable`), and G10 (memory/CPU/PID/tmpfs resource limits) do not hold in `insecure-dev`. A configured memory, tmpfs, PID, CPU or frame limit is refused (`ErrDevLimits`) and not ignored.

## Production runtime: gVisor (F4)

Production defaults to gVisor (`runsc`) across every production entry point (`DefaultProductionRuntime = RuntimeRunsc`). Omitting the runtime in `agent-tether` (no `-runtime` flag or `-runtime ""`), `Builtin(id, AdmittedRuntime{}, label, cfg)` (the zero `AdmittedRuntime`), `BuiltinForArch`, `Host`, `Docker{}`, `WarmPoolConfig`, or `Isolation` resolves to `runsc`, and `Builtin`/`BuiltinForArch` pins its returned `Docker` starter to the resolved runtime (`Docker{RequireRuntime: RuntimeRunsc}`).

Which runtime a box may launch under is decided once, by runtime admission: `RuntimePolicy{AllowRunc: true}.Admit("runc")` returns an `AdmittedRuntime`, and `Profile.Runtime`, `Isolation.Runtime` and `WarmPoolConfig.Runtime` hold that type, so a runtime name that was not admitted cannot reach a starter. The zero `AdmittedRuntime` is gVisor (`runsc`). `Builtin` and the other profile constructors take the admitted value, the `agent-tether` flags `-runtime runc -allow-runc` are the same policy on the command line, and `service.Options.AllowRunc` is the service's. Asking for `runc` without the opt-out fails closed with `ErrConfig` and `ErrRuntimePinned` before any profile is built. A `Docker` starter launches gVisor boxes unless it is pinned with `Docker{RequireRuntime: RuntimeRunc}` (`Builtin` pins its starter to the admitted runtime), and a pinned starter refuses any other runtime. The opt-out is for development hosts only: when `AGENT_TETHER_PRODUCTION` is set, admission refuses `runc` with `ErrConfig` and `ErrRuntimePinned`, and a `runc` value admitted earlier is refused again at `Host`, `SessionHost`, `Docker`, `DelegatedRunc` and the warm pool.

The box keeps the same isolation flags under `runsc` and `runc`; only `--runtime` changes. Before creating a `runsc` container, `Docker.Start` reads `docker info --format '{{json .Runtimes}}'` and fails closed with `ErrSandbox` when runsc is not registered or the daemon cannot be read (`ErrRuntimeUnavailable`; a check that ran out of time carries that deadline instead), or when runsc does not run with `--oci-seccomp` (`ErrRuntimeSeccomp`). gVisor ignores the container seccomp profile without that flag. Inside the box, the runner's preflight still checks the gVisor kernel and the outer seccomp sentinel.

Host setup, using the release that CI pins in `.github/workflows/verify.yml`:

```sh
(
  set -eu
  arch=aarch64   # or x86_64
  url="https://storage.googleapis.com/gvisor/releases/release/20261214.0/$arch"
  # Compare against the gvisor_sha512 value for this architecture in verify.yml.
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$url/gvisor.tar.zstd" -o gvisor.tar.zstd &&
    echo "<gvisor_sha512>  gvisor.tar.zstd" | sha512sum --check &&
    sudo tar --zstd -xf gvisor.tar.zstd -C /usr/local/bin &&
    sudo runsc install -- --oci-seccomp &&
    sudo systemctl restart docker
  docker info --format '{{json .Runtimes.runsc}}'   # must list "--oci-seccomp" in runtimeArgs
)
```

Then run the conformance suite on that host with `TETHER_RUNTIME=runsc` (see Local builds). Under gVisor, Landlock and guest memory counters are unavailable; see PROTOCOL.md for the effect on out-of-memory attribution. The review packet is [SECURITY-REVIEW.md](SECURITY-REVIEW.md); the independent external security review is still pending and blocks `v1.0.0` until its findings are fixed or published. The [gVisor production guide](docs/production-gvisor.md) covers host setup and operation in more detail.

### Continuous fuzzing (F4)

Run bounded native Go fuzzing across every buildable fuzz target (host, dev-mode HTTP/MCP, and Linux in-box runner targets on Linux) with `FUZZ_TIME=10s bash scripts/fuzz.sh`. The targets include the strict JSON, frame, tool-authorization, runtime-report and dev-mode HTTP/MCP parsers and both wire codecs, covering the verifiers (`FuzzWireCodecClaude`, `FuzzWireCodecCodex`) and the response encoders (`FuzzWireCodecClaudeEncode`, `FuzzWireCodecCodexEncode`). CI runs `bash scripts/fuzz.sh` in the `fuzz` job of `.github/workflows/verify.yml` on `ubuntu-24.04` (`10s` per target on push and pull request, `60s` per target on the nightly schedule).

## Starters beyond the Docker CLI (D3)

D3 (starters beyond the Docker CLI, including Docker Engine API, containerd/nerdctl, and Kubernetes) is deferred; production container launches use the Docker CLI (`Docker`).

Real end-to-end conformance tests cover `Docker` (`TestProfileTurns`), `WarmPool` including near-expiry lease reset (`TestWarmPoolRealConformance`), and local vendor CLIs (`TestInsecureDevRealVendorCLI`). CI runs `images` (`arm64`/`amd64` x `runc`/`runsc`) and `desktop` (`macos-15`).

## Single-use warm pool (D4)

Wrap any production `Starter` in `NewWarmPool(WarmPoolConfig{...})` to pre-start boxes with identical confinement (`Runtime`, pinned `Image`, `Lease`, `Grace`). Each warm box serves at most one attempt and is destroyed on `Close()`; idle boxes older than `MaxAge` (strictly less than `Lease`) are evicted and replaced. Startup duration and warm/cold status are emitted via `WarmPoolConfig.OnEvent` (`PoolEvent`) and exposed on each returned `Instance` through `StartupMetrics`. Call `pool.Close()` during shutdown to destroy all idle boxes. Warm boxes are started with the default memory, tmpfs, PID, CPU and frame limits, so an attempt whose `Limits` change any of those cold starts with its own limits instead of taking a warm box.

## Supply chain and reproducible builds (F2)

What a release publishes and the settings it needs are in the [release checklist](docs/release.md).

A release is the Go module at its tag and, from `.github/workflows/release.yml`, a static runner binary for `linux/arm64` and `linux/amd64`. **It has no container images.** They would contain vendor CLIs that may not be redistributed ([vendor terms](docs/vendor-terms.md)), so you build them yourself with `make image` and keep them in your own infrastructure.

Build reproducible static Linux runners with `scripts/build-runner.sh <arm64|amd64>`. On semver release tags (`v*`), the release workflow builds each runner twice and compares the results, generates an SPDX 2.3 JSON SBOM with Syft, and creates GitHub SLSA provenance (`actions/attest-build-provenance`) and SBOM (`actions/attest-sbom`) attestations.

Each release artifact (`agent-tether-release-linux-<arch>`) holds the runner binary, its SPDX SBOM, its license texts and `SHA256SUMS-linux-<arch>.txt`. Verify a downloaded one from a checkout you trust (shown for `amd64`):

```sh
(cd release-amd64 && sha256sum -c SHA256SUMS-linux-amd64.txt)
bash scripts/verify-release.sh \
  --repo airheartdev/agent-tether \
  --release-tag v0.1.0-rc.4 \
  --binary release-amd64/agent-tether-runner-linux-amd64

# Equivalent standard command:
gh attestation verify release-amd64/agent-tether-runner-linux-amd64 \
  --repo airheartdev/agent-tether \
  --cert-identity "https://github.com/airheartdev/agent-tether/.github/workflows/release.yml@refs/tags/v0.1.0-rc.4" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com"
```

Pass `--predicate-type https://spdx.dev/Document/v2.3` to `gh attestation verify` to verify the attached SPDX SBOM attestation directly.

To check that the runner was built from the tag, check out the tag and rebuild it with a fresh `GOCACHE` and the Go version that `GO_VERSION` in `release.yml` names:

```sh
bash scripts/verify-reproducibility.sh --arch amd64 --runner release-amd64/agent-tether-runner-linux-amd64
```

### Reproducing the images you build

Your own images are reproducible too. Build them as OCI archives, and the same script rebuilds both with `NO_CACHE=1` and compares the digests. It needs Docker Buildx, `jq` and `skopeo` (`skopeo copy --all --preserve-digests` and `skopeo inspect` check each archive):

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
bash scripts/build-runner.sh amd64 out/runner
for profile in claude codex; do
  OCI_OUT=out/$profile.oci.tar OCI_METADATA_FILE=out/$profile.metadata.json \
    bash images/build.sh $profile out/runner amd64
done
bash scripts/verify-reproducibility.sh --arch amd64 --epoch "$SOURCE_DATE_EPOCH" --runner out/runner \
  --claude-oci out/claude.oci.tar --claude-meta out/claude.metadata.json \
  --codex-oci out/codex.oci.tar --codex-meta out/codex.metadata.json
```

`TETHER_TEST_OCI_REPRO=1 go test -race -run TestOCIImageBuildReproducible .` does the same for both architectures. To compare two archives of one image with standard commands only:

```sh
for build in out/claude rebuilt/claude; do
  skopeo --insecure-policy copy --all --preserve-digests --digestfile $build.digest \
    oci-archive:$build.oci.tar oci:$build-layout
  skopeo --insecure-policy --override-os linux --override-arch amd64 inspect oci:$build-layout \
    | jq -e '.Os == "linux" and .Architecture == "amd64"'
done
diff -u out/claude.digest rebuilt/claude.digest
jq -r '.["containerimage.digest"]' out/claude.metadata.json rebuilt/claude.metadata.json
```

## OpenTelemetry (F3)

Telemetry is off by default (`Host.Telemetry == nil`). To export traces and metrics, construct an adapter with `github.com/airheartdev/agent-tether/otel` (`otel.New(otel.WithTracerProvider(...), otel.WithMeterProvider(...))`) and assign it to `Host.Telemetry` (start and shutdown wait budgets can be tuned via `otel.WithStartTimeout` and `otel.WithShutdownTimeout`; telemetry start hooks, asynchronous span export and recorder abandonment run on separate bounded worker pools independently of the attempt deadline so blocked hooks, exporters or abandoners cannot hang launch, dispatch, cancellation or teardown, and an attempt-span start timeout suppresses child spans while retaining metrics; recorder abandonment pre-reserves bounded cleanup-pool capacity before starting recorders and late-starting or abandoned spans pre-reserve bounded end-pool cleanup slots independent of closed attempt queues, shedding new recorders or spans if those pools saturate so started recorders and spans are never lost or leaked and tracing recovers once cleanup and exports drain). Attach opaque per-attempt metadata (such as `tenant`, `session` or `request_id`) on the host context with `WithTelemetryMetadata(ctx, meta)` and join an upstream distributed trace with `WithTraceparent(ctx, traceparent)` (or `otel.ContextWithTraceparent`). Metadata and traceparent values stay strictly on the host and are never sent into the sandbox. Each attempt produces a single `agent_tether.attempt` trace (parented under any supplied W3C `traceparent`) with child spans for `agent_tether.startup`, `agent_tether.model_call` and `agent_tether.tool_call`, alongside counters and histograms for attempts, startup latency, model calls, tool calls, limit hits (`turns`, `frame_size`, `attachment_count`, `attachment_size`, `attachment_total_size`, `concurrency`, `oom`, `lease`, `deadline`, `egress`) and refusals (including sanitized preflight config, input, authority, attachment-limit and frame-size rejections). Prompts, model text, content-derived token counts, tool arguments, tool outputs, model-generated call IDs, unverified runner labels, raw exception messages and credentials are never recorded in telemetry.

## Threat model and vendor terms guidance (F5)

See the [threat model](docs/threat-model.md) for the full boundary analysis (box, relay, host, session mode and code mode) and [vendor CLI terms guidance](docs/vendor-terms.md) for licensing and commercial API billing requirements when running vendor CLIs in AgentTether.

## Non-text inputs (B7)

In Go integrations, construct host-owned image or document attachments with `NewAttachment` and attach them to `Input.Attachments` (bounded to `MaxAttachments` = 16 / `ErrAttachmentCount`, `MaxAttachmentBytes` = 16 MiB per attachment / `ErrAttachmentSize`, and `MaxTotalAttachmentBytes` = 32 MiB cumulative / `ErrAttachmentTotalSize`, distinct from wire-frame `ErrSize`). Raw bytes (`Attachment.Data`) are omitted from JSON (`json:"-"`) so sandbox frames carry only SHA-256 hash references within `MaxFrame` while the host `Model` callback receives a private copy of the bytes. In the CLI host (`cmd/agent-tether`), supply each `attachments` entry on stdin with standard base64 `data`, or opt into host file paths (`path`) by passing one or more explicit `-attachment-dir` allowlist directories on local filesystems (disabled by default; `path` entries outside those roots are refused, and network/FUSE mounts that can hang in uninterruptible kernel I/O are unsupported); the CLI host budgets the non-data JSON envelope (`MaxFrame`) separately from base64 expansion so valid 32 MiB aggregate inline attachments are accepted, runs ingestion cancellation-safely under `-timeout`, enforces the count and decoded byte budgets before loading files, validates the digest and delivers `Input.attachments[].data` strictly to `-endpoint` without sending raw bytes into the sandbox.

## Code mode (opt-in)

Code mode adds opt-in sandbox-local tools configured through `Host.CodeMode` and approved by `Policy.LocalTools`. Default attempt mode leaves code mode off.

**Code mode supports ARM (`linux/arm64`) servers only for now.** A code-mode profile bound to any other architecture, a custom one included, is refused with `ErrConfig` and `ErrCodeModeArch` before a box starts, and `make image` refuses to build `claude-code` or `codex-code` for `amd64`. Attempt mode and session mode support both architectures.

- **E1 (Sandbox-local tools):** Policies can list approved scratch tools (`read_scratch`, `write_scratch`, `list_scratch`, `delete_scratch`) and Python execution (`exec_python`). Unlisted local tools are refused, and every use emits a `local_audit` frame delivered to `CodeMode.OnAudit` and `CodeMode.OnEvent`.
- **E2 (Python code runtime):** Code-mode images (`images/claude-code.Dockerfile`, `images/codex-code.Dockerfile`, built with `make image PROFILE=claude-code` or `codex-code`) include Python 3 only (JavaScript is later). Programs run in an exec-capable `/scratch` tmpfs separate from `noexec /tmp`, under per-program child cgroup and timeout limits, with network off.
- **E3 (Host tools from programs):** Running Python programs can call declared host tools one at a time via `tether_tools.call(name, arguments)` over `ProgramToolBridge`. Calls traverse the existing single-outstanding `tool` path with `ToolProvenance` (`model_call_id` + `program_id`) exposed via `ToolProvenanceFromContext`, `OnAudit`, and `OnEvent`.
- **E4 (Program grants):** Configure `CodeMode.Grant` or `CodeMode.GrantFor` to grant a program named host tools, a max call count, a timeout, and optional per-tool JSON Schemas. Default is zero host-tool calls; out-of-grant calls fail with `ErrGrant`, grants close when the program ends, and `model/AttemptStateMachine.tla` verifies `CallAuthorized`, `GrantRequiresModelCall`, and `GrantEndsWithProgram`.
- **E5 (Bounded output):** Configure `CodeMode.Output` (`MaxModelBytes`, `MaxAuditBytes`, `OutputSink`) to cap model-facing program output while streaming full logs via bounded `local_output` frames (`<= MaxFrame`) to `OnAudit` and `OutputSink`.
- **E6 (Program failures as tool errors):** Program non-zero exits (`exit_error`), timeouts (`timeout`), child cgroup OOM kills (`oom`), resource/output limit kills (`limit_killed`), and fatal signals (`signal`) return to the model as structured `ProgramToolError` results (`ToolResult.IsError`, `ToolResult.Structured`, `reply.is_error`, MCP `isError`) rather than failing the attempt.
- **Opt-in pinned policies & container E2E:** Use `Builtin("claude-code", ...)` or `Builtin("codex-code", ...)` for code mode (`claude` and `codex` remain unchanged with no local tools). `exec_python` fails closed under stock Docker CLI and `runsc` because neither provides verified writable cgroup v2 child delegation and Landlock confinement; use the shipped `DelegatedRunc` `Starter` on Linux for `exec_python` (delegating container cgroup v2 control files to UID 1000 while keeping attempt limit files root-owned). `DelegatedRunc` runs under host-kernel `runc`, so code mode needs the explicit `runc` opt-out (`RuntimePolicy.AllowRunc`, `-allow-runc`) and is not available under the gVisor (`runsc`) production default. Production requires gVisor with no `runc` opt-out, so `Host.Run` and every starter refuse code mode with `ErrConfig` and `ErrProgramConfinement` whenever `AGENT_TETHER_PRODUCTION` is set, until its local tools run under `runsc`. Code mode sizes its output chunks and results against the default 256 KiB frame, so it is also refused (`ErrCodeModeFrameLimit`) when `Limits.MaxFrame` is set below `DefaultMaxFrame`. Set `TETHER_RUNTIME`, `TETHER_IMAGE_claude_code`, and `TETHER_IMAGE_codex_code` to run pinned-image code-mode E2E tests in `code_container_test.go`.
- **Code mode runtime & accounting guarantees:** Per-program limits enforce representable, strictly subordinate CPU (`[10, 900]` millicores) and whole-millisecond timeout (`< lease`) bounds; `DelegatedRunc` separates attempt vs. child OOM counters via `memory.events.local`, verifies real `runc run --keep` exit codes, and propagates teardown failures; child cgroups require working `cgroup.kill` and verified emptiness; interpreter exit revokes `ProgramToolBridge` immediately before draining inherited pipes; and `code_container_test.go` covers both `claude-code` and `codex-code` for scratch isolation, Python confinement, OOM recovery, program grants, and callback cancellation races.
- **Output-limit termination, bounded capture, and exact scratch capacity:** Every single-stream or combined-stream output-limit breach in `ProgramExecutor` (including `Run` and nil stream sinks in `RunWithStreams`, which enforce bounded in-memory capture via `ProgramSpec.MaxOutputBytes <= MaxAllowedAuditMemory`) immediately revokes program authority, cancels Python, and terminates the child cgroup; `DelegatedRunc` exports rootfs archives over direct OS pipes with coordinated waits to avoid startup deadlock on early `tar` exit; both starters and `LocalExecSpec`/`ScratchStore` propagate and enforce exact validated scratch byte capacities; and `model/AttemptStateMachine.tla` verifies dispatch-time `CallAuthorized` across reply/fault/stop outcomes and universal `GrantEndsWithProgram` closure across all post-program states.
- **Terminal audit guarantees, minimum error envelope, batched scratch traversal, and lossless raw-byte budgeting:** Every started local execution and every dispatched program host tool emits exactly one terminal audit/event record, whichever way it ends (including teardown, nested refusal/stop, transport errors, and malformed `local_audit` frames); a result that is ready for the box is recorded when the attempt gate decides its delivery, and one abandoned at teardown is recorded as not delivered; `OutputConfig.MaxModelBytes` enforces a minimum of `MinAllowedModelOutput` (256 bytes) so every structured failure kind remains recoverable; `ScratchStore` uses shared bounded batched directory reads without `fs.WalkDir`; `OutputChunkWriter` budgets raw output bytes losslessly (carrying non-UTF-8 chunks as base64) with `OutputChunkWriter.TotalBytes() + DroppedBytes() == ObservedBytes()` while terminal `LocalAuditPayload.TotalBytes` and `LocalToolAudit.TotalBytes` already include `DroppedBytes`; and `LocalExecSpec` omits unused `grant` and `max_model_bytes` fields on the wire.
- **Immediate program-exit revocation, resource-failure precedence, and strict audit/output validation:** Interpreter exit emits `local_exit` immediately before draining pipes so host grants close and queued or in-flight nested tool dispatches cancel at once (modeled and checked in `model/AttemptStateMachine.tla` and `model/run.sh`); verified timeouts and child-cgroup OOM kills take precedence over zero-exit parent processes; short writes, non-EOF pipe errors, drain timeouts, and `Flush()` failures propagate explicitly as incomplete capture (`ProgramOutcome.OutputIncomplete`); and both active and crossing `local_output`/`local_exit`/`local_audit` frames enforce strict sequence, correlation, and reconciled payload validation before committing history.
- **Frozen exit timeout classification, fail-closed OOM counter reads, and scratch drop validation:** `ProgramExecutor` freezes timeout classification at process exit before draining buffered output so slow output sinks do not turn timely exits into timeouts; `ChildCgroup.OOMKilled()` returns `(bool, error)` and fails closed (`ErrCgroupUnavailable`/`ErrSandbox`) on missing, unreadable, malformed, or duplicate `oom_kill` counters instead of treating unreadable evidence as non-OOM; and runner scratch audit finalization validates `streamDropped` against emitted-byte accounting.
- **Supervisor/CLI headroom, recoverable scratch exhaustion, and lossless stream accounting:** Per-program limits reserve supervisor and CLI headroom (`MaxProgramMemoryBytes`, `MaxProgramPIDs`, `MaxProgramCPUMillis`) across both validation and child cgroup writes so child programs cannot starve the runner before E6 recovery; scratch space or inode exhaustion (`ENOSPC`/`EDQUOT`) during `ProgramToolBridge` or script setup maps to recoverable `limit_killed` tool errors (`ErrScratchExhausted`) instead of attempt-fatal sandbox failures; `ScratchStore.ExecuteStream` preserves file size, emitted bytes, and dropped bytes across UTF-8, read, and write failures while `list_scratch` continues bounded counting past the stream budget; and `outputAccumulator` seals audit-memory and model buffers on first UTF-8 truncation to guarantee continuous prefixes.
- **Unconditional terminal OOM validation, observed OOM signals, and inline sink delivery:** `ProgramExecutor` validates child-cgroup OOM evidence before classifying output-limit or timeout outcomes so unreadable or malformed counters always fail closed (`ErrSandbox`); child-cgroup OOM outcomes report `SIGKILL` only when observed on the interpreter itself rather than fabricating signals on descendant OOM kills; and non-empty inline `local_audit` outputs are delivered to `OutputConfig.OutputSink` so output exceeding `MaxAuditMemoryBytes` is never silently dropped.
- **Recoverable oversized program tool bridge requests:** `ProgramToolBridge` and the runner validate the fully encoded `tool` event (with `provenance` and JSON escaping) against `MaxFrame` before committing sequence IDs so oversized program calls return a recoverable bridge error instead of terminating the attempt.
- **Lossless binary stdout/stderr audit delivery and separate raw/rendered accounting:** Non-UTF-8 program output streams in bounded `encoding: "base64"` `local_output` chunks so `OutputSink` (`OutputChunk.Bytes()`) and `LocalToolAudit` (`StdoutBytes()`/`StderrBytes()`/`OutputBytes()`) preserve original bytes losslessly under exact raw-byte budgets (writer `TotalBytes() + DroppedBytes() == ObservedBytes()`; terminal `LocalAuditPayload.TotalBytes` and `LocalToolAudit.TotalBytes` already include `DroppedBytes`). Without `OutputSink`, `OutputConfig` retains the entire accepted `MaxAuditBytes` in memory (`<= MaxAuditMemoryBytes <= MaxAllowedAuditMemory`, default 1 MiB) and requires `OutputSink` for larger budgets. UTF-8 sanitization applies only to model-facing text, where `ReturnedBytes` counts raw output bytes (`<= TotalBytes`) and `RenderedBytes` counts rendered UTF-8 bytes across both plain and `ProgramToolError` outputs.
- **Expanded real-container failure recovery E2E:** `code_container_test.go` and `.github/workflows/verify.yml` (on `linux/arm64`) exercise `DelegatedRunc` same-attempt recovery across both `claude-code` and `codex-code` for OOM, non-zero exit, timeout, fatal signal, and output-limit termination.
- **Host-tool `ToolResult.IsError` propagation:** Both direct host-tool calls and program-originated `tether_tools.call` calls propagate `ToolResult.IsError` as `is_error: true` on wire replies, forwarding `isError: true` through the MCP relay (keeping Claude history verification consistent on subsequent turns), recording `Status: "error"` on program tool audit/events, and raising `RuntimeError` in Python `tether_tools.call` (even for empty error text).
- **Non-blocking program-exit authority revocation:** `ProgramToolBridge.Shutdown()` separates immediate call cancellation and socket closure from recursive directory removal (`ProgramToolBridge.Close()`), allowing `ProgramSpec.OnProcessExit` to revoke bridge authority and emit `local_exit` without waiting on filesystem cleanup.
- **Atomic scratch file writes:** `ScratchStore` `write_scratch` writes to an exclusive same-directory temporary file and atomically renames over the target only after successful `Close()` (cleaning up the temporary file on failure and rejecting non-regular existing targets with `ErrInput`), preventing tmpfs `ENOSPC`/`EDQUOT` or short writes from truncating existing scratch data.
- **Python safe-path isolation:** `ProgramExecutor` invokes Python with `-s -P`, exports `PYTHONNOUSERSITE=1` and `PYTHONSAFEPATH=1` for child Python processes, and validates `PythonLibDir` as a single absolute path distinct from `ScratchDir`, preventing cross-program module shadowing of `tether_tools` or its stdlib dependencies from `/scratch`.
- **Authenticated loopback MCP relay and `SO_PEERCRED` bridge isolation:** The runner isolates the CLI MCP tool relay from confined Python programs over an authenticated loopback IPv4 TCP listener (`127.0.0.1:0` with a 256-bit token in Landlock-protected `/tmp/relay/config`, blocked from Python by `AF_UNIX`-only `SYS_SOCKET`/`SYS_SOCKETPAIR` seccomp with actual socket-connection negative controls and container E2E probes) and restricts `ProgramToolBridge` connections on Linux via `SO_PEERCRED` child-cgroup verification (`ProgramCgroupPeerCheck`).
- **Explicit-token fallback cgroup attachment gate:** On `ENOSYS` fallback from atomic `CLONE_INTO_CGROUP`, `ProgramExecutor` writes an explicit `StartSyncOKByte` authorization byte only after `ChildCgroup.AddPID` verifies attachment, and the `prog` wrapper fails closed on EOF, read errors, invalid sync FDs, or unexpected tokens so premature supervisor loss never executes an unattached program.
- **Strict absent vs. malformed grant schemas:** `ValidateGrant` and runtime grant authorization accept only `nil` or zero-length schemas as unrestricted (requiring JSON object arguments) and reject whitespace-only or `null` schemas fail-closed; `list_scratch` enforces the same boundary on supplied arguments.
- **Strict local-tool argument validation:** Built-in scratch tools (`write_scratch`, `read_scratch`, `delete_scratch`, `list_scratch`) and `exec_python` (`DecodeExecPythonArgs`) validate JSON object shape, required field presence, and non-null string types before execution so missing or `null` arguments never erase existing scratch files, run empty Python invocations, or bypass `list_scratch` directory validation.
- **Viable minimum per-program PID limit:** `ProgramLimits.MaxPIDs` enforces `MinProgramMaxPIDs` (`8`) in both host validation and child cgroup setup while the runner bounds its Go `prog` confinement wrapper to `GOMAXPROCS=1` / `GODEBUG=updatemaxprocs=0` (stripped before `execve` into Python), ensuring atomic `UseCgroupFD` attachment succeeds down to the lowest accepted limit (exercised in-container by `TestCodeModeContainerMinimumProgramMaxPIDs`).
- **Separate execution vs. delivery audit semantics:** `LocalToolAudit` and `CodeEvent` carry `DeliveryRefused` (`delivery_refused`) and `DeliveryError` (`delivery_error`) so already-dispatched program host-tool calls (and completed local executions whose reply cannot be delivered) always record `Approved: true`, `CodeEventProgramToolFinished`/`CodeEventLocalToolFinished`, and the true execution status separately from rejected delivery on grant expiry or invalid/oversized results, reserving `Approved: false` / `CodeEventProgramToolRefused` strictly for unapproved pre-dispatch refusals. A local execution that the attempt ends before its result is completed records why it was ended as its status and error, with the output and exit metadata the box had already reported.
- **Lossless E5 audit and `OutputSink` draining on stop, refusal, and teardown races:** Accepted crossing `local_output` chunks and validated inline `local_audit` payloads (including races with nested stop/fault, write-failure draining, terminal frames, and authority revocation) continue through the active `outputAccumulator` and `OutputSink` and finalize `OnAudit`/`OnEvent` exactly once after draining.
- **Precompiled, non-blocking E4 grant schema validation:** Grant argument schemas precompile regexes, O(len) exact decimal bounds, and normalized `const`/`enum` values once and validate arguments cancellably outside `activeGrant.mu` before atomically rechecking authority and debiting the grant, keeping host CPU bounded and exit revocation unblocked.

## Profile registry

Use `NewRegistry` to start from the embedded `claude`, `codex`, `claude-code` and `codex-code` profiles and extend it with `RegisterFS`, `RegisterDir` or `RegisterPolicy`, or start from a zero-value `Registry` for an empty set. Every registered profile is strictly decoded, checked for a pinned binary SHA-256 digest and given an architecture-bound policy digest for the `start` frame, and `Result.Policy` (including the JSON output of `agent-tether`) retains the verified policy digest once the runner accepts startup. Unknown profile IDs continue to fail with `ErrConfig`.

To run a host-registered third-party profile through the standard runner, bake its policy file into `/etc/agent-tether/profiles/<id>.json` inside the image (for example with `bash images/build.sh <id> --policy-file ... --sources-file ... --dockerfile ...`) and set `"launch"` to `"claude"`, `"codex"`, or `"generic"` when using a custom codec. Pin the binary for each target architecture with `sha256_by_arch` (a plain `sha256` pins arm64 only). In `images/sources.json`, a plain `<id>` entry is the arm64 archive and `<id>@amd64` is the amd64 archive.

### Custom profiles without a fork

`agent-tether` and `agent-tether serve` take `-profiles <dir>`, an absolute directory of host-supplied profiles that are loaded next to the built-in ones: every `<dir>/<id>.json` is a profile policy (`Registry.RegisterDir`) and, when `<dir>/fixtures` exists, every `<dir>/fixtures/<id>-<version>.json` is a versioned fixture (`Registry.RegisterFixtureDir`). Select one with `-profile <id>` for an attempt, or with the request's `profile` on `serve`.

```sh
agent-tether -profiles /etc/acme/profiles -profile acme -image sha256:<image> -endpoint <url> < input.json
agent-tether serve -socket /run/agent-tether.sock -profiles /etc/acme/profiles
```

A host-supplied profile is resolved and run exactly like a built-in one. It needs an immutable `sha256:` image, it defaults to gVisor (`runsc`) and needs the same `runc` opt-out, its policy digest is bound to the target architecture (the Docker daemon's, as for built-in profiles), and the runner inside the image must hold the same policy file under `/etc/agent-tether/profiles/` or it refuses to start. A profile cannot reuse a built-in ID, a directory that fails to load fails the command before anything starts, and `-profiles` cannot be combined with the `insecure-dev` runtime. Session mode in the runner still accepts built-in profiles only.

This covers any CLI that speaks a wire format the module already has a codec for: set the policy's `"codec"` to `"claude"` or `"codex"`. A CLI with a new wire format needs a Go codec, and a flag cannot load Go code, so the adopter builds its own small main: register the codec with `Registry.RegisterCodec`, load the same directory with `Registry.RegisterDir`, resolve the profile with `Registry.Profile` and run it through `Host`. [`examples/custom-profile`](examples/custom-profile) is a complete, tested main that does this for a minimal prompt-and-answer wire format, with its policy file in `examples/custom-profile/profiles/`.

## Codec plug-in seam and fixtures

Each `Policy` names its codec through the optional `codec` field (defaulting to the profile `id`). Built-in CLI fingerprints live in versioned JSON fixtures under `profiles/fixtures/<profile>-<version>.json` instead of Go constants. Hosts can register additional codecs with `Registry.RegisterCodec` (or `CodecRegistry.Register`), load versioned fixtures with `RegisterFixture`, `RegisterFixtureFS` or `RegisterFixtureDir`, and assemble a `Profile` with `Registry.Profile`.

## Model-neutral checking

Pass an empty model label (`""`) to `Builtin` or `Registry.Profile` to construct a model-neutral profile. The host's `Input.Model` passes through to the CLI and codec on each attempt, and model-specific text (such as Claude's model reminder or per-model developer prompts) is verified against `Fixture.Models[model]`. Add or override per-model entries with `Registry.RegisterModelFixture` or `Registry.SetFixture` without changing Go code.

For profiles whose pinned policy sets a fixed CLI model flag (such as built-in `codex` pinning `-m gpt-4.1`), default attempts preserve that pinned policy digest and local wire model; pass `WithNeutralModelLaunch()` (via `BuiltinWithOptions` or `Registry.ProfileWithOptions`, or `--model-neutral` on `agent-tether record`) to explicitly opt into neutral model launch.

## Extended thinking (opt-in)

Extended thinking is off by default. Opt a profile in with `WithThinking()` (via `BuiltinWithOptions` or `Registry.ProfileWithOptions`) or `Policy.AllowThinking`, and set `Input.Thinking = &ThinkingConfig{Enabled: true, BudgetTokens: ...}` per attempt. The budget is a ceiling: Claude is launched with adaptive thinking off, because an adaptive request names no budget, so a model that offers only adaptive thinking is refused. Model answers may carry `ThinkingBlock` values (including redacted payloads and provider signatures); the codec verifies every replayed block and signature verbatim. Use `conformance.ProfileThinking` to qualify a thinking-enabled profile.

Third-party codecs must implement `ActiveThinkingCodec` (`WithActiveThinkingRequired() (Codec, error)`) to qualify with `RequireActiveThinking` and `conformance.ProfileThinking`; codecs without that capability fail closed with `ErrConfig`.

## Recording fixtures for CLI upgrades

Run `agent-tether record --profile <id> --image "$IMAGE"` to exercise a pinned CLI image against a scripted in-process host inside the networkless gVisor (`runsc`) sandbox (pass `--runtime runc --allow-runc` to opt out on development hosts), extract deterministic request fingerprints, self-verify every captured turn against the real codec, and write a reviewable fixture JSON file (`profiles/fixtures/<profile>-<version>.json`). Recording makes no network calls outside the sandbox.

When merging multiple models or launch modes into one fixture, pass `--save-session <path>` to retain a recording's captured session and repeatable `--verify-session <path>` flags on subsequent merges so `agent-tether record` reverifies prior capture sessions alongside the new captures before replacing the fixture. `--save-session` requires a file `--out` destination and cannot be combined with `--out -` so a failed session commit can never leave partial fixture output on stdout.

## CLI upgrade pipeline

See [docs/cli-upgrade.md](docs/cli-upgrade.md) for the end-to-end upgrade workflow. `images/sources.json` holds the pinned archive URLs and SHA-512 checksums read by `images/build.sh`. Run `scripts/upgrade-cli.sh` locally or trigger `.github/workflows/cli-upgrade.yml` to update digests, rebuild and check the image, record the new fixture, run conformance and open a reviewable pull request. Both `cmd/upgrade-cli` and `agent-tether record` assume one developer or one CI job runs in its own git checkout (concurrent local edits to the same files are out of scope), write files directly in place, and rely on `git restore`/`git clean` of owned paths for rollback on failure.

