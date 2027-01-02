# AgentTether roadmap

> **Status:** draft, shaping. Baseline: v0.1.0-rc.4. This roadmap orders the feature requests received for AgentTether and records the owner's rulings on them. It names no adopter, and every feature stays generic. Order is priority, not a schedule.

## What changes in direction

AgentTether today runs one short attempt: the host rebuilds every request, one request is outstanding at a time, and a question stop ends the attempt. The next stage adds an opt-in **session mode** in which the agent CLI runs for as long as its host needs it, manages its own context and uses its own native features, while the host keeps the credential, the limits, the tool dispatch and the record of every call.

The current attempt mode stays the default and keeps working unchanged.

**Restrictions are defaults, not requirements.** AgentTether starts locked down, and the host can open it up: network, files and web tools are all the host's choice. A closed network is never required.

## Guarantees in session mode

Session mode is opt-in. In attempt mode every guarantee holds as it does at v0.1.0-rc.3, unless the host turns on something from group 6.

| ID | Attempt mode (default) | Session mode |
|---|---|---|
| G1 | The host makes all provider calls; the box holds a placeholder credential. | Unchanged. |
| G2 | Every request is checked against the host's own conversation. | The agent manages its own context, including compaction. The host checks each request's route, model and limits but not its history. |
| G3 | A tool runs only if it matches the single outstanding model call. | A tool runs only if it matches a call in a model response the host returned. |
| G4 | One request is outstanding at a time. | Several requests may be in flight (the main agent and its subagents), and the host may send messages into the session at any time. |
| G5 | Authority is revocable; a lease lasts at most 5 minutes. | Authority stays revocable; the lease is renewed through the Authority up to an operator-set ceiling (D7). |
| G6 | A question stop ends the attempt. | Questions are host tools and do not end the session. |
| G7–G10 | No network by default (N2), pinned images, exit and OOM evidence, bounded resources. | The same; limits become configurable under hard ceilings (D2). |

## Priority order

### 1. Session mode (new)

- **S1 Long-lived session.** The box runs for as long as the host keeps it, with lease renewal (D7), and accepts host messages while it runs.
- **S2 Reattach.** A replacement host process reattaches to a running box after a restart or deploy. Opt-in: a host may drain instead (for example, one that drains its old workers on deploy).
- **S3 Concurrent requests.** Several model requests may be in flight; the host attributes each to the agent or subagent that sent it.
- **S5 Pause, resume and terminate (owner ruling 2026-12-21; replaces cancel).** Stop is a host-only pause and terminate is clean `shutdown`. `Pause()` stops dispatching while already-dispatched model and tool callbacks run to completion with their replies held and new `infer`/`tool` requests and `SendMessage` messages queue in arrival order; `Resume()` writes held replies, dispatches queued requests and delivers queued messages in order; every reply, request dispatch, message and `OnIdle` notification waits in one arrival-ordered owner outbox behind one pause gate; each request id has one terminal state (`active -> replied | errored`, first terminal event wins); heartbeats, deadlines and runner frames keep being serviced while paused; a pause longer than the configurable maximum (default 30 minutes) ends cleanly with `shutdown`; each profile's CLI request timeout is configured above the maximum pause; and the runner has no `cancel`/`cancelled` frames or interrupt code.
- **S4 Native CLI features.** The CLI's own context management and built-in tools are allowed as an opt-in. Built-in tools that need the network are off by default, and N3 lets the host turn them on.

### 2. Core plumbing

- **Command revoke.** The `agent-tether` command treats SIGTERM as a revoke, with the usual terminal evidence.
- **B1** Prior conversation as input, as a structured seed (messages, tool calls, tool results) whole or cut at any message; seeded tool calls never run again.
- **C1** Service mode with the Python client first, moved up from group 5; no interim stdio mode.

- **D7** Longer bounded jobs through lease renewal (the base for S1).
- **D2** Configurable limits under hard ceilings.
- **B3** Structured tool results, with errors returned to the model.
- **B4** Several tool calls per turn, allowed to run concurrently in session mode.
- **C2** Attempt metadata.
- **C5** Usage accounting, including cache-read and cache-write tokens per call and totals in the terminal frame.
- **C6** Per-call audit hook.
- **A4** Model-neutral checking.
- **D1** linux/amd64, early, with per-architecture policy digests.

### 3. Profiles, features and production runtime

- **A1** Open profile registry.
- **A2** Codecs as a plug-in seam.
- **B5** Thinking blocks.
- **D6** Developer mode on macOS. Native Windows is unsupported for now.
- **F4** Fuzzing, a security review packet and gVisor in production. Owner ruling: production defaults to `runsc` (gVisor) across every entry point (CLI, `Builtin`/`BuiltinForArch`, `Host`, `Docker`, `WarmPool`, and `Isolation` validation); omitted runtimes resolve to `runsc`, and launching under host-kernel `runc` requires an explicit opt-out (`-allow-runc`, `RuntimePolicy.AllowRunc`), decided once by runtime admission.

### 4. Code mode

- **E1–E6**, Python first. JavaScript later.

### 5. Service mode and release

- **C1** Service mode, as HTTP+JSON over a Unix socket: TypeScript client (Python moved to group 2).
- **C7** Stable error codes, built with C1. Go hosts already get typed errors and `NotSent`.
- **F1** Freeze protocol v1, after code mode lands.
- **F3** OpenTelemetry with a content-free guarantee: no prompt, model text, tool data or error text in any span or log; spans join a host `traceparent`.
- **F2, F5** Supply chain, OpenTelemetry, vendor-terms guidance and threat model.

### 6. Files, network and web

Each of these is off until the host turns it on, in attempt mode and session mode alike.

- **N1 Folder access.** The host shares folders it names with the sandbox, read-only unless it allows writing.
- **N2 Network access.** The host chooses no network (the default), a list of allowed sites, or the open web. The list is optional. The choice also covers programs in code mode. The host can log requests either way.
- **N3 Built-in web search and fetch.** The CLI's own web tools, as a separate setting. Tools that run in the sandbox follow the N2 choice. Search that runs on the model provider's servers has its own switch, because the host can turn it on or off but cannot check each search.
- **N4 Code mode in more places.** Code mode also works in sessions and under gVisor.

## Not ruled on yet

A3, A5, B1, B7, D3, D4 and D5. Until ruled on, they can be picked up at any time.

## Owner rulings (security)

- **Code mode relay token.** Approved: a random token per attempt authenticates the loopback relay between the user's program and the runner. It is kept only in memory and in a read-only file for that attempt, and is never stored or rotated.
- **Codec trust boundary.** Stream framing from the vendor API over TLS is trusted, because the model cannot forge it. The codec enforces only that tools are authorized from a turn that completed successfully.

## Rejected

- **A6 Headless profile.** Session mode depends on the CLI's own features.
- **B2 Resume after a question stop.** Questions no longer end a session, and a failed session restarts fresh.
- **B6 Host-managed context.** The agent manages its own context in session mode.

## Deferred

- **D3 Starters beyond the Docker CLI.** Deferred entirely by the owner (Docker Engine API, containerd/nerdctl and Kubernetes).
- **C4 Streaming events.** Not now; revisit after the core plumbing.

## Answers to the open questions

1. The headless profile is not the recommended mode; it is rejected (see above).
2. Service mode uses HTTP+JSON over a Unix socket.
3. The code runtime starts with Python only.
4. Protocol v1 is frozen after code mode lands.
5. Production defaults to gVisor (`runsc`) across every production entry point (`agent-tether`, `Builtin`/`BuiltinForArch`, `Host`, `Docker`, `WarmPool`, and `Isolation` validation); omitted runtimes resolve to `runsc`, and using host-kernel `runc` requires an explicit opt-out.
