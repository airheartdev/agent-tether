# AgentTether roadmap

> **Status:** draft, shaping. Baseline: v0.1.0-rc.3. This roadmap orders the feature requests received for AgentTether and records the owner's rulings on them. It names no adopter, and every feature stays generic. Order is priority, not a schedule.

## What changes in direction

AgentTether today runs one short attempt: the host rebuilds every request, one request is outstanding at a time, and a question stop ends the attempt. The next stage adds an opt-in **session mode** in which the agent CLI runs for as long as its host needs it, manages its own context and uses its own native features, while the host keeps the credential, the limits, the tool dispatch and the record of every call.

The current attempt mode stays the default and keeps working unchanged.

## Guarantees in session mode

Session mode is opt-in. In attempt mode every guarantee holds as it does at v0.1.0-rc.3.

| ID | Attempt mode (default) | Session mode |
|---|---|---|
| G1 | The host makes all provider calls; the box holds a placeholder credential. | Unchanged. |
| G2 | Every request is checked against the host's own conversation. | The agent manages its own context, including compaction. The host checks each request's route, model and limits but not its history. |
| G3 | A tool runs only if it matches the single outstanding model call. | A tool runs only if it matches a call in a model response the host returned, and at most once per call ID; a replayed call is refused. |
| G4 | One request is outstanding at a time. | Several requests may be in flight (the main agent and its subagents), and the host may send messages into the session at any time. |
| G5 | Authority is revocable; a lease lasts at most 5 minutes. | Authority stays revocable; the lease is renewed through the Authority up to an operator-set ceiling (D7). |
| G6 | A question stop ends the attempt. | Questions are host tools and do not end the session. |
| G7–G10 | No network, pinned images, exit and OOM evidence, bounded resources. | Unchanged; limits become configurable under hard ceilings (D2). |

## Priority order

### 1. Session mode (new)

- **S1 Long-lived session.** The box runs for as long as the host keeps it, with lease renewal (D7), and accepts host messages while it runs.
- **S2 Reattach.** A replacement host process reattaches to a running box after a restart or deploy.
- **S3 Concurrent requests.** Several model requests may be in flight; the host attributes each to the agent or subagent that sent it.
- **S4 Native CLI features.** The CLI's own context management and built-in tools are allowed as an opt-in. Built-in tools that need the network stay off.
- **S5 Session caps.** Per-session ceilings on spend, model calls and concurrent requests, so one runaway session cannot spend without limit. This is the per-session part of D5.
- **S6 Session model.** A new TLA+ model of the session state machine, covering long-lived sessions, host messages, concurrent requests, reattach and caps, with its configs passing in `model/run.sh`.
- **F5 vendor terms first.** Before S4 ships, document what each vendor CLI's terms allow when it runs as a product's engine with the host's API key. The rest of F5 stays in group 5.

### 2. Core plumbing

- **B1** Prior conversation as input, as an opt-in. It seeds a new session with a saved chat after the box is lost (a crash, or a redeploy that kills the box). In session mode the host does not check history, so B1 only seeds the session.
- **D5** Concurrency limits and quotas per metadata key (C2), for example per customer. The per-session part is S5.
- **C4 text deltas** A minimal stream of the model's text as it is written, so chat products can show it live. The full event stream stays deferred.
- **D7** Longer bounded jobs through lease renewal (the base for S1).
- **D2** Configurable limits under hard ceilings.
- **B3** Structured tool results, with errors returned to the model.
- **B4** Several tool calls per turn, allowed to run concurrently in session mode.
- **C2** Attempt metadata.
- **C5** Usage accounting.
- **C6** Per-call audit hook.
- **A4** Model-neutral checking.
- **D1** linux/amd64.

### 3. Profiles, features and production runtime

- **A1** Open profile registry.
- **A2** Codecs as a plug-in seam.
- **B5** Thinking blocks.
- **D6** Developer mode on macOS and Windows.
- **F4** Fuzzing, outside review and gVisor in production.

### 4. Code mode

- **E1–E6**, Python first. JavaScript later.

### 5. Service mode and release

- **C1** Service mode, as HTTP+JSON over a Unix socket, with Python and TypeScript clients.
- **C7** Stable error codes, built with C1. Go hosts already get typed errors and `NotSent`.
- **F1** Freeze protocol v1, after code mode lands.
- **F2, F3, F5** Supply chain, OpenTelemetry and the threat model. F5's vendor-terms guidance moves ahead of S4 (group 1).

## Not ruled on yet

A3, A5, B7, D3 and D4. Until ruled on, they can be picked up at any time.

## Rejected

- **A6 Headless profile.** Session mode depends on the CLI's own features.
- **B2 Resume after a question stop.** Questions no longer end a session, and a failed session restarts fresh.
- **B6 Host-managed context.** The agent manages its own context in session mode.

## Deferred

- **C4 full event stream.** Tool, model-call, question and exit events beyond text deltas. Not now; revisit after the core plumbing.

## Answers to the open questions

1. The headless profile is not the recommended mode; it is rejected (see above).
2. Service mode uses HTTP+JSON over a Unix socket.
3. The code runtime starts with Python only.
4. Protocol v1 is frozen after code mode lands.
