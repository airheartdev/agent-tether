# Outside security review packet

> **Status:** prepared for a human reviewer. No outside review has taken place, and none is scheduled. Nothing in this file is a review finding.

This packet covers AgentTether in attempt mode, the default. Session mode changes G2–G6 (see `ROADMAP.md`) and needs its own pass.

## Pre-1.0 release gate

> **Release gate status: BLOCKED (open).** An independent external security review has **not yet been completed**, so the `F4` outside-review acceptance criterion is **not yet satisfied**. Do **not** tag `v1.0.0` until an independent reviewer completes the audit and every finding is fixed or published below.

An independent outside security review is required before tagging `v1.0.0`:

- **Critical / High findings:** must be fixed, covered by regression tests (and TLA+ invariants where state-machine behavior is affected), and re-verified before `v1.0.0`.
- **Medium findings:** must be fixed or explicitly accepted with documented mitigation and owner sign-off.
- **Publication:** sanitized findings and remediation commits are published in this document (Findings, below) before or alongside the `v1.0.0` release.

### Pre-1.0 gate checklist

- [ ] Independent external security reviewer engaged and audit scope frozen.
- [ ] External review report delivered and logged under Findings.
- [ ] All Critical and High findings fixed, regression-tested and re-verified.
- [ ] All Medium findings fixed or explicitly accepted with owner sign-off.
- [ ] Sanitized findings and remediation references published under Findings.


## What to review

AgentTether runs a vendor agent CLI in a locked-down container (the box) and keeps everything that matters on the host: the provider credential, the model calls, the tool calls and the limits. The reviewer should try to break that split. The questions are:

1. Can anything inside the box reach the network, the provider credential, the host or another box?
2. Can the box make the host run a tool or a model call the host did not authorize?
3. Can a malformed frame crash the host, exhaust its memory, or be read two different ways?
4. Can the box forge exit, out-of-memory or egress evidence the host relies on?

## Trust boundaries

| # | Boundary | Trusted side | Untrusted side | Where it is enforced |
|---|---|---|---|---|
| B1 | Box stdout to host frame reader | host | runner frames (the CLI cannot write them, but the box as a whole is untrusted) | `supervisor.go:1143` (`readWorkerWithClock`), `frames.go:222` (`validEnvelope`), `json.go:72` (`StrictDecode`) |
| B2 | CLI model request to host codec | host (and the active `Codec` plug-in, `conversation.go:119`) | the CLI request body inside an `infer` frame | `conversation.go:424`, `codec.go:460` (`Verify`); custom `Profile.Codec` implementations are trusted host adapters for request verification and cannot supply provider input (`conversation.go:433`) |
| B3 | Tool frame to host tool callback | host | the tool name and arguments in a `tool` frame | `conversation.go:505` (`invoke`) |
| B4 | Container to host kernel | host kernel, Docker daemon | every process in the box | `starter.go:141` (`cliRunArgs`), `docker.go:24` (embedded seccomp profile), `runtime_admission.go` (`RuntimePolicy.Admit`), `runtime_check.go:70` (runsc daemon check), `cmd/agent-tether-runner/check_linux.go:37` (in-box preflight), `cmd/agent-tether-runner/confinement_linux.go:14` (Landlock and inner seccomp on the CLI) |
| B5 | CLI to runner, inside the box | runner | the CLI, its shell and subagents | `cmd/agent-tether-runner/listener_linux.go` (loopback listener, placeholder credential check) |
| B6 | Provider stream to host | host | none: vendor stream framing over TLS is trusted; the host only checks that a tool comes from a completed model turn | adopter's `Model` callback; `conversation.go:433` onward checks the answer |
| B7 | Docker daemon output to host | host and daemon | none: `docker events`, `inspect` and `info` come from the host's own daemon | `supervisor.go:1247` (`confirmedOOM`), `supervisor.go:1270` (`termination`), `runtime_check.go:54` (`dockerRuntimes`) |
| B8 | Plug-in `Codec` seam (`Profile.Codec`) | host (adopter-supplied `Codec` is trusted host code) | none: custom codecs are trusted to verify CLI requests (`Verify`) and encode replies (`Encode`), but cannot supply or mutate provider input | `conversation.go:119` (`Codec`), `conversation.go:424` (cloned `Conversation` into `Verify`), `conversation.go:433` (independent host clone into `Model`), `conversation.go:476` (cloned `Answer` into `Encode`, validated by `MaxFrame` and `StrictDecode`) |

Host-to-runner frames (`start`, `reply`, `refuse`, `heartbeat`) come from the trusted host. The runner still decodes them strictly (`frames.go:63` `DecodeStart`, `frames.go:393` `DecodeResponse`).

## Threat model

- **Adversary.** Everything inside the box: the vendor CLI, model-written shell commands, background tasks and subagents. Assume a prompt-injected model drives the CLI with full control of its own process. The runner binary is AgentTether's own code and is trusted for frame order (a premature but well-formed terminal frame cannot be told apart from a correct one); its frames are still validated as untrusted input.
- **Goals the adversary may have.** Exfiltrate the credential or data; run a tool or model call the host did not authorize; escape the container or attack the host kernel; exhaust host CPU, memory or disk; forge evidence so a failure looks clean.
- **Out of scope.** A compromised host, Docker daemon or image build; a malicious adopter `Model`, `Tool`, or custom `Codec` implementation (custom codecs are trusted host adapters for G2 request verification, though they still cannot supply provider input; see `conversation.go:119`); the vendor API itself.

## Guarantees and where each is enforced (attempt mode)

| ID | Guarantee | Enforced at |
|---|---|---|
| G1 | The host makes every provider call; the box holds only a placeholder credential. | `conversation.go:119`, `conversation.go:394` (`infer` never builds a provider request from runner data or `Codec` output; `Codec.Verify` receives a clone at `conversation.go:424` and `Model` receives an independent host-owned clone at `conversation.go:433`, so custom codecs cannot supply provider input); `inspect` in `cmd/agent-tether-runner` (only the placeholder header is accepted) |
| G2 | Every model request is checked against the host's own conversation (enforced directly for built-in `claude`/`codex` codecs; for custom `Profile.Codec` plug-ins, conditional on the trusted codec's `Verify` implementation). | `conversation.go:119`, `conversation.go:424`; built-in verifiers at `codec.go:460`, `codec.go:933` (Claude), `codec.go:1068` (Codex). A custom `Codec` is trusted to enforce G2 in `Verify`, but cannot supply provider input (`TestCustomCodecTrustBoundary`, `domain_test.go`) |
| G3 | A tool runs only if it matches the single outstanding model call. | `conversation.go:505` (name and exact-value arguments); the callback gets the model's original arguments |
| G4 | One request is outstanding at a time. | `conversation.go:403`; frame budget at `host.go:659` |
| G5 | Authority is revocable and a lease lasts at most 5 minutes. | `starter.go:14` (`maxLeaseDuration`); `supervisor.go:657`, `supervisor.go:659` (`Check`, `CheckLease`); `supervisor.go:1045` (the lease owner) |
| G6 | A question stop ends the attempt. | `conversation.go:558` (`l.stopped`), then `conversation.go:403` refuses further requests |
| G7 | No network and fixed confinement. | `starter.go:16` (`--network=none`), `starter.go:141` (full flag list); `docker.go:24` (seccomp profile written per launch and re-checked by hash); `runtime_admission.go` (`RuntimePolicy.Admit` defaults omitted runtimes to `runsc` and refuses `runc` without explicit opt-out across `cmd/agent-tether`, `codec.go`, `host.go`, `starter.go`, `docker.go`, and `warm_pool.go`); `runtime_check.go:70` (runsc must have `--oci-seccomp` before any container exists); `cmd/agent-tether-runner/check_linux.go:118` (outer seccomp sentinel in the box) |
| G8 | Pinned images and binaries. | `supervisor.go:55` (`sha256:` image IDs only); `starter.go:148` (`--pull=never`); `Docker.Start` in `docker.go` (`docker inspect` must report the pinned image and runtime); `cmd/agent-tether-runner/cli_linux.go:23` (CLI binary SHA-256); `cmd/agent-tether-runner/run_linux.go` (policy digest) |
| G9 | Exit and out-of-memory evidence. | `frames.go:117` (`ExitEvidence.Reason`); `supervisor.go:1247`, `supervisor.go:1270` (daemon `oom` and `die` events for the unique name) |
| G10 | Bounded resources. | `limits.go:12`–`limits.go:14` and `starter.go:141` (memory, swap, CPU, PIDs, 64 MiB `noexec` `/tmp`); `supervisor.go:48` (`MaxTurns`), `supervisor.go:53` (`MaxFrame`); `json.go:255` (128-level nesting) |

**G9 evidence boundaries:**
- **Confirmed CLI exits:** `exited` (post-final) and `failure` (`cli_exit` or `oom`) always carry a validated `ExitEvidence` record (`code` or `signal`, `sent`, and paired `before`/`after` counters when readable). Only an external `SIGKILL` (`sent: false`) with rising `after > before` classifies as runner `oom`.
- **Question stops:** `stopped` ends cleanly with `Result.Stopped == true` and `Result.Evidence == nil`; no exit or OOM evidence is emitted.
- **Infrastructure, pre-start, authority and protocol failures:** `ErrConfig`, `ErrInput`, `ErrSandbox`, `ErrStart`, `ErrLease`, `DeadlineExceeded`, refusal/listener/concurrency/protocol failures and abrupt `ErrTransport` exits do not produce runner `ExitEvidence`. On `ErrTransport` (while the parent context is not cancelled), the host queries `Instance.OOMKilled` (`docker events`) and joins `ErrOOM` only when both an `oom` event and `die` exit code `137` match the container.
- **Unavailable counters:** gVisor (`runsc`) has no guest `/sys/fs/cgroup/memory.events`, so `before`/`after` are omitted and guest-only kills are reported as `cli_exit`. On `runc`, missing cgroup v2 `memory.events` at startup fails closed (`ErrSandbox`), and an unreadable post-exit counter omits both `before` and `after`. Missing or expired Docker daemon event history leaves an abrupt `ErrTransport` kill unattributed.

`insecure-dev` drops G7, G9 OOM attribution and G10 by design (`SECURITY.md`). It is refused when `AGENT_TETHER_PRODUCTION=1`.

## gVisor in production

Production defaults to `runsc` (`DefaultProductionRuntime`) across every entry point (`agent-tether`, `Builtin`/`BuiltinForArch`, `Host`, `Docker`, `WarmPool`, and `Isolation` validation). The rule is decided in one module, `runtime_admission.go`: `RuntimePolicy.Admit` turns a runtime name into an `AdmittedRuntime`, the type `Profile.Runtime`, `Isolation.Runtime` and `WarmPoolConfig.Runtime` hold, whose zero value is `runsc`.

Launching under host-kernel `runc` requires the explicit opt-out `RuntimePolicy.AllowRunc` (`-allow-runc`, `service.Options.AllowRunc`); otherwise admission fails closed with `ErrConfig` and `ErrRuntimePinned` before any profile is built. `Docker{}` launches `runsc` only, `Builtin` pins `Docker{RequireRuntime: ...}` to the admitted runtime, and a pinned starter refuses any other runtime.

Host setup is in `docs/production-gvisor.md`. Only `--runtime` differs between the runc and runsc launches; `TestDockerRunscKeepsEveryIsolationFlag` (`gvisor_test.go`) compares the two argument lists, `TestDockerRefusesRunscWithoutOCISeccomp` covers each daemon refusal with a fake Docker CLI, and `TestProductionRuntimeDefaultsAndRuncOptOut` (`gvisor_test.go`) plus `TestCLIDefaultsToRunscAndRequiresRuncOptOut` (`cmd/agent-tether/main_test.go`) cover both default `runsc` resolution and explicit `runc` opt-out paths.

Under gVisor there is no Landlock and no guest memory counter, so a guest-only kill is reported as `cli_exit` (`PROTOCOL.md`).

## Fuzz targets

Host and dev-mode targets live in `fuzz_test.go` (with static seed corpora in `testdata/fuzz/<Target>/`), and Linux in-box runner targets live in `cmd/agent-tether-runner/fuzz_linux_test.go`. Run one with `go test -run '^$' -fuzz '^<Target>$' -fuzztime 60s .` (or `./cmd/agent-tether-runner` on Linux), or run bounded native fuzzing across every buildable target with `FUZZ_TIME=10s bash scripts/fuzz.sh`.

The `fuzz` job in `.github/workflows/verify.yml` runs `bash scripts/fuzz.sh` natively on Linux (`ubuntu-24.04`) for every target (`10s` per target on `push`/`pull_request`, `60s` per target on the nightly `schedule` and `workflow_dispatch`). Every target also checks that allocation stays within a linear bound of the input size.

| Target | Boundary | Invariants checked | Local run |
|---|---|---|---|
| `FuzzStrictDecode` | B1, B2 | size and UTF-8 rejection; accepted values are valid, unique-member, at most 128 deep, and re-encode to an equivalent value; `Event` decoding never admits an unknown member | 71 s, 679,753 execs |
| `FuzzEquivalent` | B2, B3 | symmetric; only valid values compare equal; number equality matches exact rational equality; canonical numbers are idempotent and never expand an exponent | 71 s, 372,923 execs |
| `FuzzFrameParsing` | B1, B7 | runner frames: closed kinds and reasons, size bounds, evidence agrees with reason, reject or round-trip; host frames and `start` round-trip; Docker termination parsing matches the first `die` line | 71 s, 1,274,658 execs |
| `FuzzReadWorker` | B1 | the reader never invents, reorders or skips frames, never delivers past an invalid line, respects its frame budget, ends cleanly only on a terminal frame, and never counts more egress than was reported | 71 s, 733,583 execs |
| `FuzzToolAuthorization` | B3 | a tool runs exactly when name and exact-value arguments match the outstanding call, receives the model's original arguments, and runs at most once | 71 s, 765,988 execs |
| `FuzzWireCodecClaude` | B2 | wrong route or query is `ErrAuxiliary`; every rejection is in the closed error set; an accepted body carries the host's exact past tool arguments and stays accepted when re-encoded | 71 s, 246,630 execs |
| `FuzzWireCodecCodex` | B2 | as for Claude, for the Codex Responses request | 71 s, 236,524 execs |
| `FuzzRuntimeReport` | B4, B7 | runsc is admitted only with `--oci-seccomp` enabled; a later disabling flag always wins; refusals are `ErrSandbox` with a named cause | 71 s, 1,450,735 execs |
| `FuzzDevInspectHTTP` | B5, G1 | dev-mode HTTP listener enforces method, host, exact escaped path, query, upgrade, single placeholder credential, content-encoding, size, and JSON body checks; rejections map to closed listener categories with an empty event; accepted requests forward exact body bytes and enforce 403/200 response framing | 6 s, 227,440 execs |
| `FuzzDevHandleTool` | B5, G3 | dev-mode MCP socket handler drops invalid/notification/oversized frames silently without forwarding; serves `initialize`/`tools/list`/unknown methods locally; forwards only `tools/call` with validated object arguments or `"body"` fault; enforces `MaxFrame` on responses | 6 s, 46,557 execs |
| `FuzzRunDevRelay` | B5, G3 | shared MCP stdio relay (`runBoxToolRelay`, behind the runner's `RunBoxToolRelay` and the dev `RunDevRelay`) rejects malformed or `> MaxFrame` lines without dialing, drops notifications without dialing, forwards requests verbatim, rejects malformed/oversized backend replies with `ErrFrame`, and fails closed when composed with `ServeBoxToolRPC` | 6 s, 34,219 execs |
| `FuzzListenerInspect` (`cmd/agent-tether-runner`) | B5, G1 | Linux in-box loopback HTTP listener (`listener_linux.go`) enforces the same method, host, path, query, upgrade, credential, encoding, size, JSON body, closed-fault, and handler response invariants | cross-compiled on macOS (`linux/arm64`, `linux/amd64`); executed natively on Linux |
| `FuzzRelayHandleTool` (`cmd/agent-tether-runner`) | B5, G3 | in-box MCP relay handler (`relay.go`) enforces the same strict JSON-RPC 2.0 drop/local/forward/response-size invariants | cross-compiled on macOS (`linux/arm64`, `linux/amd64`); executed natively on Linux |

The local runs on 2026-12-21 (macOS arm64, Go 1.26.5) found no crashers or invariant failures, so there are no regression seeds beyond the starting corpus.

## Known limits

- **gVisor is verified only on GitHub's hosted runners.** The CI `images` matrix runs real runsc there; a reviewer should confirm `docker info` reports `runtimeArgs` for runsc on the target Docker version. The host check runs just before `docker run`, so a daemon reconfigured in between is caught only by the in-box seccomp sentinel (`cmd/agent-tether-runner/check_linux.go:118`).
- **Bounded CI fuzz budgets.** The `.github/workflows/verify.yml` `fuzz` job runs bounded native fuzzing via `scripts/fuzz.sh` (`10s` per target on `push`/`pull_request`, `60s` per target nightly on `schedule`, across both `.` and `./cmd/agent-tether-runner` on Linux). Longer multi-hour campaigns still require an external fuzzing harness.
- **Linux-only runner fuzzers need Linux to execute.** `FuzzListenerInspect` and `FuzzRelayHandleTool` (`cmd/agent-tether-runner/fuzz_linux_test.go`) cross-compile on macOS (`arm64` and `amd64`) and execute natively on Linux runners (the host also re-verifies everything they forward at B1–B3).
- **Image credential check is narrow.** `images/check.sh` inspects `.Config.Env` and `docker image history` for selected credential variable names only; it does not scan image filesystem contents or arbitrary secrets.
- **Runner frame order is trusted.** A well-formed but premature terminal frame is accepted (see Threat model).
- **Egress counts are always zero.** The runner does not count refused DNS lookups and never sends an `egress` frame (`PROTOCOL.md`), so a zero says nothing about attempts. `--network=none` still blocks delivery.
- **Custom plug-in codecs.** G2 holds unconditionally only for the built-in `claude` and `codex` codecs (`codec.go`). Custom `Profile.Codec` implementations are trusted host adapters (`conversation.go:119`): a permissive or buggy `Verify` implementation can weaken G2, although `exchangeLoop.infer` structurally prevents any codec from supplying or mutating provider input to `Model` (preserving G1).
- **Starters.** G7–G10 hold only for the Docker starter as tested by the conformance suite. Other starters are deferred (D3).

## High-risk audit checklist

1. **Sandbox escape & kernel surface:** review `docker.go` launch flags, `internal/isolation/seccomp.json` syscall/socket allowlists, inner BPF filter in `cmd/agent-tether-runner/confinement_linux.go` (including `tgkill` PID check and the per-architecture audit arch in `arch_linux_{amd64,arm64}.go`), Landlock path rights (`runc`) and gVisor `--oci-seccomp` enforcement (`docs/production-gvisor.md`).
2. **Watchdog & PID 1 guard:** verify that a frozen or malicious runner child cannot defeat lease expiry (`watch` in `cmd/agent-tether-runner/main_linux.go`), signal PID 1, or accumulate unbounded stdin buffers, and that `PR_SET_DUMPABLE=0` blocks cross-process `/proc` reads.
3. **JSON & exact decimal parity:** attempt parser differentials against `StrictDecode`, the strict walk in `json.go`, `parseJSONDecimalToken` and `canonicalNumber` (duplicate escaped keys, huge exponents, malformed UTF-16 surrogates, trailing tokens, deep nesting).
4. **Loopback listener & MCP relay:** check HTTP request smuggling (`Content-Encoding`, `Upgrade`, `Host`, query string, multiple credential headers) in `cmd/agent-tether-runner/listener_linux.go` and the token check and the concurrency and size limits of the loopback TCP relay in `cmd/agent-tether-runner/relay.go`.
5. **Codec verification & non-text inputs:** verify that no CLI-authored text, tool schema change outside `omitted_schema_keywords` (and, with them, an empty `properties` on an object schema and `const` as an `enum` of one), auxiliary route, remote attachment URL, or tampered SHA-256 attachment reference can pass `wireCodec.Verify`.
6. **Callback fencing & telemetry isolation:** verify `AttemptError`/`CallbackError.NotSent` retention on concurrent cancellation (`HOST-3`) and verify `TelemetryMetadata` never enters sandbox frames or leaks prompts/arguments/credentials.
7. **Formal model fidelity:** inspect `model/AttemptStateMachine.tla` against `host.go` and `cmd/agent-tether-runner/run_linux.go` for unmodeled transitions or assumptions.


## Reproducing the formal and container checks

### Formal state-machine verification (TLC: attempt and session models, 122 mutants, 90 reachability witnesses)

```sh
(
  set -eu
  JAVA=$(command -v java)
  TLA_JAR="$HOME/.cache/agent-tether-tla/tla2tools-1.7.4.jar"
  test -n "$JAVA"
  export JAVA TLA_JAR
  bash model/run.sh
)
```

### Isolated container conformance (requires Linux Docker + gVisor `runsc`)

```sh
(
  set -eu
  TETHER_IMAGE_claude=$(make image PROFILE=claude)
  TETHER_IMAGE_codex=$(make image PROFILE=codex)
  test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex"
  export TETHER_IMAGE_claude TETHER_IMAGE_codex
  export TETHER_TEST_IMAGE="$TETHER_IMAGE_claude"
  bash images/check.sh "$TETHER_IMAGE_claude" "$TETHER_IMAGE_codex"
  TETHER_RUNTIME=runsc go test -race -count=1 -timeout 180s ./...
)
```

## Findings

**Current status:** no review has been done and none is scheduled — **pre-1.0 release gate remains BLOCKED** until the independent review completes and all findings are fixed or published here.

| ID | Severity | Component | Summary | Status | Fix / Reference |
| --- | --- | --- | --- | --- | --- |
| *(none recorded yet)* | — | — | No independent security review has been done (`v1.0.0` blocked) | Not scheduled | — |
