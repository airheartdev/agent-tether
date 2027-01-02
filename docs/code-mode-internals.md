# Code mode internals

The exact rules behind code mode. Read this when you change its code or need to explain an edge case; you do not need it to use code mode. Start with [Code mode](code-mode.md).

## Contract

### E1 (Sandbox-local tools)

Policies can list approved scratch tools (`read_scratch`, `write_scratch`, `list_scratch`, `delete_scratch`) and Python execution (`exec_python`). Unlisted local tools are refused, and every use emits a `local_audit` frame delivered to `CodeMode.OnAudit` and `CodeMode.OnEvent`.

### E2 (Python code runtime)

Code-mode images (`images/claude-code.Dockerfile`, `images/codex-code.Dockerfile`, built with `make image PROFILE=claude-code` or `codex-code`) include Python 3 only (JavaScript is later). Programs run in an exec-capable `/scratch` tmpfs separate from `noexec /tmp`, under per-program child cgroup and timeout limits, with network off.

### E3 (Host tools from programs)

Running Python programs can call declared host tools one at a time via `tether_tools.call(name, arguments)` over `ProgramToolBridge`. Calls traverse the existing single-outstanding `tool` path with `ToolProvenance` (`model_call_id` + `program_id`) exposed via `ToolProvenanceFromContext`, `OnAudit`, and `OnEvent`.

### E4 (Program grants)

Configure `CodeMode.Grant` or `CodeMode.GrantFor` to grant a program named host tools, a max call count, a timeout, and optional per-tool JSON Schemas. Default is zero host-tool calls; out-of-grant calls fail with `ErrGrant`, grants close when the program ends, and `model/AttemptStateMachine.tla` verifies `CallAuthorized`, `GrantRequiresModelCall`, and `GrantEndsWithProgram`.

### E5 (Bounded output)

Configure `CodeMode.Output` (`MaxModelBytes`, `MaxAuditBytes`, `OutputSink`) to cap model-facing program output while streaming full logs via bounded `local_output` frames (`<= MaxFrame`) to `OnAudit` and `OutputSink`.

### E6 (Program failures as tool errors)

Program non-zero exits (`exit_error`), timeouts (`timeout`), child cgroup OOM kills (`oom`), resource/output limit kills (`limit_killed`), and fatal signals (`signal`) return to the model as structured `ProgramToolError` results (`ToolResult.IsError`, `ToolResult.Structured`, `reply.is_error`, MCP `isError`) rather than failing the attempt.

### Opt-in pinned policies & container E2E

Use `Builtin("claude-code", ...)` or `Builtin("codex-code", ...)` for code mode (`claude` and `codex` remain unchanged with no local tools).

`exec_python` fails closed under stock Docker CLI and `runsc` because neither provides verified writable cgroup v2 child delegation and Landlock confinement; use the shipped `DelegatedRunc` `Starter` on Linux for `exec_python` (delegating container cgroup v2 control files to UID 1000 while keeping attempt limit files root-owned).

`DelegatedRunc` runs under host-kernel `runc`, so code mode needs the explicit `runc` opt-out (`RuntimePolicy.AllowRunc`, `-allow-runc`) and is not available under the gVisor (`runsc`) production default. Production requires gVisor with no `runc` opt-out, so `Host.Run` and every starter refuse code mode with `ErrConfig` and `ErrProgramConfinement` whenever `AGENT_TETHER_PRODUCTION` is set, until its local tools run under `runsc`.

Code mode sizes its output chunks and results against the default 256 KiB frame, so it is also refused (`ErrCodeModeFrameLimit`) when `Limits.MaxFrame` is set below `DefaultMaxFrame`. Set `TETHER_RUNTIME`, `TETHER_IMAGE_claude_code`, and `TETHER_IMAGE_codex_code` to run pinned-image code-mode E2E tests in `code_container_test.go`.

### Code mode runtime & accounting guarantees

- Per-program limits enforce representable, strictly subordinate CPU (`[10, 900]` millicores) and whole-millisecond timeout (`< lease`) bounds;
- `DelegatedRunc` separates attempt vs. child OOM counters via `memory.events.local`, verifies real `runc run --keep` exit codes, and propagates teardown failures;
- child cgroups require working `cgroup.kill` and verified emptiness;
- interpreter exit revokes `ProgramToolBridge` immediately before draining inherited pipes;
- and `code_container_test.go` covers both `claude-code` and `codex-code` for scratch isolation, Python confinement, OOM recovery, program grants, and callback cancellation races.

### Output-limit termination, bounded capture, and exact scratch capacity

- Every single-stream or combined-stream output-limit breach in `ProgramExecutor` (including `Run` and nil stream sinks in `RunWithStreams`, which enforce bounded in-memory capture via `ProgramSpec.MaxOutputBytes <= MaxAllowedAuditMemory`) immediately revokes program authority, cancels Python, and terminates the child cgroup;
- `DelegatedRunc` exports rootfs archives over direct OS pipes with coordinated waits to avoid startup deadlock on early `tar` exit;
- both starters and `LocalExecSpec`/`ScratchStore` propagate and enforce exact validated scratch byte capacities;
- and `model/AttemptStateMachine.tla` verifies dispatch-time `CallAuthorized` across reply/fault/stop outcomes and universal `GrantEndsWithProgram` closure across all post-program states.

## Implementation details

### Terminal audit guarantees, minimum error envelope, batched scratch traversal, and lossless raw-byte budgeting

- Every started local execution and every dispatched program host tool emits exactly one terminal audit/event record, whichever way it ends (including teardown, nested refusal/stop, transport errors, and malformed `local_audit` frames);
- a result that is ready for the box is recorded when the attempt gate decides its delivery, and one abandoned at teardown is recorded as not delivered;
- `OutputConfig.MaxModelBytes` enforces a minimum of `MinAllowedModelOutput` (256 bytes) so every structured failure kind remains recoverable;
- `ScratchStore` uses shared bounded batched directory reads without `fs.WalkDir`;
- `OutputChunkWriter` budgets raw output bytes losslessly (carrying non-UTF-8 chunks as base64) with `OutputChunkWriter.TotalBytes() + DroppedBytes() == ObservedBytes()` while terminal `LocalAuditPayload.TotalBytes` and `LocalToolAudit.TotalBytes` already include `DroppedBytes`;
- and `LocalExecSpec` omits unused `grant` and `max_model_bytes` fields on the wire.

### Immediate program-exit revocation, resource-failure precedence, and strict audit/output validation

- Interpreter exit emits `local_exit` immediately before draining pipes so host grants close and queued or in-flight nested tool dispatches cancel at once (modeled and checked in `model/AttemptStateMachine.tla` and `model/run.sh`);
- verified timeouts and child-cgroup OOM kills take precedence over zero-exit parent processes;
- short writes, non-EOF pipe errors, drain timeouts, and `Flush()` failures propagate explicitly as incomplete capture (`ProgramOutcome.OutputIncomplete`);
- and both active and crossing `local_output`/`local_exit`/`local_audit` frames enforce strict sequence, correlation, and reconciled payload validation before committing history.

### Frozen exit timeout classification, fail-closed OOM counter reads, and scratch drop validation

- `ProgramExecutor` freezes timeout classification at process exit before draining buffered output so slow output sinks do not turn timely exits into timeouts;
- `ChildCgroup.OOMKilled()` returns `(bool, error)` and fails closed (`ErrCgroupUnavailable`/`ErrSandbox`) on missing, unreadable, malformed, or duplicate `oom_kill` counters instead of treating unreadable evidence as non-OOM;
- and runner scratch audit finalization validates `streamDropped` against emitted-byte accounting.

### Supervisor/CLI headroom, recoverable scratch exhaustion, and lossless stream accounting

- Per-program limits reserve supervisor and CLI headroom (`MaxProgramMemoryBytes`, `MaxProgramPIDs`, `MaxProgramCPUMillis`) across both validation and child cgroup writes so child programs cannot starve the runner before E6 recovery;
- scratch space or inode exhaustion (`ENOSPC`/`EDQUOT`) during `ProgramToolBridge` or script setup maps to recoverable `limit_killed` tool errors (`ErrScratchExhausted`) instead of attempt-fatal sandbox failures;
- `ScratchStore.ExecuteStream` preserves file size, emitted bytes, and dropped bytes across UTF-8, read, and write failures while `list_scratch` continues bounded counting past the stream budget;
- and `outputAccumulator` seals audit-memory and model buffers on first UTF-8 truncation to guarantee continuous prefixes.

### Unconditional terminal OOM validation, observed OOM signals, and inline sink delivery

- `ProgramExecutor` validates child-cgroup OOM evidence before classifying output-limit or timeout outcomes so unreadable or malformed counters always fail closed (`ErrSandbox`);
- child-cgroup OOM outcomes report `SIGKILL` only when observed on the interpreter itself rather than fabricating signals on descendant OOM kills;
- and non-empty inline `local_audit` outputs are delivered to `OutputConfig.OutputSink` so output exceeding `MaxAuditMemoryBytes` is never silently dropped.

### Recoverable oversized program tool bridge requests

`ProgramToolBridge` and the runner validate the fully encoded `tool` event (with `provenance` and JSON escaping) against `MaxFrame` before committing sequence IDs so oversized program calls return a recoverable bridge error instead of terminating the attempt.

### Lossless binary stdout/stderr audit delivery and separate raw/rendered accounting

Non-UTF-8 program output streams in bounded `encoding: "base64"` `local_output` chunks so `OutputSink` (`OutputChunk.Bytes()`) and `LocalToolAudit` (`StdoutBytes()`/`StderrBytes()`/`OutputBytes()`) preserve original bytes losslessly under exact raw-byte budgets (writer `TotalBytes() + DroppedBytes() == ObservedBytes()`; terminal `LocalAuditPayload.TotalBytes` and `LocalToolAudit.TotalBytes` already include `DroppedBytes`). Without `OutputSink`, `OutputConfig` retains the entire accepted `MaxAuditBytes` in memory (`<= MaxAuditMemoryBytes <= MaxAllowedAuditMemory`, default 1 MiB) and requires `OutputSink` for larger budgets.

UTF-8 sanitization applies only to model-facing text, where `ReturnedBytes` counts raw output bytes (`<= TotalBytes`) and `RenderedBytes` counts rendered UTF-8 bytes across both plain and `ProgramToolError` outputs.

### Expanded real-container failure recovery E2E

`code_container_test.go` and `.github/workflows/verify.yml` (on `linux/arm64`) exercise `DelegatedRunc` same-attempt recovery across both `claude-code` and `codex-code` for OOM, non-zero exit, timeout, fatal signal, and output-limit termination.

### Host-tool `ToolResult.IsError` propagation

Both direct host-tool calls and program-originated `tether_tools.call` calls propagate `ToolResult.IsError` as `is_error: true` on wire replies, forwarding `isError: true` through the MCP relay (keeping Claude history verification consistent on subsequent turns), recording `Status: "error"` on program tool audit/events, and raising `RuntimeError` in Python `tether_tools.call` (even for empty error text).

### Non-blocking program-exit authority revocation

`ProgramToolBridge.Shutdown()` separates immediate call cancellation and socket closure from recursive directory removal (`ProgramToolBridge.Close()`), allowing `ProgramSpec.OnProcessExit` to revoke bridge authority and emit `local_exit` without waiting on filesystem cleanup.

### Atomic scratch file writes

`ScratchStore` `write_scratch` writes to an exclusive same-directory temporary file and atomically renames over the target only after successful `Close()` (cleaning up the temporary file on failure and rejecting non-regular existing targets with `ErrInput`), preventing tmpfs `ENOSPC`/`EDQUOT` or short writes from truncating existing scratch data.

### Python safe-path isolation

`ProgramExecutor` invokes Python with `-s -P`, exports `PYTHONNOUSERSITE=1` and `PYTHONSAFEPATH=1` for child Python processes, and validates `PythonLibDir` as a single absolute path distinct from `ScratchDir`, preventing cross-program module shadowing of `tether_tools` or its stdlib dependencies from `/scratch`.

### Authenticated loopback MCP relay and `SO_PEERCRED` bridge isolation

The runner isolates the CLI MCP tool relay from confined Python programs over an authenticated loopback IPv4 TCP listener (`127.0.0.1:0` with a 256-bit token in Landlock-protected `/tmp/relay/config`, blocked from Python by `AF_UNIX`-only `SYS_SOCKET`/`SYS_SOCKETPAIR` seccomp with actual socket-connection negative controls and container E2E probes) and restricts `ProgramToolBridge` connections on Linux via `SO_PEERCRED` child-cgroup verification (`ProgramCgroupPeerCheck`).

### Explicit-token fallback cgroup attachment gate

On `ENOSYS` fallback from atomic `CLONE_INTO_CGROUP`, `ProgramExecutor` writes an explicit `StartSyncOKByte` authorization byte only after `ChildCgroup.AddPID` verifies attachment, and the `prog` wrapper fails closed on EOF, read errors, invalid sync FDs, or unexpected tokens so premature supervisor loss never executes an unattached program.

### Strict absent vs. malformed grant schemas

`ValidateGrant` and runtime grant authorization accept only `nil` or zero-length schemas as unrestricted (requiring JSON object arguments) and reject whitespace-only or `null` schemas fail-closed; `list_scratch` enforces the same boundary on supplied arguments.

### Strict local-tool argument validation

Built-in scratch tools (`write_scratch`, `read_scratch`, `delete_scratch`, `list_scratch`) and `exec_python` (`DecodeExecPythonArgs`) validate JSON object shape, required field presence, and non-null string types before execution so missing or `null` arguments never erase existing scratch files, run empty Python invocations, or bypass `list_scratch` directory validation.

### Viable minimum per-program PID limit

`ProgramLimits.MaxPIDs` enforces `MinProgramMaxPIDs` (`8`) in both host validation and child cgroup setup while the runner bounds its Go `prog` confinement wrapper to `GOMAXPROCS=1` / `GODEBUG=updatemaxprocs=0` (stripped before `execve` into Python), ensuring atomic `UseCgroupFD` attachment succeeds down to the lowest accepted limit (exercised in-container by `TestCodeModeContainerMinimumProgramMaxPIDs`).

### Separate execution vs. delivery audit semantics

`LocalToolAudit` and `CodeEvent` carry `DeliveryRefused` (`delivery_refused`) and `DeliveryError` (`delivery_error`) so already-dispatched program host-tool calls (and completed local executions whose reply cannot be delivered) always record `Approved: true`, `CodeEventProgramToolFinished`/`CodeEventLocalToolFinished`, and the true execution status separately from rejected delivery on grant expiry or invalid/oversized results, reserving `Approved: false` / `CodeEventProgramToolRefused` strictly for unapproved pre-dispatch refusals.

A local execution that the attempt ends before its result is completed records why it was ended as its status and error, with the output and exit metadata the box had already reported.

### Lossless E5 audit and `OutputSink` draining on stop, refusal, and teardown races

Accepted crossing `local_output` chunks and validated inline `local_audit` payloads (including races with nested stop/fault, write-failure draining, terminal frames, and authority revocation) continue through the active `outputAccumulator` and `OutputSink` and finalize `OnAudit`/`OnEvent` exactly once after draining.

### Precompiled, non-blocking E4 grant schema validation

Grant argument schemas precompile regexes, O(len) exact decimal bounds, and normalized `const`/`enum` values once and validate arguments cancellably outside `activeGrant.mu` before atomically rechecking authority and debiting the grant, keeping host CPU bounded and exit revocation unblocked.
