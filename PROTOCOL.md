# AgentTether protocol

The wire contract is under development. There is no compatible release.

## JSON values

**JSON-1.** Frames contain one well-formed UTF-8 JSON value up to 262144 bytes. Object members must be unique after unescaping. Reject unknown or case-mismatched frame members, unpaired UTF-16 surrogates and nesting beyond 128 levels.

**JSON-2.** Compare numeric arguments as exact decimals. Ignore object key order and decimal spelling. Preserve array order, value types and the distinction between absent and null. An invalid value never compares equal. Execute only arguments retained by the host.

## Canonical exchange

**HOST-1.** A model callback receives a private copy of the original instructions, content parts, tool definitions, model and limits, plus completed exchanges in order. The wire codec verifies the CLI request without projecting any CLI data into the model request.

**HOST-2.** A tool call is permitted only when its mapped name and exact arguments match the single outstanding model call. The callback receives the model's original arguments. A tool result can stop the attempt. The last permitted model turn may still dispatch its tool.

**HOST-3.** Callback failures retain independent causes and positive evidence of a prevented send. A teardown interruption does not replace the initiating error.

## Transport and lifecycle

Protocol 1 sends one JSON object per line through a private pair of pipes. Every frame has a `kind`. Only the runner writes stdout. Hosts start with `start` carrying `protocol`, `profile`, `policy` (SHA-256 of the embedded policy), `runtime`, `memory`, `input` and `lease_ms`. The runtime is either `runc` or `runsc`. The memory value is 1073741824 bytes.

| Kind | Direction | Required behavior |
| --- | --- | --- |
| heartbeat, ack | Host sends heartbeat and runner returns ack. | The positive integer id starts at one and increments without gaps. |
| infer | Runner to host | Include the request id, model route, query identifier and raw JSON body. |
| tool | Runner to host | Include the request id, bare tool name and arguments object in body. |
| reply | Host to runner | Echo the pending id and supply a JSON string body containing SSE or tool text. A final model reply adds final set to true. A question stop replaces body with stop set to true. |
| refuse | Host to runner | Echo the pending id with a fixed category. The listener returns HTTP 403. |
| failure | Runner to host | Report a start, sandbox, protocol, concurrency, listener, refused or CLI failure. |
| stopped | Runner to host | Confirm that a question stopped the attempt. |
| exited | Runner to host | Confirm final delivery with the exit reason, evidence and late request count. |
| egress | Runner to host | Report only a positive number of refused DNS queries. |

**FRAME-1.** Only one request may be outstanding. The request sequence starts at one and counts model and tool requests together. A heartbeat never spends a model turn. The host checks authority at launch, dispatch, reply and terminal acceptance. Heartbeats and question commitment use the lease check. Revocation cancels an outstanding callback. Teardown waits for it to finish.

**FRAME-2.** The host commits only a pending stop or final answer confirmed by its matching terminal frame. A failure before that confirmation takes precedence. CLI termination carries either an exit code or signal and a flag stating whether the runner sent the signal. Both OOM counters must be supplied together or omitted together. Only an external SIGKILL and a rising count mean OOM. After final delivery that evidence is diagnostic.

## Profile policy format 1

The runner and host compare protocol 1 and the SHA-256 digest of the exact embedded JSON bytes before launch. The policy contains a profile id, vendor version, binary SHA-256, executable path, argument and environment lists, disabled feature names, model path, query, placeholder credential header and value, tool prefix, discarded built-ins and optional omitted schema keywords. Each profile's codec fixes the admissible wire fields and history. A new profile needs review of both the policy and codec. The runner accepts no caller-supplied environment, mounts or flags.

The Claude profile verifies the Sonnet 4.6 model reminder. The Codex profile accepts a single text part. Its local wire model label selects the CLI behavior only. The host always selects the actual model and sends the original schemas. A CLI-side schema projection may omit only the constraints named in the pinned policy at schema nodes.

The tested runc and runsc installations supply non-loopback resolvers, so refused DNS counts are unavailable there. Zero counts do not establish that no lookups were attempted. The container has no external network. The gVisor profile lacks Landlock and guest memory counters. A guest-only kill under that runtime is classified as a CLI exit. Container OOM attribution requires both a daemon memory event and exit status 137 for the same instance.
