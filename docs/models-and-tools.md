# Models and tools

Your program answers each model call and runs each tool. This page covers both, and what you can attach to a run.

## Answer a model call

The command reads a single JSON input, POSTs the host's conversation to a trusted model endpoint and writes the result to stdout. Keep authentication at the endpoint. Use HTTPS or a numeric loopback HTTP address. A redirect ends the attempt.

The endpoint receives `Input` and `History`. Return an answer such as `{"Text":"Example summary."}` or `{"Call":{"id":"call_1","name":"lookup","arguments":{"topic":"Example"}}}`. A tool executable receives that call on stdin and returns a JSON object such as `{"Text":"Example facts.","Stop":false}`. The executable runs on the host with the operator's permissions. It must authorize the requested tool, validate arguments and enforce spending limits before doing work. Never construct a shell command from model output.

## Embed in Go

For a Go integration, construct a profile with `Builtin`, supply your `Authority`, `Model` and `Tool` to `Host`, and call `Run` with a deadline. The [container test](../container_test.go) demonstrates the complete exchange. The [domain test](../domain_test.go) demonstrates a custom codec and starter on an in-memory transport. These test doubles do not provide isolation.

## Images and documents

In Go integrations, construct host-owned image or document attachments with `NewAttachment` and attach them to `Input.Attachments` (bounded to `MaxAttachments` = 16 / `ErrAttachmentCount`, `MaxAttachmentBytes` = 16 MiB per attachment / `ErrAttachmentSize`, and `MaxTotalAttachmentBytes` = 32 MiB cumulative / `ErrAttachmentTotalSize`, distinct from wire-frame `ErrSize`). Raw bytes (`Attachment.Data`) are omitted from JSON (`json:"-"`) so sandbox frames carry only SHA-256 hash references within `MaxFrame` while the host `Model` callback receives a private copy of the bytes. In the CLI host (`cmd/agent-tether`), supply each `attachments` entry on stdin with standard base64 `data`, or opt into host file paths (`path`) by passing one or more explicit `-attachment-dir` allowlist directories on local filesystems (disabled by default; `path` entries outside those roots are refused, and network/FUSE mounts that can hang in uninterruptible kernel I/O are unsupported); the CLI host budgets the non-data JSON envelope (`MaxFrame`) separately from base64 expansion so valid 32 MiB aggregate inline attachments are accepted, runs ingestion cancellation-safely under `-timeout`, enforces the count and decoded byte budgets before loading files, validates the digest and delivers `Input.attachments[].data` strictly to `-endpoint` without sending raw bytes into the sandbox.

## Use any model name

Pass an empty model label (`""`) to `Builtin` or `Registry.Profile` to construct a model-neutral profile. The host's `Input.Model` passes through to the CLI and codec on each attempt, and model-specific text (such as Claude's model reminder or per-model developer prompts) is verified against `Fixture.Models[model]`. Add or override per-model entries with `Registry.RegisterModelFixture` or `Registry.SetFixture` without changing Go code.

For profiles whose pinned policy sets a fixed CLI model flag (such as built-in `codex` pinning `-m gpt-4.1`), default attempts preserve that pinned policy digest and local wire model; pass `WithNeutralModelLaunch()` (via `BuiltinWithOptions` or `Registry.ProfileWithOptions`, or `--model-neutral` on `agent-tether record`) to explicitly opt into neutral model launch.

## Extended thinking

Extended thinking is off by default. Opt a profile in with `WithThinking()` (via `BuiltinWithOptions` or `Registry.ProfileWithOptions`) or `Policy.AllowThinking`, and set `Input.Thinking = &ThinkingConfig{Enabled: true, BudgetTokens: ...}` per attempt. The budget is a ceiling: Claude is launched with adaptive thinking off, because an adaptive request names no budget, so a model that offers only adaptive thinking is refused. Model answers may carry `ThinkingBlock` values (including redacted payloads and provider signatures); the codec verifies every replayed block and signature verbatim. Use `conformance.ProfileThinking` to qualify a thinking-enabled profile.

Third-party codecs must implement `ActiveThinkingCodec` (`WithActiveThinkingRequired() (Codec, error)`) to qualify with `RequireActiveThinking` and `conformance.ProfileThinking`; codecs without that capability fail closed with `ErrConfig`.
