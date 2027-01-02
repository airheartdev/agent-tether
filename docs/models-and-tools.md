# Models and tools

Your program answers each model call and runs each tool. Start from the command line, or go straight to [Go](#embed-in-go).

## Answer a model call

Give `agent-tether` a model endpoint and a tool. For each model call, it POSTs the conversation to your endpoint as JSON, with two fields: `Input` and `History`.

To answer with text, return:

```json
{"Text": "Example summary."}
```

To ask for a tool, return a call:

```json
{"Call": {"id": "call_1", "name": "lookup", "arguments": {"topic": "Example"}}}
```

Use HTTPS or a numeric loopback HTTP address, such as `http://127.0.0.1:18080/model`. Keep authentication at the endpoint. A redirect ends the attempt.

[examples/first-attempt/model.py](../examples/first-attempt/model.py) is a complete endpoint in under 40 lines.

## Run a tool

A tool is an executable on your host. It gets the call on stdin:

```json
{"id": "call_1", "name": "lookup", "arguments": {"topic": "Example"}}
```

It writes one JSON object to stdout:

```json
{"Text": "Example facts.", "Stop": false}
```

Set `Stop` to `true` to end the run after this tool.

> [!WARNING]
> The tool runs with your permissions, outside the sandbox. Never build a shell command from model output.

Before it does any work, the tool must:

- check that the call is for a tool you allow
- validate the arguments
- enforce your spending limits

## Embed in Go

In Go, the endpoint and the executable become two functions, `Model` and `Tool`:

```go
rt, err := tether.RuntimePolicy{}.Admit(tether.RuntimeRunsc) // gVisor
if err != nil {
	return err
}
profile, err := tether.BuiltinForDocker(ctx, "claude", rt, "claude-sonnet-4-6", tether.Config{
	Image:     imageID, // printed by make image
	Heartbeat: time.Second,
	Lease:     15 * time.Second,
	Grace:     2 * time.Second,
})
if err != nil {
	return err
}

host := tether.Host{
	Profile:   profile,
	Authority: authority, // can stop the run at any time
	Model: func(ctx context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
		answer, err := askYourProvider(ctx, c)
		return answer, tether.CallbackError{Independent: err}
	},
	Tool: func(ctx context.Context, call tether.Call) (tether.ToolResult, tether.CallbackError) {
		if call.Name != "lookup" {
			return tether.ToolResult{Text: "That tool is not allowed.", IsError: true}, tether.CallbackError{}
		}
		return lookup(ctx, call.Arguments)
	},
}

ctx, cancel := context.WithTimeout(ctx, 2*time.Minute) // Run needs a deadline
defer cancel()
result, err := host.Run(ctx, input)
```

`Authority` has two methods, `Check` and `CheckLease`. Return an error from either to stop the run.

For complete code, read the [container test](../container_test.go). The [domain test](../domain_test.go) shows a custom codec and starter on an in-memory transport. Its test doubles do not provide isolation.

## Images and documents

Attach a file to `Input.Attachments`. Your `Model` function gets the bytes. The sandbox gets only a SHA-256 reference to them.

```go
chart, err := tether.NewAttachment("chart", tether.AttachmentImage, "image/png", "chart.png", data)
if err != nil {
	return err
}
input.Attachments = []tether.Attachment{chart}
```

| Limit | Value | Error |
|---|---|---|
| Attachments in one run | 16 (`MaxAttachments`) | `ErrAttachmentCount` |
| Size of one attachment | 16 MiB (`MaxAttachmentBytes`) | `ErrAttachmentSize` |
| Size of all attachments | 32 MiB (`MaxTotalAttachmentBytes`) | `ErrAttachmentTotalSize` |

These limits are separate from the frame limit, which fails with `ErrSize`.

From the command line, put each file in the input's `attachments` list, in one of two ways:

- **`data`:** the file as standard base64.
- **`path`:** a file on the host. This is off by default. Turn it on by passing `-attachment-dir` with each directory you allow. A path outside those directories is refused.

Use local file systems only. A network or FUSE mount can hang where `-timeout` cannot stop it. The command checks the count and size before it loads files, validates each digest, and sends `Input.attachments[].data` only to your `-endpoint`.

## Use any model name

Pass an empty label (`""`) to `Builtin` or `Registry.Profile` to build a profile that is not tied to one model. `Input.Model` then goes through to the CLI and the codec on each attempt.

Some text in a request depends on the model, such as Claude's model reminder. AgentTether checks it against `Fixture.Models[model]`. Add or replace an entry with `Registry.RegisterModelFixture` or `Registry.SetFixture`, without changing Go code.

Some profiles pin a model flag. The built-in `codex` profile pins `-m gpt-4.1`, and keeps it by default. To pass your own model name instead, use `WithNeutralModelLaunch()` with `BuiltinWithOptions` or `Registry.ProfileWithOptions`. For `agent-tether record`, use `--model-neutral`.

## Extended thinking

Extended thinking is off by default. Turn it on for the profile, then for each attempt:

```go
profile, err := tether.BuiltinWithOptions("claude", rt, "claude-sonnet-4-6", cfg, tether.WithThinking())
if err != nil {
	return err
}
input.Thinking = &tether.ThinkingConfig{Enabled: true, BudgetTokens: 4096}
```

In a policy file, the profile setting is `Policy.AllowThinking`.

The budget is a ceiling. Claude starts with adaptive thinking off, because an adaptive request names no budget. A model that offers only adaptive thinking is refused.

An answer may carry `ThinkingBlock` values, including redacted ones and provider signatures. The codec checks that every block and signature comes back unchanged.

To test a profile with thinking on, use `conformance.ProfileThinking`. A codec of your own must implement `ActiveThinkingCodec` (`WithActiveThinkingRequired() (Codec, error)`) to pass with `RequireActiveThinking`. Without it, the codec fails with `ErrConfig`.
