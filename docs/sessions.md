# Sessions

A session keeps one agent running so your program can send it more messages. Use it when one attempt is not enough.

| | Attempt | Session |
|---|---|---|
| Start it with | `Host.Run` | `SessionHost.Start` |
| Answers | one prompt | many messages |
| Your model function returns | any provider's answer | an Anthropic Messages or OpenAI Responses reply |
| Default | yes | opt in |

## Start a session

```go
host := tether.SessionHost{
	Profile:   profile,
	Authority: authority,
	Model: func(ctx context.Context, r tether.SessionModelRequest) (tether.SessionModelResponse, tether.SessionCallbackError) {
		body, err := forwardToProvider(ctx, r.Route, r.Body)
		return tether.SessionModelResponse{RawBody: body}, tether.SessionCallbackError{Independent: err}
	},
	Tool:   runTool,
	OnIdle: func(e tether.IdleEvent) { idle <- e },
}

session, err := host.Start(ctx, tether.SessionInput{
	Instructions: "Help with this repository.",
	Model:        "claude-sonnet-4-6",
	MaxTokens:    8192,
})
```

Send the request to the provider path in `r.Route`. Claude also asks for token counts this way, and `r.IsTokenCount` marks those requests.

`OnIdle` is optional. To renew leases in a long session, make your `Authority` a `LeaseRenewer` and set `Config.LeaseCeiling`.

## Send a message

```go
_, err = session.SendMessage(ctx, tether.Message{Parts: []string{"Now add a test."}})
```

Wait for `OnIdle` to learn that the turn is over. Its `Status` tells you how:

| Status | Meaning |
|---|---|
| `TurnReady` | The agent started and is waiting for a message. No turn has run. |
| `TurnCompleted` | The turn finished. |
| `TurnFailed` | The turn failed. |
| `TurnInterrupted` | The turn was interrupted. |

Claude and Codex sessions report the same statuses.

## Pause, resume and end

| Call | What it does |
|---|---|
| `Pause()` | Stops sending work to your functions. Calls that are already running finish, and their replies wait. |
| `Resume()` | Sends the waiting replies, requests and messages, in order. Nothing is dropped. |
| `Shutdown(ctx, reason)` | Ends the session now. Running calls are cancelled and waiting messages fail. |
| `Terminate(ctx)` | The same as `Shutdown` with `ShutdownNoLongerNeeded`. |
| `Wait()` | Waits for the session to end by itself and returns its result. |

`Wait` does not wait for your functions. If one is still running when the session ends, its error and usage can be missing from the result. Call `Shutdown(ctx, reason)` after `Wait` to get the complete result: it waits for your functions, or until `ctx` ends.

To let a turn finish, wait for `OnIdle` before you end the session.

The reasons for `Shutdown` are `ShutdownIdle`, `ShutdownCompleted`, `ShutdownNoLongerNeeded`, `ShutdownForceDrain` and `ShutdownCapacity`.

Lease renewals and deadlines keep running during a pause. A pause longer than `Config.MaxPause` (30 minutes by default) ends the session cleanly with `ShutdownIdle`.

You cannot reattach to a session that has ended. Start a new one, [from the earlier conversation](#start-from-an-earlier-conversation) if you need it.

## Limits and subagents

Set limits in `Config.Limits`. The library has a hard ceiling for each:

| Limit | Session default | Ceiling |
|---|---|---|
| Requests at once | 8 | 32 |
| Lifetime | 24 hours | 7 days |
| Model calls | 256 | 10,000 |
| Memory | 1 GiB | 4 GiB |
| `/tmp` size | 64 MiB | 512 MiB |
| Processes | 128 | 512 |
| CPUs | 1 | 4 |
| Frame size | 256 KiB | 16 MiB |

Each `SessionModelRequest` has an `Attribution` that says whether the main agent or a subagent made it. A host tool runs only when it matches a call that your model returned and that has not been used yet.

## Use the CLI's own features

Set `SessionInput.NativeFeatures = true` to turn on the CLI's own context management and its built-in local tools. These run inside the sandbox and do not go through your `Tool` function. In this release, built-in network tools and the provider's server-side tools are off.

## Keep Codex tool results short

> [!WARNING]
> Keep tool results under 10 KiB with Codex. It cuts a result of about 12,000 bytes or more, and your program is not told.

The model sees `…N tokens truncated…` in place of the missing part, and N can be far too low.

## Start from an earlier conversation

Pass the earlier messages as `Seed`, in an attempt or a session:

```go
input.Seed = []tether.SeedMessage{
	{Role: "user", Text: "What is in the report?"},
	{Role: "assistant", ToolCalls: []tether.SeedToolCall{
		{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"topic":"report"}`)},
	}},
	{Role: "tool", ToolResults: []tether.SeedToolResult{{CallID: "call_1", Text: "Q3 figures."}}},
	{Role: "assistant", Text: "It holds the Q3 figures."},
}
```

To fork a conversation, cut the list after any complete message. Tool calls in a seed never run again, and no conversation files are written into the sandbox. A seed that is malformed or cut short fails before launch with `ErrSeed`.

A tool result can carry `Text` or structured JSON in `Content`, and `IsError`. `RenderSeed` turns the seed into HTML-escaped canonical JSON inside `<prior_conversation format="agent-tether-seed-v1">`, which keeps every role, message, argument and result separate.

For the order of events and other edge cases, see [Session internals](session-internals.md).
