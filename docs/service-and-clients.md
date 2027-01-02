# Python and TypeScript

Run AgentTether as a local service and drive it from Python or TypeScript.

## Start the service

```sh
agent-tether serve -socket /tmp/agent-tether.sock
```

It speaks HTTP and JSON over a Unix socket that only your user can open. It does not start if something already uses that path.

On a Mac, or a host without gVisor, add `-allow-runc` and set `runtime` to `runc` on each run.

## Python

Install the client from your checkout. It has no dependencies:

```sh
pip install ./clients/python
```

> [!WARNING]
> Do not run `pip install agent-tether`. That package belongs to an unrelated project.

```python
from agent_tether import (
    Answer, AttemptInput, Call, Client, Definition, ToolResult,
)

lookup = Definition(
    name="lookup",
    description="Look up a topic.",
    schema={
        "type": "object",
        "properties": {"topic": {"type": "string"}},
        "required": ["topic"],
    },
)

def model(conversation):
    history = conversation.get("History") or []
    if history:
        return Answer(text="Summary: " + history[-1]["Result"]["Text"])
    call = Call(id="call_1", name="lookup", arguments={"topic": "Example"})
    return Answer(call=call)

def tool(call):
    return ToolResult(text=f"Example facts about {call.arguments['topic']}.")

client = Client("/tmp/agent-tether.sock")
result = client.run_attempt(
    profile="claude",
    image=image_id,  # printed by make image
    input=AttemptInput(
        instructions="Summarize the lookup.",
        parts=["Example"],
        model="claude-sonnet-4-6",
        max_tokens=8192,
        max_turns=3,
        tools=[lookup],
    ),
    model_fn=model,
    tool_fn=tool,
)
print(result.text)
```

## TypeScript

Install the client from your checkout. It has no dependencies:

```sh
npm install ./clients/typescript
```

It needs Node 22.18 or later.

> [!WARNING]
> Do not run `npm install agent-tether`. That package belongs to an unrelated project.

```typescript
import { AgentTetherClient } from "@airheartdev/agent-tether";

const client = new AgentTetherClient("/tmp/agent-tether.sock");
const result = await client.runAttempt({
  profile: "claude",
  image: imageId, // printed by make image
  input: {
    instructions: "Summarize the topic.",
    parts: ["Example"],
    model: "claude-sonnet-4-6",
    max_tokens: 8192,
    max_turns: 3,
  },
  model: async (conversation) => ({ text: await askYourProvider(conversation) }),
});
```

## What both clients can do

| | Python | TypeScript |
|---|---|---|
| Run an attempt | `run_attempt`, `start_attempt` | `runAttempt`, `startAttempt` |
| Start a session | `start_session` | `startSession` |
| Send a message | `send_message` | `sendMessage` |
| Pause and resume | `pause`, `resume` | `pause`, `resume` |
| End a session | `terminate` | `terminate` |
| Stop any run now | `revoke` | `revoke` |

Both also take a [seed](sessions.md#start-from-an-earlier-conversation) and report [usage](usage-and-errors.md#token-usage).

## When a run fails

Both clients raise `TetherError` with a [code](usage-and-errors.md#error-codes) and whether anything was sent to the provider (`not_sent` in Python).

If your own function raised the error, it stays in your process. The service gets only an error code. Find the original in `__cause__` or `callback_error` in Python, and in `cause` or `callbackError` in TypeScript.

Requests to the service time out after 30 seconds. Change that with `timeout` in Python or `timeoutMs` in TypeScript.

## Large numbers in tool arguments

Some JSON numbers change when a client reads them, such as an integer outside ±(2^53-1) or a very long decimal. Both clients ask the service to refuse a tool call with such a number. The model is told to send it as a string.

In Python, you can pass `ijson_tool_arguments=False` if your tools need larger integers and never receive decimals with that many digits. The TypeScript client always refuses them.

## Stop a run with SIGTERM

This is for a single run from the command line, not for `agent-tether serve`. Send `SIGTERM` to the `agent-tether` command. It:

1. revokes authority, so no further model call or tool starts
2. removes the container
3. writes the final JSON, with how the run ended, to stdout
4. exits with an error status

This works, and so does `-timeout`, from the moment the command starts, even while it waits for input.

## Test the clients

```sh
python3 -m unittest discover -s clients/python/tests -v
node --test clients/typescript/test/conformance.test.ts clients/typescript/test/transport.test.ts
```

To check types, which needs the TypeScript compiler:

```sh
npm --prefix clients/typescript install && npm --prefix clients/typescript run typecheck
```

To write your own client, read [Service internals](service-internals.md).
