# AgentTether

**Sandbox Claude Code or Codex. Control every model and tool call.**

Each call comes to your code first. Send it to any provider, log it, change it or refuse it. The agent runs in a container, and your API keys stay outside.

> **Prerelease: v0.1.0-rc.4.** Don't use it in production yet, and don't give it production credentials. Its automated checks run on GitHub's hosted Linux runners (arm64 and amd64, with and without gVisor), and it has not been tested on a production server. See [limits](#limits).

```mermaid
flowchart LR
  subgraph S["Sandbox (a container)"]
    A["Claude Code or Codex<br/>placeholder key only"]
  end
  subgraph Y["Your program"]
    M["Model function"]
    T["Tool function"]
  end
  A -- "model call" --> M
  A -- "tool call" --> T
  M --> P["Any provider"]
  T --> C["Your code"]
```

## Why use it

- **Limit what an agent can reach.** It runs in a locked-down container: none of your files, a read-only file system, and caps on memory, CPU and processes. The container is deleted after each run.
- **Keep API keys away from agents.** An agent that holds your key can leak it. Here it gets a placeholder. Your program keeps the real key and makes the call.
- **Use any provider.** Keep the agent you know and choose the model behind it: Anthropic, OpenAI or one you host. Long [sessions](docs/sessions.md) need replies in Anthropic or OpenAI format.
- **Monitor and control tool calls.** Each tool request waits for your code. Log it, run it, or refuse it and tell the agent why. Tools that run [inside the sandbox](docs/code-mode.md) are off until you turn them on.

## Set up

You need Docker, Go 1.26.12 or later, Bash, curl, OpenSSL, Python 3 and tar, on Linux or macOS. Get the source and build the Claude Code image:

```sh
git clone --branch v0.1.0-rc.4 https://github.com/airheartdev/agent-tether
cd agent-tether
TETHER_IMAGE_claude=$(make image PROFILE=claude)
go install ./cmd/agent-tether
export PATH="$PATH:$(go env GOPATH)/bin"
```

The build downloads Claude Code from its vendor and checks it. No release includes a container image, and you must follow each CLI's [terms](docs/vendor-terms.md).

## Run one attempt

This uses a stand-in model and tool from [examples/first-attempt](examples/first-attempt), so it needs no API key. In another terminal, start the model with `python3 examples/first-attempt/model.py`. Then, in the first terminal:

```sh
agent-tether -profile claude -image "$TETHER_IMAGE_claude" \
  -endpoint http://127.0.0.1:18080/model -tool "$PWD/examples/first-attempt/lookup" <<'JSON'
{"instructions":"Summarize the lookup.","parts":["Example"],"model":"claude-sonnet-4-6","max_tokens":8192,"max_turns":3,"tools":[{"name":"lookup","description":"Look up a topic.","schema":{"type":"object","properties":{"topic":{"type":"string"}},"required":["topic"]}}]}
JSON
```

This needs a Linux host with [gVisor](docs/production-gvisor.md). **On a Mac,** add `-runtime runc -allow-runc` after the image. That sandbox is weaker, so use it for development only.

The agent calls the model, asks for `lookup`, gets the result and answers. The [quickstart](docs/quickstart.md) explains each step and what to do when one fails.

## Add it to your app

Pass in two functions: one sends each model call to your provider, and one runs each tool or refuses it.

### Go

```sh
go get github.com/airheartdev/agent-tether@v0.1.0-rc.4
```

```go
host := tether.Host{
	Profile:   profile,   // which agent, and the image you built
	Authority: authority, // can stop the run at any time
	Model: func(ctx context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
		answer, err := askYourProvider(ctx, c)
		return answer, tether.CallbackError{Independent: err}
	},
	Tool: func(ctx context.Context, call tether.Call) (tether.ToolResult, tether.CallbackError) {
		if call.Name != "lookup" {
			refusal := tether.ToolResult{Text: "That tool is not allowed.", IsError: true}
			return refusal, tether.CallbackError{}
		}
		return lookup(ctx, call.Arguments)
	},
}
result, err := host.Run(ctx, input)
```

[Models and tools](docs/models-and-tools.md#embed-in-go) has the full setup.

### Python

```python
from agent_tether import Client, ToolResult

def run_tool(call):
    if call.name != "lookup":
        return ToolResult(text="That tool is not allowed.", is_error=True)
    return ToolResult(text=lookup(call.arguments))

client = Client("/tmp/agent-tether.sock")
result = client.run_attempt(
    profile="claude",
    image=image_id,  # the image you built
    input=task,
    model_fn=ask_your_provider,
    tool_fn=run_tool,
)
```

### TypeScript

```typescript
import { AgentTetherClient } from "@airheartdev/agent-tether";

const client = new AgentTetherClient("/tmp/agent-tether.sock");
const result = await client.runAttempt({
  profile: "claude",
  image: imageId, // the image you built
  input: task,
  model: askYourProvider,
  tool: async (call) => {
    if (call.name !== "lookup") {
      return { text: "That tool is not allowed.", isError: true };
    }
    return { text: await lookup(call.arguments) };
  },
});
```

Python and TypeScript talk to a [local service](docs/service-and-clients.md) that you start with `agent-tether serve`.

### Any other language

Run the `agent-tether` command. It sends [model calls to a URL and tool calls to a program](docs/models-and-tools.md), so you can write both in any language.

## Limits

- **Security review:** the independent external security review is still pending. It blocks `v1.0.0` until its findings are fixed or published. See the [review packet](SECURITY-REVIEW.md).
- **Network:** the sandbox's network is off in this release. A setting to allow it is planned.
- **gVisor by default:** running without it needs an explicit option, and production needs it.
- **Platforms:** Linux on arm64 and amd64. macOS is for [development](docs/macos.md). Native Windows isn't supported. [Code mode](docs/code-mode.md) needs Linux on arm64 and runs only without gVisor, so not in production.
- **Long Codex tool results:** in a session, Codex shortens a tool result of about 12,000 bytes or more and doesn't tell your program. Keep results under 10 KiB.

## Documentation

- **Start:** [Quickstart](docs/quickstart.md), [How it works](docs/how-it-works.md), [macOS](docs/macos.md)
- **Build:** [Models and tools](docs/models-and-tools.md), [Sessions](docs/sessions.md), [Code mode](docs/code-mode.md), [Python and TypeScript](docs/service-and-clients.md), [Usage and errors](docs/usage-and-errors.md), [Custom profiles](docs/custom-profiles.md)
- **Run:** [Production with gVisor](docs/production-gvisor.md), [Telemetry](docs/telemetry.md), [Images and releases](docs/images-and-releases.md), [Vendor terms](docs/vendor-terms.md)
- **Security:** [Policy](SECURITY.md), [Threat model](docs/threat-model.md), [Review packet](SECURITY-REVIEW.md)
- **Reference:** [Protocol](PROTOCOL.md), [Session internals](docs/session-internals.md), [Code mode internals](docs/code-mode-internals.md), [Service internals](docs/service-internals.md), [gVisor internals](docs/gvisor-internals.md)
- **Contribute:** [Testing](docs/testing.md), [CLI upgrades](docs/cli-upgrade.md), [Releases](docs/release.md), [Roadmap](ROADMAP.md), [Changelog](CHANGELOG.md)

Found a vulnerability? Read the [security policy](SECURITY.md) first. Licensed under [Apache-2.0](LICENSE).
