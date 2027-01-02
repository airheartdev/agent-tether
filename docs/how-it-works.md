# How it works

AgentTether runs an agent's own CLI in a container and puts your program between it and everything else.

## One attempt

1. Your program gives AgentTether an input: instructions, a prompt and the tools the agent may ask for.
2. AgentTether starts a container from the image you built and checks its isolation before the agent runs.
3. The agent makes a model call. Inside the sandbox, a small runner receives it and passes it to your program.
4. AgentTether checks that the call matches the conversation your program holds. Then your `Model` function answers it, with any provider.
5. If the answer asks for a tool, your `Tool` function runs it or refuses it, and the agent gets the result.
6. When the agent finishes, AgentTether removes the container and returns the answer, the token usage and how the run ended.

## What stays with you

- **Your API keys.** The sandbox holds only a placeholder.
- **The decision.** Every model call and every tool you offer the agent goes through your functions.
- **The off switch.** Your `Authority` can stop a run at any time.

## What the sandbox allows

The container runs as an ordinary user with a read-only file system, limited memory and processes, and no added privileges. gVisor is the default. The sandbox's network is off in this release; a setting to allow it is planned.

Two options add tools that run inside the sandbox. These do not go through your `Tool` function, and both are off by default: [code mode](code-mode.md), and native features in [sessions](sessions.md).

## Attempts and sessions

- **An attempt** answers one prompt and ends. This is the default. AgentTether checks each request against your program's own copy of the conversation.
- **A [session](sessions.md)** stays open for more messages. The agent manages its own context, so AgentTether checks each request's route, model and limits but not its history.

## What it does not do

AgentTether doesn't judge whether a tool call is wise. Your `Tool` function must check the arguments and decide. It also can't stop an agent from putting sensitive text into the arguments of a tool you allow. The [threat model](threat-model.md) covers this in full, and the [protocol](../PROTOCOL.md) describes each message.
