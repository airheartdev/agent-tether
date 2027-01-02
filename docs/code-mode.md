# Code mode

Code mode lets the agent run Python inside the sandbox. It is off by default.

> [!WARNING]
> Code mode is for development on ARM (`linux/arm64`) Linux servers. It needs `runc`, so production mode refuses it.

## Turn it on

Build a code-mode image, `claude-code` or `codex-code`:

```sh
make image PROFILE=claude-code
```

Use the profile of the same name, and choose the tools the agent may use:

```go
host.CodeMode = &tether.CodeMode{
	Runtime:    tether.RuntimePython,
	LocalTools: []string{tether.LocalToolExecPython, tether.LocalToolReadScratch},
	OnAudit:    func(a tether.LocalToolAudit) { log.Printf("%s: %s", a.Tool, a.Status) },
}
```

The profile's policy (`Policy.LocalTools`) must also list each tool. If you leave `LocalTools` empty, every tool in the policy is on. The plain `claude` and `codex` profiles have none.

Code mode works from Go only, not from the command line or the local service. To run Python, allow `runc` with `RuntimePolicy.AllowRunc` and set `profile.Starter = tether.DelegatedRunc{}`.

## Tools inside the sandbox

| Tool | What it does |
|---|---|
| `exec_python` | runs a Python 3 program |
| `read_scratch` | reads a file in `/scratch` |
| `write_scratch` | writes a file in `/scratch` |
| `list_scratch` | lists files in `/scratch` |
| `delete_scratch` | deletes a file in `/scratch` |

These tools do not go through your `Tool` function. Every use, and every refusal, goes to `OnAudit` and `OnEvent` instead.

Python is the only language for now. Each program has its own limits on CPU, memory, processes and time, and its network is off.

## Let a program call your tools

A program can call your host tools, one at a time:

```python
import tether_tools

facts = tether_tools.call("lookup", {"topic": "Example"})
```

By default a program may make no calls. Grant them by name, with a count and a time limit:

```go
host.CodeMode.Grant = &tether.ProgramGrant{
	Tools:    map[string]json.RawMessage{"lookup": nil}, // nil allows any arguments object
	MaxCalls: 5,
	Timeout:  10 * time.Second,
}
```

List each of these tools in `Input.Tools` too. `MaxCalls` can be up to 64. `Timeout` cannot be longer than the program's own time limit, which is always shorter than `Config.Lease`.

To restrict the arguments, give a JSON Schema instead of `nil`. To decide for each program, use `GrantFor`. A call outside the grant fails with `ErrGrant`, and the grant ends when the program does.

These calls do go through your `Tool` function. `ToolProvenanceFromContext` tells you which program made the call.

## Limit the output

Set `CodeMode.Output` to control how much output goes where:

| Field | Controls |
|---|---|
| `MaxModelBytes` | output returned to the model, 10 KiB by default |
| `MaxAuditBytes` | output accepted from one program |
| `OutputSink` | a function that gets the full output as it arrives |

Do not raise `MaxModelBytes` with Codex. Codex cuts a result of about 12,000 bytes, which ends the run.

## When a program fails

A failed program does not fail the run. The model gets an error result and can try again:

| Kind | Cause |
|---|---|
| `exit_error` | The program exited with an error. |
| `timeout` | It ran too long. |
| `oom` | It ran out of memory. |
| `limit_killed` | It passed a resource or output limit. |
| `signal` | It was ended by a fatal signal. |

## When code mode is refused

| Error | Cause |
|---|---|
| `ErrCodeModeArch` | The profile is for an architecture other than `linux/arm64`. |
| `ErrProgramConfinement` | `AGENT_TETHER_PRODUCTION` is set, or the runtime cannot confine each program. |
| `ErrCodeModeFrameLimit` | `Limits.MaxFrame` is below the default, 256 KiB. |

For the exact rules, see [Code mode internals](code-mode-internals.md).
