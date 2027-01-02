# macOS

Develop on a Mac with Docker Desktop.

> [!WARNING]
> Use a Mac for development only. Docker Desktop has no gVisor, so the sandbox is weaker than on a Linux server.

You have two ways to run:

| | Docker Desktop | `insecure-dev` |
|---|---|---|
| Sandbox | yes, in a Linux container | **none** |
| Use it for | almost everything | debugging a CLI that runs directly on your Mac |

## Docker Desktop

Build the image:

```sh
make image PROFILE=claude
```

Then add `-runtime runc -allow-runc` to each `agent-tether` command. The [quickstart](quickstart.md#run-one-attempt) has the full command for a Mac.

For `agent-tether serve`, add only `-allow-runc`. Then set `runtime="runc"` in Python, or `runtime: "runc"` in TypeScript, on each run.

The agent runs in a Linux container inside the Docker Desktop VM. It gets the same flags, seccomp policy and runner checks as on a Linux host.

### From Go

Admit `runc`, then bind the profile to Docker's architecture:

```go
rt, err := tether.RuntimePolicy{AllowRunc: true}.Admit(tether.RuntimeRunc)
if err != nil {
	return err
}
profile, err := tether.BuiltinForDocker(ctx, "claude", rt, "claude-sonnet-4-6", cfg)
```

Do not use `Builtin` on a Mac. It uses your Go toolchain's architecture, which can differ from the VM's, for example with an amd64 toolchain under Rosetta. With your own registry, use `Registry.DockerProfile`. The `agent-tether` command, `serve` and `record` already do this.

### If it does not start

| Error | Cause |
|---|---|
| `ErrPlatform` | The image and the Docker VM have different architectures. Build the image again without `ARCH`. |
| `ErrSandbox` | The VM's kernel lacks something the runner needs: Landlock ABI 5, a private read-only cgroup v2 hierarchy, or the memory controller. |

Docker only warns before it runs an image under emulation, so AgentTether refuses it before it creates a container. The daemon must be `linux/arm64` or `linux/amd64`.

If the sandbox runs out of memory, Docker Desktop reports it the same way a Linux host does.

### Other Docker apps

Colima, Lima, OrbStack and Rancher Desktop have the same Docker CLI, and `DetectLinuxVM()` finds their sockets. Only Docker Desktop has been tested.

## Developer mode without a container

> [!WARNING]
> `insecure-dev` runs the CLI directly on your Mac, with no sandbox. Production mode refuses it.

```sh
agent-tether -profile claude -runtime insecure-dev -allow-insecure-dev \
  -dev-executable /path/to/cli -image sha256:<cli-digest> \
  -endpoint http://127.0.0.1:18080/model < input.json
```

`<cli-digest>` is the SHA-256 of the CLI file. Get it with `shasum -a 256 /path/to/cli`. If the input declares tools, add `-tool` too.

From Go, you opt in twice: `RuntimePolicy{AllowInsecureDev: true}` and `InsecureDevOptions{ConfirmInsecureDev: true}`. Pass the runtime and the starter from `NewInsecureDevStarter` to `InsecureDevProfile`. `Builtin`, `Docker` and a `RuntimePolicy` without `AllowInsecureDev` always refuse it.

It removes provider credentials from the CLI's environment. You can add only variables on a short list of non-secret ones. It also sets up the tool relay and the provider settings for `claude` and `codex`.

These do not hold in this mode:

- isolation of files, network and system calls
- limits on memory, CPU, processes and `/tmp`. Setting one of these, or a frame limit, fails with `ErrDevLimits`
- out-of-memory reports, which return `ErrOOMEvidenceUnavailable`

## Windows

Running natively on Windows is unsupported for now. AgentTether reaches Docker only through a local Unix socket, which Docker Desktop on Windows does not offer. `Docker.Start`, `DockerArch` and `BuiltinForDocker` fail there with `ErrDockerHostUnsupported`. Some Windows code remains for `insecure-dev` and the service, but CI does not build or test it.
