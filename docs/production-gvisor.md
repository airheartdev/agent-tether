# Production with gVisor

gVisor (`runsc`) is the default runtime and the only one allowed in production. It gives the agent its own kernel in user space, so the agent does not reach your host's kernel directly.

> [!WARNING]
> AgentTether is a prerelease, not for production use yet. An [independent security review](../SECURITY-REVIEW.md) is still pending, and `v1.0.0` waits for it.

## Host prerequisites

You need:

- a Linux host or VM used only for this, with Docker Engine
- gVisor `release-20261214.0`, on `aarch64` or `x86_64`
- your own [profile images](images-and-releases.md), named by their `sha256:` digest

## Install gVisor

This downloads the pinned release, checks it, and registers it with Docker. It is for `aarch64`. On `x86_64`, change the path and use the `x86_64` value of `gvisor_sha512` in `.github/workflows/verify.yml`.

```sh
(
  set -eu
  url=https://storage.googleapis.com/gvisor/releases/release/20261214.0/aarch64
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$url/gvisor.tar.zstd" -o gvisor.tar.zstd &&
    echo "f0432ea1927fa0a5bddb76678280c3d442cd52df64d22d6f5d5c19ba7945ac9d94e79d3047c349949e1e9d5bbf445006f0e7706cde395f3998b37e6d483becf3  gvisor.tar.zstd" | sha512sum --check &&
    sudo tar --zstd -xf gvisor.tar.zstd -C /usr/local/bin &&
    sudo runsc install -- --oci-seccomp &&
    sudo systemctl restart docker
)
```

Check the result. It must list `--oci-seccomp`:

```sh
docker info --format '{{json .Runtimes.runsc}}'
```

> [!WARNING]
> Do not leave out `--oci-seccomp`. Without it, gVisor ignores the container's seccomp filter and AgentTether refuses to start.

Write any other `runsc` flag as `--flag=value`, for example `--debug=true`.

## Turn on production mode

```sh
export AGENT_TETHER_PRODUCTION=1
```

Any value turns it on, even `0`. Unset the variable to turn it off.

AgentTether then refuses `runc`, `insecure-dev` and [code mode](code-mode.md), even if a flag allows them.

Your commands stay the same, because gVisor is the default. In Go, the zero `AdmittedRuntime` is gVisor:

```go
profile, err := tether.Builtin("claude", tether.AdmittedRuntime{}, "claude-sonnet-4-6", cfg)
```

Before each run, AgentTether checks that Docker has gVisor with the right flag, and that the container really runs under it. It also sets the container's limits and turns its network off (`--network=none`). See [gVisor internals](gvisor-internals.md#container-flags) for every flag.

## Before you deploy

Do this for each new gVisor version, runner or image.

### 1. Build and test

This stops at the first failure, so a missing image cannot skip the tests:

```sh
(
  set -eu
  TETHER_IMAGE_claude=$(make image PROFILE=claude)
  TETHER_IMAGE_codex=$(make image PROFILE=codex)
  test -n "$TETHER_IMAGE_claude" && test -n "$TETHER_IMAGE_codex"
  export TETHER_IMAGE_claude TETHER_IMAGE_codex
  export TETHER_TEST_IMAGE="$TETHER_IMAGE_claude"
  bash images/check.sh "$TETHER_IMAGE_claude" "$TETHER_IMAGE_codex"
  TETHER_RUNTIME=runsc go test -race -count=1 ./...
)
```

`conformance.Profile`, `conformance.Docker`, `conformance.ProfileWithAttachment` and `TestIndependentWatchdog` must all pass.

`images/check.sh` looks for credential-like variable names, such as `*API_KEY=`, in two places: `.Config.Env` and the commands in `docker image history`. It does not scan the files in an image or look for other names. Build in a clean environment, with no secrets in the build context or Dockerfile.

### 2. Check the models and fuzz

```sh
bash model/run.sh
FUZZ_TIME=10s bash scripts/fuzz.sh
```

The [review packet](../SECURITY-REVIEW.md#fuzz-targets) has a command for each fuzz target.

### 3. Set up alerts

Turn on [telemetry](telemetry.md). Alert when `agent_tether.limit_hits` or `agent_tether.refusals` stays high, and when a run fails to start with `ErrSandbox`.

### 4. Keep keys on the host

If a provider key may have left your host process, replace it at once.

## What differs from runc

| | Under gVisor |
|---|---|
| Out of memory (OOM) | Found from Docker's events, not from inside the container. Keep Docker's events for at least the length of a run plus `Grace`. A kill that Docker does not see is reported as `cli_exit`. |
| File isolation | Landlock is not available. The read-only file system, a small `/tmp` and dropped privileges do the work. |
| Refused DNS lookups | Not counted, so `Result.Egress` is always zero. That does not prove that no lookup was tried. |

[gVisor internals](gvisor-internals.md#behavioral-differences-from-runc) has the details.

## Warm pool

A warm pool starts containers ahead of time, so a run does not wait for one. Wrap your starter in `NewWarmPool(WarmPoolConfig{...})`.

- Each container serves one attempt at most.
- One that waits longer than `MaxAge` is replaced. `MaxAge` must be less than `Lease`.
- A run with its own memory, `/tmp`, process, CPU or frame limit starts a new container instead.
- `WarmPoolConfig.OnEvent` reports startup time and whether the container was warm.
- Call `pool.Close()` when you shut down.

## Other starters

AgentTether starts containers with the Docker CLI only. D3 (starters beyond the Docker CLI, including Docker Engine API, containerd/nerdctl, and Kubernetes) is deferred.
