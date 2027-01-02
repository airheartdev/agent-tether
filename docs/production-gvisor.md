# Production runtime guide: gVisor (`runsc`)

gVisor (`runsc`) is the default container runtime for AgentTether and is required in production (`DefaultProductionRuntime = RuntimeRunsc`). While `runc` uses the host Linux kernel directly (mitigated with Landlock, seccomp, private cgroup v2 and dropped capabilities), `runsc` intercepts guest syscalls in a user-space kernel (Sentry), adding a strong defense-in-depth boundary between the isolated agent process and the host kernel.

Production deployments must run on `runsc` with OCI seccomp enforcement enabled. Host-kernel `runc` is not a production runtime: it runs only for local development with the operator's explicit opt-out, given once to runtime admission (`-runtime runc -allow-runc` on `agent-tether`, `RuntimePolicy{AllowRunc: true}.Admit("runc")` in Go, `service.Options.AllowRunc` for the service). Without that opt-out, requesting `runc` fails closed with `ErrConfig` and `ErrRuntimePinned` before any profile is built. When `AGENT_TETHER_PRODUCTION` is set, `runc` is refused the same way even with the opt-out, and code mode, whose local tools need `runc` confinement, is refused until it runs under `runsc`. The opt-in `insecure-dev` no-container runtime is insecure, is for local development only, and is refused whenever `AGENT_TETHER_PRODUCTION` is set.

## Host prerequisites

1. Dedicated Linux host or VM running Docker Engine with gVisor `runsc` registered as a container runtime.
2. Verified pinned gVisor release (`release-20261214.0` on `aarch64` or `x86_64`, matching the `gvisor_sha512` values in `.github/workflows/verify.yml`).
3. Private, locally built AgentTether profile images pinned by immutable `sha256:` image digest (`G8`).

### Install and verify gVisor (`runsc`)

Download the pinned release archive, verify its SHA-512 checksum before unpacking, and register `runsc` with `--oci-seccomp` enabled. The example below is for `aarch64`; on `x86_64` use the `x86_64` archive path and the `x86_64` `gvisor_sha512` value from `.github/workflows/verify.yml`:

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

`--oci-seccomp` is mandatory. Without it, the outer seccomp filter (`internal/isolation/seccomp.json`) is not enforced by gVisor and the runner's startup preflight fails closed with `ErrSandbox`. Write any other `runsc` flag as `--flag=value`, also a boolean one (`--debug=true`): the host does not know which flags take a separate value, so it refuses an argument list in which `--oci-seccomp` could be the value of the flag before it.

## Selecting `runsc` in AgentTether

Omitting the runtime selects `runsc` at every production entry point: `agent-tether` without `-runtime`, and in Go the zero `AdmittedRuntime` (`Builtin(id, AdmittedRuntime{}, label, cfg)`, `BuiltinForArch`, `Profile`, `WarmPoolConfig` and `Isolation`). `Builtin` pins its `Docker` starter to the admitted runtime (`Docker{RequireRuntime: RuntimeRunsc}`), which refuses a `runc` box, and so does the zero `Docker{}`. Naming `runsc` explicitly (`RuntimePolicy{}.Admit("runsc")`) is equivalent.

In Go integrations:

```go
cfg := agenttether.Config{
    Image:     imageDigest, // sha256:...
    Heartbeat: time.Second,
    Lease:     15 * time.Second,
    Grace:     2 * time.Second,
}
profile, err := agenttether.Builtin("claude", agenttether.AdmittedRuntime{}, "claude-sonnet-4-6", cfg) // the zero value is runsc
```

In the CLI host command:

```sh
agent-tether -profile claude -image "$TETHER_IMAGE_claude" -runtime runsc \
  -endpoint https://model-proxy.example.com/model -tool /opt/tools/handler
```

`Docker.Start` passes the full fixed isolation flags (`--network=none`, `--read-only`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777`, `--runtime=runsc`, `--cgroupns=private`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--security-opt=seccomp=...`, `--pids-limit=128`, `--memory=1g`, `--memory-swap=1g`, `--cpus=1`, `--log-driver=none`, `--user=1000:1000`) and verifies via `docker inspect` that the running container reports `true runsc <pinned-image>` before sending the `start` frame.

## What the runner verifies under `runsc`

Before executing the vendor CLI, `/agent-tether-runner` runs `preflight("runsc")` and fails closed if any check fails:

- Guest kernel release matches `4.19.0-gvisor`.
- `/proc/self/cgroup` exposes the pinned gVisor `:memory:` hierarchy and `/sys/fs/cgroup/memory.events` is absent.
- Outer seccomp sentinel: `getsid(2147483647)` returns `ENOMSG`, proving the OCI seccomp profile is active.
- Process dumpability is disabled (`PR_SET_DUMPABLE=0`), verified from a child process (`inspect-parent`) attempting to open `/proc/<ppid>/{environ,mem,fd/0}`.
- Before `execve` of the CLI binary, the inner BPF seccomp filter (`cmd/agent-tether-runner/confinement_linux.go`) is installed and verified with both `tgkill(1, 1, 0) == EPERM` and `getsid(2147483646) == ENOMSG`.

## Behavioral differences from `runc`

Operators migrating from `runc` to `runsc` must account for four platform differences:

1. **No Landlock inside gVisor.** gVisor's Sentry returns `ENOSYS` for `landlock_create_ruleset`. Filesystem isolation under `runsc` is enforced by the read-only container rootfs, the `noexec`/`nosuid` 64 MiB `/tmp` tmpfs, dropped capabilities and gVisor's gofer filesystem boundary.
2. **OOM attribution uses Docker daemon events.** gVisor does not expose guest `/sys/fs/cgroup/memory.events` counters, so a guest-only kill inside the container is reported as `cli_exit`. Container-level OOM attribution relies on the host querying Docker daemon events (`confirmedOOM`) and requires both an `oom` event and a `die` event with exit code `137` for the same unique container name. Ensure the Docker daemon retains container events for at least the attempt duration plus `Grace`.
3. **DNS egress counters.** The runner does not count refused DNS lookups, so `Result.Egress` and the `agent_tether.egress` attribute are always zero. That does not prove no lookup was attempted, though `--network=none` prevents any external packet delivery.
4. **No `nodev` inside gVisor.** gVisor accepts the `nodev` option on `/tmp` but does not enforce or report it. The box runs as UID 1000 with every capability dropped, so it cannot create a device node, and the runner refuses to start under gVisor unless an attempt to create one fails.

## Pre-deploy verification and operational checklist

Before promoting a new gVisor version, runner binary or profile image to production:

1. Build the profile images, verify nonempty image IDs, run the image env/history variable-name check (`images/check.sh`) and run the conformance suite under `runsc` in a fail-fast subshell so a failed build, empty image ID or failed check aborts before container tests can skip:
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
   Note that `images/check.sh` inspects only `.Config.Env` and `docker image history` layer commands for selected credential-like variable names (`*API_KEY=`, `*AUTH_TOKEN=`, `*SECRET=`, `*CREDENTIAL=`, `*PASSWORD=`, `*PRIVATE_KEY=`, `*ACCESS_KEY_ID=`, `*(HTTP|HTTPS|FTP|ALL)_PROXY=`); it does not scan image filesystem contents or arbitrarily named variables, so build images in a clean environment with no secrets in the build context or Dockerfile. Confirm `conformance.Profile`, `conformance.Docker`, `conformance.ProfileWithAttachment` and `TestIndependentWatchdog` all pass.
2. Run the TLA+ attempt and session state machine checks (`bash model/run.sh`) and bounded fuzzing across every target (`FUZZ_TIME=10s bash scripts/fuzz.sh`); per-target commands are in [SECURITY-REVIEW.md](../SECURITY-REVIEW.md#fuzz-targets).
3. Wire OpenTelemetry (`github.com/airheartdev/agent-tether/otel`) in production and alert on sustained spikes in `agent_tether.limit_hits` (`oom`, `lease`, `deadline`, `turns`, `frame_size`, `attachment_count`, `attachment_size`, `attachment_total_size`), `agent_tether.refusals` and `ErrSandbox` startup failures.
4. Keep all real provider credentials strictly on the host (`G1`); rotate any credential immediately if suspected exposed outside the host process.

## Runtime selection in detail

Production defaults to gVisor (`runsc`) across every production entry point (`DefaultProductionRuntime = RuntimeRunsc`). Omitting the runtime in `agent-tether` (no `-runtime` flag or `-runtime ""`), `Builtin(id, AdmittedRuntime{}, label, cfg)` (the zero `AdmittedRuntime`), `BuiltinForArch`, `Host`, `Docker{}`, `WarmPoolConfig`, or `Isolation` resolves to `runsc`, and `Builtin`/`BuiltinForArch` pins its returned `Docker` starter to the resolved runtime (`Docker{RequireRuntime: RuntimeRunsc}`).

Which runtime a box may launch under is decided once, by runtime admission: `RuntimePolicy{AllowRunc: true}.Admit("runc")` returns an `AdmittedRuntime`, and `Profile.Runtime`, `Isolation.Runtime` and `WarmPoolConfig.Runtime` hold that type, so a runtime name that was not admitted cannot reach a starter. The zero `AdmittedRuntime` is gVisor (`runsc`). `Builtin` and the other profile constructors take the admitted value, the `agent-tether` flags `-runtime runc -allow-runc` are the same policy on the command line, and `service.Options.AllowRunc` is the service's. Asking for `runc` without the opt-out fails closed with `ErrConfig` and `ErrRuntimePinned` before any profile is built. A `Docker` starter launches gVisor boxes unless it is pinned with `Docker{RequireRuntime: RuntimeRunc}` (`Builtin` pins its starter to the admitted runtime), and a pinned starter refuses any other runtime. The opt-out is for development hosts only: when `AGENT_TETHER_PRODUCTION` is set, admission refuses `runc` with `ErrConfig` and `ErrRuntimePinned`, and a `runc` value admitted earlier is refused again at `Host`, `SessionHost`, `Docker`, `DelegatedRunc` and the warm pool.

The box keeps the same isolation flags under `runsc` and `runc`; only `--runtime` changes. Before creating a `runsc` container, `Docker.Start` reads `docker info --format '{{json .Runtimes}}'` and fails closed with `ErrSandbox` when runsc is not registered or the daemon cannot be read (`ErrRuntimeUnavailable`; a check that ran out of time carries that deadline instead), or when runsc does not run with `--oci-seccomp` (`ErrRuntimeSeccomp`). gVisor ignores the container seccomp profile without that flag. Inside the box, the runner's preflight still checks the gVisor kernel and the outer seccomp sentinel.

Host setup, using the release that CI pins in `.github/workflows/verify.yml`:

```sh
(
  set -eu
  arch=aarch64   # or x86_64
  url="https://storage.googleapis.com/gvisor/releases/release/20261214.0/$arch"
  # Compare against the gvisor_sha512 value for this architecture in verify.yml.
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$url/gvisor.tar.zstd" -o gvisor.tar.zstd &&
    echo "<gvisor_sha512>  gvisor.tar.zstd" | sha512sum --check &&
    sudo tar --zstd -xf gvisor.tar.zstd -C /usr/local/bin &&
    sudo runsc install -- --oci-seccomp &&
    sudo systemctl restart docker
  docker info --format '{{json .Runtimes.runsc}}'   # must list "--oci-seccomp" in runtimeArgs
)
```

Then run the conformance suite on that host with `TETHER_RUNTIME=runsc` (see [Testing](testing.md)). Under gVisor, Landlock and guest memory counters are unavailable; see PROTOCOL.md for the effect on out-of-memory attribution. The review packet is [SECURITY-REVIEW.md](../SECURITY-REVIEW.md); the independent external security review is still pending and blocks `v1.0.0` until its findings are fixed or published. The [gVisor production guide](production-gvisor.md) covers host setup and operation in more detail.

## Warm pool

Wrap any production `Starter` in `NewWarmPool(WarmPoolConfig{...})` to pre-start boxes with identical confinement (`Runtime`, pinned `Image`, `Lease`, `Grace`). Each warm box serves at most one attempt and is destroyed on `Close()`; idle boxes older than `MaxAge` (strictly less than `Lease`) are evicted and replaced. Startup duration and warm/cold status are emitted via `WarmPoolConfig.OnEvent` (`PoolEvent`) and exposed on each returned `Instance` through `StartupMetrics`. Call `pool.Close()` during shutdown to destroy all idle boxes. Warm boxes are started with the default memory, tmpfs, PID, CPU and frame limits, so an attempt whose `Limits` change any of those cold starts with its own limits instead of taking a warm box.

## Other starters

D3 (starters beyond the Docker CLI, including Docker Engine API, containerd/nerdctl, and Kubernetes) is deferred; production container launches use the Docker CLI (`Docker`).

Real end-to-end conformance tests cover `Docker` (`TestProfileTurns`), `WarmPool` including near-expiry lease reset (`TestWarmPoolRealConformance`), and local vendor CLIs (`TestInsecureDevRealVendorCLI`). CI runs `images` (`arm64`/`amd64` x `runc`/`runsc`) and `desktop` (`macos-15`).
