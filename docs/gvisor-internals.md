# gVisor internals

The exact rules behind the production runtime. Read this when you review the sandbox or need to explain a refused start. Start with [Production with gVisor](production-gvisor.md).

## How a runtime is chosen

Production defaults to gVisor (`runsc`) across every production entry point (`DefaultProductionRuntime = RuntimeRunsc`). Omitting the runtime in `agent-tether` (no `-runtime` flag or `-runtime ""`), `Builtin(id, AdmittedRuntime{}, label, cfg)` (the zero `AdmittedRuntime`), `BuiltinForArch`, `Host`, `Docker{}`, `WarmPoolConfig`, or `Isolation` resolves to `runsc`, and `Builtin`/`BuiltinForArch` pins its returned `Docker` starter to the resolved runtime (`Docker{RequireRuntime: RuntimeRunsc}`).

Which runtime a box may launch under is decided once, by runtime admission: `RuntimePolicy{AllowRunc: true}.Admit("runc")` returns an `AdmittedRuntime`, and `Profile.Runtime`, `Isolation.Runtime` and `WarmPoolConfig.Runtime` hold that type, so a runtime name that was not admitted cannot reach a starter. The zero `AdmittedRuntime` is gVisor (`runsc`).

`Builtin` and the other profile constructors take the admitted value, the `agent-tether` flags `-runtime runc -allow-runc` are the same policy on the command line, and `service.Options.AllowRunc` is the service's. Asking for `runc` without the opt-out fails closed with `ErrConfig` and `ErrRuntimePinned` before any profile is built.

A `Docker` starter launches gVisor boxes unless it is pinned with `Docker{RequireRuntime: RuntimeRunc}` (`Builtin` pins its starter to the admitted runtime), and a pinned starter refuses any other runtime.

The opt-out is for development hosts only: when `AGENT_TETHER_PRODUCTION` is set, admission refuses `runc` with `ErrConfig` and `ErrRuntimePinned`, and a `runc` value admitted earlier is refused again at `Host`, `SessionHost`, `Docker`, `DelegatedRunc` and the warm pool.

The box keeps the same isolation flags under `runsc` and `runc`; only `--runtime` changes.

Before creating a `runsc` container, `Docker.Start` reads `docker info --format '{{json .Runtimes}}'` and fails closed with `ErrSandbox` when runsc is not registered or the daemon cannot be read (`ErrRuntimeUnavailable`; a check that ran out of time carries that deadline instead), or when runsc does not run with `--oci-seccomp` (`ErrRuntimeSeccomp`). gVisor ignores the container seccomp profile without that flag.

Inside the box, the runner's preflight still checks the gVisor kernel and the outer seccomp sentinel.

## Container flags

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

## Warm pool rules

Wrap any production `Starter` in `NewWarmPool(WarmPoolConfig{...})` to pre-start boxes with identical confinement (`Runtime`, pinned `Image`, `Lease`, `Grace`). Each warm box serves at most one attempt and is destroyed on `Close()`; idle boxes older than `MaxAge` (strictly less than `Lease`) are evicted and replaced.

Startup duration and warm/cold status are emitted via `WarmPoolConfig.OnEvent` (`PoolEvent`) and exposed on each returned `Instance` through `StartupMetrics`. Call `pool.Close()` during shutdown to destroy all idle boxes.

Warm boxes are started with the default memory, tmpfs, PID, CPU and frame limits, so an attempt whose `Limits` change any of those cold starts with its own limits instead of taking a warm box.

## Tested starters

Real end-to-end conformance tests cover `Docker` (`TestProfileTurns`), `WarmPool` including near-expiry lease reset (`TestWarmPoolRealConformance`), and local vendor CLIs (`TestInsecureDevRealVendorCLI`). CI runs `images` (`arm64`/`amd64` x `runc`/`runsc`) and `desktop` (`macos-15`).
