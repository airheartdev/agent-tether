package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// RuntimeRunsc selects the gVisor container runtime, which is the default
	// production runtime (F4).
	RuntimeRunsc = "runsc"
	// RuntimeRunc selects the host-kernel runc container runtime. Outside
	// production it is admitted only on the operator's explicit opt-out
	// (RuntimePolicy.AllowRunc). In production it is always refused: every
	// box requires runsc and there is no opt-out.
	RuntimeRunc = "runc"
	// DefaultProductionRuntime is the container runtime selected whenever a
	// production entry point omits Runtime.
	DefaultProductionRuntime = RuntimeRunsc
)

var (
	// ErrRuntimePinned reports an isolation runtime other than the one
	// required: runsc in production, unconditionally; runsc outside production
	// unless the operator opted out to runc; the runtime named by
	// Docker.RequireRuntime; or, in the service, the runtime the request named.
	// It is joined with ErrConfig.
	ErrRuntimePinned = errors.New("isolation runtime differs from the starter's required runtime")
	// ErrRuntimeUnavailable reports that the Docker daemon does not register the
	// requested runtime, or that its runtime list could not be read for another
	// reason than the end of the caller's context. It is joined with ErrSandbox.
	ErrRuntimeUnavailable = errors.New("container runtime is not registered with the Docker daemon")
	// ErrRuntimeSeccomp reports a runsc registration that does not enforce the
	// container's OCI seccomp profile. It is joined with ErrSandbox.
	ErrRuntimeSeccomp = errors.New("gVisor runtime does not enforce the OCI seccomp profile")
)

// maxRuntimeReport bounds the daemon runtime report the host parses.
const maxRuntimeReport = 1 << 20

// daemonRuntime is the subset of one `docker info` runtime entry the host reads.
type daemonRuntime struct {
	Path string   `json:"path"`
	Args []string `json:"runtimeArgs"`
}

// dockerRuntimes returns the daemon's registered runtimes as JSON, asking only
// the given local socket with the given isolated client config.
func dockerRuntimes(ctx context.Context, socket, configDir string) ([]byte, error) {
	cmd := dockerCommand(ctx, socket, configDir, "info", "--format", "{{json .Runtimes}}")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("read Docker runtimes: %w", withContextCause(ctx, err))
	}
	return out, nil
}

// checkDaemonRuntime fails closed before any container is created when the
// daemon cannot run runsc with the container seccomp profile enforced.
// gVisor ignores --security-opt=seccomp unless runsc runs with --oci-seccomp,
// so launching without it would silently drop one isolation layer (G7).
// runc is Docker's built-in runtime and needs no daemon check here; the
// runner's in-box preflight confirms the kernel and seccomp for both runtimes.
func checkDaemonRuntime(ctx context.Context, runtimeName string, report func(context.Context) ([]byte, error)) error {
	if runtimeName != "runsc" {
		return nil
	}
	raw, err := report(ctx)
	if cause := context.Cause(ctx); err != nil && cause != nil {
		// The check was cut short, which says nothing about the runtime.
		return fmt.Errorf("check runtime %s: %w", runtimeName, sandboxStartError(ctx, err))
	}
	if err != nil {
		return fmt.Errorf("check runtime %s: %w: %w: %w", runtimeName, ErrSandbox, ErrRuntimeUnavailable, err)
	}
	return verifyRuntimeReport(raw, runtimeName)
}

// verifyRuntimeReport parses `docker info --format '{{json .Runtimes}}'`
// output. The report comes from the host's own daemon, not from a box.
func verifyRuntimeReport(raw []byte, runtimeName string) error {
	if len(raw) > maxRuntimeReport {
		return fmt.Errorf("check runtime %s: report has %d bytes: %w: %w", runtimeName, len(raw), ErrSandbox, ErrRuntimeUnavailable)
	}
	var runtimes map[string]daemonRuntime
	if err := json.Unmarshal(raw, &runtimes); err != nil {
		return fmt.Errorf("check runtime %s: decode report: %w: %w: %w", runtimeName, ErrSandbox, ErrRuntimeUnavailable, err)
	}
	rt, ok := runtimes[runtimeName]
	if !ok {
		return fmt.Errorf("check runtime %s: %w: %w", runtimeName, ErrSandbox, ErrRuntimeUnavailable)
	}
	if !ociSeccompEnabled(rt.Args) {
		return fmt.Errorf("check runtime %s at %q: %w: %w", runtimeName, rt.Path, ErrSandbox, ErrRuntimeSeccomp)
	}
	return nil
}

// ociSeccompEnabled applies Go flag semantics to runsc's global arguments:
// one or two leading dashes, an optional boolean value, parsing stops at the
// first non-flag argument or "--", and the last occurrence wins. Anything it
// cannot read as true leaves seccomp disabled.
//
// The host does not know which of runsc's other flags take a value, so a flag
// it does not know, written without "=", may or may not consume the argument
// after it. Both readings are followed, and seccomp counts as enabled only if
// every reading enables it.
func ociSeccompEnabled(args []string) bool {
	// off[i] and on[i] report that a reading reaches argument i with seccomp
	// disabled or enabled.
	off, on := make([]bool, len(args)+1), make([]bool, len(args)+1)
	off[0] = true
	for i, arg := range args {
		if !off[i] && !on[i] {
			continue
		}
		if arg == "--" || len(arg) < 2 || arg[0] != '-' {
			// Parsing stops here in these readings.
			if off[i] {
				return false
			}
			on[len(args)] = true
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		key, value, hasValue := strings.Cut(name, "=")
		if key == "oci-seccomp" {
			v, err := strconv.ParseBool(value)
			if !hasValue || (err == nil && v) {
				on[i+1] = true
			} else {
				off[i+1] = true
			}
			continue
		}
		// An argument that is not a flag can only be this flag's value:
		// otherwise it would take the place of the runsc command.
		next := i + 1
		takesNext := !hasValue && next < len(args)
		if !takesNext || strings.HasPrefix(args[next], "-") {
			off[next], on[next] = off[next] || off[i], on[next] || on[i]
		}
		if takesNext {
			off[next+1], on[next+1] = off[next+1] || off[i], on[next+1] || on[i]
		}
	}
	return on[len(args)] && !off[len(args)]
}
