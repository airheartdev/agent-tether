package agenttether

import (
	"errors"
	"fmt"
	"os"
)

// Runtime admission is the one place that decides which runtime a box may be
// launched under. The rule:
//
//   - gVisor ("runsc") is the default and is always admitted;
//   - host-kernel "runc" is admitted only on the operator's explicit opt-out
//     (RuntimePolicy.AllowRunc) and never in production;
//   - "insecure-dev", which isolates nothing, is admitted only on the
//     operator's explicit opt-in (RuntimePolicy.AllowInsecureDev) and never in
//     production;
//   - production (ProductionEnvVar present in the environment) therefore
//     requires gVisor for every box, and refuses code mode, whose program
//     confinement needs runc;
//   - any other name is refused.
//
// The decision is carried as an AdmittedRuntime. Profile, Isolation and
// WarmPoolConfig hold that type, and no other file can make a value of it
// other than the gVisor zero value, so a runtime name that was not admitted
// cannot reach a launch. Every launch boundary asks the value again
// (launchable, containerised), so a value admitted before the process was
// marked production does not launch after it.

// runtimeKind is the closed set of runtimes admission knows. The zero value
// is gVisor, so an unset runtime is the most confined one.
type runtimeKind uint8

const (
	runtimeGVisor runtimeKind = iota
	runtimeHostKernel
	runtimeUnisolated
)

// AdmittedRuntime is a runtime that passed runtime admission. The zero value
// is gVisor ("runsc"), the production default; every other value comes from
// RuntimePolicy.Admit.
type AdmittedRuntime struct {
	kind runtimeKind
}

// Name returns the runtime's wire name: "runsc", "runc" or "insecure-dev".
func (r AdmittedRuntime) Name() string {
	switch r.kind {
	case runtimeHostKernel:
		return RuntimeRunc
	case runtimeUnisolated:
		return RuntimeInsecureDev
	default:
		return RuntimeRunsc
	}
}

// String returns Name.
func (r AdmittedRuntime) String() string { return r.Name() }

// MarshalText encodes the runtime as its name. There is no UnmarshalText: a
// name becomes a runtime only through RuntimePolicy.Admit.
func (r AdmittedRuntime) MarshalText() ([]byte, error) { return []byte(r.Name()), nil }

// RuntimePolicy is the operator's choice of runtimes besides gVisor. The zero
// value admits gVisor only.
type RuntimePolicy struct {
	// AllowRunc opts out of the gVisor requirement so host-kernel "runc" may
	// be admitted. It has no effect in production.
	AllowRunc bool
	// AllowInsecureDev opts in to the "insecure-dev" runtime, which has no
	// container, network, seccomp or Landlock isolation. It has no effect in
	// production.
	AllowInsecureDev bool
}

// Admit decides whether a box may be launched under the named runtime. An
// empty name selects DefaultProductionRuntime ("runsc"). A refused "runc"
// reports ErrConfig and ErrRuntimePinned, a refused "insecure-dev" reports
// ErrConfig and ErrInsecureDev, and an unknown name reports ErrConfig.
func (p RuntimePolicy) Admit(name string) (AdmittedRuntime, error) {
	switch name {
	case "", RuntimeRunsc:
		return AdmittedRuntime{}, nil
	case RuntimeRunc:
		if !p.AllowRunc {
			return AdmittedRuntime{}, fmt.Errorf("runtime %q requires explicit opt-out (production default is %q): %w: %w", name, DefaultProductionRuntime, ErrConfig, ErrRuntimePinned)
		}
		return admitIfLaunchable(AdmittedRuntime{kind: runtimeHostKernel})
	case RuntimeInsecureDev:
		if !p.AllowInsecureDev {
			return AdmittedRuntime{}, errors.Join(ErrConfig, ErrInsecureDev)
		}
		return admitIfLaunchable(AdmittedRuntime{kind: runtimeUnisolated})
	default:
		return AdmittedRuntime{}, ErrConfig
	}
}

// admitIfLaunchable returns r, or the gVisor zero value with the refusal, so
// a refused runtime never leaves this module as a value.
func admitIfLaunchable(r AdmittedRuntime) (AdmittedRuntime, error) {
	if err := r.launchable(); err != nil {
		return AdmittedRuntime{}, err
	}
	return r, nil
}

// inProduction reports whether the process is marked production: the variable
// is present, whatever its value.
func inProduction() bool {
	_, ok := os.LookupEnv(ProductionEnvVar)
	return ok
}

// launchable applies the production rule at a launch boundary: production
// launches gVisor only.
func (r AdmittedRuntime) launchable() error {
	if r.kind == runtimeGVisor || !inProduction() {
		return nil
	}
	if r.kind == runtimeUnisolated {
		return errors.Join(ErrConfig, ErrInsecureDev)
	}
	return fmt.Errorf("runtime %q is refused in production (%s is set), which requires %q: %w: %w", r.Name(), ProductionEnvVar, RuntimeRunsc, ErrConfig, ErrRuntimePinned)
}

// containerised is launchable for a boundary that launches containers only:
// session mode, the Docker and delegated-runc starters and the warm pool
// refuse insecure-dev, which has no container.
func (r AdmittedRuntime) containerised() error {
	if r.kind == runtimeUnisolated {
		return ErrConfig
	}
	return r.launchable()
}

// unisolated reports the insecure-dev runtime.
func (r AdmittedRuntime) unisolated() bool { return r.kind == runtimeUnisolated }

// confinesPrograms reports whether the runtime can confine a code-mode
// program with Landlock. Only host-kernel runc can; gVisor does not provide
// Landlock.
func (r AdmittedRuntime) confinesPrograms() bool { return r.kind == runtimeHostKernel }

// admitsCodeMode refuses code mode, any of its local tools, where the runtime
// cannot confine it. Its scratch directory and programs are kept from the CLI
// by Landlock rules, which gVisor does not provide and insecure-dev does not
// apply. Every launch boundary (Host.Run and each Starter, including a warm
// pool's cold start) asks. In production there is no runc opt-out for it.
func (r AdmittedRuntime) admitsCodeMode(codeMode bool) error {
	switch {
	case !codeMode:
		return nil
	case inProduction():
		return fmt.Errorf("code mode is refused in production (%s is set) until it runs under %q: %w: %w", ProductionEnvVar, RuntimeRunsc, ErrConfig, ErrProgramConfinement)
	case !r.confinesPrograms():
		return fmt.Errorf("code mode requires runc Landlock confinement (runtime %q unsupported): %w: %w", r, ErrConfig, ErrProgramConfinement)
	}
	return nil
}
