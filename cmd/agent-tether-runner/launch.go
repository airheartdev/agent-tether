package main

import (
	"os"
	"path/filepath"

	tether "github.com/airheartdev/agent-tether"
)

// runnerProfilesDir holds read-only, image-pinned third-party profile JSON files
// loaded alongside the embedded built-ins.
const runnerProfilesDir = "/etc/agent-tether/profiles"

// loadRunnerPolicy resolves profile id from embedded built-ins plus optional
// image-pinned policy files in dir, and verifies its architecture-bound
// SHA-256 digest for arch so a policy cannot be replayed across architectures.
func loadRunnerPolicy(dir, id, arch, expectedDigest string) (tether.Policy, error) {
	reg := tether.NewRegistry()
	if dir != "" {
		info, err := os.Stat(dir)
		if err == nil {
			if !info.IsDir() {
				return tether.Policy{}, tether.ErrStart
			}
			matches, globErr := filepath.Glob(filepath.Join(dir, "*.json"))
			if globErr != nil {
				return tether.Policy{}, tether.ErrStart
			}
			if len(matches) > 0 {
				if err := reg.RegisterDir(dir); err != nil {
					return tether.Policy{}, tether.ErrStart
				}
			}
		} else if !os.IsNotExist(err) {
			return tether.Policy{}, tether.ErrStart
		}
	}
	p, err := reg.VerifyForArch(id, arch, expectedDigest)
	if err != nil {
		return tether.Policy{}, tether.ErrStart
	}
	return p, nil
}

// launchSpec is the attempt-mode CLI invocation; command appends the trailing
// newline to stdin when it starts the process.
type launchSpec struct {
	args  []string
	env   []string
	stdin []byte
	files map[string][]byte
}

// buildLaunchSpec builds the attempt launch through the builder shared with
// insecure-dev (tether.BuildBoxLaunch). This is the container site: the
// policy's environment and relay as pinned, under the confined CLI's home,
// started through the runner's own "cli" re-exec.
func buildLaunchSpec(start tether.Start, p tether.Policy, endpoint, socketPath string) (launchSpec, error) {
	launch, err := tether.BuildBoxLaunch(start, p, endpoint, tether.BoxLaunchSite{PolicyEnv: p.Env, SocketPath: socketPath})
	if err != nil {
		return launchSpec{}, err
	}
	return launchSpec{
		args:  append([]string{"cli", start.Runtime, p.Executable}, launch.Args...),
		env:   baseCLIEnv(launch.Env),
		stdin: launch.Stdin,
		files: launch.Files,
	}, nil
}

// localToolNeeds reads the sandbox-local tools the host says this attempt
// runs (the start frame's local_tools) and reports whether there are any and
// whether exec_python is among them. ok is false when the host names a tool
// the pinned policy does not allow locally.
func localToolNeeds(p tether.Policy, local []string) (wantsLocal, wantsExecPython, ok bool) {
	for _, name := range local {
		if !p.AllowsLocalTool(name) {
			return false, false, false
		}
		wantsLocal = true
		if name == tether.LocalToolExecPython {
			wantsExecPython = true
		}
	}
	return wantsLocal, wantsExecPython, true
}
