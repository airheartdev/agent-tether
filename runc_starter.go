package agenttether

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// DelegatedRunc launches pinned OCI images directly under runc with full
// G7–G10 isolation plus a writable, UID-1000-delegated cgroup v2 hierarchy
// when CodeMode.ExecPython is enabled (E2).
type DelegatedRunc struct {
	// RuncPath overrides the runc binary path (default "runc").
	RuncPath string
	// DockerPath overrides the docker binary used to inspect and export pinned
	// local images into an OCI bundle rootfs (default "docker").
	DockerPath string
	// CgroupParent sets the parent cgroup v2 path relative to /sys/fs/cgroup
	// (default "/agent-tether").
	CgroupParent string
	// RootDir optionally overrides the runc --root state directory.
	RootDir string
}

func validateDelegatedIsolation(s Isolation) error {
	if s.Runtime.Name() == RuntimeRunsc {
		return fmt.Errorf("DelegatedRunc requires runc Landlock confinement (runtime %q unsupported): %w: %w", s.Runtime, ErrConfig, ErrProgramConfinement)
	}
	// DelegatedRunc only runs host-kernel runc, which exists as an admitted
	// runtime only through runtime admission's explicit opt-out.
	if !s.Runtime.confinesPrograms() {
		return ErrConfig
	}
	if err := s.Runtime.containerised(); err != nil {
		return err
	}
	if err := validateIsolationBounds(s); err != nil {
		return err
	}
	if s.CodeMode != nil {
		if _, err := validatedScratchBytes(s.CodeMode.ScratchBytes); err != nil {
			return err
		}
	}
	return nil
}

// delegatedCgroupTargets returns the exact cgroup v2 files delegated to UID
// 1000:1000 for child-cgroup creation. Attempt limit files (memory.max,
// memory.swap.max, pids.max, cpu.max) are never delegated and remain root-owned.
func delegatedCgroupTargets(cgroupDir string) (required []string, optional []string) {
	required = []string{
		cgroupDir,
		filepath.Join(cgroupDir, "cgroup.procs"),
		filepath.Join(cgroupDir, "cgroup.subtree_control"),
	}
	optional = []string{
		filepath.Join(cgroupDir, "cgroup.threads"),
	}
	return required, optional
}

type ociSpec struct {
	OCIVersion string     `json:"ociVersion"`
	Process    ociProcess `json:"process"`
	Root       ociRoot    `json:"root"`
	Hostname   string     `json:"hostname"`
	Mounts     []ociMount `json:"mounts"`
	Linux      ociLinux   `json:"linux"`
}

type ociProcess struct {
	Terminal        bool            `json:"terminal"`
	User            ociUser         `json:"user"`
	Args            []string        `json:"args"`
	Env             []string        `json:"env"`
	Cwd             string          `json:"cwd"`
	Capabilities    ociCapabilities `json:"capabilities"`
	NoNewPrivileges bool            `json:"noNewPrivileges"`
}

type ociUser struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

type ociCapabilities struct {
	Bounding    []string `json:"bounding"`
	Effective   []string `json:"effective"`
	Inheritable []string `json:"inheritable"`
	Permitted   []string `json:"permitted"`
	Ambient     []string `json:"ambient"`
}

type ociRoot struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly"`
}

type ociMount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type,omitempty"`
	Source      string   `json:"source,omitempty"`
	Options     []string `json:"options,omitempty"`
}

type ociLinux struct {
	Namespaces    []ociNamespace `json:"namespaces"`
	CgroupsPath   string         `json:"cgroupsPath"`
	Resources     *ociResources  `json:"resources"`
	Seccomp       *ociSeccomp    `json:"seccomp"`
	MaskedPaths   []string       `json:"maskedPaths"`
	ReadonlyPaths []string       `json:"readonlyPaths"`
}

type ociNamespace struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

type ociResources struct {
	Memory *ociMemory `json:"memory,omitempty"`
	CPU    *ociCPU    `json:"cpu,omitempty"`
	Pids   *ociPids   `json:"pids,omitempty"`
}

type ociMemory struct {
	Limit *int64 `json:"limit,omitempty"`
	Swap  *int64 `json:"swap,omitempty"`
}

type ociCPU struct {
	Quota  *int64  `json:"quota,omitempty"`
	Period *uint64 `json:"period,omitempty"`
}

type ociPids struct {
	Limit int64 `json:"limit"`
}

type ociSeccomp struct {
	DefaultAction   string           `json:"defaultAction"`
	DefaultErrnoRet *uint            `json:"defaultErrnoRet,omitempty"`
	Architectures   []string         `json:"architectures,omitempty"`
	Syscalls        []ociSyscallRule `json:"syscalls,omitempty"`
}

type ociSyscallRule struct {
	Names    []string         `json:"names"`
	Action   string           `json:"action"`
	ErrnoRet *uint            `json:"errnoRet,omitempty"`
	Args     []ociSeccompArgs `json:"args,omitempty"`
}

type ociSeccompArgs struct {
	Index    uint   `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo,omitempty"`
	Op       string `json:"op"`
}

type dockerSeccompProfile struct {
	DefaultAction   string `json:"defaultAction"`
	DefaultErrnoRet *uint  `json:"defaultErrnoRet,omitempty"`
	ArchMap         []struct {
		Architecture     string   `json:"architecture"`
		SubArchitectures []string `json:"subArchitectures"`
	} `json:"archMap"`
	Syscalls []struct {
		Names    []string         `json:"names"`
		Action   string           `json:"action"`
		ErrnoRet *uint            `json:"errnoRet,omitempty"`
		Args     []ociSeccompArgs `json:"args,omitempty"`
		Includes *struct {
			Caps   []string `json:"caps"`
			Arches []string `json:"arches"`
		} `json:"includes"`
		Excludes *struct {
			Caps   []string `json:"caps"`
			Arches []string `json:"arches"`
		} `json:"excludes"`
	} `json:"syscalls"`
}

func ociSeccompFromDocker(raw []byte, goarch string) (*ociSeccomp, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty seccomp profile")
	}
	var src dockerSeccompProfile
	if err := json.Unmarshal(raw, &src); err != nil {
		return nil, fmt.Errorf("decode embedded seccomp profile: %w", err)
	}
	var wantArch string
	switch goarch {
	case "arm64":
		wantArch = "SCMP_ARCH_AARCH64"
	case "amd64":
		wantArch = "SCMP_ARCH_X86_64"
	default:
		return nil, fmt.Errorf("unsupported OCI seccomp architecture %q: %w", goarch, ErrConfig)
	}
	var arches []string
	for _, m := range src.ArchMap {
		if m.Architecture == wantArch {
			arches = append(arches, m.Architecture)
			arches = append(arches, m.SubArchitectures...)
			break
		}
	}
	if len(arches) == 0 {
		arches = []string{wantArch}
	}
	out := &ociSeccomp{
		DefaultAction:   src.DefaultAction,
		DefaultErrnoRet: src.DefaultErrnoRet,
		Architectures:   arches,
	}
	for _, sc := range src.Syscalls {
		// All capabilities are dropped (cap-drop=ALL), so any rule requiring
		// capabilities in includes.caps is excluded.
		if sc.Includes != nil {
			if len(sc.Includes.Caps) > 0 {
				continue
			}
			if len(sc.Includes.Arches) > 0 && !slices.Contains(sc.Includes.Arches, goarch) {
				continue
			}
		}
		if sc.Excludes != nil {
			if len(sc.Excludes.Arches) > 0 && slices.Contains(sc.Excludes.Arches, goarch) {
				continue
			}
		}
		out.Syscalls = append(out.Syscalls, ociSyscallRule{
			Names:    sc.Names,
			Action:   sc.Action,
			ErrnoRet: sc.ErrnoRet,
			Args:     sc.Args,
		})
	}
	return out, nil
}

func buildDelegatedOCISpec(s Isolation, name, cgroupParent, goarch string) ([]byte, error) {
	if len(filter) == 0 {
		return nil, errors.New("embedded seccomp profile missing")
	}
	beforeHash := sha256.Sum256(filter)
	seccomp, err := ociSeccompFromDocker(filter, goarch)
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(filter) != beforeHash {
		return nil, errors.New("embedded seccomp profile changed during conversion")
	}

	parent := strings.TrimSpace(cgroupParent)
	if parent == "" {
		parent = "/agent-tether"
	}
	cgroupsPath := path.Clean("/" + strings.TrimPrefix(parent, "/") + "/" + name)

	// Resources, the /tmp size and the guard arguments come from s.Limits
	// exactly as for the Docker starter.
	confinement := buildConfinementSpec(s, name, RuntimeRunc, false)

	cgroupMode := "ro"
	if s.CodeMode != nil && s.CodeMode.ExecPython {
		cgroupMode = "rw"
	}

	mounts := []ociMount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
		{Destination: "/sys/fs/cgroup", Type: "cgroup", Source: "cgroup", Options: []string{"nosuid", "noexec", "nodev", cgroupMode}},
		{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: strings.Split(confinement.TmpfsOptions, ",")},
	}
	if s.CodeMode != nil {
		scratchBytes, err := validatedScratchBytes(s.CodeMode.ScratchBytes)
		if err != nil {
			return nil, err
		}
		execFlag := "noexec"
		if s.CodeMode.ExecPython {
			execFlag = "exec"
		}
		mounts = append(mounts, ociMount{
			Destination: "/scratch",
			Type:        "tmpfs",
			Source:      "tmpfs",
			Options:     []string{"rw", "nosuid", "nodev", execFlag, fmt.Sprintf("size=%d", scratchBytes), "mode=1777"},
		})
	}

	memLimit := confinement.MemoryBytes
	memSwap := confinement.MemoryBytes
	cpuPeriod := uint64(100000)
	cpuQuota := confinement.NanoCPUs / 1_000_000_000 * int64(cpuPeriod)

	spec := ociSpec{
		OCIVersion: "1.0.2",
		Process: ociProcess{
			Terminal: false,
			User:     ociUser{UID: 1000, GID: 1000},
			Args:     append([]string{confinement.Entrypoint}, confinement.Command...),
			Env:      []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
			Cwd:      "/",
			Capabilities: ociCapabilities{
				Bounding:    []string{},
				Effective:   []string{},
				Inheritable: []string{},
				Permitted:   []string{},
				Ambient:     []string{},
			},
			NoNewPrivileges: true,
		},
		Root: ociRoot{
			Path:     "rootfs",
			Readonly: true,
		},
		Hostname: name,
		Mounts:   mounts,
		Linux: ociLinux{
			Namespaces: []ociNamespace{
				{Type: "pid"},
				{Type: "network"},
				{Type: "ipc"},
				{Type: "uts"},
				{Type: "mount"},
				{Type: "cgroup"},
			},
			CgroupsPath: cgroupsPath,
			Resources: &ociResources{
				Memory: &ociMemory{Limit: &memLimit, Swap: &memSwap},
				CPU:    &ociCPU{Quota: &cpuQuota, Period: &cpuPeriod},
				Pids:   &ociPids{Limit: confinement.PidsLimit},
			},
			Seccomp: seccomp,
			MaskedPaths: []string{
				"/proc/acpi",
				"/proc/kcore",
				"/proc/keys",
				"/proc/latency_stats",
				"/proc/timer_list",
				"/proc/timer_stats",
				"/proc/sched_debug",
				"/proc/scsi",
				"/sys/firmware",
			},
			ReadonlyPaths: []string{
				"/proc/asound",
				"/proc/bus",
				"/proc/fs",
				"/proc/irq",
				"/proc/sys",
				"/proc/sysrq-trigger",
			},
		},
	}
	return json.Marshal(spec)
}

func waitExitCode(state *os.ProcessState, err error) (int, bool) {
	if err == nil {
		return 0, true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ProcessState != nil {
		code := exitErr.ProcessState.ExitCode()
		return code, code >= 0
	}
	if state != nil && state.Exited() {
		code := state.ExitCode()
		return code, code >= 0
	}
	return -1, false
}

type runcInstance struct {
	name        string
	runcBin     string
	rootDir     string
	bundleDir   string
	cgroupDir   string
	baselineOOM uint64
	stdin       io.WriteCloser
	stdout      io.ReadCloser
	grace       time.Duration
	killTimeout time.Duration
	done        chan struct{}
	runCmd      func(ctx context.Context, args ...string) ([]byte, error)
	// killRun kills the attached runc run process itself.
	killRun        func() error
	once           sync.Once
	mu             sync.Mutex
	waitErr        error
	exitCode       int
	hasExitCode    bool
	oomSnapshotted bool
	oomSeen        bool
	oomErr         error
	err            error
}

func (r *runcInstance) Name() string                { return r.name }
func (r *runcInstance) Read(b []byte) (int, error)  { return r.stdout.Read(b) }
func (r *runcInstance) Write(b []byte) (int, error) { return r.stdin.Write(b) }

func (r *runcInstance) runcArgs(sub ...string) []string {
	if r.rootDir != "" {
		return append([]string{"--root", r.rootDir}, sub...)
	}
	return sub
}

func (r *runcInstance) snapshotAttemptOOMLocked() {
	if r.oomSnapshotted || r.cgroupDir == "" {
		return
	}
	count, ok := ReadAttemptOOMKillCount(r.cgroupDir)
	r.oomSnapshotted = true
	if !ok {
		r.oomErr = fmt.Errorf("read attempt memory.events.local for %s: %w", r.name, ErrCgroupUnavailable)
		return
	}
	r.oomErr = nil
	if count > r.baselineOOM {
		r.oomSeen = true
	}
}

func (r *runcInstance) OOMKilled(ctx context.Context) (bool, int, error) {
	if r.done != nil {
		select {
		case <-r.done:
		case <-ctx.Done():
			return false, 0, context.Cause(ctx)
		}
	}
	r.mu.Lock()
	if !r.oomSnapshotted {
		r.snapshotAttemptOOMLocked()
	}
	seen := r.oomSeen
	oomErr := r.oomErr
	hasCode := r.hasExitCode
	code := r.exitCode
	r.mu.Unlock()

	if oomErr != nil {
		return false, 0, oomErr
	}
	if !hasCode || code < 0 {
		return false, 0, fmt.Errorf("exit status unavailable for %s", r.name)
	}
	return seen, code, nil
}

func (r *runcInstance) execRunc(ctx context.Context, sub ...string) ([]byte, error) {
	if r.runCmd != nil {
		return r.runCmd(ctx, sub...)
	}
	out, err := exec.CommandContext(ctx, r.runcBin, r.runcArgs(sub...)...).CombinedOutput()
	return out, withContextCause(ctx, err)
}

func isRuncContainerMissing(out []byte) bool {
	return strings.Contains(strings.ToLower(string(out)), "does not exist")
}

func (r *runcInstance) queryState(ctx context.Context) (status string, missing bool, err error) {
	out, err := r.execRunc(ctx, "state", r.name)
	if err != nil {
		if isRuncContainerMissing(out) {
			return "", true, nil
		}
		return "", false, fmt.Errorf("runc state %s (%s): %w: %w", r.name, strings.TrimSpace(string(out)), ErrSandbox, err)
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(out, &st); err != nil || st.Status == "" {
		return "", false, fmt.Errorf("decode runc state %s: %w", r.name, ErrSandbox)
	}
	return st.Status, false, nil
}

func (r *runcInstance) Close() error {
	r.once.Do(func() {
		if r.stdin != nil {
			_ = r.stdin.Close()
		}
		if r.stdout != nil {
			_ = r.stdout.Close()
		}

		killWait := r.killTimeout
		if killWait <= 0 {
			killWait = 2 * time.Second
		}
		// Each kill has its own wait, and the deletion needs time after both.
		ctx, cancel := context.WithTimeout(context.Background(), r.grace+2*killWait+3*time.Second)
		defer cancel()

		var errs []error

		doneClosed := func() bool {
			if r.done == nil {
				return true
			}
			select {
			case <-r.done:
				return true
			default:
				return false
			}
		}

		verifyStopped := func() (bool, error) {
			if !doneClosed() {
				return false, nil
			}
			status, missing, err := r.queryState(ctx)
			if err != nil {
				return false, err
			}
			return missing || status == "stopped", nil
		}

		waitForStopped := func(d time.Duration) (bool, error) {
			deadline := time.Now().Add(d)
			var lastErr error
			for {
				stopped, err := verifyStopped()
				if stopped {
					return true, nil
				}
				lastErr = err
				rem := time.Until(deadline)
				if rem <= 0 {
					return false, lastErr
				}
				step := 25 * time.Millisecond
				if rem < step {
					step = rem
				}
				if r.done != nil && !doneClosed() {
					select {
					case <-r.done:
					case <-time.After(step):
					case <-ctx.Done():
						return false, context.Cause(ctx)
					}
				} else {
					select {
					case <-time.After(step):
					case <-ctx.Done():
						return false, context.Cause(ctx)
					}
				}
			}
		}

		stopped, stateErr := waitForStopped(r.grace)
		if !stopped {
			killOut, killErr := r.execRunc(ctx, "kill", "--all", r.name, "KILL")
			stopped, stateErr = waitForStopped(killWait)
			if !stopped && !doneClosed() && r.killRun != nil {
				// runc run hangs, perhaps before it had a container to kill.
				if err := r.killRun(); err != nil && !errors.Is(err, os.ErrProcessDone) {
					errs = append(errs, fmt.Errorf("kill runc run %s: %w: %w", r.name, ErrSandbox, err))
				}
				stopped, stateErr = waitForStopped(killWait)
			}
			if !stopped {
				if killErr != nil {
					errs = append(errs, fmt.Errorf("runc kill %s (%s): %w: %w", r.name, strings.TrimSpace(string(killOut)), ErrSandbox, killErr))
				}
				if stateErr != nil {
					errs = append(errs, stateErr)
				} else {
					errs = append(errs, fmt.Errorf("runc container %s did not stop after SIGKILL: %w", r.name, ErrSandbox))
				}
			}
		}

		r.mu.Lock()
		r.snapshotAttemptOOMLocked()
		r.mu.Unlock()

		delOut, delErr := r.execRunc(ctx, "delete", "--force", r.name)
		if delErr != nil {
			_, missing, postErr := r.queryState(ctx)
			if !missing {
				errs = append(errs, fmt.Errorf("runc delete %s (%s): %w: %w", r.name, strings.TrimSpace(string(delOut)), ErrSandbox, delErr))
				if postErr != nil {
					errs = append(errs, postErr)
				}
			}
		} else {
			status, missing, postErr := r.queryState(ctx)
			if postErr != nil {
				errs = append(errs, fmt.Errorf("verify runc delete %s: %w", r.name, postErr))
			} else if !missing {
				errs = append(errs, fmt.Errorf("runc container %s still present after delete (status=%q): %w", r.name, status, ErrSandbox))
			}
		}

		if r.cgroupDir != "" {
			if err := os.Remove(r.cgroupDir); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove container cgroup %s: %w: %w", r.cgroupDir, ErrSandbox, err))
			}
		}
		if r.bundleDir != "" {
			if err := os.RemoveAll(r.bundleDir); err != nil {
				errs = append(errs, fmt.Errorf("remove OCI bundle %s: %w: %w", r.bundleDir, ErrSandbox, err))
			}
		}
		r.err = errors.Join(errs...)
	})
	return r.err
}

func runPipedCommands(
	ctx context.Context,
	buildProducer func(context.Context) *exec.Cmd,
	buildConsumer func(context.Context) *exec.Cmd,
) (prodErr, consErr error, prodStderr, consStderr string) {
	pipeCtx, cancelPipe := context.WithCancel(ctx)
	defer cancelPipe()

	pr, pw, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create rootfs export pipe: %w", err), nil, "", ""
	}
	producer := buildProducer(pipeCtx)
	consumer := buildConsumer(pipeCtx)
	producer.Stdout = pw
	consumer.Stdin = pr

	var prodErrBuf, consErrBuf bytes.Buffer
	producer.Stderr = &prodErrBuf
	consumer.Stderr = &consErrBuf

	if err := consumer.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("start consumer: %w", err), "", ""
	}
	if err := producer.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		cancelPipe()
		_ = consumer.Wait()
		return fmt.Errorf("start producer: %w", err), nil, "", strings.TrimSpace(consErrBuf.String())
	}
	// Close parent pipe endpoints immediately so EOF on producer exit and
	// EPIPE/SIGPIPE on early consumer exit propagate without deadlocking Wait.
	_ = pw.Close()
	_ = pr.Close()

	consDone := make(chan error, 1)
	go func() {
		err := consumer.Wait()
		if err != nil {
			cancelPipe()
		}
		consDone <- err
	}()
	prodDone := make(chan error, 1)
	go func() {
		err := producer.Wait()
		if err != nil {
			cancelPipe()
		}
		prodDone <- err
	}()

	prodErr = <-prodDone
	consErr = <-consDone
	return prodErr, consErr, strings.TrimSpace(prodErrBuf.String()), strings.TrimSpace(consErrBuf.String())
}

func (r DelegatedRunc) runcCommand(ctx context.Context, runcBin string, sub ...string) *exec.Cmd {
	args := sub
	if r.RootDir != "" {
		args = append([]string{"--root", r.RootDir}, sub...)
	}
	return exec.CommandContext(ctx, runcBin, args...)
}

// waitForRunning polls runc state until the container is running inside its
// delegated cgroup, exits during startup, or startup ends.
func (r DelegatedRunc) waitForRunning(startup context.Context, inst *runcInstance, logFile string, resolveCgroup func(pid int) (string, error)) error {
	for {
		out, stateErr := r.runcCommand(startup, inst.runcBin, "state", inst.name).Output()
		if stateErr == nil {
			var st struct {
				Status string `json:"status"`
				Pid    int    `json:"pid"`
			}
			if json.Unmarshal(out, &st) == nil && st.Status == "running" {
				if placeErr := runningContainerPlacement(inst.name, st.Pid, inst.cgroupDir, resolveCgroup); placeErr != nil {
					closeErr := inst.Close()
					return joinSecondary(placeErr, closeErr)
				}
				return nil
			}
		}
		select {
		case <-inst.done:
			logBytes, _ := os.ReadFile(logFile)
			closeErr := inst.Close()
			return fmt.Errorf("container %s exited during startup (%s): %w", inst.name, strings.TrimSpace(string(logBytes)), joinSecondary(errors.Join(ErrSandbox, inst.waitErr), closeErr))
		case <-startup.Done():
			closeErr := inst.Close()
			waitErr := errors.Join(context.Cause(startup), stateErr)
			return fmt.Errorf("wait for runc container %s: %w", inst.name, joinSecondary(sandboxStartError(startup, waitErr), closeErr))
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// runningContainerPlacement decides whether a container that runc reports as
// running may be handed to the caller. It is accepted only once its init
// process is seen inside the delegated cgroup: a state report without a
// process id gives no such evidence, and a process in any other cgroup is
// outside the limits and the kill the starter relies on. The resolver owns
// ErrCgroupUnavailable on lookup errors.
func runningContainerPlacement(name string, pid int, cgroupDir string, resolve func(pid int) (string, error)) error {
	if pid <= 0 {
		return fmt.Errorf("container %s reported running without a process id: %w", name, ErrCgroupUnavailable)
	}
	actualDir, err := resolve(pid)
	if err != nil {
		return fmt.Errorf("container %s cgroup mismatch (%s vs %s): %w", name, actualDir, cgroupDir, err)
	}
	if actualDir != cgroupDir && !strings.HasPrefix(actualDir, cgroupDir+string(filepath.Separator)) {
		return fmt.Errorf("container %s cgroup mismatch (%s vs %s): %w", name, actualDir, cgroupDir, ErrCgroupUnavailable)
	}
	return nil
}
