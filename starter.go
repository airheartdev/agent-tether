package agenttether

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	minLeaseDuration = time.Millisecond
	maxLeaseDuration = 5 * time.Minute

	isolationNetworkMode = "none"
	isolationCgroupns    = "private"
	isolationCapDrop     = "ALL"
	isolationNoNewPrivs  = "no-new-privileges"
	isolationLogDriver   = "none"
	isolationTmpfsDir    = "/tmp"
	isolationScratchDir  = "/scratch"
	isolationUser        = "1000:1000"
	isolationEntrypoint  = "/agent-tether-runner"
)

type containerConfinementSpec struct {
	Image          string
	Name           string
	Runtime        string
	User           string
	Entrypoint     string
	Command        []string
	NetworkMode    string
	ReadonlyRootfs bool
	TmpfsDir       string
	TmpfsOptions   string
	ScratchOptions string
	CgroupnsMode   string
	CapDrop        []string
	NoNewPrivs     bool
	PidsLimit      int64
	MemoryBytes    int64
	MemoryFlag     string
	NanoCPUs       int64
	CPUsFlag       string
	LogDriver      string
	AutoRemove     bool
}

func validateIsolationBounds(s Isolation) error {
	if !pinnedImage.MatchString(s.Image) ||
		s.Lease < minLeaseDuration ||
		s.Lease > maxLeaseDuration ||
		s.Grace < minLeaseDuration ||
		s.Grace > s.Lease ||
		time.Until(s.Deadline) < minLeaseDuration ||
		s.Limits.Validate() != nil {
		return ErrConfig
	}
	if err := s.Runtime.admitsCodeMode(s.CodeMode != nil); err != nil {
		return err
	}
	return codeModeFrameLimit(s.CodeMode != nil, s.Limits.MaxFrame)
}

// validateIsolation is the check every container starter runs before a
// launch: the admitted runtime is still launchable and is a container
// runtime, and the box's bounds are valid.
func validateIsolation(s Isolation) error {
	if err := s.Runtime.containerised(); err != nil {
		return err
	}
	return validateIsolationBounds(s)
}

// buildConfinementSpec derives the container's resource flags from s.Limits,
// falling back to the library defaults for zero values (D2).
func buildConfinementSpec(s Isolation, name, runtimeName string, autoRemove bool) containerConfinementSpec {
	tmpfs := DefaultTmpfs
	if s.Limits.TmpfsBytes > 0 {
		tmpfs = s.Limits.TmpfsBytes
	}
	pids := DefaultPIDs
	if s.Limits.MaxPIDs > 0 {
		pids = s.Limits.MaxPIDs
	}
	memory := DefaultMemory
	memoryFlag := "1g"
	if s.Limits.MemoryBytes > 0 && s.Limits.MemoryBytes != DefaultMemory {
		memory = s.Limits.MemoryBytes
		memoryFlag = strconv.FormatInt(memory/(1<<20), 10) + "m"
	}
	cpus := DefaultCPUs
	if s.Limits.CPUs > 0 {
		cpus = s.Limits.CPUs
	}
	var scratchOptions string
	if s.CodeMode != nil {
		// Starters validate ScratchBytes before building the spec; the default
		// only guards direct callers.
		scratchBytes, err := validatedScratchBytes(s.CodeMode.ScratchBytes)
		if err != nil {
			scratchBytes = DefaultScratchBytes
		}
		execFlag := "noexec"
		if s.CodeMode.ExecPython {
			execFlag = "exec"
		}
		scratchOptions = fmt.Sprintf("rw,nosuid,nodev,%s,size=%d,mode=1777", execFlag, scratchBytes)
	}
	command := []string{"guard", strconv.FormatInt(s.Deadline.UnixMilli(), 10), strconv.FormatInt(s.Lease.Milliseconds(), 10)}
	if s.Limits.MaxFrame > 0 && s.Limits.MaxFrame != DefaultMaxFrame {
		command = append(command, strconv.Itoa(s.Limits.MaxFrame))
	}
	return containerConfinementSpec{
		Image:          s.Image,
		Name:           name,
		Runtime:        runtimeName,
		User:           isolationUser,
		Entrypoint:     isolationEntrypoint,
		Command:        command,
		NetworkMode:    isolationNetworkMode,
		ReadonlyRootfs: true,
		TmpfsDir:       isolationTmpfsDir,
		TmpfsOptions:   fmt.Sprintf("rw,nosuid,nodev,noexec,size=%dm,mode=1777", tmpfs/(1<<20)),
		ScratchOptions: scratchOptions,
		CgroupnsMode:   isolationCgroupns,
		CapDrop:        []string{isolationCapDrop},
		NoNewPrivs:     true,
		PidsLimit:      int64(pids),
		MemoryBytes:    memory,
		MemoryFlag:     memoryFlag,
		NanoCPUs:       int64(cpus) * 1_000_000_000,
		CPUsFlag:       strconv.Itoa(cpus),
		LogDriver:      isolationLogDriver,
		AutoRemove:     autoRemove,
	}
}

func (c containerConfinementSpec) cliRunArgs(seccompPolicyPath string) []string {
	args := []string{"run"}
	if c.AutoRemove {
		args = append(args, "--rm")
	}
	args = append(args,
		"--interactive",
		"--pull=never",
		"--name="+c.Name,
		"--network="+c.NetworkMode,
	)
	if c.ReadonlyRootfs {
		args = append(args, "--read-only")
	}
	args = append(args, "--tmpfs", c.TmpfsDir+":"+c.TmpfsOptions)
	if c.ScratchOptions != "" {
		args = append(args, "--tmpfs", isolationScratchDir+":"+c.ScratchOptions)
	}
	args = append(args,
		"--runtime="+c.Runtime,
		"--cgroupns="+c.CgroupnsMode,
	)
	for _, capName := range c.CapDrop {
		args = append(args, "--cap-drop="+capName)
	}
	if c.NoNewPrivs {
		args = append(args, "--security-opt="+isolationNoNewPrivs)
	}
	args = append(args,
		"--security-opt=seccomp="+seccompPolicyPath,
		"--pids-limit="+strconv.FormatInt(c.PidsLimit, 10),
		"--memory="+c.MemoryFlag,
		"--memory-swap="+c.MemoryFlag,
		"--cpus="+c.CPUsFlag,
		"--log-driver="+c.LogDriver,
		"--user="+c.User,
		"--entrypoint="+c.Entrypoint,
		c.Image,
	)
	args = append(args, c.Command...)
	return args
}

// exitWaitContext returns a bounded context for waiting on container exit before
// querying termination/OOM evidence, preserving at least half of any caller
// deadline so the subsequent event or inspect query is never starved.
func exitWaitContext(parent context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	budget := grace
	if budget <= 0 {
		budget = time.Second
	}
	if dl, ok := parent.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return context.WithTimeout(parent, 0)
		}
		if half := rem / 2; half < budget {
			budget = half
		}
	}
	return context.WithTimeout(parent, budget)
}

// formatDockerEventTimestamp encodes a UTC timestamp as Docker's Unix
// seconds.nanoseconds query format (required by Docker Engine's
// timetypes.ParseTimestamps and accepted directly by docker events).
func formatDockerEventTimestamp(t time.Time) string {
	u := t.UTC()
	sec := u.Unix()
	nsec := u.Nanosecond()
	if sec < 0 {
		sec = 0
		nsec = 0
	}
	return fmt.Sprintf("%d.%09d", sec, nsec)
}

// completedEventWindow returns a closed, nanosecond-precision [since, until]
// interval ending at the current UTC timestamp (never in the future) encoded as
// Unix seconds.nanoseconds so docker events queries parse cleanly and complete
// immediately instead of blocking until a rounded future second.
func completedEventWindow(started time.Time) (since, until string) {
	now := time.Now().UTC()
	s := started.UTC()
	if s.IsZero() {
		s = now.Add(-time.Second)
	}
	if now.Before(s) {
		now = s
	}
	return formatDockerEventTimestamp(s), formatDockerEventTimestamp(now)
}

func isConfirmedContainerNotFound(out []byte, refs ...string) bool {
	s := strings.ToLower(strings.TrimSpace(string(out)))
	if strings.Contains(s, "no such container") {
		return true
	}
	for _, ref := range refs {
		r := strings.ToLower(strings.TrimSpace(ref))
		if r == "" {
			continue
		}
		if strings.Contains(s, "container \""+r+"\" not found") ||
			strings.Contains(s, "container \""+r+"\": not found") ||
			strings.Contains(s, "container '"+r+"' not found") ||
			strings.Contains(s, "container '"+r+"': not found") ||
			strings.Contains(s, "container "+r+" not found") ||
			strings.Contains(s, "container "+r+": not found") {
			return true
		}
	}
	return false
}

func isRemovalInProgressOutput(out []byte) bool {
	s := strings.ToLower(strings.TrimSpace(string(out)))
	return strings.Contains(s, "removal of container") &&
		strings.Contains(s, "already in progress")
}

func waitRemoveRetry(ctx context.Context, attempt int) error {
	shift := attempt
	if shift > 2 {
		shift = 2
	}
	timer := time.NewTimer(20 * time.Millisecond << shift)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func forceRemoveDockerContainer(grace time.Duration, socket, configDir, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	for attempt := 0; ; attempt++ {
		out, rmErr := dockerCommand(ctx, socket, configDir, "rm", "--force", name).CombinedOutput()
		if rmErr == nil || isConfirmedContainerNotFound(out, name) {
			return nil
		}
		if isRemovalInProgressOutput(out) {
			if waitErr := waitRemoveRetry(ctx, attempt); waitErr != nil {
				return fmt.Errorf("remove docker container %s: pending removal did not complete: %w: %s", name, waitErr, strings.TrimSpace(string(out)))
			}
			continue
		}
		return fmt.Errorf("remove docker container %s: %w: %s", name, withContextCause(ctx, rmErr), strings.TrimSpace(string(out)))
	}
}

var errStartupProcessExited = errors.New("container process exited during startup")

// startEventSinceSkewMargin widens --since replay queries for fresh UUID
// container names so host-ahead-of-daemon VM clock skew does not drop
// replayed startup events.
const startEventSinceSkewMargin = time.Minute

func startReconcileDelay(ctx context.Context) time.Duration {
	delay := 1500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 {
			if half := rem / 2; half < delay {
				delay = half
			}
		}
	}
	if delay < 100*time.Millisecond {
		delay = 100 * time.Millisecond
	}
	return delay
}

// waitForStartEvent waits for a container start event from an active event
// subscription and performs at most one bounded one-shot reconciliation check
// (never re-armed) without recurring inspection polling.
func waitForStartEvent(
	ctx context.Context,
	evReady <-chan error,
	procDone <-chan struct{},
	inspect func(context.Context) (running, matched bool, err error),
) error {
	reconcileTimer := time.NewTimer(startReconcileDelay(ctx))
	defer reconcileTimer.Stop()
	reconcileC := reconcileTimer.C
	var (
		reconciled bool
		streamErr  error
	)

	for {
		select {
		case err := <-evReady:
			if err == nil {
				running, matched, ierr := inspect(ctx)
				if cause := context.Cause(ctx); ierr != nil && cause != nil {
					return cause
				}
				if ierr != nil || !running || !matched {
					return ErrSandbox
				}
				return nil
			}
			if errors.Is(err, ErrSandbox) {
				return err
			}
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			// Event stream closed early (e.g. EOF); perform an immediate check and,
			// if the single one-shot reconcile has already run, fail closed instead
			// of continuing without an event subscription.
			evReady = nil
			streamErr = err
			running, matched, ierr := inspect(ctx)
			if ierr == nil && running {
				if !matched {
					return ErrSandbox
				}
				return nil
			}
			if reconciled || reconcileC == nil {
				return fmt.Errorf("event stream closed before container start: %w", errors.Join(ErrSandbox, streamErr))
			}
		case <-reconcileC:
			// Bounded one-shot reconciliation only; never re-arm.
			reconcileC = nil
			reconciled = true
			running, matched, ierr := inspect(ctx)
			if ierr == nil && running {
				if !matched {
					return ErrSandbox
				}
				return nil
			}
			if evReady == nil {
				return fmt.Errorf("event stream closed before container start: %w", errors.Join(ErrSandbox, streamErr))
			}
		case <-procDone:
			return errStartupProcessExited
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}
