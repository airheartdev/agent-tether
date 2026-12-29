//go:build linux

package agenttether

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
)

func ensureCgroupParentDelegation(parent string) error {
	const root = "/sys/fs/cgroup"
	if err := VerifyCgroupRoot(root); err != nil {
		return err
	}
	rel := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(parent, "/")), "/")
	cur := root
	if err := enableSubtreeControllersIfNeeded(cur); err != nil {
		return err
	}
	if rel == "" || rel == "." {
		return nil
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if err := os.Mkdir(cur, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create parent cgroup %s: %w: %w", cur, ErrCgroupUnavailable, err)
		}
		if err := enableSubtreeControllersIfNeeded(cur); err != nil {
			return err
		}
	}
	return nil
}

func enableSubtreeControllersIfNeeded(dir string) error {
	subPath := filepath.Join(dir, "cgroup.subtree_control")
	existing, err := os.ReadFile(subPath)
	if err != nil {
		return fmt.Errorf("read %s: %w: %w", subPath, ErrCgroupUnavailable, err)
	}
	if hasControllers(existing, requiredCgroupControllers) {
		return nil
	}
	if err := os.WriteFile(subPath, []byte("+cpu +memory +pids"), 0600); err != nil {
		return fmt.Errorf("enable cpu/memory/pids in %s: %w: %w", subPath, ErrCgroupUnavailable, err)
	}
	after, err := os.ReadFile(subPath)
	if err != nil || !hasControllers(after, requiredCgroupControllers) {
		return fmt.Errorf("%s lacks cpu/memory/pids after write: %w", subPath, ErrCgroupUnavailable)
	}
	return nil
}

// exportPinnedImageRootfs unpacks the pinned image into rootfsDir. Like every
// other docker CLI call, its calls reach only the verified local daemon socket
// with an isolated client config.
func exportPinnedImageRootfs(ctx context.Context, dockerBin, image, rootfsDir string) (retErr error) {
	local, err := Docker{}.resolveLocal()
	if err != nil {
		return err
	}
	configDir, err := createIsolatedDockerConfig()
	if err != nil {
		return err
	}
	defer os.RemoveAll(configDir)
	docker := func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := dockerCommandAt(ctx, dockerBin, local.localSocket, configDir, args...)
		cmd.WaitDelay = time.Second
		return cmd
	}
	inspected, err := docker(ctx, "image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", image).Output()
	if err != nil {
		return fmt.Errorf("inspect pinned image %s: %w", image, sandboxStartError(ctx, err))
	}
	id, platform, _ := strings.Cut(strings.TrimSpace(string(inspected)), " ")
	if id != image {
		return fmt.Errorf("pinned image digest mismatch for %s: %w", image, ErrSandbox)
	}
	// The OCI spec, with its seccomp filter, is built for this host.
	if want := "linux/" + runtime.GOARCH; platform != want {
		return &PlatformError{Daemon: want, Image: platform}
	}
	// The container is named here, so that one the daemon created is removed
	// also when the create command was cut short before it answered.
	cid := "tether-export-" + uuid.NewString()
	createErr := docker(ctx, "create", "--name", cid, image).Run()
	defer func() {
		rmCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rmOut, rmErr := docker(rmCtx, "rm", "--force", cid).CombinedOutput()
		// The daemon may still be creating the container for a create command
		// that was cut short.
		for attempt := 0; createErr != nil && attempt < 5 && isConfirmedContainerNotFound(rmOut, cid) && waitRemoveRetry(rmCtx, attempt) == nil; attempt++ {
			rmOut, rmErr = docker(rmCtx, "rm", "--force", cid).CombinedOutput()
		}
		if rmErr != nil && !isConfirmedContainerNotFound(rmOut, cid) {
			retErr = joinSecondary(retErr, fmt.Errorf("remove export container %s (%s): %w: %w", cid, strings.TrimSpace(string(rmOut)), ErrSandbox, rmErr))
		}
	}()
	if createErr != nil {
		return fmt.Errorf("create export container for %s: %w", image, sandboxStartError(ctx, createErr))
	}

	exportErr, tarErr, exportStderr, tarStderr := runPipedCommands(
		ctx,
		func(c context.Context) *exec.Cmd {
			return docker(c, "export", cid)
		},
		func(c context.Context) *exec.Cmd {
			return exec.CommandContext(c, "tar", "-xpf", "-", "-C", rootfsDir)
		},
	)
	if exportErr != nil && tarErr != nil {
		return fmt.Errorf("rootfs export/unpack failed (export=%s; tar=%s): %w", exportStderr, tarStderr, sandboxStartError(ctx, errors.Join(exportErr, tarErr)))
	}
	if exportErr != nil {
		return fmt.Errorf("docker export failed (%s): %w", exportStderr, sandboxStartError(ctx, exportErr))
	}
	if tarErr != nil {
		return fmt.Errorf("tar rootfs unpack failed (%s): %w", tarStderr, sandboxStartError(ctx, tarErr))
	}
	return nil
}

func resolveContainerCgroupDir(pid int) (string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", fmt.Errorf("read /proc/%d/cgroup: %w: %w", pid, ErrCgroupUnavailable, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			clean := path.Clean("/" + strings.TrimPrefix(rel, "/"))
			return filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(clean, "/")), nil
		}
	}
	return "", fmt.Errorf("container pid %d missing cgroup v2 entry: %w", pid, ErrCgroupUnavailable)
}

func delegateContainerCgroupToUID1000(cgroupDir string) error {
	if err := VerifyCgroupRoot(cgroupDir); err != nil {
		return err
	}
	required, optional := delegatedCgroupTargets(cgroupDir)
	for _, target := range required {
		if err := os.Chown(target, 1000, 1000); err != nil {
			return fmt.Errorf("delegate %s to uid 1000: %w: %w", target, ErrCgroupUnavailable, err)
		}
	}
	for _, target := range optional {
		if err := os.Chown(target, 1000, 1000); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("delegate %s to uid 1000: %w: %w", target, ErrCgroupUnavailable, err)
		}
	}
	return nil
}

// Start launches the pinned image under runc with G7–G10 confinement and
// delegates the container's cgroup v2 control files to UID 1000:1000 when
// CodeMode.ExecPython is enabled.
func (r DelegatedRunc) Start(ctx context.Context, s Isolation) (Instance, error) {
	if err := validateDelegatedIsolation(s); err != nil {
		return nil, err
	}
	runcBin := r.RuncPath
	if runcBin == "" {
		runcBin = "runc"
	}
	if _, err := exec.LookPath(runcBin); err != nil {
		return nil, fmt.Errorf("locate runc binary %q: %w: %w", runcBin, ErrSandbox, err)
	}
	dockerBin := r.DockerPath
	if dockerBin == "" {
		dockerBin = "docker"
	}
	if _, err := exec.LookPath(dockerBin); err != nil {
		return nil, fmt.Errorf("locate docker binary %q: %w: %w", dockerBin, ErrSandbox, err)
	}
	// One deadline covers the whole start-up: neither the image export nor the
	// wait for the container outlives the lease or the box's own deadline.
	startup, cancel := context.WithDeadline(ctx, dockerStartupDeadline(time.Now(), s.Lease, s.Deadline))
	defer cancel()
	if cause := context.Cause(startup); cause != nil {
		return nil, sandboxStartError(startup, cause)
	}
	parent := r.CgroupParent
	if parent == "" {
		parent = "/agent-tether"
	}
	if err := ensureCgroupParentDelegation(parent); err != nil {
		return nil, err
	}

	bundleDir, err := os.MkdirTemp("", "agent-tether-runc-")
	if err != nil {
		return nil, fmt.Errorf("create OCI bundle dir: %w: %w", ErrSandbox, err)
	}
	cleanupBundle := true
	defer func() {
		if cleanupBundle {
			_ = os.RemoveAll(bundleDir)
		}
	}()
	// Allow UID 1000 traversal into rootfs.
	if err := os.Chmod(bundleDir, 0755); err != nil {
		return nil, fmt.Errorf("chmod OCI bundle dir: %w: %w", ErrSandbox, err)
	}
	rootfsDir := filepath.Join(bundleDir, "rootfs")
	if err := os.Mkdir(rootfsDir, 0755); err != nil {
		return nil, fmt.Errorf("create OCI rootfs dir: %w: %w", ErrSandbox, err)
	}
	if err := exportPinnedImageRootfs(startup, dockerBin, s.Image, rootfsDir); err != nil {
		return nil, err
	}

	name := "tether-" + uuid.NewString()
	specRaw, err := buildDelegatedOCISpec(s, name, parent, runtime.GOARCH)
	if err != nil {
		return nil, fmt.Errorf("build OCI spec: %w: %w", ErrSandbox, err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "config.json"), specRaw, 0600); err != nil {
		return nil, fmt.Errorf("write OCI config.json: %w: %w", ErrSandbox, err)
	}

	cgroupsPath := path.Clean("/" + strings.TrimPrefix(parent, "/") + "/" + name)
	cgroupDir := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cgroupsPath, "/"))
	if err := os.Mkdir(cgroupDir, 0755); err != nil {
		return nil, fmt.Errorf("create container cgroup %s: %w: %w", cgroupDir, ErrCgroupUnavailable, err)
	}
	cleanupCgroup := true
	defer func() {
		if cleanupCgroup {
			_ = os.Remove(cgroupDir)
		}
	}()
	if s.CodeMode != nil && s.CodeMode.ExecPython {
		if err := delegateContainerCgroupToUID1000(cgroupDir); err != nil {
			return nil, err
		}
	}
	baselineOOM, ok := ReadAttemptOOMKillCount(cgroupDir)
	if !ok {
		return nil, fmt.Errorf("read baseline attempt memory.events.local in %s: %w", cgroupDir, ErrCgroupUnavailable)
	}

	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("open %s stdin pipe: %w: %w", name, ErrSandbox, err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, fmt.Errorf("open %s stdout pipe: %w: %w", name, ErrSandbox, err)
	}

	pidFile := filepath.Join(bundleDir, "container.pid")
	logFile := filepath.Join(bundleDir, "runc-run.log")
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("open %s: %w: %w", os.DevNull, ErrSandbox, err)
	}
	// Run attached with --keep so runc returns the container init's actual exit
	// status (including 137 for SIGKILL) while keeping the cgroup alive long
	// enough to snapshot non-hierarchical OOM counters before delete.
	runCmd := r.runcCommand(context.Background(), runcBin, "--log", logFile, "run", "--keep", "--bundle", bundleDir, "--pid-file", pidFile, name)
	runCmd.Stdin = inR
	runCmd.Stdout = outW
	runCmd.Stderr = devNull
	startErr := runCmd.Start()
	_ = devNull.Close()
	_ = inR.Close()
	_ = outW.Close()
	if startErr != nil {
		_ = inW.Close()
		_ = outR.Close()
		logBytes, _ := os.ReadFile(logFile)
		return nil, fmt.Errorf("runc run %s (%s): %w: %w", name, strings.TrimSpace(string(logBytes)), ErrSandbox, startErr)
	}

	inst := &runcInstance{
		name:        name,
		runcBin:     runcBin,
		rootDir:     r.RootDir,
		bundleDir:   bundleDir,
		cgroupDir:   cgroupDir,
		baselineOOM: baselineOOM,
		stdin:       inW,
		stdout:      outR,
		grace:       s.Grace,
		done:        make(chan struct{}),
		killRun:     runCmd.Process.Kill,
	}
	go func() {
		waitErr := runCmd.Wait()
		code, hasCode := waitExitCode(runCmd.ProcessState, waitErr)
		inst.mu.Lock()
		inst.waitErr = waitErr
		inst.exitCode = code
		inst.hasExitCode = hasCode
		inst.snapshotAttemptOOMLocked()
		inst.mu.Unlock()
		close(inst.done)
	}()

	cleanupBundle = false
	cleanupCgroup = false
	if err := r.waitForRunning(startup, inst, logFile, resolveContainerCgroupDir); err != nil {
		return nil, err
	}
	return inst, nil
}
