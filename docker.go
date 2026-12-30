package agenttether

import (
	"bufio"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed internal/isolation/seccomp.json
var filter []byte

var defaultDockerSocket = "/var/run/docker.sock"

// Docker launches each box through the Docker CLI with the fixed isolation
// spec from starter.go. The zero value launches DefaultProductionRuntime
// ("runsc") boxes only. A starter for host-kernel "runc" boxes is pinned with
// RequireRuntime: RuntimeRunc; whether runc may be used at all is decided by
// runtime admission (RuntimePolicy), not here.
type Docker struct {
	// RequireRuntime pins every box this starter launches to one container
	// runtime ("runsc" or "runc"). Empty pins DefaultProductionRuntime
	// ("runsc").
	RequireRuntime string

	// localSocket, when set, is the verified local unix socket every docker
	// CLI call targets; resolveLocal fills it from the caller's environment.
	localSocket string
	localOnly   bool
}

func (starter Docker) resolveIsolation(s Isolation) (Isolation, error) {
	required := starter.RequireRuntime
	if required == "" {
		required = DefaultProductionRuntime
	}
	if required != RuntimeRunsc && required != RuntimeRunc {
		return Isolation{}, ErrConfig
	}
	if err := validateIsolation(s); err != nil {
		return Isolation{}, err
	}
	if s.Runtime.Name() != required {
		return Isolation{}, fmt.Errorf("start box with runtime %q: %w: %w", s.Runtime, ErrConfig, ErrRuntimePinned)
	}
	return s, nil
}

// ErrDockerHostUnsupported reports that this process runs natively on Windows,
// where Docker boxes are not supported: the starter reaches its daemon only
// through a verified local unix socket, and Docker Desktop on Windows offers a
// named pipe.
var ErrDockerHostUnsupported = fmt.Errorf("docker boxes are not supported from a native Windows process; run on Linux or macOS: %w", errors.ErrUnsupported)

// dockerHostOS is the operating system of this process. Tests replace it.
var dockerHostOS = runtime.GOOS

// checkDockerHost refuses an unsupported host before anything looks for a
// daemon, which would only report a socket it cannot find.
func checkDockerHost() error {
	if dockerHostOS == "windows" {
		return fmt.Errorf("reach local docker daemon: %w: %w", ErrConfig, ErrDockerHostUnsupported)
	}
	return nil
}

func (d Docker) resolveLocal() (Docker, error) {
	if err := checkDockerHost(); err != nil {
		return Docker{}, err
	}
	var (
		sock string
		err  error
	)
	if d.localSocket == "" {
		sock, err = resolveLocalDockerSocket()
	} else {
		sock, err = verifyLocalUnixSocket(d.localSocket)
	}
	if err != nil {
		return Docker{}, err
	}
	d.localSocket = sock
	d.localOnly = true
	return d, nil
}

func parseLocalUnixSocketURI(rawURI string) (string, error) {
	if !strings.HasPrefix(rawURI, "unix://") {
		return "", fmt.Errorf("docker host is not a local unix socket: %w", ErrConfig)
	}
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme != "unix" || u.Host != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(rawURI, "?#") || !strings.HasPrefix(u.Path, "/") || strings.ContainsRune(u.Path, 0) {
		return "", fmt.Errorf("invalid local unix socket URI: %w", ErrConfig)
	}
	return u.Path, nil
}

func verifyLocalUnixSocket(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return "", fmt.Errorf("docker socket path must be an absolute path: %w", ErrConfig)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve local docker socket: %w", ErrConfig)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat local docker socket: %w", ErrConfig)
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return "", fmt.Errorf("docker endpoint is not a local unix socket: %w", ErrConfig)
	}
	return resolved, nil
}

func dockerConfigDir() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("DOCKER_CONFIG")); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("locate docker config directory: %w", ErrConfig)
	}
	return filepath.Join(home, ".docker"), nil
}

func resolveDockerContextHost(configDir, ctxName string) (string, error) {
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(ctxName)))
	metaPath := filepath.Join(configDir, "contexts", "meta", sum, "meta.json")
	b, err := os.ReadFile(metaPath)
	if err != nil {
		return "", fmt.Errorf("read docker context %q metadata: %w: %w", ctxName, ErrConfig, err)
	}
	var meta struct {
		Endpoints map[string]struct {
			Host string `json:"Host"`
		} `json:"Endpoints"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", fmt.Errorf("decode docker context %q metadata: %w: %w", ctxName, ErrConfig, err)
	}
	ep, ok := meta.Endpoints["docker"]
	if !ok || strings.TrimSpace(ep.Host) == "" {
		return "", fmt.Errorf("docker context %q has no docker endpoint: %w", ctxName, ErrConfig)
	}
	return strings.TrimSpace(ep.Host), nil
}

func resolveLocalDockerSocket() (string, error) {
	if host := strings.TrimSpace(os.Getenv("DOCKER_HOST")); host != "" {
		path, err := parseLocalUnixSocketURI(host)
		if err != nil {
			return "", err
		}
		return verifyLocalUnixSocket(path)
	}
	activeContext := strings.TrimSpace(os.Getenv("DOCKER_CONTEXT"))
	configDir, err := dockerConfigDir()
	if err != nil {
		return "", err
	}
	if activeContext == "" {
		cfgPath := filepath.Join(configDir, "config.json")
		b, readErr := os.ReadFile(cfgPath)
		if readErr == nil {
			var cfg struct {
				CurrentContext string `json:"currentContext"`
			}
			if jsonErr := json.Unmarshal(b, &cfg); jsonErr != nil {
				return "", fmt.Errorf("decode docker config %q: %w: %w", cfgPath, ErrConfig, jsonErr)
			}
			activeContext = strings.TrimSpace(cfg.CurrentContext)
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return "", fmt.Errorf("read docker config %q: %w: %w", cfgPath, ErrConfig, readErr)
		}
	}
	if activeContext == "" || activeContext == "default" {
		return verifyLocalUnixSocket(defaultDockerSocket)
	}
	host, err := resolveDockerContextHost(configDir, activeContext)
	if err != nil {
		return "", err
	}
	path, err := parseLocalUnixSocketURI(host)
	if err != nil {
		return "", err
	}
	return verifyLocalUnixSocket(path)
}

func createIsolatedDockerConfig() (string, error) {
	dir, err := os.MkdirTemp("", "agent-tether-docker-")
	if err != nil {
		return "", fmt.Errorf("create docker config directory: %w: %w", ErrSandbox, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}\n"), 0600); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("write isolated docker config: %w: %w", ErrSandbox, err)
	}
	return dir, nil
}

func dockerEnv(environ []string, socketPath, configDir string) []string {
	out := make([]string, 0, len(environ)+2)
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONFIG",
			"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY":
			continue
		}
		out = append(out, kv)
	}
	if socketPath != "" {
		out = append(out, "DOCKER_HOST=unix://"+socketPath)
	}
	if configDir != "" {
		out = append(out, "DOCKER_CONFIG="+configDir)
	}
	return out
}

func dockerCommand(ctx context.Context, localSocket, configDir string, args ...string) *exec.Cmd {
	return dockerCommandAt(ctx, "docker", localSocket, configDir, args...)
}

// dockerCommandAt is dockerCommand for a docker binary at another path.
func dockerCommandAt(ctx context.Context, bin, localSocket, configDir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+2)
	if localSocket != "" {
		fullArgs = append(fullArgs, "--host=unix://"+localSocket)
	}
	if configDir != "" {
		fullArgs = append(fullArgs, "--config="+configDir)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, bin, fullArgs...)
	cmd.Env = dockerEnv(os.Environ(), localSocket, configDir)
	return cmd
}

type dockerInstance struct {
	name        string
	localSocket string
	configDir   string
	cmd         *exec.Cmd
	cancel      context.CancelFunc
	stdin       io.WriteCloser
	stdout      io.ReadCloser
	started     time.Time
	grace       time.Duration
	done        chan struct{}
	waitErr     error
	once        sync.Once
	err         error
}

func (d *dockerInstance) Name() string                { return d.name }
func (d *dockerInstance) Read(b []byte) (int, error)  { return d.stdout.Read(b) }
func (d *dockerInstance) Write(b []byte) (int, error) { return d.stdin.Write(b) }
func (d *dockerInstance) OOMKilled(ctx context.Context) (bool, int, error) {
	if d.done != nil {
		waitCtx, cancelWait := exitWaitContext(ctx, d.grace)
		select {
		case <-d.done:
		case <-waitCtx.Done():
		}
		cancelWait()
	}
	return confirmedOOM(ctx, d.name, d.started, d.grace, d.localSocket)
}

func (d *dockerInstance) Close() error {
	d.once.Do(func() {
		defer func() {
			if d.configDir != "" {
				_ = os.RemoveAll(d.configDir)
			}
		}()
		_ = d.stdin.Close()
		_ = d.stdout.Close()
		select {
		case <-d.done:
		case <-time.After(d.grace):
			if d.cancel != nil {
				d.cancel()
			}
			if d.cmd.Process != nil {
				_ = d.cmd.Process.Kill()
			}
			<-d.done
		}
		if d.cancel != nil {
			d.cancel()
		}
		d.err = d.waitErr
		if d.err != nil {
			if rmErr := forceRemoveDockerContainer(d.grace, d.localSocket, d.configDir, d.name); rmErr != nil {
				d.err = errors.Join(d.err, rmErr)
			}
		}
	})
	return d.err
}

func (starter Docker) Start(ctx context.Context, s Isolation) (Instance, error) {
	s, err := starter.resolveIsolation(s)
	if err != nil {
		return nil, err
	}
	if s.CodeMode != nil {
		if _, err := validatedScratchBytes(s.CodeMode.ScratchBytes); err != nil {
			return nil, err
		}
		if s.CodeMode.ExecPython {
			return nil, fmt.Errorf("docker CLI provides no writable cgroup v2 delegation for exec_python (use DelegatedRunc): %w", ErrCgroupUnavailable)
		}
	}
	// Every docker CLI call below targets only the verified local daemon
	// socket with an isolated client config, so caller contexts, proxies and
	// credential helpers cannot redirect or observe the launch.
	local, err := starter.resolveLocal()
	if err != nil {
		return nil, err
	}
	socket := local.localSocket
	configDir, err := createIsolatedDockerConfig()
	if err != nil {
		return nil, err
	}
	keepConfig := false
	defer func() {
		if !keepConfig {
			_ = os.RemoveAll(configDir)
		}
	}()
	// Refuse before creating anything when the daemon cannot run the box
	// with every isolation layer the spec asks for.
	startup, cancel := dockerStartupContext(ctx, s.Lease, s.Deadline)
	defer cancel()
	err = checkDaemonRuntime(startup, s.Runtime.Name(), func(ctx context.Context) ([]byte, error) {
		return dockerRuntimes(ctx, socket, configDir)
	})
	if err != nil {
		return nil, err
	}
	if err := verifyNativePlatform(startup, socket, configDir, s.Image); err != nil {
		return nil, err
	}
	if cause := context.Cause(startup); cause != nil {
		return nil, sandboxStartError(startup, cause)
	}
	dir, err := os.MkdirTemp("", "agent-tether-")
	if err != nil {
		return nil, fmt.Errorf("create filter directory: %w: %w", ErrSandbox, err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "seccomp.json")
	if err = os.WriteFile(path, filter, 0600); err != nil {
		return nil, fmt.Errorf("write container profile: %w: %w", ErrSandbox, err)
	}
	check, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read container profile: %w: %w", ErrSandbox, err)
	}
	if sha256.Sum256(check) != sha256.Sum256(filter) {
		return nil, fmt.Errorf("container profile changed before launch: %w", ErrSandbox)
	}
	name := "tether-" + uuid.NewString()

	// Subscribe to Docker events with --since replay before starting the container
	// so even a delayed subscription receives the container's start/die event.
	startedAt := time.Now().UTC()
	evCmd := dockerCommand(startup, socket, configDir, "events",
		"--since", formatDockerEventTimestamp(startedAt.Add(-startEventSinceSkewMargin)),
		"--filter", "container="+name,
		"--filter", "event=start",
		"--filter", "event=die",
		"--format", "{{.Action}}",
	)
	evStdout, err := evCmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open docker events pipe: %w: %w", ErrSandbox, err)
	}
	if err = evCmd.Start(); err != nil {
		return nil, fmt.Errorf("start docker events: %w", sandboxStartError(startup, err))
	}

	evReady := make(chan error, 1)
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		scan := bufio.NewScanner(evStdout)
		for scan.Scan() {
			switch strings.ToLower(strings.TrimSpace(scan.Text())) {
			case "start":
				evReady <- nil
				return
			case "die":
				evReady <- ErrSandbox
				return
			}
		}
		err := scan.Err()
		if err == nil {
			err = io.EOF
		}
		evReady <- err
	}()
	defer func() {
		cancel()
		<-evDone
		_ = evCmd.Wait()
	}()

	// Decouple the worker process lifetime from Start's ctx so cancelling a startup
	// or warm-pool refill context after Start returns cannot kill a running worker,
	// and tie it to s.Deadline and Instance.Close so D7 lease renewals outlive the
	// initial grant.
	procCtx, cancelProc := context.WithDeadline(context.Background(), s.Deadline)
	cmd := dockerCommand(procCtx, socket, configDir, workerArgs(s, name, path)...)
	stdin, err := workerInput(cmd, s.Grace)
	if err != nil {
		cancelProc()
		return nil, err
	}
	stdout, output, err := os.Pipe()
	if err != nil {
		cancelProc()
		stdin.Close()
		return nil, fmt.Errorf("open %s output: %w: %w", name, ErrSandbox, err)
	}
	// Own the read end so Wait cannot truncate queued terminal frames.
	cmd.Stdout = output
	defer output.Close()
	d := &dockerInstance{done: make(chan struct{}), name: name, localSocket: socket, configDir: configDir, cmd: cmd, cancel: cancelProc, stdin: stdin, stdout: stdout, grace: s.Grace, started: startedAt}
	if err = cmd.Start(); err != nil {
		err = sandboxStartError(procCtx, err)
		cancelProc()
		stdin.Close()
		stdout.Close()
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	// The instance now owns the isolated config and removes it on Close.
	keepConfig = true
	go func() { d.waitErr = cmd.Wait(); close(d.done) }()

	inspectRunning := func(qCtx context.Context) (running, matched bool, err error) {
		inspectCmd := dockerCommand(qCtx, socket, configDir, "inspect", "--format", "{{.State.Running}} {{.HostConfig.Runtime}} {{.Image}}", name)
		inspectCmd.WaitDelay = time.Second
		out, ierr := inspectCmd.Output()
		if ierr != nil {
			return false, false, ierr
		}
		got := strings.TrimSpace(string(out))
		if !strings.HasPrefix(got, "true ") {
			return false, false, nil
		}
		return true, got == "true "+s.Runtime.Name()+" "+s.Image, nil
	}

	if err := waitForStartEvent(startup, evReady, d.done, inspectRunning); err != nil {
		closeErr := d.Close()
		if errors.Is(err, errStartupProcessExited) {
			return nil, fmt.Errorf("container %s exited during startup: %w", name, joinSecondary(ErrSandbox, closeErr))
		}
		if errors.Is(err, ErrSandbox) {
			return nil, fmt.Errorf("runtime, image, or startup mismatch on %s: %w", name, joinSecondary(err, closeErr))
		}
		return nil, fmt.Errorf("wait for %s start event: %w", name, joinSecondary(sandboxStartError(startup, err), closeErr))
	}
	return d, nil
}

func dockerStartupDeadline(now time.Time, lease time.Duration, deadline time.Time) time.Time {
	d := now.Add(lease)
	if !deadline.IsZero() && deadline.Before(d) {
		return deadline
	}
	return d
}

// dockerStartupContext bounds a start-up by dockerStartupDeadline. It sets no
// timer of its own unless that ends before ctx does: with two timers for one
// instant, which one fires first would decide the error's cause.
func dockerStartupContext(ctx context.Context, lease time.Duration, deadline time.Time) (context.Context, context.CancelFunc) {
	d := dockerStartupDeadline(time.Now(), lease, deadline)
	if cur, ok := ctx.Deadline(); ok && !d.Before(cur) {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, d)
}

// workerArgs is the fixed docker CLI argument list for one box.
func workerArgs(s Isolation, name, policy string) []string {
	return buildConfinementSpec(s, name, s.Runtime.Name(), true).cliRunArgs(policy)
}

// workerCommand is the docker run command for one box against the caller's
// default daemon endpoint; Docker.Start uses dockerCommand with the verified
// local socket and an isolated config instead.
func workerCommand(ctx context.Context, s Isolation, name, policy string) *exec.Cmd {
	return dockerCommand(ctx, "", "", workerArgs(s, name, policy)...)
}

// ErrPlatform reports a Docker daemon or image that is not native Linux on a
// supported architecture. Docker Desktop on macOS runs every box in its Linux
// VM; an emulated image or a Windows-container daemon is refused rather than run with weaker or unverified confinement (G7).
var ErrPlatform = errors.New("docker daemon and image must share a native linux/arm64 or linux/amd64 platform")

// PlatformError names the daemon and image platforms that failed the native
// Linux check. Image is empty when the daemon itself is unsupported.
type PlatformError struct{ Daemon, Image string }

func (e *PlatformError) Error() string {
	if e.Image == "" {
		return fmt.Sprintf("docker daemon platform %q is not linux/arm64 or linux/amd64", e.Daemon)
	}
	return fmt.Sprintf("image platform %q differs from docker daemon platform %q; build the image with ARCH set to the daemon architecture", e.Image, e.Daemon)
}

func (e *PlatformError) Unwrap() error { return ErrPlatform }

// DockerArch returns the native architecture ("arm64" or "amd64") of the Linux
// Docker daemon the docker CLI is configured for. On macOS this is the
// Docker Desktop VM, which can differ from runtime.GOARCH; pass the result
// to BuiltinForArch so the policy matches the runner inside the image.
//
// The query goes only to the verified local daemon socket, with an isolated
// client config, exactly as Docker.Start reaches the daemon.
func DockerArch(ctx context.Context) (string, error) {
	if err := checkDockerHost(); err != nil {
		return "", err
	}
	socket, err := resolveLocalDockerSocket()
	if err != nil {
		return "", err
	}
	configDir, err := createIsolatedDockerConfig()
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(configDir)
	return dockerArch(ctx, socket, configDir)
}

// BuiltinForDocker is Builtin bound to the architecture of the Docker daemon
// that will run the profile instead of the host's. See Registry.DockerProfile.
func BuiltinForDocker(ctx context.Context, id string, rt AdmittedRuntime, label string, cfg Config) (Profile, error) {
	return builtinRegistry.DockerProfile(ctx, id, rt, label, cfg)
}

// DockerProfile resolves a registered profile for the Docker daemon that will
// run it. On macOS the runner runs in the Docker Desktop Linux VM,
// whose architecture can differ from the host's, so every entry point that
// starts profiles with the Docker starter binds the policy here. ctx bounds
// the daemon query; an unreachable or unsupported daemon is an unavailable
// isolated worker (ErrSandbox), as the same probe inside Docker.Start reports.
func (r *Registry) DockerProfile(ctx context.Context, id string, rt AdmittedRuntime, label string, cfg Config, opts ...ProfileOption) (Profile, error) {
	arch, err := dockerTargetArch(ctx)
	if err != nil {
		return Profile{}, err
	}
	return r.ProfileForArch(id, rt, label, arch, cfg, opts...)
}

// dockerTargetArch is DockerArch with the failure classified for callers.
// Tests replace it to stand in for a daemon.
var dockerTargetArch = func(ctx context.Context) (string, error) {
	arch, err := DockerArch(ctx)
	if err != nil {
		return "", fmt.Errorf("query docker daemon architecture: %w", sandboxStartError(ctx, err))
	}
	return arch, nil
}

func dockerArch(ctx context.Context, socket, configDir string) (string, error) {
	daemon, err := dockerQuery(ctx, socket, configDir, "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
	if err != nil {
		return "", err
	}
	switch daemon {
	case "linux/arm64":
		return "arm64", nil
	case "linux/amd64":
		return "amd64", nil
	}
	return "", &PlatformError{Daemon: daemon}
}

// verifyNativePlatform refuses an image the daemon would run under emulation.
// Docker only warns on a platform mismatch, and an emulated runner is not the
// process the seccomp policy and runner checks were written for (G7).
func verifyNativePlatform(ctx context.Context, socket, configDir, image string) error {
	arch, err := dockerArch(ctx, socket, configDir)
	if err != nil {
		return err
	}
	got, err := dockerQuery(ctx, socket, configDir, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image)
	if err != nil {
		return err
	}
	if want := "linux/" + arch; got != want {
		return &PlatformError{Daemon: want, Image: got}
	}
	return nil
}

func dockerQuery(ctx context.Context, socket, configDir string, args ...string) (string, error) {
	cmd := dockerCommand(ctx, socket, configDir, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("query docker %s platform: %w", args[0], sandboxStartError(ctx, err))
	}
	return strings.TrimSpace(string(out)), nil
}

// sandboxStartError labels a failure during sandbox startup with ErrSandbox
// once, except when the caller cancelled ctx (preserving the caller's cause,
// custom causes included) or when the primary failure is ErrConfig. A deadline
// that expired while starting the sandbox keeps both ErrSandbox and its cause.
func sandboxStartError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	err = withContextCause(ctx, err)
	if errors.Is(ctx.Err(), context.Canceled) {
		return err
	}
	primary := primaryFailure(err)
	if errors.Is(primary, ErrConfig) || errors.Is(primary, ErrSandbox) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrSandbox, err)
}

// withContextCause joins why ctx ended to the failure err of a command run
// under it. A command killed for its context reports only the signal.
func withContextCause(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); err != nil && cause != nil && !errors.Is(err, cause) {
		return errors.Join(cause, err)
	}
	return err
}
