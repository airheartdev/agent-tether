package agenttether

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// RuntimeInsecureDev marks a local developer runtime that provides no
// container, network, seccomp, or Landlock isolation. Production configs refuse it.
const RuntimeInsecureDev = "insecure-dev"

// ProductionEnvVar disables insecure-dev globally whenever it is present in the
// process environment (regardless of value, including empty or unrecognized
// values), even if ConfirmInsecureDev or AllowInsecureDev is set in code.
const ProductionEnvVar = "AGENT_TETHER_PRODUCTION"

// ErrInsecureDev reports an attempt to use insecure-dev where it is forbidden.
var ErrInsecureDev = errors.New("insecure-dev runtime is forbidden in production configurations")

// ErrDevLimits reports memory, tmpfs, PID, CPU or frame limits configured for
// the insecure-dev runtime, which has no container to apply them to.
var ErrDevLimits = errors.New("insecure-dev runtime cannot apply configured box limits")

// ErrOOMEvidenceUnavailable reports that the active runtime has no container
// daemon or cgroup memory counter to inspect OOM termination evidence (G9
// exception in insecure-dev mode).
var ErrOOMEvidenceUnavailable = fmt.Errorf("OOM evidence unavailable in insecure-dev runtime: %w", errors.ErrUnsupported)

// LinuxVM describes a local Docker-compatible Linux VM endpoint on a developer laptop.
type LinuxVM struct {
	Provider   string
	DockerHost string
}

// DetectLinuxVM looks for a local Linux VM container runtime (Docker Desktop,
// Colima, Lima, OrbStack, or Rancher Desktop) on macOS or Linux. On Windows it
// reports a Docker Desktop named pipe, which the Docker starter cannot use
// (ErrDockerHostUnsupported).
func DetectLinuxVM() (LinuxVM, bool) {
	home, _ := os.UserHomeDir()
	return detectLinuxVM(runtime.GOOS, home, os.Getenv("DOCKER_HOST"), os.Stat)
}

func detectLinuxVM(goos, home, dockerHost string, stat func(string) (os.FileInfo, error)) (LinuxVM, bool) {
	if host := strings.TrimSpace(dockerHost); host != "" {
		return LinuxVM{Provider: "env", DockerHost: host}, true
	}
	type candidate struct {
		provider string
		path     string
		host     string
	}
	var candidates []candidate
	switch goos {
	case "darwin":
		if home != "" {
			candidates = append(candidates,
				candidate{"colima", filepath.Join(home, ".colima", "default", "docker.sock"), "unix://" + filepath.Join(home, ".colima", "default", "docker.sock")},
				candidate{"colima", filepath.Join(home, ".config", "colima", "default", "docker.sock"), "unix://" + filepath.Join(home, ".config", "colima", "default", "docker.sock")},
				candidate{"lima", filepath.Join(home, ".lima", "docker", "sock", "docker.sock"), "unix://" + filepath.Join(home, ".lima", "docker", "sock", "docker.sock")},
				candidate{"lima", filepath.Join(home, ".lima", "default", "sock", "docker.sock"), "unix://" + filepath.Join(home, ".lima", "default", "sock", "docker.sock")},
				candidate{"orbstack", filepath.Join(home, ".orbstack", "run", "docker.sock"), "unix://" + filepath.Join(home, ".orbstack", "run", "docker.sock")},
				candidate{"docker-desktop", filepath.Join(home, ".docker", "run", "docker.sock"), "unix://" + filepath.Join(home, ".docker", "run", "docker.sock")},
				candidate{"rancher-desktop", filepath.Join(home, ".rd", "docker.sock"), "unix://" + filepath.Join(home, ".rd", "docker.sock")},
			)
		}
		candidates = append(candidates, candidate{"docker-desktop", "/var/run/docker.sock", "unix:///var/run/docker.sock"})
	case "windows":
		candidates = append(candidates,
			candidate{"docker-desktop", `\\.\pipe\docker_engine`, "npipe:////./pipe/docker_engine"},
			candidate{"docker-desktop", `\\.\pipe\dockerDesktopLinuxEngine`, "npipe:////./pipe/dockerDesktopLinuxEngine"},
		)
	default:
		candidates = append(candidates, candidate{"docker", "/var/run/docker.sock", "unix:///var/run/docker.sock"})
	}
	for _, c := range candidates {
		if _, err := stat(c.path); err == nil {
			return LinuxVM{Provider: c.provider, DockerHost: c.host}, true
		}
	}
	return LinuxVM{}, false
}

// DigestFile returns the sha256:<hex> digest of a local file for Config.Image pinning.
func DigestFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}

// InsecureDevOptions configures local developer execution without Linux confinement.
type InsecureDevOptions struct {
	// ConfirmInsecureDev must be set to true to construct an InsecureDevStarter.
	ConfirmInsecureDev bool
	// Executable is the local CLI binary or script to execute.
	Executable string
	// Args overrides arguments passed to Executable.
	Args []string
	// Env appends explicit allowlisted non-secret variables (such as LANG, LC_*,
	// TERM, COLORTERM, NO_COLOR, FORCE_COLOR, TZ, COLUMNS, LINES, DEBUG, LOG_LEVEL,
	// RUST_LOG) to the sanitized child environment. Any other variable—including
	// credentials, home/temp directories, or provider/CLI configuration—is rejected
	// with ErrConfig on all platforms.
	Env []string
	// RelayCommand optionally overrides the native MCP stdio relay command and arguments
	// configured for claude and codex profiles. When empty, InsecureDevStarter uses a
	// shipped sibling agent-tether-dev-relay binary or builds cmd/agent-tether-dev-relay
	// (backed by RunDevRelay) in a private directory bounded by attempt cancellation.
	RelayCommand []string
	// WarningWriter receives a startup banner noting that isolation is disabled. Defaults to os.Stderr.
	WarningWriter io.Writer
	// Route overrides the accepted loopback HTTP inference path (defaults to the profile's policy path).
	Route string
	// Query overrides the expected query string (defaults to the profile's policy query).
	Query string
	// CredentialHeader and CredentialValue override the placeholder credential checked by the loopback listener.
	CredentialHeader string
	CredentialValue  string
}

// InsecureDevStarter launches local attempts on macOS or Linux without container,
// network, seccomp, or Landlock isolation. It is refused by production configs.
// Running natively on Windows is unsupported for now; see README.md.
type InsecureDevStarter struct {
	opts InsecureDevOptions
	// warnMu serializes the writes concurrent starts make to WarningWriter.
	warnMu sync.Mutex
}

// NewInsecureDevStarter constructs a local developer starter. It fails with ErrConfig
// and ErrInsecureDev unless ConfirmInsecureDev is true and AGENT_TETHER_PRODUCTION is unset.
func NewInsecureDevStarter(opts InsecureDevOptions) (*InsecureDevStarter, error) {
	if _, err := (RuntimePolicy{AllowInsecureDev: opts.ConfirmInsecureDev}).Admit(RuntimeInsecureDev); err != nil {
		return nil, err
	}
	// The loopback listener accepts only the credential headers the box
	// runner does; any other override would never match a request.
	if opts.CredentialHeader != "" && !ValidCredentialHeader(opts.CredentialHeader) {
		return nil, fmt.Errorf("%w: insecure-dev credential header %q is not Authorization or X-Api-Key", ErrConfig, opts.CredentialHeader)
	}
	if opts.CredentialValue != "" && !validCredential("X-Api-Key", opts.CredentialValue) {
		return nil, fmt.Errorf("%w: insecure-dev credential value is blank or holds a control character", ErrConfig)
	}
	safeEnv, err := validateDevEnv(opts.Env)
	if err != nil {
		return nil, err
	}
	opts.Env = safeEnv
	opts.Args = append([]string(nil), opts.Args...)
	opts.RelayCommand = append([]string(nil), opts.RelayCommand...)
	if opts.WarningWriter == nil {
		opts.WarningWriter = os.Stderr
	}
	return &InsecureDevStarter{opts: opts}, nil
}

// InsecureDevProfile constructs a Profile using a builtin policy and InsecureDevStarter.
// rt must be the insecure-dev runtime, admitted by a RuntimePolicy whose
// AllowInsecureDev is set; that admission and the starter's ConfirmInsecureDev
// are the two opt-ins insecure-dev needs.
func InsecureDevProfile(id string, rt AdmittedRuntime, label string, cfg Config, starter *InsecureDevStarter) (Profile, error) {
	if starter == nil || !starter.opts.ConfirmInsecureDev || !rt.unisolated() || rt.launchable() != nil {
		return Profile{}, errors.Join(ErrConfig, ErrInsecureDev)
	}
	p, digest, err := LoadPolicy(id)
	if err != nil {
		return Profile{}, err
	}
	if len(p.LocalTools) > 0 {
		return Profile{}, fmt.Errorf("%w: %w: insecure-dev does not run code-mode profile %q", ErrConfig, ErrProgramConfinement, id)
	}
	if label == "" || cfg.Validate() != nil {
		return Profile{}, ErrConfig
	}
	return Profile{
		ID:      id,
		Policy:  digest,
		Runtime: rt,
		Config:  cfg,
		Codec:   &wireCodec{policy: p, label: label, devMode: true},
		Starter: starter,
	}, nil
}

type devTree interface {
	Terminate() (bool, error)
	WaitTreeGone(timeout time.Duration) error
	Close() error
}

var (
	devRemoveAll       = os.RemoveAll
	devTreeWaitTimeout = 2 * time.Second
	devStartProcess    = func(cmd *exec.Cmd) (devTree, error) {
		return devStartCommand(cmd)
	}
)

func removeDevWorkDir(dir string) error {
	if dir == "" {
		return nil
	}
	if err := devRemoveAll(dir); err != nil {
		return fmt.Errorf("remove dev workdir %s: %w", dir, err)
	}
	return nil
}

func removeDevFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove staged dev file %s: %w", path, err)
	}
	return nil
}

func waitWindowsJobTreeGone(timeout time.Duration, query func() (uint32, error), terminate func() error) error {
	deadline := time.Now().Add(timeout)
	var lastTermErr error
	for {
		active, err := query()
		if err != nil {
			return fmt.Errorf("query Windows job object accounting: %w", err)
		}
		if active == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			timeoutErr := fmt.Errorf("dev process tree still has %d active process(es) after %s: %w", active, timeout, context.DeadlineExceeded)
			return joinSecondary(timeoutErr, lastTermErr)
		}
		if termErr := terminate(); termErr != nil {
			lastTermErr = fmt.Errorf("terminate Windows job object: %w", termErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *InsecureDevStarter) Start(ctx context.Context, iso Isolation) (Instance, error) {
	if s == nil || !s.opts.ConfirmInsecureDev || !iso.Runtime.unisolated() || iso.Runtime.launchable() != nil {
		return nil, errors.Join(ErrConfig, ErrInsecureDev)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateIsolationBounds(iso); err != nil {
		return nil, err
	}
	// There is no container here to confine, and the dev loop speaks the
	// default frame limit, so a configured box limit cannot be honoured.
	if !iso.Limits.usesDefaultBox() {
		return nil, fmt.Errorf("%w: %w", ErrDevLimits, ErrConfig)
	}
	if s.opts.Executable == "" {
		return nil, ErrConfig
	}
	safeEnv, err := validateDevEnv(s.opts.Env)
	if err != nil {
		return nil, err
	}

	var workDir string
	if runtime.GOOS != "windows" {
		workDir, err = os.MkdirTemp("/tmp", "atdev-")
	}
	if workDir == "" || err != nil {
		workDir, err = os.MkdirTemp("", "atdev-")
		if err != nil {
			return nil, fmt.Errorf("create dev workdir: %w", err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(workDir, 0o700); err != nil {
			return nil, joinSecondary(fmt.Errorf("chmod dev workdir: %w", err), removeDevWorkDir(workDir))
		}
	}

	stagedExec, err := stageVerifiedDevExecutable(s.opts.Executable, workDir, iso.Image)
	if err != nil {
		return nil, joinSecondary(err, removeDevWorkDir(workDir))
	}
	if s.opts.WarningWriter != nil {
		s.warnMu.Lock()
		_, _ = fmt.Fprintln(s.opts.WarningWriter, "WARNING: agent-tether running in insecure-dev mode (no container, network, seccomp, or Landlock isolation [G7], no cgroup/daemon OOM attribution [G9], and no host memory/CPU/PID/tmpfs resource limits [G10]); do not use in production.")
		s.warnMu.Unlock()
	}

	hostR, runnerW := io.Pipe()
	runnerR, hostW := io.Pipe()

	launchOpts := s.opts
	launchOpts.Executable = stagedExec
	launchOpts.Env = safeEnv
	launchOpts.Args = append([]string(nil), s.opts.Args...)
	launchOpts.RelayCommand = append([]string(nil), s.opts.RelayCommand...)
	runCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), iso.Deadline)
	inst := &devInstance{
		name:    "tether-dev-" + uuid.NewString(),
		read:    hostR,
		write:   hostW,
		workDir: workDir,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	go func() {
		var loopErr, rmErr error
		defer func() {
			inst.cleanupErr = errors.Join(loopErr, rmErr)
			close(inst.done)
		}()
		defer func() {
			rmErr = removeDevWorkDir(workDir)
		}()
		defer runnerW.Close()
		defer runnerR.Close()
		loopErr = runDevLoop(runCtx, runnerR, runnerW, workDir, iso, launchOpts)
	}()
	return inst, nil
}

// stageVerifiedDevExecutable copies srcPath into a private file inside workDir while
// computing its SHA-256 digest in a single pass, ensuring the executed binary is
// byte-for-byte identical to the verified Isolation.Image pin without TOCTOU.
func stageVerifiedDevExecutable(srcPath, workDir, wantDigest string) (string, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", fmt.Errorf("open dev executable: %w", err)
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return "", fmt.Errorf("stat dev executable: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("dev executable must be a regular file: %w", ErrConfig)
	}

	dstPath := filepath.Join(workDir, "cli"+filepath.Ext(srcPath))
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return "", fmt.Errorf("create staged dev executable: %w", err)
	}
	h := sha256.New()
	_, copyErr := io.Copy(dst, io.TeeReader(src, h))
	closeErr := dst.Close()
	if copyErr != nil {
		return "", joinSecondary(fmt.Errorf("copy dev executable: %w", copyErr), removeDevFile(dstPath))
	}
	if closeErr != nil {
		return "", joinSecondary(fmt.Errorf("close staged dev executable: %w", closeErr), removeDevFile(dstPath))
	}
	gotDigest := fmt.Sprintf("sha256:%x", h.Sum(nil))
	if gotDigest != wantDigest {
		return "", joinSecondary(fmt.Errorf("dev executable digest mismatch: %w", ErrConfig), removeDevFile(dstPath))
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dstPath, 0o500); err != nil {
			return "", joinSecondary(fmt.Errorf("chmod staged dev executable: %w", err), removeDevFile(dstPath))
		}
	}
	return dstPath, nil
}

type devInstance struct {
	name       string
	read       *io.PipeReader
	write      *io.PipeWriter
	workDir    string
	cancel     context.CancelFunc
	done       chan struct{}
	once       sync.Once
	closeErr   error
	cleanupErr error
}

func (d *devInstance) Name() string               { return d.name }
func (d *devInstance) Read(b []byte) (int, error) { return d.read.Read(b) }
func (d *devInstance) Write(b []byte) (int, error) {
	return d.write.Write(b)
}
func (d *devInstance) OOMKilled(context.Context) (bool, int, error) {
	return false, 0, ErrOOMEvidenceUnavailable
}
func (d *devInstance) Close() error {
	d.once.Do(func() {
		d.cancel()
		_ = d.write.Close()
		_ = d.read.Close()
		<-d.done
		d.closeErr = d.cleanupErr
	})
	return d.closeErr
}

// devLease is insecure-dev's adapter to the shared lease watchdog
// (BoxLease). The watchdog owns the lease and the attempt deadline; this
// adapter supplies what differs from the container runner: expiry ends the
// attempt by cancelling its context and terminating the CLI's process tree
// directly, and a cancelled parent expires the attempt.
type devLease struct {
	ctx    context.Context
	cancel context.CancelFunc
	clock  *BoxLease

	stopParent func() bool
	stopOnce   sync.Once

	mu      sync.Mutex
	expired bool
	tree    devTree
	sent    bool
}

func newDevLease(parent context.Context, lease time.Duration, nowFn func() time.Time) *devLease {
	ctx, cancel := context.WithCancel(parent)
	w := &devLease{ctx: ctx, cancel: cancel}
	if parent.Err() != nil {
		w.expire()
		lease = 0
	}
	w.clock = NewBoxLease(lease, time.Time{}, nowFn, w.expire)
	w.stopParent = context.AfterFunc(parent, w.expire)
	return w
}

// expire ends the attempt once: it terminates the attached tree and cancels
// the attempt context. A tree attached afterwards is terminated on attach.
func (w *devLease) expire() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.expired {
		return
	}
	w.expired = true
	w.terminateLocked()
	w.cancel()
}

func (w *devLease) terminateLocked() {
	if w.tree != nil {
		if killed, _ := w.tree.Terminate(); killed {
			w.sent = true
		}
	}
}

// live reports that the attempt goes on. It reads the context as well: expire
// runs on its own goroutine after a cancellation, and nothing may start before.
func (w *devLease) live() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.expired && w.ctx.Err() == nil
}

func (w *devLease) checkActive() bool {
	if !w.live() {
		return false
	}
	st := w.clock.Check()
	return !st.Expired && !st.Stopped
}

func (w *devLease) renew() bool {
	if !w.live() {
		return false
	}
	_, ok := w.clock.Renew()
	return ok
}

// setAttemptDeadline installs the attempt deadline. The watchdog renews the
// lease in the same step, which follows the renewal the start frame earns.
func (w *devLease) setAttemptDeadline(deadline time.Time) bool {
	if !w.live() {
		return false
	}
	_, ok := w.clock.SetAttemptAndRenew(deadline)
	return ok
}

func (w *devLease) attachTree(tree devTree) bool {
	w.mu.Lock()
	w.tree = tree
	if w.expired {
		w.terminateLocked()
		w.mu.Unlock()
		return false
	}
	w.mu.Unlock()
	return w.checkActive()
}

func (w *devLease) clearTree() {
	w.mu.Lock()
	w.tree = nil
	w.mu.Unlock()
}

func (w *devLease) kill() {
	w.mu.Lock()
	w.terminateLocked()
	w.mu.Unlock()
}

func (w *devLease) wasKilled() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sent
}

func (w *devLease) stop() {
	w.stopOnce.Do(func() {
		w.stopParent()
		w.clock.Stop()
		w.cancel()
	})
}

type devEmitReq struct {
	data []byte
	done chan error
}

// devEmitter serializes outbound dev-mode frames on a dedicated goroutine so
// a stalled host reader cannot block watchdog expiry, cancellation, or cleanup.
type devEmitter struct {
	ctx       context.Context
	w         io.Writer
	reqCh     chan devEmitReq
	stopCh    chan struct{}
	done      chan struct{}
	stopOut   func() bool
	inWrite   atomic.Bool
	closeOnce sync.Once
}

func newDevEmitter(ctx context.Context, w io.Writer) *devEmitter {
	e := &devEmitter{
		ctx:    ctx,
		w:      w,
		reqCh:  make(chan devEmitReq),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	if pw, ok := w.(*io.PipeWriter); ok {
		e.stopOut = context.AfterFunc(ctx, func() { _ = pw.Close() })
	}
	go func() {
		defer close(e.done)
		for {
			select {
			case req := <-e.reqCh:
				if ctx.Err() != nil {
					req.done <- ctx.Err()
					return
				}
				e.inWrite.Store(true)
				_, err := w.Write(req.data)
				e.inWrite.Store(false)
				req.done <- err
				if err != nil {
					return
				}
			case <-e.stopCh:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	return e
}

func (e *devEmitter) emit(event Event) bool {
	raw, err := json.Marshal(event)
	if err != nil {
		return false
	}
	return e.emitRaw(raw)
}

// emitRaw writes one encoded frame, refusing one over the frame limit.
func (e *devEmitter) emitRaw(raw []byte) bool {
	if len(raw) > MaxFrame {
		return false
	}
	var err error
	if e.ctx.Err() != nil {
		return false
	}
	res := make(chan error, 1)
	req := devEmitReq{data: append(raw, '\n'), done: res}
	select {
	case e.reqCh <- req:
	case <-e.ctx.Done():
		return false
	case <-e.done:
		return false
	}
	select {
	case err = <-res:
		return err == nil
	case <-e.ctx.Done():
		return false
	case <-e.done:
		return false
	}
}

func (e *devEmitter) close() {
	e.closeOnce.Do(func() {
		if e.stopOut != nil {
			e.stopOut()
		}
		close(e.stopCh)
		if e.ctx.Err() == nil {
			<-e.done
			return
		}
		if pw, ok := e.w.(*io.PipeWriter); ok {
			_ = pw.Close()
			<-e.done
			return
		}
		if !e.inWrite.Load() {
			select {
			case <-e.done:
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
}

func runDevLoop(ctx context.Context, in io.Reader, out io.Writer, workDir string, iso Isolation, opts InsecureDevOptions) (cleanupErr error) {
	return runDevLoopWithClock(ctx, in, out, workDir, iso, opts, time.Now)
}

func runDevLoopWithClock(ctx context.Context, in io.Reader, out io.Writer, workDir string, iso Isolation, opts InsecureDevOptions, nowFn func() time.Time) (cleanupErr error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	w := newDevLease(ctx, iso.Lease, nowFn)
	defer w.stop()

	emitter := newDevEmitter(w.ctx, out)
	defer emitter.close()

	fail := func(reason, category string) {
		w.kill()
		emitter.emit(Event{Kind: "failure", Reason: reason, Category: category})
	}

	lines := ReadBoxLines(in, MaxFrame, w.ctx.Done())

	var first BoxLine
	var ok bool
	select {
	case <-w.ctx.Done():
		return
	case first, ok = <-lines:
		if !ok || first.Err != nil {
			fail("start", "")
			return
		}
	}
	if !w.renew() {
		return
	}

	// The start frame is wire input, as it is for the container runner: it is
	// checked under the limits the host negotiated in it. The dev launch does
	// not pass attachment references to the CLI, so an attempt with
	// attachments is refused here as before.
	start, hasDeadline, err := DecodeStart(first.Raw)
	if err != nil || start.Protocol != ProtocolVersion || start.Runtime != RuntimeInsecureDev || start.Memory != 1<<30 || start.LeaseMillis != iso.Lease.Milliseconds() || start.Input.ValidateReferenceWithLimits(Limits{MaxModelCalls: start.MaxModelCalls, MaxOutputTokens: start.MaxOutputTokens}) != nil || len(start.Input.Attachments) > 0 {
		fail("start", "")
		return
	}
	if hasDeadline {
		attemptDeadline := time.UnixMilli(start.DeadlineMillis)
		if attemptDeadline.After(iso.Deadline) {
			fail("start", "")
			return
		}
		if !w.setAttemptDeadline(attemptDeadline) {
			return
		}
	}

	route := opts.Route
	query := opts.Query
	credHeader := opts.CredentialHeader
	credValue := opts.CredentialValue
	var policy Policy
	var hasPolicy bool
	if start.Profile == "claude" || start.Profile == "codex" {
		p, err := VerifyPolicyForArch(start.Profile, runtime.GOARCH, start.Policy)
		if err != nil {
			fail("start", "")
			return
		}
		policy = p
		hasPolicy = true
		if route == "" {
			route = p.Path
		}
		if query == "" {
			query = p.Query
		}
		if credHeader == "" {
			credHeader = p.Credential
		}
		if credValue == "" {
			credValue = p.Value
		}
	}
	if route == "" {
		route = "/v1/messages"
	}
	if credHeader == "" {
		credHeader = "X-Api-Key"
	}
	if credValue == "" {
		credValue = "placeholder"
	}

	var srvWG sync.WaitGroup
	defer srvWG.Wait()

	httpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fail("sandbox", "")
		return
	}
	defer httpListener.Close()

	var relayListener net.Listener
	var relayNet, relayAddr string
	if runtime.GOOS != "windows" {
		sockPath := filepath.Join(workDir, "t.sock")
		if ln, lerr := net.Listen("unix", sockPath); lerr == nil {
			relayListener = ln
			relayNet = "unix"
			relayAddr = sockPath
		}
	}
	if relayListener == nil {
		ln, lerr := net.Listen("tcp4", "127.0.0.1:0")
		if lerr != nil {
			fail("sandbox", "")
			return
		}
		relayListener = ln
		relayNet = "tcp4"
		relayAddr = ln.Addr().String()
	}
	defer relayListener.Close()

	srvCtx, cancelSrv := context.WithCancel(w.ctx)
	requests := make(chan BoxRequest)
	addr := httpListener.Addr().String()
	srv := &http.Server{
		Handler:        devHTTPHandler(srvCtx, addr, route, query, credHeader, credValue, requests),
		BaseContext:    func(net.Listener) context.Context { return srvCtx },
		ReadTimeout:    15 * time.Second,
		MaxHeaderBytes: 16 << 10,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	stopSrv := context.AfterFunc(srvCtx, func() { _ = srv.Close() })
	defer stopSrv()
	defer srv.Close()
	defer cancelSrv()
	srvWG.Add(2)
	go func() {
		defer srvWG.Done()
		_ = srv.Serve(httpListener)
	}()
	go func() {
		defer srvWG.Done()
		devServeTools(srvCtx, relayListener, start.Input.Tools, requests)
	}()

	cmd, err := devBuildCommand(w.ctx, start, workDir, "http://"+addr, relayNet, relayAddr, policy, hasPolicy, opts)
	if err != nil {
		fail("start", "")
		return
	}
	if !w.checkActive() {
		return
	}
	tree, err := devStartProcess(cmd)
	if err != nil {
		fail("sandbox", "")
		return
	}

	exited := make(chan error, 1)
	reaped := make(chan struct{})
	go func() {
		err := cmd.Wait()
		close(reaped)
		exited <- err
	}()

	defer func() {
		w.kill()
		<-reaped
		w.clearTree()
		if _, termErr := tree.Terminate(); termErr != nil {
			cleanupErr = errors.Join(cleanupErr, termErr)
		}
		if waitErr := tree.WaitTreeGone(devTreeWaitTimeout); waitErr != nil {
			cleanupErr = errors.Join(cleanupErr, waitErr)
		}
		if closeErr := tree.Close(); closeErr != nil {
			cleanupErr = errors.Join(cleanupErr, closeErr)
		}
	}()

	if !w.attachTree(tree) {
		return
	}

	// From here the attempt is the box loop shared with the container
	// runner. This is the dev adapter: the CLI is an unconfined host process
	// tree, killed through the lease, and its exit is read from the wait.
	hbSeq := 0
	loop := BoxAttempt[error]{
		MaxFrame: MaxFrame,
		Emit:     func(ev Event, _ int) bool { return emitter.emit(ev) },
		EmitRaw:  func(raw []byte, _ int) bool { return emitter.emitRaw(raw) },
		Frames:   lines,
		Requests: requests,
		Kill:     w.kill,
		Exited:   exited,
		ExitEvent: func(_ error, closing bool, late uint64) (Event, bool) {
			evidence, err := devExitEvidence(cmd.ProcessState, w.wasKilled())
			if err != nil {
				return Event{}, false
			}
			reason, err := evidence.Reason()
			if err != nil {
				return Event{}, false
			}
			if closing {
				return Event{Kind: "exited", Reason: reason, Evidence: &evidence, Late: &late}, true
			}
			return Event{Kind: "failure", Reason: reason, Evidence: &evidence}, true
		},
		Active: w.checkActive,
		Heartbeat: func(id int) (bool, bool) {
			if id != hbSeq+1 {
				return false, true
			}
			if !w.renew() {
				return true, false
			}
			hbSeq = id
			return true, true
		},
		Done: w.ctx.Done(),
	}
	loop.Run()
	return
}

func devExitEvidenceUnix(signaled bool, signal int, exited bool, exitCode int, sent bool) (ExitEvidence, error) {
	if signaled {
		if signal < 1 || signal > 64 {
			return ExitEvidence{}, ErrFrame
		}
		runnerSent := sent && signal == 9
		ev := ExitEvidence{Sent: &runnerSent, Signal: &signal}
		if _, err := ev.Reason(); err != nil {
			return ExitEvidence{}, err
		}
		return ev, nil
	}
	if exited {
		if exitCode < 0 || exitCode > 255 {
			return ExitEvidence{}, ErrFrame
		}
		runnerSent := false
		ev := ExitEvidence{Sent: &runnerSent, Code: &exitCode}
		if _, err := ev.Reason(); err != nil {
			return ExitEvidence{}, err
		}
		return ev, nil
	}
	return ExitEvidence{}, ErrFrame
}

func devExitEvidenceWindows(exitCode uint32, sent bool) (ExitEvidence, error) {
	if sent && exitCode == 1 {
		// os.Process.Kill on Windows terminates the process with exit code 1.
		sig := 9
		runnerSent := true
		ev := ExitEvidence{Sent: &runnerSent, Signal: &sig}
		if _, err := ev.Reason(); err != nil {
			return ExitEvidence{}, err
		}
		return ev, nil
	}
	if exitCode > 255 {
		return ExitEvidence{}, ErrFrame
	}
	code := int(exitCode)
	runnerSent := false
	ev := ExitEvidence{Sent: &runnerSent, Code: &code}
	if _, err := ev.Reason(); err != nil {
		return ExitEvidence{}, err
	}
	return ev, nil
}

// devHTTPHandler is the loopback inference endpoint shared with the
// container runner (BoxInferenceHandler), checking each request against the
// dev route and placeholder credential.
func devHTTPHandler(ctx context.Context, addr, route, expectedQuery, credHeader, credValue string, requests chan<- BoxRequest) http.HandlerFunc {
	return BoxInferenceHandler(ctx, func(r *http.Request) (Event, string) {
		return devInspectHTTP(r, addr, route, expectedQuery, credHeader, credValue)
	}, time.Second, requests)
}

func devInspectHTTP(r *http.Request, addr, route, expectedQuery, credHeader, credValue string) (Event, string) {
	return InspectInferenceRequest(r, addr, []InferenceRoute{{Path: route, Query: expectedQuery}}, credHeader, credValue, MaxFrame)
}

// devServeTools serves the tool relay through the listener shared with the
// container runner (ServeBoxTools). The dev relay has no token.
func devServeTools(ctx context.Context, listener net.Listener, tools []Definition, requests chan<- BoxRequest) {
	ServeBoxTools(ctx, listener, BoxToolRelay{Unauthenticated: true, Tools: tools, MaxFrame: MaxFrame, MaxSlots: 8}, requests)
}

// RunDevRelay bridges newline-delimited MCP JSON-RPC requests on in/out to
// the local dev tool listener at (network, address), matching the container
// runner's relay semantics without requiring /agent-tether-runner.
func RunDevRelay(network, address string, in io.Reader, out io.Writer) error {
	return RunDevRelayWithLimit(network, address, in, out, MaxFrame)
}

// RunDevRelayWithLimit is RunDevRelay bounded by maxFrame bytes per message.
// The container runner passes HardMaxFrame because the relay cannot see the
// session's negotiated frame limit; the host still enforces that limit.
func RunDevRelayWithLimit(network, address string, in io.Reader, out io.Writer, maxFrame int) error {
	if network == "" {
		network = "unix"
	}
	if address == "" {
		return ErrConfig
	}
	return runBoxToolRelay(in, out, maxFrame, nil, func() (net.Conn, error) {
		return net.DialTimeout(network, address, time.Second)
	})
}

func runDevRelay(in io.Reader, out io.Writer, dial func() (net.Conn, error)) error {
	return runBoxToolRelay(in, out, MaxFrame, nil, dial)
}

var (
	devRelayMu      sync.Mutex
	devRelayPath    string
	devRelayBuildFn = buildDevRelay
)

func devRelayBinaryName() string {
	if runtime.GOOS == "windows" {
		return "agent-tether-dev-relay.exe"
	}
	return "agent-tether-dev-relay"
}

func isUsableDevRelay(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
		return false
	}
	return true
}

func findShippedDevRelay() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	dir := filepath.Dir(exe)
	if filepath.Clean(dir) == filepath.Clean(os.TempDir()) {
		return ""
	}
	candidate := filepath.Join(dir, devRelayBinaryName())
	if isUsableDevRelay(candidate) {
		return candidate
	}
	return ""
}

func resolveDevRelayCommand(ctx context.Context, opts InsecureDevOptions) ([]string, error) {
	if len(opts.RelayCommand) > 0 {
		return append([]string(nil), opts.RelayCommand...), nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if shipped := findShippedDevRelay(); shipped != "" {
		return []string{shipped}, nil
	}
	devRelayMu.Lock()
	if isUsableDevRelay(devRelayPath) {
		cached := devRelayPath
		devRelayMu.Unlock()
		return []string{cached}, nil
	}
	devRelayPath = ""
	devRelayMu.Unlock()

	target, err := devRelayBuildFn(ctx)
	if err != nil {
		return nil, err
	}
	devRelayMu.Lock()
	if isUsableDevRelay(devRelayPath) {
		existing := devRelayPath
		devRelayMu.Unlock()
		_ = os.RemoveAll(filepath.Dir(target))
		return []string{existing}, nil
	}
	devRelayPath = target
	devRelayMu.Unlock()
	return []string{target}, nil
}

func buildDevRelay(ctx context.Context) (target string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	privateDir, err := os.MkdirTemp("", "atdev-relay-")
	if err != nil {
		return "", fmt.Errorf("create private dev relay directory: %w", err)
	}
	cleanupPrivate := true
	defer func() {
		if cleanupPrivate {
			if rmErr := devRemoveAll(privateDir); rmErr != nil {
				err = joinSecondary(err, fmt.Errorf("remove private dev relay directory %s: %w", privateDir, rmErr))
			}
		}
	}()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(privateDir, 0o700); err != nil {
			return "", fmt.Errorf("chmod private dev relay directory: %w", err)
		}
	}
	target = filepath.Join(privateDir, devRelayBinaryName())
	pkg := "github.com/airheartdev/agent-tether/cmd/agent-tether-dev-relay"
	var buildDir string
	if _, file, _, ok := runtime.Caller(0); ok {
		modRoot := filepath.Dir(file)
		if fi, err := os.Stat(filepath.Join(modRoot, "cmd", "agent-tether-dev-relay", "main.go")); err == nil && fi.Mode().IsRegular() {
			buildDir = modRoot
			pkg = "./cmd/agent-tether-dev-relay"
		}
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", target, pkg)
	if buildDir != "" {
		cmd.Dir = buildDir
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("build native dev relay: %w", ctxErr)
		}
		return "", fmt.Errorf("build native dev relay: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o700); err != nil {
			return "", fmt.Errorf("chmod native dev relay: %w", err)
		}
	}
	cleanupPrivate = false
	return target, nil
}

func devRewriteEnv(policyEnv []string, workDir string) []string {
	out := make([]string, 0, len(policyEnv))
	for _, entry := range policyEnv {
		switch {
		case strings.HasPrefix(entry, "CLAUDE_CODE_TMPDIR="):
			out = append(out, "CLAUDE_CODE_TMPDIR="+workDir)
		case strings.HasPrefix(entry, "CODEX_HOME="):
			out = append(out, "CODEX_HOME="+workDir)
		default:
			out = append(out, entry)
		}
	}
	return out
}

var devAllowedEnvKeys = map[string]struct{}{
	"CLICOLOR":       {},
	"CLICOLOR_FORCE": {},
	"COLORTERM":      {},
	"COLUMNS":        {},
	"DEBUG":          {},
	"FORCE_COLOR":    {},
	"LANG":           {},
	"LC_ALL":         {},
	"LC_CTYPE":       {},
	"LC_MESSAGES":    {},
	"LC_NUMERIC":     {},
	"LC_TIME":        {},
	"LINES":          {},
	"LOG_LEVEL":      {},
	"NO_COLOR":       {},
	"RUST_LOG":       {},
	"TERM":           {},
	"TZ":             {},
}

// validateDevEnv enforces an explicit non-secret allowlist on caller-supplied
// insecure-dev environment variables, matched case-insensitively so Windows and
// Unix share the same G1 boundary against credential, home, and provider overrides.
func validateDevEnv(entries []string) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || key == "" || strings.ContainsRune(key, 0) || strings.ContainsRune(val, 0) {
			return nil, fmt.Errorf("invalid insecure-dev env entry: %w", ErrConfig)
		}
		upper := strings.ToUpper(key)
		if _, allowed := devAllowedEnvKeys[upper]; !allowed {
			return nil, fmt.Errorf("disallowed insecure-dev env variable %q: %w", key, ErrConfig)
		}
		if _, dup := seen[upper]; dup {
			return nil, fmt.Errorf("duplicate insecure-dev env variable %q: %w", key, ErrConfig)
		}
		seen[upper] = struct{}{}
		out = append(out, entry)
	}
	return out, nil
}

func devBuildCommand(ctx context.Context, start Start, workDir, endpoint, relayNet, relayAddr string, p Policy, hasPolicy bool, opts InsecureDevOptions) (*exec.Cmd, error) {
	return devBuildCommandForOS(ctx, runtime.GOOS, start, workDir, endpoint, relayNet, relayAddr, p, hasPolicy, opts)
}

func devBuildCommandForOS(ctx context.Context, goos string, start Start, workDir, endpoint, relayNet, relayAddr string, p Policy, hasPolicy bool, opts InsecureDevOptions) (*exec.Cmd, error) {
	safeEnv, err := validateDevEnv(opts.Env)
	if err != nil {
		return nil, err
	}
	// Never inherit ambient host provider credentials into the local dev process.
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + workDir,
		"TMPDIR=" + workDir,
		"AGENT_TETHER_ENDPOINT=" + endpoint,
		"AGENT_TETHER_TOOL_NETWORK=" + relayNet,
		"AGENT_TETHER_TOOL_SOCKET=" + relayAddr,
		"AGENT_TETHER_WORK_DIR=" + workDir,
	}
	if goos == "windows" {
		appData := filepath.Join(workDir, "AppData", "Roaming")
		localAppData := filepath.Join(workDir, "AppData", "Local")
		_ = os.MkdirAll(appData, 0o700)
		_ = os.MkdirAll(localAppData, 0o700)
		env = append(env,
			"USERPROFILE="+workDir,
			"APPDATA="+appData,
			"LOCALAPPDATA="+localAppData,
			"TEMP="+workDir,
			"TMP="+workDir,
		)
		for _, k := range []string{"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	// A pinned policy launches through the builder shared with the container
	// runner. This is the dev site: the policy's environment rewritten into
	// the work directory, the dev relay as the MCP tool server, and the Codex
	// instructions beside it. Caller-supplied arguments replace the policy
	// launch and receive the input as JSON.
	args := append([]string(nil), opts.Args...)
	var stdin []byte
	if len(args) == 0 && hasPolicy && (p.ID == "claude" || p.ID == "codex") {
		relayCmd, err := resolveDevRelayCommand(ctx, opts)
		if err != nil {
			return nil, err
		}
		launch, err := BuildBoxLaunch(start, p, endpoint, BoxLaunchSite{
			PolicyEnv: devRewriteEnv(p.Env, workDir),
			Relay:     relayCmd,
			RelayEnv: [][2]string{
				{"AGENT_TETHER_TOOL_NETWORK", relayNet},
				{"AGENT_TETHER_TOOL_SOCKET", relayAddr},
			},
			InstructionsFile: filepath.Join(workDir, "instructions.txt"),
		})
		if err != nil {
			return nil, err
		}
		for path, content := range launch.Files {
			if err := os.WriteFile(path, content, 0600); err != nil {
				return nil, err
			}
		}
		args = launch.Args
		env = append(env, launch.Env...)
		stdin = launch.Stdin
	} else {
		if hasPolicy {
			env = append(env, devRewriteEnv(p.Env, workDir)...)
		}
		var err error
		stdin, err = json.Marshal(start.Input)
		if err != nil {
			return nil, err
		}
	}

	// Append allowlisted caller overrides only after confirming they do not
	// collide case-insensitively with any sanitized baseline or policy variable.
	if len(safeEnv) > 0 {
		protected := make(map[string]struct{}, len(env))
		for _, entry := range env {
			if k, _, ok := strings.Cut(entry, "="); ok {
				protected[strings.ToUpper(k)] = struct{}{}
			}
		}
		for _, entry := range safeEnv {
			k, _, _ := strings.Cut(entry, "=")
			if _, clash := protected[strings.ToUpper(k)]; clash {
				return nil, fmt.Errorf("insecure-dev env variable %q conflicts with sanitized environment: %w", k, ErrConfig)
			}
		}
		env = append(env, safeEnv...)
	}

	cmd := exec.Command(opts.Executable, args...)
	cmd.Env = env
	cmd.Dir = workDir
	cmd.Stdin = bytes.NewReader(append(stdin, '\n'))
	return cmd, nil
}
