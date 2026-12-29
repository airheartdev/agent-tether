package agenttether

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// StartupErrorFDEnv names the environment variable carrying the inherited
// write-end file descriptor of the O_CLOEXEC startup-error pipe between
// ProgramExecutor (or the runner) and its confinement wrapper (`cli` / `prog`).
// Any bytes written before execve indicate a confinement or interpreter startup
// failure and propagate as ErrSandbox; a successful execve closes the fd with
// zero bytes written.
const StartupErrorFDEnv = "TETHER_STARTUP_ERR_FD"

// startupReportWait bounds the wait, after a program was killed or ended, for
// the end of its start-up failure report.
const startupReportWait = time.Second

// StartSyncFDEnv optionally names a read-end pipe fd on which the confinement
// wrapper blocks until the supervisor writes StartSyncOKByte after verifying
// post-clone child-cgroup attachment. EOF, read errors, or unexpected bytes
// fail closed without confining or execing Python.
const StartSyncFDEnv = "TETHER_START_SYNC_FD"

// StartSyncOKByte is the single explicit authorization byte written to the
// fallback start-sync pipe only after child-cgroup PID attachment succeeds.
const StartSyncOKByte byte = '1'

// ProgramRuntime names the interpreter used for sandbox-local code execution.
// Only Python is currently supported; JavaScript is reserved for a later phase.
type ProgramRuntime string

const (
	RuntimePython ProgramRuntime = "python"
)

// ErrUnsupportedRuntime is returned when a caller selects a code runtime other
// than Python.
var ErrUnsupportedRuntime = fmt.Errorf("%w: unsupported code runtime (only python is supported)", ErrConfig)

// SupportedRuntimes returns the currently supported code runtimes.
func SupportedRuntimes() []ProgramRuntime {
	return []ProgramRuntime{RuntimePython}
}

// ValidateRuntime checks that r is empty (defaulting to python) or python.
func ValidateRuntime(r ProgramRuntime) error {
	if r == "" || r == RuntimePython {
		return nil
	}
	return fmt.Errorf("%q: %w", r, ErrUnsupportedRuntime)
}

// Default and hard ceiling values for per-program limits under attempt limits.
const (
	AttemptMaxCPUMillis         = 1000
	MinProgramCPUMillis         = 10 // 1000us quota per 100000us period (Linux cgroup v2 cpu.max minimum)
	AttemptMemoryBytes          = int64(1 << 30)
	AttemptMaxPIDs              = 128
	MinProgramMemoryBytes       = int64(1 << 20)
	MinProgramMaxPIDs           = 8                // Minimum child PIDs for atomic cgroup attachment of the Go confinement wrapper before execve into Python
	SupervisorMemoryHeadroom    = int64(384 << 20) // Reserved for runner, vendor CLI, /tmp, and E6 recovery
	SupervisorPIDHeadroom       = 64               // Reserved for guard, runner, MCP bridge, and vendor CLI threads
	SupervisorCPUHeadroomMillis = 100              // Reserved CPU headroom for supervisor and CLI recovery
	MaxProgramScratchBytes      = int64(256 << 20)
	DefaultProgramCPUMillis     = 500
	DefaultProgramMemory        = int64(256 << 20)
	DefaultProgramMaxPIDs       = 32
	DefaultProgramTimeout       = 30 * time.Second
)

// MaxProgramCPUMillis returns the maximum permitted per-program CPU limit
// under AttemptMaxCPUMillis after reserving supervisor and CLI headroom.
func MaxProgramCPUMillis() int {
	return AttemptMaxCPUMillis - SupervisorCPUHeadroomMillis
}

// MaxProgramMemoryBytes returns the maximum permitted per-program memory limit
// under attemptMemory after reserving supervisor/CLI headroom and scratch tmpfs
// capacity so a child program plus runner-written scratch data cannot starve
// or OOM the enclosing attempt before E6 recovery.
func MaxProgramMemoryBytes(attemptMemory, scratchBytes int64) int64 {
	if attemptMemory <= 0 {
		attemptMemory = AttemptMemoryBytes
	}
	if scratchBytes <= 0 {
		scratchBytes = DefaultScratchBytes
	}
	maxMem := attemptMemory - SupervisorMemoryHeadroom - scratchBytes
	if maxMem < 0 {
		return 0
	}
	return maxMem
}

// MaxProgramPIDs returns the maximum permitted per-program PID limit under
// attemptMaxPIDs after reserving supervisor and CLI thread headroom.
func MaxProgramPIDs(attemptMaxPIDs int) int {
	if attemptMaxPIDs <= 0 {
		attemptMaxPIDs = AttemptMaxPIDs
	}
	maxPIDs := attemptMaxPIDs - SupervisorPIDHeadroom
	if maxPIDs < 0 {
		return 0
	}
	return maxPIDs
}

// ProgramLimits bounds a single program invocation strictly underneath the
// enclosing attempt's CPU, memory, PID, scratch, and time limits.
type ProgramLimits struct {
	CPUMillis    int
	MemoryBytes  int64
	MaxPIDs      int
	Timeout      time.Duration
	ScratchBytes int64
	// attemptMemory and attemptMaxPIDs are the attempt limits these program
	// limits were validated under, or zero for the default attempt.
	// NormalizeAndValidate sets them, so every later check of the same limits
	// (the child cgroup writer) applies the same ceilings.
	attemptMemory  int64
	attemptMaxPIDs int
}

// ProgramLimitsSpec is the JSON wire representation of ProgramLimits sent in
// LocalExecSpec.
type ProgramLimitsSpec struct {
	CPUMillis    int   `json:"cpu_millis"`
	MemoryBytes  int64 `json:"memory_bytes"`
	MaxPIDs      int   `json:"max_pids"`
	TimeoutMS    int64 `json:"timeout_ms"`
	ScratchBytes int64 `json:"scratch_bytes"`
}

// ToSpec converts validated ProgramLimits to its wire form.
func (l ProgramLimits) ToSpec() *ProgramLimitsSpec {
	return &ProgramLimitsSpec{
		CPUMillis:    l.CPUMillis,
		MemoryBytes:  l.MemoryBytes,
		MaxPIDs:      l.MaxPIDs,
		TimeoutMS:    l.Timeout.Milliseconds(),
		ScratchBytes: l.ScratchBytes,
	}
}

// ToProgramLimits converts a wire spec back to ProgramLimits. A timeout_ms too
// large to hold in a time.Duration becomes the largest whole-millisecond
// duration instead of wrapping, so NormalizeAndValidate refuses it as it
// refuses any timeout at or over the lease.
func (s ProgramLimitsSpec) ToProgramLimits() ProgramLimits {
	const maxTimeoutMS = math.MaxInt64 / int64(time.Millisecond)
	timeoutMS := s.TimeoutMS
	if timeoutMS > maxTimeoutMS {
		timeoutMS = maxTimeoutMS
	} else if timeoutMS < -maxTimeoutMS {
		timeoutMS = -maxTimeoutMS
	}
	return ProgramLimits{
		CPUMillis:    s.CPUMillis,
		MemoryBytes:  s.MemoryBytes,
		MaxPIDs:      s.MaxPIDs,
		Timeout:      time.Duration(timeoutMS) * time.Millisecond,
		ScratchBytes: s.ScratchBytes,
	}
}

func validatedScratchBytes(n int64) (int64, error) {
	if n == 0 {
		return DefaultScratchBytes, nil
	}
	if n < 1<<20 || n > MaxProgramScratchBytes {
		return 0, fmt.Errorf("program scratch_bytes %d out of range [%d, %d]: %w", n, 1<<20, MaxProgramScratchBytes, ErrConfig)
	}
	return n, nil
}

// NormalizeAndValidate fills default values for zero fields and rejects any
// limit that is not representable in cgroup v2 / wire specs or that meets or
// exceeds the enclosing attempt's CPU, memory, PID, or lease ceilings.
func (l ProgramLimits) NormalizeAndValidate(attemptMemory int64, attemptMaxPIDs int, attemptLease time.Duration) (ProgramLimits, error) {
	if attemptMemory <= 0 {
		attemptMemory = AttemptMemoryBytes
	}
	if attemptMaxPIDs <= 0 {
		attemptMaxPIDs = AttemptMaxPIDs
	}
	if attemptLease <= 0 {
		attemptLease = 5 * time.Minute
	}
	out := l
	if out.CPUMillis == 0 {
		out.CPUMillis = DefaultProgramCPUMillis
	}
	if out.MemoryBytes == 0 {
		out.MemoryBytes = DefaultProgramMemory
	}
	if out.MaxPIDs == 0 {
		out.MaxPIDs = DefaultProgramMaxPIDs
	}
	if out.Timeout == 0 {
		out.Timeout = DefaultProgramTimeout
		if out.Timeout >= attemptLease {
			sub := attemptLease.Truncate(time.Millisecond)
			if sub >= attemptLease {
				sub -= time.Millisecond
			}
			if sub < time.Millisecond {
				return ProgramLimits{}, fmt.Errorf("attempt lease %v cannot accommodate subordinate program timeout: %w", attemptLease, ErrConfig)
			}
			out.Timeout = sub
		}
	}
	scratchBytes, err := validatedScratchBytes(out.ScratchBytes)
	if err != nil {
		return ProgramLimits{}, err
	}
	out.ScratchBytes = scratchBytes
	maxCPU := MaxProgramCPUMillis()
	if out.CPUMillis < MinProgramCPUMillis || out.CPUMillis > maxCPU {
		return ProgramLimits{}, fmt.Errorf("program cpu_millis %d must be in [%d, %d] (reserving %d millicores for supervisor/CLI): %w", out.CPUMillis, MinProgramCPUMillis, maxCPU, SupervisorCPUHeadroomMillis, ErrConfig)
	}
	maxMem := MaxProgramMemoryBytes(attemptMemory, out.ScratchBytes)
	if maxMem < MinProgramMemoryBytes || out.MemoryBytes < MinProgramMemoryBytes || out.MemoryBytes > maxMem {
		return ProgramLimits{}, fmt.Errorf("program memory_bytes %d must be in [%d, %d] under attempt memory %d (reserving %d headroom + %d scratch): %w", out.MemoryBytes, MinProgramMemoryBytes, maxMem, attemptMemory, SupervisorMemoryHeadroom, out.ScratchBytes, ErrConfig)
	}
	maxPIDs := MaxProgramPIDs(attemptMaxPIDs)
	if maxPIDs < MinProgramMaxPIDs || out.MaxPIDs < MinProgramMaxPIDs || out.MaxPIDs > maxPIDs {
		return ProgramLimits{}, fmt.Errorf("program max_pids %d must be in [%d, %d] under attempt pids %d (reserving %d headroom): %w", out.MaxPIDs, MinProgramMaxPIDs, maxPIDs, attemptMaxPIDs, SupervisorPIDHeadroom, ErrConfig)
	}
	if out.Timeout < time.Millisecond || out.Timeout >= attemptLease || out.Timeout%time.Millisecond != 0 {
		return ProgramLimits{}, fmt.Errorf("program timeout %v must be whole milliseconds strictly under lease %v: %w", out.Timeout, attemptLease, ErrConfig)
	}
	// Zero stands for the default attempt, so limits validated under it stay
	// equal to the same limits written by hand.
	// Limits validated before carry the attempt of that validation; this one
	// replaces it.
	out.attemptMemory, out.attemptMaxPIDs = 0, 0
	if attemptMemory != AttemptMemoryBytes {
		out.attemptMemory = attemptMemory
	}
	if attemptMaxPIDs != AttemptMaxPIDs {
		out.attemptMaxPIDs = attemptMaxPIDs
	}
	return out, nil
}

// ProgramSpec configures a Python ProgramExecutor.
type ProgramSpec struct {
	Runtime      ProgramRuntime
	PythonPath   string
	PythonSHA256 string
	ScratchDir   string
	Limits       ProgramLimits
	// AttemptMemoryBytes and AttemptMaxPIDs are the enclosing attempt's
	// memory and PID limits, which bound Limits. Zero means the default
	// attempt (AttemptMemoryBytes, AttemptMaxPIDs).
	AttemptMemoryBytes int64
	AttemptMaxPIDs     int
	CgroupRoot         string
	RequireChildCgroup bool
	ToolSocketPath     string
	PythonLibDir       string
	// MaxOutputBytes caps combined in-memory stdout/stderr capture for Run and
	// for any nil stream sink passed to RunWithStreams. Zero defaults to
	// DefaultMaxAuditMemoryBytes (1 MiB); values above MaxAllowedAuditMemory
	// (4 MiB) are rejected with ErrConfig.
	MaxOutputBytes int
	// CommandBuilder optionally wraps the python invocation (used by the Linux
	// runner to apply Landlock/seccomp via `agent-tether-runner prog ...`).
	CommandBuilder func(ctx context.Context, pythonPath string, args []string) *exec.Cmd
	// OnCgroupCreated is called immediately after the per-program child cgroup
	// is created and before starting the interpreter process, allowing callers
	// to arm ProgramToolBridge peer-cgroup verification before Python runs.
	OnCgroupCreated func(cgroupDir string)
	// OnProcessExit is called at most once as soon as the interpreter process
	// exits (or on timeout/cancellation), before killing descendants or draining
	// inherited output pipes. Callbacks run synchronously on the exit-revocation
	// path and must perform only immediate cancellation/notification (such as
	// ProgramToolBridge.Shutdown and signaling local_exit), deferring recursive
	// filesystem cleanup (ProgramToolBridge.Close) until after Run returns.
	OnProcessExit func()
}

// ProgramOutcome summarizes a single program execution.
type ProgramOutcome struct {
	OK                bool
	ConfinementFailed bool
	OutputIncomplete  bool
	Err               error
	FailureKind       string
	ExitCode          *int
	Signal            *int
	Stdout            string
	Stderr            string
	DurationMS        int64
	Message           string
}

// ProgramExecutor runs Python programs inside an isolated scratch directory
// with process-group and optional cgroup v2 child confinement.
type ProgramExecutor struct {
	spec            ProgramSpec
	seq             atomic.Uint64
	createCgroup    func(root, name string, limits ProgramLimits) (*ChildCgroup, error)
	attachAtClone   func(*exec.Cmd, *ChildCgroup) (func(), bool, error)
	startCmd        func(*exec.Cmd) error
	drainTimeout    time.Duration
	setReadDeadline func(*os.File, time.Time) error
	removeScript    func(root *os.Root, name string) error
	sinkStallGrace  time.Duration
}

func releaseStartSync(syncW *os.File) error {
	if syncW == nil {
		return nil
	}
	n, writeErr := syncW.Write([]byte{StartSyncOKByte})
	if writeErr == nil && n != 1 {
		writeErr = io.ErrShortWrite
	}
	// A failed write and a failed close are both reported.
	return errors.Join(writeErr, syncW.Close())
}

// outputSinkStallGrace is how long a writer may stay inside Write after the
// program's pipe was closed, and again after it was asked to abort.
const outputSinkStallGrace = 250 * time.Millisecond

func drainProgramPipe(streamName string, r io.ReadCloser, dst io.Writer, onErr func(error)) {
	defer r.Close()
	buf := make([]byte, 32<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			if werr == nil && wn != n {
				werr = io.ErrShortWrite
			}
			if werr != nil {
				onErr(werr)
				return
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				onErr(fmt.Errorf("read program %s pipe: %w", streamName, rerr))
			}
			return
		}
	}
}

// NewProgramExecutor validates spec and constructs an executor.
func NewProgramExecutor(spec ProgramSpec) (*ProgramExecutor, error) {
	if err := ValidateRuntime(spec.Runtime); err != nil {
		return nil, err
	}
	if spec.Runtime == "" {
		spec.Runtime = RuntimePython
	}
	if spec.PythonPath == "" {
		spec.PythonPath = "/usr/bin/python3"
	}
	if spec.ScratchDir == "" {
		return nil, fmt.Errorf("scratch dir required: %w", ErrConfig)
	}
	// The program runs with the scratch directory as its working directory,
	// so the script path, HOME and TMPDIR handed to it must not be relative.
	absScratch, err := filepath.Abs(spec.ScratchDir)
	if err != nil {
		return nil, fmt.Errorf("resolve scratch dir %q: %w: %w", spec.ScratchDir, ErrConfig, err)
	}
	spec.ScratchDir = absScratch
	if spec.PythonLibDir != "" {
		if !filepath.IsAbs(spec.PythonLibDir) || strings.ContainsAny(spec.PythonLibDir, string(os.PathListSeparator)+"\x00") {
			return nil, fmt.Errorf("python lib dir must be a single absolute directory path: %w", ErrConfig)
		}
		cleanLib := filepath.Clean(spec.PythonLibDir)
		if cleanLib == absScratch {
			return nil, fmt.Errorf("python lib dir must be separate from scratch dir: %w", ErrConfig)
		}
		if realLib, lerr := filepath.EvalSymlinks(cleanLib); lerr == nil {
			if realScratch, serr := filepath.EvalSymlinks(absScratch); serr == nil && realLib == realScratch {
				return nil, fmt.Errorf("python lib dir must be separate from scratch dir: %w", ErrConfig)
			}
		}
		spec.PythonLibDir = cleanLib
	}
	if spec.RequireChildCgroup && spec.CgroupRoot == "" {
		return nil, fmt.Errorf("child cgroup root required: %w", ErrCgroupUnavailable)
	}
	if spec.CgroupRoot != "" {
		if err := VerifyCgroupRoot(spec.CgroupRoot); err != nil {
			return nil, err
		}
	}
	if spec.PythonSHA256 != "" {
		if err := verifyBinarySHA256(spec.PythonPath, spec.PythonSHA256); err != nil {
			return nil, err
		}
	}
	limits, err := spec.Limits.NormalizeAndValidate(spec.AttemptMemoryBytes, spec.AttemptMaxPIDs, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	spec.Limits = limits
	if spec.MaxOutputBytes == 0 {
		spec.MaxOutputBytes = DefaultMaxAuditMemoryBytes
	}
	if spec.MaxOutputBytes < 0 || spec.MaxOutputBytes > MaxAllowedAuditMemory {
		return nil, fmt.Errorf("program max_output_bytes %d out of range [1, %d]: %w", spec.MaxOutputBytes, MaxAllowedAuditMemory, ErrConfig)
	}
	return &ProgramExecutor{spec: spec, createCgroup: CreateChildCgroup}, nil
}

type boundedBufferWriter struct {
	budget *OutputBudget
	buf    *bytes.Buffer
}

func (w *boundedBufferWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	allowed, _, hitLimit, already := w.budget.reserve(int64(len(p)))
	if already {
		return 0, ErrSize
	}
	if allowed > 0 {
		w.buf.Write(p[:int(allowed)])
	}
	if hitLimit {
		return int(allowed), ErrSize
	}
	return len(p), nil
}

func verifyBinarySHA256(path, want string) error {
	if !pinnedImage.MatchString("sha256:" + want) {
		return fmt.Errorf("invalid python sha256 digest: %w", ErrConfig)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open python binary: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash python binary: %w", err)
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != want {
		return fmt.Errorf("python binary digest mismatch: %w", ErrStart)
	}
	return nil
}

// Run executes Python source code under the configured time, process-group,
// and optional cgroup limits without failing the enclosing attempt.
func (e *ProgramExecutor) Run(parent context.Context, code string) ProgramOutcome {
	return e.RunWithStreams(parent, code, nil, nil)
}

// RunWithStreams executes Python source code while streaming stdout and stderr
// to optional writers (used by E5 bounded chunked output streaming).
//
// The writers need not be safe for concurrent use, together or apart: across
// both of them one Write runs at a time, so they may be the same writer or
// share what they write to.
//
// A writer's Write should not block for long, and must not wait for the other
// stream's: while it runs, the other stream's output waits. When the program
// has exited and its output has not drained by the drain deadline, the pipes
// are closed; a writer still inside Write after that is asked to return
// through OutputDrainAborter when it implements it. A writer that does not
// return is abandoned: the outcome reports OutputIncomplete with
// ErrOutputSinkStalled, the Write in flight may still complete later, and no
// further Write is made to either writer, so output of the other stream that
// was waiting is dropped.
//
// A generated program script that cannot be removed afterwards is reported in
// the outcome's Err as ErrProgramCleanup, beside the run's own result.
func (e *ProgramExecutor) RunWithStreams(parent context.Context, code string, stdoutSink, stderrSink io.Writer) (outcome ProgramOutcome) {
	started := time.Now()
	id := e.seq.Add(1)
	scratchPrepFailure := func(op string, err error) ProgramOutcome {
		// Scratch that is full is the program's own doing and recoverable.
		// Any other failure means the box is not as it was set up.
		wrapped := wrapStorageErr(op, err)
		exhausted := IsStorageExhausted(wrapped)
		if !exhausted {
			wrapped = fmt.Errorf("%s: %w: %w", op, ErrSandbox, err)
		}
		return ProgramOutcome{
			ConfinementFailed: !exhausted,
			Err:               wrapped,
			FailureKind:       string(ProgramFailureLimit),
			DurationMS:        time.Since(started).Milliseconds(),
			Message:           wrapped.Error(),
		}
	}
	if err := os.MkdirAll(e.spec.ScratchDir, 0700); err != nil {
		return scratchPrepFailure("prepare scratch directory", err)
	}
	scratchRoot, err := os.OpenRoot(e.spec.ScratchDir)
	if err != nil {
		return scratchPrepFailure("open scratch root", err)
	}
	defer scratchRoot.Close()

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return scratchPrepFailure("generate program script name", err)
	}
	scriptName := ".tether_prog_" + hex.EncodeToString(rnd[:]) + ".py"
	scriptFile, err := scratchRoot.OpenFile(scriptName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0600)
	if err != nil {
		return scratchPrepFailure("create program script", err)
	}
	wn, writeErr := scriptFile.WriteString(code)
	if writeErr == nil && wn != len(code) {
		writeErr = io.ErrShortWrite
	}
	closeErr := scriptFile.Close()
	// removeScript deletes the generated script. A program may delete its own
	// script, so a script that is already gone is not a failure.
	removeScript := func() error {
		remove := e.removeScript
		if remove == nil {
			remove = (*os.Root).Remove
		}
		if err := remove(scratchRoot, scriptName); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove program script: %w: %w", ErrProgramCleanup, err)
		}
		return nil
	}
	if writeErr != nil || closeErr != nil {
		failed := scratchPrepFailure("write program script", errors.Join(writeErr, closeErr))
		if rmErr := removeScript(); rmErr != nil {
			failed.Err = errors.Join(failed.Err, rmErr)
		}
		return failed
	}
	defer func() {
		// The script still uses scratch capacity when it cannot be removed,
		// so the failure is reported beside whatever the run itself returned.
		if rmErr := removeScript(); rmErr != nil {
			outcome.Err = errors.Join(outcome.Err, rmErr)
		}
	}()
	scriptPath := filepath.Join(e.spec.ScratchDir, scriptName)

	var cg *ChildCgroup
	if e.spec.RequireChildCgroup || e.spec.CgroupRoot != "" {
		creator := e.createCgroup
		if creator == nil {
			creator = CreateChildCgroup
		}
		created, err := creator(e.spec.CgroupRoot, fmt.Sprintf("prog-%d", id), e.spec.Limits)
		if err != nil {
			wrapped := fmt.Errorf("child cgroup confinement unavailable: %w", err)
			return ProgramOutcome{
				ConfinementFailed: true,
				Err:               wrapped,
				FailureKind:       "limit_killed",
				DurationMS:        time.Since(started).Milliseconds(),
				Message:           wrapped.Error(),
			}
		}
		cg = created
		if e.spec.OnCgroupCreated != nil {
			e.spec.OnCgroupCreated(cg.Dir())
		}
		defer func() {
			if err := cg.Cleanup(); err != nil {
				outcome.OK = false
				outcome.ConfinementFailed = true
				wrapped := fmt.Errorf("child cgroup cleanup failed: %w: %w", ErrSandbox, err)
				if outcome.Err == nil {
					outcome.Err = wrapped
				} else {
					outcome.Err = errors.Join(outcome.Err, wrapped)
				}
				if outcome.Message == "" {
					outcome.Message = wrapped.Error()
				}
			}
		}()
	}

	ctx, cancel := context.WithTimeout(parent, e.spec.Limits.Timeout)
	defer cancel()

	// Pass -s (disable user site-packages) and -P (safe path: do not prepend
	// the writable scratch script directory or CWD to sys.path), and mirror both
	// in the environment so child Python processes cannot load shadowing modules
	// (such as tether_tools.py, json.py, socket.py, or sitecustomize.py) left in
	// scratch by a previous program.
	args := []string{"-s", "-P", scriptPath}
	baseEnv := []string{
		"HOME=" + e.spec.ScratchDir,
		"TMPDIR=" + e.spec.ScratchDir,
		"PATH=/usr/bin:/bin",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONNOUSERSITE=1",
		"PYTHONSAFEPATH=1",
		"PYTHONUNBUFFERED=1",
		"LANG=C.UTF-8",
	}
	if e.spec.PythonLibDir != "" {
		baseEnv = append(baseEnv, "PYTHONPATH="+e.spec.PythonLibDir)
	}
	if e.spec.ToolSocketPath != "" {
		baseEnv = append(baseEnv, "TETHER_TOOL_SOCKET="+e.spec.ToolSocketPath)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	type cmdPipes struct {
		stdoutR, stdoutW     *os.File
		stderrR, stderrW     *os.File
		startErrR, startErrW *os.File
		syncR, syncW         *os.File
	}
	closeAllPipes := func(p cmdPipes) {
		for _, f := range []*os.File{p.stdoutR, p.stdoutW, p.stderrR, p.stderrW, p.startErrR, p.startErrW, p.syncR, p.syncW} {
			if f != nil {
				_ = f.Close()
			}
		}
	}
	buildCmd := func(useSyncPipe bool) (cmd *exec.Cmd, pipes cmdPipes, err error) {
		defer func() {
			if err != nil {
				closeAllPipes(pipes)
			}
		}()
		pipes.stdoutR, pipes.stdoutW, err = os.Pipe()
		if err != nil {
			return nil, pipes, fmt.Errorf("create program stdout pipe: %w: %w", ErrSandbox, err)
		}
		pipes.stderrR, pipes.stderrW, err = os.Pipe()
		if err != nil {
			return nil, pipes, fmt.Errorf("create program stderr pipe: %w: %w", ErrSandbox, err)
		}
		if e.spec.CommandBuilder != nil {
			cmd = e.spec.CommandBuilder(ctx, e.spec.PythonPath, args)
		} else {
			cmd = exec.CommandContext(ctx, e.spec.PythonPath, args...)
		}
		cmd.Dir = e.spec.ScratchDir
		env := append([]string(nil), baseEnv...)
		if e.spec.CommandBuilder != nil && len(cmd.Env) > 0 {
			for _, kv := range cmd.Env {
				if strings.HasPrefix(kv, StartupErrorFDEnv+"=") || strings.HasPrefix(kv, StartSyncFDEnv+"=") {
					continue
				}
				env = append(env, kv)
			}
		}
		cmd.SysProcAttr = ownProcessGroup()
		// Pass concrete *os.File pipe write ends so cmd.Wait() returns as soon
		// as the interpreter process exits instead of waiting for inherited
		// pipes held open by descendants.
		cmd.Stdout = pipes.stdoutW
		cmd.Stderr = pipes.stderrW
		if e.spec.CommandBuilder != nil {
			pipes.startErrR, pipes.startErrW, err = os.Pipe()
			if err != nil {
				return nil, pipes, fmt.Errorf("create startup error pipe: %w: %w", ErrSandbox, err)
			}
			fdNum := 3 + len(cmd.ExtraFiles)
			cmd.ExtraFiles = append(cmd.ExtraFiles, pipes.startErrW)
			env = append(env, StartupErrorFDEnv+"="+strconv.Itoa(fdNum))
			if useSyncPipe {
				pipes.syncR, pipes.syncW, err = os.Pipe()
				if err != nil {
					return nil, pipes, fmt.Errorf("create startup sync pipe: %w: %w", ErrSandbox, err)
				}
				syncFD := 3 + len(cmd.ExtraFiles)
				cmd.ExtraFiles = append(cmd.ExtraFiles, pipes.syncR)
				env = append(env, StartSyncFDEnv+"="+strconv.Itoa(syncFD))
			}
		}
		cmd.Env = env
		return cmd, pipes, nil
	}

	cmd, pipes, err := buildCmd(false)
	if err != nil {
		return ProgramOutcome{
			ConfinementFailed: true,
			Err:               err,
			DurationMS:        time.Since(started).Milliseconds(),
			Message:           err.Error(),
		}
	}

	attachFn := e.attachAtClone
	if attachFn == nil {
		attachFn = attachCgroupAtClone
	}
	startFn := e.startCmd
	if startFn == nil {
		startFn = func(c *exec.Cmd) error { return c.Start() }
	}

	var attachedAtClone bool
	var closeCgroupFD = func() {}
	if cg != nil {
		closeFD, cloned, err := attachFn(cmd, cg)
		if err != nil {
			closeAllPipes(pipes)
			wrapped := fmt.Errorf("prepare child cgroup attachment: %w", err)
			return ProgramOutcome{
				ConfinementFailed: true,
				Err:               wrapped,
				FailureKind:       "limit_killed",
				DurationMS:        time.Since(started).Milliseconds(),
				Message:           wrapped.Error(),
			}
		}
		closeCgroupFD = closeFD
		attachedAtClone = cloned
	}
	defer func() { closeCgroupFD() }()

	startErr := startFn(cmd)
	if startErr != nil && cg != nil && attachedAtClone && e.spec.CommandBuilder != nil && errors.Is(startErr, syscall.ENOSYS) {
		// Under seccomp profiles that return ENOSYS for clone3, fall back cleanly
		// to starting the wrapper paused on a sync pipe until cg.AddPID verifies
		// child-cgroup attachment and writes StartSyncOKByte before confinement and execve.
		closeCgroupFD()
		closeCgroupFD = func() {}
		attachedAtClone = false
		closeAllPipes(pipes)
		cmd, pipes, err = buildCmd(true)
		if err != nil {
			return ProgramOutcome{
				ConfinementFailed: true,
				Err:               err,
				DurationMS:        time.Since(started).Milliseconds(),
				Message:           err.Error(),
			}
		}
		startErr = startFn(cmd)
	}
	_ = pipes.stdoutW.Close()
	_ = pipes.stderrW.Close()
	if pipes.startErrW != nil {
		_ = pipes.startErrW.Close()
	}
	if pipes.syncR != nil {
		_ = pipes.syncR.Close()
	}
	if startErr != nil {
		_ = pipes.stdoutR.Close()
		_ = pipes.stderrR.Close()
		if pipes.startErrR != nil {
			_ = pipes.startErrR.Close()
		}
		if pipes.syncW != nil {
			_ = pipes.syncW.Close()
		}
		wrapped := fmt.Errorf("start python program: %w: %w", ErrSandbox, startErr)
		return ProgramOutcome{
			ConfinementFailed: true,
			Err:               wrapped,
			DurationMS:        time.Since(started).Milliseconds(),
			Message:           wrapped.Error(),
		}
	}

	var revokeOnce sync.Once
	revokeAuthority := func() {
		revokeOnce.Do(func() {
			if e.spec.OnProcessExit != nil {
				e.spec.OnProcessExit()
			}
		})
	}
	defer revokeAuthority()

	maxCapture := e.spec.MaxOutputBytes
	if maxCapture <= 0 {
		maxCapture = DefaultMaxAuditMemoryBytes
	}
	if maxCapture > MaxAllowedAuditMemory {
		maxCapture = MaxAllowedAuditMemory
	}
	var captureBudget *OutputBudget
	if stdoutSink == nil || stderrSink == nil {
		captureBudget = NewOutputBudget(int64(maxCapture), nil)
	}
	stdoutTarget := stdoutSink
	if stdoutTarget == nil {
		stdoutTarget = &boundedBufferWriter{budget: captureBudget, buf: &stdoutBuf}
	}
	stderrTarget := stderrSink
	if stderrTarget == nil {
		stderrTarget = &boundedBufferWriter{budget: captureBudget, buf: &stderrBuf}
	}
	var outputLimitExceeded atomic.Bool
	var outputErrMu sync.Mutex
	var outputErr error
	recordCaptureErr := func(err error, abort bool) {
		if err == nil {
			return
		}
		if errors.Is(err, ErrSize) {
			outputLimitExceeded.Store(true)
		} else {
			outputErrMu.Lock()
			outputErr = errors.Join(outputErr, err)
			outputErrMu.Unlock()
		}
		if abort {
			revokeAuthority()
			cancel()
		}
	}
	output := newProgramOutput()
	stdoutStream := output.stream("stdout", stdoutTarget)
	stderrStream := output.stream("stderr", stderrTarget)
	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		drainProgramPipe("stdout", pipes.stdoutR, stdoutStream, func(err error) {
			recordCaptureErr(err, true)
		})
	}()
	go func() {
		defer close(stderrDone)
		drainProgramPipe("stderr", pipes.stderrR, stderrStream, func(err error) {
			recordCaptureErr(err, true)
		})
	}()

	setDeadline := e.setReadDeadline
	if setDeadline == nil {
		setDeadline = func(f *os.File, t time.Time) error { return f.SetReadDeadline(t) }
	}
	// withCapture adds the captured output, and what went wrong capturing it, to
	// an outcome, whatever the outcome is returned for. A caller then has the
	// diagnostics and never takes abandoned or truncated ones for complete
	// ones. The outcome's own failure stays first. Call it after waitDrain.
	withCapture := func(out ProgramOutcome) ProgramOutcome {
		outputErrMu.Lock()
		captureErr := outputErr
		outputErrMu.Unlock()
		out.Stdout, out.Stderr = stdoutBuf.String(), stderrBuf.String()
		if captureErr != nil {
			out.OutputIncomplete = true
			out.Err = errors.Join(out.Err, captureErr)
		}
		if outputLimitExceeded.Load() {
			out.OutputIncomplete = true
		}
		return out
	}
	stallGrace := e.sinkStallGrace
	if stallGrace <= 0 {
		stallGrace = outputSinkStallGrace
	}
	// waited reports whether done closed within d.
	waited := func(done <-chan struct{}, d time.Duration) bool {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-done:
			return true
		case <-timer.C:
			return false
		}
	}
	waitDrain := func(timeout time.Duration) {
		waitOne := func(streamName string, r *os.File, done <-chan struct{}) {
			if output.isSealed() {
				// The other stream's writer never returned, so nothing more is
				// written and there is nothing left to wait for.
				_ = r.Close()
				return
			}
			if waited(done, timeout) {
				return
			}
			timeoutErr := fmt.Errorf("program %s output drain timed out after %v: %w", streamName, timeout, os.ErrDeadlineExceeded)
			recordCaptureErr(timeoutErr, false)
			if derr := setDeadline(r, time.Now()); derr != nil {
				recordCaptureErr(fmt.Errorf("set %s drain read deadline: %w", streamName, derr), false)
				_ = r.Close()
			}
			if waited(done, 250*time.Millisecond) {
				return
			}
			_ = r.Close()
			if waited(done, stallGrace) {
				return
			}
			// The pipe is closed, so the copy is not reading: a Write is
			// running, on this stream's writer or on the one it waits behind.
			// Ask a writer that can be interrupted to return. The copy may then
			// reach its own writer and find that one stalled too.
			for output.abortStalled(timeoutErr) {
				if waited(done, stallGrace) {
					return
				}
			}
			if waited(done, stallGrace) {
				return
			}
			// Nothing can interrupt this Write. Stop using the writers and
			// return without them; the copies can write nothing more.
			if stalled := output.seal(); stalled != nil {
				recordCaptureErr(fmt.Errorf("program %s output: %w", stalled.name, ErrOutputSinkStalled), false)
			}
		}
		waitOne("stdout", pipes.stdoutR, stdoutDone)
		waitOne("stderr", pipes.stderrR, stderrDone)
	}

	var startupErrCh chan string
	if pipes.startErrR != nil {
		startupErrCh = make(chan string, 1)
		go func(r *os.File) {
			defer r.Close()
			b, _ := io.ReadAll(io.LimitReader(r, 4096))
			startupErrCh <- strings.TrimSpace(string(b))
		}(pipes.startErrR)
	}
	// startupMessage waits for what the program's startup reported as its
	// failure, or "". It is read once, after the program was killed or ended.
	// A process that outlived the kill can still hold the pipe open, so the
	// wait is bounded and then ends the read, keeping what was reported.
	startupMessage := func() string {
		if startupErrCh == nil {
			return ""
		}
		_ = pipes.startErrR.SetReadDeadline(time.Now().Add(startupReportWait))
		return <-startupErrCh
	}

	pid := cmd.Process.Pid
	if cg != nil && !attachedAtClone {
		if err := cg.AddPID(pid); err != nil {
			revokeAuthority()
			killProcessGroup(pid)
			if pipes.syncW != nil {
				_ = pipes.syncW.Close()
				pipes.syncW = nil
			}
			killErr := cg.Kill()
			_ = cmd.Wait()
			waitDrain(150 * time.Millisecond)
			wrapped := withStartupMessage(fmt.Errorf("attach python program to child cgroup: %w", errors.Join(err, killErr)), startupMessage())
			return withCapture(ProgramOutcome{
				ConfinementFailed: true,
				Err:               wrapped,
				FailureKind:       "limit_killed",
				DurationMS:        time.Since(started).Milliseconds(),
				Message:           wrapped.Error(),
			})
		}
		if pipes.syncW != nil {
			syncErr := releaseStartSync(pipes.syncW)
			pipes.syncW = nil
			if syncErr != nil {
				revokeAuthority()
				killProcessGroup(pid)
				killErr := cg.Kill()
				_ = cmd.Wait()
				waitDrain(150 * time.Millisecond)
				startupMsg := startupMessage()
				var wrapped error
				msg := ""
				if startupMsg != "" {
					wrapped = fmt.Errorf("program startup confinement failed: %w: %s (%w)", ErrSandbox, startupMsg, errors.Join(syncErr, killErr))
					msg = startupMsg
				} else {
					wrapped = fmt.Errorf("release python program start sync gate: %w: %w", ErrSandbox, errors.Join(syncErr, killErr))
					msg = wrapped.Error()
				}
				return withCapture(ProgramOutcome{
					ConfinementFailed: true,
					Err:               wrapped,
					FailureKind:       "limit_killed",
					DurationMS:        time.Since(started).Milliseconds(),
					Message:           msg,
				})
			}
		}
	}
	if pipes.syncW != nil {
		_ = pipes.syncW.Close()
		pipes.syncW = nil
	}

	// Kill the entire process group (and child cgroup) on timeout, output-limit
	// breach, or parent cancellation.
	var timedOut atomic.Bool
	var watchKillMu sync.Mutex
	var watchKillErr error
	watchDone := make(chan struct{})
	stopWatch := context.AfterFunc(ctx, func() {
		defer close(watchDone)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil && !outputLimitExceeded.Load() {
			timedOut.Store(true)
		}
		revokeAuthority()
		if cg != nil {
			if kerr := cg.Kill(); kerr != nil {
				watchKillMu.Lock()
				watchKillErr = errors.Join(watchKillErr, kerr)
				watchKillMu.Unlock()
			}
		}
		killProcessGroup(pid)
	})
	err = cmd.Wait()
	// Interpreter process has exited: freeze timeout classification and disarm
	// the deadline watcher before revoking authority, killing descendants, and
	// draining any buffered pipe output.
	exitedAfterTimeout := errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil && !outputLimitExceeded.Load()
	watchStopped := stopWatch()
	cancel()
	revokeAuthority()
	if !watchStopped {
		<-watchDone
	}
	// Ensure no lingering descendants survive in the child cgroup or process group.
	var cgKillErr error
	if cg != nil {
		cgKillErr = cg.Kill()
	}
	killProcessGroup(pid)
	drainLimit := 150 * time.Millisecond
	if cg != nil {
		drainLimit = 2 * time.Second
	}
	if e.drainTimeout > 0 {
		drainLimit = e.drainTimeout
	}
	waitDrain(drainLimit)

	startupMsg := startupMessage()

	dur := time.Since(started).Milliseconds()
	watchKillMu.Lock()
	combinedKillErr := errors.Join(watchKillErr, cgKillErr)
	watchKillMu.Unlock()
	if combinedKillErr != nil {
		wrapped := withStartupMessage(fmt.Errorf("child cgroup subtree termination failed: %w: %w", ErrSandbox, combinedKillErr), startupMsg)
		return withCapture(ProgramOutcome{
			ConfinementFailed: true,
			Err:               wrapped,
			FailureKind:       "limit_killed",
			DurationMS:        dur,
			Message:           wrapped.Error(),
		})
	}
	if startupMsg != "" {
		wrapped := fmt.Errorf("program startup confinement failed: %w: %s", ErrSandbox, startupMsg)
		return withCapture(ProgramOutcome{
			ConfinementFailed: true,
			Err:               wrapped,
			DurationMS:        dur,
			Message:           startupMsg,
		})
	}
	out := withCapture(ProgramOutcome{DurationMS: dur})
	captureErr := out.Err
	var oomKilled bool
	if cg != nil {
		var oomErr error
		oomKilled, oomErr = cg.OOMKilled()
		if oomErr != nil {
			wrapped := fmt.Errorf("read child cgroup OOM evidence: %w", oomErr)
			out.OK = false
			out.ConfinementFailed = true
			if out.Err == nil {
				out.Err = wrapped
			} else {
				out.Err = errors.Join(out.Err, wrapped)
			}
			out.FailureKind = "limit_killed"
			out.Message = wrapped.Error()
			return out
		}
	}
	var observedExitCode *int
	var observedSignal *int
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				sig := int(ws.Signal())
				observedSignal = &sig
			} else {
				code := ws.ExitStatus()
				observedExitCode = &code
			}
		}
	}
	if outputLimitExceeded.Load() {
		out.FailureKind = string(ProgramFailureLimit)
		out.Message = "program output exceeded limit"
		out.Signal = observedSignal
		out.ExitCode = observedExitCode
		return out
	}
	if timedOut.Load() || exitedAfterTimeout {
		out.FailureKind = "timeout"
		out.Message = fmt.Sprintf("program exceeded %v timeout", e.spec.Limits.Timeout)
		return out
	}
	if oomKilled {
		out.FailureKind = "oom"
		// Report SIGKILL only when the interpreter itself was observed to die
		// from SIGKILL; descendant OOM kills where the parent survived or exited
		// otherwise preserve OOM classification without fabricating SIGKILL.
		if observedSignal != nil && *observedSignal == int(syscall.SIGKILL) {
			out.Signal = observedSignal
		}
		out.Message = "program terminated by child cgroup memory limit (OOM)"
		return out
	}
	if captureErr != nil {
		out.ExitCode = observedExitCode
		out.FailureKind = "exit_error"
		// A failed capture ends the program with SIGKILL, so that signal says
		// nothing about the program. Another one is its own.
		if observedSignal != nil && *observedSignal != int(syscall.SIGKILL) {
			out.Signal = observedSignal
			out.FailureKind = signalFailureKind(syscall.Signal(*observedSignal))
		}
		out.Message = fmt.Sprintf("program output capture incomplete: %v", captureErr)
		return out
	}
	if err == nil {
		code := 0
		out.OK = true
		out.ExitCode = &code
		return out
	}
	if observedSignal != nil {
		out.Signal = observedSignal
		sig := syscall.Signal(*observedSignal)
		out.FailureKind = signalFailureKind(sig)
		if resourceLimitSignal(sig) {
			out.Message = fmt.Sprintf("program killed by resource limit (%s)", sig)
		} else {
			out.Message = fmt.Sprintf("program terminated by signal %s", sig)
		}
		return out
	}
	if observedExitCode != nil {
		out.ExitCode = observedExitCode
		out.FailureKind = "exit_error"
		out.Message = fmt.Sprintf("program exited with status %d", *observedExitCode)
		return out
	}
	out.FailureKind = "exit_error"
	out.Message = err.Error()
	return out
}

// Destroy removes the scratch directory and all files created inside it.
func (e *ProgramExecutor) Destroy() error {
	if e == nil || e.spec.ScratchDir == "" {
		return nil
	}
	return os.RemoveAll(e.spec.ScratchDir)
}

// signalFailureKind is the failure kind of a program that sig ended.
func signalFailureKind(sig syscall.Signal) string {
	if resourceLimitSignal(sig) {
		return string(ProgramFailureLimit)
	}
	return string(ProgramFailureSignal)
}

// withStartupMessage adds what the program's startup reported to a failure
// that is returned for another reason.
func withStartupMessage(err error, msg string) error {
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w (program startup reported: %s)", err, msg)
}
