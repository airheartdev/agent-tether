package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

func emitRaw(raw []byte, maxFrame int) bool {
	if maxFrame == 0 {
		maxFrame = tether.DefaultMaxFrame
	}
	if len(raw) > maxFrame {
		return false
	}
	_, e := os.Stdout.Write(append(raw, '\n'))
	return e == nil
}

func emit(event tether.Event, maxFrame int) bool {
	raw, e := tether.EncodeEventWithLimit(event, maxFrame)
	if e != nil {
		return false
	}
	return emitRaw(raw, maxFrame)
}
func failure(reason, category string) int {
	emit(tether.Event{Kind: "failure", Reason: reason, Category: category}, tether.DefaultMaxFrame)
	return 1
}

// selfCgroupDir resolves this process's cgroup v2 directory from
// /proc/self/cgroup, falling back to the cgroup mount root.
func selfCgroupDir() string {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "/sys/fs/cgroup"
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			clean := path.Clean("/" + strings.TrimPrefix(rel, "/"))
			if clean == "/" {
				return "/sys/fs/cgroup"
			}
			return filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(clean, "/"))
		}
	}
	return "/sys/fs/cgroup"
}

func oomCount(runtime string) *uint64 {
	if runtime != "runc" {
		return nil
	}
	n, ok := tether.ReadLocalOOMKillCount(selfCgroupDir())
	if !ok {
		return nil
	}
	return &n
}

// launch is the setup both modes share: the pinned policy, the sandbox
// preflight, and the model listener and tool relay that feed requests. A
// non-empty reason names the failure to report.
type launch struct {
	policy   tether.Policy
	endpoint string
	requests chan request
	// overload reports that the inference listener turned a request away at
	// its in-flight bound.
	overload overloadSignal
	closers  []io.Closer
	// ctx ends when the launch closes, which releases listener and relay
	// handlers still waiting on the loop.
	ctx    context.Context
	cancel context.CancelFunc
}

func (l *launch) Close() {
	l.cancel()
	for i := len(l.closers) - 1; i >= 0; i-- {
		_ = l.closers[i].Close()
	}
}

// startRelay listens on an ephemeral loopback TCP port for the CLI's MCP
// relay and writes the per-attempt token config the relay client reads.
func startRelay() (net.Listener, string, error) {
	relayListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	token, err := writeRelayConfig(relayDir, relayConfigPath, relayListener.Addr().String())
	if err != nil {
		_ = relayListener.Close()
		return nil, "", err
	}
	return relayListener, token, nil
}

// openLaunch prepares the launch for the verified policy p. The preflight
// allows for the sandbox-local code tools the start frame names (attempts
// only; a session start that names any is refused); tokenCount serves the
// policy's token-count route. sessionConcurrency is the session's request
// concurrency, or zero for an attempt; it sizes the inference listener's
// bounds on held requests and open connections.
func openLaunch(start tether.Start, p tether.Policy, startPIDs, maxFrame int, tools []tether.Definition, slots, queue, sessionConcurrency int, localTools, tokenCount bool) (*launch, string) {
	wantsLocal, wantsExecPython, ok := localToolNeeds(p, start.LocalTools)
	if !ok || (wantsLocal && !localTools) {
		return nil, "start"
	}
	tmpBytes := start.TmpfsBytes
	if tmpBytes == 0 {
		tmpBytes = tether.DefaultTmpfs
	}
	if preflight(start.Runtime, start.Memory, startPIDs, tmpBytes, wantsLocal, wantsExecPython) != nil || os.Mkdir("/tmp/cli", 0700) != nil {
		return nil, "sandbox"
	}
	loopCtx, cancelLoop := context.WithCancel(context.Background())
	l := &launch{policy: p, requests: make(chan request, queue), overload: newOverloadSignal(), ctx: loopCtx, cancel: cancelLoop}
	rawListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "sandbox"
	}
	inFlight := requestsInFlight(sessionConcurrency)
	httpListener := newLimitListener(rawListener, inferenceConnections(inFlight))
	l.closers = append(l.closers, httpListener)
	relayListener, relayToken, err := startRelay()
	if err != nil {
		l.Close()
		return nil, "sandbox"
	}
	l.closers = append(l.closers, relayListener)
	addr := httpListener.Addr().String()
	l.endpoint = "http://" + addr
	srv := &http.Server{Handler: listener(loopCtx, addr, p, maxFrame, tokenCount, tether.BoxInferenceLimit{MaxInFlight: inFlight, Rejected: l.overload.rejected}, l.requests), BaseContext: func(net.Listener) context.Context { return loopCtx }, ReadTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	l.closers = append(l.closers, srv)
	go srv.Serve(httpListener)
	go serveTools(loopCtx, relayListener, relayToken, tools, maxFrame, slots, l.requests)
	return l, ""
}

// spawn starts the CLI and returns the process handle the loops use. It
// reports false when the sandbox cannot give exit evidence or start the CLI.
// With startupErr the CLI wrapper reports a failed start on an inherited
// close-on-exec pipe, which the handle exposes as startupErr. Both modes ask
// for it: it is the evidence that tells a failed start from a CLI exit.
func spawn(cmd *exec.Cmd, runtime string, startupErr bool) (*cliProcess, bool) {
	before := oomCount(runtime)
	if runtime == "runc" && before == nil {
		return nil, false
	}
	var startupErrCh chan string
	var errR, errW *os.File
	if startupErr {
		var err error
		if errR, errW, err = os.Pipe(); err != nil {
			return nil, false
		}
		fd := 3 + len(cmd.ExtraFiles)
		cmd.ExtraFiles = append(cmd.ExtraFiles, errW)
		cmd.Env = append(cmd.Env, tether.StartupErrorFDEnv+"="+strconv.Itoa(fd))
	}
	if cmd.Start() != nil {
		if startupErr {
			_ = errR.Close()
			_ = errW.Close()
		}
		return nil, false
	}
	if startupErr {
		_ = errW.Close()
		startupErrCh = make(chan string, 1)
		go func() {
			defer errR.Close()
			b, _ := io.ReadAll(io.LimitReader(errR, 4096))
			startupErrCh <- strings.TrimSpace(string(b))
		}()
	}
	exited := make(chan syscall.WaitStatus, 1)
	go func() { _ = cmd.Wait(); exited <- cmd.ProcessState.Sys().(syscall.WaitStatus) }()
	return &cliProcess{
		exited:     exited,
		signal:     func(sig syscall.Signal) error { return syscall.Kill(-cmd.Process.Pid, sig) },
		oom:        func() *uint64 { return oomCount(runtime) },
		before:     before,
		startupErr: startupErrCh,
	}, true
}

func run(lease string, maxFrame int) int {
	frames := readLines(os.Stdin, maxFrame)
	first, ok := <-frames
	if !ok || first.Err != nil {
		return failure("start", "")
	}
	start, _, err := tether.DecodeStartWithLimit(first.Raw, maxFrame)
	if err != nil || start.Protocol != tether.ProtocolVersion || strconv.FormatInt(start.LeaseMillis, 10) != lease || !tether.ValidWireModel(start.WireModel) {
		return failure("start", "")
	}
	startFrame := start.MaxFrame
	if startFrame == 0 {
		startFrame = tether.DefaultMaxFrame
	}
	startPIDs := start.MaxPIDs
	if startPIDs == 0 {
		startPIDs = tether.DefaultPIDs
	}
	startModelCalls := start.MaxModelCalls
	if startModelCalls == 0 {
		startModelCalls = tether.MaxTurns
	}
	startOutputTokens := start.MaxOutputTokens
	if startOutputTokens == 0 {
		startOutputTokens = tether.DefaultMaxOutputTokens
	}
	attemptLimits := tether.Limits{
		MaxFrame:        startFrame,
		MemoryBytes:     start.Memory,
		TmpfsBytes:      start.TmpfsBytes,
		MaxPIDs:         startPIDs,
		MaxModelCalls:   startModelCalls,
		MaxOutputTokens: startOutputTokens,
	}
	if startFrame != maxFrame || attemptLimits.Validate() != nil || start.Memory == 0 {
		return failure("start", "")
	}
	if start.Session != nil {
		return runSession(start, maxFrame, startPIDs, frames)
	}
	if start.Input.ValidateReferenceWithLimits(attemptLimits) != nil {
		return failure("start", "")
	}
	p, e := loadRunnerPolicy(runnerProfilesDir, start.Profile, runtime.GOARCH, start.Policy)
	if e != nil {
		return failure("start", "")
	}
	l, reason := openLaunch(start, p, startPIDs, maxFrame, start.Input.Tools, 8, 0, 0, true, false)
	if reason != "" {
		return failure(reason, "")
	}
	defer l.Close()
	cmd, err := command(start, l.policy, l.endpoint)
	if err != nil {
		return failure("start", "")
	}
	proc, ok := spawn(cmd, start.Runtime, true)
	if !ok {
		return failure("sandbox", "")
	}
	loop := attemptLoop{
		runnerLoop: runnerLoop{maxFrame: maxFrame, emit: emit, emitRaw: emitRaw, proc: proc, frames: frames, requests: l.requests},
		startLocal: func(id int, spec tether.LocalExecSpec, args json.RawMessage, chunks chan<- localOutputChunk, exited chan<- int, done chan<- localResult) bool {
			if !slices.Contains(start.LocalTools, spec.Tool) {
				return false
			}
			return startLocalTool(l.ctx, start.Runtime, attemptLimits, l.policy, id, spec, args, l.requests, chunks, exited, done)
		},
	}
	return loop.run()
}

func runSession(start tether.Start, maxFrame int, startPIDs int, frames <-chan line) int {
	s := start.Session
	maxReqTimeoutMs := (tether.HardMaxPause + tether.DefaultCLIRequestTimeoutMargin).Milliseconds()
	if s == nil || s.Mode != "session" || s.MaxConcurrency < 1 || s.MaxConcurrency > tether.HardMaxConcurrency || s.MaxModelCalls < 1 || s.MaxModelCalls > tether.HardMaxModelCalls || s.RequestTimeoutMillis < 0 || s.RequestTimeoutMillis > maxReqTimeoutMs {
		return failure("start", "")
	}
	sin := tether.SessionInput{
		Instructions:   s.Instructions,
		Parts:          s.Parts,
		Seed:           s.Seed,
		Model:          s.Model,
		AllowedModels:  s.AllowedModels,
		MaxTokens:      s.MaxTokens,
		Tools:          s.Tools,
		NativeFeatures: s.NativeFeatures,
	}
	if sin.ValidateWithLimit(maxFrame, tether.HardMaxOutputTokens) != nil {
		return failure("start", "")
	}
	// Session mode drives only the built-in claude and codex CLIs, so it does
	// not load image-pinned third-party profiles, and it does not run
	// sandbox-local code-mode tools.
	p, e := tether.VerifyPolicyForArch(start.Profile, runtime.GOARCH, start.Policy)
	if e != nil {
		return failure("start", "")
	}
	if !p.SupportsSessions() {
		return failure("start", "")
	}
	l, reason := openLaunch(start, p, startPIDs, maxFrame, s.Tools, requestsInFlight(s.MaxConcurrency), s.MaxConcurrency, s.MaxConcurrency, false, p.Session.TokenCountPath != "")
	if reason != "" {
		return failure(reason, "")
	}
	defer l.Close()
	cmd, cliStdin, cliStdout, stdoutChildEnd, err := sessionCommand(start, p, l.endpoint)
	if err != nil {
		return failure("start", "")
	}
	proc, ok := spawn(cmd, start.Runtime, true)
	// The CLI holds its own end of the stdout pipe now, or never will.
	_ = stdoutChildEnd.Close()
	if !ok {
		_ = cliStdin.Close()
		_ = cliStdout.Close()
		return failure("sandbox", "")
	}
	stdoutLines := scanCLIStdout(cliStdout, max(maxFrame+1, 1<<20))
	limits := turnQueueLimits{items: defaultTurnQueueItems, bytes: max(4*maxFrame, 1<<20)}
	stdinWriter := newCLIWriter(cliStdin, limits.items, limits.bytes)
	defer proc.kill()
	defer stdinWriter.Close()

	// The driver follows the launch family, which a profile under another
	// name can share; the profile id only names the policy.
	driver := newSeededCLISessionDriver(p.LaunchAdapter(), s.Model, s.NativeFeatures, "/tmp/cli", limits, tether.RenderSeed(s.Seed))
	if err := driver.Start(s.Parts); err != nil {
		return failure("sandbox", "")
	}
	loop := sessionLoop{
		runnerLoop:     runnerLoop{maxFrame: maxFrame, emit: emit, emitRaw: emitRaw, proc: proc, frames: frames, requests: l.requests},
		overload:       l.overload,
		maxConcurrency: s.MaxConcurrency,
		stdoutLines:    stdoutLines,
		stdin:          stdinWriter,
		driver:         driver,
		turnState:      newSessionTurnStateWithLimits(len(s.Parts) > 0, limits.items, limits.bytes),
	}
	if len(s.Parts) == 0 && p.LaunchAdapter() != "codex" {
		// This CLI says nothing until it is written to, so the session is
		// ready once the CLI runs inside its confinement, and not before.
		if end := proc.awaitStart(); end != nil {
			emit(*end, maxFrame)
			return 1
		}
		if !loop.emitIdle(0, tether.TurnReady) {
			return 1
		}
	}
	return loop.run()
}
