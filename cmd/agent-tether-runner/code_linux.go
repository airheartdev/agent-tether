package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

const scratchRoot = "/scratch"

func verifiedScratchDir(requireExec bool) (string, error) {
	if err := tether.VerifyScratchMount(scratchRoot, requireExec); err != nil {
		return "", err
	}
	return scratchRoot, nil
}

func runnerCgroupRoot() (string, error) {
	for _, candidate := range []string{"/sys/fs/cgroup/programs", "/sys/fs/cgroup"} {
		if err := tether.PrepareCgroupDelegation(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", tether.ErrCgroupUnavailable
}

// startLocalTool starts a sandbox-local code tool. ctx is the launch's: when
// it ends, output the box loop has not taken is abandoned.
func startLocalTool(ctx context.Context, runtimeName string, attempt tether.Limits, p tether.Policy, requestID int, spec tether.LocalExecSpec, args json.RawMessage, requests chan<- request, chunks chan<- localOutputChunk, localExited chan<- int, done chan<- localResult) bool {
	if !p.AllowsLocalTool(spec.Tool) {
		return false
	}
	go func() {
		if spec.Tool == tether.LocalToolExecPython {
			done <- runPythonLocalTool(ctx, runtimeName, attempt, requestID, spec, args, requests, chunks, localExited)
			return
		}
		started := time.Now()
		scratch, err := verifiedScratchDir(false)
		if err != nil {
			done <- localResult{Name: spec.Tool, SandboxErr: err}
			return
		}
		maxAudit := spec.MaxAuditBytes
		if maxAudit <= 0 {
			maxAudit = tether.DefaultMaxAuditOutput
		}
		// No executor watches a scratch tool's output, so each chunk waits
		// a bounded time for the box loop and the launch's end abandons it.
		delivery := newChunkDelivery(requestID, chunks)
		delivery.boundSends(chunkStallBound)
		stopDelivery := delivery.abortWhenDone(ctx)
		defer stopDelivery()
		stdoutW := tether.NewOutputChunkWriter("stdout", tether.DefaultOutputChunkBytes, maxAudit, delivery.send)
		scratchCap, err := spec.ResolvedScratchBytes()
		if err != nil {
			done <- localResult{Name: spec.Tool, SandboxErr: err}
			return
		}
		store := tether.NewScratchStore(scratch, scratchCap)
		total, dropped, err := store.ExecuteStream(spec.Tool, args, maxAudit, stdoutW)
		dur := time.Since(started).Milliseconds()
		res := localResult{
			Name:    spec.Tool,
			Payload: finalizeScratchAudit(stdoutW, total, dropped, err, dur),
		}
		done <- res
	}()
	return true
}

func runPythonLocalTool(launchCtx context.Context, runtimeName string, attempt tether.Limits, requestID int, spec tether.LocalExecSpec, rawArgs json.RawMessage, requests chan<- request, chunks chan<- localOutputChunk, localExited chan<- int) (res localResult) {
	started := time.Now()
	code, errPayload := decodePythonToolArgs(rawArgs, time.Since(started).Milliseconds())
	if errPayload != nil {
		return localResult{
			Name:    spec.Tool,
			Payload: *errPayload,
		}
	}
	scratchCap, err := spec.ResolvedScratchBytes()
	if err != nil {
		return localResult{Name: spec.Tool, SandboxErr: err}
	}
	limits := tether.ProgramLimits{}
	if spec.Limits != nil {
		limits = spec.Limits.ToProgramLimits()
	}
	if limits.ScratchBytes == 0 {
		limits.ScratchBytes = scratchCap
	}
	if runtimeName != "runc" {
		return localResult{Name: spec.Tool, SandboxErr: tether.ErrProgramConfinement}
	}
	scratch, err := verifiedScratchDir(true)
	if err != nil {
		return localResult{Name: spec.Tool, SandboxErr: err}
	}
	var bridge *tether.ProgramToolBridge
	// The bridge serves only the program's own cgroup. The cgroup is created
	// after the bridge, so until it is bound the verifier refuses every peer.
	programPeer := tether.NewProgramCgroupPeer()
	if spec.ProgramID != "" && requests != nil {
		var err error
		bridge, err = tether.NewProgramToolBridgeWithContext(scratch, func(bctx context.Context, name string, toolArgs json.RawMessage) (string, error) {
			r := request{
				Event: tether.Event{
					Kind: "tool",
					Name: name,
					Body: toolArgs,
					Provenance: &tether.ToolProvenance{
						ModelCallID: spec.CallID,
						ProgramID:   spec.ProgramID,
					},
				},
				Reply:    make(chan response, 1),
				Canceled: bctx.Done(),
			}
			if bctx.Err() != nil {
				return "", bctx.Err()
			}
			select {
			case <-bctx.Done():
				return "", bctx.Err()
			case requests <- r:
			}
			select {
			case ans := <-r.Reply:
				if ans.Delivered != nil {
					ans.Delivered <- nil
				}
				if bctx.Err() != nil {
					return "", bctx.Err()
				}
				return resolveBridgeResponse(ans)
			case <-bctx.Done():
				return "", bctx.Err()
			}
		}, programPeer)
		if err != nil {
			payload, sandboxErr := classifyBridgeSetupError(err, time.Since(started).Milliseconds())
			if sandboxErr != nil {
				return localResult{Name: spec.Tool, SandboxErr: sandboxErr}
			}
			return localResult{Name: spec.Tool, Payload: payload}
		}
		// The bridge directory is removed after the program's exit was
		// notified. A directory that cannot be removed still uses scratch
		// capacity, so the failure goes into this call's result.
		defer func() {
			cleanupErr := bridge.Close()
			if cleanupErr == nil {
				return
			}
			if res.SandboxErr != nil {
				res.SandboxErr = errors.Join(res.SandboxErr, cleanupErr)
				return
			}
			res.Payload = withCleanupFailure(res.Payload, cleanupErr)
		}()
	}
	cgroupRoot, err := runnerCgroupRoot()
	if err != nil {
		return localResult{Name: spec.Tool, SandboxErr: err}
	}
	progSpec := tether.ProgramSpec{
		Runtime:            tether.RuntimePython,
		PythonPath:         "/usr/bin/python3",
		ScratchDir:         scratch,
		Limits:             limits,
		AttemptMemoryBytes: attempt.MemoryBytes,
		AttemptMaxPIDs:     attempt.MaxPIDs,
		CgroupRoot:         cgroupRoot,
		RequireChildCgroup: true,
		CommandBuilder: func(ctx context.Context, pythonPath string, pyArgs []string) *exec.Cmd {
			cmdArgs := append([]string{"prog", runtimeName, scratch, pythonPath}, pyArgs...)
			cmd := exec.CommandContext(ctx, binary, cmdArgs...)
			// Bound Go runtime thread creation inside the child cgroup before
			// unix.Exec replaces the wrapper with Python so MinProgramMaxPIDs
			// stays viable regardless of host CPU count. Stripped before execve.
			cmd.Env = []string{"GOMAXPROCS=1", "GODEBUG=updatemaxprocs=0"}
			return cmd
		},
	}
	progSpec.OnProcessExit = func() {
		notifyProgramExit(bridge, localExited, requestID)
	}
	if bridge != nil {
		progSpec.ToolSocketPath = bridge.SocketPath()
		progSpec.PythonLibDir = bridge.LibDir()
		progSpec.OnCgroupCreated = func(cgroupDir string) {
			programPeer.Bind(cgroupDir)
		}
	}
	execer, err := tether.NewProgramExecutor(progSpec)
	if err != nil {
		if errors.Is(err, tether.ErrSandbox) {
			return localResult{Name: spec.Tool, SandboxErr: err}
		}
		return localResult{
			Name: spec.Tool,
			Payload: tether.LocalAuditPayload{
				Status:      "error",
				FailureKind: "exit_error",
				Error:       err.Error(),
			},
		}
	}

	maxAudit := spec.MaxAuditBytes
	if maxAudit <= 0 {
		maxAudit = tether.DefaultMaxAuditOutput
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var seqMu sync.Mutex
	delivery := newChunkDelivery(requestID, chunks)
	stopDelivery := delivery.abortWhenDone(launchCtx)
	defer stopDelivery()
	var totalEmitted int64
	var limitHit bool
	budget := tether.NewOutputBudget(maxAudit, func() {
		seqMu.Lock()
		limitHit = true
		seqMu.Unlock()
		cancel()
	})
	emitChunk := func(stream, encoding, data string) error {
		seqMu.Lock()
		defer seqMu.Unlock()
		rawLen, err := tether.DecodedOutputLen(encoding, data)
		if err != nil {
			return err
		}
		if totalEmitted+int64(rawLen) > maxAudit {
			limitHit = true
			cancel()
			return tether.ErrSize
		}
		// The chunk counts as emitted only once the box loop has taken it. A
		// delivery the executor aborted fails here, and the writer accounts
		// for the chunk as dropped.
		if err := delivery.send(stream, encoding, data); err != nil {
			return err
		}
		totalEmitted += int64(rawLen)
		return nil
	}
	stdoutW := tether.NewOutputChunkWriterWithBudget("stdout", tether.DefaultOutputChunkBytes, budget, emitChunk)
	stderrW := tether.NewOutputChunkWriterWithBudget("stderr", tether.DefaultOutputChunkBytes, budget, emitChunk)

	// The executor aborts chunk delivery through these sinks when a writer is
	// still handing a chunk to the box loop after the output drain deadline.
	out := execer.RunWithStreams(ctx, code, abortableSink{Writer: stdoutW, delivery: delivery}, abortableSink{Writer: stderrW, delivery: delivery})
	// Ensure the bridge is shut down immediately upon program termination even if
	// OnProcessExit did not run (for example on startup failure); recursive
	// directory cleanup runs via defer bridge.Close() after exit notification.
	if bridge != nil {
		bridge.Shutdown()
	}
	if out.ConfinementFailed {
		err := out.Err
		if err == nil {
			err = fmt.Errorf("%w: %s", tether.ErrSandbox, out.Message)
		}
		return localResult{Name: spec.Tool, SandboxErr: err}
	}
	seqMu.Lock()
	wasLimitHit := limitHit
	seqMu.Unlock()
	// The executor's drain deadline has passed, so nothing aborts a stuck
	// delivery any more: the final flush of what the writers still buffer
	// waits a bounded time for the box loop.
	delivery.boundSends(chunkStallBound)
	payload := finalizeProgramAudit(out, stdoutW, stderrW, budget, wasLimitHit)
	if errors.Is(out.Err, tether.ErrProgramCleanup) {
		payload = withCleanupFailure(payload, out.Err)
	}
	return localResult{Name: spec.Tool, Payload: payload}
}
