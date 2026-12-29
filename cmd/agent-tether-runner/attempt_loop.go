package main

import (
	"encoding/json"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
)

// attemptLoop serves one attempt: a strict alternation of one pending CLI
// request and one host reply until the final reply or a failure. While a
// sandbox-local code tool runs, the program's own nested tool calls and its
// output chunks are served in between.
type attemptLoop struct {
	runnerLoop
	// startLocal starts a sandbox-local code tool for the request with the
	// given id. The tool reports its output on chunks, its interpreter exit
	// on exited and its audited result on done. It reports false when the
	// policy does not allow the tool.
	startLocal func(id int, spec tether.LocalExecSpec, args json.RawMessage, chunks chan<- localOutputChunk, exited chan<- int, done chan<- localResult) bool
}

// localResult and localOutputChunk are the box loop's local-tool types.
type (
	localResult      = tether.LocalToolResult
	localOutputChunk = tether.LocalOutputChunk
)

// run serves the attempt through the box loop shared with insecure-dev. This
// is the container adapter: the CLI is the confined child process, killed
// with SIGKILL, and its exit is read from its wait status.
func (l *attemptLoop) run() int {
	loop := tether.BoxAttempt[syscall.WaitStatus]{
		MaxFrame:   l.maxFrame,
		Emit:       l.emit,
		EmitRaw:    l.emitRaw,
		Frames:     l.frames,
		Requests:   l.requests,
		Kill:       l.proc.kill,
		Exited:     l.proc.exited,
		ExitEvent:  l.proc.exitEvent,
		StartLocal: l.startLocal,
	}
	if l.proc.startupErr != nil {
		loop.StartupFailed = l.proc.startupFailed
	}
	return loop.Run()
}
