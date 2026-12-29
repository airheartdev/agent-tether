package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"os/exec"
	"time"
)

// stdoutDrainWait bounds how long the end of a session waits for the rest of
// the CLI's stdout. The CLI has exited or been killed by then and the pipe ends
// with it, so the wait only runs out when a descendant holds the pipe open.
const stdoutDrainWait = 250 * time.Millisecond

// ownStdoutPipe connects cmd's stdout to a pipe whose read end belongs to
// the caller. exec.Cmd.StdoutPipe is not used because Wait closes its read
// end as soon as the process exits, which drops whatever the CLI wrote last
// and was not read yet. The caller closes childEnd once cmd has started or
// failed to start, so the read end sees the end of the stream when the last
// process holding the pipe exits.
func ownStdoutPipe(cmd *exec.Cmd) (read io.ReadCloser, childEnd io.Closer, err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdout = w
	return r, w, nil
}

type cliStdoutLine struct {
	raw []byte
	err error
}

// scanCLIStdout reads newline-delimited CLI stdout lines up to maxLineBytes
// and propagates any scanner failure (such as bufio.ErrTooLong on oversized
// output) rather than silently closing the channel.
func scanCLIStdout(r io.Reader, maxLineBytes int) <-chan cliStdoutLine {
	if maxLineBytes < 1 {
		maxLineBytes = 1 << 20
	}
	// Unbuffered: a line can be as long as a frame, and a CLI that writes
	// faster than the runner reads waits on its pipe.
	ch := make(chan cliStdoutLine)
	go func() {
		defer close(ch)
		scan := bufio.NewScanner(r)
		initBuf := 8192
		if maxLineBytes < initBuf {
			initBuf = maxLineBytes
		}
		scan.Buffer(make([]byte, initBuf), maxLineBytes)
		for scan.Scan() {
			ch <- cliStdoutLine{raw: bytes.Clone(scan.Bytes())}
		}
		if err := scan.Err(); err != nil {
			ch <- cliStdoutLine{err: err}
		}
	}()
	return ch
}
