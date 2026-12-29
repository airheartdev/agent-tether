//go:build windows

package agenttether

import (
	"os"
	"syscall"
)

func devExitEvidence(ps *os.ProcessState, sent bool) (ExitEvidence, error) {
	if ps == nil {
		return ExitEvidence{}, ErrFrame
	}
	ws, ok := ps.Sys().(syscall.WaitStatus)
	if !ok {
		return ExitEvidence{}, ErrFrame
	}
	return devExitEvidenceWindows(ws.ExitCode, sent)
}
