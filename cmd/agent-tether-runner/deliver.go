package main

import (
	"errors"

	tether "github.com/airheartdev/agent-tether"
)

func resolveBridgeResponse(ans response) (string, error) {
	if ans.Denied {
		if ans.ErrMsg != "" {
			return "", errors.New(ans.ErrMsg)
		}
		return "", errors.New("host tool call refused")
	}
	if ans.IsError {
		if ans.Body != "" {
			return "", errors.New(ans.Body)
		}
		return "", errors.New("host tool returned error")
	}
	return ans.Body, nil
}

// notifyProgramExit immediately cancels any outstanding bridge call, stops
// accepting new bridge connections, and notifies the runner loop to emit
// local_exit without waiting for recursive bridge-directory cleanup.
func notifyProgramExit(bridge *tether.ProgramToolBridge, localExited chan<- int, requestID int) {
	if bridge != nil {
		bridge.Shutdown()
	}
	if localExited != nil {
		select {
		case localExited <- requestID:
		default:
		}
	}
}
