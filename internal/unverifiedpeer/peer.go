// Package unverifiedpeer holds the program-bridge peer verifier that verifies
// nothing. It exists so that a test of ProgramToolBridge that is not about
// peer verification has to say, by name, that it runs without it.
//
// Only test files may import this package; seam_lint_test.go enforces that. A
// bridge built with it serves host tool calls to any local process that can
// reach its socket.
package unverifiedpeer

import "net"

// AnyPeer accepts every connection.
type AnyPeer struct{}

// VerifyProgramPeer accepts conn without looking at it.
func (AnyPeer) VerifyProgramPeer(net.Conn) error { return nil }
