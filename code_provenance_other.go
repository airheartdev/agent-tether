//go:build !linux

package agenttether

import (
	"fmt"
	"net"
)

// ProgramCgroupPeerCheck fails closed on non-Linux hosts where Linux
// SO_PEERCRED and cgroup v2 peer verification are unavailable.
func ProgramCgroupPeerCheck(cgroupDir string) func(net.Conn) error {
	return func(net.Conn) error {
		return fmt.Errorf("cgroup peer verification unavailable on this platform (%s): %w", cgroupDir, ErrSandbox)
	}
}
