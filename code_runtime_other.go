//go:build !linux

package agenttether

import "os/exec"

func attachCgroupAtClone(_ *exec.Cmd, _ *ChildCgroup) (func(), bool, error) {
	return func() {}, false, nil
}
