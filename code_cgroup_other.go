//go:build !linux

package agenttether

import "fmt"

func verifyCgroupFilesystem(root string) error {
	return fmt.Errorf("cgroup root %s requires Linux cgroup v2: %w", root, ErrCgroupUnavailable)
}

func verifyPIDInCgroup(_ string, _ int) error {
	return ErrCgroupUnavailable
}
