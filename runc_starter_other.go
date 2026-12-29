//go:build !linux

package agenttether

import (
	"context"
	"fmt"
)

// Start fails closed on non-Linux hosts because delegated runc child cgroups
// require Linux cgroup v2 and runc.
func (DelegatedRunc) Start(_ context.Context, s Isolation) (Instance, error) {
	if err := validateDelegatedIsolation(s); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("DelegatedRunc requires Linux with runc and cgroup v2: %w", ErrCgroupUnavailable)
}
