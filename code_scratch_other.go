//go:build !linux

package agenttether

import "fmt"

// VerifyScratchMount fails closed on non-Linux hosts where container mount
// flags cannot be verified.
func VerifyScratchMount(path string, _ bool) error {
	return fmt.Errorf("scratch mount verification for %s requires Linux: %w", path, ErrSandbox)
}
