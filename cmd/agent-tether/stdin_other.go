//go:build !unix && !windows

package main

import (
	"fmt"
	"io"
	"os"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

// prepareInterruptibleStdin requires stdin to support read deadlines on
// non-Unix platforms instead of falling back to an uninterruptible read.
func prepareInterruptibleStdin(f *os.File) (io.Reader, func(), error) {
	if f == nil {
		return nil, func() {}, fmt.Errorf("stdin reader: %w", tether.ErrConfig)
	}
	if err := f.SetReadDeadline(time.Time{}); err != nil {
		return nil, func() {}, fmt.Errorf("stdin does not support read deadlines: %w: %w", tether.ErrConfig, err)
	}
	return f, func() {}, nil
}
