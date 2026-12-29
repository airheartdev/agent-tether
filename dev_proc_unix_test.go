//go:build unix

package agenttether

import (
	"context"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDevProcessTreeUnixWaitTreeGoneErrors(t *testing.T) {
	t.Run("timeout-when-group-stays-alive", func(t *testing.T) {
		var sigkills int
		tree := &devProcessTree{
			pid:  4242,
			pgid: 4242,
			killFn: func(_ int, sig syscall.Signal) error {
				if sig == syscall.SIGKILL {
					sigkills++
				}
				return nil
			},
		}
		err := tree.WaitTreeGone(25 * time.Millisecond)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.GreaterOrEqual(t, sigkills, 1)
	})

	t.Run("probe-error-propagated", func(t *testing.T) {
		tree := &devProcessTree{
			pid:  4242,
			pgid: 4242,
			killFn: func(_ int, _ syscall.Signal) error {
				return syscall.EPERM
			},
		}
		err := tree.WaitTreeGone(25 * time.Millisecond)
		require.ErrorIs(t, err, syscall.EPERM)
	})

	t.Run("terminate-error-propagated", func(t *testing.T) {
		tree := &devProcessTree{
			pid:  4242,
			pgid: 4242,
			killFn: func(_ int, _ syscall.Signal) error {
				return syscall.EPERM
			},
		}
		killed, err := tree.Terminate()
		require.False(t, killed)
		require.ErrorIs(t, err, syscall.EPERM)
	})

	t.Run("esrch-succeeds", func(t *testing.T) {
		tree := &devProcessTree{
			pid:  4242,
			pgid: 4242,
			killFn: func(_ int, _ syscall.Signal) error {
				return syscall.ESRCH
			},
		}
		require.NoError(t, tree.WaitTreeGone(25*time.Millisecond))
		killed, err := tree.Terminate()
		require.False(t, killed)
		require.NoError(t, err)
	})
}
