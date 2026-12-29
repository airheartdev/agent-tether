//go:build windows

package service

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
)

// listenRestricted binds the service socket. Windows has no umask and no
// POSIX mode bits: the socket file takes its access control list from the
// directory it is created in, at creation, so there is no looser state to
// close. Who may connect is decided by that directory's access control list.
func listenRestricted(path string) (net.Listener, os.FileInfo, error) {
	ln, err := net.Listen("unix", path)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, fmt.Errorf("%w: listen unix %s: %w", tether.ErrConfig, path, err)
		}
		return nil, nil, fmt.Errorf("listen unix %s: %w", path, err)
	}
	if uln, ok := ln.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	info, err := os.Lstat(path)
	if err != nil {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("stat socket %s: %w", path, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("%w: socket path %s replaced by non-socket", tether.ErrConfig, path)
	}
	after, err := os.Lstat(path)
	if err != nil || after.Mode()&os.ModeSocket == 0 || !os.SameFile(info, after) {
		_ = ln.Close()
		removeOwnedSocket(path, info)
		return nil, nil, fmt.Errorf("%w: socket path %s changed during setup", tether.ErrConfig, path)
	}
	return ln, info, nil
}
