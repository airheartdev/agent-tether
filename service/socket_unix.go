//go:build !windows

package service

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
)

// socketMode is the only mode the service socket ever has under its public
// name: the owner alone may connect.
const socketMode os.FileMode = 0o600

// socketBound runs once the socket is bound and before it is restricted or
// published. Tests use it to observe the only state in which the socket has
// the mode the umask gave it.
var socketBound = func(staged string) {}

// errSocketSetup marks a failure to create the service socket restricted.
var errSocketSetup = errors.New("create restricted service socket")

// errSocketPathTooLong marks a socket path no client could connect to.
var errSocketPathTooLong = errors.New("service socket path is too long")

// listenRestricted binds the service socket so that it is never reachable
// with looser permissions than socketMode, whatever the process umask is.
//
// bind(2) creates the socket file with mode 0777 &^ umask, and the umask is
// process-wide, so it cannot be tightened here without racing every other
// goroutine that creates a file. Instead the socket is bound inside a new
// directory that only this user can search, restricted there, and only then
// given its public name with link(2). link(2) refuses an existing name, so a
// file, symlink, directory, stale socket or running service at path is left
// untouched, exactly as a direct bind would leave it.
func listenRestricted(path string) (net.Listener, os.FileInfo, error) {
	// The socket is bound under a staging name and published with link(2),
	// which has no address-length limit. A public name too long for
	// connect(2) would publish a socket nobody can reach, so it is refused
	// here as a direct bind would refuse it.
	if limit := len(syscall.RawSockaddrUnix{}.Path); len(path) >= limit {
		return nil, nil, fmt.Errorf("%w: %w: socket path %s is %d bytes, the limit is %d", errSocketPathTooLong, tether.ErrConfig, path, len(path), limit-1)
	}
	// An occupied path is refused before anything is created. link(2) below
	// is what enforces this; the early test only avoids needless work.
	if _, err := os.Lstat(path); err == nil {
		return nil, nil, occupiedSocketError(path, syscall.EADDRINUSE)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: stat socket %s: %w", errSocketSetup, path, err)
	}
	private, err := makePrivateDir(filepath.Dir(path))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: private directory for %s: %w", errSocketSetup, path, err)
	}
	staged := filepath.Join(private, "s")
	removeStaging := func() {
		_ = os.Remove(staged)
		_ = os.Remove(private)
	}
	ln, err := net.Listen("unix", staged)
	if err != nil {
		removeStaging()
		return nil, nil, fmt.Errorf("%w: listen unix %s: %w", errSocketSetup, path, err)
	}
	if uln, ok := ln.(*net.UnixListener); ok {
		// The listener must never unlink by name: the public name may come to
		// belong to someone else (see removeOwnedSocket).
		uln.SetUnlinkOnClose(false)
	}
	fail := func(err error) (net.Listener, os.FileInfo, error) {
		_ = ln.Close()
		removeStaging()
		return nil, nil, err
	}
	socketBound(staged)
	if err := os.Chmod(staged, socketMode); err != nil {
		return fail(fmt.Errorf("%w: chmod socket %s: %w", errSocketSetup, path, err))
	}
	info, err := os.Lstat(staged)
	if err != nil {
		return fail(fmt.Errorf("%w: stat socket %s: %w", errSocketSetup, path, err))
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != socketMode {
		return fail(fmt.Errorf("%w: %w: staged socket for %s has mode %v", errSocketSetup, tether.ErrConfig, path, info.Mode()))
	}
	if err := os.Link(staged, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fail(occupiedSocketError(path, err))
		}
		return fail(fmt.Errorf("%w: publish socket %s: %w", errSocketSetup, path, err))
	}
	removeStaging()
	published, err := os.Lstat(path)
	if err != nil || published.Mode()&os.ModeSocket == 0 || published.Mode().Perm() != socketMode || !os.SameFile(info, published) {
		_ = ln.Close()
		removeOwnedSocket(path, info)
		return nil, nil, fmt.Errorf("%w: socket path %s changed during setup", tether.ErrConfig, path)
	}
	return ln, published, nil
}

// occupiedSocketError reports a socket path that already holds something. It
// carries EADDRINUSE, as a direct bind over the path would.
func occupiedSocketError(path string, cause error) error {
	if errors.Is(cause, syscall.EADDRINUSE) {
		return fmt.Errorf("%w: listen unix %s: %w", tether.ErrConfig, path, cause)
	}
	return fmt.Errorf("%w: listen unix %s: %w: %w", tether.ErrConfig, path, syscall.EADDRINUSE, cause)
}

// makePrivateDir creates a directory under parent that only this user can
// enter. mkdir(2) can only lose permission bits to the umask, never gain
// them, so no umask makes the directory searchable by anyone else; the mode
// is still read back, because an umask that removes the owner's own bits
// would leave a directory this process cannot use.
func makePrivateDir(parent string) (string, error) {
	for range 16 {
		var raw [4]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		// The name is short because it counts against the socket path limit.
		dir := filepath.Join(parent, "."+hex.EncodeToString(raw[:]))
		err := os.Mkdir(dir, 0o700)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.Remove(dir)
			return "", err
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			_ = os.Remove(dir)
			if err == nil {
				err = fmt.Errorf("private directory %s has mode %v", dir, info.Mode())
			}
			return "", err
		}
		return dir, nil
	}
	return "", errors.New("no free private directory name")
}
