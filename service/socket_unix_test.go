//go:build !windows

package service

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	tether "github.com/airheartdev/agent-tether"
)

// withUmask runs fn under the given process umask. The service tests do not
// run in parallel, so no other test creates files meanwhile.
func withUmask(t *testing.T, mask int, fn func()) {
	t.Helper()
	old := syscall.Umask(mask)
	defer syscall.Umask(old)
	fn()
}

// The service socket is never reachable with looser permissions than 0600,
// whatever the umask: while it has the mode the umask gave it, it has no
// public name and sits in a directory only the owner can search.
// See SECURITY.md, "Owned Unix-socket lifecycle".
func TestServiceSocketIsCreatedRestrictedUnderAnyUmask(t *testing.T) {
	for _, mask := range []int{0o000, 0o002, 0o022, 0o077, 0o777} {
		sock := shortTempSocket(t, "umask.sock")
		parent := filepath.Dir(sock)
		observed := 0
		socketBound = func(staged string) {
			observed++
			// No public name yet: nothing to connect to.
			_, err := os.Lstat(sock)
			require.ErrorIs(t, err, os.ErrNotExist, "umask %04o: socket was public before it was restricted", mask)
			// The staged socket is the only socket, and nobody else can reach it.
			dirInfo, err := os.Lstat(filepath.Dir(staged))
			require.NoError(t, err)
			require.True(t, dirInfo.IsDir())
			require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(), "umask %04o: staging directory is searchable by others", mask)
			require.Equal(t, parent, filepath.Dir(filepath.Dir(staged)))
		}
		var srv *Server
		var err error
		withUmask(t, mask, func() { srv, err = New(Options{SocketPath: sock}) })
		socketBound = func(string) {}
		require.NoError(t, err, "umask %04o", mask)
		require.Equal(t, 1, observed)

		info, err := os.Lstat(sock)
		require.NoError(t, err)
		require.NotZero(t, info.Mode()&os.ModeSocket)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "umask %04o", mask)

		// Nothing but the socket is left behind in its directory.
		entries, err := os.ReadDir(parent)
		require.NoError(t, err)
		require.Len(t, entries, 1, "umask %04o: staging directory left behind", mask)
		require.Equal(t, filepath.Base(sock), entries[0].Name())

		// The published name reaches the listener.
		resp, err := unixHTTPClient(sock).Get("http://unix/v1/health")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		_ = resp.Body.Close()

		require.NoError(t, srv.Close())
		_, err = os.Lstat(sock)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
}

// A path that already holds something is refused with ErrConfig and
// EADDRINUSE, is left untouched, and leaves no staging directory behind.
func TestServiceSocketRefusesOccupiedPathWithoutResidue(t *testing.T) {
	sock := shortTempSocket(t, "taken.sock")
	parent := filepath.Dir(sock)
	stale, err := net.Listen("unix", sock)
	require.NoError(t, err)
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	require.NoError(t, stale.Close())
	before, err := os.Lstat(sock)
	require.NoError(t, err)

	srv, err := New(Options{SocketPath: sock})
	require.Nil(t, srv)
	require.ErrorIs(t, err, tether.ErrConfig)
	require.ErrorIs(t, err, syscall.EADDRINUSE)

	after, err := os.Lstat(sock)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after))
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

// A path that appears between the first test and publication is still refused
// and kept: link(2), not the early test, is what protects it.
func TestServiceSocketRefusesPathCreatedDuringSetup(t *testing.T) {
	sock := shortTempSocket(t, "late.sock")
	parent := filepath.Dir(sock)
	socketBound = func(string) {
		require.NoError(t, os.WriteFile(sock, []byte("precious"), 0o600))
	}
	defer func() { socketBound = func(string) {} }()

	srv, err := New(Options{SocketPath: sock})
	require.Nil(t, srv)
	require.ErrorIs(t, err, tether.ErrConfig)
	require.ErrorIs(t, err, syscall.EADDRINUSE)

	got, err := os.ReadFile(sock)
	require.NoError(t, err)
	require.Equal(t, "precious", string(got))
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

// A public name longer than a Unix socket address can hold is refused before
// anything is created: the staging name would bind and link(2) would publish
// a socket no client can connect to. See SECURITY.md, "Owned Unix-socket
// lifecycle".
func TestServiceSocketRefusesPathNoClientCouldReach(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ts")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	limit := len(syscall.RawSockaddrUnix{}.Path)
	name := make([]byte, limit)
	for i := range name {
		name[i] = 'a'
	}
	path := filepath.Join(dir, string(name))
	_, _, err = listenRestricted(path)
	require.ErrorIs(t, err, errSocketPathTooLong)
	require.ErrorIs(t, err, tether.ErrConfig)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "nothing is left behind")

	longest := filepath.Join(dir, string(name[:limit-1-len(dir)-1]))
	ln, _, err := listenRestricted(longest)
	if err != nil {
		// The staging directory adds a few bytes, so a name at the very limit
		// can still fail to bind; it must fail as a setup error, not publish.
		require.ErrorIs(t, err, errSocketSetup)
		return
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn, err := net.Dial("unix", longest)
	require.NoError(t, err)
	_ = conn.Close()
}
