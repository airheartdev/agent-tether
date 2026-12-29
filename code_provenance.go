package agenttether

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrScratchExhausted reports that scratch storage space or inodes are
// exhausted (ENOSPC/EDQUOT). It wraps ErrSize so callers can map capacity
// exhaustion to a recoverable structured E6 tool error rather than an
// attempt-fatal ErrSandbox failure.
var ErrScratchExhausted = fmt.Errorf("%w: scratch storage capacity or inodes exhausted", ErrSize)

// ErrProgramCleanup reports that files a program run or a failed scratch write
// left behind (the tool bridge directory, the generated program script, or a
// temporary scratch file) could not be removed.
var ErrProgramCleanup = errors.New("program files could not be removed")

// IsStorageExhausted reports whether err indicates filesystem space or inode
// exhaustion (ENOSPC, EDQUOT, or ErrScratchExhausted).
func IsStorageExhausted(err error) bool {
	return errors.Is(err, ErrScratchExhausted) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

func wrapStorageErr(op string, err error) error {
	if err == nil {
		return nil
	}
	if IsStorageExhausted(err) {
		return fmt.Errorf("%s: %w: %w", op, ErrScratchExhausted, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// ToolProvenance identifies the model call and sandbox program that originated
// a program-made host tool invocation (E3).
type ToolProvenance struct {
	ModelCallID string `json:"model_call_id"`
	ProgramID   string `json:"program_id"`
}

type provenanceContextKey struct{}

func withToolProvenance(ctx context.Context, p ToolProvenance) context.Context {
	return context.WithValue(ctx, provenanceContextKey{}, p)
}

// ToolProvenanceFromContext returns the program provenance attached to a host
// tool callback context when the call originated from a sandbox program.
func ToolProvenanceFromContext(ctx context.Context) (ToolProvenance, bool) {
	p, ok := ctx.Value(provenanceContextKey{}).(ToolProvenance)
	return p, ok
}

const tetherToolsPy = `import json
import os
import socket


def call(name, arguments=None):
    """Invoke a host tool through the runner's Unix domain socket relay."""
    if not isinstance(name, str) or not name:
        raise ValueError("tool name must be a non-empty string")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("tool arguments must be a dict")
    sock_path = os.environ.get("TETHER_TOOL_SOCKET")
    if not sock_path:
        raise RuntimeError("host tool relay is not available")
    payload = (json.dumps({"name": name, "arguments": arguments}) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(sock_path)
        conn.sendall(payload)
        chunks = []
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks).decode("utf-8")
    if not raw:
        raise RuntimeError("empty response from host tool relay")
    resp = json.loads(raw)
    if "error" in resp:
        raise RuntimeError(resp["error"])
    return resp.get("result", "")
`

// ProgramToolBridge exposes a per-program Unix domain socket and the pure-stdlib
// tether_tools.py helper module so Python programs can invoke host tools one at
// a time through the runner relay.
type ProgramToolBridge struct {
	sockDir      string
	socketPath   string
	libDir       string
	listener     net.Listener
	ctx          context.Context
	cancel       context.CancelFunc
	mu           sync.Mutex
	activeConn   net.Conn
	peers        ProgramPeerVerifier
	done         chan struct{}
	shutdownOnce sync.Once
	// closeMu serializes Close; removed records that the directory is gone.
	closeMu   sync.Mutex
	removed   bool
	removeAll func(string) error
}

// ProgramToolHandler handles a single program-originated host tool call.
type ProgramToolHandler func(name string, arguments json.RawMessage) (string, error)

// ProgramToolContextHandler handles a single program-originated host tool call
// with a context cancelled immediately when the bridge closes.
type ProgramToolContextHandler func(ctx context.Context, name string, arguments json.RawMessage) (string, error)

// ProgramPeerVerifier decides whether a connection accepted on a
// ProgramToolBridge comes from the program the bridge serves. Every bridge has
// one: a bridge serves host tool calls with the program's grant, so a bridge
// that asked nobody would serve any local process that can reach its socket.
//
// NewProgramCgroupPeer is the verifier for a confined program. A test that
// wants no verification must say so with a verifier of its own that accepts
// every peer.
type ProgramPeerVerifier interface {
	// VerifyProgramPeer returns nil only for a connection from the program.
	// It runs before any request byte is read.
	VerifyProgramPeer(conn net.Conn) error
}

// ProgramCgroupPeer verifies bridge peers by kernel credentials and cgroup
// (ProgramCgroupPeerCheck). The program's cgroup does not exist yet when its
// bridge is built, so the verifier is made first and told the cgroup with
// Bind. Until then, and on a platform without cgroup peer verification, it
// refuses every peer.
type ProgramCgroupPeer struct {
	mu     sync.Mutex
	dir    string
	check  func(net.Conn) error
	broken bool
}

// NewProgramCgroupPeer returns a verifier that refuses every peer until Bind.
func NewProgramCgroupPeer() *ProgramCgroupPeer { return &ProgramCgroupPeer{} }

// Bind names the cgroup the program runs in. A verifier is bound once: a
// second Bind that names another cgroup leaves it refusing every peer.
func (p *ProgramCgroupPeer) Bind(cgroupDir string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.check != nil || p.broken {
		if p.dir != cgroupDir {
			p.broken = true
			p.check = nil
		}
		return
	}
	p.dir = cgroupDir
	p.check = ProgramCgroupPeerCheck(cgroupDir)
}

// VerifyProgramPeer implements ProgramPeerVerifier.
func (p *ProgramCgroupPeer) VerifyProgramPeer(conn net.Conn) error {
	if p == nil {
		return fmt.Errorf("program peer verifier is missing: %w", ErrSandbox)
	}
	p.mu.Lock()
	check, broken := p.check, p.broken
	p.mu.Unlock()
	if broken {
		return fmt.Errorf("peer verifier was bound to two program cgroups: %w", ErrSandbox)
	}
	if check == nil {
		return fmt.Errorf("program cgroup is not bound to the peer verifier: %w", ErrSandbox)
	}
	return check(conn)
}

// NewProgramToolBridge starts a Unix socket relay and writes tether_tools.py
// into a dedicated library directory. peers verifies every accepted
// connection and is required. Call Close when the program finishes.
func NewProgramToolBridge(handler ProgramToolHandler, peers ProgramPeerVerifier) (*ProgramToolBridge, error) {
	if handler == nil {
		return nil, ErrConfig
	}
	return newProgramToolBridgeIn("", func(_ context.Context, name string, arguments json.RawMessage) (string, error) {
		return handler(name, arguments)
	}, peers)
}

// NewProgramToolBridgeAt starts a Unix socket relay inside baseDir (for example
// /scratch inside the container). baseDir must be non-empty. peers verifies
// every accepted connection and is required.
func NewProgramToolBridgeAt(baseDir string, handler ProgramToolHandler, peers ProgramPeerVerifier) (*ProgramToolBridge, error) {
	if baseDir == "" || handler == nil {
		return nil, fmt.Errorf("program tool bridge base directory and handler required: %w", ErrConfig)
	}
	return newProgramToolBridgeIn(baseDir, func(_ context.Context, name string, arguments json.RawMessage) (string, error) {
		return handler(name, arguments)
	}, peers)
}

// NewProgramToolBridgeWithContext starts a Unix socket relay inside baseDir
// whose handler receives a context cancelled immediately upon Close. peers
// verifies every accepted connection and is required.
func NewProgramToolBridgeWithContext(baseDir string, handler ProgramToolContextHandler, peers ProgramPeerVerifier) (*ProgramToolBridge, error) {
	if baseDir == "" || handler == nil {
		return nil, fmt.Errorf("program tool bridge base directory and handler required: %w", ErrConfig)
	}
	return newProgramToolBridgeIn(baseDir, handler, peers)
}

// missingPeerVerifier reports whether peers is no verifier at all: nil, or a
// nil pointer inside the interface.
func missingPeerVerifier(peers ProgramPeerVerifier) bool { return isNilValue(peers) }

type osRootLike = os.Root

type bridgeHelperFile interface {
	WriteString(string) (int, error)
	Close() error
}

type bridgeStorageOps struct {
	mkdirTemp    func(dir, pattern string) (string, error)
	openRoot     func(dir string) (*osRootLike, error)
	mkdirLib     func(root *osRootLike, name string) error
	createHelper func(root *osRootLike, name string) (bridgeHelperFile, error)
	listenUnix   func(socketPath string) (net.Listener, error)
	removeAll    func(dir string) error
}

func newProgramToolBridgeIn(baseDir string, handler ProgramToolContextHandler, peers ProgramPeerVerifier) (*ProgramToolBridge, error) {
	return newProgramToolBridgeWithOps(baseDir, handler, peers, bridgeStorageOps{})
}

func newProgramToolBridgeWithOps(baseDir string, handler ProgramToolContextHandler, peers ProgramPeerVerifier, ops bridgeStorageOps) (*ProgramToolBridge, error) {
	if handler == nil {
		return nil, ErrConfig
	}
	if missingPeerVerifier(peers) {
		return nil, fmt.Errorf("program tool bridge needs a peer verifier: %w", ErrConfig)
	}
	if ops.mkdirTemp == nil {
		ops.mkdirTemp = os.MkdirTemp
	}
	if ops.openRoot == nil {
		ops.openRoot = os.OpenRoot
	}
	if ops.mkdirLib == nil {
		ops.mkdirLib = func(root *osRootLike, name string) error {
			return root.Mkdir(name, 0700)
		}
	}
	if ops.createHelper == nil {
		ops.createHelper = func(root *osRootLike, name string) (bridgeHelperFile, error) {
			return root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0400)
		}
	}
	if ops.listenUnix == nil {
		ops.listenUnix = func(socketPath string) (net.Listener, error) {
			return net.Listen("unix", socketPath)
		}
	}
	if ops.removeAll == nil {
		ops.removeAll = os.RemoveAll
	}
	sockParent := baseDir
	if sockParent == "" {
		sockParent = "/tmp"
	}
	sockDir, err := ops.mkdirTemp(sockParent, "tt-prog-")
	if err != nil {
		return nil, wrapStorageErr("create program bridge dir", err)
	}
	// rollback removes the half-built directory and reports a failure to do
	// so beside the failure that caused it.
	rollback := func(cause error) error {
		if rmErr := ops.removeAll(sockDir); rmErr != nil {
			return errors.Join(cause, fmt.Errorf("remove program bridge dir after failed setup: %w: %w", ErrProgramCleanup, rmErr))
		}
		return cause
	}
	sockRoot, err := ops.openRoot(sockDir)
	if err != nil {
		return nil, rollback(wrapStorageErr("open program bridge dir", err))
	}
	defer sockRoot.Close()
	if err := ops.mkdirLib(sockRoot, "lib"); err != nil {
		return nil, rollback(wrapStorageErr("create program lib dir", err))
	}
	helperFile, err := ops.createHelper(sockRoot, "lib/tether_tools.py")
	if err != nil {
		return nil, rollback(wrapStorageErr("create tether_tools.py", err))
	}
	wn, wErr := helperFile.WriteString(tetherToolsPy)
	if wErr == nil && wn != len(tetherToolsPy) {
		wErr = io.ErrShortWrite
	}
	cErr := helperFile.Close()
	if wErr != nil || cErr != nil {
		return nil, rollback(wrapStorageErr("write tether_tools.py", errors.Join(wErr, cErr)))
	}
	libDir := filepath.Join(sockDir, "lib")
	socketPath := filepath.Join(sockDir, "t.sock")
	ln, err := ops.listenUnix(socketPath)
	if err != nil {
		return nil, rollback(wrapStorageErr("listen program tool socket", err))
	}
	_ = os.Chmod(socketPath, 0600)
	bctx, bcancel := context.WithCancel(context.Background())
	b := &ProgramToolBridge{
		sockDir:    sockDir,
		socketPath: socketPath,
		libDir:     libDir,
		listener:   ln,
		ctx:        bctx,
		cancel:     bcancel,
		peers:      peers,
		done:       make(chan struct{}),
	}
	go b.serve(handler)
	return b, nil
}

// SocketPath returns the Unix socket path to pass as TETHER_TOOL_SOCKET.
func (b *ProgramToolBridge) SocketPath() string { return b.socketPath }

// LibDir returns the directory containing tether_tools.py to pass as PYTHONPATH.
func (b *ProgramToolBridge) LibDir() string { return b.libDir }

func matchCgroupV2Path(procCgroupRaw []byte, wantCgroupDir string) error {
	want := filepath.Clean(wantCgroupDir)
	if !strings.HasPrefix(want, "/sys/fs/cgroup/") {
		return fmt.Errorf("invalid child cgroup target %q: %w", wantCgroupDir, ErrSandbox)
	}
	var (
		found  bool
		actual string
	)
	for _, line := range strings.Split(strings.TrimSpace(string(procCgroupRaw)), "\n") {
		if rel, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			if found {
				return fmt.Errorf("duplicate cgroup v2 entry: %w", ErrSandbox)
			}
			cleanRel := path.Clean("/" + strings.TrimPrefix(rel, "/"))
			if cleanRel == "/" {
				actual = "/sys/fs/cgroup"
			} else {
				actual = filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cleanRel, "/"))
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("missing cgroup v2 entry: %w", ErrSandbox)
	}
	if actual == want || strings.HasPrefix(actual, want+"/") {
		return nil
	}
	return fmt.Errorf("peer cgroup %q outside allowed child cgroup %q: %w", actual, want, ErrSandbox)
}

func (b *ProgramToolBridge) serve(handler ProgramToolContextHandler) {
	defer close(b.done)
	// Handle one connection at a time to enforce single-outstanding tool calls.
	const maxPause = time.Second
	pause := 5 * time.Millisecond
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			if b.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// The listener is still open, so this passes, for example when
			// file descriptors run out. Without a retry every later call of
			// the program would wait for an answer that cannot come.
			select {
			case <-time.After(pause):
			case <-b.ctx.Done():
				return
			}
			pause = min(2*pause, maxPause)
			continue
		}
		pause = 5 * time.Millisecond
		b.handleConn(conn, handler)
		if b.ctx.Err() != nil {
			return
		}
	}
}

func (b *ProgramToolBridge) handleConn(conn net.Conn, handler ProgramToolContextHandler) {
	b.mu.Lock()
	if b.ctx.Err() != nil {
		b.mu.Unlock()
		_ = conn.Close()
		return
	}
	b.activeConn = conn
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if b.activeConn == conn {
			b.activeConn = nil
		}
		b.mu.Unlock()
		_ = conn.Close()
	}()
	// The peer is verified before a byte of its request is read. A peer that
	// fails is closed without a response.
	if err := b.peers.VerifyProgramPeer(conn); err != nil {
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(conn, MaxFrame+1)
	raw, err := reader.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			b.writeResp(conn, "", "tool request exceeds frame limit")
			return
		}
		b.writeResp(conn, "", "invalid tool request")
		return
	}
	// The newline ends the frame and is not part of it.
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	var req struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := StrictDecode(raw, &req); err != nil || req.Name == "" {
		if errors.Is(err, ErrSize) {
			b.writeResp(conn, "", "tool request exceeds frame limit")
			return
		}
		b.writeResp(conn, "", "malformed tool request")
		return
	}
	if len(req.Arguments) == 0 {
		req.Arguments = json.RawMessage("{}")
	}
	if req.Arguments[0] != '{' {
		b.writeResp(conn, "", "tool arguments must be a JSON object")
		return
	}
	if _, err := EncodeEvent(Event{Kind: "tool", ID: 1, Name: req.Name, Body: req.Arguments}); err != nil {
		b.writeResp(conn, "", "tool request exceeds frame limit")
		return
	}
	if b.ctx.Err() != nil {
		return
	}
	type callOut struct {
		result string
		err    error
	}
	outCh := make(chan callOut, 1)
	go func() {
		res, callErr := handler(b.ctx, req.Name, req.Arguments)
		outCh <- callOut{result: res, err: callErr}
	}()
	select {
	case <-b.ctx.Done():
		return
	case out := <-outCh:
		if out.err != nil {
			errMsg := out.err.Error()
			if errMsg == "" {
				errMsg = "host tool returned error"
			}
			b.writeResp(conn, "", errMsg)
			return
		}
		b.writeResp(conn, out.result, "")
	}
}

func (b *ProgramToolBridge) writeResp(conn net.Conn, result, errMsg string) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	resp := map[string]string{}
	if errMsg != "" {
		resp["error"] = errMsg
	} else {
		resp["result"] = result
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_, _ = conn.Write(raw)
}

// Shutdown immediately cancels any outstanding bridge call, stops accepting new
// connections, and closes any active connection without performing recursive
// filesystem cleanup. Call Close afterwards to wait for the accept loop and
// remove the socket and helper directory.
func (b *ProgramToolBridge) Shutdown() {
	if b == nil {
		return
	}
	b.shutdownOnce.Do(func() {
		b.cancel()
		_ = b.listener.Close()
		b.mu.Lock()
		if b.activeConn != nil {
			_ = b.activeConn.Close()
		}
		b.mu.Unlock()
	})
}

// Close shuts down the bridge if not already shut down, waits for the accept
// loop to finish, and removes the socket and helper directory. It returns an
// error wrapping ErrProgramCleanup when the directory could not be removed.
// Close may be called again: a call after a failed removal tries the removal
// once more, and a call after a successful one does nothing.
func (b *ProgramToolBridge) Close() error {
	if b == nil {
		return nil
	}
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	if b.removed {
		return nil
	}
	b.Shutdown()
	<-b.done
	rm := b.removeAll
	if rm == nil {
		rm = os.RemoveAll
	}
	if err := rm(b.sockDir); err != nil {
		return fmt.Errorf("remove program bridge dir: %w: %w", ErrProgramCleanup, err)
	}
	b.removed = true
	return nil
}
