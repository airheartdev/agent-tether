package agenttether

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/airheartdev/agent-tether/internal/unverifiedpeer"
	"github.com/stretchr/testify/require"
)

// errFile fails both its write and its close.
type errFile struct{ writeErr, closeErr error }

func (f errFile) Write([]byte) (int, error) { return 0, f.writeErr }
func (f errFile) Close() error              { return f.closeErr }

// PROTOCOL.md, "Atomic `write_scratch` replacement": the temporary file is
// removed on any write or close failure. When both fail, both are reported.
func TestWriteScratchReportsAWriteAndACloseFailureTogether(t *testing.T) {
	writeErr := errors.New("write refused")
	closeErr := errors.New("close refused")
	for name, file := range map[string]errFile{
		"write_error": {writeErr: writeErr, closeErr: closeErr},
		"short_write": {closeErr: closeErr},
	} {
		t.Run(name, func(t *testing.T) {
			removed := 0
			store := NewScratchStore(t.TempDir(), 1<<20)
			store.writeOps = scratchWriteOps{
				createTemp: func(*os.Root, string) (scratchWriteFile, error) { return file, nil },
				remove:     func(*os.Root, string) error { removed++; return nil },
			}
			_, err := store.Execute(LocalToolWriteScratch, json.RawMessage(`{"path":"a.txt","content":"x"}`))
			require.ErrorIs(t, err, closeErr)
			if file.writeErr != nil {
				require.ErrorIs(t, err, writeErr)
			} else {
				require.ErrorIs(t, err, io.ErrShortWrite, "a short write is its own failure")
			}
			require.Equal(t, 1, removed, "the temporary file is removed once")
		})
	}
}

// PROTOCOL.md, "Code mode headroom, storage exhaustion recovery, and stream
// accounting": a bridge setup failure is classified by its cause. When writing
// the helper and closing it both fail, both causes are reported.
func TestProgramToolBridgeSetupReportsAWriteAndACloseFailureTogether(t *testing.T) {
	writeErr := errors.New("write refused")
	closeErr := errors.New("close refused")
	_, err := newProgramToolBridgeWithOps("/tmp", func(context.Context, string, json.RawMessage) (string, error) {
		return "", nil
	}, unverifiedpeer.AnyPeer{}, bridgeStorageOps{
		createHelper: func(*osRootLike, string) (bridgeHelperFile, error) {
			return &failingHelperFile{writeErr: writeErr, closeErr: closeErr}, nil
		},
	})
	require.ErrorIs(t, err, writeErr)
	require.ErrorIs(t, err, closeErr)
}
