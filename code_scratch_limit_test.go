package agenttether

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// SECURITY.md, "Atomic scratch replacement and target-type enforcement": a
// scratch read returns the file or an error. The largest byte limit must not
// turn a read into an empty result.
func TestReadScratchWithTheLargestLimitReturnsTheFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("contents"), 0600))
	store := NewScratchStore(dir, math.MaxInt64)
	out, err := store.Execute(LocalToolReadScratch, json.RawMessage(`{"path":"a.txt"}`))
	require.NoError(t, err)
	require.Equal(t, "contents", out)
}

// docs/code-mode-internals.md, "E3": the scratch capacity holds whatever sizes a program gives
// its files. Sparse files that together claim more than an int64 are over it.
func TestScratchCapacityHoldsWhenSizesOverflow(t *testing.T) {
	total, err := addScratchSize(0, 1<<62, math.MaxInt64)
	require.NoError(t, err)
	_, err = addScratchSize(total, 1<<62, math.MaxInt64)
	require.ErrorIs(t, err, errCapacityExceeded)
	total, err = addScratchSize(10, 5, 15)
	require.NoError(t, err)
	require.EqualValues(t, 15, total)
	_, err = addScratchSize(10, 6, 15)
	require.ErrorIs(t, err, errCapacityExceeded)
}
