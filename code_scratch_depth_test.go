package agenttether

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scratchWriteArgs(t *testing.T, path, content string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"path": path, "content": content})
	if err != nil {
		t.Fatalf("marshal write_scratch arguments: %v", err)
	}
	return raw
}

// A write_scratch call may only create directories that the bounded scratch
// traversal can later enter, so one write cannot disable capacity accounting
// and listing for every later call. See SECURITY.md, "Complete auditability,
// bounded directory traversal, and minimal wire disclosure".
func TestWriteScratchRejectsDirectoriesDeeperThanTheTraversalLimit(t *testing.T) {
	dir := t.TempDir()
	store := NewScratchStore(dir, 1<<20)

	tooDeep := strings.Repeat("a/", scratchMaxWalkDepth) + "f"
	_, err := store.Execute(LocalToolWriteScratch, scratchWriteArgs(t, tooDeep, "x"))
	if !errors.Is(err, ErrScratchDepth) || !errors.Is(err, ErrSize) {
		t.Fatalf("write below %d directories: got %v, want ErrScratchDepth wrapping ErrSize", scratchMaxWalkDepth, err)
	}
	if _, statErr := os.Lstat(filepath.Join(dir, "a")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("a refused write must not create directories, lstat: %v", statErr)
	}

	deepest := strings.Repeat("a/", scratchMaxWalkDepth-1) + "f"
	if _, err := store.Execute(LocalToolWriteScratch, scratchWriteArgs(t, deepest, "x")); err != nil {
		t.Fatalf("write below %d directories must succeed: %v", scratchMaxWalkDepth-1, err)
	}
	// The deepest tree a write can create must leave accounting and listing
	// usable for unrelated calls.
	if _, err := store.Execute(LocalToolWriteScratch, scratchWriteArgs(t, "root.txt", "y")); err != nil {
		t.Fatalf("unrelated write after the deepest allowed write: %v", err)
	}
	listing, err := store.Execute(LocalToolListScratch, nil)
	if err != nil {
		t.Fatalf("list after the deepest allowed write: %v", err)
	}
	if !strings.Contains(listing, "root.txt") || !strings.Contains(listing, deepest) {
		t.Fatalf("listing must name both files, got %d bytes", len(listing))
	}
}
