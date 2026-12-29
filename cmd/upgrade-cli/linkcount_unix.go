//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

func fileLinkCount(path string, fi os.FileInfo) (uint64, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, fmt.Errorf("cannot determine hard-link count for %s", path)
	}
	return uint64(st.Nlink), nil
}
