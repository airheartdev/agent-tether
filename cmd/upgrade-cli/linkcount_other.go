//go:build !unix && !windows

package main

import (
	"fmt"
	"os"
)

func fileLinkCount(path string, _ os.FileInfo) (uint64, error) {
	return 0, fmt.Errorf("cannot determine hard-link count for %s on this platform", path)
}
