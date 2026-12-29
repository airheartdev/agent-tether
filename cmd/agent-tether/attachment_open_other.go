//go:build !unix

package main

import (
	"os"

	tether "github.com/airheartdev/agent-tether"
)

func openAttachmentFile(r *os.Root, name string) (attachmentFile, error) {
	info, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, tether.ErrInput
	}
	return r.Open(name)
}
