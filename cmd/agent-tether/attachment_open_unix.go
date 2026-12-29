//go:build unix

package main

import (
	"os"
	"syscall"
)

func openAttachmentFile(r *os.Root, name string) (attachmentFile, error) {
	return r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
