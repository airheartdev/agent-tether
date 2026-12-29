//go:build windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

const fileFlagOpenReparsePoint = 0x00200000

func fileLinkCount(path string, _ os.FileInfo) (uint64, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := syscall.CreateFile(
		p,
		0,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return 0, fmt.Errorf("cannot determine hard-link count for %s: %w", path, err)
	}
	return uint64(info.NumberOfLinks), nil
}
