//go:build linux

package agenttether

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// VerifyScratchMount checks that path is a dedicated writable ephemeral tmpfs
// mount separate from / and /tmp, with nosuid/nodev and (when requireExec is
// true) exec enabled.
func VerifyScratchMount(path string, requireExec bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("lstat scratch mount %s: %w: %w", path, ErrSandbox, err)
	}
	var st, rootSt, tmpSt unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fmt.Errorf("stat scratch mount %s: %w: %w", path, ErrSandbox, err)
	}
	if err := unix.Stat("/", &rootSt); err != nil {
		return fmt.Errorf("stat /: %w: %w", ErrSandbox, err)
	}
	if err := unix.Stat("/tmp", &tmpSt); err != nil {
		return fmt.Errorf("stat /tmp: %w: %w", ErrSandbox, err)
	}
	var sfs unix.Statfs_t
	if err := unix.Statfs(path, &sfs); err != nil {
		return fmt.Errorf("statfs scratch mount %s: %w: %w", path, ErrSandbox, err)
	}
	const tmpfsMagic = 0x01021994
	info := scratchMountInfo{
		isDir:     fi.IsDir(),
		isSymlink: fi.Mode()&os.ModeSymlink != 0,
		dev:       uint64(st.Dev),
		rootDev:   uint64(rootSt.Dev),
		tmpDev:    uint64(tmpSt.Dev),
		isTmpfs:   uint64(sfs.Type) == tmpfsMagic,
		readOnly:  sfs.Flags&unix.ST_RDONLY != 0,
		noSuid:    sfs.Flags&unix.ST_NOSUID != 0,
		noDev:     sfs.Flags&unix.ST_NODEV != 0,
		noExec:    sfs.Flags&unix.ST_NOEXEC != 0,
	}
	return validateScratchMountInfo(info, requireExec)
}
