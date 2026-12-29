package agenttether

import "fmt"

// ErrProgramConfinement reports that the selected container runtime lacks
// equivalent per-program filesystem confinement (for example Landlock under
// runsc/gVisor).
var ErrProgramConfinement = fmt.Errorf("%w: runtime lacks equivalent per-program filesystem confinement", ErrSandbox)

type scratchMountInfo struct {
	isDir     bool
	isSymlink bool
	dev       uint64
	rootDev   uint64
	tmpDev    uint64
	isTmpfs   bool
	readOnly  bool
	noSuid    bool
	noDev     bool
	noExec    bool
}

func validateScratchMountInfo(info scratchMountInfo, requireExec bool) error {
	if !info.isDir || info.isSymlink {
		return fmt.Errorf("scratch path must be a non-symlink directory: %w", ErrSandbox)
	}
	if info.dev == info.rootDev || info.dev == info.tmpDev {
		return fmt.Errorf("scratch must be a dedicated mount separate from / and /tmp: %w", ErrSandbox)
	}
	if !info.isTmpfs {
		return fmt.Errorf("scratch must be an ephemeral tmpfs mount: %w", ErrSandbox)
	}
	if info.readOnly {
		return fmt.Errorf("scratch mount must be writable: %w", ErrSandbox)
	}
	if !info.noSuid || !info.noDev {
		return fmt.Errorf("scratch mount must enforce nosuid and nodev: %w", ErrSandbox)
	}
	if requireExec && info.noExec {
		return fmt.Errorf("scratch mount must permit exec for exec_python: %w", ErrSandbox)
	}
	return nil
}
