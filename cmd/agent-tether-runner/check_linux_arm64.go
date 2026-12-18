package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Probe with a separate process so the kernel must apply the cross-process access check.
func inspectParent() error {
	for _, name := range []string{"environ", "mem", "fd/0"} {
		path := fmt.Sprintf("/proc/%d/%s", os.Getppid(), name)
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if err == nil {
			unix.Close(fd)
			return fmt.Errorf("non-dumpable parent exposed %s", name)
		}
		if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("check parent %s: %w", name, err)
		}
	}
	return nil
}

func preflight(runtimeName string) error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return fmt.Errorf("identify guest kernel: %w", err)
	}
	release := unix.ByteSliceToString(u.Release[:])
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	fmt.Fprintf(os.Stderr, "Guest kernel %s returned Landlock ABI %d (%v).\n", release, int(abi), errno)
	switch runtimeName {
	case "runsc":
		groups, err := os.ReadFile("/proc/self/cgroup")
		if err != nil {
			return fmt.Errorf("read guest cgroups: %w", err)
		}
		if !bytes.Contains(groups, []byte(":memory:")) {
			return errors.New("expected pinned gVisor memory hierarchy")
		}
		if _, err := os.Stat("/sys/fs/cgroup/memory.events"); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("unexpected guest memory events status: %v", err)
		}
		if release != "4.19.0-gvisor" || errno != unix.ENOSYS {
			return fmt.Errorf("unexpected runsc kernel %s or Landlock result %d (%v)", release, abi, errno)
		}
	case "runc":
		if strings.Contains(release, "gvisor") || errno != 0 || abi < 5 {
			return fmt.Errorf("unexpected runc kernel %s or Landlock result %d (%v)", release, abi, errno)
		}
		for path, expected := range map[string]string{"/proc/self/cgroup": "0::/", "/sys/fs/cgroup/memory.max": "1073741824", "/sys/fs/cgroup/pids.max": "128"} {
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			if strings.TrimSpace(string(data)) != expected {
				return fmt.Errorf("unexpected limit or namespace in %s", path)
			}
		}
		controllers, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
		if err != nil {
			return fmt.Errorf("read cgroup controllers: %w", err)
		}
		if !strings.Contains(" "+strings.TrimSpace(string(controllers))+" ", " memory ") {
			return errors.New("the memory controller is missing")
		}
		var st unix.Statfs_t
		if err := unix.Statfs("/sys/fs/cgroup", &st); err != nil {
			return fmt.Errorf("inspect cgroup mount: %w", err)
		}
		if st.Type != unix.CGROUP2_SUPER_MAGIC || st.Flags&unix.ST_RDONLY == 0 {
			return errors.New("expected a read-only cgroup v2 mount")
		}
		events, err := os.ReadFile("/sys/fs/cgroup/memory.events")
		if err != nil {
			return fmt.Errorf("read memory events: %w", err)
		}
		var found bool
		for _, line := range bytes.Split(events, []byte("\n")) {
			if n, ok := strings.CutPrefix(string(line), "oom_kill "); ok {
				if _, err := strconv.ParseUint(n, 10, 64); err != nil {
					return fmt.Errorf("parse OOM kill count: %w", err)
				}
				found = true
			}
		}
		if !found {
			return errors.New("memory events omitted the OOM kill count")
		}
	default:
		return fmt.Errorf("unrecognized runtime %q", runtimeName)
	}
	// The outer profile returns ENOMSG only for this otherwise nonexistent process.
	if _, err := unix.Getsid(2147483647); !errors.Is(err, unix.ENOMSG) {
		return fmt.Errorf("outer seccomp sentinel expected ENOMSG, received %v", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable process dumps: %w", err)
	}
	child := exec.Command(binary, "inspect-parent")
	child.Stderr = os.Stderr
	if err := child.Run(); err != nil {
		return fmt.Errorf("verify non-dumpable process: %w", err)
	}
	return nil
}
