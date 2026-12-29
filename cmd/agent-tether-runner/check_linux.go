package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// preflight verifies the guest sandbox before the CLI starts: runtime kernel
// and Landlock ABI, the attempt's memory and PID limits, cgroup v2 layout (with
// child-cgroup delegation when exec_python is authorized), the outer seccomp
// sentinel, /tmp mount restrictions, non-dumpability, and, for code-mode local
// tools, the dedicated scratch mount.
func preflight(runtimeName string, memory int64, pids int, tmpBytes int64, codeLocal, codeExecPython bool) error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return fmt.Errorf("identify guest kernel: %w", err)
	}
	release := unix.ByteSliceToString(u.Release[:])
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	fmt.Fprintf(os.Stderr, "Guest kernel %s returned Landlock ABI %d (%v).\n", release, int(abi), errno)
	switch runtimeName {
	case "runsc":
		if codeExecPython {
			return errors.New("runsc lacks verified cgroup v2 child confinement for exec_python")
		}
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
		for path, expected := range map[string]string{"/proc/self/cgroup": "0::/", "/sys/fs/cgroup/memory.max": strconv.FormatInt(memory, 10), "/sys/fs/cgroup/pids.max": strconv.Itoa(pids)} {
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
		if st.Type != unix.CGROUP2_SUPER_MAGIC {
			return errors.New("expected a cgroup v2 mount")
		}
		if codeExecPython {
			if _, err := runnerCgroupRoot(); err != nil {
				return fmt.Errorf("verify child cgroup delegation: %w", err)
			}
		} else if st.Flags&unix.ST_RDONLY == 0 {
			return errors.New("expected a read-only cgroup v2 mount")
		}
		eventsPath := filepath.Join(selfCgroupDir(), "memory.events.local")
		events, err := os.ReadFile(eventsPath)
		if err != nil {
			return fmt.Errorf("read %s: %w", eventsPath, err)
		}
		var found bool
		for _, line := range bytes.Split(events, []byte("\n")) {
			if n, ok := strings.CutPrefix(string(line), "oom_kill "); ok {
				if _, err := strconv.ParseUint(n, 10, 64); err != nil {
					return fmt.Errorf("parse OOM kill count in %s: %w", eventsPath, err)
				}
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s omitted the OOM kill count", eventsPath)
		}
	default:
		return fmt.Errorf("unrecognized runtime %q", runtimeName)
	}
	// The outer profile returns ENOMSG only for this otherwise nonexistent process.
	if _, err := unix.Getsid(2147483647); !errors.Is(err, unix.ENOMSG) {
		return fmt.Errorf("outer seccomp sentinel expected ENOMSG, received %v", err)
	}
	if err := verifyTmpMount(tmpBytes, runtimeName == "runsc"); err != nil {
		return fmt.Errorf("verify /tmp mount restrictions: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable process dumps: %w", err)
	}
	child := exec.Command(binary, "inspect-parent")
	child.Stderr = os.Stderr
	if err := child.Run(); err != nil {
		return fmt.Errorf("verify non-dumpable process: %w", err)
	}
	if codeLocal {
		if _, err := verifiedScratchDir(codeExecPython); err != nil {
			return fmt.Errorf("verify dedicated scratch mount: %w", err)
		}
	}
	return nil
}

// verifyTmpMount checks /tmp against maxBytes, the tmpfs size the start frame
// states for this box (the default when it states none).
//
// gVisor drops nodev: it is absent from both statfs and mountinfo even when the
// host asked for it. Under gVisor the box must therefore show that it cannot
// create a device node at all.
func verifyTmpMount(maxBytes int64, gvisor bool) error {
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("read /proc/self/mountinfo: %w", err)
	}
	if err := checkTmpMount(unix.Statfs, mountinfo, maxBytes, gvisor); err != nil {
		return err
	}
	if gvisor {
		if err := probeNoDeviceNodes("/tmp"); err != nil {
			return err
		}
	}
	return probeTmpNoExec("/tmp")
}

func checkTmpMount(statfs func(string, *unix.Statfs_t) error, mountinfo []byte, maxBytes int64, gvisor bool) error {
	var st unix.Statfs_t
	if err := statfs("/tmp", &st); err != nil {
		return fmt.Errorf("statfs /tmp: %w", err)
	}
	if st.Type != unix.TMPFS_MAGIC {
		return fmt.Errorf("/tmp filesystem type 0x%x is not tmpfs", st.Type)
	}
	if st.Flags&unix.ST_RDONLY != 0 {
		return errors.New("/tmp must be writable")
	}
	wantFlags := int64(unix.ST_NOSUID | unix.ST_NOEXEC)
	wantOptions := []string{"rw", "nosuid", "noexec"}
	if !gvisor {
		wantFlags |= unix.ST_NODEV
		wantOptions = append(wantOptions, "nodev")
	}
	if int64(st.Flags)&wantFlags != wantFlags {
		return fmt.Errorf("/tmp statfs flags 0x%x missing required %s", st.Flags, strings.Join(wantOptions[1:], ","))
	}
	if st.Bsize <= 0 || st.Blocks == 0 || maxBytes <= 0 || uint64(st.Blocks) > uint64(maxBytes)/uint64(st.Bsize) {
		return fmt.Errorf("/tmp size exceeds %d bytes (blocks=%d bsize=%d)", maxBytes, st.Blocks, st.Bsize)
	}

	var matchedLine string
	for _, rawLine := range strings.Split(string(mountinfo), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if fields[4] == "/tmp" {
			matchedLine = line
		}
	}
	if matchedLine == "" {
		return errors.New("/tmp has no dedicated mount entry in /proc/self/mountinfo")
	}
	fields := strings.Fields(matchedLine)
	dash := -1
	for i := 6; i < len(fields); i++ {
		if fields[i] == "-" {
			dash = i
			break
		}
	}
	if dash < 0 || dash+3 >= len(fields) {
		return errors.New("malformed /tmp mountinfo entry")
	}
	if fields[dash+1] != "tmpfs" {
		return fmt.Errorf("/tmp mountinfo fstype=%q, want tmpfs", fields[dash+1])
	}
	opts := map[string]bool{}
	for _, opt := range strings.Split(fields[5], ",") {
		opts[opt] = true
	}
	for _, req := range wantOptions {
		if !opts[req] {
			return fmt.Errorf("/tmp mountinfo missing required option %q", req)
		}
	}
	if opts["ro"] {
		return errors.New("/tmp mountinfo is read-only")
	}
	return nil
}

// probeNoDeviceNodes is a negative control: creating a device node in dir must
// be refused, because the box runs without CAP_MKNOD.
func probeNoDeviceNodes(dir string) error {
	path := filepath.Join(dir, fmt.Sprintf(".tether-nodev-%d", os.Getpid()))
	err := unix.Mknod(path, unix.S_IFCHR|0o600, int(unix.Mkdev(1, 3)))
	if err == nil {
		_ = os.Remove(path)
	}
	if !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%s device node negative control expected EPERM, got %v", dir, err)
	}
	return nil
}

func probeTmpNoExec(dir string) error {
	f, err := os.CreateTemp(dir, ".tether-noexec-*")
	if err != nil {
		return fmt.Errorf("create noexec probe: %w", err)
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.WriteString("#!/bin/sh\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("write noexec probe: %w", err)
	}
	if err := f.Chmod(0o700); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod noexec probe: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close noexec probe: %w", err)
	}
	err = exec.Command(path).Run()
	if !errors.Is(err, unix.EACCES) {
		return fmt.Errorf("/tmp noexec negative control expected EACCES, got %v", err)
	}
	return nil
}
