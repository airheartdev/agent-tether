package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"log"
	"runtime"
	"unsafe"
)

func confine(runtimeName, cli string) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no-new-privileges: %w", err)
	}
	if runtimeName == "runc" {
		if err := landlock(cli); err != nil {
			return err
		}
	}
	if runtimeName == "runc" {
		if fd, err := unix.Open("/etc/os-release", unix.O_RDONLY, 0); err != unix.EACCES {
			if err == nil {
				unix.Close(fd)
			}
			return fmt.Errorf("Landlock negative control expected EACCES, received %v", err)
		}
	}
	return seccomp()
}
func landlock(cli string) error {
	const allFS = (1 << 16) - 1
	abi, _, errNo := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errNo != 0 {
		return fmt.Errorf("query Landlock ABI: %w", errNo)
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: allFS}
	size := unsafe.Sizeof(attr.Handled_access_fs)
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_SIGNAL | unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
		size = unsafe.Offsetof(attr.Scoped) + unsafe.Sizeof(attr.Scoped)
	} else {
		log.Print("The guest kernel lacks Landlock signal and abstract socket scoping.")
	}
	rules, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0)
	if errno != 0 {
		return fmt.Errorf("create scoped Landlock rules: %w", errno)
	}
	defer unix.Close(int(rules))
	const read = unix.LANDLOCK_ACCESS_FS_READ_FILE
	const rx = read | unix.LANDLOCK_ACCESS_FS_EXECUTE
	paths := map[string]uint64{cli: rx, binary: rx, "/proc/self": read | unix.LANDLOCK_ACCESS_FS_READ_DIR, "/tmp/cli": read | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_REFER}
	for _, p := range []string{"/etc/resolv.conf", "/etc/hosts", "/etc/passwd", "/etc/nsswitch.conf"} {
		paths[p] = read
	}
	for _, p := range []string{"/dev/null", "/dev/zero", "/dev/urandom"} {
		paths[p] = read | unix.LANDLOCK_ACCESS_FS_WRITE_FILE
	}
	if cli == "/opt/claude" {
		paths["/lib/ld-linux-aarch64.so.1"] = rx
		for _, lib := range []string{"librt.so.1", "libc.so.6", "libpthread.so.0", "libdl.so.2", "libm.so.6"} {
			paths["/lib/aarch64-linux-gnu/"+lib] = rx
		}
	}
	for p, rights := range paths {
		fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open Landlock path %s: %w", p, err)
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(fd)}
		_, _, errno = unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, rules, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		unix.Close(fd)
		if errno != 0 {
			return fmt.Errorf("allow Landlock path %s: %w", p, errno)
		}
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rules, 0, 0)
	if errno != 0 {
		return fmt.Errorf("enforce Landlock: %w", errno)
	}
	return nil
}
func seccomp() error {
	const load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	const eq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	const ret = unix.BPF_RET | unix.BPF_K
	filters := []unix.SockFilter{{Code: load, K: 4}, {Code: eq, K: unix.AUDIT_ARCH_AARCH64, Jt: 1}, {Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS}, {Code: load}}
	for _, nr := range []uint32{unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_PIDFD_SEND_SIGNAL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO, unix.SYS_MEMFD_CREATE, unix.SYS_EXECVEAT, unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_BPF, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_PERF_EVENT_OPEN, unix.SYS_KEXEC_LOAD, unix.SYS_INIT_MODULE, unix.SYS_USERFAULTFD, unix.SYS_FINIT_MODULE, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_FSPICK, unix.SYS_MOUNT_SETATTR, unix.SYS_PIDFD_GETFD, unix.SYS_IO_URING_SETUP} {
		filters = append(filters, unix.SockFilter{Code: eq, K: nr, Jf: 1}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
	}
	// Only the CLI and its descendants may receive thread-directed signals.
	// All supervisors were created earlier in this private PID namespace.
	filters = append(filters,
		unix.SockFilter{Code: eq, K: unix.SYS_TGKILL, Jf: 3},
		unix.SockFilter{Code: load, K: 16},
		unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: uint32(unix.Getpid()), Jt: 1},
		unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		unix.SockFilter{Code: load})
	// A distinct error for a harmless syscall proves that the inner filter is effective.
	filters = append(filters, unix.SockFilter{Code: eq, K: unix.SYS_GETSID, Jf: 5}, unix.SockFilter{Code: load, K: 20}, unix.SockFilter{Code: eq, K: 0, Jf: 3}, unix.SockFilter{Code: load, K: 16}, unix.SockFilter{Code: eq, K: 2147483646, Jf: 1}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOMSG)}, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filters)
	if errno != 0 {
		return fmt.Errorf("install CLI seccomp: %w", errno)
	}
	if err := unix.Tgkill(1, 1, 0); err != unix.EPERM {
		return fmt.Errorf("cross-process signal control expected EPERM, received %v", err)
	}
	if _, err := unix.Getsid(2147483646); err != unix.ENOMSG {
		return fmt.Errorf("inner seccomp sentinel expected ENOMSG, received %v", err)
	}
	return nil
}
