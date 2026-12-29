package main

import (
	"fmt"
	"log"
	"os"
	"runtime"
	"unsafe"

	tether "github.com/airheartdev/agent-tether"
	"golang.org/x/sys/unix"
)

func confine(runtimeName, cli, nativeProfile string) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no-new-privileges: %w", err)
	}
	if runtimeName == "runc" {
		if err := landlock(cli, nativeProfile); err != nil {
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

// Compile-time check that portable Landlock bitmasks match golang.org/x/sys/unix.
const (
	_ = uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE - llAccessExecute)
	_ = uint64(llAccessExecute - unix.LANDLOCK_ACCESS_FS_EXECUTE)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_WRITE_FILE - llAccessWriteFile)
	_ = uint64(llAccessWriteFile - unix.LANDLOCK_ACCESS_FS_WRITE_FILE)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE - llAccessReadFile)
	_ = uint64(llAccessReadFile - unix.LANDLOCK_ACCESS_FS_READ_FILE)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_READ_DIR - llAccessReadDir)
	_ = uint64(llAccessReadDir - unix.LANDLOCK_ACCESS_FS_READ_DIR)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_REMOVE_DIR - llAccessRemoveDir)
	_ = uint64(llAccessRemoveDir - unix.LANDLOCK_ACCESS_FS_REMOVE_DIR)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_REMOVE_FILE - llAccessRemoveFile)
	_ = uint64(llAccessRemoveFile - unix.LANDLOCK_ACCESS_FS_REMOVE_FILE)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_CHAR - llAccessMakeChar)
	_ = uint64(llAccessMakeChar - unix.LANDLOCK_ACCESS_FS_MAKE_CHAR)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_DIR - llAccessMakeDir)
	_ = uint64(llAccessMakeDir - unix.LANDLOCK_ACCESS_FS_MAKE_DIR)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_REG - llAccessMakeReg)
	_ = uint64(llAccessMakeReg - unix.LANDLOCK_ACCESS_FS_MAKE_REG)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SOCK - llAccessMakeSock)
	_ = uint64(llAccessMakeSock - unix.LANDLOCK_ACCESS_FS_MAKE_SOCK)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_FIFO - llAccessMakeFIFO)
	_ = uint64(llAccessMakeFIFO - unix.LANDLOCK_ACCESS_FS_MAKE_FIFO)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK - llAccessMakeBlock)
	_ = uint64(llAccessMakeBlock - unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_MAKE_SYM - llAccessMakeSym)
	_ = uint64(llAccessMakeSym - unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_REFER - llAccessRefer)
	_ = uint64(llAccessRefer - unix.LANDLOCK_ACCESS_FS_REFER)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_TRUNCATE - llAccessTruncate)
	_ = uint64(llAccessTruncate - unix.LANDLOCK_ACCESS_FS_TRUNCATE)
	_ = uint64(unix.LANDLOCK_ACCESS_FS_IOCTL_DEV - llAccessIoctlDev)
	_ = uint64(llAccessIoctlDev - unix.LANDLOCK_ACCESS_FS_IOCTL_DEV)
	_ = uint16((unix.BPF_LD | unix.BPF_W | unix.BPF_ABS) - bpfLoadWordAbs)
	_ = uint16(bpfLoadWordAbs - (unix.BPF_LD | unix.BPF_W | unix.BPF_ABS))
	_ = uint16((unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K) - bpfJumpEqK)
	_ = uint16(bpfJumpEqK - (unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K))
	_ = uint16((unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K) - bpfJumpGeK)
	_ = uint16(bpfJumpGeK - (unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K))
	_ = uint16((unix.BPF_RET | unix.BPF_K) - bpfRetK)
	_ = uint16(bpfRetK - (unix.BPF_RET | unix.BPF_K))
)

func applyLandlockRules(rulesFD uintptr, rules []landlockRule, label string) error {
	if err := validateLandlockRules(rules); err != nil {
		return fmt.Errorf("validate %s Landlock rules: %w", label, err)
	}
	for _, r := range rules {
		fd, err := unix.Open(r.path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			if !r.mustExist && err == unix.ENOENT {
				continue
			}
			return fmt.Errorf("open %s Landlock path %s: %w", label, r.path, err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return fmt.Errorf("stat %s Landlock path %s: %w", label, r.path, err)
		}
		actualDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR
		if actualDir != r.isDir {
			unix.Close(fd)
			return fmt.Errorf("%s Landlock path %s expected dir=%v, got dir=%v", label, r.path, r.isDir, actualDir)
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: r.rights, Parent_fd: int32(fd)}
		_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, rulesFD, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		unix.Close(fd)
		if errno != 0 {
			return fmt.Errorf("allow %s Landlock path %s: %w", label, r.path, errno)
		}
	}
	return nil
}

// archLibRules grants read/execute on this architecture's dynamic loader and
// system library directory (for example /lib64 on amd64, which the portable
// program rules do not name). Missing paths are skipped.
func archLibRules() []landlockRule {
	var rules []landlockRule
	for _, libPath := range nativeLandlockLibPaths() {
		fi, err := os.Stat(libPath)
		if err != nil {
			continue
		}
		rules = append(rules, landlockRule{path: libPath, rights: llFileRX, isDir: fi.IsDir(), mustExist: true})
	}
	return rules
}

// nativeLandlockRules grants the extra paths a native-session profile needs:
// its declared executables, the architecture's dynamic loader and libraries for
// local shell tools, and /dev/pts for interactive shells. Missing paths are
// skipped; each rule's directory flag follows the path's actual type.
func nativeLandlockRules(nativeProfile string) ([]landlockRule, error) {
	p, _, err := tether.LoadPolicy(nativeProfile)
	if err != nil {
		return nil, fmt.Errorf("load native policy %s: %w", nativeProfile, err)
	}
	var rules []landlockRule
	add := func(path string, rights uint64) {
		fi, err := os.Stat(path)
		if err != nil {
			return
		}
		rules = append(rules, landlockRule{path: path, rights: rights, isDir: fi.IsDir(), mustExist: true})
	}
	for _, rxPath := range p.Session.NativeRXPaths {
		add(rxPath, llFileRX)
	}
	rules = append(rules, archLibRules()...)
	if fi, err := os.Stat("/dev/pts"); err == nil && fi.IsDir() {
		add("/dev/pts", llAccessReadFile|llAccessWriteFile|llAccessReadDir)
	}
	return rules, nil
}

func landlock(cli, nativeProfile string) error {
	abi, _, errNo := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errNo != 0 {
		return fmt.Errorf("query Landlock ABI: %w", errNo)
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: llAccessAllFS}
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
	if err := applyLandlockRules(rules, cliLandlockRules(cli, binary, claudeLandlockLibs()), "CLI"); err != nil {
		return err
	}
	if nativeProfile != "" {
		native, err := nativeLandlockRules(nativeProfile)
		if err != nil {
			return err
		}
		if err := applyLandlockRules(rules, native, "native"); err != nil {
			return err
		}
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rules, 0, 0)
	if errno != 0 {
		return fmt.Errorf("enforce Landlock: %w", errno)
	}
	return nil
}

// seccompDeniedSyscalls are refused with EPERM inside the CLI and program
// sandboxes, including every cross-process signal syscall except tgkill.
func seccompDeniedSyscalls() []uint32 {
	return []uint32{unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_PIDFD_SEND_SIGNAL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO, unix.SYS_MEMFD_CREATE, unix.SYS_EXECVEAT, unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_BPF, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_PERF_EVENT_OPEN, unix.SYS_KEXEC_LOAD, unix.SYS_INIT_MODULE, unix.SYS_USERFAULTFD, unix.SYS_FINIT_MODULE, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_FSPICK, unix.SYS_MOUNT_SETATTR, unix.SYS_PIDFD_GETFD, unix.SYS_IO_URING_SETUP}
}

// fioSetOwn is FIOSETOWN, which does what SIOCSPGRP does.
const fioSetOwn = 0x8901

// seccompArgGuards covers the calls that signal or throttle another process of
// the same user without a signal syscall: a descriptor whose owner is set gets
// that owner a signal of the caller's choice, and limits and scheduling can be
// changed for any process id. Neither the CLI nor a program may do either to a
// process or thread that is older than the CLI, as the runner and its watchdog
// are. A limit holds for a whole process, whichever of its threads is named,
// and the runner starts threads later too, so prlimit64 is for the caller and the CLI or program itself only.
func seccompArgGuards() []argGuard {
	return []argGuard{
		{nr: unix.SYS_FCNTL, refuseArg: 1, refuse: []uint32{unix.F_SETOWN, unix.F_SETOWN_EX, unix.F_SETSIG}},
		{nr: unix.SYS_IOCTL, refuseArg: 1, refuse: []uint32{fioSetOwn, unix.SIOCSPGRP}},
		{nr: unix.SYS_PRLIMIT64, scoped: true, ownOnly: true, pidArg: 0},
		{nr: unix.SYS_SCHED_SETSCHEDULER, scoped: true, pidArg: 0},
		{nr: unix.SYS_SCHED_SETPARAM, scoped: true, pidArg: 0},
		{nr: unix.SYS_SCHED_SETATTR, scoped: true, pidArg: 0},
		{nr: unix.SYS_SCHED_SETAFFINITY, scoped: true, pidArg: 0},
		{nr: unix.SYS_SETPRIORITY, scoped: true, ownKind: true, kind: unix.PRIO_PROCESS, pidArg: 1},
		{nr: unix.SYS_IOPRIO_SET, scoped: true, ownKind: true, kind: ioprioWhoProcess, pidArg: 1},
	}
}

// ioprioWhoProcess is IOPRIO_WHO_PROCESS.
const ioprioWhoProcess = 1

func toSockFilters(insns []bpfInsn) []unix.SockFilter {
	filters := make([]unix.SockFilter, len(insns))
	for i, in := range insns {
		filters[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return filters
}

// seccompFilters builds the inner filter for this architecture. Only the
// CLI/program and its descendants (tgid >= pid) may receive thread-directed
// signals via tgkill; all supervisors were created earlier in this private
// PID namespace.
func seccompFilters(pid uint32) []unix.SockFilter {
	return toSockFilters(baseSeccompFilterInstructions(
		auditArch,
		rejectX32,
		seccompDeniedSyscalls(),
		seccompArgGuards(),
		unix.SYS_TGKILL,
		pid,
		unix.SYS_GETSID,
		unix.SECCOMP_RET_KILL_PROCESS,
		unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM),
		unix.SECCOMP_RET_ERRNO|uint32(unix.ENOMSG),
		unix.SECCOMP_RET_ALLOW,
	))
}

func seccomp() error {
	filters := seccompFilters(uint32(unix.Getpid()))
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filters)
	if errno != 0 {
		return fmt.Errorf("install CLI seccomp: %w", errno)
	}
	if err := unix.Kill(unix.Getpid(), 0); err != unix.EPERM {
		return fmt.Errorf("SYS_KILL negative control expected EPERM, received %v", err)
	}
	if err := unix.Tgkill(1, 1, 0); err != unix.EPERM {
		return fmt.Errorf("cross-process signal control expected EPERM, received %v", err)
	}
	if err := unix.Tgkill(unix.Getpid(), unix.Gettid(), 0); err != nil {
		return fmt.Errorf("self thread-directed signal control failed: %w", err)
	}
	if err := refusedProcessControl(); err != nil {
		return err
	}
	if _, err := unix.Getsid(2147483646); err != unix.ENOMSG {
		return fmt.Errorf("inner seccomp sentinel expected ENOMSG, received %v", err)
	}
	return nil
}

// refusedProcessControl proves that the argument guards are in force.
func refusedProcessControl() error {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return fmt.Errorf("open process control probe: %w", err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	if _, err := unix.FcntlInt(uintptr(pipe[0]), unix.F_SETOWN, 1); err != unix.EPERM {
		return fmt.Errorf("descriptor owner control expected EPERM, received %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(pipe[0]), unix.F_SETSIG, 0); err != unix.EPERM {
		return fmt.Errorf("descriptor signal control expected EPERM, received %v", err)
	}
	var limit unix.Rlimit
	if err := unix.Prlimit(1, unix.RLIMIT_NOFILE, nil, &limit); err != unix.EPERM {
		return fmt.Errorf("cross-process limit control expected EPERM, received %v", err)
	}
	if err := unix.Prlimit(0, unix.RLIMIT_NOFILE, nil, &limit); err != nil {
		return fmt.Errorf("own limit control failed: %w", err)
	}
	return nil
}

// confineProgram confines a sandbox-local Python program: no-new-privileges,
// Landlock restricted to scratch (read/write/exec) and Python runtime files
// (read/exec only, never /tmp, /tmp/cli, or /tmp/relay), and seccomp blocking
// every non-AF_UNIX socket domain (preventing loopback TCP connections to the
// runner's HTTP inference server and authenticated MCP tool relay) as well as
// cross-process signals. Runtimes without equivalent per-program filesystem
// confinement (such as runsc) are refused fail-closed.
func confineProgram(runtimeName, scratchDir, pythonBin string) error {
	if runtimeName != "runc" {
		return fmt.Errorf("runtime %q lacks equivalent per-program filesystem confinement", runtimeName)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no-new-privileges: %w", err)
	}
	if err := landlockProgram(scratchDir, pythonBin); err != nil {
		return err
	}
	return seccompProgram()
}

func landlockProgram(scratchDir, pythonBin string) error {
	abi, _, errNo := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errNo != 0 {
		return fmt.Errorf("query Landlock ABI: %w", errNo)
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: llAccessAllFS}
	size := unsafe.Sizeof(attr.Handled_access_fs)
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_SIGNAL | unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
		size = unsafe.Offsetof(attr.Scoped) + unsafe.Sizeof(attr.Scoped)
	}
	rules, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0)
	if errno != 0 {
		return fmt.Errorf("create program Landlock rules: %w", errno)
	}
	defer unix.Close(int(rules))
	if err := applyLandlockRules(rules, append(programLandlockRules(scratchDir, pythonBin), archLibRules()...), "program"); err != nil {
		return err
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rules, 0, 0)
	if errno != 0 {
		return fmt.Errorf("enforce program Landlock: %w", errno)
	}
	// Negative controls: prove system config, CLI directory, and MCP relay config
	// files cannot be opened by confined programs. Socket isolation for the MCP
	// relay is enforced by loopback TCP + seccompProgram() below (not Landlock).
	return refusedPaths(programBlockedPaths())
}

// refusedPaths proves that every path is refused with EACCES. A path that opens,
// directly or through a link, fails, and so does one that is missing: it proves
// nothing about the confinement.
func refusedPaths(paths []string) error {
	for _, blocked := range paths {
		fd, err := unix.Open(blocked, unix.O_RDONLY, 0)
		if err != unix.EACCES {
			if err == nil {
				unix.Close(fd)
			}
			return fmt.Errorf("program Landlock negative control %s expected EACCES, received %v", blocked, err)
		}
	}
	return nil
}

func seccompProgram() error {
	if err := seccomp(); err != nil {
		return err
	}
	// Block every socket domain other than AF_UNIX on SYS_SOCKET and
	// SYS_SOCKETPAIR so confined programs cannot open IPv4/IPv6 sockets even on
	// loopback (blocking both the HTTP inference server and the MCP tool relay).
	insns := programSocketFilterInstructions(
		auditArch,
		rejectX32,
		unix.SYS_SOCKET,
		unix.SYS_SOCKETPAIR,
		unix.AF_UNIX,
		unix.SECCOMP_RET_KILL_PROCESS,
		unix.SECCOMP_RET_ERRNO|uint32(unix.EACCES),
		unix.SECCOMP_RET_ALLOW,
	)
	filters := toSockFilters(insns)
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filters)
	if errno != 0 {
		return fmt.Errorf("install program socket seccomp: %w", errno)
	}
	// Negative controls: prove IPv4/IPv6 sockets (and socketpair) are denied with
	// EACCES so loopback TCP listeners (HTTP inference and MCP relay) cannot be
	// dialed, and prove no legacy /tmp/tools.sock Unix socket is connectable.
	for _, tc := range []struct {
		name   string
		domain int
	}{
		{"AF_INET", unix.AF_INET},
		{"AF_INET6", unix.AF_INET6},
	} {
		fd, err := unix.Socket(tc.domain, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != unix.EACCES {
			if err == nil {
				unix.Close(fd)
			}
			return fmt.Errorf("program seccomp %s socket negative control expected EACCES, received %v", tc.name, err)
		}
	}
	if pair, err := unix.Socketpair(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err != unix.EACCES {
		if err == nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
		}
		return fmt.Errorf("program seccomp AF_INET socketpair negative control expected EACCES, received %v", err)
	}
	sfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("program AF_UNIX socket control failed: %w", err)
	}
	cerr := unix.Connect(sfd, &unix.SockaddrUnix{Name: "/tmp/tools.sock"})
	unix.Close(sfd)
	if cerr == nil {
		return fmt.Errorf("program unexpectedly connected to /tmp/tools.sock")
	}
	return nil
}
