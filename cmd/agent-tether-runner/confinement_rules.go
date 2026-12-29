package main

import "fmt"

// Linux Landlock filesystem access bitmasks (ABI v1–v5, <linux/landlock.h>).
// Verified against golang.org/x/sys/unix in confinement_linux.go.
const (
	llAccessExecute    uint64 = 0x0001
	llAccessWriteFile  uint64 = 0x0002
	llAccessReadFile   uint64 = 0x0004
	llAccessReadDir    uint64 = 0x0008
	llAccessRemoveDir  uint64 = 0x0010
	llAccessRemoveFile uint64 = 0x0020
	llAccessMakeChar   uint64 = 0x0040
	llAccessMakeDir    uint64 = 0x0080
	llAccessMakeReg    uint64 = 0x0100
	llAccessMakeSock   uint64 = 0x0200
	llAccessMakeFIFO   uint64 = 0x0400
	llAccessMakeBlock  uint64 = 0x0800
	llAccessMakeSym    uint64 = 0x1000
	llAccessRefer      uint64 = 0x2000
	llAccessTruncate   uint64 = 0x4000
	llAccessIoctlDev   uint64 = 0x8000

	llAccessAllFS   uint64 = (1 << 16) - 1
	llAccessDirOnly uint64 = llAccessReadDir | llAccessRemoveDir | llAccessRemoveFile |
		llAccessMakeChar | llAccessMakeDir | llAccessMakeReg | llAccessMakeSock |
		llAccessMakeFIFO | llAccessMakeBlock | llAccessMakeSym | llAccessRefer

	llFileRead = llAccessReadFile
	llFileRW   = llAccessReadFile | llAccessWriteFile
	llFileRX   = llAccessReadFile | llAccessExecute
	llDirR     = llAccessReadFile | llAccessReadDir
	llDirRX    = llDirR | llAccessExecute
	llDirRW    = llAccessReadFile | llAccessWriteFile | llAccessReadDir |
		llAccessRemoveDir | llAccessRemoveFile | llAccessMakeDir |
		llAccessMakeReg | llAccessTruncate | llAccessRefer
	llDirRWX = llDirRW | llAccessExecute

	// Portable classic BPF opcodes verified against golang.org/x/sys/unix in
	// confinement_linux.go.
	bpfLoadWordAbs uint16 = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJumpEqK     uint16 = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfJumpGeK     uint16 = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	bpfRetK        uint16 = 0x06 // BPF_RET | BPF_K

	// x32SyscallBit is __X32_SYSCALL_BIT: x32 ABI syscalls share
	// AUDIT_ARCH_X86_64, so amd64 filters must reject them explicitly.
	x32SyscallBit uint32 = 0x40000000
)

// archCheckInstructions validates the audit architecture (killing on
// mismatch), loads the syscall number, and, when rejectX32 is set, kills x32
// ABI syscalls before any per-syscall rule runs.
func archCheckInstructions(arch uint32, rejectX32 bool, retKill uint32) []bpfInsn {
	insns := []bpfInsn{
		{Code: bpfLoadWordAbs, K: 4},
		{Code: bpfJumpEqK, K: arch, Jt: 1},
		{Code: bpfRetK, K: retKill},
		{Code: bpfLoadWordAbs, K: 0},
	}
	if rejectX32 {
		insns = append(insns,
			bpfInsn{Code: bpfJumpGeK, K: x32SyscallBit, Jf: 1},
			bpfInsn{Code: bpfRetK, K: retKill},
		)
	}
	return insns
}

type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// argGuard refuses a syscall by one argument, for calls the CLI needs that can
// also reach another process.
type argGuard struct {
	nr uint32
	// refuse lists values of argument refuseArg that are not allowed.
	refuseArg uint32
	refuse    []uint32
	// scoped, when set, requires argument pidArg to name the caller (0) or a
	// process as new as the CLI or program, as tgkill does.
	scoped bool
	pidArg uint32
	// ownOnly, with scoped, allows only the caller and the CLI or program
	// itself. It is for calls that act on the whole process of the thread they
	// name: a thread the runner starts later is newer than the CLI.
	ownOnly bool
	// ownKind, with scoped, first requires argument 0 to have kind, the value
	// that makes the other argument a process id and not a group or a user.
	ownKind bool
	kind    uint32
}

// seccompArg is the offset in seccomp_data of the low half of argument n.
func seccompArg(n uint32) uint32 { return 16 + 8*n }

// instructions expects the syscall number loaded and leaves it loaded.
func (g argGuard) instructions(selfPID, retRefuse uint32) []bpfInsn {
	var body []bpfInsn
	if len(g.refuse) > 0 {
		body = append(body, bpfInsn{Code: bpfLoadWordAbs, K: seccompArg(g.refuseArg)})
		for _, value := range g.refuse {
			body = append(body, bpfInsn{Code: bpfJumpEqK, K: value, Jf: 1}, bpfInsn{Code: bpfRetK, K: retRefuse})
		}
	}
	if g.scoped {
		if g.ownKind {
			body = append(body,
				bpfInsn{Code: bpfLoadWordAbs, K: seccompArg(0)},
				bpfInsn{Code: bpfJumpEqK, K: g.kind, Jt: 1},
				bpfInsn{Code: bpfRetK, K: retRefuse},
			)
		}
		own := uint16(bpfJumpGeK)
		if g.ownOnly {
			own = bpfJumpEqK
		}
		body = append(body,
			bpfInsn{Code: bpfLoadWordAbs, K: seccompArg(g.pidArg)},
			bpfInsn{Code: bpfJumpEqK, K: 0, Jt: 2},
			bpfInsn{Code: own, K: selfPID, Jt: 1},
			bpfInsn{Code: bpfRetK, K: retRefuse},
		)
	}
	body = append(body, bpfInsn{Code: bpfLoadWordAbs, K: 0})
	return append([]bpfInsn{{Code: bpfJumpEqK, K: g.nr, Jf: uint8(len(body))}}, body...)
}

// baseSeccompFilterInstructions builds the runner's inner seccomp BPF filter:
// it denies each syscall in deniedSyscalls (including SYS_KILL, SYS_TKILL, and
// other cross-process signal syscalls) with retEPERM, allows SYS_TGKILL only
// for self and later-spawned descendants (tgid >= selfPID, which permits
// signal.raise_signal / raise(3) without allowing signals to supervisors),
// applies guards to calls that are harmless or not depending on an argument, and
// responds with retENOMSG to the harmless getsid(2147483646) sentinel.
func baseSeccompFilterInstructions(arch uint32, rejectX32 bool, deniedSyscalls []uint32, guards []argGuard, sysTgkill, selfPID, sysGetsid, retKill, retEPERM, retENOMSG, retAllow uint32) []bpfInsn {
	insns := archCheckInstructions(arch, rejectX32, retKill)
	for _, nr := range deniedSyscalls {
		insns = append(insns,
			bpfInsn{Code: bpfJumpEqK, K: nr, Jf: 1},
			bpfInsn{Code: bpfRetK, K: retEPERM},
		)
	}
	for _, g := range guards {
		insns = append(insns, g.instructions(selfPID, retEPERM)...)
	}
	insns = append(insns,
		bpfInsn{Code: bpfJumpEqK, K: sysTgkill, Jf: 3},
		bpfInsn{Code: bpfLoadWordAbs, K: 16},
		bpfInsn{Code: bpfJumpGeK, K: selfPID, Jt: 1},
		bpfInsn{Code: bpfRetK, K: retEPERM},
		bpfInsn{Code: bpfLoadWordAbs, K: 0},
	)
	insns = append(insns,
		bpfInsn{Code: bpfJumpEqK, K: sysGetsid, Jf: 5},
		bpfInsn{Code: bpfLoadWordAbs, K: 20},
		bpfInsn{Code: bpfJumpEqK, K: 0, Jf: 3},
		bpfInsn{Code: bpfLoadWordAbs, K: 16},
		bpfInsn{Code: bpfJumpEqK, K: 2147483646, Jf: 1},
		bpfInsn{Code: bpfRetK, K: retENOMSG},
		bpfInsn{Code: bpfRetK, K: retAllow},
	)
	return insns
}

// programSocketFilterInstructions builds the seccomp BPF filter that allows
// only AF_UNIX on SYS_SOCKET and SYS_SOCKETPAIR (blocking AF_INET/AF_INET6 and
// every other domain with retErrno so confined Python programs cannot open
// loopback TCP sockets to the runner's HTTP inference server or MCP relay).
func programSocketFilterInstructions(arch uint32, rejectX32 bool, sysSocket, sysSocketpair, afUnix, retKill, retErrno, retAllow uint32) []bpfInsn {
	return append(archCheckInstructions(arch, rejectX32, retKill),
		bpfInsn{Code: bpfJumpEqK, K: sysSocket, Jt: 1},
		bpfInsn{Code: bpfJumpEqK, K: sysSocketpair, Jf: 3},
		bpfInsn{Code: bpfLoadWordAbs, K: 16},
		bpfInsn{Code: bpfJumpEqK, K: afUnix, Jt: 1},
		bpfInsn{Code: bpfRetK, K: retErrno},
		bpfInsn{Code: bpfRetK, K: retAllow},
	)
}

type landlockRule struct {
	path      string
	rights    uint64
	isDir     bool
	mustExist bool
}

func validateLandlockRules(rules []landlockRule) error {
	for _, r := range rules {
		if r.path == "" {
			return fmt.Errorf("empty Landlock rule path")
		}
		if r.rights == 0 || r.rights&^llAccessAllFS != 0 {
			return fmt.Errorf("invalid Landlock rights 0x%x for %s", r.rights, r.path)
		}
		if !r.isDir && r.rights&llAccessDirOnly != 0 {
			return fmt.Errorf("non-directory Landlock path %s has directory-only rights 0x%x", r.path, r.rights&llAccessDirOnly)
		}
	}
	return nil
}

// cliLandlockRules lists the CLI wrapper's Landlock rules. claudeLibs names the
// architecture's dynamic loader and shared libraries the Claude binary needs.
func cliLandlockRules(cli, runnerBinary string, claudeLibs []string) []landlockRule {
	rules := []landlockRule{
		{path: cli, rights: llFileRX, isDir: false, mustExist: true},
		{path: runnerBinary, rights: llFileRX, isDir: false, mustExist: true},
		{path: "/proc/self", rights: llDirR, isDir: true, mustExist: true},
		{path: "/tmp/cli", rights: llDirRW, isDir: true, mustExist: true},
		{path: "/tmp/relay", rights: llDirR, isDir: true, mustExist: true},
		{path: "/etc/resolv.conf", rights: llFileRead, isDir: false, mustExist: true},
		{path: "/etc/hosts", rights: llFileRead, isDir: false, mustExist: true},
		{path: "/etc/passwd", rights: llFileRead, isDir: false, mustExist: true},
		{path: "/etc/nsswitch.conf", rights: llFileRead, isDir: false, mustExist: true},
		{path: "/dev/null", rights: llFileRW, isDir: false, mustExist: true},
		{path: "/dev/zero", rights: llFileRW, isDir: false, mustExist: true},
		{path: "/dev/urandom", rights: llFileRW, isDir: false, mustExist: true},
	}
	if cli == "/opt/claude" {
		for _, lib := range claudeLibs {
			rules = append(rules, landlockRule{path: lib, rights: llFileRX, isDir: false, mustExist: true})
		}
	}
	return rules
}

// programBlockedPaths lists what a confined program must fail to open: a system
// file, the CLI's directory and the MCP relay's. The system file must be a real
// file outside every directory in programLandlockRules. /etc/os-release is not:
// it links into /usr/lib, which a program may read.
func programBlockedPaths() []string {
	return []string{"/etc/passwd", "/tmp/cli", relayDir, relayConfigPath, "/tmp"}
}

func programLandlockRules(scratchDir, pythonBin string) []landlockRule {
	return []landlockRule{
		{path: scratchDir, rights: llDirRWX, isDir: true, mustExist: true},
		{path: pythonBin, rights: llFileRX, isDir: false, mustExist: true},
		{path: "/proc/self", rights: llDirR, isDir: true, mustExist: true},
		{path: "/dev/null", rights: llFileRW, isDir: false, mustExist: true},
		{path: "/dev/zero", rights: llFileRW, isDir: false, mustExist: true},
		{path: "/dev/urandom", rights: llFileRW, isDir: false, mustExist: true},
		{path: "/usr/bin", rights: llDirRX, isDir: true, mustExist: false},
		{path: "/usr/lib", rights: llDirRX, isDir: true, mustExist: false},
		{path: "/lib", rights: llDirRX, isDir: true, mustExist: false},
	}
}
