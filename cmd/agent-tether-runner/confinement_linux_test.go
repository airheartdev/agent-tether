package main

import (
	encbin "encoding/binary"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func evalBPF(t *testing.T, filters []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	var data [64]byte
	encbin.LittleEndian.PutUint32(data[0:4], nr)
	encbin.LittleEndian.PutUint32(data[4:8], arch)
	for i, arg := range args {
		encbin.LittleEndian.PutUint64(data[16+8*i:], arg)
	}

	var acc uint32
	for pc := 0; pc < len(filters); {
		f := filters[pc]
		switch f.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			if int(f.K)+4 > len(data) {
				t.Fatalf("out-of-bounds BPF load at pc=%d offset=%d", pc, f.K)
			}
			acc = encbin.LittleEndian.Uint32(data[f.K : f.K+4])
			pc++
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if acc == f.K {
				pc += 1 + int(f.Jt)
			} else {
				pc += 1 + int(f.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			if acc >= f.K {
				pc += 1 + int(f.Jt)
			} else {
				pc += 1 + int(f.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return f.K
		default:
			t.Fatalf("unexpected BPF opcode 0x%x at pc=%d", f.Code, pc)
		}
	}
	t.Fatal("BPF program fell off the end without returning")
	return 0
}

func TestSeccompFilters(t *testing.T) {
	const selfPID = 42
	filters := seccompFilters(selfPID)

	if got := evalBPF(t, filters, 0xdeadbeef, unix.SYS_READ, 0); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Fatalf("wrong arch returned 0x%x, want KILL_PROCESS", got)
	}
	if runtime.GOARCH == "amd64" {
		if got := evalBPF(t, filters, auditArch, 0x40000000|unix.SYS_READ, 0); got != unix.SECCOMP_RET_KILL_PROCESS {
			t.Fatalf("x32 syscall returned 0x%x, want KILL_PROCESS", got)
		}
	}
	if got := evalBPF(t, filters, auditArch, unix.SYS_KILL, 1); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
		t.Fatalf("kill returned 0x%x, want EPERM", got)
	}
	if got := evalBPF(t, filters, auditArch, unix.SYS_TGKILL, 1); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
		t.Fatalf("tgkill(1) returned 0x%x, want EPERM", got)
	}
	if got := evalBPF(t, filters, auditArch, unix.SYS_TGKILL, selfPID); got != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("tgkill(self) returned 0x%x, want ALLOW", got)
	}
	if got := evalBPF(t, filters, auditArch, unix.SYS_GETSID, 2147483646); got != unix.SECCOMP_RET_ERRNO|uint32(unix.ENOMSG) {
		t.Fatalf("getsid sentinel returned 0x%x, want ENOMSG", got)
	}
	if got := evalBPF(t, filters, auditArch, unix.SYS_GETSID, 1); got != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("getsid(1) returned 0x%x, want ALLOW", got)
	}
	if got := evalBPF(t, filters, auditArch, unix.SYS_READ, 0); got != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("read returned 0x%x, want ALLOW", got)
	}
}

// docs/threat-model.md, "The box (sandbox, runtime and confinement)": the CLI and a program can
// neither signal nor throttle a runner process, also by the calls that do it
// without a signal syscall. They keep those calls for themselves.
func TestSeccompRefusesIndirectControlOfOlderProcesses(t *testing.T) {
	const selfPID = 42
	filters := seccompFilters(selfPID)
	eperm := unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	for _, tc := range []struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}{
		{"fcntl_setown", unix.SYS_FCNTL, []uint64{3, unix.F_SETOWN, selfPID}, eperm},
		{"fcntl_setown_ex", unix.SYS_FCNTL, []uint64{3, unix.F_SETOWN_EX, 0x1000}, eperm},
		{"fcntl_setsig", unix.SYS_FCNTL, []uint64{3, unix.F_SETSIG, 19}, eperm},
		{"fcntl_getfl", unix.SYS_FCNTL, []uint64{3, unix.F_GETFL}, unix.SECCOMP_RET_ALLOW},
		{"fcntl_on_a_descriptor_numbered_like_the_command", unix.SYS_FCNTL, []uint64{unix.F_SETOWN, unix.F_DUPFD_CLOEXEC}, unix.SECCOMP_RET_ALLOW},
		{"ioctl_fiosetown", unix.SYS_IOCTL, []uint64{3, 0x8901}, eperm},
		{"ioctl_siocspgrp", unix.SYS_IOCTL, []uint64{3, unix.SIOCSPGRP}, eperm},
		{"ioctl_winsize", unix.SYS_IOCTL, []uint64{1, unix.TIOCGWINSZ}, unix.SECCOMP_RET_ALLOW},
		{"prlimit_older", unix.SYS_PRLIMIT64, []uint64{selfPID - 1}, eperm},
		{"prlimit_self", unix.SYS_PRLIMIT64, []uint64{0}, unix.SECCOMP_RET_ALLOW},
		{"prlimit_own_pid", unix.SYS_PRLIMIT64, []uint64{selfPID}, unix.SECCOMP_RET_ALLOW},
		{"prlimit_newer_thread", unix.SYS_PRLIMIT64, []uint64{selfPID + 1}, eperm},
		{"setscheduler_older", unix.SYS_SCHED_SETSCHEDULER, []uint64{1}, eperm},
		{"setparam_older", unix.SYS_SCHED_SETPARAM, []uint64{1}, eperm},
		{"setattr_older", unix.SYS_SCHED_SETATTR, []uint64{1}, eperm},
		{"setaffinity_older", unix.SYS_SCHED_SETAFFINITY, []uint64{1}, eperm},
		{"setaffinity_own_thread", unix.SYS_SCHED_SETAFFINITY, []uint64{selfPID + 3}, unix.SECCOMP_RET_ALLOW},
		{"setpriority_older", unix.SYS_SETPRIORITY, []uint64{unix.PRIO_PROCESS, 1}, eperm},
		{"setpriority_whole_user", unix.SYS_SETPRIORITY, []uint64{unix.PRIO_USER, 0}, eperm},
		{"setpriority_own_group", unix.SYS_SETPRIORITY, []uint64{unix.PRIO_PGRP, 0}, eperm},
		{"setpriority_self", unix.SYS_SETPRIORITY, []uint64{unix.PRIO_PROCESS, 0}, unix.SECCOMP_RET_ALLOW},
		{"ioprio_older", unix.SYS_IOPRIO_SET, []uint64{1, 1}, eperm},
		{"ioprio_whole_user", unix.SYS_IOPRIO_SET, []uint64{3, 1000}, eperm},
		{"ioprio_self", unix.SYS_IOPRIO_SET, []uint64{1, 0}, unix.SECCOMP_RET_ALLOW},
	} {
		if got := evalBPF(t, filters, auditArch, tc.nr, tc.args...); got != tc.want {
			t.Errorf("%s returned 0x%x, want 0x%x", tc.name, got, tc.want)
		}
	}
}

func TestLandlockPathsByArch(t *testing.T) {
	paths := map[string]uint64{}
	for _, r := range cliLandlockRules("/opt/claude", binary, claudeLandlockLibs()) {
		paths[r.path] = r.rights
	}
	switch runtime.GOARCH {
	case "arm64":
		if _, ok := paths["/lib/ld-linux-aarch64.so.1"]; !ok {
			t.Fatal("missing arm64 dynamic linker")
		}
		if _, ok := paths["/lib/aarch64-linux-gnu/libc.so.6"]; !ok {
			t.Fatal("missing arm64 libc")
		}
	case "amd64":
		if _, ok := paths["/lib64/ld-linux-x86-64.so.2"]; !ok {
			t.Fatal("missing amd64 dynamic linker")
		}
		if _, ok := paths["/lib/x86_64-linux-gnu/libc.so.6"]; !ok {
			t.Fatal("missing amd64 libc")
		}
	}
}
