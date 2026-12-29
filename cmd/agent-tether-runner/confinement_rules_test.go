package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProgramLandlockRulesGrantFileOnlyRightsToPythonBinary(t *testing.T) {
	rules := programLandlockRules("/scratch", "/usr/bin/python3")
	require.NoError(t, validateLandlockRules(rules))

	var foundPython bool
	for _, r := range rules {
		if r.path == "/usr/bin/python3" {
			foundPython = true
			require.False(t, r.isDir)
			require.Equal(t, llAccessReadFile|llAccessExecute, r.rights)
			require.Zero(t, r.rights&llAccessDirOnly)
		}
		if !r.isDir {
			require.Zero(t, r.rights&llAccessDirOnly, "non-directory rule %s must not carry directory-only rights", r.path)
		}
		require.NotContains(t, programBlockedPaths(), "/etc/os-release", "it links into /usr/lib, which a program may read")
		for _, blocked := range programBlockedPaths() {
			require.NotEqual(t, blocked, r.path)
			require.False(t, r.isDir && strings.HasPrefix(blocked, r.path+"/"), "%s lies in %s, which a program may read", blocked, r.path)
		}
	}
	require.True(t, foundPython)
}

func TestCLILandlockRulesNeverGrantDirRightsToFiles(t *testing.T) {
	for _, cli := range []string{"/opt/claude", "/opt/codex"} {
		rules := cliLandlockRules(cli, "/agent-tether-runner", []string{"/lib/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu/libc.so.6"})
		require.NoError(t, validateLandlockRules(rules))
		var foundRelay bool
		for _, r := range rules {
			if !r.isDir {
				require.Zero(t, r.rights&llAccessDirOnly, "non-directory rule %s must not carry directory-only rights", r.path)
			}
			if r.path == "/tmp/relay" {
				foundRelay = true
				require.True(t, r.isDir)
				require.True(t, r.mustExist)
				require.Equal(t, llDirR, r.rights, "CLI access to /tmp/relay must be strictly read-only")
			}
		}
		require.True(t, foundRelay, "CLI Landlock rules for %s must allow read-only /tmp/relay", cli)
	}
}

func TestProgramSocketSeccompFilterAllowsOnlyAFUnix(t *testing.T) {
	const (
		archArm64 = 0xc00000b7
		sysSocket = 198
		sysPair   = 199
		sysRead   = 63
		afUnix    = 1
		afInet    = 2
		afInet6   = 10
		retAllow  = 0x7fff0000
		retKill   = 0x80000000
		retEACCES = 0x00050000 | 13
	)
	insns := programSocketFilterInstructions(archArm64, false, sysSocket, sysPair, afUnix, retKill, retEACCES, retAllow)
	eval := func(arch, nr, domain uint32) uint32 {
		var acc uint32
		for pc := 0; pc < len(insns); {
			in := insns[pc]
			switch in.Code {
			case bpfLoadWordAbs:
				switch in.K {
				case 0:
					acc = nr
				case 4:
					acc = arch
				case 16:
					acc = domain
				default:
					t.Fatalf("unexpected load offset %d", in.K)
				}
				pc++
			case bpfJumpEqK:
				if acc == in.K {
					pc += 1 + int(in.Jt)
				} else {
					pc += 1 + int(in.Jf)
				}
			case bpfRetK:
				return in.K
			default:
				t.Fatalf("unexpected bpf opcode 0x%x", in.Code)
			}
		}
		t.Fatal("filter fell off end without returning")
		return 0
	}

	require.Equal(t, uint32(retKill), eval(0xdeadbeef, sysSocket, afUnix))
	require.Equal(t, uint32(retAllow), eval(archArm64, sysSocket, afUnix))
	require.Equal(t, uint32(retEACCES), eval(archArm64, sysSocket, afInet))
	require.Equal(t, uint32(retEACCES), eval(archArm64, sysSocket, afInet6))
	require.Equal(t, uint32(retAllow), eval(archArm64, sysPair, afUnix))
	require.Equal(t, uint32(retEACCES), eval(archArm64, sysPair, afInet))
	require.Equal(t, uint32(retEACCES), eval(archArm64, sysPair, afInet6))
	require.Equal(t, uint32(retAllow), eval(archArm64, sysRead, afInet))
}

func TestBaseSeccompFilterDeniesKillAndAllowsSelfTgkill(t *testing.T) {
	const (
		archArm64 = 0xc00000b7
		sysKill   = 129
		sysTkill  = 130
		sysTgkill = 131
		sysGetsid = 156
		sysRead   = 63
		selfPID   = 42
		retAllow  = 0x7fff0000
		retKill   = 0x80000000
		retEPERM  = 0x00050000 | 1
		retENOMSG = 0x00050000 | 42
	)
	insns := baseSeccompFilterInstructions(
		archArm64,
		false,
		[]uint32{sysKill, sysTkill},
		nil,
		sysTgkill,
		selfPID,
		sysGetsid,
		retKill,
		retEPERM,
		retENOMSG,
		retAllow,
	)
	eval := func(arch, nr, arg0Low, arg0High uint32) uint32 {
		var acc uint32
		for pc := 0; pc < len(insns); {
			in := insns[pc]
			switch in.Code {
			case bpfLoadWordAbs:
				switch in.K {
				case 0:
					acc = nr
				case 4:
					acc = arch
				case 16:
					acc = arg0Low
				case 20:
					acc = arg0High
				default:
					t.Fatalf("unexpected load offset %d", in.K)
				}
				pc++
			case bpfJumpEqK:
				if acc == in.K {
					pc += 1 + int(in.Jt)
				} else {
					pc += 1 + int(in.Jf)
				}
			case bpfJumpGeK:
				if acc >= in.K {
					pc += 1 + int(in.Jt)
				} else {
					pc += 1 + int(in.Jf)
				}
			case bpfRetK:
				return in.K
			default:
				t.Fatalf("unexpected bpf opcode 0x%x", in.Code)
			}
		}
		t.Fatal("filter fell off end without returning")
		return 0
	}

	require.Equal(t, uint32(retKill), eval(0xdeadbeef, sysRead, 0, 0))
	require.Equal(t, uint32(retEPERM), eval(archArm64, sysKill, selfPID, 0), "SYS_KILL must remain denied even for self")
	require.Equal(t, uint32(retEPERM), eval(archArm64, sysTkill, selfPID, 0), "SYS_TKILL must remain denied")
	require.Equal(t, uint32(retEPERM), eval(archArm64, sysTgkill, 1, 0), "SYS_TGKILL to supervisor PID 1 must be denied")
	require.Equal(t, uint32(retEPERM), eval(archArm64, sysTgkill, selfPID-1, 0), "SYS_TGKILL to earlier PID must be denied")
	require.Equal(t, uint32(retAllow), eval(archArm64, sysTgkill, selfPID, 0), "SYS_TGKILL to self (signal.raise_signal) must be allowed")
	require.Equal(t, uint32(retAllow), eval(archArm64, sysTgkill, selfPID+1, 0), "SYS_TGKILL to descendant PID must be allowed")
	require.Equal(t, uint32(retENOMSG), eval(archArm64, sysGetsid, 2147483646, 0), "inner getsid sentinel must return ENOMSG")
	require.Equal(t, uint32(retAllow), eval(archArm64, sysGetsid, 2147483646, 1), "non-zero upper getsid arg must not trigger sentinel")
	require.Equal(t, uint32(retAllow), eval(archArm64, sysGetsid, selfPID, 0))
	require.Equal(t, uint32(retAllow), eval(archArm64, sysRead, 0, 0))
}

func TestAMD64SeccompRejectsX32AndLandlockAllowsAMD64Libs(t *testing.T) {
	const (
		archX86_64 = 0xc000003e
		sysRead    = 0
		sysKill    = 62
		sysTgkill  = 234
		sysGetsid  = 124
		selfPID    = 42
		retAllow   = 0x7fff0000
		retKill    = 0x80000000
		retEPERM   = 0x00050000 | 1
		retENOMSG  = 0x00050000 | 42
	)
	insns := baseSeccompFilterInstructions(
		archX86_64,
		true,
		[]uint32{sysKill},
		nil,
		sysTgkill,
		selfPID,
		sysGetsid,
		retKill,
		retEPERM,
		retENOMSG,
		retAllow,
	)
	eval := func(arch, nr uint32) uint32 {
		var acc uint32
		for pc := 0; pc < len(insns); {
			in := insns[pc]
			switch in.Code {
			case bpfLoadWordAbs:
				switch in.K {
				case 0:
					acc = nr
				case 4:
					acc = arch
				default:
					acc = 0
				}
				pc++
			case bpfJumpEqK:
				if acc == in.K {
					pc += 1 + int(in.Jt)
				} else {
					pc += 1 + int(in.Jf)
				}
			case bpfJumpGeK:
				if acc >= in.K {
					pc += 1 + int(in.Jt)
				} else {
					pc += 1 + int(in.Jf)
				}
			case bpfRetK:
				return in.K
			default:
				t.Fatalf("unexpected bpf opcode 0x%x", in.Code)
			}
		}
		t.Fatal("filter fell off end without returning")
		return 0
	}

	require.Equal(t, uint32(retKill), eval(0xc00000b7, sysRead), "arm64 arch must be killed by amd64 filter")
	require.Equal(t, uint32(retKill), eval(archX86_64, x32SyscallBit|sysRead), "x32 syscall bit must be killed on amd64")
	require.Equal(t, uint32(retAllow), eval(archX86_64, sysRead))
	require.Equal(t, uint32(retEPERM), eval(archX86_64, sysKill))

	rules := cliLandlockRules("/opt/claude", "/agent-tether-runner", []string{"/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/libc.so.6"})
	require.NoError(t, validateLandlockRules(rules))
	paths := map[string]bool{}
	for _, r := range rules {
		paths[r.path] = true
	}
	require.True(t, paths["/lib64/ld-linux-x86-64.so.2"])
	require.True(t, paths["/lib/x86_64-linux-gnu/libc.so.6"])
}
