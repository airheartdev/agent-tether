package main

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_X86_64
	rejectX32 = true
)

func claudeLandlockLibs() []string {
	return []string{
		"/lib64/ld-linux-x86-64.so.2",
		"/lib/x86_64-linux-gnu/librt.so.1",
		"/lib/x86_64-linux-gnu/libc.so.6",
		"/lib/x86_64-linux-gnu/libpthread.so.0",
		"/lib/x86_64-linux-gnu/libdl.so.2",
		"/lib/x86_64-linux-gnu/libm.so.6",
	}
}

// nativeLandlockLibPaths lists the dynamic loader and library directory that
// dynamically linked local shell tools need under native-session confinement.
func nativeLandlockLibPaths() []string {
	return []string{"/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu"}
}
