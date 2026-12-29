package main

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_AARCH64
	rejectX32 = false
)

func claudeLandlockLibs() []string {
	return []string{
		"/lib/ld-linux-aarch64.so.1",
		"/lib/aarch64-linux-gnu/librt.so.1",
		"/lib/aarch64-linux-gnu/libc.so.6",
		"/lib/aarch64-linux-gnu/libpthread.so.0",
		"/lib/aarch64-linux-gnu/libdl.so.2",
		"/lib/aarch64-linux-gnu/libm.so.6",
	}
}

// nativeLandlockLibPaths lists the dynamic loader and library directory that
// dynamically linked local shell tools need under native-session confinement.
func nativeLandlockLibPaths() []string {
	return []string{"/lib/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu"}
}
