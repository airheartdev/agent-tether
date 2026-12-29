//go:build !windows

package main

import "syscall"

// openNoFollow refuses to open a path whose last component is a symlink.
const openNoFollow = syscall.O_NOFOLLOW
