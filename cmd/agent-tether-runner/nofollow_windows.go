//go:build windows

package main

// Windows has no O_NOFOLLOW. The runner only runs inside the box, which is
// Linux; this keeps the module building on Windows for developer mode.
const openNoFollow = 0
