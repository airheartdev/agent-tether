//go:build !unix

package main

import "os/exec"

// The pipeline needs a Unix shell and a Linux Docker host. Elsewhere only the
// command itself is ended on cancellation.
func stopTreeOnCancel(*exec.Cmd) {}

func killTree(*exec.Cmd) {}
