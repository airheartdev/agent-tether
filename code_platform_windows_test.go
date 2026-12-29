//go:build windows

package agenttether

import "errors"

func mkfifo(string) error { return errors.ErrUnsupported }
