package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
)

func parseStartupChannels(environ []string, markCloseOnExec func(int)) (errFD int, syncFD int, cleanEnv []string, syncErr error) {
	errFD = -1
	syncFD = -1
	syncSeen := false
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, tether.StartupErrorFDEnv+"="); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 3 {
				if markCloseOnExec != nil {
					markCloseOnExec(n)
				}
				errFD = n
			}
			continue
		}
		if v, ok := strings.CutPrefix(kv, tether.StartSyncFDEnv+"="); ok {
			if syncSeen {
				syncErr = errors.New("duplicate startup sync fd")
				syncFD = -1
				continue
			}
			syncSeen = true
			n, err := strconv.Atoi(v)
			if err != nil || n < 3 {
				syncErr = fmt.Errorf("invalid startup sync fd %q", v)
				syncFD = -1
				continue
			}
			if markCloseOnExec != nil {
				markCloseOnExec(n)
			}
			syncFD = n
			continue
		}
		cleanEnv = append(cleanEnv, kv)
	}
	if syncErr == nil && syncFD >= 3 && syncFD == errFD {
		syncErr = fmt.Errorf("startup sync fd %d collides with startup error fd", syncFD)
		syncFD = -1
	}
	return errFD, syncFD, cleanEnv, syncErr
}

func stripProgWrapperEnv(environ []string) []string {
	clean := make([]string, 0, len(environ))
	for _, kv := range environ {
		if strings.HasPrefix(kv, "GOMAXPROCS=") || strings.HasPrefix(kv, "GODEBUG=") {
			continue
		}
		clean = append(clean, kv)
	}
	return clean
}

func awaitStartSyncToken(readFn func([]byte) (int, error), closeFn func() error) error {
	defer func() {
		if closeFn != nil {
			_ = closeFn()
		}
	}()
	var buf [2]byte
	for {
		n, err := readFn(buf[:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("startup sync gate closed before attachment authorization")
			}
			return fmt.Errorf("read startup sync gate: %w", err)
		}
		if n == 0 {
			return errors.New("startup sync gate closed before attachment authorization")
		}
		if n != 1 || buf[0] != tether.StartSyncOKByte {
			return errors.New("unexpected startup sync authorization token")
		}
		return nil
	}
}
