package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
)

func newCLICmd(args, env []string) *exec.Cmd {
	cmd := exec.Command(binary, args...)
	cmd.Env = env
	cmd.Dir = "/tmp/cli"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func command(start tether.Start, p tether.Policy, endpoint string) (*exec.Cmd, error) {
	expectedSHA, err := p.BinarySHA256(runtime.GOARCH)
	if err != nil {
		return nil, tether.ErrStart
	}
	if err = verifyExecutable(p.Executable, expectedSHA); err != nil {
		return nil, err
	}
	// Generic profiles receive the relay config path (loopback address and
	// per-attempt token) in place of the retired /tmp/tools.sock socket.
	spec, err := buildLaunchSpec(start, p, endpoint, relayConfigPath)
	if err != nil {
		return nil, err
	}
	for path, content := range spec.files {
		if err = os.WriteFile(path, content, 0600); err != nil {
			return nil, err
		}
	}
	cmd := newCLICmd(spec.args, spec.env)
	cmd.Stdin = bytes.NewReader(append(spec.stdin, '\n'))
	return cmd, nil
}

// sessionCommand builds the session CLI command with its stdin and stdout
// pipes. The caller closes stdoutChildEnd once the command has started or
// failed to start.
func sessionCommand(start tether.Start, p tether.Policy, endpoint string) (cmd *exec.Cmd, stdin io.WriteCloser, stdout io.ReadCloser, stdoutChildEnd io.Closer, err error) {
	expectedSHA, err := p.BinarySHA256(runtime.GOARCH)
	if err != nil {
		return nil, nil, nil, nil, tether.ErrStart
	}
	if err = verifyExecutable(p.Executable, expectedSHA); err != nil {
		return nil, nil, nil, nil, err
	}
	s := start.Session
	baseArgs := p.Args
	if len(p.Session.Args) > 0 {
		baseArgs = p.Session.Args
	}
	baseEnv := p.Env
	disabled := p.Disabled
	prefixArgs := []string{"cli", start.Runtime, p.Executable}
	if s.NativeFeatures {
		if len(p.Session.NativeArgs) > 0 {
			baseArgs = p.Session.NativeArgs
		}
		if len(p.Session.NativeEnv) > 0 {
			baseEnv = p.Session.NativeEnv
		}
		if len(p.Session.NativeDisabled) > 0 {
			disabled = p.Session.NativeDisabled
		}
		prefixArgs = []string{"cli-native", start.Runtime, p.ID, p.Executable}
	}
	args := append(prefixArgs, baseArgs...)
	reqTimeoutMs := s.RequestTimeoutMillis
	if reqTimeoutMs <= 0 {
		reqTimeoutMs = tether.SessionCLIRequestTimeout(0).Milliseconds()
	}
	var env []string
	if p.BaseID() == "claude" {
		env = claudeSessionLaunchEnv(baseEnv, endpoint, s.Model, s.MaxTokens, reqTimeoutMs)
		args = append(args, claudeLaunchArgs(p.Prefix, s.Tools, !s.NativeFeatures, s.Instructions, s.Model)...)
	} else {
		if err := os.WriteFile("/tmp/cli/instructions.txt", []byte(s.Instructions), 0600); err != nil {
			return nil, nil, nil, nil, err
		}
		env = baseCLIEnv(baseEnv)
		args = append(args, codexSessionProviderArgs(endpoint, s.Tools, disabled, reqTimeoutMs)...)
	}
	cmd = newCLICmd(args, env)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	stdoutRead, stdoutChildEnd, err := ownStdoutPipe(cmd)
	if err != nil {
		_ = stdinPipe.Close()
		return nil, nil, nil, nil, err
	}
	return cmd, stdinPipe, stdoutRead, stdoutChildEnd, nil
}
