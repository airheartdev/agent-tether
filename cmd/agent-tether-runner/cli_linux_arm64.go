package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	tether "github.com/airheartdev/agent-tether"
)

func command(start tether.Start, p tether.Policy, endpoint string) (*exec.Cmd, error) {
	f, err := os.Open(p.Executable)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != p.SHA256 {
		return nil, tether.ErrStart
	}
	in := start.Input
	args := append([]string{"cli", start.Runtime, p.Executable}, p.Args...)
	env := append([]string{"HOME=/tmp/cli", "TMPDIR=/tmp/cli"}, p.Env...)
	var stdin []byte
	if p.ID == "claude" {
		env = append(env, "ANTHROPIC_BASE_URL="+endpoint, "ANTHROPIC_SMALL_FAST_MODEL="+in.Model, "CLAUDE_CODE_MAX_OUTPUT_TOKENS="+strconv.Itoa(in.MaxTokens))
		if len(in.Tools) > 0 {
			args = append(args, "--allowedTools")
			for _, tool := range in.Tools {
				args = append(args, p.Prefix+tool.Name)
			}
		}
		args = append(args, "--system-prompt="+in.Instructions, "--model="+in.Model)
		var content []map[string]string
		for _, text := range in.Parts {
			content = append(content, map[string]string{"type": "text", "text": text})
		}
		stdin, err = json.Marshal(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": content}})
		if err != nil {
			return nil, err
		}
	} else {
		if len(in.Parts) != 1 {
			return nil, tether.ErrInput
		}
		if err = os.WriteFile("/tmp/cli/instructions.txt", []byte(in.Instructions), 0600); err != nil {
			return nil, err
		}
		var approvals []string
		for _, tool := range in.Tools {
			approvals = append(approvals, tool.Name+`={approval_mode="approve"}`)
		}
		args = append(args, "-c", `mcp_servers={tools={command="/agent-tether-runner",required=true,enabled=true,tools={`+strings.Join(approvals, ",")+`}}}`, "-c", `model_providers.local={name="Local",base_url="`+endpoint+`/v1",wire_api="responses",env_key="LOCAL_CREDENTIAL",request_max_retries=0,stream_max_retries=0,stream_idle_timeout_ms=600000}`)
		for _, name := range p.Disabled {
			args = append(args, "--disable", name)
		}
		args = append(args, "-")
		stdin = []byte(in.Parts[0])
	}
	cmd := exec.Command(binary, args...)
	cmd.Env = env
	cmd.Dir = "/tmp/cli"
	cmd.Stdin = bytes.NewReader(append(stdin, '\n'))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, nil
}
