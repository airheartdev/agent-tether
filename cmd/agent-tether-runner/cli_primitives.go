package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	tether "github.com/airheartdev/agent-tether"
)

func verifyExecutable(path, wantSHA256 string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != wantSHA256 {
		return tether.ErrStart
	}
	return nil
}

func baseCLIEnv(extra []string) []string {
	env := make([]string, 0, 2+len(extra))
	env = append(env, "HOME=/tmp/cli", "TMPDIR=/tmp/cli")
	env = append(env, extra...)
	return env
}

// The launch primitives below are the ones the attempt launch shares with
// insecure-dev; the runner adds only the confined CLI's home.

func claudeLaunchEnv(baseEnv []string, endpoint, model string, maxTokens int) []string {
	return append(baseCLIEnv(baseEnv), tether.ClaudeLaunchEnv(endpoint, model, maxTokens)...)
}

func claudeSessionLaunchEnv(baseEnv []string, endpoint, model string, maxTokens int, requestTimeoutMs int64) []string {
	if requestTimeoutMs <= 0 {
		requestTimeoutMs = tether.SessionCLIRequestTimeout(0).Milliseconds()
	}
	filtered := make([]string, 0, len(baseEnv))
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, "API_TIMEOUT_MS=") || strings.HasPrefix(kv, "MCP_TOOL_TIMEOUT=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	timeoutStr := strconv.FormatInt(requestTimeoutMs, 10)
	env := claudeLaunchEnv(filtered, endpoint, model, maxTokens)
	return append(env,
		"API_TIMEOUT_MS="+timeoutStr,
		"MCP_TOOL_TIMEOUT="+timeoutStr,
	)
}

func claudeLaunchArgs(prefix string, tools []tether.Definition, allowToolList bool, instructions, model string) []string {
	return tether.ClaudeLaunchArgs(prefix, tools, allowToolList, instructions, model)
}

func codexSessionProviderArgs(endpoint string, tools []tether.Definition, disabled []string, requestTimeoutMs int64) []string {
	if requestTimeoutMs <= 0 {
		requestTimeoutMs = tether.SessionCLIRequestTimeout(0).Milliseconds()
	}
	return tether.CodexProviderArgs(endpoint, tools, disabled, tether.BoxLaunchSite{}, requestTimeoutMs, true)
}

func formatClaudeUserMessage(parts []string) ([]byte, error) {
	return tether.FormatClaudeUserMessage(parts)
}
