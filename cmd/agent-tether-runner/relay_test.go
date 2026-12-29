package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestWriteAndReadRelayConfigEnforcesLoopbackAndPermissions(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "relay")
	cfgPath := filepath.Join(dir, "config")

	// Non-loopback addresses must be refused fail-closed.
	_, err := writeRelayConfig(dir, cfgPath, "192.0.2.1:4444")
	require.Error(t, err)
	_, err = writeRelayConfig(dir, cfgPath, "[::1]:4444")
	require.Error(t, err)
	_, err = writeRelayConfig(dir, cfgPath, "127.0.0.1:0")
	require.Error(t, err)

	// Valid loopback IPv4 address writes locked-down config with a 256-bit hex token.
	token, err := writeRelayConfig(dir, cfgPath, "127.0.0.1:41234")
	require.NoError(t, err)
	require.Len(t, token, relayTokenHexLen)
	require.True(t, isValidRelayToken(token))

	// Re-creating over existing dir/config must fail closed.
	_, err = writeRelayConfig(dir, cfgPath, "127.0.0.1:41234")
	require.Error(t, err)

	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0500), dirInfo.Mode().Perm())

	cfgInfo, err := os.Stat(cfgPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0400), cfgInfo.Mode().Perm())

	cfg, err := readRelayConfig(cfgPath)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:41234", cfg.Addr)
	require.Equal(t, token, cfg.Token)

	// Restore dir mode so t.TempDir cleanup can remove it.
	require.NoError(t, os.Chmod(dir, 0700))

	// Corrupt/tampered configs must fail closed.
	badCfgPath := filepath.Join(base, "bad.json")
	for _, raw := range []string{
		`{"addr":"10.0.0.1:9999","token":"` + token + `"}`,
		`{"addr":"127.0.0.1:9999","token":"short"}`,
		`{"addr":"127.0.0.1:9999","token":"` + strings.Repeat("z", relayTokenHexLen) + `"}`,
		`{"addr":"127.0.0.1:9999","token":"` + token + `","extra":true}`,
	} {
		require.NoError(t, os.WriteFile(badCfgPath, []byte(raw), 0600))
		_, err := readRelayConfig(badCfgPath)
		require.Error(t, err, "expected invalid relay config %s to fail", raw)
	}
}

func TestServeToolsRejectsUnauthenticatedConnectionsWithoutSendingRequests(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	base := t.TempDir()
	relayDir := filepath.Join(base, "relay")
	cfgPath := filepath.Join(relayDir, "config")
	token, err := writeRelayConfig(relayDir, cfgPath, ln.Addr().String())
	require.NoError(t, err)
	defer func() { _ = os.Chmod(relayDir, 0700) }()

	cfg, err := readRelayConfig(cfgPath)
	require.NoError(t, err)

	tools := []tether.Definition{
		{Name: "lookup", Description: "Look up topic.", Schema: json.RawMessage(`{"type":"object"}`)},
	}
	requests := make(chan request, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveTools(context.Background(), ln, token, tools, tether.DefaultMaxFrame, 8, requests)
	}()
	defer func() {
		_ = ln.Close()
		<-done
	}()

	// 1. Raw JSON-RPC tools/call without token line must be closed immediately
	// with zero response bytes and zero requests forwarded to the runner loop.
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{
			name:    "missing_token_raw_jsonrpc",
			payload: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}` + "\n",
		},
		{
			name:    "wrong_token",
			payload: strings.Repeat("0", relayTokenHexLen) + "\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup","arguments":{}}}` + "\n",
		},
		{
			name:    "empty_token_line",
			payload: "\n" + `{"jsonrpc":"2.0","id":3,"method":"tools/list"}` + "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp4", cfg.Addr, time.Second)
			require.NoError(t, err)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, err = conn.Write([]byte(tc.payload))
			require.NoError(t, err)
			resp, err := io.ReadAll(conn)
			require.NoError(t, err)
			require.Empty(t, resp, "unauthenticated relay connection must receive no response")
			select {
			case req := <-requests:
				t.Fatalf("unauthenticated connection forwarded unexpected request: %+v", req.Event)
			case <-time.After(50 * time.Millisecond):
			}
		})
	}

	// 2. Authenticated relayRoundTrip succeeds for initialize, tools/list, and tools/call.
	initRaw, err := relayRoundTrip(cfg, []byte(`{"jsonrpc":"2.0","id":10,"method":"initialize"}`))
	require.NoError(t, err)
	require.Contains(t, string(initRaw), `"protocolVersion"`)

	listRaw, err := relayRoundTrip(cfg, []byte(`{"jsonrpc":"2.0","id":11,"method":"tools/list"}`))
	require.NoError(t, err)
	require.Contains(t, string(listRaw), `"lookup"`)

	go func() {
		req := <-requests
		require.Equal(t, "tool", req.Event.Kind)
		require.Equal(t, "lookup", req.Event.Name)
		require.Nil(t, req.Event.Provenance)
		err := tether.DeliverBoxReply(req, response{Body: "tool failed", Denied: false, IsError: true}, time.Second)
		require.NoError(t, err)
	}()
	callRaw, err := relayRoundTrip(cfg, []byte(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"lookup","arguments":{"topic":"France"}}}`))
	require.NoError(t, err)
	var rpcResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(callRaw, &rpcResp))
	require.True(t, rpcResp.Result.IsError)
	require.Len(t, rpcResp.Result.Content, 1)
	require.Equal(t, "tool failed", rpcResp.Result.Content[0].Text)
}

// relayRoundTrip forwards one request line through the shared relay and
// returns the response line.
func relayRoundTrip(cfg relayConfig, reqLine []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := runRelay(cfg, bytes.NewReader(append(bytes.Clone(reqLine), '\n')), &out); err != nil {
		return nil, err
	}
	raw := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	if len(raw) == 0 {
		return nil, errors.New("invalid relay response")
	}
	return raw, nil
}
