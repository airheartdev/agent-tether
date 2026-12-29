package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"

	tether "github.com/airheartdev/agent-tether"
)

const (
	relayDir         = "/tmp/relay"
	relayConfigPath  = "/tmp/relay/config"
	relayTokenBytes  = 32
	relayTokenHexLen = relayTokenBytes * 2
)

type relayConfig struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

func isLoopbackIPv4AddrPort(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return false
	}
	return ap.Addr().Is4() && ap.Addr().IsLoopback() && ap.Port() > 0
}

func isValidRelayToken(tok string) bool {
	if len(tok) != relayTokenHexLen {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func writeRelayConfig(dir, cfgPath, addr string) (string, error) {
	if !isLoopbackIPv4AddrPort(addr) {
		return "", fmt.Errorf("invalid loopback relay address %q", addr)
	}
	var raw [relayTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate relay token: %w", err)
	}
	token := hex.EncodeToString(raw[:])
	payload, err := json.Marshal(relayConfig{Addr: addr, Token: token})
	if err != nil {
		return "", fmt.Errorf("encode relay config: %w", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", fmt.Errorf("create relay config dir: %w", err)
	}
	f, err := os.OpenFile(cfgPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0400)
	if err != nil {
		_ = os.Remove(dir)
		return "", fmt.Errorf("create relay config file: %w", err)
	}
	wn, wErr := f.Write(payload)
	if wErr == nil && wn != len(payload) {
		wErr = io.ErrShortWrite
	}
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(cfgPath)
		_ = os.Remove(dir)
		if wErr != nil {
			return "", fmt.Errorf("write relay config file: %w", wErr)
		}
		return "", fmt.Errorf("close relay config file: %w", cErr)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		_ = os.Chmod(dir, 0700)
		_ = os.Remove(cfgPath)
		_ = os.Remove(dir)
		return "", fmt.Errorf("lock relay config dir: %w", err)
	}
	return token, nil
}

func readRelayConfig(cfgPath string) (relayConfig, error) {
	f, err := os.OpenFile(cfgPath, os.O_RDONLY|openNoFollow, 0)
	if err != nil {
		return relayConfig{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil {
		return relayConfig{}, err
	}
	if len(raw) == 0 || len(raw) > 1024 {
		return relayConfig{}, errors.New("invalid relay config size")
	}
	var cfg relayConfig
	if err := tether.StrictDecode(raw, &cfg); err != nil {
		return relayConfig{}, err
	}
	if !isLoopbackIPv4AddrPort(cfg.Addr) || !isValidRelayToken(cfg.Token) {
		return relayConfig{}, errors.New("invalid relay config contents")
	}
	return cfg, nil
}

// runRelay forwards each JSON-RPC request on in over the authenticated
// loopback TCP relay to the runner, through the relay implementation shared
// with insecure-dev (tether.RunBoxToolRelay). The relay cannot see the
// attempt's negotiated frame limit; the runner-side handler enforces it, so
// the relay only applies the hard ceiling.
func runRelay(cfg relayConfig, in io.Reader, out io.Writer) error {
	if !isLoopbackIPv4AddrPort(cfg.Addr) || !isValidRelayToken(cfg.Token) {
		return errors.New("invalid relay config")
	}
	return tether.RunBoxToolRelay("tcp4", cfg.Addr, cfg.Token, in, out, tether.HardMaxFrame)
}

// relay is the MCP stdio server the CLI launches.
func relay() int {
	cfg, err := readRelayConfig(relayConfigPath)
	if err != nil {
		return 125
	}
	if runRelay(cfg, os.Stdin, os.Stdout) != nil {
		return 125
	}
	return 0
}

// serveTools serves the authenticated loopback tool relay through the
// listener shared with insecure-dev (tether.ServeBoxTools). The container
// relay always has a token: a missing or malformed one serves nothing.
func serveTools(ctx context.Context, listener net.Listener, expectedToken string, tools []tether.Definition, maxFrame int, maxSlots int, requests chan<- request) {
	if !isValidRelayToken(expectedToken) {
		return
	}
	tether.ServeBoxTools(ctx, listener, tether.BoxToolRelay{Token: expectedToken, Tools: tools, MaxFrame: maxFrame, MaxSlots: maxSlots}, requests)
}
