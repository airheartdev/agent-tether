package agenttether

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// RunBoxToolRelay is the MCP tool server the CLI starts inside a box: it
// bridges newline-delimited JSON-RPC requests on in/out to the box's tool
// relay listener at (network, address), one connection per request, each
// opened with the token on its own line. The container runner and
// insecure-dev share this relay; insecure-dev's listener takes no token and
// is reached through RunDevRelay.
func RunBoxToolRelay(network, address, token string, in io.Reader, out io.Writer, maxFrame int) error {
	if network == "" || address == "" || token == "" || strings.ContainsAny(token, "\r\n") {
		return ErrConfig
	}
	return runBoxToolRelay(in, out, maxFrame, []byte(token+"\n"), func() (net.Conn, error) {
		return net.DialTimeout(network, address, time.Second)
	})
}

// runBoxToolRelay forwards each request line, preceded by preamble when
// the listener expects one, over its own connection.
func runBoxToolRelay(in io.Reader, out io.Writer, maxFrame int, preamble []byte, dial func() (net.Conn, error)) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 8192), maxFrame+1)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) > maxFrame {
			return ErrSize
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(line, &req) != nil {
			return ErrFrame
		}
		if req.ID == nil || string(req.ID) == "null" {
			continue
		}
		conn, err := dial()
		if err != nil {
			return err
		}
		if _, err = conn.Write(append(append(bytes.Clone(preamble), line...), '\n')); err != nil {
			_ = conn.Close()
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(conn, int64(maxFrame)+1))
		_ = conn.Close()
		if err != nil || len(raw) > maxFrame || !json.Valid(raw) {
			if err != nil {
				return err
			}
			return ErrFrame
		}
		if _, err = out.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return ErrSize
		}
		return err
	}
	return nil
}
