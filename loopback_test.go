package agenttether

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// D2: the frame limit bounds the tool request, not the newline that ends it.
// A request of exactly maxFrame bytes is served, by the one tool server the
// box runner and insecure-dev share; one byte more is not.
func TestToolRPCServesARequestOfExactlyTheFrameLimit(t *testing.T) {
	const maxFrame = 4096
	serve := func(size int) string {
		prefix, suffix := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"`, `"}}}`
		line := prefix + strings.Repeat("a", size-len(prefix)-len(suffix)) + suffix
		require.Len(t, line, size)
		client, server := net.Pipe()
		defer client.Close()
		go func() {
			defer server.Close()
			ServeToolRPC(server, bufio.NewReaderSize(server, maxFrame+1), nil, maxFrame, func(event Event, fault string) (ToolRPCAnswer, bool) {
				return ToolRPCAnswer{Body: "ok:" + fault}, true
			})
		}()
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		go func() { _, _ = client.Write([]byte(line + "\n")) }()
		reply, _ := bufio.NewReader(client).ReadString('\n')
		return reply
	}
	require.Contains(t, serve(maxFrame), `"text":"ok:"`)
	require.Empty(t, serve(maxFrame+1))
}
