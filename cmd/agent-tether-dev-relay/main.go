// Command agent-tether-dev-relay bridges newline-delimited MCP JSON-RPC frames
// on stdin/stdout to the local AgentTether developer-mode tool listener.
package main

import (
	"os"

	tether "github.com/airheartdev/agent-tether"
)

func main() {
	network := os.Getenv("AGENT_TETHER_TOOL_NETWORK")
	address := os.Getenv("AGENT_TETHER_TOOL_SOCKET")
	if len(os.Args) >= 3 {
		network = os.Args[1]
		address = os.Args[2]
	}
	if err := tether.RunDevRelay(network, address, os.Stdin, os.Stdout); err != nil {
		os.Exit(125)
	}
}
